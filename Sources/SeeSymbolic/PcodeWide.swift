/// Values wider than 16 bytes (ymm, zmm, SVE, wide `piece` results). `Expr` stops at 128 bits,
/// so such a value is a list of pieces, least significant first, each at most 128 bits wide.
/// Data movement, bitwise ops, add/sub, comparisons, constant shifts, zext/sext and
/// piece/subpiece are exact; other ops on wide values produce fresh symbols.
public struct WideValue: Sendable {
    public var pieces: [Expr]
    public var width: Int { pieces.reduce(0) { $0 + $1.width } }

    public init(_ pieces: [Expr]) { self.pieces = pieces }

    /// Bits `lo ..< lo+w` (w ≤ 128). Bits past the top are zero, or copies of the sign bit.
    public func bits(_ lo: Int, _ w: Int, signed: Bool = false) -> Expr {
        var parts: [Expr] = []          // low to high
        var base = 0
        var covered = lo
        for p in pieces {
            let pEnd = base + p.width
            if pEnd > covered && base < lo + w {
                let from = covered - base
                let n = min(pEnd, lo + w) - covered
                parts.append(Expr.extract(p, from, n))
                covered += n
            }
            base = pEnd
            if covered >= lo + w { break }
        }
        if covered < lo + w {
            let n = lo + w - covered
            if signed, let top = pieces.last {
                let s = Expr.extract(top, top.width - 1, 1)
                parts.append(Expr.sext(s, n))
            } else {
                parts.append(Expr.const_(0, n))
            }
        }
        return parts.dropFirst().reduce(parts[0]) { Expr.concat($1, $0) }
    }

    /// The value fitted to `width` bits, in 128-bit pieces.
    public func resized(_ width: Int, signed: Bool = false) -> WideValue {
        WideValue(Swift.stride(from: 0, to: width, by: 128).map { bits($0, min(128, width - $0), signed: signed) })
    }
}

extension PcodeEvaluator {
    /// Byte offset (from the varnode start) of the `n` bytes holding value bytes `k ..< k+n`.
    static func chunkOffset(_ k: Int, _ n: Int, of size: Int, bigEndian: Bool) -> UInt64 {
        UInt64(bigEndian ? size - k - n : k)
    }

    static func readWide<M: PcodeMachine>(_ v: LVar, _ m: inout M, _ u: inout ByteStore) -> WideValue {
        if v.size <= maxBytes { return WideValue([read(v, &m, &u)]) }
        var out: [Expr] = []
        for k in Swift.stride(from: 0, to: v.size, by: maxBytes) {
            let n = min(maxBytes, v.size - k)
            let sub = LVar(kind: v.kind, offset: v.offset &+ chunkOffset(k, n, of: v.size, bigEndian: m.bigEndian), size: n)
            out.append(v.kind == .constant ? Expr.const_(k == 0 ? v.offset : 0, 8 * n) : read(sub, &m, &u))
        }
        return WideValue(out)
    }

    static func writeWide<M: PcodeMachine>(_ v: LVar, _ value: WideValue, _ m: inout M, _ u: inout ByteStore) {
        let val = value.resized(8 * v.size)
        if v.size <= maxBytes { write(v, val.bits(0, 8 * v.size), &m, &u); return }
        for k in Swift.stride(from: 0, to: v.size, by: maxBytes) {
            let n = min(maxBytes, v.size - k)
            let sub = LVar(kind: v.kind, offset: v.offset &+ chunkOffset(k, n, of: v.size, bigEndian: m.bigEndian), size: n)
            write(sub, val.bits(8 * k, 8 * n), &m, &u)
        }
    }

    static func loadWide<M: PcodeMachine>(_ address: Expr, _ size: Int, space: SpaceKind, _ m: inout M) -> WideValue {
        var out: [Expr] = []
        for k in Swift.stride(from: 0, to: size, by: maxBytes) {
            let n = min(maxBytes, size - k)
            let off = chunkOffset(k, n, of: size, bigEndian: m.bigEndian)
            out.append(m.load(Expr.add(address, Expr.const_(off, address.width)), n, space: space))
        }
        return WideValue(out)
    }

    static func storeWide<M: PcodeMachine>(_ address: Expr, _ value: WideValue, space: SpaceKind, _ m: inout M) {
        let size = value.width / 8
        for k in Swift.stride(from: 0, to: size, by: maxBytes) {
            let n = min(maxBytes, size - k)
            let off = chunkOffset(k, n, of: size, bigEndian: m.bigEndian)
            m.store(Expr.add(address, Expr.const_(off, address.width)), value.bits(8 * k, 8 * n), space: space)
        }
    }

    static func freshWide<M: PcodeMachine>(_ hint: String, _ size: Int, _ m: inout M) -> WideValue {
        WideValue(Swift.stride(from: 0, to: 8 * size, by: 128).map { m.fresh(hint, min(128, 8 * size - $0)) })
    }

    /// An op with a wide input or output, or nil when it is not modelled.
    static func computeWide<M: PcodeMachine>(_ op: LOp, _ o: LVar, _ m: inout M, _ u: inout ByteStore) -> WideValue? {
        let w = 8 * o.size
        func input(_ i: Int) -> WideValue { readWide(op.ins[i], &m, &u) }
        func chunked(_ x: WideValue, _ y: WideValue, _ f: (Expr, Expr) -> Expr) -> WideValue {
            let a = x.resized(w), b = y.resized(w)
            return WideValue(zip(a.pieces, b.pieces).map(f))
        }
        func bool(_ e: Expr) -> WideValue { WideValue([Expr.zext(e, w)]).resized(w) }
        /// Lexicographic comparison from the most significant piece (`signed` flips the top bit).
        func less(_ x: WideValue, _ y: WideValue, orEqual: Bool, signed: Bool) -> Expr {
            let n = max(x.width, y.width)
            let a = x.resized(n), b = y.resized(n)
            var r = orEqual ? Expr.trueExpr : Expr.falseExpr
            for (k, (p, q)) in zip(a.pieces, b.pieces).enumerated() {
                let top = k == a.pieces.count - 1
                let lt = top && signed ? Expr.slt(p, q) : Expr.ult(p, q)
                r = Expr.or(lt, Expr.and(Expr.eq(p, q), r))
            }
            return r
        }
        func addChain(_ x: WideValue, _ y: WideValue, carryIn: Bool) -> WideValue {
            let a = x.resized(w), b = y.resized(w)
            var carry: Expr = carryIn ? Expr.trueExpr : Expr.falseExpr
            var out: [Expr] = []
            for (p, q) in zip(a.pieces, b.pieces) {
                let s1 = Expr.add(p, q)
                let s = Expr.add(s1, Expr.zext(carry, p.width))
                carry = Expr.or(Expr.ult(s1, p), Expr.ult(s, s1))
                out.append(s)
            }
            return WideValue(out)
        }
        func notAll(_ x: WideValue) -> WideValue { WideValue(x.resized(w).pieces.map(Expr.not)) }
        func shifted(_ x: WideValue, by s: Int, left: Bool, signed: Bool) -> WideValue {
            WideValue(Swift.stride(from: 0, to: w, by: 128).map { lo in
                let n = min(128, w - lo)
                if left {
                    // Output bits lo..<lo+n come from input bits lo-s..<lo-s+n (zeros below 0).
                    if lo + n <= s { return Expr.const_(0, n) }
                    if lo >= s { return x.bits(lo - s, n) }
                    return Expr.concat(x.bits(0, lo + n - s), Expr.const_(0, s - lo))
                }
                return x.bits(lo + s, n, signed: signed)
            })
        }
        func constAmount(_ i: Int) -> Int? {
            guard op.ins[i].kind == .constant else {
                let v = read(op.ins[i], &m, &u)
                return v.constValue.map { Int(min($0, 1 << 20)) }
            }
            return Int(min(op.ins[i].offset, 1 << 20))
        }
        switch op.code {
        case .copy, .cast, .intZext: return input(0).resized(w)
        case .intSext: return input(0).resized(w, signed: true)
        case .intAnd: return chunked(input(0), input(1), Expr.and)
        case .intOr: return chunked(input(0), input(1), Expr.or)
        case .intXor: return chunked(input(0), input(1), Expr.xor)
        case .intNegate: return notAll(input(0))
        case .intAdd: return addChain(input(0), input(1), carryIn: false)
        case .intSub: return addChain(input(0), notAll(input(1)), carryIn: true)
        case .int2Comp: return addChain(WideValue([Expr.const_(0, 8)]), notAll(input(0)), carryIn: true)
        case .intEqual, .intNotEqual:
            let a = input(0), b = input(1)
            let n = max(a.width, b.width)
            let eq = zip(a.resized(n).pieces, b.resized(n).pieces).reduce(Expr.trueExpr) { Expr.and($0, Expr.eq($1.0, $1.1)) }
            return bool(op.code == .intEqual ? eq : Expr.not(eq))
        case .intLess: return bool(less(input(0), input(1), orEqual: false, signed: false))
        case .intLessEqual: return bool(less(input(0), input(1), orEqual: true, signed: false))
        case .intSLess: return bool(less(input(0), input(1), orEqual: false, signed: true))
        case .intSLessEqual: return bool(less(input(0), input(1), orEqual: true, signed: true))
        case .intLeft, .intRight, .intSRight:
            guard let s = constAmount(1) else { return nil }
            let x = input(0).resized(w)
            if s >= w { return op.code == .intSRight ? x.bitsFill(w) :WideValue([Expr.const_(0, 8)]).resized(w) }
            return shifted(x, by: s, left: op.code == .intLeft, signed: op.code == .intSRight)
        case .piece:
            let hi = input(0), lo = input(1)
            return WideValue(lo.pieces + hi.pieces).resized(w)
        case .subpiece:
            let x = input(0)
            let lo = 8 * Int(op.ins[1].offset)
            return WideValue(Swift.stride(from: 0, to: w, by: 128).map { x.bits(lo + $0, min(128, w - $0)) })
        case .popcount:
            let x = input(0)
            var s = Expr.const_(0, min(w, 128))
            for p in x.pieces { for k in 0..<p.width { s = Expr.add(s, Expr.zext(Expr.extract(p, k, 1), s.width)) } }
            return WideValue([s]).resized(w)
        default: return nil
        }
    }
}

extension WideValue {
    /// Every bit a copy of the sign bit (an arithmetic shift past the width).
    func bitsFill(_ w: Int) -> WideValue {
        guard let top = pieces.last else { return self }
        let s = Expr.extract(top, top.width - 1, 1)
        return WideValue(Swift.stride(from: 0, to: w, by: 128).map { Expr.sext(s, min(128, w - $0)) })
    }
}
