public import SeeCore
public import SeeSleigh

/// Address-space kinds the symbolic interpreters distinguish.
public enum SpaceKind: UInt8, Sendable { case constant, register, unique, ram, other }

/// A varnode with its space kind resolved.
public struct LVar: Sendable, Hashable {
    public var kind: SpaceKind
    public var offset: UInt64
    public var size: Int
}

/// A p-code op with resolved spaces (LOAD/STORE: `space` is the memory space kind).
public struct LOp: Sendable {
    public var code: PcodeOpcode
    public var out: LVar?
    public var ins: [LVar]
    public var space: SpaceKind
}

/// One decoded instruction.
public final class LInsn: @unchecked Sendable {
    public let address: Address
    public let next: Address
    public let text: String
    public let ops: [LOp]
    public let unimplemented: Bool
    init(address: Address, next: Address, text: String, ops: [LOp], unimplemented: Bool) {
        self.address = address; self.next = next; self.text = text; self.ops = ops; self.unimplemented = unimplemented
    }
}

/// Decodes instructions through SLEIGH and resolves their varnode spaces, with a cache.
/// Bound to one engine (not thread-safe).
public final class PcodeDecoder {
    let engine: SleighEngine
    private var kinds: [SpaceKind] = []
    private var idKinds: [UInt64: SpaceKind] = [:]
    private var cache: [Address: LInsn] = [:]

    public init(engine: SleighEngine) {
        self.engine = engine
        let maxIndex = Int(engine.spaces.map(\.index).max() ?? 0)
        kinds = [SpaceKind](repeating: .other, count: maxIndex + 1)
        for s in engine.spaces where s.index >= 0 {
            let k: SpaceKind
            switch s.kind {
            case .constant: k = .constant
            case .internal: k = .unique
            case .processor: k = s.name == "register" ? .register : .ram
            default: k = .other
            }
            kinds[Int(s.index)] = k
            idKinds[engine.spaceID(s.index)] = k
        }
    }

    public func kind(of v: Varnode) -> SpaceKind { v.space >= 0 && Int(v.space) < kinds.count ? kinds[Int(v.space)] : .other }

    private func lower(_ v: Varnode) -> LVar {
        let k = kind(of: v)
        var off = v.offset
        if k == .constant, v.size > 0, v.size < 8 { off &= (UInt64(1) << UInt64(8 * v.size)) - 1 }
        return LVar(kind: k, offset: off, size: Int(v.size))
    }

    public func decode(_ addr: Address) -> LInsn? {
        if let d = cache[addr] { return d }
        guard let insn = engine.decode(at: addr, text: true, pcode: true) else { return nil }
        let ops = insn.pcode.map { p -> LOp in
            var ins = p.inputs.map(lower)
            var space = SpaceKind.other
            if p.opcode == .load || p.opcode == .store, let first = p.inputs.first {
                space = idKinds[first.offset] ?? .other
                ins[0] = LVar(kind: .constant, offset: 0, size: 0)
            }
            return LOp(code: p.opcode, out: p.output.map(lower), ins: ins, space: space)
        }
        let d = LInsn(address: addr, next: addr &+ UInt64(insn.length), text: insn.text, ops: ops, unimplemented: insn.unimplemented)
        cache[addr] = d
        return d
    }
}

/// Byte-granular storage of expressions. Little-endian: byte `o+i` of an `n`-byte value holds
/// bits `8i..<8i+8`; big-endian: bits `8(n-1-i)..<8(n-i)`.
public struct ByteStore: Sendable {
    public var bytes: [UInt64: Expr] = [:]
    public var bigEndian = false
    public init(bigEndian: Bool = false) { self.bigEndian = bigEndian }

    public func byte(_ o: UInt64) -> Expr? { bytes[o] }

    /// Low bit, inside an `n`-byte value, of the byte at offset `i` from its start.
    @inline(__always) public func bitOffset(_ i: Int, of n: Int) -> Int { bigEndian ? 8 * (n - 1 - i) : 8 * i }

    public mutating func write(_ o: UInt64, _ v: Expr) {
        let n = v.width / 8
        for i in 0..<n { bytes[o &+ UInt64(i)] = Expr.extract(v, bitOffset(i, of: n), 8) }
    }

    /// Assemble `size` bytes; `fill` supplies (and may store) missing bytes.
    public mutating func read(_ o: UInt64, _ size: Int, fill: (inout ByteStore, UInt64) -> Expr) -> Expr {
        var acc: Expr?
        for i in 0..<size {
            let a = o &+ UInt64(i)
            let b = bytes[a] ?? fill(&self, a)
            acc = acc.map { bigEndian ? Expr.concat($0, b) : Expr.concat(b, $0) } ?? b
        }
        return acc!
    }

    /// Whether every byte of the range is present.
    public func has(_ o: UInt64, _ size: Int) -> Bool { (0..<size).allSatisfy { bytes[o &+ UInt64($0)] != nil } }
}

/// Where a branch goes.
public enum BranchTarget: Sendable {
    case address(Address)
    /// P-code op index inside the same instruction.
    case index(Int)
}

/// How an instruction's p-code ended.
public enum PcodeExit {
    /// Fell off the end: continue at the next instruction.
    case done
    /// BRANCH / BRANCHIND to an address (constant or symbolic).
    case branch(Expr)
    /// CBRANCH with a non-constant condition. Not taken resumes at op `resume`.
    case cbranch(cond: Expr, taken: BranchTarget, resume: Int)
    /// CALL / CALLIND. After the call, execution resumes at op `resume`.
    case call(target: Expr, indirect: Bool, resume: Int)
    case ret(Expr)
    case unsupported(String)
    /// The machine ended the path (an exit system call).
    case halt(String)
}

/// What an interpreter state must provide to the p-code evaluator.
public protocol PcodeMachine {
    mutating func readRegister(_ offset: UInt64, _ size: Int) -> Expr
    mutating func writeRegister(_ offset: UInt64, _ value: Expr)
    mutating func load(_ address: Expr, _ size: Int, space: SpaceKind) -> Expr
    mutating func store(_ address: Expr, _ value: Expr, space: SpaceKind)
    /// A fresh unconstrained value (unmodelled operations).
    mutating func fresh(_ hint: String, _ width: Int) -> Expr
    /// Byte order of registers, memory and the unique space.
    var bigEndian: Bool { get }
    /// A CALLOTHER the machine models itself (system calls). `inputs` are the operands after the
    /// user-op index; `outputBytes` is the output size (0 without output).
    mutating func userOp(_ name: String, _ inputs: [Expr], outputBytes: Int) -> UserOpOutcome
}

/// What a machine did with a CALLOTHER.
public enum UserOpOutcome {
    /// Not modelled: the evaluator's default (first operand or a fresh value).
    case unhandled
    /// Modelled; the output (when the op has one) is this value.
    case value(Expr?)
    /// The path ends here (an exit system call).
    case halt(String)
}

extension PcodeMachine {
    public var bigEndian: Bool { false }
    public mutating func userOp(_ name: String, _ inputs: [Expr], outputBytes: Int) -> UserOpOutcome { .unhandled }
}

/// Evaluates p-code over `Expr` values. The semantics mirror SeeEmulator's interpreter
/// (`Emulator.arith`), with every value a bit-vector expression instead of an integer.
public enum PcodeEvaluator {
    static let maxBytes = 16

    /// Run `insn`'s ops from `index` until a control transfer.
    public static func run<M: PcodeMachine>(_ insn: LInsn, from index: Int, machine m: inout M, unique u: inout ByteStore,
                                            userOpName: (UInt64) -> String? = { _ in nil }) -> PcodeExit {
        var i = index
        u.bigEndian = m.bigEndian
        var guardCount = 0
        var userOpOutput: LVar?
        while i < insn.ops.count {
            guardCount += 1
            if guardCount > 10_000 { return .unsupported("p-code loop inside \(insn.text)") }
            let op = insn.ops[i]
            i += 1
            func get(_ v: LVar) -> Expr { read(v, &m, &u) }
            func set(_ v: LVar?, _ e: Expr) { if let v { write(v, e, &m, &u) } }
            switch op.code {
            case .branch, .cbranch:
                let t = op.ins[0]
                let target: BranchTarget = t.kind == .constant
                    ? .index(i - 1 + Int(Int64(bitPattern: t.offset << UInt64(64 - 8 * max(1, min(8, t.size)))) >> Int64(64 - 8 * max(1, min(8, t.size)))))
                    : .address(t.offset)
                if op.code == .branch {
                    switch target {
                    case .index(let k): i = k; continue
                    case .address(let a): return .branch(Expr.const_(a, 64))
                    }
                }
                let c = Expr.truth(get(op.ins[1]))
                if c.isTrue {
                    switch target {
                    case .index(let k): i = k; continue
                    case .address(let a): return .branch(Expr.const_(a, 64))
                    }
                }
                if c.isFalse { continue }
                return .cbranch(cond: c, taken: target, resume: i)
            case .branchind:
                // A jump to what a user op computed (AArch64 brk, x86 int/ud2 helpers) is a trap.
                if op.ins[0] == userOpOutput { return .unsupported("trap: \(insn.text)") }
                return .branch(get(op.ins[0]))
            case .call:
                let t = op.ins[0]
                if t.kind == .constant {
                    // Relative p-code call: treated like a branch inside the instruction.
                    i = i - 1 + Int(t.offset)
                    continue
                }
                return .call(target: Expr.const_(t.offset, 64), indirect: false, resume: i)
            case .callind: return .call(target: get(op.ins[0]), indirect: true, resume: i)
            case .return: return .ret(get(op.ins[0]))
            case .load:
                guard let o = op.out else { continue }
                if o.size > maxBytes { writeWide(o, loadWide(get(op.ins[1]), o.size, space: op.space, &m), &m, &u); continue }
                set(o, m.load(get(op.ins[1]), o.size, space: op.space))
            case .store:
                if op.ins[2].size > maxBytes { storeWide(get(op.ins[1]), readWide(op.ins[2], &m, &u), space: op.space, &m); continue }
                let v = get(op.ins[2])
                m.store(get(op.ins[1]), v, space: op.space)
            case .callother:
                let name = userOpName(op.ins.first?.offset ?? 0) ?? "callother"
                switch m.userOp(name, op.ins.dropFirst().map(get), outputBytes: op.out?.size ?? 0) {
                case .halt(let why): return .halt(why)
                case .value(let v):
                    if let o = op.out { userOpOutput = o; set(o, v ?? m.fresh(name, 8 * min(o.size, maxBytes))) }
                    continue
                case .unhandled: break
                }
                guard let o = op.out else { continue }
                userOpOutput = o
                if op.ins.count > 1, op.ins[1].size == o.size, o.size <= maxBytes { set(o, get(op.ins[1])) }
                else if op.ins.count > 1, op.ins[1].size == o.size { writeWide(o, readWide(op.ins[1], &m, &u), &m, &u) }
                else { set(o, m.fresh(name, 8 * min(o.size, maxBytes))) }
            default:
                guard let o = op.out else { continue }
                if o.size > maxBytes || op.ins.contains(where: { $0.size > maxBytes }) {
                    if let r = computeWide(op, o, &m, &u) { writeWide(o, r, &m, &u); continue }
                    writeWide(o, freshWide(op.code.description.lowercased(), o.size, &m), &m, &u)
                    continue
                }
                if let e = compute(op, o, get) ?? FloatOps.compute(op, o, get) { set(o, e) } else { set(o, m.fresh(op.code.description.lowercased(), 8 * o.size)) }
            }
        }
        return .done
    }

    static func compute(_ op: LOp, _ o: LVar, _ get: (LVar) -> Expr) -> Expr? {
        let w = 8 * o.size
        func a() -> Expr { get(op.ins[0]) }
        func b() -> Expr { get(op.ins[1]) }
        func fit(_ e: Expr) -> Expr { e.width == w ? e : (e.width < w ? Expr.zext(e, w) : Expr.extract(e, 0, w)) }
        func bool(_ e: Expr) -> Expr { Expr.zext(e, w) }
        func sameWidth(_ x: Expr, _ y: Expr) -> (Expr, Expr) {
            if x.width == y.width { return (x, y) }
            return x.width > y.width ? (x, Expr.zext(y, x.width)) : (Expr.zext(x, y.width), y)
        }
        switch op.code {
        case .copy, .cast: return fit(a())
        case .intEqual: let (x, y) = sameWidth(a(), b()); return bool(Expr.eq(x, y))
        case .intNotEqual: let (x, y) = sameWidth(a(), b()); return bool(Expr.ne(x, y))
        case .intLess: let (x, y) = sameWidth(a(), b()); return bool(Expr.ult(x, y))
        case .intLessEqual: let (x, y) = sameWidth(a(), b()); return bool(Expr.ule(x, y))
        case .intSLess: let (x, y) = sameWidth(a(), b()); return bool(Expr.slt(x, y))
        case .intSLessEqual: let (x, y) = sameWidth(a(), b()); return bool(Expr.sle(x, y))
        case .intZext: return Expr.zext(a(), w)
        case .intSext: return Expr.sext(a(), w)
        case .intAdd, .ptrsub: return fit(Expr.add(a(), fit(b())))
        case .intSub: return fit(Expr.sub(a(), fit(b())))
        case .ptradd: return fit(Expr.add(a(), Expr.mul(fit(b()), fit(get(op.ins[2])))))
        case .intCarry:
            let x = a(), y = b()
            return bool(Expr.ult(Expr.add(x, y), x))
        case .intSCarry:
            let x = a(), y = b(), r = Expr.add(x, y)
            let t = Expr.and(Expr.xor(x, r), Expr.xor(y, r))
            return bool(Expr.extract(t, x.width - 1, 1))
        case .intSBorrow:
            let x = a(), y = b(), r = Expr.sub(x, y)
            let t = Expr.and(Expr.xor(x, y), Expr.xor(x, r))
            return bool(Expr.extract(t, x.width - 1, 1))
        case .int2Comp: return Expr.neg(a())
        case .intNegate: return Expr.not(a())
        case .intXor: return Expr.xor(a(), fit(b()))
        case .intAnd: return Expr.and(a(), fit(b()))
        case .intOr: return Expr.or(a(), fit(b()))
        case .intLeft: return Expr.shl(a(), b())
        case .intRight: return Expr.lshr(a(), b())
        case .intSRight: return Expr.ashr(a(), b())
        case .intMult: return Expr.mul(a(), fit(b()))
        case .intDiv: return Expr.udiv(a(), fit(b()))
        case .intRem: return Expr.urem(a(), fit(b()))
        case .intSDiv: return Expr.sdiv(a(), fit(b()))
        case .intSRem: return Expr.srem(a(), fit(b()))
        case .boolNegate: return Expr.xor(Expr.and(a(), Expr.const_(1, w)), Expr.const_(1, w))
        case .boolXor: return Expr.and(Expr.xor(a(), b()), Expr.const_(1, w))
        case .boolAnd: return Expr.and(Expr.and(a(), b()), Expr.const_(1, w))
        case .boolOr: return Expr.and(Expr.or(a(), b()), Expr.const_(1, w))
        case .piece: return fit(Expr.concat(a(), b()))
        case .subpiece:
            let x = a()
            let lo = 8 * Int(op.ins[1].offset)
            if lo >= x.width { return Expr.const_(0, w) }
            let n = min(w, x.width - lo)
            return fit(Expr.extract(x, lo, n))
        case .popcount:
            let x = a()
            var s = Expr.const_(0, w)
            for k in 0..<x.width { s = Expr.add(s, Expr.zext(Expr.extract(x, k, 1), w)) }
            return s
        case .lzcount:
            let x = a()
            var r = Expr.const_(UInt64(x.width), w)
            for k in 0..<x.width { r = Expr.ite(Expr.extract(x, k, 1), Expr.const_(UInt64(x.width - 1 - k), w), r) }
            return r
        case .select: return Expr.ite(Expr.truth(a()), fit(b()), fit(get(op.ins[2])))
        case .insert:
            // INSERT(x, v, pos, size): x with bits pos..<pos+size replaced by v.
            guard op.ins.count >= 4 else { return nil }
            let x = fit(a()), pos = Int(op.ins[2].offset), n = Int(op.ins[3].offset)
            guard n > 0, pos + n <= w else { return nil }
            let v = Expr.zext(Expr.extract(Expr.zext(b(), max(b().width, n)), 0, n), n)
            var r = v
            if pos > 0 { r = Expr.concat(r, Expr.extract(x, 0, pos)) }
            if pos + n < w { r = Expr.concat(Expr.extract(x, pos + n, w - pos - n), r) }
            return r
        case .zpull, .spull:
            // ZPULL/SPULL(x, pos, size): bits pos..<pos+size, zero- or sign-extended.
            guard op.ins.count >= 3 else { return nil }
            let x = a(), pos = Int(op.ins[1].offset), n = Int(op.ins[2].offset)
            guard n > 0, pos + n <= x.width, n <= w else { return nil }
            let f = Expr.extract(x, pos, n)
            return op.code == .zpull ? Expr.zext(f, w) : Expr.sext(f, w)
        default:
            // Float ops go to FloatOps; anything else is a fresh value.
            return nil
        }
    }

    static func read<M: PcodeMachine>(_ v: LVar, _ m: inout M, _ u: inout ByteStore) -> Expr {
        let size = min(v.size, maxBytes)
        guard size > 0 else { return Expr.const_(0, 8) }
        switch v.kind {
        case .constant: return Expr.const_(v.offset, 8 * min(size, 8))
        case .register: return m.readRegister(v.offset, size)
        case .unique: return u.read(v.offset, size) { s, a in let f = Expr.const_(0, 8); s.bytes[a] = f; return f }
        case .ram: return m.load(Expr.const_(v.offset, 64), size, space: .ram)
        case .other: return m.fresh("space", 8 * size)
        }
    }

    static func write<M: PcodeMachine>(_ v: LVar, _ e: Expr, _ m: inout M, _ u: inout ByteStore) {
        let size = min(v.size, maxBytes)
        let val = e.width == 8 * size ? e : (e.width < 8 * size ? Expr.zext(e, 8 * size) : Expr.extract(e, 0, 8 * size))
        switch v.kind {
        case .register: m.writeRegister(v.offset, val)
        case .unique: u.write(v.offset, val)
        case .ram: m.store(Expr.const_(v.offset, 64), val, space: .ram)
        case .constant, .other: break
        }
    }

}
