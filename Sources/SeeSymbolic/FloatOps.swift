public import SeeSleigh

/// Bit-precise IEEE 754 semantics for p-code float ops on half, single and double precision,
/// built from bit-vector expressions (so the bit-blaster solves them like integer ops).
/// Rounding is round-to-nearest-even. A NaN operand is returned quieted (the first NaN wins);
/// an invalid operation (∞−∞, 0×∞, 0/0, √−x) gives the positive default NaN. TRUNC saturates and
/// maps NaN to 0, as the emulator does. Other float widths (x87, quad) are not modelled.
public enum FloatOps {
    public struct Format: Sendable, Equatable {
        public let e: Int
        public let m: Int
        public var w: Int { e + m + 1 }
        public var bias: Int { (1 << (e - 1)) - 1 }
        public static let half = Format(e: 5, m: 10)
        public static let single = Format(e: 8, m: 23)
        public static let double = Format(e: 11, m: 52)

        public static func bytes(_ n: Int) -> Format? {
            switch n { case 2: .half; case 4: .single; case 8: .double; default: nil }
        }
    }

    static let ew = 32      // width of exponent arithmetic (signed)

    @inline(__always) static func c(_ v: some BinaryInteger, _ w: Int) -> Expr { Expr.const_(UInt128(truncatingIfNeeded: Int128(v)), w) }

    struct Parts {
        let x: Expr
        let sign: Expr          // width 1
        let isNaN: Expr, isInf: Expr, isZero: Expr
        /// Significand with the hidden bit, m+1 bits (m fraction bits).
        let sig: Expr
        /// Biased exponent with subnormals at 1 (32-bit signed).
        let ex: Expr
        let mag: Expr           // all bits but the sign
    }

    static func unpack(_ x: Expr, _ f: Format) -> Parts {
        let expF = Expr.extract(x, f.m, f.e), frac = Expr.extract(x, 0, f.m)
        let expZero = Expr.eq(expF, c(0, f.e)), expMax = Expr.eq(expF, Expr.const_(Expr.mask(f.e), f.e))
        let fracZero = Expr.eq(frac, c(0, f.m))
        return Parts(x: x, sign: Expr.extract(x, f.w - 1, 1),
                     isNaN: Expr.and(expMax, Expr.not(fracZero)), isInf: Expr.and(expMax, fracZero), isZero: Expr.and(expZero, fracZero),
                     sig: Expr.concat(Expr.not(expZero), frac),
                     ex: Expr.ite(expZero, c(1, ew), Expr.zext(expF, ew)),
                     mag: Expr.extract(x, 0, f.w - 1))
    }

    static func zero(_ sign: Expr, _ f: Format) -> Expr { Expr.concat(sign, c(0, f.w - 1)) }
    static func inf(_ sign: Expr, _ f: Format) -> Expr { Expr.concat(sign, Expr.const_(Expr.mask(f.e) << UInt128(f.m), f.w - 1)) }
    static func defaultNaN(_ f: Format) -> Expr { Expr.const_((Expr.mask(f.e) << UInt128(f.m)) | (UInt128(1) << UInt128(f.m - 1)), f.w) }
    static func quiet(_ x: Expr, _ f: Format) -> Expr { Expr.or(x, Expr.const_(UInt128(1) << UInt128(f.m - 1), f.w)) }
    static func one(_ sign: Expr, _ f: Format) -> Expr { Expr.concat(sign, Expr.const_(UInt128(f.bias) << UInt128(f.m), f.w - 1)) }

    /// NaN result of a binary op: the first NaN operand quieted, else the default NaN.
    static func nanOf(_ a: Parts, _ b: Parts?, _ f: Format) -> Expr {
        var r = defaultNaN(f)
        if let b { r = Expr.ite(b.isNaN, quiet(b.x, f), r) }
        return Expr.ite(a.isNaN, quiet(a.x, f), r)
    }

    /// Leading zeros of `x` (32-bit).
    static func lzcount(_ x: Expr) -> Expr {
        var r = c(x.width, ew)
        for k in 0..<x.width { r = Expr.ite(Expr.extract(x, k, 1), c(x.width - 1 - k, ew), r) }
        return r
    }

    static func ones(_ w: Int) -> Expr { Expr.const_(Expr.mask(w), w) }

    /// Significand shifted so its top bit is set (subnormals included) and the matching exponent.
    static func normalized(_ p: Parts) -> (sig: Expr, ex: Expr) {
        let w = p.sig.width
        let lz = lzcount(p.sig)
        let amount = w >= ew ? Expr.zext(lz, w) : Expr.extract(lz, 0, w)
        return (Expr.shl(p.sig, amount), Expr.sub(p.ex, lz))
    }

    /// `x >> s` with every shifted-out one bit OR-ed into bit 0 (sticky).
    static func shiftRightSticky(_ x: Expr, _ s: Expr) -> Expr {
        let shifted = Expr.lshr(x, s)
        let lost = Expr.and(x, Expr.not(Expr.shl(ones(x.width), s)))
        return Expr.or(shifted, Expr.zext(Expr.ne(lost, c(0, x.width)), x.width))
    }

    /// Normalise, round to nearest even and encode. The value is
    /// `sig / 2^(W-1) × 2^(E - bias)` with `E` a 32-bit signed biased exponent.
    static func roundPack(_ sign: Expr, _ E: Expr, _ sig0: Expr, _ f: Format) -> Expr {
        var sig = sig0
        if sig.width < f.m + 3 { sig = Expr.concat(sig, c(0, f.m + 3 - sig.width)) }
        let W = sig.width
        let isZeroSig = Expr.eq(sig, c(0, W))
        let lz = lzcount(sig)
        let norm = Expr.shl(sig, lz)
        let e1 = Expr.sub(E, lz)
        let tiny = Expr.slt(e1, c(1, ew))
        let den = shiftRightSticky(norm, Expr.sub(c(1, ew), e1))
        let sig2 = Expr.ite(tiny, den, norm)
        let keep = Expr.extract(sig2, W - 1 - f.m, f.m + 1)
        let guardBit = Expr.extract(sig2, W - 2 - f.m, 1)
        let rest = W - 2 - f.m > 0 ? Expr.ne(Expr.extract(sig2, 0, W - 2 - f.m), c(0, W - 2 - f.m)) : Expr.falseExpr
        let roundUp = Expr.and(guardBit, Expr.or(rest, Expr.extract(keep, 0, 1)))
        let emax = (1 << f.e) - 2
        let ovf1 = Expr.and(Expr.not(tiny), Expr.slt(c(emax, ew), e1))
        let pw = f.w + 1
        let base = Expr.ite(tiny, c(0, ew), Expr.sub(e1, c(1, ew)))
        let baseP = Expr.zext(Expr.extract(base, 0, f.e), pw)
        let packed = Expr.add(Expr.add(Expr.shl(baseP, c(f.m, pw)), Expr.zext(keep, pw)), Expr.zext(roundUp, pw))
        let ovf2 = Expr.ule(Expr.const_(Expr.mask(f.e) << UInt128(f.m), pw), packed)
        let mag = Expr.extract(packed, 0, f.w - 1)
        return Expr.ite(isZeroSig, zero(sign, f), Expr.ite(Expr.or(ovf1, ovf2), inf(sign, f), Expr.concat(sign, mag)))
    }

    // MARK: Arithmetic

    public static func add(_ a0: Expr, _ b0: Expr, _ f: Format, subtract: Bool = false) -> Expr {
        let b1 = subtract ? Expr.xor(b0, Expr.const_(UInt128(1) << UInt128(f.w - 1), f.w)) : b0
        let pa = unpack(a0, f), pb = unpack(b1, f)
        let swap = Expr.ult(pa.mag, pb.mag)
        let X = unpack(Expr.ite(swap, b1, a0), f), Y = unpack(Expr.ite(swap, a0, b1), f)
        let sw = f.m + 4
        let sx = Expr.concat(X.sig, c(0, 3)), sy = Expr.concat(Y.sig, c(0, 3))
        let ys = shiftRightSticky(sy, Expr.sub(X.ex, Y.ex))
        let effSub = Expr.xor(X.sign, Y.sign)
        let S = Expr.ite(effSub, Expr.sub(Expr.zext(sx, sw + 1), Expr.zext(ys, sw + 1)), Expr.add(Expr.zext(sx, sw + 1), Expr.zext(ys, sw + 1)))
        let r = roundPack(X.sign, Expr.add(X.ex, c(1, ew)), S, f)
        let invalid = Expr.and(Expr.and(X.isInf, Y.isInf), effSub)
        let zeroSign = Expr.and(X.sign, Expr.not(effSub))
        return Expr.ite(Expr.or(Expr.or(pa.isNaN, pb.isNaN), invalid), nanOf(unpack(a0, f), unpack(b0, f), f),
                        Expr.ite(X.isInf, X.x, Expr.ite(Expr.eq(S, c(0, sw + 1)), zero(zeroSign, f), r)))
    }

    public static func mul(_ a: Expr, _ b: Expr, _ f: Format) -> Expr {
        let pa = unpack(a, f), pb = unpack(b, f)
        let s = Expr.xor(pa.sign, pb.sign)
        let pw = 2 * f.m + 2
        let P = Expr.mul(Expr.zext(pa.sig, pw), Expr.zext(pb.sig, pw))
        let E = Expr.add(Expr.sub(Expr.add(pa.ex, pb.ex), c(f.bias, ew)), c(1, ew))
        let invalid = Expr.or(Expr.and(pa.isInf, pb.isZero), Expr.and(pa.isZero, pb.isInf))
        return Expr.ite(Expr.or(Expr.or(pa.isNaN, pb.isNaN), invalid), nanOf(pa, pb, f),
                        Expr.ite(Expr.or(pa.isInf, pb.isInf), inf(s, f),
                                 Expr.ite(Expr.or(pa.isZero, pb.isZero), zero(s, f), roundPack(s, E, P, f))))
    }

    public static func div(_ a: Expr, _ b: Expr, _ f: Format) -> Expr {
        let pa = unpack(a, f), pb = unpack(b, f)
        let s = Expr.xor(pa.sign, pb.sign)
        let qw = 2 * f.m + 4
        // Normalised operands keep m+2 quotient bits when either is subnormal.
        let na = normalized(pa), nb = normalized(pb)
        let N = Expr.shl(Expr.zext(na.sig, qw), c(f.m + 3, qw))
        let D = Expr.zext(nb.sig, qw)
        let Q = Expr.or(Expr.udiv(N, D), Expr.zext(Expr.ne(Expr.urem(N, D), c(0, qw)), qw))
        let E = Expr.add(Expr.sub(na.ex, nb.ex), c(f.bias + f.m, ew))
        let invalid = Expr.or(Expr.and(pa.isInf, pb.isInf), Expr.and(pa.isZero, pb.isZero))
        return Expr.ite(Expr.or(Expr.or(pa.isNaN, pb.isNaN), invalid), nanOf(pa, pb, f),
                        Expr.ite(Expr.or(pa.isInf, pb.isZero), inf(s, f),
                                 Expr.ite(Expr.or(pa.isZero, pb.isInf), zero(s, f), roundPack(s, E, Q, f))))
    }

    public static func sqrt(_ a: Expr, _ f: Format) -> Expr {
        let pa = unpack(a, f)
        let na = normalized(pa)
        let k = Expr.sub(na.ex, c(f.bias, ew))
        let odd = Expr.extract(k, 0, 1)
        let nw = 2 * f.m + 8
        let base = Expr.shl(Expr.zext(na.sig, nw), c(f.m + 6, nw))
        let N = Expr.ite(odd, Expr.shl(base, c(1, nw)), base)
        // Digit-by-digit integer square root (shift and subtract only).
        var rem = N, res = c(0, nw)
        var bit = UInt128(1) << UInt128(nw - 2)
        while bit != 0 {
            let t = Expr.add(res, Expr.const_(bit, nw))
            let ge = Expr.ule(t, rem)
            rem = Expr.ite(ge, Expr.sub(rem, t), rem)
            res = Expr.ite(ge, Expr.add(Expr.lshr(res, c(1, nw)), Expr.const_(bit, nw)), Expr.lshr(res, c(1, nw)))
            bit >>= 2
        }
        let rw = f.m + 5
        let R = Expr.or(Expr.extract(res, 0, rw), Expr.zext(Expr.ne(rem, c(0, nw)), rw))
        let kh = Expr.ashr(Expr.sub(k, Expr.zext(odd, ew)), c(1, ew))
        let E = Expr.add(kh, c(1 + f.bias, ew))
        let invalid = Expr.and(pa.sign, Expr.not(pa.isZero))
        return Expr.ite(Expr.or(pa.isNaN, invalid), nanOf(pa, nil, f),
                        Expr.ite(Expr.or(pa.isZero, pa.isInf), a, roundPack(pa.sign, E, R, f)))
    }

    // MARK: Conversions

    /// Signed integer to float.
    public static func int2float(_ x: Expr, _ f: Format) -> Expr {
        let s = Expr.slt(x, c(0, x.width))
        let mag = Expr.ite(s, Expr.neg(x), x)
        return roundPack(s, c(f.bias + x.width - 1, ew), mag, f)
    }

    public static func float2float(_ x: Expr, from: Format, to: Format) -> Expr {
        let p = unpack(x, from)
        // NaN: quieted, keeping the top payload bits.
        let frac = Expr.extract(p.x, 0, from.m)
        let payload = to.m <= from.m ? Expr.extract(frac, from.m - to.m, to.m) : Expr.concat(frac, c(0, to.m - from.m))
        let nan = quiet(Expr.concat(Expr.concat(p.sign, ones(to.e)), payload), to)
        let E = Expr.add(p.ex, c(to.bias - from.bias, ew))
        return Expr.ite(p.isNaN, nan,
                        Expr.ite(p.isInf, inf(p.sign, to), Expr.ite(p.isZero, zero(p.sign, to), roundPack(p.sign, E, p.sig, to))))
    }

    /// Float to signed integer of `width` bits, toward zero; saturating, NaN → 0.
    public static func trunc(_ x: Expr, _ f: Format, width: Int) -> Expr {
        let p = unpack(x, f)
        let tw = max(width, f.m + 1) + 2
        let k = Expr.sub(p.ex, c(f.bias, ew))            // unbiased exponent
        let sig = Expr.zext(p.sig, tw)
        let right = Expr.lshr(sig, Expr.sub(c(f.m, ew), k))
        let left = Expr.shl(sig, Expr.sub(k, c(f.m, ew)))
        let mag = Expr.ite(Expr.slt(k, c(0, ew)), c(0, tw), Expr.ite(Expr.sle(k, c(f.m, ew)), right, left))
        let big = Expr.sle(c(width - 1, ew), k)          // |x| ≥ 2^(width-1)
        let maxI = Expr.const_(Expr.mask(width - 1), width), minI = Expr.const_(UInt128(1) << UInt128(width - 1), width)
        let v = Expr.extract(mag, 0, width)
        let r = Expr.ite(p.sign, Expr.neg(v), v)
        // -2^(width-1) exactly fits; anything at or past it saturates to the minimum.
        return Expr.ite(p.isNaN, c(0, width), Expr.ite(big, Expr.ite(p.sign, minI, maxI), r))
    }

    public enum Rounding { case trunc, floor, ceil, round }

    /// Round to an integral float value (FLOOR, CEIL, ROUND = half away from zero).
    public static func roundIntegral(_ x: Expr, _ f: Format, _ mode: Rounding) -> Expr {
        let p = unpack(x, f)
        let w = f.w
        let expF = Expr.zext(Expr.extract(x, f.m, f.e), w)
        let integral = Expr.ule(c(f.bias + f.m, w), expF)          // no fraction bits (or NaN/∞)
        let small = Expr.ult(expF, c(f.bias, w))                   // |x| < 1
        let nonzero = Expr.not(p.isZero)
        let smallResult: Expr
        switch mode {
        case .trunc: smallResult = zero(p.sign, f)
        case .floor: smallResult = Expr.ite(Expr.and(p.sign, nonzero), one(Expr.trueExpr, f), zero(p.sign, f))
        case .ceil: smallResult = Expr.ite(Expr.and(Expr.not(p.sign), nonzero), one(Expr.falseExpr, f), zero(p.sign, f))
        case .round: smallResult = Expr.ite(Expr.ule(c(f.bias - 1, w), expF), one(p.sign, f), zero(p.sign, f))
        }
        let n = Expr.sub(c(f.bias + f.m, w), expF)                 // fraction bits, 1…m
        let mask = Expr.not(Expr.shl(ones(w), n))
        let fracBits = Expr.and(x, mask)
        let t = Expr.and(x, Expr.not(mask))
        let ulp = Expr.shl(c(1, w), n)
        let mid: Expr
        switch mode {
        case .trunc: mid = t
        case .floor: mid = Expr.ite(Expr.and(p.sign, Expr.ne(fracBits, c(0, w))), Expr.add(t, ulp), t)
        case .ceil: mid = Expr.ite(Expr.and(Expr.not(p.sign), Expr.ne(fracBits, c(0, w))), Expr.add(t, ulp), t)
        case .round: mid = Expr.and(Expr.add(x, Expr.lshr(ulp, c(1, w))), Expr.not(mask))
        }
        return Expr.ite(p.isNaN, quiet(x, f), Expr.ite(integral, x, Expr.ite(small, smallResult, mid)))
    }

    // MARK: Comparisons (width 1)

    public static func equal(_ a: Expr, _ b: Expr, _ f: Format) -> Expr {
        let pa = unpack(a, f), pb = unpack(b, f)
        let nan = Expr.or(pa.isNaN, pb.isNaN)
        return Expr.and(Expr.not(nan), Expr.or(Expr.eq(a, b), Expr.and(pa.isZero, pb.isZero)))
    }

    public static func less(_ a: Expr, _ b: Expr, _ f: Format) -> Expr {
        let pa = unpack(a, f), pb = unpack(b, f)
        let nan = Expr.or(pa.isNaN, pb.isNaN)
        let bothZero = Expr.and(pa.isZero, pb.isZero)
        let core = Expr.ite(Expr.xor(pa.sign, pb.sign), Expr.and(pa.sign, Expr.not(bothZero)),
                            Expr.ite(pa.sign, Expr.ult(pb.mag, pa.mag), Expr.ult(pa.mag, pb.mag)))
        return Expr.and(Expr.not(nan), core)
    }

    public static func isNaN(_ a: Expr, _ f: Format) -> Expr { unpack(a, f).isNaN }

    // MARK: p-code

    static func compute(_ op: LOp, _ o: LVar, _ get: (LVar) -> Expr) -> Expr? {
        let w = 8 * o.size
        guard let first = op.ins.first else { return nil }
        func bool(_ e: Expr) -> Expr { Expr.zext(e, w) }
        if op.code == .floatInt2Float {
            guard let f = Format.bytes(o.size) else { return nil }
            return int2float(get(first), f)
        }
        guard let f = Format.bytes(first.size) else { return nil }
        let a = get(first)
        guard a.width == f.w else { return nil }
        func b() -> Expr? { op.ins.count > 1 && op.ins[1].size == first.size ? get(op.ins[1]) : nil }
        func same(_ e: Expr) -> Expr? { o.size == first.size ? e : nil }
        switch op.code {
        case .floatEqual: return b().map { bool(equal(a, $0, f)) }
        case .floatNotEqual: return b().map { bool(Expr.not(equal(a, $0, f))) }
        case .floatLess: return b().map { bool(less(a, $0, f)) }
        case .floatLessEqual: return b().map { bool(Expr.or(less(a, $0, f), equal(a, $0, f))) }
        case .floatNan: return bool(isNaN(a, f))
        case .floatAdd: return b().flatMap { same(add(a, $0, f)) }
        case .floatSub: return b().flatMap { same(add(a, $0, f, subtract: true)) }
        case .floatMult: return b().flatMap { same(mul(a, $0, f)) }
        case .floatDiv: return b().flatMap { same(div(a, $0, f)) }
        case .floatNeg: return same(Expr.xor(a, Expr.const_(UInt128(1) << UInt128(f.w - 1), f.w)))
        case .floatAbs: return same(Expr.and(a, Expr.const_(Expr.mask(f.w - 1), f.w)))
        case .floatSqrt: return same(sqrt(a, f))
        case .floatCeil: return same(roundIntegral(a, f, .ceil))
        case .floatFloor: return same(roundIntegral(a, f, .floor))
        case .floatRound: return same(roundIntegral(a, f, .round))
        case .floatFloat2Float:
            guard let to = Format.bytes(o.size) else { return nil }
            return to == f ? a : float2float(a, from: f, to: to)
        case .floatTrunc: return w <= 128 ? trunc(a, f, width: w) : nil
        default: return nil
        }
    }
}
