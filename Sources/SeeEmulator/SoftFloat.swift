/// A binary floating-point format: exponent width, stored fraction width and whether the
/// integer bit is stored (x87 extended) or hidden (IEEE).
struct FloatFormat: Sendable, Equatable {
    let expBits: Int
    let fracBits: Int
    let explicitInt: Bool

    /// Significand bits, integer bit included.
    var precision: Int { fracBits + 1 }
    var bias: Int { (1 << (expBits - 1)) - 1 }
    var maxExpField: UInt128 { (UInt128(1) << UInt128(expBits)) - 1 }
    /// Bits below the exponent field (fraction plus a stored integer bit).
    var mantBits: Int { fracBits + (explicitInt ? 1 : 0) }

    static let half = FloatFormat(expBits: 5, fracBits: 10, explicitInt: false)
    static let single = FloatFormat(expBits: 8, fracBits: 23, explicitInt: false)
    static let double = FloatFormat(expBits: 11, fracBits: 52, explicitInt: false)
    /// x87 80-bit extended: 64-bit significand with an explicit integer bit.
    static let x87 = FloatFormat(expBits: 15, fracBits: 63, explicitInt: true)
    /// IEEE binary128.
    static let quad = FloatFormat(expBits: 15, fracBits: 112, explicitInt: false)

    /// The format of an `n`-byte p-code float (10 and 12: x87 extended, with padding).
    static func bytes(_ n: Int) -> FloatFormat? {
        switch n {
        case 2: .half
        case 4: .single
        case 8: .double
        case 10, 12: .x87
        case 16: .quad
        default: nil
        }
    }
}

/// An unpacked binary float with a 128-bit significand: exact for every format above, so an
/// operation computes its result here and rounds once (to nearest, ties to even) into the
/// output format. `sticky` records non-zero bits below `sig` (an inexact intermediate).
struct SoftFloat: Sendable, Equatable {
    enum Kind: Sendable { case zero, normal, infinity, nan }
    var kind: Kind
    var sign: Bool
    /// value = sig × 2^(exp − 127), with bit 127 of `sig` set (normal values).
    var exp: Int = 0
    var sig: UInt128 = 0
    var sticky = false

    static func zero(_ sign: Bool) -> SoftFloat { SoftFloat(kind: .zero, sign: sign) }
    static func infinity(_ sign: Bool) -> SoftFloat { SoftFloat(kind: .infinity, sign: sign) }
    static let nan = SoftFloat(kind: .nan, sign: false)

    var isNaN: Bool { kind == .nan }

    // MARK: Packing

    init(kind: Kind, sign: Bool, exp: Int = 0, sig: UInt128 = 0, sticky: Bool = false) {
        self.kind = kind
        self.sign = sign
        self.exp = exp
        self.sig = sig
        self.sticky = sticky
    }

    /// A normal value from an unnormalised significand: value = m × 2^e.
    static func normalized(sign: Bool, m: UInt128, e: Int, sticky: Bool = false) -> SoftFloat {
        if m == 0 { return sticky ? SoftFloat(kind: .normal, sign: sign, exp: e - 128, sig: UInt128(1) << 127, sticky: false) : .zero(sign) }
        let lz = m.leadingZeroBitCount
        return SoftFloat(kind: .normal, sign: sign, exp: e + 127 - lz, sig: m << UInt128(lz), sticky: sticky)
    }

    init(bits: UInt128, format f: FloatFormat) {
        let sign = (bits >> UInt128(f.mantBits + f.expBits)) & 1 == 1
        let e = (bits >> UInt128(f.mantBits)) & f.maxExpField
        let frac = bits & ((UInt128(1) << UInt128(f.fracBits)) - 1)
        if e == f.maxExpField {
            self = frac == 0 ? .infinity(sign) : .nan
            return
        }
        let intBit: UInt128 = f.explicitInt ? (bits >> UInt128(f.fracBits)) & 1 : (e == 0 ? 0 : 1)
        let m = (intBit << UInt128(f.fracBits)) | frac
        if m == 0 { self = .zero(sign); return }
        let unbiased = (e == 0 ? 1 : Int(e)) - f.bias
        self = .normalized(sign: sign, m: m, e: unbiased - f.fracBits)
    }

    init(_ d: Double) { self.init(bits: UInt128(d.bitPattern), format: .double) }

    /// Exact (an integer has at most 128 significant bits).
    init(_ x: Int128) {
        self = .normalized(sign: x < 0, m: x.magnitude, e: 0)
    }

    /// Round to `f` (nearest, ties to even) and pack.
    func bits(_ f: FloatFormat) -> UInt128 {
        let signBit: UInt128 = sign ? UInt128(1) << UInt128(f.mantBits + f.expBits) : 0
        let expShift = UInt128(f.mantBits)
        switch kind {
        case .zero: return signBit
        case .infinity:
            return signBit | (f.maxExpField << expShift) | (f.explicitInt ? UInt128(1) << UInt128(f.fracBits) : 0)
        case .nan:
            // Default quiet NaN (x87: the "real indefinite" pattern has the sign set).
            let q = UInt128(1) << UInt128(f.fracBits - 1)
            return (f.explicitInt ? UInt128(1) << UInt128(f.mantBits + f.expBits) | (UInt128(1) << UInt128(f.fracBits)) : 0)
                | (f.maxExpField << expShift) | q
        case .normal: break
        }
        let p = f.precision
        var be = exp + f.bias                      // biased exponent of the leading bit
        var shift = 128 - p
        if be < 1 { shift += 1 - be; be = 0 }      // subnormal: fewer significand bits
        var q = Self.roundShift(sig, sticky, by: shift)
        if be == 0 {
            // Subnormal (or rounded up into the smallest normal).
            if q >> UInt128(p - 1) != 0 { be = 1 }
        } else if q >> UInt128(p) != 0 {
            q >>= 1                                 // rounding carried into a new bit
            be += 1
        }
        if UInt128(be) >= f.maxExpField || be > Int(f.maxExpField) { return SoftFloat.infinity(sign).bits(f) }
        let mant = f.explicitInt ? q : q & ((UInt128(1) << UInt128(f.fracBits)) - 1)
        return signBit | (UInt128(be) << expShift) | mant
    }

    /// `v >> by`, rounded to nearest even using the shifted-out bits and `sticky`.
    static func roundShift(_ v: UInt128, _ sticky: Bool, by s: Int) -> UInt128 {
        if s <= 0 { return v << UInt128(-s) }
        let q: UInt128, guardBit: Bool, rest: Bool
        if s > 128 { q = 0; guardBit = false; rest = v != 0 || sticky }
        else if s == 128 { q = 0; guardBit = v >> 127 == 1; rest = (v << 1) != 0 || sticky }
        else {
            q = v >> UInt128(s)
            guardBit = (v >> UInt128(s - 1)) & 1 == 1
            rest = (s > 1 && v & ((UInt128(1) << UInt128(s - 1)) - 1) != 0) || sticky
        }
        return guardBit && (rest || q & 1 == 1) ? q + 1 : q
    }

    var double: Double { Double(bitPattern: UInt64(truncatingIfNeeded: bits(.double))) }

    // MARK: Arithmetic

    var negated: SoftFloat { var r = self; if kind != .nan { r.sign.toggle() }; return r }
    var magnitude: SoftFloat { var r = self; r.sign = false; return r }

    static func + (a: SoftFloat, b: SoftFloat) -> SoftFloat {
        switch (a.kind, b.kind) {
        case (.nan, _), (_, .nan): return .nan
        case (.infinity, .infinity): return a.sign == b.sign ? a : .nan
        case (.infinity, _): return a
        case (_, .infinity): return b
        case (.zero, .zero): return .zero(a.sign && b.sign)
        case (.zero, _): return b
        case (_, .zero): return a
        default: break
        }
        // x has the larger magnitude.
        var x = a, y = b
        if y.exp > x.exp || (y.exp == x.exp && y.sig > x.sig) { swap(&x, &y) }
        let d = x.exp - y.exp
        // One bit of headroom for the carry.
        let xs = x.sig >> 1
        let xLost = x.sig & 1 != 0 || x.sticky
        var ys: UInt128 = 0
        var yLost = y.sticky
        if d + 1 >= 128 { yLost = yLost || y.sig != 0 }
        else {
            ys = y.sig >> UInt128(d + 1)
            yLost = yLost || y.sig & ((UInt128(1) << UInt128(d + 1)) - 1) != 0
        }
        if x.sign == y.sign {
            return .normalized(sign: x.sign, m: xs + ys, e: x.exp + 1 - 127, sticky: xLost || yLost)
        }
        var m = xs - ys
        var sticky = xLost
        if yLost && !xLost { m -= 1; sticky = true }   // the lost bits of y lower the result
        if m == 0 && !sticky { return .zero(false) }
        return .normalized(sign: x.sign, m: m, e: x.exp + 1 - 127, sticky: sticky)
    }

    static func - (a: SoftFloat, b: SoftFloat) -> SoftFloat { a + b.negated }

    static func * (a: SoftFloat, b: SoftFloat) -> SoftFloat {
        let sign = a.sign != b.sign
        switch (a.kind, b.kind) {
        case (.nan, _), (_, .nan): return .nan
        case (.infinity, .zero), (.zero, .infinity): return .nan
        case (.infinity, _), (_, .infinity): return .infinity(sign)
        case (.zero, _), (_, .zero): return .zero(sign)
        default: break
        }
        let (hi, lo) = a.sig.multipliedFullWidth(by: b.sig)
        let st = a.sticky || b.sticky
        if hi >> 127 == 1 { return SoftFloat(kind: .normal, sign: sign, exp: a.exp + b.exp + 1, sig: hi, sticky: lo != 0 || st) }
        return SoftFloat(kind: .normal, sign: sign, exp: a.exp + b.exp, sig: (hi << 1) | (lo >> 127), sticky: (lo << 1) != 0 || st)
    }

    static func / (a: SoftFloat, b: SoftFloat) -> SoftFloat {
        let sign = a.sign != b.sign
        switch (a.kind, b.kind) {
        case (.nan, _), (_, .nan), (.infinity, .infinity), (.zero, .zero): return .nan
        case (.infinity, _): return .infinity(sign)
        case (_, .infinity): return .zero(sign)
        case (.zero, _): return .zero(sign)
        case (_, .zero): return .infinity(sign)
        default: break
        }
        // (a.sig × 2^127) / b.sig: the high half (a.sig >> 1) is below b.sig, so no overflow.
        let (q, r) = b.sig.dividingFullWidth((high: a.sig >> 1, low: (a.sig & 1) << 127))
        return .normalized(sign: sign, m: q, e: a.exp - b.exp - 127, sticky: r != 0 || a.sticky || b.sticky)
    }

    func squareRoot() -> SoftFloat {
        switch kind {
        case .nan: return .nan
        case .zero: return self
        case .infinity: return sign ? .nan : self
        case .normal: if sign { return .nan }
        }
        // value = sig × 2^t; N = sig × 2^s with t − s even, so √value = √N × 2^((t−s)/2).
        let t = exp - 127
        let s = t & 1 == 0 ? 128 : 127
        let nHi: UInt128 = s == 128 ? sig : sig >> 1
        let nLo: UInt128 = s == 128 ? 0 : sig << 127
        var r: UInt128 = 0
        for i in stride(from: 127, through: 0, by: -1) {
            let c = r | (UInt128(1) << UInt128(i))
            let (h, l) = c.multipliedFullWidth(by: c)
            if h < nHi || (h == nHi && l <= nLo) { r = c }
        }
        let (h, l) = r.multipliedFullWidth(by: r)
        return .normalized(sign: false, m: r, e: (t - s) / 2, sticky: h != nHi || l != nLo || sticky)
    }

    /// Ordering: nil when either is NaN.
    static func compare(_ a: SoftFloat, _ b: SoftFloat) -> Int? {
        if a.isNaN || b.isNaN { return nil }
        func key(_ x: SoftFloat) -> (Int, Int, UInt128) {
            switch x.kind {
            case .zero: (0, 0, 0)
            case .infinity: (2, 0, 0)
            default: (1, x.exp, x.sig)
            }
        }
        if a.kind == .zero && b.kind == .zero { return 0 }
        let sa = a.kind == .zero ? 0 : (a.sign ? -1 : 1)
        let sb = b.kind == .zero ? 0 : (b.sign ? -1 : 1)
        if sa != sb { return sa < sb ? -1 : 1 }
        let ka = key(a), kb = key(b)
        let mag: Int = ka == kb ? 0 : (ka < kb ? -1 : 1)
        return sa < 0 ? -mag : mag
    }

    enum Rounding { case towardZero, down, up, nearestAway }

    /// Round to an integral value (kept as a float).
    func rounded(_ mode: Rounding) -> SoftFloat {
        guard kind == .normal else { return self }
        let fracBitCount = 127 - exp
        if fracBitCount <= 0 { return self }   // already integral
        let intPart: UInt128 = fracBitCount >= 128 ? 0 : sig >> UInt128(fracBitCount)
        let frac: UInt128 = fracBitCount >= 128 ? sig : sig & ((UInt128(1) << UInt128(fracBitCount)) - 1)
        let half: UInt128 = fracBitCount > 128 ? 0 : UInt128(1) << UInt128(fracBitCount - 1)
        let inexact = frac != 0 || sticky
        var up = false
        switch mode {
        case .towardZero: up = false
        case .down: up = sign && inexact
        case .up: up = !sign && inexact
        case .nearestAway: up = fracBitCount <= 128 && frac >= half
        }
        let m = intPart + (up ? 1 : 0)
        return m == 0 ? .zero(sign) : .normalized(sign: sign, m: m, e: 0)
    }

    /// Truncate toward zero to a signed integer of `bits` bits, saturating (NaN → 0).
    func truncatedInteger(bits: Int) -> Int128 {
        let maxV = (Int128(1) << Int128(bits - 1)) - 1
        let minV = -(Int128(1) << Int128(bits - 1))
        switch kind {
        case .nan, .zero: return 0
        case .infinity: return sign ? minV : maxV
        case .normal: break
        }
        if exp >= bits - 1 { return sign ? minV : maxV }
        if exp < 0 { return 0 }
        let m = Int128(sig >> UInt128(127 - exp))
        return sign ? -m : m
    }
}
