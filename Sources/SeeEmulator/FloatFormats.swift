/// Conversions between `Double` and the float formats Swift has no portable type for:
/// IEEE binary16 (half) and the x87 80-bit extended format (64-bit explicit significand).
/// The emulator's arithmetic on these formats uses `SoftFloat` (exact 64-bit x87 significand);
/// these conversions remain for callers that want a `Double` view.
enum FloatFormats {
    static func halfToDouble(_ h: UInt16) -> Double {
        let sign: Double = h & 0x8000 != 0 ? -1 : 1
        let exp = Int((h >> 10) & 0x1f)
        let frac = Double(h & 0x3ff)
        switch exp {
        case 0: return sign * frac * 0x1p-24                      // zero / subnormal
        case 0x1f: return frac == 0 ? sign * .infinity : .nan
        default: return sign * (1 + frac / 1024) * Double(sign: .plus, exponent: exp - 15, significand: 1)
        }
    }

    /// Round to nearest even.
    static func doubleToHalf(_ d: Double) -> UInt16 {
        let bits = d.bitPattern
        let sign = UInt16((bits >> 48) & 0x8000)
        if d.isNaN { return 0x7e00 }
        let a = abs(d)
        if a.isInfinite || a >= 65520 { return sign | 0x7c00 }
        if a < 0x1p-25 { return sign }                               // rounds to zero
        if a < 0x1p-14 {
            // Subnormal: units of 2^-24.
            let m = (a * 0x1p24).rounded(.toNearestOrEven)
            return sign | UInt16(m)                                  // m == 1024 carries into the exponent
        }
        let e = a.exponent                                           // -14 ... 15
        var m = ((a.significand - 1) * 1024).rounded(.toNearestOrEven)
        var ex = Int(e) + 15
        if m >= 1024 { m = 0; ex += 1 }
        if ex >= 0x1f { return sign | 0x7c00 }
        return sign | UInt16(ex << 10) | UInt16(m)
    }

    static func x87ToDouble(_ v: UInt128) -> Double {
        let mant = UInt64(truncatingIfNeeded: v)
        let se = UInt16(truncatingIfNeeded: v >> 64)
        let sign: Double = se & 0x8000 != 0 ? -1 : 1
        let exp = Int(se & 0x7fff)
        if exp == 0x7fff { return (mant << 1) == 0 ? sign * .infinity : .nan }
        if mant == 0 { return sign * 0 }
        // value = mant * 2^(exp - 16383 - 63); exp 0 is denormal with the same scale as exp 1.
        let e = (exp == 0 ? 1 : exp) - 16383 - 63
        return sign * Double(sign: .plus, exponent: e, significand: Double(mant))
    }

    static func doubleToX87(_ d: Double) -> UInt128 {
        let signBit: UInt128 = d.sign == .minus ? 0x8000 : 0
        if d.isNaN { return (UInt128(0x7fff) << 64) | 0xC000_0000_0000_0000 }
        if d.isInfinite { return ((signBit | 0x7fff) << 64) | 0x8000_0000_0000_0000 }
        if d == 0 { return signBit << 64 }
        let a = abs(d)
        // Normalised: explicit integer bit at 63 (doubles, even subnormal ones, are normal in x87).
        let e = Int(a.exponent)
        let mant = UInt64(a.significand * 0x1p63)
        return ((signBit | UInt128(e + 16383)) << 64) | UInt128(mant)
    }

    /// Exact conversion of an integer up to 64 significant bits.
    static func int128ToX87(_ x: Int128) -> UInt128 {
        if x == 0 { return 0 }
        let signBit: UInt128 = x < 0 ? 0x8000 : 0
        var m = x.magnitude
        var e = 63
        let lz = m.leadingZeroBitCount
        if lz < 64 {
            // More than 64 significant bits: truncate (rare: 128-bit FILD does not exist).
            let shift = 64 - lz
            m >>= UInt128(shift)
            e += shift
        } else {
            let shift = lz - 64
            m <<= UInt128(shift)
            e -= shift
        }
        return ((signBit | UInt128(e + 16383)) << 64) | (m & UInt128(UInt64.max))
    }
}
