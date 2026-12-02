import SeeCore

/// Finds operands and their integer constants in a disassembler operand string, and renders
/// operand annotations (equates, struct offsets, display formats) into it. Pure text work, so
/// the listing, the tools and tests share it.
public enum OperandText {
    /// One integer constant in the operand text.
    public struct Number: Sendable, Hashable {
        /// UTF-16 offsets of the literal (including a leading `-`) in the whole operand string.
        public var range: Range<Int>
        /// The value as a 64-bit pattern (negative literals sign-extended).
        public var value: UInt64
        public var negative: Bool
        /// The literal's magnitude.
        public var magnitude: UInt64
    }

    /// UTF-16 ranges of the comma-separated operands (commas inside brackets, braces or
    /// parentheses do not split).
    public static func operandRanges(_ text: String) -> [Range<Int>] {
        let u = Array(text.utf16)
        guard !u.isEmpty else { return [] }
        var out: [Range<Int>] = []
        var depth = 0, start = 0
        for (i, c) in u.enumerated() {
            switch c {
            case 0x5B, 0x7B, 0x28: depth += 1          // [ { (
            case 0x5D, 0x7D, 0x29: depth = max(0, depth - 1)
            case 0x2C where depth == 0:                  // ,
                out.append(trim(u, start..<i))
                start = i + 1
            default: break
            }
        }
        out.append(trim(u, start..<u.count))
        return out
    }

    private static func trim(_ u: [UInt16], _ r: Range<Int>) -> Range<Int> {
        var lo = r.lowerBound, hi = r.upperBound
        while lo < hi, u[lo] == 0x20 { lo += 1 }
        while hi > lo, u[hi - 1] == 0x20 { hi -= 1 }
        return lo..<hi
    }

    /// Integer literals (`0x10`, `16`, `-0x8`, `#0x10` without the `#`) inside `range`.
    /// Register names such as `x0`, `r8` or `w1` are not numbers.
    public static func numbers(in text: String, range: Range<Int>? = nil) -> [Number] {
        let u = Array(text.utf16)
        let r = range ?? 0..<u.count
        func isWord(_ c: UInt16) -> Bool { (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x5F || c == 0x2E }
        func isDigit(_ c: UInt16) -> Bool { c >= 0x30 && c <= 0x39 }
        func isHex(_ c: UInt16) -> Bool { isDigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66) }
        var out: [Number] = []
        var i = r.lowerBound
        while i < r.upperBound {
            let c = u[i]
            guard isDigit(c), i == r.lowerBound || !isWord(u[i - 1]) else { i += 1; continue }
            var j = i
            var radix = 10
            if c == 0x30, j + 1 < r.upperBound, u[j + 1] == 0x78 || u[j + 1] == 0x58 { radix = 16; j += 2 }
            let digitsStart = j
            while j < r.upperBound, radix == 16 ? isHex(u[j]) : isDigit(u[j]) { j += 1 }
            // A literal ends at a non-word character (so `0x10h`, `1st` and `2f` are skipped).
            if j == digitsStart || (j < r.upperBound && isWord(u[j])) {
                while j < r.upperBound, isWord(u[j]) { j += 1 }
                i = j
                continue
            }
            let digits = String(decoding: u[digitsStart..<j], as: UTF16.self)
            guard let magnitude = UInt64(digits, radix: radix) else { i = j; continue }
            let negative = i > r.lowerBound && u[i - 1] == 0x2D   // -
            let start = negative ? i - 1 : i
            out.append(Number(range: start..<j, value: negative ? 0 &- magnitude : magnitude, negative: negative, magnitude: magnitude))
            i = j
        }
        return out
    }

    /// True when two constants are the same value, allowing a 32-bit view of a 64-bit pattern
    /// (an equate of 0xfffffff0 matches `-0x10` printed for a 32-bit operand).
    public static func sameValue(_ a: UInt64, _ b: UInt64) -> Bool {
        if a == b { return true }
        func fits32(_ v: UInt64) -> Bool { v >> 32 == 0 || v >> 31 == 0x1_FFFF_FFFF }
        return fits32(a) && fits32(b) && UInt32(truncatingIfNeeded: a) == UInt32(truncatingIfNeeded: b)
    }

    /// The operand whose constants include `value`, and that constant.
    public static func locate(value: UInt64, in text: String) -> (operand: Int, number: Number)? {
        for (i, r) in operandRanges(text).enumerated() {
            for n in numbers(in: text, range: r) where sameValue(n.value, value) || n.magnitude == value { return (i, n) }
        }
        return nil
    }

    /// The first constant of operand `operand` (struct offsets and formats apply to it).
    public static func firstNumber(operand: Int, in text: String) -> Number? {
        let ranges = operandRanges(text)
        guard ranges.indices.contains(operand) else { return nil }
        return numbers(in: text, range: ranges[operand]).first
    }

    /// The operand text with annotations applied. `label` names an address for `.offset`.
    public static func render(_ text: String, annotations: [Int: OperandAnnotation], label: (UInt64) -> String? = { _ in nil }) -> String {
        guard !annotations.isEmpty else { return text }
        let ranges = operandRanges(text)
        var replacements: [(Range<Int>, String)] = []
        for (index, a) in annotations where ranges.indices.contains(index) {
            let nums = numbers(in: text, range: ranges[index])
            guard !nums.isEmpty else { continue }
            if let e = a.equate {
                if let n = nums.first(where: { sameValue($0.value, e.value) }) {
                    replacements.append((n.range, e.name))
                    continue
                }
                if let n = nums.first(where: { $0.negative && $0.magnitude == e.value }) {
                    replacements.append((n.range, "-" + e.name))
                    continue
                }
            }
            if let o = a.structOffset {
                if let n = nums.first(where: { sameValue($0.value, UInt64(bitPattern: o.value)) }) {
                    replacements.append((n.range, o.path))
                    continue
                }
                if let n = nums.first(where: { $0.negative && $0.magnitude == UInt64(bitPattern: -o.value) }) {
                    // `[x0, #-0x10]` printed with the sign: the path already carries it.
                    replacements.append((n.range, o.path.hasPrefix("-") ? o.path : "-" + o.path))
                    continue
                }
            }
            if let f = a.format, let n = nums.first, let s = format(n, as: f, label: label) {
                replacements.append((n.range, s))
            }
        }
        guard !replacements.isEmpty else { return text }
        var u = Array(text.utf16)
        for (r, s) in replacements.sorted(by: { $0.0.lowerBound > $1.0.lowerBound }) {
            u.replaceSubrange(r, with: Array(s.utf16))
        }
        return String(decoding: u, as: UTF16.self)
    }

    /// One constant in a display format; nil when the format does not apply (no symbol, an
    /// unprintable character).
    public static func format(_ n: Number, as f: OperandFormat, label: (UInt64) -> String? = { _ in nil }) -> String? {
        let v = n.value
        let wide = !(v >> 32 == 0 || v >> 31 == 0x1_FFFF_FFFF)
        let mask: UInt64 = wide ? .max : 0xFFFF_FFFF
        let sign = n.negative ? "-" : ""
        switch f {
        case .hex: return sign + "0x" + String(n.magnitude, radix: 16)
        case .decimal: return sign + String(n.magnitude)
        case .octal: return sign + "0" + String(n.magnitude, radix: 8)
        case .binary: return sign + "0b" + String(n.magnitude, radix: 2)
        case .signed:
            if n.negative { return "-" + String(n.magnitude) }
            if wide { return String(Int64(bitPattern: v)) }
            return String(Int32(bitPattern: UInt32(truncatingIfNeeded: v)))
        case .char:
            let bits = v & mask
            guard bits != 0 else { return nil }
            var bytes: [UInt8] = []
            var x = bits
            while x != 0 { bytes.append(UInt8(x & 0xFF)); x >>= 8 }
            guard bytes.count <= 8, bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) else { return nil }
            let body = bytes.reversed().map { b -> String in
                switch b {
                case 0x27: return "\\'"
                case 0x5C: return "\\\\"
                default: return String(UnicodeScalar(b))
                }
            }.joined()
            return "'" + body + "'"
        case .offset:
            return label(v).map { (n.negative ? "-" : "") + $0 }
        case .negate:
            let neg = (0 &- v) & mask
            return "-0x" + String(neg, radix: 16)
        case .invert:
            let inv = ~v & mask
            return "~0x" + String(inv, radix: 16)
        }
    }
}
