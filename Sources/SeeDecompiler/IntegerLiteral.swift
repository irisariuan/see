public import SeeAnalysis

/// The integer forms printed by the C decompiler. Parse the token as a whole so floating
/// point values, strings and named constants are left alone.
struct IntegerLiteral {
    let magnitude: UInt64
    let negative: Bool
    let suffix: String

    init?(_ text: String) {
        guard let first = text.utf8.first, first == 45 || (48...57).contains(first) else { return nil }
        var digits = text[...]
        negative = digits.first == "-"
        if negative { digits.removeFirst() }
        guard let lastDigit = digits.lastIndex(where: { !"uUlL".contains($0) }) else { return nil }
        let suffixStart = digits.index(after: lastDigit)
        suffix = String(digits[suffixStart...])
        guard ["", "u", "l", "ll", "ul", "ull", "lu", "llu"].contains(suffix.lowercased()) else { return nil }
        digits = digits[..<suffixStart]
        let radix: Int
        switch digits.prefix(2).lowercased() {
        case "0x": radix = 16; digits = digits.dropFirst(2)
        case "0b": radix = 2; digits = digits.dropFirst(2)
        default: radix = digits.count > 1 && digits.first == "0" ? 8 : 10
        }
        guard !digits.isEmpty, digits.first != "+", digits.first != "-",
              let value = UInt64(digits, radix: radix), !negative || value <= 1 << 63 else { return nil }
        magnitude = value
    }

    func render(_ format: ConstantRepresentation) -> String? {
        let sign = negative ? "-" : ""
        switch format {
        case .hexadecimal: return sign + "0x" + String(magnitude, radix: 16) + suffix
        case .binary: return sign + "0b" + String(magnitude, radix: 2) + suffix
        case .decimal: return sign + String(magnitude) + suffix
        case .signed32, .unsigned32:
            guard magnitude <= (negative ? 1 << 31 : UInt64(UInt32.max)) else { return nil }
            let bits = negative ? UInt32.zero &- UInt32(magnitude) : UInt32(magnitude)
            if format == .unsigned32 { return "\(bits)U" }
            let value = Int32(bitPattern: bits)
            return value == .min ? "(-2147483647 - 1)" : String(value)
        case .signed64, .unsigned64:
            let bits = negative ? UInt64.zero &- magnitude : magnitude
            if format == .unsigned64 { return "\(bits)ULL" }
            let value = Int64(bitPattern: bits)
            return value == .min ? "(-9223372036854775807LL - 1LL)" : "\(value)LL"
        }
    }
}

extension ConstantSite {
    /// Returns nil when the literal cannot be represented at the selected width.
    public func displayText(as format: ConstantRepresentation) -> String? {
        IntegerLiteral(literal)?.render(format)
    }
}
