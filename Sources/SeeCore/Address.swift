/// Virtual addresses in the default code/data space. 64-bit throughout.
public typealias Address = UInt64

public extension UInt64 {
    /// Canonical address string used everywhere (CLI, MCP, UI): "0x" + lowercase hex.
    var hex: String { "0x" + String(self, radix: 16) }
    /// Zero-padded to 8 or 16 digits for listings.
    func paddedHex(digits: Int) -> String {
        let s = String(self, radix: 16)
        return s.count >= digits ? s : String(repeating: "0", count: digits - s.count) + s
    }
}

public enum AddressParser {
    /// Parses "0x1000", "1000h", "#1234" (decimal) or plain hex. Returns nil when not numeric.
    public static func parse(_ text: String) -> Address? {
        var s = Substring(text.trimmingCharacters(in: .whitespaces))
        if s.hasPrefix("#") { return UInt64(s.dropFirst()) }
        if s.hasPrefix("0x") || s.hasPrefix("0X") { s = s.dropFirst(2) }
        else if s.hasSuffix("h") || s.hasSuffix("H") { s = s.dropLast() }
        s = Substring(s.replacingOccurrences(of: "_", with: "").replacingOccurrences(of: "`", with: ""))
        guard !s.isEmpty else { return nil }
        return UInt64(s, radix: 16)
    }
}

import Foundation
