import Foundation

/// Strips anything that could come from an analysed binary (or identify the user) out of
/// free text and JSON before it is stored: file paths outside the system and See's own
/// bundle, hexadecimal addresses, and quoted text. Telemetry never stores target content.
public enum TelemetrySanitizer {
    /// Path prefixes that are safe to keep (system frameworks and libraries).
    static let safePrefixes = ["/System/", "/usr/lib/", "/usr/libexec/", "/Library/Apple/", "/AppleInternal/"]

    private static let pathPattern = try! NSRegularExpression(pattern: #"(?<![\w.])(~?/[^\s:'"<>()\[\],;]+)"#)
    private static let hexPattern = try! NSRegularExpression(pattern: #"\b0x[0-9a-fA-F]{4,}\b"#)
    private static let quotedPattern = try! NSRegularExpression(pattern: #"'[^']*'|"[^"]*"|“[^”]*”|‘[^’]*’"#)
    private static let uuidPattern = try! NSRegularExpression(pattern: #"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"#)

    /// Redact a line of free text. Keeps at most `limit` characters.
    /// `addresses: false` keeps hex numbers (crash reports: exception codes and See's own
    /// memory addresses, which say nothing about the analysed binary).
    public static func redact(_ text: String, limit: Int = 300, addresses: Bool = true) -> String {
        var s = text
        s = replace(quotedPattern, in: s) { _ in "<text>" }
        s = replace(pathPattern, in: s) { redactPath($0) }
        if addresses { s = replace(hexPattern, in: s) { _ in "<addr>" } }
        s = replace(uuidPattern, in: s) { _ in "<uuid>" }
        if s.count > limit { s = String(s.prefix(limit)) + "…" }
        return s
    }

    /// A path is kept when it is a system path or inside See's own app bundle; the user's home
    /// becomes `~`. Anything else (for example the binary being analysed) becomes `<path>`.
    public static func redactPath(_ path: String) -> String {
        if safePrefixes.contains(where: path.hasPrefix) { return path }
        if let bundle = Bundle.main.bundlePath as String?, !bundle.isEmpty, path.hasPrefix(bundle) {
            return "<See.app>" + path.dropFirst(bundle.count)
        }
        return "<path>"
    }

    /// Walk a JSON object and redact every string value; drop keys in `dropping`.
    public static func sanitizeJSON(_ value: Any, dropping: Set<String> = []) -> Any {
        switch value {
        case let d as [String: Any]:
            var out: [String: Any] = [:]
            for (k, v) in d where !dropping.contains(k) { out[k] = sanitizeJSON(v, dropping: dropping) }
            return out
        case let a as [Any]:
            return a.map { sanitizeJSON($0, dropping: dropping) }
        case let s as String:
            return redact(s, limit: 2000, addresses: false)
        default:
            return value
        }
    }

    private static func replace(_ re: NSRegularExpression, in s: String, _ f: (String) -> String) -> String {
        let ns = s as NSString
        var out = ""
        var last = 0
        for m in re.matches(in: s, range: NSRange(location: 0, length: ns.length)) {
            out += ns.substring(with: NSRange(location: last, length: m.range.location - last))
            out += f(ns.substring(with: m.range))
            last = m.range.location + m.range.length
        }
        out += ns.substring(from: last)
        return out
    }
}
