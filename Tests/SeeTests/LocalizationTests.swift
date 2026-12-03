import Testing
import Foundation

/// The String Catalog: every live key is translated for each shipped language, and each
/// translation keeps the key's format specifiers (a missing or extra `%@` crashes or garbles).
@Suite struct LocalizationTests {
    static let catalogURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("App/Resources/Localizable.xcstrings")
    static let languages = ["zh-Hant"]

    /// Format specifiers of a string, positional ones normalised (`%1$@` → `%@`), sorted.
    static func specifiers(_ s: String) -> [String] {
        let re = try! NSRegularExpression(pattern: #"%(?:\d+\$)?(@|lld|llu|ld|lu|lf|d|u|f|%)"#)
        let ns = s as NSString
        return re.matches(in: s, range: NSRange(location: 0, length: ns.length))
            .map { "%" + ns.substring(with: $0.range(at: 1)) }
            .filter { $0 != "%%" }
            .sorted()
    }

    @Test func everyKeyTranslatedWithSameSpecifiers() throws {
        let data = try Data(contentsOf: Self.catalogURL)
        let root = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let strings = try #require(root["strings"] as? [String: [String: Any]])
        #expect(strings.count > 500)
        var missing: [String: [String]] = [:]
        var mismatched: [String] = []
        for (key, entry) in strings where entry["extractionState"] as? String != "stale" {
            let loc = entry["localizations"] as? [String: [String: Any]] ?? [:]
            for lang in Self.languages {
                guard let unit = loc[lang]?["stringUnit"] as? [String: Any], let value = unit["value"] as? String, !value.isEmpty else {
                    missing[lang, default: []].append(key)
                    continue
                }
                if Self.specifiers(value) != Self.specifiers(key) { mismatched.append("\(lang): \(key) → \(value)") }
            }
        }
        #expect(missing.isEmpty, "untranslated: \(missing.mapValues { $0.prefix(10) })")
        #expect(mismatched.isEmpty, "\(mismatched.prefix(10))")
    }

    @Test func specifierParsing() {
        #expect(Self.specifiers("%1$@ at %2$lld") == ["%@", "%lld"])
        #expect(Self.specifiers("100%% of %@") == ["%@"])
    }
}
