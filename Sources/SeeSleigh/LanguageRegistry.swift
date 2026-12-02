public import SeeCore
public import Foundation

/// A compiler spec a language offers (`<compiler>` in an `.ldefs`).
public struct CompilerSpecInfo: Sendable, Codable, Hashable {
    public var id: String
    public var name: String
    public var spec: String
}

/// One SLEIGH language from a bundled `.ldefs` file.
public struct LanguageInfo: Sendable, Codable, Hashable, Identifiable {
    /// `processor:endian:size:variant`, e.g. `MIPS:BE:32:default`.
    public var id: String
    public var processor: String
    /// "little" or "big".
    public var endian: String
    public var size: Int
    public var variant: String
    public var version: String
    public var description: String
    public var slaFile: String
    public var processorSpec: String
    public var compilers: [CompilerSpecInfo]
    public var deprecated: Bool
    /// The `.ldefs` directory (`<Processor>/languages`).
    public var directory: String
    /// The compiled `.sla` is bundled, so engines can be created for this language.
    public var available: Bool

    public var isBigEndian: Bool { endian == "big" }
    /// The compiler spec used when none is requested: `default` if offered, else the first.
    public var defaultCompiler: String {
        compilers.first { $0.id == "default" }?.id ?? compilers.first?.id ?? "default"
    }
    /// `id:compiler`, the form `SleighEngine` and loaders use.
    public func fullID(compiler: String? = nil) -> String { "\(id):\(compiler ?? defaultCompiler)" }
}

/// A language + compiler spec choice.
public struct LanguageCompilerPair: Sendable, Codable, Hashable, CustomStringConvertible {
    public var language: String
    public var compiler: String
    public init(language: String, compiler: String) {
        self.language = language
        self.compiler = compiler
    }
    /// `processor:endian:size:variant:compiler`.
    public var fullID: String { "\(language):\(compiler)" }
    public var description: String { fullID }
}

/// One leaf constraint of an `.opinion` file, with the attributes it inherits from its parents.
public struct LanguageOpinion: Sendable, Hashable {
    public var loader: String
    /// Primary keys (ELF `e_machine`, PE machine, Mach-O `cputype` or `cputype.subtype`), decimal.
    public var primary: [String]
    /// Secondary key: `0b` bit pattern (`.` = any bit), `0x` value, or a plain string.
    public var secondary: String?
    public var processor: String?
    public var endian: String?
    public var size: Int?
    public var variant: String?
    public var compilerSpecID: String?

    /// Whether `secondary` accepts the loader's secondary key (`value` numeric, `text` string).
    func matchesSecondary(value: UInt64?, text: String?) -> Bool {
        guard let s = secondary else { return true }
        if s.hasPrefix("0b") {
            guard let v = value else { return false }
            let bits = s.dropFirst(2).filter { $0 != " " && $0 != "_" }
            for (i, c) in bits.reversed().enumerated() where c != "." {
                guard i < 64 else { return false }
                let bit = (v >> UInt64(i)) & 1
                if (c == "1") != (bit == 1) { return false }
            }
            return true
        }
        if s.hasPrefix("0x"), let want = UInt64(s.dropFirst(2), radix: 16) { return value == want }
        if let text { return s == text }
        if let value { return s == String(value) }
        return false
    }

    func matches(_ l: LanguageInfo) -> Bool {
        if let p = processor, p != l.processor { return false }
        if let e = endian, e != l.endian { return false }
        if let s = size, s != l.size { return false }
        if let v = variant {
            // Some .ldefs (V850) give a descriptive variant attribute; the id's 4th field is the key.
            let idVariant = l.id.split(separator: ":", omittingEmptySubsequences: false).dropFirst(3).first.map(String.init) ?? ""
            if v.caseInsensitiveCompare(l.variant) != .orderedSame && v.caseInsensitiveCompare(idVariant) != .orderedSame { return false }
        }
        return true
    }
}

/// The loaders whose opinions See consults (`loader=` names in `.opinion` files).
public enum OpinionLoader: String, Sendable, CaseIterable {
    case elf = "Executable and Linking Format (ELF)"
    case pe = "Portable Executable (PE)"
    case machO = "Mac OS X Mach-O"
    case coff = "MS Common Object File Format (COFF)"
}

/// Every bundled SLEIGH language and the loader opinions that map binary machine IDs to them.
/// Parsed once from the `.ldefs` / `.opinion` files staged by `Scripts/build-sla.sh`.
public final class LanguageRegistry: Sendable {
    public static let shared = LanguageRegistry(directories: ProcessorLibrary.languageDirectories)

    /// All languages, deprecated ones included, in `.ldefs` order (directories sorted).
    public let all: [LanguageInfo]
    public let opinions: [LanguageOpinion]
    private let byID: [String: Int]

    public init(directories: [String]) {
        var langs: [LanguageInfo] = []
        var ops: [LanguageOpinion] = []
        let fm = FileManager.default
        for dir in directories {
            let files = ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted()
            for f in files where f.hasSuffix(".ldefs") {
                langs += Self.parseLdefs(URL(fileURLWithPath: dir).appendingPathComponent(f), directory: dir)
            }
            for f in files where f.hasSuffix(".opinion") {
                ops += Self.parseOpinion(URL(fileURLWithPath: dir).appendingPathComponent(f))
            }
        }
        var index: [String: Int] = [:]
        for (i, l) in langs.enumerated() where index[l.id] == nil { index[l.id] = i }
        all = langs
        opinions = ops
        byID = index
    }

    /// Languages engines can be created for (compiled `.sla` bundled, not deprecated).
    public var languages: [LanguageInfo] { all.filter { $0.available && !$0.deprecated } }

    /// Look up a language by its 4-part id or a 5-part `id:compiler` (case-insensitive fallback).
    public func language(_ id: String) -> LanguageInfo? {
        if let i = byID[id] { return all[i] }
        let parts = id.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count >= 5, let i = byID[parts.prefix(4).joined(separator: ":")] { return all[i] }
        return all.first { $0.id.caseInsensitiveCompare(id) == .orderedSame }
            ?? (parts.count >= 5 ? all.first { $0.id.caseInsensitiveCompare(parts.prefix(4).joined(separator: ":")) == .orderedSame } : nil)
    }

    /// Validate a user-chosen language (4- or 5-part id) and optional compiler spec id.
    public func resolve(language id: String, compiler: String? = nil) throws(SeeError) -> LanguageCompilerPair {
        guard let l = language(id) else {
            throw .invalidArgument(field: "language", message: "unknown language '\(id)'; list them with list_languages (`see languages`)")
        }
        guard l.available else {
            throw .capabilityUnavailable("language \(l.id) is defined but its .sla is not bundled; add it to Scripts/build-sla.sh")
        }
        let parts = id.split(separator: ":", omittingEmptySubsequences: false)
        let fromID = parts.count >= 5 ? parts[4...].joined(separator: ":") : nil
        let want = compiler ?? fromID
        if let want {
            guard let c = l.compilers.first(where: { $0.id == want || $0.name.caseInsensitiveCompare(want) == .orderedSame }) else {
                throw .invalidArgument(field: "compiler", message: "language \(l.id) has no compiler spec '\(want)' (it has: \(l.compilers.map(\.id).joined(separator: ", ")))")
            }
            return LanguageCompilerPair(language: l.id, compiler: c.id)
        }
        return LanguageCompilerPair(language: l.id, compiler: l.defaultCompiler)
    }

    /// Languages whose id, processor or description contain every word of `text`.
    public func search(_ text: String, includeUnavailable: Bool = false) -> [LanguageInfo] {
        let words = text.lowercased().split(whereSeparator: \.isWhitespace)
        let pool = includeUnavailable ? all.filter { !$0.deprecated } : languages
        guard !words.isEmpty else { return pool }
        return pool.filter { l in
            let hay = "\(l.id) \(l.processor) \(l.description) \(l.compilers.map(\.id).joined(separator: " "))".lowercased()
            return words.allSatisfy { hay.contains($0) }
        }
    }

    /// Languages a loader's opinions name for a binary, best first. `bigEndian` / `is64` filter
    /// by the container's header when given (ELF/PE); a filter that would leave nothing is dropped.
    public func query(loader: OpinionLoader, primary: [String], secondary: UInt64? = nil, secondaryText: String? = nil,
                      bigEndian: Bool? = nil, is64: Bool? = nil) -> [LanguageCompilerPair] {
        struct Cand { var lang: LanguageInfo; var compiler: String; var specific: Bool; var order: Int }
        var cands: [Cand] = []
        var order = 0
        for o in opinions where o.loader == loader.rawValue && o.primary.contains(where: primary.contains)
            && o.matchesSecondary(value: secondary, text: secondaryText) {
            for l in all where l.available && !l.deprecated && o.matches(l) {
                let c = o.compilerSpecID.flatMap { id in l.compilers.first { $0.id == id }?.id } ?? l.defaultCompiler
                cands.append(Cand(lang: l, compiler: c, specific: o.secondary != nil || o.variant != nil, order: order))
                order += 1
            }
        }
        if let be = bigEndian {
            let f = cands.filter { $0.lang.isBigEndian == be }
            if !f.isEmpty { cands = f }
        }
        if let w = is64 {
            let f = cands.filter { w ? $0.lang.size == 64 : $0.lang.size <= 32 }
            if !f.isEmpty { cands = f }
        }
        cands.sort { a, b in
            if a.specific != b.specific { return a.specific }
            let ad = a.lang.id.lowercased().hasSuffix(":default"), bd = b.lang.id.lowercased().hasSuffix(":default")
            if ad != bd { return ad }
            return a.order < b.order
        }
        var seen = Set<LanguageCompilerPair>()
        return cands.map { LanguageCompilerPair(language: $0.lang.id, compiler: $0.compiler) }.filter { seen.insert($0).inserted }
    }

    // MARK: Parsing

    static func parseLdefs(_ url: URL, directory: String) -> [LanguageInfo] {
        guard let doc = try? XMLDocument(contentsOf: url, options: []), let root = doc.rootElement() else { return [] }
        let fm = FileManager.default
        return root.elements(forName: "language").compactMap { e in
            func a(_ n: String) -> String? { e.attribute(forName: n)?.stringValue }
            guard let id = a("id"), let processor = a("processor") else { return nil }
            let sla = a("slafile") ?? ""
            let compilers = e.elements(forName: "compiler").compactMap { c -> CompilerSpecInfo? in
                guard let id = c.attribute(forName: "id")?.stringValue else { return nil }
                return CompilerSpecInfo(id: id, name: c.attribute(forName: "name")?.stringValue ?? id,
                                        spec: c.attribute(forName: "spec")?.stringValue ?? "")
            }
            let desc = e.elements(forName: "description").first?.stringValue?
                .split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.joined(separator: " ") ?? ""
            return LanguageInfo(id: id, processor: processor, endian: a("endian") ?? "little", size: Int(a("size") ?? "") ?? 32,
                                variant: a("variant") ?? "default", version: a("version") ?? "", description: desc,
                                slaFile: sla, processorSpec: a("processorspec") ?? "", compilers: compilers,
                                deprecated: a("deprecated") == "true", directory: directory,
                                available: !sla.isEmpty && fm.fileExists(atPath: directory + "/" + sla))
        }
    }

    static func parseOpinion(_ url: URL) -> [LanguageOpinion] {
        guard let doc = try? XMLDocument(contentsOf: url, options: []), let root = doc.rootElement() else { return [] }
        var out: [LanguageOpinion] = []
        func walk(_ e: XMLElement, _ inherited: [String: String]) {
            var attrs = inherited
            for a in e.attributes ?? [] { if let n = a.name, let v = a.stringValue { attrs[n] = v } }
            let children = e.elements(forName: "constraint")
            if let primary = e.attribute(forName: "primary")?.stringValue, children.isEmpty {
                out.append(LanguageOpinion(
                    loader: attrs["loader"] ?? "",
                    primary: primary.split(separator: ",").map { normalizeKey($0.trimmingCharacters(in: .whitespaces)) },
                    secondary: attrs["secondary"].map { $0.trimmingCharacters(in: .whitespaces) },
                    processor: attrs["processor"], endian: attrs["endian"], size: attrs["size"].flatMap { Int($0) },
                    variant: attrs["variant"], compilerSpecID: attrs["compilerSpecID"]))
            }
            for c in children { walk(c, attrs) }
        }
        for c in root.elements(forName: "constraint") { walk(c, [:]) }
        return out
    }

    /// Numeric keys in decimal (`0x1c0` → `448`); `a.b` keys normalise each part.
    static func normalizeKey(_ k: String) -> String {
        k.split(separator: ".", omittingEmptySubsequences: false).map { p -> String in
            let s = String(p)
            if s.hasPrefix("0x"), let v = UInt64(s.dropFirst(2), radix: 16) { return String(v) }
            return s
        }.joined(separator: ".")
    }
}
