public import SeeCore
public import Foundation
import Synchronization

/// An integer calling convention read from a `<prototype>` in a SLEIGH compiler spec (`.cspec`).
///
/// Only the integer view is modelled: float/vector pentries, joins across spaces and the
/// `<rule>` machinery are ignored. That covers how the emulator passes pointer-sized arguments,
/// finds the return value and plants a return address.
public struct CallingConvention: Sendable, Hashable, Codable {
    /// Where a function finds its return address on entry.
    public enum ReturnAddress: Sendable, Hashable, Codable {
        /// In a register (link register: `lr`, `x30`, `ra`, `LR`, …).
        case register(String)
        /// In memory at `offset` from the stack pointer on entry (pushed by the call).
        case stack(offset: Int64, size: Int)
    }

    /// Prototype name (`__stdcall`, `MSABI`, `__fastcall`, …).
    public var name: String
    /// Compiler spec id the prototype comes from (`default`, `gcc`, `windows`, …).
    public var compiler: String
    /// The `.cspec` file name.
    public var spec: String
    /// The compiler spec's default prototype.
    public var isDefault: Bool
    /// Other names this prototype answers to (`<modelalias>`).
    public var aliases: [String]
    /// Integer parameter registers, in order. A register narrower than an argument is joined
    /// with the following ones, first register most significant (AVR `R25`,`R24`).
    public var inputRegisters: [RegisterSlot]
    /// Offset of the first stack parameter from the stack pointer on entry; nil when the
    /// prototype has no stack pentry.
    public var stackOffset: Int64?
    /// Stack parameter alignment (each argument occupies a multiple of this).
    public var stackAlign: Int
    /// Integer return registers, in order (joined like inputs).
    public var outputRegisters: [RegisterSlot]
    /// Bytes the call instruction moves the stack pointer by (the pushed return address).
    public var stackShift: Int64
    public var returnAddress: ReturnAddress?
    public var stackPointer: String
    /// Stack grows toward lower addresses (`growth="negative"`, the default).
    public var stackGrowsDown: Bool
    /// `<data_organization><pointer_size>` when present.
    public var pointerSize: Int?
    /// Registers a call may overwrite besides the parameters (`<killedbycall>`, `<likelytrash>`).
    public var killedByCall: [String] = []
    /// Registers a call preserves (`<unaffected>`).
    public var unaffected: [String] = []
    /// Address space the stack lives in (`<stackpointer space=…>`), e.g. `mem` on AVR.
    public var stackSpace: String? = nil

    public struct RegisterSlot: Sendable, Hashable, Codable {
        public var name: String
        /// pentry `maxsize`.
        public var maxSize: Int
    }

    /// Qualified name: `name` for the language's own compiler, `compiler:name` otherwise.
    public func qualifiedName(relativeTo compiler: String) -> String {
        compiler == self.compiler ? name : "\(self.compiler):\(name)"
    }
}

/// Parses and caches calling conventions from bundled `.cspec` files.
public enum CallingConventions {
    private static let cache = Mutex<[String: [CallingConvention]]>([:])

    /// Every prototype of one compiler spec, the default first.
    public static func prototypes(language: LanguageInfo, compiler: String) -> [CallingConvention] {
        guard let c = language.compilers.first(where: { $0.id == compiler }) ?? language.compilers.first(where: { $0.id == language.defaultCompiler }) else { return [] }
        let path = language.directory + "/" + c.spec
        let key = "\(path)|\(c.id)"
        if let b = cache.withLock({ $0[key] }) { return b }
        let protos = parse(url: URL(fileURLWithPath: path), compiler: c.id, spec: c.spec)
        cache.withLock { $0[key] = protos }
        return protos
    }

    /// The language and compiler of a 4- or 5-part language id.
    public static func split(languageID: String, registry: LanguageRegistry = .shared) -> (LanguageInfo, String)? {
        guard let l = registry.language(languageID) else { return nil }
        let parts = languageID.split(separator: ":", omittingEmptySubsequences: false)
        let want = parts.count >= 5 ? parts[4...].joined(separator: ":") : l.defaultCompiler
        let comp = l.compilers.first { $0.id == want }?.id ?? l.defaultCompiler
        return (l, comp)
    }

    /// Conventions selectable for `languageID`: the language's own compiler spec's prototypes
    /// (default first), then the default prototype of each other compiler spec of the language.
    public static func available(languageID: String, registry: LanguageRegistry = .shared) -> [CallingConvention] {
        guard let (l, comp) = split(languageID: languageID, registry: registry) else { return [] }
        var out = prototypes(language: l, compiler: comp)
        var seenSpecs: Set<String> = [l.compilers.first { $0.id == comp }?.spec ?? ""]
        for c in l.compilers where c.id != comp {
            let ps = prototypes(language: l, compiler: c.id)
            if seenSpecs.insert(c.spec).inserted, let d = ps.first(where: \.isDefault) { out.append(d) }
        }
        return out
    }

    /// Well-known names users type, tried in order against prototype and compiler names.
    static let synonyms: [String: [String]] = [
        "win64": ["windows:__fastcall", "MSABI", "windows"],
        "ms": ["windows", "MSABI"],
        "msabi": ["MSABI", "windows"],
        "microsoft": ["windows", "MSABI"],
        "windows": ["windows", "MSABI"],
        "sysv": ["gcc", "__stdcall"],
        "systemv": ["gcc", "__stdcall"],
        "cdecl": ["__cdecl"],
        "stdcall": ["__stdcall"],
        "fastcall": ["__fastcall"],
        "thiscall": ["__thiscall"],
        "regparm": ["__regparm3"],
    ]

    /// Resolve a user-chosen convention for `languageID`; nil/empty/`default` is the compiler
    /// spec's default prototype. Accepts prototype names (`__fastcall`, `MSABI`), aliases,
    /// `compiler:prototype`, a compiler id or name (its default prototype) and a few synonyms
    /// (`win64`, `sysv`, `cdecl`, …).
    public static func resolve(languageID: String, name: String?, registry: LanguageRegistry = .shared) throws(SeeError) -> CallingConvention {
        guard let (l, comp) = split(languageID: languageID, registry: registry) else {
            throw .unsupported("no language definition for \(languageID)")
        }
        let own = prototypes(language: l, compiler: comp)
        let trimmed = name?.trimmingCharacters(in: .whitespaces) ?? ""
        if trimmed.isEmpty || trimmed.lowercased() == "default" {
            guard let d = own.first(where: \.isDefault) ?? own.first else {
                throw .unsupported("compiler spec \(comp) of \(l.id) has no prototype")
            }
            return d
        }
        func eq(_ a: String, _ b: String) -> Bool { a.caseInsensitiveCompare(b) == .orderedSame }
        func lookup(_ n: String) -> CallingConvention? {
            if let p = own.first(where: { eq($0.name, n) || $0.aliases.contains { eq($0, n) } }) { return p }
            if let p = own.first(where: { eq($0.name, "__" + n) }) { return p }
            // compiler:prototype, or a compiler's default prototype.
            let parts = n.split(separator: ":", maxSplits: 1).map(String.init)
            if let c = l.compilers.first(where: { eq($0.id, parts[0]) || eq($0.name, parts[0]) }) {
                let ps = prototypes(language: l, compiler: c.id)
                if parts.count == 2 {
                    return ps.first { eq($0.name, parts[1]) || $0.aliases.contains { eq($0, parts[1]) } }
                }
                return ps.first(where: \.isDefault)
            }
            return nil
        }
        if let p = lookup(trimmed) { return p }
        for s in synonyms[trimmed.lowercased()] ?? [] {
            if let p = lookup(s) { return p }
        }
        let names = available(languageID: languageID, registry: registry).map { $0.qualifiedName(relativeTo: comp) }
        throw .invalidArgument(field: "calling_convention",
                               message: "\(l.id) has no calling convention '\(trimmed)' (it has: \(names.joined(separator: ", ")))")
    }

    // MARK: Parsing

    static func parse(url: URL, compiler: String, spec: String) -> [CallingConvention] {
        guard let doc = try? XMLDocument(contentsOf: url, options: []), let root = doc.rootElement() else { return [] }
        let sp = root.elements(forName: "stackpointer").first
        let spName = sp?.attribute(forName: "register")?.stringValue ?? "sp"
        let growsDown = sp?.attribute(forName: "growth")?.stringValue != "positive"
        let ptr = root.elements(forName: "data_organization").first?.elements(forName: "pointer_size").first?
            .attribute(forName: "value")?.stringValue.flatMap { Int($0) }
        var ra: CallingConvention.ReturnAddress?
        if let r = root.elements(forName: "returnaddress").first {
            if let reg = r.elements(forName: "register").first?.attribute(forName: "name")?.stringValue {
                ra = .register(reg)
            } else if let v = r.elements(forName: "varnode").first, v.attribute(forName: "space")?.stringValue == "stack" {
                ra = .stack(offset: number(v.attribute(forName: "offset")?.stringValue) ?? 0,
                            size: Int(number(v.attribute(forName: "size")?.stringValue) ?? Int64(ptr ?? 4)))
            }
        }
        var aliases: [String: [String]] = [:]
        for a in root.elements(forName: "modelalias") {
            if let n = a.attribute(forName: "name")?.stringValue, let p = a.attribute(forName: "parent")?.stringValue { aliases[p, default: []].append(n) }
        }
        var out: [CallingConvention] = []
        func add(_ p: XMLElement, isDefault: Bool) {
            guard let name = p.attribute(forName: "name")?.stringValue else { return }
            let shift = number(p.attribute(forName: "stackshift")?.stringValue) ?? 0
            let input = p.elements(forName: "input").first.map(pentries) ?? []
            let output = p.elements(forName: "output").first.map(pentries) ?? []
            let stack = input.compactMap { e -> (Int64, Int)? in if case .stack(let o, let a) = e { return (o, a) }; return nil }.first
            var protoRA = ra
            if let r = p.elements(forName: "returnaddress").first?.elements(forName: "register").first?.attribute(forName: "name")?.stringValue {
                protoRA = .register(r)
            }
            out.append(CallingConvention(
                name: name, compiler: compiler, spec: spec, isDefault: isDefault, aliases: aliases[name] ?? [],
                inputRegisters: input.compactMap { if case .register(let n, let s) = $0 { return .init(name: n, maxSize: s) }; return nil },
                stackOffset: stack?.0, stackAlign: max(1, stack?.1 ?? 1),
                outputRegisters: output.compactMap { if case .register(let n, let s) = $0 { return .init(name: n, maxSize: s) }; return nil },
                stackShift: shift, returnAddress: protoRA, stackPointer: spName, stackGrowsDown: growsDown, pointerSize: ptr,
                killedByCall: registerNames(p, ["killedbycall", "likelytrash"]), unaffected: registerNames(p, ["unaffected"]),
                stackSpace: sp?.attribute(forName: "space")?.stringValue))
        }
        for d in root.elements(forName: "default_proto") {
            for p in d.elements(forName: "prototype") { add(p, isDefault: true) }
        }
        for p in root.elements(forName: "prototype") { add(p, isDefault: false) }
        return out
    }

    /// `<register name=…>` children of the named child elements of a prototype.
    static func registerNames(_ p: XMLElement, _ lists: [String]) -> [String] {
        lists.flatMap { l in p.elements(forName: l).flatMap { $0.elements(forName: "register").compactMap { $0.attribute(forName: "name")?.stringValue } } }
    }

    enum Entry { case register(String, Int), stack(Int64, Int) }

    /// Integer pentries of an `<input>`/`<output>` (groups flattened, float ones dropped).
    static func pentries(_ e: XMLElement) -> [Entry] {
        var out: [Entry] = []
        for c in e.children ?? [] {
            guard let c = c as? XMLElement else { continue }
            if c.name == "group" { out += pentries(c); continue }
            guard c.name == "pentry" else { continue }
            // Float/vector registers and the hidden struct-return pointer (AArch64 x8) are not
            // integer parameters.
            if c.attribute(forName: "metatype")?.stringValue == "float" { continue }
            if let st = c.attribute(forName: "storage")?.stringValue, st != "general" { continue }
            let maxSize = Int(number(c.attribute(forName: "maxsize")?.stringValue) ?? 0)
            if let r = c.elements(forName: "register").first?.attribute(forName: "name")?.stringValue {
                out.append(.register(r, maxSize))
            } else if let a = c.elements(forName: "addr").first, a.attribute(forName: "space")?.stringValue == "stack" {
                out.append(.stack(number(a.attribute(forName: "offset")?.stringValue) ?? 0,
                                  Int(number(c.attribute(forName: "align")?.stringValue) ?? 1)))
            }
        }
        return out
    }

    /// Decimal, `0x` hex or negative number; large hex values wrap to negative (two's complement).
    static func number(_ s: String?) -> Int64? {
        guard let s = s?.trimmingCharacters(in: .whitespaces), !s.isEmpty else { return nil }
        if s.hasPrefix("0x") || s.hasPrefix("0X") { return UInt64(s.dropFirst(2), radix: 16).map { Int64(bitPattern: $0) } }
        if s.hasPrefix("-0x") { return UInt64(s.dropFirst(3), radix: 16).map { -Int64(bitPattern: $0) } }
        return Int64(s)
    }
}
