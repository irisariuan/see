import Darwin
import Foundation

/// Structure of C++ names: Itanium type and symbol demangling (through the C++ runtime's
/// `__cxa_demangle`, which implements the whole Itanium grammar: templates, structors,
/// operators, substitutions, lambdas, ABI tags), splitting a demangled name into its owner
/// class and member, and structor kinds.
public enum CXXNames {
    private typealias CxaDemangle = @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int32>?) -> UnsafeMutablePointer<CChar>?

    private static let cxa: CxaDemangle? = {
        let h = dlopen(nil, RTLD_NOW)
        guard let s = dlsym(h, "__cxa_demangle") else { return nil }
        return unsafeBitCast(s, to: CxaDemangle.self)
    }()

    /// Demangle an Itanium *type* encoding as stored in `typeinfo name` strings (`3Foo`,
    /// `N2ns3BarIiEE`, `St9exception`). Returns nil when it is not a valid encoding.
    public static func demangleItaniumType(_ mangled: String) -> String? {
        guard !mangled.isEmpty, let f = cxa else { return nil }
        var status: Int32 = 0
        guard let out = mangled.withCString({ f($0, nil, nil, &status) }), status == 0 else { return nil }
        defer { free(out) }
        let s = String(cString: out)
        return s.isEmpty ? nil : s
    }

    /// Demangle any C++ symbol: Itanium (`_Z…`, `__Z…`) or MSVC (`?…`).
    public static func demangleSymbol(_ name: String) -> String? {
        if name.hasPrefix("?") { return MSVCDemangler.demangle(name) }
        return Demangler.demangle(name)
    }

    /// The mangled Itanium symbol without the Mach-O underscore (`__ZN3FooC1Ev` → `_ZN3FooC1Ev`).
    public static func itaniumSymbol(_ name: String) -> String? {
        if name.hasPrefix("__Z") { return String(name.dropFirst()) }
        if name.hasPrefix("_Z") { return name }
        return nil
    }

    /// Parts of a demangled function name.
    public struct Parts: Sendable, Hashable {
        /// Qualifier before the last `::` (`ns::Foo` for `ns::Foo::bar(int) const`).
        public var owner: String?
        /// The member's own name (`bar`, `~Foo`, `operator()`, `Foo<int>`).
        public var member: String
        /// Parameter list and trailing qualifiers (`(int) const`), if any.
        public var signature: String
    }

    /// Split a demangled name (`Itanium` or short MSVC form) into owner, member and signature.
    /// Brackets (`<>`, `()`, `[]`) are respected, so template arguments and operator names
    /// stay whole. Prefixes such as `virtual thunk to ` are dropped.
    public static func split(_ demangled: String) -> Parts? {
        var s = Substring(demangled)
        for p in ["non-virtual thunk to ", "virtual thunk to ", "covariant return thunk to "] where s.hasPrefix(p) {
            s = s.dropFirst(p.count)
        }
        let chars = Array(s)
        // Find the parameter list: the first top-level '(' that is not part of `operator()`.
        var depth = 0
        var paramStart: Int?
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "<" || c == "[" { depth += 1 }
            else if c == ">" || c == "]" { depth = max(0, depth - 1) }
            else if c == "(" {
                if depth == 0 {
                    // `operator()(…)`: skip the operator's own parentheses.
                    let before = String(chars[max(0, i - 8)..<i])
                    if before.hasSuffix("operator"), i + 1 < chars.count, chars[i + 1] == ")" { i += 2; continue }
                    // `(anonymous namespace)::` is part of the qualifier.
                    if String(chars[i...].prefix(21)) == "(anonymous namespace)" { i += 21; continue }
                    paramStart = i
                    break
                }
                depth += 1
            } else if c == ")" { depth = max(0, depth - 1) }
            // `operator<`, `operator<<`, `operator>`, `operator->`: not brackets.
            if c == "r", i >= 7, String(chars[(i - 7)...i]) == "operator" {
                var j = i + 1
                while j < chars.count, "<>-=".contains(chars[j]) { j += 1 }
                i = j
                continue
            }
            i += 1
        }
        let nameEnd = paramStart ?? chars.count
        let name = Array(chars[0..<nameEnd])
        let signature = paramStart.map { String(chars[$0...]) } ?? ""
        // Last top-level "::" in the name.
        depth = 0
        var lastSep: Int?
        var k = 0
        while k < name.count {
            let c = name[k]
            if c == "<" || c == "(" || c == "[" { depth += 1 }
            else if c == ">" || c == ")" || c == "]" { depth = max(0, depth - 1) }
            else if c == ":", depth == 0, k + 1 < name.count, name[k + 1] == ":" {
                lastSep = k
                k += 2
                continue
            }
            if c == "r", k >= 7, String(name[(k - 7)...k]) == "operator" {
                var j = k + 1
                while j < name.count, "<>-=".contains(name[j]) { j += 1 }
                k = j
                continue
            }
            k += 1
        }
        guard !name.isEmpty else { return nil }
        if let sep = lastSep {
            return Parts(owner: String(name[0..<sep]), member: String(name[(sep + 2)...]), signature: signature)
        }
        return Parts(owner: nil, member: String(name), signature: signature)
    }

    /// The name without template arguments (`Foo<int>` → `Foo`).
    public static func stripTemplateArgs(_ s: String) -> String {
        guard let lt = s.firstIndex(of: "<") else { return s }
        return String(s[..<lt])
    }

    /// Last component of a qualified class name (`ns::Foo<int>` → `Foo`).
    public static func unqualified(_ cls: String) -> String {
        let parts = split(cls)
        return stripTemplateArgs(parts?.member ?? cls)
    }

    /// Constructor/destructor kind of an Itanium symbol (`C1`, `C2`, `C3`, `CI1`, `CI2`, `D0`,
    /// `D1`, `D2`, `D4`, `D5`), or nil when it is not a structor.
    public static func itaniumStructorKind(_ symbol: String) -> String? {
        guard let m = itaniumSymbol(symbol), m.hasPrefix("_ZN") else { return nil }
        // The structor code ends the nested name: `…C1E…`, `…D0E…`, `…CI1…E`, or `…C1B5cxx11E`.
        let u = Array(m.utf8)
        var best: String?
        var i = 3
        while i + 2 < u.count {
            let c = u[i]
            if (c == UInt8(ascii: "C") || c == UInt8(ascii: "D")), i > 0 {
                let prev = u[i - 1]
                // Must follow a complete source name (letter/digit/'_') or a template-args end ('E').
                let afterName = (prev >= 0x30 && prev <= 0x39) || (prev >= 0x41 && prev <= 0x5a) || (prev >= 0x61 && prev <= 0x7a) || prev == UInt8(ascii: "_")
                var j = i + 1
                var kind = String(UnicodeScalar(c))
                if c == UInt8(ascii: "C"), j < u.count, u[j] == UInt8(ascii: "I") { kind += "I"; j += 1 }
                if afterName, j < u.count, u[j] >= 0x30, u[j] <= 0x35 {
                    kind += String(UnicodeScalar(u[j]))
                    let k = j + 1
                    if k < u.count, u[k] == UInt8(ascii: "E") || u[k] == UInt8(ascii: "B") || u[k] == UInt8(ascii: "I") {
                        best = kind
                    }
                }
            }
            i += 1
        }
        return best
    }

    /// Human description of a structor kind code.
    public static func structorDescription(_ kind: String) -> String {
        switch kind {
        case "C1": "complete object constructor"
        case "C2": "base object constructor"
        case "C3": "allocating constructor"
        case "CI1", "CI2": "inheriting constructor"
        case "D0": "deleting destructor"
        case "D1": "complete object destructor"
        case "D2": "base object destructor"
        case "D4", "D5": "unified destructor"
        case "ctor": "constructor"
        case "dtor": "destructor"
        case "vdtor": "vector deleting destructor"
        case "sdtor": "scalar deleting destructor"
        default: kind
        }
    }

    /// An identifier usable as a C struct field name (`operator==` → `operator_eq`).
    public static func fieldName(_ member: String) -> String {
        var m = member
        if m.hasPrefix("~") { m = "dtor_" + m.dropFirst() }
        if m.hasPrefix("operator") {
            let op = m.dropFirst(8).trimmingCharacters(in: .whitespaces)
            let table: [String: String] = ["==": "eq", "!=": "ne", "<": "lt", ">": "gt", "<=": "le", ">=": "ge", "()": "call",
                                           "[]": "index", "=": "assign", "+": "add", "-": "sub", "*": "mul", "/": "div",
                                           "<<": "shl", ">>": "shr", "->": "arrow", "!": "not", "<=>": "cmp"]
            m = "operator_" + (table[op] ?? op)
        }
        var out = ""
        for ch in stripTemplateArgs(m).unicodeScalars {
            if CharacterSet.alphanumerics.contains(ch) || ch == "_" { out.unicodeScalars.append(ch) } else { out += "_" }
        }
        if out.isEmpty { return "fn" }
        if out.first!.isNumber { out = "_" + out }
        return out
    }
}
