public import SeeCore
public import SeeLoaders

/// Decoder for Objective-C runtime type encodings (`v32@0:8@16c24`, `{CGRect={CGPoint=dd}{CGSize=dd}}`,
/// `^{__CFString=}`, …) into `TypeRef`s, and method prototypes built from them.
///
/// Encoded structs resolve to archive types of the same name (`CGRect`, `_NSRange` → `NSRange`)
/// and fall back to `undefinedN` of the computed size. Type qualifiers (`r n N o O R V A j`)
/// and frame offsets are skipped. Anything unparsable yields nil, never a partial type.
public struct ObjCTypeDecoder: Sendable {
    /// Whether a type name is known (resolvable as `.named`).
    public var isKnown: @Sendable (String) -> Bool
    public var pointerSize: Int

    public init(pointerSize: Int = 8, isKnown: @escaping @Sendable (String) -> Bool) {
        self.pointerSize = pointerSize
        self.isKnown = isKnown
    }

    /// A decoded type with its natural size and alignment (for laying out unknown structs).
    public struct Decoded: Hashable, Sendable {
        public var type: TypeRef
        public var size: Int
        public var alignment: Int
    }

    /// Decode one complete type encoding (no trailing characters other than offsets).
    public func decode(_ encoding: String) -> TypeRef? {
        var s = Scanner(Array(encoding.utf8))
        guard let d = parse(&s) else { return nil }
        s.skipOffset()
        return s.atEnd ? d.type : nil
    }

    /// Decode a method's `types` string into return type and argument types (self and _cmd
    /// included). Nil when malformed.
    public func decodeMethod(_ encoding: String) -> (returnType: TypeRef, arguments: [TypeRef])? {
        var s = Scanner(Array(encoding.utf8))
        guard let ret = parse(&s) else { return nil }
        s.skipOffset()
        var args: [TypeRef] = []
        while !s.atEnd {
            guard let a = parse(&s) else { return nil }
            args.append(a.type)
            s.skipOffset()
        }
        return (ret.type, args)
    }

    // MARK: Parsing

    struct Scanner {
        let bytes: [UInt8]
        var i = 0
        init(_ b: [UInt8]) { bytes = b }
        var atEnd: Bool { i >= bytes.count }
        var peek: UInt8? { i < bytes.count ? bytes[i] : nil }
        mutating func next() -> UInt8? {
            guard i < bytes.count else { return nil }
            defer { i += 1 }
            return bytes[i]
        }
        mutating func number() -> Int? {
            var n = 0, any = false
            while let c = peek, c >= 0x30, c <= 0x39 { n = n &* 10 &+ Int(c - 0x30); i += 1; any = true }
            return any ? n : nil
        }
        /// Frame offsets after an argument (`16`, sometimes negative on old compilers).
        mutating func skipOffset() {
            if peek == UInt8(ascii: "-") || peek == UInt8(ascii: "+") { i += 1 }
            _ = number()
        }
        mutating func quoted() -> String? {
            guard peek == UInt8(ascii: "\"") else { return nil }
            i += 1
            let start = i
            while let c = peek, c != UInt8(ascii: "\"") { i += 1 }
            guard peek != nil else { return nil }
            defer { i += 1 }
            return String(decoding: bytes[start..<i], as: UTF8.self)
        }
    }

    private static let qualifiers = Set("rnNoORVAj".utf8)

    func named(_ name: String, size: Int, alignment: Int) -> Decoded {
        Decoded(type: isKnown(name) ? .named(name) : .undefined(size: size), size: size, alignment: alignment)
    }

    private func prim(_ t: TypeRef, _ size: Int) -> Decoded { Decoded(type: t, size: size, alignment: size) }

    func parse(_ s: inout Scanner, closer: UInt8? = nil) -> Decoded? {
        while let c = s.peek, Self.qualifiers.contains(c) { s.i += 1 }
        guard let c = s.next() else { return nil }
        let p = pointerSize
        switch c {
        case UInt8(ascii: "v"): return Decoded(type: .void, size: 0, alignment: 1)
        case UInt8(ascii: "c"), UInt8(ascii: "B"): return named("BOOL", size: 1, alignment: 1).orElse(.int(size: 1, signed: true))
        case UInt8(ascii: "C"): return prim(.int(size: 1, signed: false), 1)
        case UInt8(ascii: "s"): return prim(.int(size: 2, signed: true), 2)
        case UInt8(ascii: "S"): return prim(.int(size: 2, signed: false), 2)
        case UInt8(ascii: "i"): return prim(.int(size: 4, signed: true), 4)
        case UInt8(ascii: "I"): return prim(.int(size: 4, signed: false), 4)
        // `l`/`L` always encode 32-bit values (even where `long` is 64-bit).
        case UInt8(ascii: "l"): return prim(.int(size: 4, signed: true), 4)
        case UInt8(ascii: "L"): return prim(.int(size: 4, signed: false), 4)
        case UInt8(ascii: "q"): return prim(.int(size: 8, signed: true), 8)
        case UInt8(ascii: "Q"): return prim(.int(size: 8, signed: false), 8)
        case UInt8(ascii: "t"): return prim(.int(size: 16, signed: true), 16)
        case UInt8(ascii: "T"): return prim(.int(size: 16, signed: false), 16)
        case UInt8(ascii: "f"): return prim(.float(size: 4), 4)
        case UInt8(ascii: "d"): return prim(.float(size: 8), 8)
        case UInt8(ascii: "D"): return p == 8 ? prim(.float(size: 8), 8) : prim(.float(size: 16), 16)
        case UInt8(ascii: "*"): return prim(.pointer(.char), p)
        case UInt8(ascii: "#"): return named("Class", size: p, alignment: p).orElse(.pointer(.void))
        case UInt8(ascii: ":"): return named("SEL", size: p, alignment: p).orElse(.pointer(.void))
        case UInt8(ascii: "?"): return Decoded(type: .pointer(.void), size: p, alignment: p)  // unknown / function pointer
        case UInt8(ascii: "@"):
            if s.peek == UInt8(ascii: "?") {  // block
                s.i += 1
                // Newer compilers append the block signature: @?<v@?@>
                if s.peek == UInt8(ascii: "<") { guard skipBalanced(&s, open: "<", close: ">") else { return nil } }
            } else if s.peek == UInt8(ascii: "\"") {
                // @"NSString" / @"<Protocol>": informative only. Inside a struct with field names
                // (`{x="a"@"b"i}`) a quote can instead start the next field's name: it is a class
                // name only when followed by another field name or the closer.
                let save = s.i
                _ = s.quoted()
                if let closer, let c = s.peek, c != UInt8(ascii: "\""), c != closer { s.i = save }
            }
            return named("id", size: p, alignment: p).orElse(.pointer(.void))
        case UInt8(ascii: "^"):
            if s.peek == UInt8(ascii: "?") { s.i += 1; return Decoded(type: .pointer(.void), size: p, alignment: p) }
            guard let inner = parse(&s) else { return nil }
            // Pointers to unknown structs (`^{__CFString=}`) point at bytes of unknown layout.
            var t = inner.type
            if case .undefined = t { t = .void }
            return Decoded(type: .pointer(t), size: p, alignment: p)
        case UInt8(ascii: "["):
            guard let n = s.number(), let e = parse(&s), s.next() == UInt8(ascii: "]") else { return nil }
            return Decoded(type: .array(e.type, count: n), size: e.size * n, alignment: e.alignment)
        case UInt8(ascii: "b"):
            // Bitfield: only meaningful inside structs; approximated as whole bytes.
            guard let n = s.number() else { return nil }
            let size = max(1, (n + 7) / 8)
            return Decoded(type: .undefined(size: size), size: size, alignment: 1)
        case UInt8(ascii: "{"), UInt8(ascii: "("):
            return aggregate(&s, union: c == UInt8(ascii: "("))
        default:
            return nil
        }
    }

    private func skipBalanced(_ s: inout Scanner, open: Character, close: Character) -> Bool {
        guard s.next() == open.asciiValue else { return false }
        var depth = 1
        while depth > 0 {
            guard let c = s.next() else { return false }
            if c == open.asciiValue { depth += 1 } else if c == close.asciiValue { depth -= 1 }
        }
        return true
    }

    private func aggregate(_ s: inout Scanner, union: Bool) -> Decoded? {
        let closer = union ? UInt8(ascii: ")") : UInt8(ascii: "}")
        let start = s.i
        while let c = s.peek, c != UInt8(ascii: "="), c != closer { s.i += 1 }
        guard let stop = s.peek else { return nil }
        let name = String(decoding: s.bytes[start..<s.i], as: UTF8.self)
        s.i += 1
        var fields: [Decoded] = []
        if stop == UInt8(ascii: "=") {
            while s.peek != closer {
                guard s.peek != nil else { return nil }
                _ = s.quoted()  // field name
                guard let f = parse(&s, closer: closer) else { return nil }
                fields.append(f)
            }
            s.i += 1
        }
        var size = 0, align = 1
        for f in fields {
            let a = max(1, f.alignment)
            align = max(align, a)
            size = union ? max(size, f.size) : (size + a - 1) / a * a + f.size
        }
        size = (size + align - 1) / align * align
        let complete = stop == UInt8(ascii: "=")
        for candidate in Self.candidates(for: name) where isKnown(candidate) {
            return Decoded(type: .named(candidate), size: size, alignment: align)
        }
        if !complete || size == 0 { return Decoded(type: .undefined(size: max(size, 1)), size: size, alignment: align) }
        return Decoded(type: .undefined(size: size), size: size, alignment: align)
    }

    /// Archive names to try for an encoded struct tag: `_NSRange` → `_NSRange`, `NSRange`.
    static func candidates(for tag: String) -> [String] {
        guard !tag.isEmpty, tag != "?" else { return [] }
        var out = [tag]
        var t = Substring(tag)
        while t.hasPrefix("_") { t = t.dropFirst(); if !t.isEmpty { out.append(String(t)) } }
        return out
    }
}

private extension ObjCTypeDecoder.Decoded {
    /// When the name was unknown (undefined), use `fallback` instead.
    func orElse(_ fallback: TypeRef) -> Self {
        if case .undefined = type { return Self(type: fallback, size: size, alignment: alignment) }
        return self
    }
}

// MARK: Method prototypes

public enum ObjCPrototypes {
    /// Parameter names for a selector's arguments (one per colon): `openFiles:fromFinderExtension:`
    /// → `files`, `fromFinderExtension`; `initWithFrame:` → `frame`; `setTitle:` → `title`.
    public static func parameterNames(selector: String) -> [String] {
        let parts = selector.split(separator: ":", omittingEmptySubsequences: false).dropLast().map(String.init)
        var used: Set<String> = ["self", "_cmd"]
        var out: [String] = []
        for (i, part) in parts.enumerated() {
            var n = i == 0 ? firstArgumentName(part) : laterArgumentName(part)
            n = sanitize(n)
            if n.isEmpty || reserved.contains(n) { n = n.isEmpty ? "arg\(i + 1)" : n + "_" }
            var unique = n, k = 2
            while used.contains(unique) { unique = "\(n)\(k)"; k += 1 }
            used.insert(unique)
            out.append(unique)
        }
        return out
    }

    /// Words of a camelCase identifier: `openURLsForKey` → open, URLs, For, Key.
    static func words(_ s: String) -> [String] {
        let chars = Array(s)
        var out: [String] = []
        var cur = ""
        for (i, c) in chars.enumerated() {
            if c.isUppercase, !cur.isEmpty {
                let prevUpper = chars[i - 1].isUppercase
                let nextLower = i + 1 < chars.count && chars[i + 1].isLowercase
                // Split before an uppercase letter that starts a word: after lowercase, or the
                // last capital of an acronym followed by lowercase (URLString → URL, String),
                // but keep a plural acronym together (URLs).
                let pluralAcronym = nextLower && chars[i + 1] == "s" && (i + 2 == chars.count || chars[i + 2].isUppercase)
                if !prevUpper || (nextLower && !pluralAcronym) { out.append(cur); cur = "" }
            }
            cur.append(c)
        }
        if !cur.isEmpty { out.append(cur) }
        return out
    }

    private static let prepositions: Set<String> = ["With", "For", "From", "To", "By", "In", "At", "Of", "Using", "On", "Into", "Named", "Like"]

    static func firstArgumentName(_ part: String) -> String {
        let w = words(part)
        guard w.count > 1 else { return part }
        // initWithFrame → frame; objectForKey → key; openFiles → files; setTitle → title.
        if let p = w.lastIndex(where: { prepositions.contains($0) }), p + 1 < w.count {
            return lowerFirst(w[(p + 1)...].joined())
        }
        // A leading verb names the action, not the argument: openFiles → files. Otherwise the
        // part is a noun (delegate style: tableView, outlineView) and is kept whole.
        if verbs.contains(w[0]) { return lowerFirst(w.dropFirst().joined()) }
        return part
    }

    private static let verbs: Set<String> = [
        "open", "set", "get", "add", "remove", "insert", "show", "hide", "load", "save", "close", "perform", "handle",
        "update", "process", "make", "create", "find", "select", "deselect", "delete", "display", "draw", "run", "start",
        "stop", "register", "unregister", "post", "send", "read", "write", "present", "dismiss", "enable", "disable",
        "apply", "reset", "use", "did", "will", "should", "can", "copy", "move", "scroll", "reload", "append", "import",
        "export", "parse", "encode", "decode", "configure", "setup", "prepare", "observe", "notify", "launch", "extract",
        "compress", "decompress", "edit", "replace", "toggle", "push", "pop", "change", "resize", "fetch", "request",
        "cancel", "begin", "end", "finish", "accept", "receive", "contains", "is", "has", "evaluate", "validate",
        "init", "new", "dealloc", "release", "retain", "bind", "unbind", "attach", "detach", "drag", "drop",
    ]

    static func laterArgumentName(_ part: String) -> String {
        let w = words(part)
        // withObject → object, andValue → value; other keywords keep their full name.
        if w.count > 1, ["with", "and"].contains(w[0]) { return lowerFirst(w.dropFirst().joined()) }
        return part
    }

    /// lowerCamel: `Files` → files, `URLs` → urls, `URLString` → urlString.
    static func lowerFirst(_ s: String) -> String {
        let chars = Array(s)
        var run = 0
        while run < chars.count, chars[run].isUppercase { run += 1 }
        guard run > 0 else { return s }
        var cut = run
        if run > 1, run < chars.count, chars[run].isLowercase, !(chars[run] == "s" && (run + 1 == chars.count || chars[run + 1].isUppercase)) {
            cut = run - 1  // URLString: keep the S of String
        }
        return String(chars[..<cut]).lowercased() + String(chars[cut...])
    }

    static func sanitize(_ s: String) -> String {
        var out = String(s.unicodeScalars.filter { $0.isASCII && ($0.properties.isAlphabetic || $0.properties.numericType != nil || $0 == "_") })
        if let f = out.first, f.isNumber { out = "_" + out }
        return out
    }

    static let reserved: Set<String> = [
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern",
        "float", "for", "goto", "if", "int", "long", "register", "return", "short", "signed", "sizeof", "static",
        "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool", "id", "SEL", "BOOL",
        "Class", "class", "new", "delete", "this", "true", "false", "inline", "restrict", "undefined",
    ]

    /// Prototype of a method implementation: `(id self, SEL _cmd, <decoded args>)`, `Class self`
    /// for class methods. Nil when the encoding is missing, unparsable or disagrees with the
    /// selector's arity.
    public static func prototype(selector: String, types: String?, isClassMethod: Bool,
                                 decoder: ObjCTypeDecoder) -> FunctionPrototype? {
        guard let types, let m = decoder.decodeMethod(types), m.arguments.count >= 2 else { return nil }
        let names = parameterNames(selector: selector)
        guard names.count == m.arguments.count - 2 else { return nil }
        let selfType: TypeRef = isClassMethod
            ? (decoder.isKnown("Class") ? .named("Class") : m.arguments[0])
            : m.arguments[0]
        var params = [FunctionPrototype.Parameter(name: "self", type: selfType),
                      FunctionPrototype.Parameter(name: "_cmd", type: m.arguments[1])]
        for (n, t) in zip(names, m.arguments.dropFirst(2)) { params.append(.init(name: n, type: t)) }
        return FunctionPrototype(returnType: m.returnType, parameters: params)
    }

    /// Prototypes for every method implementation in `objc` (first method wins when several
    /// selectors share one implementation).
    public static func prototypes(for objc: ObjCMetadata, decoder: ObjCTypeDecoder) -> [Address: FunctionPrototype] {
        var out: [Address: FunctionPrototype] = [:]
        for c in objc.classes {
            for m in c.methods where m.implementation != 0 && out[m.implementation] == nil {
                if let p = prototype(selector: m.selector, types: m.types, isClassMethod: m.isClassMethod, decoder: decoder) {
                    out[m.implementation] = p
                }
            }
        }
        return out
    }

    /// Prototype of a selector stub (`objc_msgSend$sel`): `(id self, SEL _cmd, args…)`
    /// returning a value. Without one, engines guess the stub's inputs and output from its
    /// body (which never reads x0), so the result of one send does not reach the receiver of
    /// the next. When every method in the image with this selector decodes to the same
    /// return and argument types those are used; otherwise each is an unknown 8-byte value.
    public static func stubPrototype(selector: String, agreed: FunctionPrototype?, decoder: ObjCTypeDecoder) -> FunctionPrototype {
        // The receiver and selector stay untyped and unnamed: a type makes the engine retype
        // (and cast) every value passed in them at the call site, and a name makes it rename
        // those values (`self_00`, `_cmd_03`). Argument names are kept (`key` for objectForKey:).
        let unknown = TypeRef.undefined(size: decoder.pointerSize)
        let names = parameterNames(selector: selector)
        var params = [FunctionPrototype.Parameter(name: nil, type: unknown),
                      FunctionPrototype.Parameter(name: nil, type: unknown)]
        if let agreed, agreed.parameters.count == names.count + 2 {
            params += agreed.parameters.dropFirst(2)
            return FunctionPrototype(returnType: agreed.returnType, parameters: params)
        }
        for n in names { params.append(.init(name: n, type: unknown)) }
        return FunctionPrototype(returnType: unknown, parameters: params)
    }

    /// Selector → the method prototype every implementation in `objc` agrees on (selectors
    /// whose implementations disagree, or do not decode, are left out).
    public static func agreedPrototypes(for objc: ObjCMetadata, decoder: ObjCTypeDecoder) -> [String: FunctionPrototype] {
        var out: [String: FunctionPrototype] = [:]
        var conflicting: Set<String> = []
        for c in objc.classes {
            for m in c.methods where !conflicting.contains(m.selector) {
                guard let p = prototype(selector: m.selector, types: m.types, isClassMethod: false, decoder: decoder) else {
                    conflicting.insert(m.selector); out[m.selector] = nil; continue
                }
                if let q = out[m.selector], q.returnType != p.returnType
                    || q.parameters.dropFirst(2).map(\.type) != p.parameters.dropFirst(2).map(\.type) {
                    conflicting.insert(m.selector); out[m.selector] = nil; continue
                }
                out[m.selector] = p
            }
        }
        return out
    }
}
