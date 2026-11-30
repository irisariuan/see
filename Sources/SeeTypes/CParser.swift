/// A C parse error with a 1-based line and column.
public struct CParseError: Error, Sendable, Equatable, CustomStringConvertible {
    public var line: Int
    public var column: Int
    public var message: String
    public init(line: Int, column: Int, message: String) {
        self.line = line
        self.column = column
        self.message = message
    }
    public var description: String { "\(line):\(column): \(message)" }
}

/// Everything a chunk of C declarations defines.
public struct CDeclarations: Sendable {
    /// New named types in definition order (forward declarations included).
    public var types: [TypeDefinition] = []
    /// Function prototypes (`size_t strlen(const char *s);`), with `name` set.
    public var functions: [FunctionPrototype] = []
    /// Variable declarations (`int counter;`).
    public var variables: [(name: String, type: TypeRef)] = []
    /// Non-fatal notes (skipped constructs).
    public var warnings: [String] = []
}

/// Parser for a practical subset of C declarations: struct/union/enum/typedef definitions,
/// function prototypes, pointers, arrays, function pointers, bitfields, `__attribute__((packed))`,
/// simple `#define NAME <integer>` constants and integer constant expressions (incl. `sizeof`).
/// No preprocessor: other `#` lines are skipped. Qualifiers (`const`, `volatile`, nullability, …)
/// are accepted and dropped.
public struct CParser {
    public let resolver: any TypeResolver
    public init(resolver: any TypeResolver) { self.resolver = resolver }

    public func parse(_ source: String) throws(CParseError) -> CDeclarations {
        var p = try Engine(source: source, base: resolver)
        return try p.translationUnit()
    }

    /// Parse a type name such as `struct point *`, `char[16]` or `int (*)(void *)`.
    public func parseTypeName(_ source: String) throws(CParseError) -> TypeRef {
        var p = try Engine(source: source, base: resolver)
        let t = try p.typeName()
        try p.expectEnd()
        return t
    }

    /// Parse a prototype such as `size_t strlen(const char *s)` (the name is optional).
    public func parsePrototype(_ source: String) throws(CParseError) -> FunctionPrototype {
        var p = try Engine(source: source, base: resolver)
        let proto = try p.prototype()
        try p.expectEnd()
        return proto
    }
}

// MARK: Lexer

struct CToken: Equatable {
    enum Kind: Equatable { case ident, number, string, char, punct, end }
    var kind: Kind
    var text: String
    var value: Int64 = 0
    var line: Int
    var column: Int
}

enum CLexer {
    static func tokenize(_ source: String) throws(CParseError) -> (tokens: [CToken], defines: [String: Int64]) {
        let chars = Array(source.unicodeScalars)
        var out: [CToken] = []
        var defines: [String: Int64] = [:]
        var i = 0, line = 1, col = 1
        var atLineStart = true
        func peek(_ k: Int = 0) -> Unicode.Scalar? { i + k < chars.count ? chars[i + k] : nil }
        func advance() {
            if chars[i] == "\n" { line += 1; col = 1; atLineStart = true } else { col += 1 }
            i += 1
        }
        func isIdentStart(_ c: Unicode.Scalar) -> Bool { c == "_" || c == "$" || (c.properties.isAlphabetic && c.isASCII) }
        func isIdentChar(_ c: Unicode.Scalar) -> Bool { isIdentStart(c) || ("0"..."9").contains(c) }
        while i < chars.count {
            let c = chars[i]
            if c == "\n" || c == " " || c == "\t" || c == "\r" || c == "\u{0C}" {
                let nl = c == "\n"
                advance()
                if !nl && atLineStart { atLineStart = true }
                continue
            }
            if c == "/", peek(1) == "/" { while i < chars.count, chars[i] != "\n" { advance() }; continue }
            if c == "/", peek(1) == "*" {
                let (l0, c0) = (line, col)
                advance(); advance()
                while i < chars.count, !(chars[i] == "*" && peek(1) == "/") { advance() }
                guard i < chars.count else { throw CParseError(line: l0, column: c0, message: "unterminated comment") }
                advance(); advance()
                continue
            }
            if c == "#" && atLineStart {
                // Preprocessor line (with continuations). Keep `#define NAME <integer>`.
                var text = ""
                while i < chars.count {
                    if chars[i] == "\\", peek(1) == "\n" { advance(); advance(); continue }
                    if chars[i] == "\n" { break }
                    text.unicodeScalars.append(chars[i])
                    advance()
                }
                let parts = text.dropFirst().split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                if parts.count >= 3, parts[0] == "define", !parts[1].contains("("),
                   let v = parseInteger(parts[2...].joined().trimmingCharacters(in: ["(", ")"])) {
                    defines[parts[1]] = v
                }
                continue
            }
            atLineStart = false
            let (l0, c0) = (line, col)
            if isIdentStart(c) {
                var s = ""
                while let d = peek(), isIdentChar(d) { s.unicodeScalars.append(d); advance() }
                out.append(CToken(kind: .ident, text: s, line: l0, column: c0))
                continue
            }
            if ("0"..."9").contains(c) || (c == "." && peek(1).map { ("0"..."9").contains($0) } == true) {
                var s = ""
                while let d = peek(), isIdentChar(d) || d == "." || ((d == "+" || d == "-") && (s.last == "e" || s.last == "E") && !s.hasPrefix("0x")) {
                    s.unicodeScalars.append(d); advance()
                }
                guard let v = parseInteger(s) else {
                    // Floating constants are tokenised but only valid where values are ignored.
                    out.append(CToken(kind: .number, text: s, value: 0, line: l0, column: c0))
                    continue
                }
                out.append(CToken(kind: .number, text: s, value: v, line: l0, column: c0))
                continue
            }
            if c == "\"" || c == "'" {
                let quote = c
                var s = ""
                advance()
                while i < chars.count, chars[i] != quote {
                    if chars[i] == "\n" { throw CParseError(line: l0, column: c0, message: "unterminated literal") }
                    if chars[i] == "\\" {
                        advance()
                        guard i < chars.count else { break }
                        switch chars[i] {
                        case "n": s += "\n"
                        case "t": s += "\t"
                        case "0": s += "\0"
                        case "r": s += "\r"
                        default: s.unicodeScalars.append(chars[i])
                        }
                        advance()
                        continue
                    }
                    s.unicodeScalars.append(chars[i])
                    advance()
                }
                guard i < chars.count else { throw CParseError(line: l0, column: c0, message: "unterminated literal") }
                advance()
                if quote == "'" {
                    let v = s.unicodeScalars.first.map { Int64($0.value) } ?? 0
                    out.append(CToken(kind: .char, text: s, value: v, line: l0, column: c0))
                } else {
                    out.append(CToken(kind: .string, text: s, line: l0, column: c0))
                }
                continue
            }
            let three = String(String.UnicodeScalarView(chars[i..<min(chars.count, i + 3)]))
            let two = String(three.unicodeScalars.prefix(2))
            let p: String
            if three == "..." || three == "<<=" || three == ">>=" { p = three }
            else if ["<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "->", "++", "--", "::"].contains(two) { p = two }
            else { p = String(c) }
            guard "{}()[];,:*&^|~!<>=+-/%?.@".unicodeScalars.contains(c) else {
                throw CParseError(line: l0, column: c0, message: "unexpected character '\(c)'")
            }
            for _ in p.unicodeScalars { advance() }
            out.append(CToken(kind: .punct, text: p, line: l0, column: c0))
        }
        out.append(CToken(kind: .end, text: "", line: line, column: col))
        return (out, defines)
    }

    static func parseInteger(_ raw: String) -> Int64? {
        var s = Substring(raw)
        while let l = s.last, "uUlLzZ".contains(l) { s = s.dropLast() }
        guard !s.isEmpty else { return nil }
        let neg = s.hasPrefix("-")
        if neg { s = s.dropFirst() }
        var v: UInt64?
        if s.hasPrefix("0x") || s.hasPrefix("0X") { v = UInt64(s.dropFirst(2), radix: 16) }
        else if s.hasPrefix("0b") || s.hasPrefix("0B") { v = UInt64(s.dropFirst(2), radix: 2) }
        else if s.count > 1, s.hasPrefix("0") { v = UInt64(s.dropFirst(), radix: 8) }
        else { v = UInt64(s) }
        guard let v else { return nil }
        let r = Int64(bitPattern: v)
        return neg ? -r : r
    }
}

// MARK: Parser

/// Resolver over the types being defined by one parse, falling back to the archive.
final class ParseScope: TypeResolver {
    let base: any TypeResolver
    var defined: [String: TypeDefinition] = [:]
    var order: [String] = []
    init(base: any TypeResolver) { self.base = base }
    var dataModel: DataModel { base.dataModel }
    func definition(named name: String) -> TypeDefinition? { defined[name] ?? base.definition(named: name) }
    func define(_ d: TypeDefinition) {
        if defined[d.name] == nil { order.append(d.name) }
        defined[d.name] = d
    }
    func remove(_ name: String) {
        defined.removeValue(forKey: name)
        order.removeAll { $0 == name }
    }
}

/// Built-in spellings of base types that are not C keywords.
enum CoreTypeNames {
    static func lookup(_ name: String, _ dm: DataModel) -> TypeRef? {
        switch name {
        case "int8_t", "__int8_t", "sbyte", "SInt8": return .int(size: 1, signed: true)
        case "uint8_t", "__uint8_t", "u_int8_t", "byte", "uchar", "u_char", "UInt8": return .int(size: 1, signed: false)
        case "int16_t", "__int16_t", "SInt16": return .int(size: 2, signed: true)
        case "uint16_t", "__uint16_t", "u_int16_t", "ushort", "u_short", "word", "UInt16": return .int(size: 2, signed: false)
        case "int32_t", "__int32_t", "SInt32": return .int(size: 4, signed: true)
        case "uint32_t", "__uint32_t", "u_int32_t", "uint", "u_int", "dword", "UInt32": return .int(size: 4, signed: false)
        case "int64_t", "__int64_t", "longlong", "SInt64", "__int64": return .int(size: 8, signed: true)
        case "uint64_t", "__uint64_t", "u_int64_t", "ulonglong", "qword", "UInt64": return .int(size: 8, signed: false)
        case "ulong", "u_long": return .int(size: dm.longSize, signed: false)
        case "int128_t", "__int128_t", "__int128": return .int(size: 16, signed: true)
        case "uint128_t", "__uint128_t": return .int(size: 16, signed: false)
        case "char16_t", "unichar", "UniChar": return .int(size: 2, signed: false)
        case "char32_t": return .int(size: 4, signed: false)
        case "wchar_t": return .int(size: dm.wcharSize, signed: true)
        case "_Bool", "bool": return .bool
        case "undefined", "undefined1": return .undefined(size: 1)
        case "undefined2": return .undefined(size: 2)
        case "undefined3": return .undefined(size: 3)
        case "undefined4": return .undefined(size: 4)
        case "undefined5": return .undefined(size: 5)
        case "undefined6": return .undefined(size: 6)
        case "undefined7": return .undefined(size: 7)
        case "undefined8": return .undefined(size: 8)
        case "undefined16": return .undefined(size: 16)
        case "float4": return .float(size: 4)
        case "float8": return .float(size: 8)
        case "float10": return .float(size: 10)
        case "float16": return .float(size: 16)
        default: return nil
        }
    }
}

private let ignoredKeywords: Set<String> = [
    "const", "volatile", "restrict", "__restrict", "__restrict__", "static", "extern", "inline", "__inline",
    "__inline__", "register", "auto", "_Nonnull", "_Nullable", "_Null_unspecified", "__nonnull", "__nullable",
    "__null_unspecified", "_Atomic", "__unused", "__strong", "__weak", "__unsafe_unretained", "__autoreleasing",
    "__kindof", "__const", "__volatile", "__volatile__", "__extension__", "__signed__", "_Noreturn", "__dead2",
    "__pure2", "__private_extern__", "__thread", "_Thread_local", "__block", "__covariant", "__contravariant",
    "__ptr64", "__ptr32", "__w64", "__unaligned", "noreturn", "__noreturn", "__far", "__near",
]

private let callingConventions: Set<String> = ["__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__pascal", "__regcall"]

private let typeKeywords: Set<String> = [
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "__signed", "struct", "union", "enum",
    "_Bool", "bool", "_Complex", "__complex__",
]

/// One parse: tokens, the scratch type scope and the integer constants seen so far.
struct Engine {
    var tokens: [CToken]
    var pos = 0
    let scope: ParseScope
    var constants: [String: Int64]
    var result = CDeclarations()
    var anonCounter = 0
    var pendingCC: String?
    var anonRenames: [String: String] = [:]

    init(source: String, base: any TypeResolver) throws(CParseError) {
        let (t, defines) = try CLexer.tokenize(source)
        tokens = t
        constants = defines
        scope = ParseScope(base: base)
    }

    var dm: DataModel { scope.dataModel }
    var cur: CToken { tokens[pos] }
    func peekToken(_ k: Int = 1) -> CToken { tokens[min(pos + k, tokens.count - 1)] }
    mutating func next() -> CToken { let t = tokens[pos]; if pos < tokens.count - 1 { pos += 1 }; return t }
    func isPunct(_ s: String) -> Bool { cur.kind == .punct && cur.text == s }
    func isIdent(_ s: String) -> Bool { cur.kind == .ident && cur.text == s }
    mutating func accept(_ s: String) -> Bool {
        if (cur.kind == .punct || cur.kind == .ident) && cur.text == s { pos += 1; return true }
        return false
    }
    func error(_ msg: String, at t: CToken? = nil) -> CParseError {
        let t = t ?? cur
        return CParseError(line: t.line, column: t.column, message: msg)
    }
    mutating func expect(_ s: String) throws(CParseError) {
        guard accept(s) else {
            throw error("expected '\(s)'" + (cur.kind == .end ? " before end of input" : ", found '\(cur.text)'"))
        }
    }
    mutating func expectEnd() throws(CParseError) {
        _ = accept(";")
        guard cur.kind == .end else { throw error("unexpected '\(cur.text)' after declaration") }
    }

    // MARK: Top level

    mutating func translationUnit() throws(CParseError) -> CDeclarations {
        while cur.kind != .end {
            if accept(";") { continue }
            if isIdent("extern"), peekToken().kind == .string {
                // extern "C" { ... } — parse the inside as ordinary declarations.
                pos += 2
                if accept("{") { continue }
                continue
            }
            if isPunct("}") { pos += 1; continue }  // closing an extern "C" block
            try declaration()
        }
        result.types = scope.order.compactMap { scope.defined[$0] }
        return result
    }

    mutating func declaration() throws(CParseError) {
        let start = cur
        var isTypedef = false
        let spec = try specifiers(isTypedef: &isTypedef)
        guard let base = spec.type else { throw error("expected a type", at: start) }
        if accept(";") {
            if isTypedef { result.warnings.append("\(start.line):\(start.column): typedef without a name ignored") }
            return
        }
        var declared: [(String, TypeRef)] = []
        repeat {
            let (name, t) = try declarator(base, abstract: false)
            guard let name else { throw error("expected a name in declaration") }
            try skipTrailingAttributes()
            if accept("=") { try skipInitializer() }
            if isPunct("{") {
                // A function definition: keep the prototype, skip the body.
                try skipBalanced(open: "{", close: "}")
                declared.append((name, t))
                record(name, t, isTypedef: isTypedef, anonymous: spec.anonymousName)
                return
            }
            declared.append((name, t))
        } while accept(",")
        try expect(";")
        for (name, t) in declared { record(name, t, isTypedef: isTypedef, anonymous: spec.anonymousName) }
    }

    mutating func record(_ name: String, _ t: TypeRef, isTypedef: Bool, anonymous: String?) {
        if isTypedef {
            // `typedef struct { ... } name;` names the anonymous struct itself.
            if let anon = anonymous, t == .named(anon), let def = scope.defined[anon] {
                scope.remove(anon)
                var d = def
                d.name = name
                scope.define(d)
                renameAnonymous(anon, to: name)
                anonRenames[anon] = name
                return
            }
            if let anon = anonymous, let renamed = anonRenames[anon] {
                // A later declarator of the same typedef (`*foo_p`) refers to the renamed type.
                scope.define(TypeDefinition(name: name, body: .typedef(substitute(t, anon, renamed))))
                return
            }
            // `typedef struct foo foo;` is the identity in a single namespace.
            if t == .named(name) { return }
            scope.define(TypeDefinition(name: name, body: .typedef(t)))
            return
        }
        if case .function(var f) = t {
            f.name = name
            result.functions.append(f)
        } else {
            result.variables.append((name, t))
        }
    }

    mutating func renameAnonymous(_ anon: String, to name: String) {
        for n in scope.order {
            guard var d = scope.defined[n] else { continue }
            let replaced = substituteDefinition(d, anon, name)
            if replaced != d { d = replaced; scope.defined[n] = d }
        }
    }

    func substituteDefinition(_ d: TypeDefinition, _ from: String, _ to: String) -> TypeDefinition {
        var d = d
        switch d.body {
        case .structure(var l): l.members = l.members.map { var m = $0; m.type = substitute(m.type, from, to); return m }; d.body = .structure(l)
        case .union(var l): l.members = l.members.map { var m = $0; m.type = substitute(m.type, from, to); return m }; d.body = .union(l)
        case .typedef(let t): d.body = .typedef(substitute(t, from, to))
        case .function(let f): d.body = .function(substituteProto(f, from, to))
        case .enumeration: break
        }
        return d
    }

    func substitute(_ t: TypeRef, _ from: String, _ to: String) -> TypeRef {
        switch t {
        case .named(let n): return n == from ? .named(to) : t
        case .pointer(let p): return .pointer(substitute(p, from, to))
        case .array(let e, let c): return .array(substitute(e, from, to), count: c)
        case .function(let f): return .function(substituteProto(f, from, to))
        default: return t
        }
    }

    func substituteProto(_ f: FunctionPrototype, _ from: String, _ to: String) -> FunctionPrototype {
        var f = f
        f.returnType = substitute(f.returnType, from, to)
        f.parameters = f.parameters.map { var p = $0; p.type = substitute(p.type, from, to); return p }
        return f
    }

    mutating func typeName() throws(CParseError) -> TypeRef {
        var td = false
        let spec = try specifiers(isTypedef: &td)
        guard let base = spec.type else { throw error("expected a type name") }
        let (name, t) = try declarator(base, abstract: true)
        if let name { throw error("unexpected name '\(name)' in a type name") }
        return t
    }

    mutating func prototype() throws(CParseError) -> FunctionPrototype {
        var td = false
        let spec = try specifiers(isTypedef: &td)
        guard let base = spec.type else { throw error("expected a return type") }
        let (name, t) = try declarator(base, abstract: true)
        try skipTrailingAttributes()
        guard case .function(var f) = t else { throw error("expected a function prototype such as 'int f(char *s)'") }
        f.name = name
        return f
    }

    // MARK: Specifiers

    struct Spec {
        var type: TypeRef?
        var anonymousName: String?
    }

    mutating func specifiers(isTypedef: inout Bool) throws(CParseError) -> Spec {
        var spec = Spec()
        var signed: Bool?
        var shorts = 0, longs = 0
        var sawInt = false, sawChar = false, sawVoid = false, sawFloat = false, sawDouble = false, sawBool = false
        var named: TypeRef?
        var any = false
        let start = cur
        loop: while cur.kind == .ident {
            let w = cur.text
            if w == "typedef" { isTypedef = true; pos += 1; continue }
            if ignoredKeywords.contains(w) { pos += 1; continue }
            if callingConventions.contains(w) { pendingCC = w; pos += 1; continue }
            if w == "__attribute__" || w == "__attribute" || w == "__declspec" || w == "__asm" || w == "__asm__" || w == "asm" || w == "alignas" || w == "_Alignas" {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            if named != nil || (any && !typeKeywords.contains(w)) {
                break loop  // a declarator name follows the type
            }
            switch w {
            case "void": sawVoid = true
            case "char": sawChar = true
            case "short": shorts += 1
            case "int": sawInt = true
            case "long": longs += 1
            case "float": sawFloat = true
            case "double": sawDouble = true
            case "signed", "__signed": signed = true
            case "unsigned": signed = false
            case "_Bool", "bool": sawBool = true
            case "_Complex", "__complex__": break
            case "struct", "union":
                pos += 1
                let (t, anon) = try structSpecifier(isUnion: w == "union")
                named = t
                spec.anonymousName = anon
                any = true
                continue
            case "enum":
                pos += 1
                let (t, anon) = try enumSpecifier()
                named = t
                spec.anonymousName = anon
                any = true
                continue
            default:
                if let core = CoreTypeNames.lookup(w, dm) {
                    named = core
                } else if scope.definition(named: w) != nil {
                    named = .named(w)
                } else if !any, peekToken().kind == .ident || (peekToken().kind == .punct && peekToken().text == "*") {
                    throw error("unknown type '\(w)'")
                } else {
                    break loop
                }
            }
            any = true
            pos += 1
        }
        if let named {
            if sawVoid || sawChar || shorts > 0 || longs > 0 || sawInt || sawFloat || sawDouble || sawBool || signed != nil {
                throw error("conflicting type specifiers", at: start)
            }
            spec.type = named
            return spec
        }
        guard any else { return spec }
        if sawVoid { spec.type = .void }
        else if sawBool { spec.type = .bool }
        else if sawFloat { spec.type = .float(size: 4) }
        else if sawDouble { spec.type = .float(size: longs > 0 ? 16 : 8) }
        else if sawChar { spec.type = signed == nil ? .char : .int(size: 1, signed: signed!) }
        else if shorts > 0 { spec.type = .int(size: 2, signed: signed ?? true) }
        else if longs >= 2 { spec.type = .int(size: 8, signed: signed ?? true) }
        else if longs == 1 { spec.type = .int(size: dm.longSize, signed: signed ?? true) }
        else { spec.type = .int(size: 4, signed: signed ?? true) }
        return spec
    }

    mutating func structSpecifier(isUnion: Bool) throws(CParseError) -> (TypeRef, String?) {
        var packed = false
        var forcedAlign: Int?
        try attributes(packed: &packed, aligned: &forcedAlign)
        var name: String?
        var anon: String?
        if cur.kind == .ident { name = next().text }
        try attributes(packed: &packed, aligned: &forcedAlign)
        guard isPunct("{") else {
            guard let name else { throw error("expected a structure name or '{'") }
            // Reference or forward declaration: create an opaque type when unknown.
            if scope.definition(named: name) == nil {
                scope.define(TypeDefinition(name: name, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                                  : .structure(.init(size: 0, alignment: 1, members: []))))
            }
            return (.named(name), nil)
        }
        let open = next()
        if name == nil {
            anonCounter += 1
            anon = "anon_\(isUnion ? "union" : "struct")_\(anonCounter)"
            name = anon
        }
        let typeName = name!
        // Register a stub first so members may point at the type being defined.
        if scope.defined[typeName] == nil || scope.defined[typeName]?.layout?.isOpaque == true {
            scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(.init(size: 0, alignment: 1, members: []))
                                                                  : .structure(.init(size: 0, alignment: 1, members: []))))
        }
        var members: [Member] = []
        var flatten: [String: String] = [:]  // placeholder member → anonymous aggregate to inline
        while !isPunct("}") {
            guard cur.kind != .end else { throw error("unterminated '{' (opened at \(open.line):\(open.column))") }
            if accept(";") { continue }
            var td = false
            let memberStart = cur
            let spec = try specifiers(isTypedef: &td)
            guard let base = spec.type else { throw error("expected a member type") }
            if isPunct(";"), let anonMember = spec.anonymousName {
                // C11 anonymous struct/union member: its members belong to the parent.
                pos += 1
                let placeholder = "\u{1}flatten\(members.count)"
                flatten[placeholder] = anonMember
                members.append(Member(name: placeholder, offset: 0, type: .named(anonMember)))
                continue
            }
            repeat {
                if accept(":") {
                    // Unnamed bitfield (padding).
                    let width = try constantExpression()
                    members.append(Member(name: "_pad\(members.count)", offset: 0, type: base, bitSize: Int(width)))
                    continue
                }
                let (mname, t) = try declarator(base, abstract: false)
                guard let mname else { throw error("expected a member name", at: memberStart) }
                var bits: Int?
                if accept(":") {
                    let w = try constantExpression()
                    guard w >= 0, w <= 128 else { throw error("invalid bitfield width \(w)") }
                    bits = Int(w)
                }
                try skipTrailingAttributes()
                var finalType = t
                if case .named(let n) = t, let anonName = spec.anonymousName, n == anonName, scope.defined[anonName] != nil {
                    // Give nested anonymous aggregates a stable name: parent_member.
                    let newName = uniqueName("\(typeName)_\(mname)")
                    if var d = scope.defined[anonName] {
                        scope.remove(anonName)
                        d.name = newName
                        scope.define(d)
                    }
                    finalType = .named(newName)
                }
                if case .function = finalType { throw error("member '\(mname)' cannot have a function type") }
                members.append(Member(name: mname, offset: 0, type: finalType, bitSize: bits))
            } while accept(",")
            try expect(";")
        }
        pos += 1  // '}'
        try attributes(packed: &packed, aligned: &forcedAlign)
        // Explicit gap fillers printed by CRender (`undefined1 _gap_0x4[2];`) keep their space but
        // are not members.
        let layout: StructLayout
        do throws(TypeLayoutError) {
            let laid = try isUnion ? scope.layoutUnion(members, packed: packed) : scope.layoutStruct(members, packed: packed, alignment: forcedAlign)
            layout = finishLayout(laid, flatten: flatten)
        } catch {
            throw self.error("in \(isUnion ? "union" : "struct") \(typeName): \(error)", at: open)
        }
        scope.define(TypeDefinition(name: typeName, body: isUnion ? .union(layout) : .structure(layout)))
        return (.named(typeName), anon)
    }

    func finishLayout(_ l: StructLayout, flatten: [String: String]) -> StructLayout {
        var out = l
        var members: [Member] = []
        for m in l.members {
            if m.name.hasPrefix("_gap_"), case .array(.undefined, _) = m.type { continue }
            if m.name.hasPrefix("_gap_"), case .undefined = m.type { continue }
            if let anon = flatten[m.name] {
                if let inner = scope.defined[anon]?.layout {
                    for var im in inner.members { im.offset += m.offset; members.append(im) }
                }
                scope.remove(anon)
                continue
            }
            members.append(m)
        }
        out.members = members
        return out
    }

    func uniqueName(_ base: String) -> String {
        var n = base, k = 1
        while scope.definition(named: n) != nil { k += 1; n = "\(base)_\(k)" }
        return n
    }

    mutating func enumSpecifier() throws(CParseError) -> (TypeRef, String?) {
        var packed = false
        var al: Int?
        try attributes(packed: &packed, aligned: &al)
        var name: String?
        if cur.kind == .ident { name = next().text }
        var fixed: TypeRef?
        if accept(":") {
            var td = false
            fixed = try specifiers(isTypedef: &td).type
        }
        guard isPunct("{") else {
            guard let name else { throw error("expected an enum name or '{'") }
            if scope.definition(named: name) == nil {
                let size = fixed.flatMap { scope.sizeIfKnown($0) } ?? dm.enumSize
                scope.define(TypeDefinition(name: name, body: .enumeration(.init(size: size, signed: true, values: []))))
            }
            return (.named(name), nil)
        }
        pos += 1
        var values: [EnumLayout.Value] = []
        var nextValue: Int64 = 0
        while !isPunct("}") {
            guard cur.kind == .ident else { throw error("expected an enumerator name") }
            let n = next().text
            try skipTrailingAttributes()
            if accept("=") { nextValue = try constantExpression() }
            values.append(.init(name: n, value: nextValue))
            constants[n] = nextValue
            nextValue &+= 1
            if !accept(",") { break }
        }
        try expect("}")
        try attributes(packed: &packed, aligned: &al)
        var anon: String?
        let typeName: String
        if let name { typeName = name } else { anonCounter += 1; typeName = "anon_enum_\(anonCounter)"; anon = typeName }
        let negative = values.contains { $0.value < 0 }
        let wide = values.contains { $0.value > Int64(UInt32.max) || $0.value < Int64(Int32.min) }
        var size = fixed.flatMap { scope.sizeIfKnown($0) } ?? (wide ? 8 : dm.enumSize)
        if packed { size = values.allSatisfy { $0.value >= -128 && $0.value <= 255 } ? 1 : 2 }
        var signed = true
        if let f = fixed, case .int(_, let s) = scope.resolveTypedefs(f) { signed = s }
        else if !negative, values.contains(where: { $0.value > Int64(Int32.max) }) { signed = false }
        scope.define(TypeDefinition(name: typeName, body: .enumeration(.init(size: size, signed: signed, values: values))))
        return (.named(typeName), anon)
    }

    // MARK: Declarators

    /// Parse a (possibly abstract) declarator applied to `base`.
    mutating func declarator(_ base: TypeRef, abstract: Bool) throws(CParseError) -> (String?, TypeRef) {
        var t = base
        while true {
            if accept("*") || accept("^") {  // blocks are treated as pointers
                t = .pointer(t)
                while cur.kind == .ident, ignoredKeywords.contains(cur.text) || callingConventions.contains(cur.text) {
                    if callingConventions.contains(cur.text) { pendingCC = cur.text }
                    pos += 1
                }
                continue
            }
            if cur.kind == .ident, ignoredKeywords.contains(cur.text) { pos += 1; continue }
            if cur.kind == .ident, callingConventions.contains(cur.text) { pendingCC = cur.text; pos += 1; continue }
            if isIdent("__attribute__") || isIdent("__attribute") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
        var name: String?
        var inner: (String?, TypeRef)?
        let hole = "\u{0}hole"
        if isPunct("("), isGroupingParen(abstract: abstract) {
            pos += 1
            inner = try declarator(.named(hole), abstract: abstract)
            try expect(")")
        } else if cur.kind == .ident, !isIdent("__attribute__"), !isIdent("__asm"), !isIdent("__asm__") {
            name = next().text
        }
        // Suffixes: arrays and parameter lists, applied right to left.
        var suffixes: [Suffix] = []
        while true {
            if accept("[") {
                if accept("]") { suffixes.append(.array(0)); continue }
                while cur.kind == .ident, ignoredKeywords.contains(cur.text) { pos += 1 }
                let n = try constantExpression()
                guard n >= 0 else { throw error("negative array size") }
                try expect("]")
                suffixes.append(.array(Int(n)))
                continue
            }
            if isPunct("(") {
                pos += 1
                suffixes.append(.function(try parameters()))
                continue
            }
            break
        }
        for s in suffixes.reversed() {
            switch s {
            case .array(let n): t = .array(t, count: n)
            case .function(var f):
                f.returnType = t
                if let cc = pendingCC { f.callingConvention = cc; pendingCC = nil }
                t = .function(f)
            }
        }
        if let (innerName, innerType) = inner {
            return (innerName, substitute(innerType, hole, placeholderFor: t))
        }
        return (name, t)
    }

    enum Suffix { case array(Int), function(FunctionPrototype) }

    func substitute(_ t: TypeRef, _ hole: String, placeholderFor value: TypeRef) -> TypeRef {
        switch t {
        case .named(let n): return n == hole ? value : t
        case .pointer(let p): return .pointer(substitute(p, hole, placeholderFor: value))
        case .array(let e, let c): return .array(substitute(e, hole, placeholderFor: value), count: c)
        case .function(var f):
            f.returnType = substitute(f.returnType, hole, placeholderFor: value)
            return .function(f)
        default: return t
        }
    }

    func isGroupingParen(abstract: Bool) -> Bool {
        let n = peekToken()
        if n.kind == .punct { return n.text == "*" || n.text == "^" || n.text == "(" }
        if n.kind == .ident {
            if callingConventions.contains(n.text) || ignoredKeywords.contains(n.text) { return true }
            if abstract { return false }
            return CoreTypeNames.lookup(n.text, dm) == nil && scope.definition(named: n.text) == nil && !typeKeywords.contains(n.text)
        }
        return false
    }

    /// Parameter list after '('. Arrays and functions decay to pointers.
    mutating func parameters() throws(CParseError) -> FunctionPrototype {
        var f = FunctionPrototype(returnType: .void)
        if accept(")") { return f }  // `f()`: unspecified; treated as no parameters
        if isIdent("void"), peekToken().kind == .punct, peekToken().text == ")" { pos += 2; return f }
        while true {
            if accept("...") { f.variadic = true; break }
            var td = false
            let spec = try specifiers(isTypedef: &td)
            guard let base = spec.type else { throw error("expected a parameter type") }
            var (pname, t) = try declarator(base, abstract: true)
            try skipTrailingAttributes()
            switch t {
            case .array(let e, _): t = .pointer(e)
            case .function: t = .pointer(t)
            default: break
            }
            f.parameters.append(.init(name: pname, type: t))
            if !accept(",") { break }
        }
        try expect(")")
        return f
    }

    // MARK: Attributes and skipping

    mutating func attributes(packed: inout Bool, aligned: inout Int?) throws(CParseError) {
        while isIdent("__attribute__") || isIdent("__attribute") || isIdent("__declspec") || isIdent("alignas") || isIdent("_Alignas") {
            let kw = next().text
            guard isPunct("(") else { continue }
            let start = pos
            try skipBalanced(open: "(", close: ")")
            let inner = tokens[start..<pos].map(\.text)
            if inner.contains("packed") || inner.contains("__packed__") { packed = true }
            if kw == "alignas" || kw == "_Alignas", let n = tokens[start..<pos].first(where: { $0.kind == .number }) { aligned = Int(n.value) }
            if let i = inner.firstIndex(where: { $0 == "aligned" || $0 == "__aligned__" }) {
                let rest = tokens[(start + i)..<pos]
                if let n = rest.first(where: { $0.kind == .number }) { aligned = Int(n.value) } else { aligned = 16 }
            }
        }
    }

    mutating func skipTrailingAttributes() throws(CParseError) {
        while cur.kind == .ident {
            let w = cur.text
            if w == "__attribute__" || w == "__attribute" || w == "__asm" || w == "__asm__" || w == "asm" || w.hasPrefix("__") && peekToken().text == "(" && peekToken().kind == .punct {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            if ignoredKeywords.contains(w) || w.hasPrefix("__") && w.uppercased() == w || w.hasPrefix("API_") || w.hasSuffix("_AVAILABLE") || w.hasSuffix("_DEPRECATED") {
                pos += 1
                if isPunct("(") { try skipBalanced(open: "(", close: ")") }
                continue
            }
            break
        }
    }

    mutating func skipBalanced(open: String, close: String) throws(CParseError) {
        let start = cur
        var depth = 0
        repeat {
            if cur.kind == .end { throw error("unbalanced '\(open)'", at: start) }
            if isPunct(open) { depth += 1 } else if isPunct(close) { depth -= 1 }
            pos += 1
        } while depth > 0
    }

    mutating func skipInitializer() throws(CParseError) {
        var depth = 0
        while cur.kind != .end {
            if depth == 0, isPunct(",") || isPunct(";") { return }
            if isPunct("{") || isPunct("(") || isPunct("[") { depth += 1 }
            if isPunct("}") || isPunct(")") || isPunct("]") { depth -= 1 }
            pos += 1
        }
    }

    // MARK: Constant expressions

    mutating func constantExpression() throws(CParseError) -> Int64 { try conditional() }

    mutating func conditional() throws(CParseError) -> Int64 {
        let c = try binary(0)
        guard accept("?") else { return c }
        let a = try conditional()
        try expect(":")
        let b = try conditional()
        return c != 0 ? a : b
    }

    static let precedence: [[String]] = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">="], ["<<", ">>"], ["+", "-"], ["*", "/", "%"]]

    mutating func binary(_ level: Int) throws(CParseError) -> Int64 {
        guard level < Self.precedence.count else { return try unary() }
        var lhs = try binary(level + 1)
        while cur.kind == .punct, Self.precedence[level].contains(cur.text) {
            let op = next()
            let rhs = try binary(level + 1)
            switch op.text {
            case "||": lhs = (lhs != 0 || rhs != 0) ? 1 : 0
            case "&&": lhs = (lhs != 0 && rhs != 0) ? 1 : 0
            case "|": lhs |= rhs
            case "^": lhs ^= rhs
            case "&": lhs &= rhs
            case "==": lhs = lhs == rhs ? 1 : 0
            case "!=": lhs = lhs != rhs ? 1 : 0
            case "<": lhs = lhs < rhs ? 1 : 0
            case ">": lhs = lhs > rhs ? 1 : 0
            case "<=": lhs = lhs <= rhs ? 1 : 0
            case ">=": lhs = lhs >= rhs ? 1 : 0
            case "<<": lhs = rhs >= 0 && rhs < 64 ? lhs << rhs : 0
            case ">>": lhs = rhs >= 0 && rhs < 64 ? lhs >> rhs : 0
            case "+": lhs = lhs &+ rhs
            case "-": lhs = lhs &- rhs
            case "*": lhs = lhs &* rhs
            case "/", "%":
                guard rhs != 0 else { throw error("division by zero in constant expression", at: op) }
                lhs = op.text == "/" ? lhs / rhs : lhs % rhs
            default: break
            }
        }
        return lhs
    }

    mutating func unary() throws(CParseError) -> Int64 {
        if accept("-") { return 0 &- (try unary()) }
        if accept("+") { return try unary() }
        if accept("~") { return ~(try unary()) }
        if accept("!") { return (try unary()) == 0 ? 1 : 0 }
        if isIdent("sizeof") || isIdent("_Alignof") || isIdent("alignof") || isIdent("__alignof__") {
            let isSize = next().text == "sizeof"
            let parenthesised = accept("(")
            let at = cur
            let t = try typeName()
            if parenthesised { try expect(")") }
            do throws(TypeLayoutError) {
                return Int64(try isSize ? scope.size(of: t) : scope.alignment(of: t))
            } catch {
                throw self.error("\(error)", at: at)
            }
        }
        if accept("(") {
            // Cast or parenthesised expression.
            if startsTypeName() {
                _ = try typeName()
                try expect(")")
                return try unary()
            }
            let v = try constantExpression()
            try expect(")")
            return v
        }
        let t = cur
        switch t.kind {
        case .number:
            pos += 1
            guard CLexer.parseInteger(t.text) != nil else { throw error("expected an integer constant, found '\(t.text)'", at: t) }
            return t.value
        case .char:
            pos += 1
            return t.value
        case .ident:
            if let v = constants[t.text] { pos += 1; return v }
            throw error("'\(t.text)' is not a known constant", at: t)
        default:
            throw error(t.kind == .end ? "expected a constant expression" : "unexpected '\(t.text)' in constant expression", at: t)
        }
    }

    func startsTypeName() -> Bool {
        guard cur.kind == .ident else { return false }
        let w = cur.text
        return typeKeywords.contains(w) || ignoredKeywords.contains(w) || CoreTypeNames.lookup(w, dm) != nil || scope.definition(named: w) != nil
    }
}
