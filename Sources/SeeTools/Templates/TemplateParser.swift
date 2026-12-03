public import SeeCore
import Foundation

// Binary templates (docs/binary-templates.md): a practical subset of 010 Editor's `.bt`
// language. This file holds the lexer, the AST and the parser; `TemplateRunner` executes it.

// MARK: - Tokens

struct TToken: Sendable, Equatable {
    enum Kind: Sendable, Equatable { case ident, number, float, string, char, punct, eof }
    var kind: Kind
    var text: String
    var number: UInt64 = 0
    var double: Double = 0
    var line: Int
}

struct TLexer {
    /// `includeDirectory` resolves relative `#include "file.bt"` paths (each included file's own
    /// directory for nested includes).
    static func tokenize(_ source: String, includeDirectory: URL? = nil, depth: Int = 0) throws(SeeError) -> [TToken] {
        let s = Array(source.unicodeScalars)
        var i = 0, line = 1
        var out: [TToken] = []
        func peek(_ k: Int = 0) -> Unicode.Scalar? { i + k < s.count ? s[i + k] : nil }
        func isIdentStart(_ c: Unicode.Scalar) -> Bool { c == "_" || CharacterSet.letters.contains(c) }
        func isIdent(_ c: Unicode.Scalar) -> Bool { isIdentStart(c) || CharacterSet.decimalDigits.contains(c) }
        let puncts3 = ["<<=", ">>="]
        let puncts2 = ["<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--", "->", "::"]
        while i < s.count {
            let c = s[i]
            if c == "\n" { line += 1; i += 1; continue }
            if c == " " || c == "\t" || c == "\r" { i += 1; continue }
            // Comments
            if c == "/", peek(1) == "/" { while i < s.count, s[i] != "\n" { i += 1 }; continue }
            if c == "/", peek(1) == "*" {
                i += 2
                while i < s.count, !(s[i] == "*" && peek(1) == "/") { if s[i] == "\n" { line += 1 }; i += 1 }
                i += 2
                continue
            }
            // Preprocessor lines: `#include` splices the file's tokens in; others (#define,
            // #pragma) are ignored.
            if c == "#" {
                var directive = ""
                while i < s.count, s[i] != "\n" { directive.unicodeScalars.append(s[i]); i += 1 }
                if let file = Self.includePath(directive) {
                    out += try include(file, from: includeDirectory, depth: depth, line: line)
                }
                continue
            }
            if isIdentStart(c) {
                var t = ""
                while i < s.count, isIdent(s[i]) { t.unicodeScalars.append(s[i]); i += 1 }
                out.append(TToken(kind: .ident, text: t, line: line))
                continue
            }
            if CharacterSet.decimalDigits.contains(c) {
                var t = ""
                while i < s.count, isIdent(s[i]) || s[i] == "." { t.unicodeScalars.append(s[i]); i += 1 }
                let lower = t.lowercased()
                var body = lower
                if !body.contains(".") { while let last = body.last, last == "u" || last == "l" { body.removeLast() } }
                if body.hasPrefix("0x"), let v = UInt64(body.dropFirst(2), radix: 16) {
                    out.append(TToken(kind: .number, text: t, number: v, line: line))
                } else if body.hasPrefix("0b"), let v = UInt64(body.dropFirst(2), radix: 2) {
                    out.append(TToken(kind: .number, text: t, number: v, line: line))
                } else if body.contains(".") || (body.contains("e") && !body.hasPrefix("0x")) {
                    var f = body
                    if f.hasSuffix("f") { f.removeLast() }
                    guard let d = Double(f) else { throw .malformed("line \(line): bad number '\(t)'") }
                    out.append(TToken(kind: .float, text: t, double: d, line: line))
                } else if body.count > 1, body.hasPrefix("0"), body.allSatisfy({ "01234567".contains($0) }), let v = UInt64(body.dropFirst(), radix: 8) {
                    out.append(TToken(kind: .number, text: t, number: v, line: line))
                } else if let v = UInt64(body) {
                    out.append(TToken(kind: .number, text: t, number: v, line: line))
                } else {
                    throw .malformed("line \(line): bad number '\(t)'")
                }
                continue
            }
            if c == "\"" || c == "'" {
                let quote = c
                i += 1
                var t = ""
                while i < s.count, s[i] != quote {
                    var ch = s[i]
                    if ch == "\n" { throw .malformed("line \(line): unterminated literal") }
                    if ch == "\\", i + 1 < s.count {
                        i += 1
                        switch s[i] {
                        case "n": ch = "\n"
                        case "t": ch = "\t"
                        case "r": ch = "\r"
                        case "0": ch = "\0"
                        case "x":
                            var hex = ""
                            while i + 1 < s.count, hex.count < 2, CharacterSet(charactersIn: "0123456789abcdefABCDEF").contains(s[i + 1]) {
                                i += 1
                                hex.unicodeScalars.append(s[i])
                            }
                            ch = Unicode.Scalar(UInt8(hex, radix: 16) ?? 0)
                        default: ch = s[i]
                        }
                    }
                    t.unicodeScalars.append(ch)
                    i += 1
                }
                guard i < s.count else { throw .malformed("line \(line): unterminated literal") }
                i += 1
                if quote == "'" {
                    let v = t.unicodeScalars.reduce(UInt64(0)) { ($0 << 8) | UInt64($1.value & 0xff) }
                    out.append(TToken(kind: .char, text: t, number: v, line: line))
                } else {
                    // Adjacent string literals concatenate.
                    if let last = out.last, last.kind == .string { out[out.count - 1].text += t } else {
                        out.append(TToken(kind: .string, text: t, line: line))
                    }
                }
                continue
            }
            let rest3 = String(String.UnicodeScalarView(s[i..<min(s.count, i + 3)]))
            if let p = puncts3.first(where: { rest3.hasPrefix($0) }) {
                out.append(TToken(kind: .punct, text: p, line: line)); i += 3; continue
            }
            if let p = puncts2.first(where: { rest3.hasPrefix($0) }) {
                out.append(TToken(kind: .punct, text: p, line: line)); i += 2; continue
            }
            if "+-*/%<>=!&|^~?:;,.()[]{}".unicodeScalars.contains(c) {
                out.append(TToken(kind: .punct, text: String(c), line: line)); i += 1; continue
            }
            throw .malformed("line \(line): unexpected character '\(c)'")
        }
        out.append(TToken(kind: .eof, text: "", line: line))
        return out
    }
}

// MARK: - AST

indirect enum TExpr: Sendable {
    case int(Int64)
    case double(Double)
    case string(String)
    case name(String)
    case member(TExpr, String)
    case index(TExpr, TExpr)
    case call(String, [TExpr])
    case unary(String, TExpr)
    case binary(String, TExpr, TExpr)
    case ternary(TExpr, TExpr, TExpr)
    case assign(String, TExpr, TExpr)        // op ("=", "+=", …), target, value
    case incDec(String, TExpr, prefix: Bool)
    case sizeofType(TTypeRef)
    /// Array initialiser `{ 1, 2, 3 }` (local arrays only).
    case list([TExpr])
}

/// A type as written: a name plus `unsigned`/`signed` qualifiers already folded in.
struct TTypeRef: Sendable, Hashable {
    var name: String
}

struct TAttributes: Sendable {
    var format: String?
    var comment: String?
    var displayName: String?
    var hidden = false
    var color: String?
}

struct TDeclarator: Sendable {
    var name: String
    /// nil = scalar; `.some(nil)` = `[]` (only for `char s[]` → zero-terminated); `.some(e)` = array.
    var array: TExpr??
    var initial: TExpr?
    /// Arguments of a parameterised struct: `CHUNK c(len);`.
    var args: [TExpr] = []
    /// Bitfield width: `int flag : 1;`.
    var bits: TExpr?
    var attributes: TAttributes
    var line: Int
}

struct TEnumDef: Sendable {
    var name: String
    var base: TTypeRef
    var cases: [(String, TExpr?)]
}

struct TStructDef: Sendable {
    var name: String
    var isUnion: Bool
    var parameters: [(TTypeRef, String)]
    var body: [TStmt]
}

indirect enum TStmt: Sendable {
    case declare(TTypeRef, [TDeclarator])
    case local(TTypeRef, [TDeclarator])
    case defineStruct(TStructDef)
    case defineEnum(TEnumDef)
    case typedef(TTypeRef, String, array: TExpr?)
    case expr(TExpr)
    case block([TStmt])
    case `if`(TExpr, TStmt, TStmt?)
    case `while`(TExpr, TStmt)
    case doWhile(TStmt, TExpr)
    case `for`(TStmt?, TExpr?, TExpr?, TStmt)
    case `switch`(TExpr, [(TExpr?, [TStmt])])
    case `break`
    case `continue`
    case `return`(TExpr?)
    case function(String, [(TTypeRef, String)], [TStmt])
    case empty
}

extension TLexer {
    /// The file named by `#include "x.bt"` or `#include <x.bt>`; nil for other directives.
    static func includePath(_ directive: String) -> String? {
        let d = directive.dropFirst().trimmingCharacters(in: .whitespaces)
        guard d.hasPrefix("include") else { return nil }
        let rest = d.dropFirst("include".count).trimmingCharacters(in: .whitespaces)
        guard let open = rest.first, open == "\"" || open == "<" else { return nil }
        let close: Character = open == "<" ? ">" : "\""
        let body = rest.dropFirst()
        guard let end = body.firstIndex(of: close) else { return nil }
        return String(body[..<end])
    }

    static func include(_ path: String, from dir: URL?, depth: Int, line: Int) throws(SeeError) -> [TToken] {
        guard depth < 16 else { throw .malformed("line \(line): #include nested too deeply (\(path))") }
        let expanded = (path as NSString).expandingTildeInPath
        let url = expanded.hasPrefix("/") ? URL(fileURLWithPath: expanded)
            : (dir ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath)).appendingPathComponent(expanded)
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            throw .malformed("line \(line): cannot read #include \"\(path)\" (looked in \(url.deletingLastPathComponent().path))")
        }
        var toks: [TToken]
        do throws(SeeError) { toks = try tokenize(text, includeDirectory: url.deletingLastPathComponent(), depth: depth + 1) } catch {
            throw .malformed("\(url.lastPathComponent): \(error.message)")
        }
        if toks.last?.kind == .eof { toks.removeLast() }
        return toks
    }
}

// MARK: - Parser

struct TParser {
    private var toks: [TToken]
    private var p = 0
    /// Type names known so far (builtins, structs, enums, typedefs).
    private var types: Set<String>
    private var functions: Set<String> = []

    static let builtinTypes: Set<String> = [
        "char", "uchar", "byte", "ubyte", "UCHAR", "CHAR", "BYTE", "UBYTE", "int8", "uint8", "int8_t", "uint8_t",
        "short", "ushort", "int16", "uint16", "SHORT", "USHORT", "WORD", "int16_t", "uint16_t",
        "int", "uint", "long", "ulong", "int32", "uint32", "INT", "UINT", "LONG", "ULONG", "DWORD", "int32_t", "uint32_t",
        "int64", "uint64", "quad", "uquad", "INT64", "UINT64", "QUAD", "UQUAD", "QWORD", "int64_t", "uint64_t", "__int64", "__uint64",
        "float", "FLOAT", "double", "DOUBLE", "hfloat", "string", "wstring", "wchar_t", "void", "bool", "boolean",
        "time_t", "DOSDATE", "DOSTIME", "GUID",
    ]

    init(_ toks: [TToken]) {
        self.toks = toks
        types = Self.builtinTypes
    }

    static func parse(_ source: String, includeDirectory: URL? = nil) throws(SeeError) -> [TStmt] {
        var parser = TParser(try TLexer.tokenize(source, includeDirectory: includeDirectory))
        var out: [TStmt] = []
        while parser.cur.kind != .eof { out.append(try parser.statement()) }
        return out
    }

    private var cur: TToken { toks[p] }
    private func at(_ k: Int) -> TToken { toks[min(p + k, toks.count - 1)] }
    private func isP(_ t: String) -> Bool { cur.kind == .punct && cur.text == t }
    private func isK(_ t: String) -> Bool { cur.kind == .ident && cur.text == t }
    private mutating func advance() -> TToken { let t = toks[p]; if p < toks.count - 1 { p += 1 }; return t }
    private func fail(_ msg: String) -> SeeError { .malformed("line \(cur.line): \(msg)") }

    private mutating func expect(_ t: String) throws(SeeError) {
        guard cur.text == t, cur.kind == .punct || cur.kind == .ident else { throw fail("expected '\(t)', found '\(cur.text.isEmpty ? "end of file" : cur.text)'") }
        _ = advance()
    }
    private mutating func accept(_ t: String) -> Bool {
        if cur.text == t, cur.kind == .punct || cur.kind == .ident { _ = advance(); return true }
        return false
    }
    private mutating func ident() throws(SeeError) -> String {
        guard cur.kind == .ident else { throw fail("expected a name, found '\(cur.text)'") }
        return advance().text
    }

    /// True when the tokens at the cursor start a type (`unsigned int`, `struct X`, `MYTYPE`).
    private func startsType(_ k: Int = 0) -> Bool {
        let t = at(k)
        guard t.kind == .ident else { return false }
        if ["unsigned", "signed", "const", "struct", "union", "enum"].contains(t.text) { return true }
        return types.contains(t.text)
    }

    private mutating func typeRef() throws(SeeError) -> TTypeRef {
        while accept("const") {}
        var unsigned: Bool?
        if accept("unsigned") { unsigned = true } else if accept("signed") { unsigned = false }
        if accept("struct") || accept("union") || accept("enum") { return TTypeRef(name: try ident()) }
        var name: String
        if cur.kind == .ident, types.contains(cur.text) { name = advance().text }
        else if unsigned != nil { name = "int" }
        else { throw fail("unknown type '\(cur.text)'") }
        // `long long`, `unsigned long int`
        if name == "long", accept("long") { name = "int64" }
        if (name == "short" || name == "long"), isK("int") { _ = advance() }
        if let unsigned {
            let u: [String: String] = ["char": "uchar", "short": "ushort", "int": "uint", "long": "uint", "int64": "uint64"]
            let sgn: [String: String] = ["char": "char", "short": "short", "int": "int", "long": "int", "int64": "int64"]
            name = (unsigned ? u[name] : sgn[name]) ?? name
        }
        return TTypeRef(name: name)
    }

    // MARK: Statements

    private mutating func statement() throws(SeeError) -> TStmt {
        if isP(";") { _ = advance(); return .empty }
        if isP("{") { return .block(try block()) }
        if cur.kind == .ident {
            switch cur.text {
            case "if":
                _ = advance(); try expect("(")
                let c = try expression(); try expect(")")
                let t = try statement()
                let e: TStmt? = accept("else") ? try statement() : nil
                return .if(c, t, e)
            case "while":
                _ = advance(); try expect("(")
                let c = try expression(); try expect(")")
                return .while(c, try statement())
            case "do":
                _ = advance()
                let b = try statement()
                try expect("while"); try expect("(")
                let c = try expression(); try expect(")"); _ = accept(";")
                return .doWhile(b, c)
            case "for":
                _ = advance(); try expect("(")
                var initial: TStmt?
                if !isP(";") {
                    if isK("local") { initial = try localDecl() } else if startsType(), at(1).kind == .ident, !isP("(") {
                        initial = .local(try typeRef(), try declarators(allowInit: true))
                    } else { initial = .expr(try expression()) }
                }
                try expect(";")
                let cond: TExpr? = isP(";") ? nil : try expression()
                try expect(";")
                let step: TExpr? = isP(")") ? nil : try expression()
                try expect(")")
                return .for(initial, cond, step, try statement())
            case "switch":
                _ = advance(); try expect("(")
                let e = try expression(); try expect(")"); try expect("{")
                var cases: [(TExpr?, [TStmt])] = []
                while !isP("}") {
                    let label: TExpr?
                    if accept("case") { label = try expression() } else { try expect("default"); label = nil }
                    try expect(":")
                    var body: [TStmt] = []
                    while !isP("}"), !isK("case"), !isK("default") { body.append(try statement()) }
                    cases.append((label, body))
                }
                try expect("}")
                return .switch(e, cases)
            case "break": _ = advance(); try expect(";"); return .break
            case "continue": _ = advance(); try expect(";"); return .continue
            case "return":
                _ = advance()
                let e: TExpr? = isP(";") ? nil : try expression()
                try expect(";")
                return .return(e)
            case "local": return try localDecl()
            case "typedef": return try typedef()
            case "struct", "union":
                if at(1).kind == .punct && at(1).text == "{" || at(2).kind == .punct && (at(2).text == "{" || at(2).text == "(") {
                    let def = try structDef()
                    return try trailingDeclarators(.defineStruct(def), type: TTypeRef(name: def.name))
                }
            case "enum":
                if at(1).text == "<" || at(1).text == "{" || at(2).text == "{" || at(2).text == "<" {
                    let def = try enumDef()
                    return try trailingDeclarators(.defineEnum(def), type: TTypeRef(name: def.name))
                }
            default: break
            }
            // Function definition `type name(params) { … }` or field declaration `type name…;`.
            if startsType() {
                let save = p
                _ = try typeRef()
                if cur.kind == .ident, at(1).kind == .punct, at(1).text == "(", isFunctionDefinition() {
                    let name = try ident()
                    let params = try parameterList()
                    functions.insert(name)
                    return .function(name, params, try block())
                }
                if cur.kind == .ident {
                    p = save
                    let t = try typeRef()
                    let ds = try declarators(allowInit: false)
                    try expect(";")
                    return .declare(t, ds)
                }
                p = save
            }
        }
        let e = try expression()
        try expect(";")
        return .expr(e)
    }

    /// Looks ahead from `name(` for the matching `)` followed by `{`.
    private func isFunctionDefinition() -> Bool {
        var k = 1, depth = 0
        while at(k).kind != .eof {
            let t = at(k)
            if t.kind == .punct, t.text == "(" { depth += 1 }
            if t.kind == .punct, t.text == ")" { depth -= 1; if depth == 0 { return at(k + 1).text == "{" } }
            k += 1
        }
        return false
    }

    private mutating func parameterList() throws(SeeError) -> [(TTypeRef, String)] {
        try expect("(")
        var params: [(TTypeRef, String)] = []
        if isK("void"), at(1).text == ")" { _ = advance() }
        while !isP(")") {
            let t = try typeRef()
            _ = accept("&")
            let n = try ident()
            if accept("[") { try expect("]") }
            params.append((t, n))
            if !accept(",") { break }
        }
        try expect(")")
        return params
    }

    private mutating func block() throws(SeeError) -> [TStmt] {
        try expect("{")
        var out: [TStmt] = []
        while !isP("}") {
            guard cur.kind != .eof else { throw fail("missing '}'") }
            out.append(try statement())
        }
        try expect("}")
        return out
    }

    private mutating func localDecl() throws(SeeError) -> TStmt {
        try expect("local")
        let t = try typeRef()
        let ds = try declarators(allowInit: true)
        try expect(";")
        return .local(t, ds)
    }

    private mutating func declarators(allowInit: Bool) throws(SeeError) -> [TDeclarator] {
        var out: [TDeclarator] = []
        repeat {
            let line = cur.line
            let name = try ident()
            var array: TExpr??
            if accept("[") {
                if accept("]") { array = .some(nil) } else { array = .some(try expression()); try expect("]") }
            }
            var args: [TExpr] = []
            if accept("(") {
                while !isP(")") {
                    args.append(try assignment())
                    if !accept(",") { break }
                }
                try expect(")")
            }
            var bits: TExpr?
            if accept(":") {
                if allowInit { throw fail("local variables cannot be bitfields") }
                // A number, name or parenthesised expression: `<` after it starts attributes.
                bits = try unary()
            }
            var initial: TExpr?
            if accept("=") {
                if accept("{") {
                    guard array != nil else { throw fail("'{…}' initialises arrays only") }
                    var items: [TExpr] = []
                    while !isP("}") {
                        items.append(try assignment())
                        if !accept(",") { break }
                    }
                    try expect("}")
                    initial = .list(items)
                } else {
                    initial = try assignment()
                }
            }
            if !allowInit, initial != nil { throw fail("only local variables take initialisers") }
            let attrs = try attributes()
            out.append(TDeclarator(name: name, array: array, initial: initial, args: args, bits: bits, attributes: attrs, line: line))
        } while accept(",")
        return out
    }

    /// `<format=hex, comment="…", name="…", hidden=true, fgcolor=…>`; unknown keys are ignored.
    private mutating func attributes() throws(SeeError) -> TAttributes {
        var a = TAttributes()
        guard isP("<") else { return a }
        _ = advance()
        while !isP(">") {
            guard cur.kind != .eof else { throw fail("missing '>' after attributes") }
            let key = try ident()
            var value = ""
            if accept("=") {
                // Values: identifiers, strings, numbers, or a function name; take one token.
                value = advance().text
            }
            switch key {
            case "format": a.format = value
            case "comment": a.comment = value
            case "name": a.displayName = value
            case "hidden": a.hidden = value == "true" || value.isEmpty
            case "fgcolor", "bgcolor": a.color = value
            default: break
            }
            if !accept(",") { break }
        }
        try expect(">")
        return a
    }

    private mutating func structDef() throws(SeeError) -> TStructDef {
        let isUnion = advance().text == "union"
        var name = "struct_\(p)"
        if cur.kind == .ident { name = advance().text }
        types.insert(name)
        let params: [(TTypeRef, String)] = isP("(") ? try parameterList() : []
        let body = try block()
        return TStructDef(name: name, isUnion: isUnion, parameters: params, body: body)
    }

    private mutating func enumDef() throws(SeeError) -> TEnumDef {
        try expect("enum")
        var base = TTypeRef(name: "int")
        if accept("<") { base = try typeRef(); try expect(">") }
        var name = "enum_\(p)"
        if cur.kind == .ident { name = advance().text }
        types.insert(name)
        try expect("{")
        var cases: [(String, TExpr?)] = []
        while !isP("}") {
            let n = try ident()
            let v: TExpr? = accept("=") ? try conditional() : nil
            cases.append((n, v))
            if !accept(",") { break }
        }
        try expect("}")
        return TEnumDef(name: name, base: base, cases: cases)
    }

    /// `struct X {…} a, b;` — the definition plus fields of that type.
    private mutating func trailingDeclarators(_ def: TStmt, type: TTypeRef) throws(SeeError) -> TStmt {
        if accept(";") { return def }
        let ds = try declarators(allowInit: false)
        try expect(";")
        return .block([def, .declare(type, ds)])
    }

    private mutating func typedef() throws(SeeError) -> TStmt {
        try expect("typedef")
        if isK("struct") || isK("union") {
            var def = try structDef()
            let alias = try ident()
            _ = try attributes()
            try expect(";")
            types.insert(alias)
            let original = def.name
            def.name = alias
            return .block([.defineStruct(def), .typedef(TTypeRef(name: alias), original, array: nil)])
        }
        if isK("enum") {
            var def = try enumDef()
            let alias = try ident()
            _ = try attributes()
            try expect(";")
            types.insert(alias)
            let original = def.name
            def.name = alias
            return .block([.defineEnum(def), .typedef(TTypeRef(name: alias), original, array: nil)])
        }
        let t = try typeRef()
        let alias = try ident()
        var array: TExpr?
        if accept("[") { array = try expression(); try expect("]") }
        _ = try attributes()
        try expect(";")
        types.insert(alias)
        return .typedef(t, alias, array: array)
    }

    // MARK: Expressions

    mutating func expression() throws(SeeError) -> TExpr {
        var e = try assignment()
        while accept(",") { e = .binary(",", e, try assignment()) }
        return e
    }

    private mutating func assignment() throws(SeeError) -> TExpr {
        let lhs = try conditional()
        if cur.kind == .punct, ["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="].contains(cur.text) {
            let op = advance().text
            return .assign(op, lhs, try assignment())
        }
        return lhs
    }

    private mutating func conditional() throws(SeeError) -> TExpr {
        let c = try binary(0)
        if accept("?") {
            let a = try assignment()
            try expect(":")
            return .ternary(c, a, try conditional())
        }
        return c
    }

    private static let precedence: [[String]] = [
        ["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">="], ["<<", ">>"], ["+", "-"], ["*", "/", "%"],
    ]

    private mutating func binary(_ level: Int) throws(SeeError) -> TExpr {
        guard level < Self.precedence.count else { return try unary() }
        var lhs = try binary(level + 1)
        while cur.kind == .punct, Self.precedence[level].contains(cur.text) {
            let op = advance().text
            lhs = .binary(op, lhs, try binary(level + 1))
        }
        return lhs
    }

    private mutating func unary() throws(SeeError) -> TExpr {
        if cur.kind == .punct {
            switch cur.text {
            case "-", "!", "~", "+":
                let op = advance().text
                return .unary(op, try unary())
            case "++", "--":
                let op = advance().text
                return .incDec(op, try unary(), prefix: true)
            case "(":
                // Cast: `(uint)x`
                if startsType(1), at(2).kind == .punct, at(2).text == ")" || startsType(1) && at(2).kind == .ident && at(3).text == ")" {
                    _ = advance()
                    let t = try typeRef()
                    try expect(")")
                    return .call("__cast_" + t.name, [try unary()])
                }
            default: break
            }
        }
        if isK("sizeof") {
            _ = advance()
            try expect("(")
            if startsType(), at(1).kind == .punct, at(1).text == ")" || ["unsigned", "signed", "struct", "union", "enum"].contains(cur.text) {
                let t = try typeRef()
                try expect(")")
                return .sizeofType(t)
            }
            let e = try expression()
            try expect(")")
            return .call("sizeof", [e])
        }
        return try postfix(try primary())
    }

    private mutating func postfix(_ base: TExpr) throws(SeeError) -> TExpr {
        var e = base
        while true {
            if accept(".") { e = .member(e, try ident()) }
            else if accept("->") { e = .member(e, try ident()) }
            else if accept("[") { let i = try expression(); try expect("]"); e = .index(e, i) }
            else if isP("++") || isP("--") { e = .incDec(advance().text, e, prefix: false) }
            else { return e }
        }
    }

    private mutating func primary() throws(SeeError) -> TExpr {
        let t = advance()
        switch t.kind {
        case .number, .char: return .int(Int64(bitPattern: t.number))
        case .float: return .double(t.double)
        case .string: return .string(t.text)
        case .ident:
            if t.text == "true" { return .int(1) }
            if t.text == "false" { return .int(0) }
            if isP("(") {
                _ = advance()
                var args: [TExpr] = []
                while !isP(")") {
                    args.append(try assignment())
                    if !accept(",") { break }
                }
                try expect(")")
                return .call(t.text, args)
            }
            return .name(t.text)
        case .punct where t.text == "(":
            let e = try expression()
            try expect(")")
            return e
        default:
            p -= 1
            throw fail("unexpected '\(t.text.isEmpty ? "end of file" : t.text)'")
        }
    }
}
