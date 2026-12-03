import Foundation

// MARK: AST

/// One parsed YARA rule.
public struct YARARule: Sendable {
    public var name: String
    public var namespace: String
    public var tags: [String]
    public var meta: [(key: String, value: String)]
    public var isPrivate: Bool
    public var isGlobal: Bool
    var strings: [YARAStringDef]
    var condition: YExpr
    public var stringIdentifiers: [String] { strings.map(\.id) }
}

struct YARAModifiers: Sendable, Hashable {
    var nocase = false, wide = false, ascii = false, fullword = false, isPrivate = false
    var xor: ClosedRange<Int>?
    var base64: [UInt8]?       // alphabet (64 bytes) when `base64` is present
    var base64wide: [UInt8]?
}

struct YARAStringDef: Sendable {
    enum Kind: Sendable {
        case text([UInt8])
        case hex(PNode)
        case regex(String, nocase: Bool, dotall: Bool)
    }
    var id: String
    var kind: Kind
    var modifiers: YARAModifiers
    var line: Int
}

enum YQuantifier: Sendable {
    case all, any, none
    case count(YExpr)
    case percent(YExpr)
}

enum YIterable: Sendable {
    case range(YExpr, YExpr)
    case list([YExpr])
    case expr(YExpr)
}

indirect enum YExpr: Sendable {
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string([UInt8])
    case regex(Int)
    case filesize, entrypoint
    /// `$a`, optional `at X` / `in (X..Y)`. "$" is the current string inside for…of.
    case strMatch(String, at: YExpr?, inRange: (YExpr, YExpr)?)
    case strCount(String, inRange: (YExpr, YExpr)?)
    case strOffset(String, YExpr?)
    case strLength(String, YExpr?)
    case not(YExpr)
    case defined(YExpr)
    case and(YExpr, YExpr)
    case or(YExpr, YExpr)
    case binary(String, YExpr, YExpr)
    case neg(YExpr)
    case bitNot(YExpr)
    case readInt(String, YExpr)
    /// String set as resolved identifiers. `at`/`in` apply to every string.
    case ofStrings(YQuantifier, [String], at: YExpr?, inRange: (YExpr, YExpr)?)
    case ofRules(YQuantifier, [String])
    case forOf(YQuantifier, [String], YExpr)
    case forIn(YQuantifier, [String], YIterable, YExpr)
    case ident(String)
    case member(YExpr, String)
    case index(YExpr, YExpr)
    case call(YExpr, [YExpr])
}

// MARK: Lexer

struct YToken: Sendable {
    enum Kind: Sendable, Equatable {
        case ident(String)
        case strID(String)    // $a, $, $a*
        case count(String)    // #a, #
        case offset(String)   // @a, @
        case length(String)   // !a, !
        case int(Int64)
        case double(Double)
        case text([UInt8])
        case regex(String, nocase: Bool, dotall: Bool)
        case hex(String)
        case sym(String)
        case eof
    }
    var kind: Kind
    var line: Int
}

struct YLexer {
    let s: [UInt8]
    var i = 0
    var line = 1
    var tokens: [YToken] = []

    init(_ source: String) { s = Array(source.utf8) }

    static func tokenize(_ source: String) throws(YARAError) -> [YToken] {
        var l = YLexer(source)
        try l.run()
        return l.tokens
    }

    var c: UInt8? { i < s.count ? s[i] : nil }
    func at(_ k: Int) -> UInt8? { i + k < s.count ? s[i + k] : nil }
    static func isIdent(_ c: UInt8) -> Bool { ByteSet.word.contains(c) }

    mutating func add(_ k: YToken.Kind) { tokens.append(YToken(kind: k, line: line)) }

    mutating func run() throws(YARAError) {
        while let ch = c {
            if ch == 0x0a { line += 1; i += 1; continue }
            if ch == 0x20 || ch == 0x09 || ch == 0x0d { i += 1; continue }
            if ch == UInt8(ascii: "/"), at(1) == UInt8(ascii: "/") { while let x = c, x != 0x0a { i += 1 }; continue }
            if ch == UInt8(ascii: "/"), at(1) == UInt8(ascii: "*") {
                i += 2
                while c != nil, !(c == UInt8(ascii: "*") && at(1) == UInt8(ascii: "/")) { if c == 0x0a { line += 1 }; i += 1 }
                guard c != nil else { throw YARAError("unterminated comment", line: line) }
                i += 2
                continue
            }
            // Hex string: `{` right after `$id =`.
            if ch == UInt8(ascii: "{"), tokens.count >= 2, tokens[tokens.count - 1].kind == .sym("="),
               case .strID = tokens[tokens.count - 2].kind {
                let startLine = line
                i += 1
                let st = i
                while let x = c, x != UInt8(ascii: "}") { if x == 0x0a { line += 1 }; i += 1 }
                guard c != nil else { throw YARAError("unterminated hex string", line: startLine) }
                tokens.append(YToken(kind: .hex(String(decoding: s[st..<i], as: UTF8.self)), line: startLine))
                i += 1
                continue
            }
            if ch == UInt8(ascii: "\"") { add(.text(try text())); continue }
            if ch == UInt8(ascii: "/") { try regex(); continue }
            if ch == UInt8(ascii: "$") || ch == UInt8(ascii: "#") || ch == UInt8(ascii: "@") || (ch == UInt8(ascii: "!") && at(1) != UInt8(ascii: "=")) {
                i += 1
                let st = i
                while let x = c, Self.isIdent(x) { i += 1 }
                var name = String(decoding: s[st..<i], as: UTF8.self)
                switch ch {
                case UInt8(ascii: "$"):
                    if c == UInt8(ascii: "*") { i += 1; name += "*" }
                    add(.strID("$" + name))
                case UInt8(ascii: "#"): add(.count("$" + name))
                case UInt8(ascii: "@"): add(.offset("$" + name))
                default: add(.length("$" + name))
                }
                continue
            }
            if ch >= 0x30 && ch <= 0x39 { try number(); continue }
            if Self.isIdent(ch) {
                let st = i
                while let x = c, Self.isIdent(x) { i += 1 }
                add(.ident(String(decoding: s[st..<i], as: UTF8.self)))
                continue
            }
            if i + 1 < s.count {
                let two = String(decoding: s[i...(i + 1)], as: UTF8.self)
                if ["..", "==", "!=", "<=", ">=", "<<", ">>"].contains(two) { add(.sym(two)); i += 2; continue }
            }
            if "{}()[]:=,.<>+-*\\%&|^~".utf8.contains(ch) { add(.sym(String(UnicodeScalar(ch)))); i += 1; continue }
            throw YARAError("unexpected character '\(Character(UnicodeScalar(ch)))'", line: line)
        }
        add(.eof)
    }

    mutating func text() throws(YARAError) -> [UInt8] {
        i += 1
        var out: [UInt8] = []
        while true {
            guard let ch = c, ch != 0x0a else { throw YARAError("unterminated string", line: line) }
            i += 1
            if ch == UInt8(ascii: "\"") { return out }
            if ch == UInt8(ascii: "\\") {
                guard let e = c else { throw YARAError("unterminated string", line: line) }
                i += 1
                switch e {
                case UInt8(ascii: "n"): out.append(0x0a)
                case UInt8(ascii: "r"): out.append(0x0d)
                case UInt8(ascii: "t"): out.append(0x09)
                case UInt8(ascii: "\""), UInt8(ascii: "\\"): out.append(e)
                case UInt8(ascii: "x"):
                    guard i + 2 <= s.count, let v = UInt8(String(decoding: s[i..<(i + 2)], as: UTF8.self), radix: 16) else {
                        throw YARAError("bad \\x escape", line: line)
                    }
                    i += 2
                    out.append(v)
                default: throw YARAError("unknown escape \\\(Character(UnicodeScalar(e)))", line: line)
                }
            } else {
                out.append(ch)
            }
        }
    }

    mutating func regex() throws(YARAError) {
        i += 1
        var src: [UInt8] = []
        while true {
            guard let ch = c, ch != 0x0a else { throw YARAError("unterminated regular expression", line: line) }
            i += 1
            if ch == UInt8(ascii: "/") { break }
            if ch == UInt8(ascii: "\\"), let n = c {
                i += 1
                if n == UInt8(ascii: "/") { src.append(n) } else { src.append(ch); src.append(n) }
                continue
            }
            src.append(ch)
        }
        var nocase = false, dotall = false
        while let f = c, f == UInt8(ascii: "i") || f == UInt8(ascii: "s") {
            if f == UInt8(ascii: "i") { nocase = true } else { dotall = true }
            i += 1
        }
        add(.regex(String(decoding: src, as: UTF8.self), nocase: nocase, dotall: dotall))
    }

    mutating func number() throws(YARAError) {
        let st = i
        var radix = 10
        if c == UInt8(ascii: "0"), at(1) == UInt8(ascii: "x") || at(1) == UInt8(ascii: "X") { radix = 16; i += 2 }
        else if c == UInt8(ascii: "0"), at(1) == UInt8(ascii: "o") { radix = 8; i += 2 }
        let ds = i
        while let x = c, (radix == 16 ? HexParser.nibble(x) != nil : x >= 0x30 && x <= 0x39) { i += 1 }
        if radix == 10, c == UInt8(ascii: "."), let n = at(1), n >= 0x30, n <= 0x39 {
            i += 1
            while let x = c, x >= 0x30, x <= 0x39 { i += 1 }
            add(.double(Double(String(decoding: s[st..<i], as: UTF8.self)) ?? 0))
            return
        }
        guard var v = Int64(String(decoding: s[ds..<i], as: UTF8.self), radix: radix) else {
            throw YARAError("bad number", line: line)
        }
        if c == UInt8(ascii: "K"), at(1) == UInt8(ascii: "B") { v *= 1024; i += 2 }
        else if c == UInt8(ascii: "M"), at(1) == UInt8(ascii: "B") { v *= 1024 * 1024; i += 2 }
        add(.int(v))
    }
}

// MARK: Parser

struct YParser {
    var toks: [YToken]
    var p = 0
    let namespace: String
    var imports: Set<String> = []
    var rules: [YARARule] = []
    /// Regex literals in conditions (compiled by the compiler).
    var regexes: [(String, Bool, Bool)]
    /// Rule names defined so far (all namespaces, for rule sets).
    var knownRules: [String]
    // Per-rule state
    var strings: [YARAStringDef] = []
    var anonCount = 0
    var loopVars: [Set<String>] = []
    var inForOf = 0
    /// Strings the current rule's condition references (for `strict`).
    var usedStrings: Set<String> = []
    /// Reject rules with unreferenced strings, as YARA does.
    var strict = false
    /// The rule file being parsed, then each nested `include` (relative paths resolve against
    /// the innermost file's directory, or the working directory for rule text).
    var fileStack: [URL?] = [nil]
    var includeDepth = 0

    init(_ toks: [YToken], namespace: String, regexes: [(String, Bool, Bool)], knownRules: [String]) {
        self.toks = toks
        self.namespace = namespace
        self.regexes = regexes
        self.knownRules = knownRules
    }

    var tok: YToken { toks[p] }
    var line: Int { toks[p].line }
    func err(_ m: String) -> YARAError { YARAError(m, line: line) }

    func isIdent(_ s: String, _ k: Int = 0) -> Bool {
        if p + k < toks.count, case .ident(let v) = toks[p + k].kind { return v == s }
        return false
    }
    func isSym(_ s: String, _ k: Int = 0) -> Bool { p + k < toks.count && toks[p + k].kind == .sym(s) }
    mutating func expectSym(_ s: String) throws(YARAError) {
        guard isSym(s) else { throw err("expected '\(s)'") }
        p += 1
    }
    mutating func expectIdent(_ s: String) throws(YARAError) {
        guard isIdent(s) else { throw err("expected '\(s)'") }
        p += 1
    }
    mutating func identifier() throws(YARAError) -> String {
        guard case .ident(let v) = tok.kind else { throw err("expected an identifier") }
        p += 1
        return v
    }

    static let keywords: Set<String> = ["rule", "private", "global", "meta", "strings", "condition", "import", "include", "and", "or",
                                        "not", "at", "in", "of", "for", "all", "any", "none", "them", "filesize", "entrypoint",
                                        "true", "false", "contains", "icontains", "startswith", "istartswith", "endswith",
                                        "iendswith", "iequals", "matches", "defined"]

    mutating func parseFile() throws(YARAError) {
        while tok.kind != .eof {
            if isIdent("import") {
                p += 1
                guard case .text(let t) = tok.kind else { throw err("expected module name after import") }
                p += 1
                let m = String(decoding: t, as: UTF8.self)
                guard YARAModules.known.contains(m) else { throw err("unsupported module \"\(m)\" (supported: \(YARAModules.known.sorted().joined(separator: ", ")))") }
                imports.insert(m)
            } else if isIdent("include") {
                p += 1
                guard case .text(let t) = tok.kind else { throw err("expected a file name after include") }
                try include(String(decoding: t, as: UTF8.self))
            } else if isSym(Self.endInclude) {
                p += 1
                fileStack.removeLast()
            } else {
                rules.append(try parseRule())
            }
        }
    }

    /// Marks the end of an included file's tokens.
    static let endInclude = "\u{0}end-include"

    /// Splice an included file's tokens in place of `include "path"` (the string token is at `p`).
    mutating func include(_ path: String) throws(YARAError) {
        let expanded = (path as NSString).expandingTildeInPath
        let base = fileStack.last.flatMap { $0 }?.deletingLastPathComponent()
            ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        let url = expanded.hasPrefix("/") ? URL(fileURLWithPath: expanded) : base.appendingPathComponent(expanded)
        let std = url.standardizedFileURL
        guard fileStack.count < 16 else { throw err("include nested too deeply at \(path)") }
        guard !fileStack.contains(where: { $0?.standardizedFileURL == std }) else { throw err("include cycle at \(path)") }
        guard let text = try? String(contentsOf: std, encoding: .utf8) else { throw err("cannot read included file \(std.path)") }
        var inner: [YToken]
        do throws(YARAError) { inner = try YLexer.tokenize(text) } catch {
            throw YARAError("\(std.lastPathComponent): \(error.message)", line: error.line)
        }
        if let last = inner.last, last.kind == .eof { inner.removeLast() }
        inner.append(YToken(kind: .sym(Self.endInclude), line: line))
        toks.replaceSubrange(p...p, with: inner)
        fileStack.append(std)
    }

    mutating func parseRule() throws(YARAError) -> YARARule {
        var isPrivate = false, isGlobal = false
        while isIdent("private") || isIdent("global") {
            if isIdent("private") { isPrivate = true } else { isGlobal = true }
            p += 1
        }
        try expectIdent("rule")
        let name = try identifier()
        if Self.keywords.contains(name) { throw err("'\(name)' is a keyword") }
        if rules.contains(where: { $0.name == name }) { throw err("duplicate rule '\(name)'") }
        var tags: [String] = []
        if isSym(":") {
            p += 1
            while case .ident(let t) = tok.kind { tags.append(t); p += 1 }
        }
        try expectSym("{")
        strings = []
        usedStrings = []
        anonCount = 0
        var meta: [(String, String)] = []
        if isIdent("meta") {
            p += 1
            try expectSym(":")
            while case .ident(let k) = tok.kind, isSym("=", 1) {
                p += 2
                switch tok.kind {
                case .text(let t): meta.append((k, String(decoding: t, as: UTF8.self)))
                case .int(let v): meta.append((k, String(v)))
                case .ident("true"): meta.append((k, "true"))
                case .ident("false"): meta.append((k, "false"))
                case .sym("-"):
                    p += 1
                    guard case .int(let v) = tok.kind else { throw err("bad meta value") }
                    meta.append((k, String(-v)))
                default: throw err("bad meta value for \(k)")
                }
                p += 1
            }
        }
        if isIdent("strings") {
            p += 1
            try expectSym(":")
            while case .strID = tok.kind { strings.append(try parseString()) }
        }
        try expectIdent("condition")
        try expectSym(":")
        let cond = try parseExpr()
        try expectSym("}")
        // YARA rejects a rule whose strings are not all referenced; `strict` does the same.
        if strict, let unused = strings.first(where: { !$0.id.contains("\u{1}") && !usedStrings.contains($0.id) }) {
            throw err("unreferenced string \(unused.id) in rule \(name)")
        }
        knownRules.append(name)
        return YARARule(name: name, namespace: namespace, tags: tags, meta: meta, isPrivate: isPrivate, isGlobal: isGlobal,
                        strings: strings, condition: cond)
    }

    mutating func parseString() throws(YARAError) -> YARAStringDef {
        guard case .strID(var id) = tok.kind else { throw err("expected string identifier") }
        let l = line
        if id.hasSuffix("*") { throw err("bad string identifier \(id)") }
        if id == "$" { anonCount += 1; id = "$\u{1}anon\(anonCount)" }
        else if strings.contains(where: { $0.id == id }) { throw err("duplicate string \(id)") }
        p += 1
        try expectSym("=")
        let kind: YARAStringDef.Kind
        switch tok.kind {
        case .text(let t):
            guard !t.isEmpty else { throw err("empty string \(id)") }
            kind = .text(t)
        case .hex(let h):
            do { kind = .hex(try HexParser.parse(h)) } catch { throw YARAError("\(id): \(error.message)", line: l) }
        case .regex(let r, let i, let s): kind = .regex(r, nocase: i, dotall: s)
        default: throw err("expected a text, hex or regex string for \(id)")
        }
        p += 1
        var m = YARAModifiers()
        loop: while case .ident(let mod) = tok.kind {
            switch mod {
            case "nocase": m.nocase = true
            case "wide": m.wide = true
            case "ascii": m.ascii = true
            case "fullword": m.fullword = true
            case "private": m.isPrivate = true
            case "xor":
                m.xor = 0...255
                if isSym("(", 1) {
                    p += 2
                    guard case .int(let a) = tok.kind else { throw err("xor expects a key or range") }
                    p += 1
                    var b = a
                    if isSym("-") {
                        p += 1
                        guard case .int(let v) = tok.kind else { throw err("xor expects a range") }
                        b = v
                        p += 1
                    }
                    guard (0...255).contains(a), (0...255).contains(b), a <= b else { throw err("xor range must be within 0-255") }
                    m.xor = Int(a)...Int(b)
                    guard isSym(")") else { throw err("expected ')'") }
                }
            case "base64", "base64wide":
                var alphabet = YARAStrings.base64Standard
                if isSym("(", 1) {
                    p += 2
                    guard case .text(let a) = tok.kind, a.count == 64 else { throw err("base64 alphabet must be 64 bytes") }
                    alphabet = a
                    p += 1
                    guard isSym(")") else { throw err("expected ')'") }
                }
                if mod == "base64" { m.base64 = alphabet } else { m.base64wide = alphabet }
            default: break loop
            }
            p += 1
        }
        switch kind {
        case .hex where m != YARAModifiers() && m != YARAModifiers(isPrivate: true):
            throw YARAError("\(id): hex strings accept only the private modifier", line: l)
        case .regex where m.xor != nil || m.base64 != nil || m.base64wide != nil:
            throw YARAError("\(id): xor and base64 do not apply to regular expressions", line: l)
        default: break
        }
        if (m.base64 != nil || m.base64wide != nil) && (m.nocase || m.xor != nil || m.fullword) {
            throw YARAError("\(id): base64 cannot be combined with nocase, xor or fullword", line: l)
        }
        return YARAStringDef(id: id, kind: kind, modifiers: m, line: l)
    }

    // MARK: Expressions

    mutating func parseExpr() throws(YARAError) -> YExpr { try parseOr() }

    mutating func parseOr() throws(YARAError) -> YExpr {
        var l = try parseAnd()
        while isIdent("or") { p += 1; l = .or(l, try parseAnd()) }
        return l
    }

    mutating func parseAnd() throws(YARAError) -> YExpr {
        var l = try parseNot()
        while isIdent("and") { p += 1; l = .and(l, try parseNot()) }
        return l
    }

    mutating func parseNot() throws(YARAError) -> YExpr {
        if isIdent("not") { p += 1; return .not(try parseNot()) }
        if isIdent("defined") { p += 1; return .defined(try parseNot()) }
        return try parseRelational()
    }

    static let relational: Set<String> = ["==", "!=", "<", "<=", ">", ">="]
    static let stringOps: Set<String> = ["contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals", "matches"]

    mutating func parseRelational() throws(YARAError) -> YExpr {
        var l = try parseBitOr()
        while true {
            if case .sym(let s) = tok.kind, Self.relational.contains(s) { p += 1; l = .binary(s, l, try parseBitOr()); continue }
            if case .ident(let s) = tok.kind, Self.stringOps.contains(s) { p += 1; l = .binary(s, l, try parseBitOr()); continue }
            return l
        }
    }

    mutating func parseBitOr() throws(YARAError) -> YExpr {
        var l = try parseBitXor()
        while isSym("|") { p += 1; l = .binary("|", l, try parseBitXor()) }
        return l
    }
    mutating func parseBitXor() throws(YARAError) -> YExpr {
        var l = try parseBitAnd()
        while isSym("^") { p += 1; l = .binary("^", l, try parseBitAnd()) }
        return l
    }
    mutating func parseBitAnd() throws(YARAError) -> YExpr {
        var l = try parseShift()
        while isSym("&") { p += 1; l = .binary("&", l, try parseShift()) }
        return l
    }
    mutating func parseShift() throws(YARAError) -> YExpr {
        var l = try parseAdd()
        while isSym("<<") || isSym(">>") {
            guard case .sym(let s) = tok.kind else { break }
            p += 1
            l = .binary(s, l, try parseAdd())
        }
        return l
    }
    mutating func parseAdd() throws(YARAError) -> YExpr {
        var l = try parseMul()
        while isSym("+") || isSym("-") {
            guard case .sym(let s) = tok.kind else { break }
            p += 1
            l = .binary(s, l, try parseMul())
        }
        return l
    }
    mutating func parseMul() throws(YARAError) -> YExpr {
        var l = try parseUnary()
        while isSym("*") || isSym("\\") || (isSym("%") && !isIdent("of", 1)) {
            guard case .sym(let s) = tok.kind else { break }
            p += 1
            l = .binary(s, l, try parseUnary())
        }
        return l
    }
    mutating func parseUnary() throws(YARAError) -> YExpr {
        if isSym("-") { p += 1; return .neg(try parseUnary()) }
        if isSym("~") { p += 1; return .bitNot(try parseUnary()) }
        return try parsePostfix()
    }

    mutating func parsePostfix() throws(YARAError) -> YExpr {
        var e = try parsePrimary()
        while true {
            if isSym("."), p + 1 < toks.count, case .ident(let f) = toks[p + 1].kind {
                p += 2
                e = .member(e, f)
            } else if isSym("[") {
                p += 1
                let i = try parseExpr()
                try expectSym("]")
                e = .index(e, i)
            } else if isSym("("), case .member = e {
                p += 1
                e = .call(e, try arguments())
            } else {
                return e
            }
        }
    }

    mutating func arguments() throws(YARAError) -> [YExpr] {
        var args: [YExpr] = []
        if isSym(")") { p += 1; return args }
        while true {
            args.append(try parseExpr())
            if isSym(",") { p += 1; continue }
            try expectSym(")")
            return args
        }
    }

    mutating func range() throws(YARAError) -> (YExpr, YExpr) {
        try expectSym("(")
        let a = try parseExpr()
        try expectSym("..")
        let b = try parseExpr()
        try expectSym(")")
        return (a, b)
    }

    mutating func checkString(_ id: String) throws(YARAError) {
        if id == "$" {
            guard inForOf > 0 else { throw err("'$' is only valid inside for…of") }
            return
        }
        guard strings.contains(where: { $0.id == id }) else { throw err("undefined string \(id)") }
        usedStrings.insert(id)
    }

    /// `them` or `($a, $b*)`: resolved identifiers.
    mutating func stringSet() throws(YARAError) -> [String] {
        if isIdent("them") {
            p += 1
            guard !strings.isEmpty else { throw err("'them' used in a rule without strings") }
            usedStrings.formUnion(strings.map(\.id))
            return strings.map(\.id)
        }
        try expectSym("(")
        var out: [String] = []
        while true {
            guard case .strID(let id) = tok.kind else { throw err("expected a string identifier") }
            p += 1
            if id.hasSuffix("*") {
                let prefix = String(id.dropLast())
                let m = strings.filter { $0.id.hasPrefix(prefix) && !$0.id.contains("\u{1}") }.map(\.id)
                guard !m.isEmpty else { throw err("no strings match \(id)") }
                usedStrings.formUnion(m)
                out += m
            } else {
                try checkString(id)
                out.append(id)
            }
            if isSym(",") { p += 1; continue }
            try expectSym(")")
            return out
        }
    }

    /// `(rule1, prefix*)`: rule names.
    mutating func ruleSet() throws(YARAError) -> [String] {
        try expectSym("(")
        var out: [String] = []
        while true {
            let n = try identifier()
            if isSym("*") {
                p += 1
                let m = knownRules.filter { $0.hasPrefix(n) }
                guard !m.isEmpty else { throw err("no rules match \(n)*") }
                out += m
            } else {
                guard knownRules.contains(n) else { throw err("undefined rule \(n)") }
                out.append(n)
            }
            if isSym(",") { p += 1; continue }
            try expectSym(")")
            return out
        }
    }

    /// After a quantifier: `of <set> [at X | in (a..b)]`.
    mutating func ofTail(_ q: YQuantifier) throws(YARAError) -> YExpr {
        try expectIdent("of")
        if isSym("("), p + 1 < toks.count, case .ident = toks[p + 1].kind {
            return .ofRules(q, try ruleSet())
        }
        let set = try stringSet()
        if isIdent("at") { p += 1; return .ofStrings(q, set, at: try parseUnary(), inRange: nil) }
        if isIdent("in") { p += 1; return .ofStrings(q, set, at: nil, inRange: try range()) }
        return .ofStrings(q, set, at: nil, inRange: nil)
    }

    mutating func quantifierKeyword() -> YQuantifier? {
        if isIdent("all") { p += 1; return .all }
        if isIdent("any") { p += 1; return YQuantifier.any }
        if isIdent("none") { p += 1; return YQuantifier.none }
        return nil
    }

    mutating func parsePrimary() throws(YARAError) -> YExpr {
        let t = tok
        switch t.kind {
        case .int(let v):
            p += 1
            if isIdent("of") { return try ofTail(.count(.int(v))) }
            if isSym("%"), isIdent("of", 1) { p += 1; return try ofTail(.percent(.int(v))) }
            return .int(v)
        case .double(let d): p += 1; return .double(d)
        case .text(let s): p += 1; return .string(s)
        case .regex(let r, let i, let s):
            p += 1
            regexes.append((r, i, s))
            return .regex(regexes.count - 1)
        case .strID(let id):
            p += 1
            try checkString(id)
            if isIdent("at") { p += 1; return .strMatch(id, at: try parseUnary(), inRange: nil) }
            if isIdent("in") { p += 1; return .strMatch(id, at: nil, inRange: try range()) }
            return .strMatch(id, at: nil, inRange: nil)
        case .count(let id):
            p += 1
            try checkString(id)
            if isIdent("in") { p += 1; return .strCount(id, inRange: try range()) }
            return .strCount(id, inRange: nil)
        case .offset(let id), .length(let id):
            p += 1
            try checkString(id)
            var idx: YExpr?
            if isSym("[") { p += 1; idx = try parseExpr(); try expectSym("]") }
            if case .offset = t.kind { return .strOffset(id, idx) }
            return .strLength(id, idx)
        case .sym("("):
            p += 1
            let e = try parseExpr()
            try expectSym(")")
            if isIdent("of") { return try ofTail(.count(e)) }
            return e
        case .ident(let name):
            switch name {
            case "true": p += 1; return .bool(true)
            case "false": p += 1; return .bool(false)
            case "filesize": p += 1; return .filesize
            case "entrypoint": p += 1; return .entrypoint
            case "all", "any", "none":
                let q = quantifierKeyword()!
                return try ofTail(q)
            case "for": return try parseFor()
            default: break
            }
            if YARAScanner.intReaders[name] != nil, isSym("(", 1) {
                p += 2
                let e = try parseExpr()
                try expectSym(")")
                return .readInt(name, e)
            }
            if Self.keywords.contains(name) { throw err("unexpected '\(name)'") }
            p += 1
            if loopVars.contains(where: { $0.contains(name) }) { return .ident(name) }
            if YARAModules.known.contains(name) {
                guard imports.contains(name) else { throw err("module '\(name)' used without import \"\(name)\"") }
                return .ident(name)
            }
            guard knownRules.contains(name) else { throw err("undefined identifier '\(name)'") }
            if isIdent("of") { throw err("expected a quantifier before 'of'") }
            return .ident(name)
        case .eof: throw err("unexpected end of rules")
        default: throw err("unexpected token")
        }
    }

    mutating func parseFor() throws(YARAError) -> YExpr {
        try expectIdent("for")
        var q: YQuantifier
        if let k = quantifierKeyword() { q = k } else {
            let e: YExpr
            if case .int(let v) = tok.kind { p += 1; e = .int(v) } else { e = try parseUnary() }
            if isSym("%") { p += 1; q = .percent(e) } else { q = .count(e) }
        }
        if isIdent("of") {
            p += 1
            let set = try stringSet()
            try expectSym(":")
            try expectSym("(")
            inForOf += 1
            let body = try parseExpr()
            inForOf -= 1
            try expectSym(")")
            return .forOf(q, set, body)
        }
        var vars = [try identifier()]
        while isSym(",") { p += 1; vars.append(try identifier()) }
        try expectIdent("in")
        let iter: YIterable
        if isSym("(") {
            p += 1
            let first = try parseExpr()
            if isSym("..") {
                p += 1
                let b = try parseExpr()
                try expectSym(")")
                iter = .range(first, b)
            } else {
                var list = [first]
                while isSym(",") { p += 1; list.append(try parseExpr()) }
                try expectSym(")")
                iter = .list(list)
            }
        } else {
            iter = .expr(try parsePostfix())
        }
        try expectSym(":")
        try expectSym("(")
        loopVars.append(Set(vars))
        let body = try parseExpr()
        loopVars.removeLast()
        try expectSym(")")
        return .forIn(q, vars, iter, body)
    }
}
