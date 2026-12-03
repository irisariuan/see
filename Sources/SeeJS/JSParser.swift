public import Foundation

public struct JSSyntaxError: Sendable, Hashable, Codable {
    public var message: String
    public var offset: Int
}

/// The result of parsing one file.
public final class JSParseResult: @unchecked Sendable {
    public let program: JSNode
    public let comments: [JSComment]
    public let errors: [JSSyntaxError]
    public let bytes: [UInt8]
    public let lines: JSLineIndex

    init(program: JSNode, comments: [JSComment], errors: [JSSyntaxError], bytes: [UInt8]) {
        self.program = program
        self.comments = comments
        self.errors = errors
        self.bytes = bytes
        self.lines = JSLineIndex(bytes)
    }

    public func text(_ n: JSNode) -> String { text(n.start, n.end) }
    public func text(_ s: Int, _ e: Int) -> String {
        String(decoding: bytes[max(0, s)..<min(bytes.count, max(s, e))], as: UTF8.self)
    }
    public func position(_ offset: Int) -> JSPosition { lines.position(of: offset) }
}

/// Recursive-descent ECMAScript 2022+ parser with JSX tolerance, in the spirit of acorn.
/// It parses scripts and modules alike (import/export are accepted anywhere at top level) and
/// recovers from errors statement by statement, so one bad construct does not lose a bundle.
public struct JSParser {
    var lx: JSLexer
    var tok: JSToken
    /// End offset of the previous token (node end positions).
    var lastEnd = 0
    var errors: [JSSyntaxError] = []
    var inFunction = false
    var inGenerator = false
    var inAsync = false
    /// `in` is not a binary operator inside a for-init.
    var noIn = false
    /// Nesting depth (stack-overflow guard for pathological input).
    var depth = 0
    var sawModuleSyntax = false
    let jsx: Bool
    static let maxDepth = 5000

    struct Abort: Error { var message: String; var offset: Int }

    public init(_ bytes: [UInt8], jsx: Bool = true) {
        lx = JSLexer(bytes)
        tok = JSToken(kind: .eof, start: 0, end: 0, value: "", newlineBefore: false)
        self.jsx = jsx
        tok = lx.next()
    }

    public static func parse(_ source: String, jsx: Bool = true) -> JSParseResult { parse(Array(source.utf8), jsx: jsx) }

    public static func parse(_ bytes: [UInt8], jsx: Bool = true) -> JSParseResult {
        var p = JSParser(bytes, jsx: jsx)
        let program = p.parseProgram()
        linkParents(program)
        return JSParseResult(program: program, comments: p.lx.comments, errors: p.errors, bytes: bytes)
    }

    static func linkParents(_ root: JSNode) {
        var stack = [root]
        while let n = stack.popLast() {
            n.forEachChild { c in c.parent = n; stack.append(c) }
        }
    }

    // MARK: Token helpers

    mutating func advance() {
        lastEnd = tok.end
        tok = lx.next()
        if tok.kind == .error, tok.value.hasPrefix("unexpected character") {
            errors.append(JSSyntaxError(message: tok.value, offset: tok.start))
        }
    }

    func isP(_ p: String) -> Bool { tok.kind == .punct && tok.value == p }
    func isN(_ n: String) -> Bool { tok.kind == .name && tok.value == n && !tok.escaped }

    mutating func eat(_ p: String) -> Bool {
        if isP(p) { advance(); return true }
        return false
    }
    mutating func eatName(_ n: String) -> Bool {
        if isN(n) { advance(); return true }
        return false
    }

    mutating func expect(_ p: String) throws(Abort) {
        guard isP(p) else { throw unexpected("expected '\(p)'") }
        advance()
    }

    func unexpected(_ what: String? = nil) -> Abort {
        let found = tok.kind == .eof ? "end of input" : tok.kind == .error ? tok.value : "'\(tok.value)'"
        return Abort(message: (what.map { $0 + ", found " } ?? "unexpected ") + found, offset: tok.start)
    }

    /// Automatic semicolon insertion.
    mutating func semicolon() throws(Abort) {
        if eat(";") { return }
        if isP("}") || tok.kind == .eof || tok.newlineBefore { return }
        throw unexpected("expected ';'")
    }

    /// Lookahead by one token without consuming.
    mutating func peek() -> JSToken {
        let save = lx
        let t = lx.next()
        lx = save
        return t
    }

    func node(_ k: JSNodeKind, _ start: Int) -> JSNode { JSNode(k, start, lastEnd) }

    mutating func finish(_ n: JSNode) -> JSNode { n.end = lastEnd; return n }

    mutating func enter() throws(Abort) {
        depth += 1
        if depth > Self.maxDepth { throw Abort(message: "nesting too deep", offset: tok.start) }
    }

    // MARK: Program and recovery

    mutating func parseProgram() -> JSNode {
        let prog = JSNode(.program, 0, 0)
        while tok.kind != .eof {
            let start = tok.start
            do throws(Abort) {
                depth = 0
                prog.list.append(try parseStatement(topLevel: true))
            } catch {
                errors.append(JSSyntaxError(message: error.message, offset: error.offset))
                let bad = JSNode(.errorStatement, start, start)
                recover(from: start)
                bad.end = max(start, lastEnd)
                prog.list.append(bad)
            }
        }
        prog.end = lx.bytes.count
        prog.name = sawModuleSyntax ? "module" : "script"
        return prog
    }

    /// Skip to the end of the broken top-level statement: a ';' or '}' at bracket depth 0, or a
    /// newline at depth 0 followed by something that starts a statement.
    mutating func recover(from start: Int) {
        // Restart scanning at the failure point in operator mode.
        var depth = 0
        var moved = false
        if tok.start <= start, tok.kind != .eof { advance(); moved = true }
        while tok.kind != .eof {
            if tok.kind == .punct {
                switch tok.value {
                case "{", "(", "[": depth += 1
                case "}", ")", "]":
                    depth -= 1
                    if depth < 0 { depth = 0; advance(); return }
                    if depth == 0, tok.value == "}" { advance(); return }
                case ";" where depth == 0: advance(); return
                default: break
                }
            } else if tok.kind == .template, !tok.tail {
                depth += 1 // closed by the '}' that ends the substitution
            }
            if depth == 0, tok.newlineBefore, moved, tok.kind == .name, Self.statementStarters.contains(tok.value) { return }
            advance()
            moved = true
        }
    }

    static let statementStarters: Set<String> = ["var", "let", "const", "function", "class", "if", "for", "while", "do", "return",
                                                 "switch", "try", "throw", "import", "export", "async"]

    static let reserved: Set<String> = ["break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do",
                                        "else", "export", "extends", "finally", "for", "function", "if", "import", "in", "instanceof",
                                        "new", "return", "super", "switch", "this", "throw", "try", "typeof", "var", "void", "while",
                                        "with", "null", "true", "false", "enum"]

    /// A binding or reference identifier here (keywords excluded; contextual ones allowed).
    mutating func parseIdentifier(allowReserved: Bool = false) throws(Abort) -> JSNode {
        guard tok.kind == .name, allowReserved || tok.escaped || !Self.reserved.contains(tok.value) else { throw unexpected("expected identifier") }
        let n = JSNode(.identifier, tok.start, tok.end)
        n.name = tok.value
        advance()
        return n
    }
}
