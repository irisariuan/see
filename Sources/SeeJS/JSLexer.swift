public import Foundation

public enum JSTokenKind: UInt8, Sendable {
    case name, privateName, punct, string, number, bigint, regex, template, jsxText, eof, error
}

/// One token. Offsets are UTF-8 byte offsets into the source.
public struct JSToken: Sendable {
    public var kind: JSTokenKind
    public var start: Int
    public var end: Int
    /// Identifier name (escapes decoded), punctuator text, cooked string/template text, regex body.
    public var value: String
    /// A line terminator precedes this token (automatic semicolon insertion).
    public var newlineBefore: Bool
    /// Templates: this chunk ends with '`' (otherwise with '${').
    public var tail: Bool = false
    /// Regex flags.
    public var flags: String = ""
    /// Identifier contained escapes (so it can never be a keyword).
    public var escaped: Bool = false

    public func isPunct(_ p: String) -> Bool { kind == .punct && value == p }
    public func isName(_ n: String) -> Bool { kind == .name && value == n && !escaped }
}

public struct JSComment: Sendable, Hashable {
    public var start: Int
    public var end: Int
    public var text: String
    public var isBlock: Bool
}

/// Hand-written ECMAScript scanner. The parser drives it: `/` and `}` are re-scanned as a regex or
/// a template continuation when the grammar says so, and JSX children are scanned on request.
public struct JSLexer: Sendable {
    public let bytes: [UInt8]
    public internal(set) var pos: Int = 0
    public internal(set) var comments: [JSComment] = []
    var sawNewline = false
    /// Comments already recorded up to this offset (rescans and lookahead must not duplicate them).
    var commentHighWater = 0

    public init(_ bytes: [UInt8]) {
        self.bytes = bytes
        if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF { pos = 3 }
        if pos + 1 < bytes.count, bytes[pos] == 0x23, bytes[pos + 1] == 0x21 { // #!
            let s = pos
            while pos < bytes.count, bytes[pos] != 0x0A { pos += 1 }
            record(JSComment(start: s, end: pos, text: text(s, pos), isBlock: false))
        }
    }

    public init(_ source: String) { self.init(Array(source.utf8)) }

    @inline(__always) func at(_ i: Int) -> UInt8 { i < bytes.count ? bytes[i] : 0 }
    func text(_ a: Int, _ b: Int) -> String { String(decoding: bytes[a..<min(b, bytes.count)], as: UTF8.self) }

    mutating func record(_ c: JSComment) {
        if c.start >= commentHighWater { comments.append(c); commentHighWater = c.end }
    }

    // MARK: Whitespace and comments

    mutating func skipTrivia() {
        sawNewline = false
        let n = bytes.count
        while pos < n {
            let c = bytes[pos]
            switch c {
            case 0x20, 0x09, 0x0B, 0x0C: pos += 1
            case 0x0A, 0x0D: sawNewline = true; pos += 1
            case 0x2F: // '/'
                let d = at(pos + 1)
                if d == 0x2F {
                    let s = pos
                    pos += 2
                    while pos < n, bytes[pos] != 0x0A, bytes[pos] != 0x0D, !isLineSep(pos) { pos += 1 }
                    record(JSComment(start: s, end: pos, text: text(s + 2, pos), isBlock: false))
                } else if d == 0x2A {
                    let s = pos
                    pos += 2
                    while pos < n, !(bytes[pos] == 0x2A && at(pos + 1) == 0x2F) {
                        if bytes[pos] == 0x0A || bytes[pos] == 0x0D || isLineSep(pos) { sawNewline = true }
                        pos += 1
                    }
                    let bodyEnd = pos
                    pos = min(n, pos + 2)
                    record(JSComment(start: s, end: pos, text: text(s + 2, bodyEnd), isBlock: true))
                } else { return }
            case 0xC2 where at(pos + 1) == 0xA0: pos += 2 // NBSP
            case 0xEF where at(pos + 1) == 0xBB && at(pos + 2) == 0xBF: pos += 3 // BOM
            case 0xE2 where at(pos + 1) == 0x80 && (at(pos + 2) == 0xA8 || at(pos + 2) == 0xA9): sawNewline = true; pos += 3
            case 0xE2 where at(pos + 1) == 0x80 && (0x80...0x8A).contains(at(pos + 2)): pos += 3 // en/em spaces
            case 0xE3 where at(pos + 1) == 0x80 && at(pos + 2) == 0x80: pos += 3 // ideographic space
            default: return
            }
        }
    }

    @inline(__always) func isLineSep(_ i: Int) -> Bool {
        bytes[i] == 0xE2 && at(i + 1) == 0x80 && (at(i + 2) == 0xA8 || at(i + 2) == 0xA9)
    }

    // MARK: Main scan

    /// Scan the next token in "operator" mode: '/' is division, '}' is a brace.
    public mutating func next() -> JSToken {
        skipTrivia()
        let nl = sawNewline
        let s = pos
        guard pos < bytes.count else { return JSToken(kind: .eof, start: s, end: s, value: "", newlineBefore: nl) }
        let c = bytes[pos]
        if isIdentStart(c) || c == 0x5C {
            var t = scanIdentifier()
            t.newlineBefore = nl
            return t
        }
        if c == 0x23, pos + 1 < bytes.count, isIdentStart(bytes[pos + 1]) || bytes[pos + 1] == 0x5C { // #name
            pos += 1
            var t = scanIdentifier()
            t.kind = .privateName
            t.start = s
            t.newlineBefore = nl
            return t
        }
        if isDigit(c) || (c == 0x2E && isDigit(at(pos + 1))) {
            var t = scanNumber()
            t.newlineBefore = nl
            return t
        }
        if c == 0x22 || c == 0x27 {
            var t = scanString(quote: c)
            t.newlineBefore = nl
            return t
        }
        if c == 0x60 {
            pos += 1
            var t = scanTemplate(from: s)
            t.newlineBefore = nl
            return t
        }
        var t = scanPunct()
        t.newlineBefore = nl
        return t
    }

    static let puncts4: [String] = [">>>="]
    static let puncts3: Set<String> = ["...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??="]
    static let puncts2: Set<String> = ["=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=",
                                       "%=", "&=", "|=", "^=", "<<", ">>", "**"]

    mutating func scanPunct() -> JSToken {
        let s = pos
        let n = bytes.count
        if s + 4 <= n, text(s, s + 4) == ">>>=" { pos += 4; return tok(.punct, s, ">>>=") }
        if s + 3 <= n { let t = text(s, s + 3); if Self.puncts3.contains(t) { pos += 3; return tok(.punct, s, t) } }
        if s + 2 <= n {
            let t = text(s, s + 2)
            if Self.puncts2.contains(t), !(t == "?." && isDigit(at(s + 2))) { pos += 2; return tok(.punct, s, t) }
        }
        let c = bytes[s]
        if c < 0x80, "{}()[];,<>+-*/%&|^!~?:=.@#".utf8.contains(c) {
            pos += 1
            return tok(.punct, s, String(UnicodeScalar(c)))
        }
        // Unknown character: consume one scalar so the parser can report and recover.
        pos += max(1, utf8Length(c))
        return JSToken(kind: .error, start: s, end: pos, value: "unexpected character '\(text(s, pos))'", newlineBefore: false)
    }

    func tok(_ k: JSTokenKind, _ s: Int, _ v: String) -> JSToken {
        JSToken(kind: k, start: s, end: pos, value: v, newlineBefore: false)
    }

    func utf8Length(_ c: UInt8) -> Int { c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4 }

    // MARK: Character classes

    @inline(__always) func isDigit(_ c: UInt8) -> Bool { c >= 0x30 && c <= 0x39 }
    @inline(__always) func isIdentStart(_ c: UInt8) -> Bool {
        (c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || c == 0x24 || c == 0x5F || (c >= 0x80 && !isUnicodeSpaceLead(pos))
    }
    @inline(__always) func isIdentPart(_ c: UInt8, at i: Int) -> Bool {
        (c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || (c >= 0x30 && c <= 0x39) || c == 0x24 || c == 0x5F
            || (c >= 0x80 && !isUnicodeSpaceLead(i))
    }
    /// Non-ASCII bytes that start whitespace or line terminators rather than identifier characters.
    func isUnicodeSpaceLead(_ i: Int) -> Bool {
        let c = at(i)
        if c == 0xC2 { return at(i + 1) == 0xA0 }
        if c == 0xEF { return at(i + 1) == 0xBB && at(i + 2) == 0xBF }
        if c == 0xE2 { return at(i + 1) == 0x80 && ((0x80...0x8A).contains(at(i + 2)) || at(i + 2) == 0xA8 || at(i + 2) == 0xA9 || at(i + 2) == 0xAF) }
        if c == 0xE3 { return at(i + 1) == 0x80 && at(i + 2) == 0x80 }
        return false
    }
}
