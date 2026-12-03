import Foundation

extension JSLexer {
    // MARK: Identifiers

    mutating func scanIdentifier() -> JSToken {
        let s = pos
        var escaped = false
        var out: String?
        while pos < bytes.count {
            let c = bytes[pos]
            if c == 0x5C, at(pos + 1) == 0x75 { // \u
                if out == nil { out = text(s, pos) }
                escaped = true
                pos += 2
                if let scalar = readUnicodeEscape() { out!.unicodeScalars.append(scalar) }
                continue
            }
            guard isIdentPart(c, at: pos) else { break }
            let len = utf8Length(c)
            if out != nil { out! += text(pos, pos + len) }
            pos += len
        }
        if pos == s { pos += 1 } // lone backslash
        var t = JSToken(kind: .name, start: s, end: pos, value: out ?? text(s, pos), newlineBefore: false)
        t.escaped = escaped
        return t
    }

    /// After "\u": either XXXX or {X…}.
    mutating func readUnicodeEscape() -> Unicode.Scalar? {
        if at(pos) == 0x7B {
            var v: UInt32 = 0
            pos += 1
            while pos < bytes.count, bytes[pos] != 0x7D, let d = hexValue(bytes[pos]) { v = v &* 16 &+ UInt32(d); pos += 1 }
            if at(pos) == 0x7D { pos += 1 }
            return Unicode.Scalar(v)
        }
        var v: UInt32 = 0
        for _ in 0..<4 {
            guard let d = hexValue(at(pos)) else { return nil }
            v = v * 16 + UInt32(d)
            pos += 1
        }
        return Unicode.Scalar(v)
    }

    func hexValue(_ c: UInt8) -> Int? {
        switch c {
        case 0x30...0x39: Int(c - 0x30)
        case 0x61...0x66: Int(c - 0x61 + 10)
        case 0x41...0x46: Int(c - 0x41 + 10)
        default: nil
        }
    }

    // MARK: Numbers

    mutating func scanNumber() -> JSToken {
        let s = pos
        let c = bytes[pos]
        if c == 0x30, let r = [0x78: 16, 0x58: 16, 0x6F: 8, 0x4F: 8, 0x62: 2, 0x42: 2][at(pos + 1)] {
            pos += 2
            while pos < bytes.count, hexValue(bytes[pos]).map({ $0 < r }) ?? (bytes[pos] == 0x5F) { pos += 1 }
        } else {
            while isDigit(at(pos)) || at(pos) == 0x5F { pos += 1 }
            if at(pos) == 0x2E { pos += 1; while isDigit(at(pos)) || at(pos) == 0x5F { pos += 1 } }
            if at(pos) == 0x65 || at(pos) == 0x45 {
                let save = pos
                pos += 1
                if at(pos) == 0x2B || at(pos) == 0x2D { pos += 1 }
                if isDigit(at(pos)) { while isDigit(at(pos)) || at(pos) == 0x5F { pos += 1 } } else { pos = save }
            }
        }
        if at(pos) == 0x6E { // BigInt suffix
            pos += 1
            return JSToken(kind: .bigint, start: s, end: pos, value: text(s, pos - 1), newlineBefore: false)
        }
        return JSToken(kind: .number, start: s, end: pos, value: text(s, pos), newlineBefore: false)
    }

    // MARK: Strings

    mutating func scanString(quote: UInt8) -> JSToken {
        let s = pos
        pos += 1
        var out = ""
        var chunk = pos
        while pos < bytes.count {
            let c = bytes[pos]
            if c == quote { out += text(chunk, pos); pos += 1; return JSToken(kind: .string, start: s, end: pos, value: out, newlineBefore: false) }
            if c == 0x5C {
                out += text(chunk, pos)
                pos += 1
                readEscape(into: &out)
                chunk = pos
                continue
            }
            if c == 0x0A || c == 0x0D { break }
            pos += 1
        }
        out += text(chunk, pos)
        return JSToken(kind: .error, start: s, end: pos, value: "unterminated string", newlineBefore: false)
    }

    /// After a backslash: append the cooked character(s).
    mutating func readEscape(into out: inout String) {
        guard pos < bytes.count else { return }
        let c = bytes[pos]
        pos += 1
        switch c {
        case 0x6E: out += "\n"
        case 0x74: out += "\t"
        case 0x72: out += "\r"
        case 0x62: out += "\u{8}"
        case 0x66: out += "\u{C}"
        case 0x76: out += "\u{B}"
        case 0x30 where !isDigit(at(pos)): out += "\0"
        case 0x78:
            if let a = hexValue(at(pos)), let b = hexValue(at(pos + 1)) {
                pos += 2
                out.unicodeScalars.append(Unicode.Scalar(UInt8(a * 16 + b)))
            }
        case 0x75:
            if let sc = readUnicodeEscape() {
                // Surrogate pairs written as two escapes.
                if (0xD800...0xDBFF).contains(sc.value), at(pos) == 0x5C, at(pos + 1) == 0x75 {
                    let save = pos
                    pos += 2
                    if let lo = readUnicodeEscape(), (0xDC00...0xDFFF).contains(lo.value),
                       let full = Unicode.Scalar(0x10000 + ((sc.value - 0xD800) << 10) + (lo.value - 0xDC00)) {
                        out.unicodeScalars.append(full)
                        return
                    }
                    pos = save
                }
                out.unicodeScalars.append(sc)
            }
        case 0x0D: if at(pos) == 0x0A { pos += 1 } // line continuation
        case 0x0A: break
        case 0x30...0x37: // legacy octal
            var v = Int(c - 0x30)
            var k = 0
            while k < 2, (0x30...0x37).contains(at(pos)), v * 8 + Int(at(pos) - 0x30) < 256 { v = v * 8 + Int(at(pos) - 0x30); pos += 1; k += 1 }
            out.unicodeScalars.append(Unicode.Scalar(UInt8(v)))
        default:
            if c == 0xE2, at(pos) == 0x80, at(pos + 1) == 0xA8 || at(pos + 1) == 0xA9 { pos += 2; return }
            let len = utf8Length(c)
            out += text(pos - 1, pos - 1 + len)
            pos += len - 1
        }
    }

    // MARK: Templates

    /// Scan template characters from `pos` (just after '`' or '}') to '${' or '`'.
    mutating func scanTemplate(from s: Int) -> JSToken {
        var out = ""
        var chunk = pos
        while pos < bytes.count {
            let c = bytes[pos]
            if c == 0x60 {
                out += text(chunk, pos)
                pos += 1
                var t = JSToken(kind: .template, start: s, end: pos, value: out, newlineBefore: false)
                t.tail = true
                return t
            }
            if c == 0x24, at(pos + 1) == 0x7B {
                out += text(chunk, pos)
                pos += 2
                return JSToken(kind: .template, start: s, end: pos, value: out, newlineBefore: false)
            }
            if c == 0x5C {
                out += text(chunk, pos)
                pos += 1
                readEscape(into: &out)
                chunk = pos
                continue
            }
            pos += 1
        }
        return JSToken(kind: .error, start: s, end: pos, value: "unterminated template", newlineBefore: false)
    }

    /// The parser met '}' closing a template substitution: continue the template from there.
    public mutating func rescanTemplateContinuation(_ brace: JSToken) -> JSToken {
        pos = brace.start + 1
        var t = scanTemplate(from: brace.start)
        t.newlineBefore = brace.newlineBefore
        return t
    }

    // MARK: Regular expressions

    /// The parser met '/' or '/=' where an expression starts: scan a regex literal instead.
    public mutating func rescanRegex(_ slash: JSToken) -> JSToken {
        pos = slash.start + 1
        var inClass = false
        let bodyStart = pos
        while pos < bytes.count {
            let c = bytes[pos]
            if c == 0x0A || c == 0x0D { break }
            if c == 0x5C { pos += 2; continue }
            if c == 0x5B { inClass = true } else if c == 0x5D { inClass = false } else if c == 0x2F, !inClass { break }
            pos += 1
        }
        guard at(pos) == 0x2F else {
            return JSToken(kind: .error, start: slash.start, end: pos, value: "unterminated regular expression", newlineBefore: slash.newlineBefore)
        }
        let body = text(bodyStart, pos)
        pos += 1
        let fs = pos
        while pos < bytes.count, isIdentPart(bytes[pos], at: pos) { pos += 1 }
        var t = JSToken(kind: .regex, start: slash.start, end: pos, value: body, newlineBefore: slash.newlineBefore)
        t.flags = text(fs, pos)
        return t
    }

    // MARK: JSX

    /// JSX child text from `offset` up to '{' or '<'.
    public mutating func scanJSXText(at offset: Int) -> JSToken {
        pos = offset
        let s = pos
        while pos < bytes.count, bytes[pos] != 0x7B, bytes[pos] != 0x3C { pos += 1 }
        return JSToken(kind: .jsxText, start: s, end: pos, value: text(s, pos), newlineBefore: false)
    }

    /// JSX names allow '-' (data-foo, aria-label). Re-scan the identifier token that starts one.
    public mutating func rescanJSXName(_ t: JSToken) -> JSToken {
        pos = t.end
        while pos < bytes.count, isIdentPart(bytes[pos], at: pos) || bytes[pos] == 0x2D { pos += 1 }
        var r = t
        r.end = pos
        r.value = text(t.start, pos)
        return r
    }

    /// JSX attribute strings have no escapes.
    public mutating func rescanJSXString(_ t: JSToken) -> JSToken {
        pos = t.start
        let q = bytes[pos]
        pos += 1
        let s = pos
        while pos < bytes.count, bytes[pos] != q { pos += 1 }
        var r = JSToken(kind: .string, start: t.start, end: min(bytes.count, pos + 1), value: text(s, pos), newlineBefore: t.newlineBefore)
        pos = r.end
        r.tail = false
        return r
    }

    /// Reset scanning to an offset (lookahead and rescans).
    public mutating func reset(to offset: Int) { pos = offset }

    /// Tokenize the whole input in operator mode with regex detection by the previous token.
    /// Used by the beautifier and highlighter, which must work even when parsing fails.
    public static func tokenize(_ bytes: [UInt8]) -> (tokens: [JSToken], comments: [JSComment]) {
        var lx = JSLexer(bytes)
        var out: [JSToken] = []
        var templateDepth: [Int] = [] // brace depth at each open template substitution
        var braces = 0
        while true {
            var t = lx.next()
            if t.kind == .eof { break }
            if t.kind == .punct, t.value == "/" || t.value == "/=", regexAllowed(after: out.last) {
                t = lx.rescanRegex(t)
            } else if t.isPunct("{") {
                braces += 1
            } else if t.isPunct("}") {
                if let d = templateDepth.last, d == braces {
                    templateDepth.removeLast()
                    t = lx.rescanTemplateContinuation(t)
                } else { braces -= 1 }
            }
            if t.kind == .template, !t.tail { templateDepth.append(braces) }
            out.append(t)
        }
        return (out, lx.comments)
    }

    static let regexPrecedingKeywords: Set<String> = ["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
                                                      "case", "do", "else", "yield", "await"]

    static func regexAllowed(after prev: JSToken?) -> Bool {
        guard let p = prev else { return true }
        switch p.kind {
        case .name: return regexPrecedingKeywords.contains(p.value)
        case .number, .bigint, .string, .regex, .privateName: return false
        case .template: return !p.tail
        case .punct: return !(p.value == ")" || p.value == "]" || p.value == "}" || p.value == "++" || p.value == "--")
        default: return true
        }
    }
}
