import Foundation

/// Beautified text plus a token-level map back to the original offsets, so ranges found in the
/// original (symbols, xrefs, IPC calls) can be shown in the beautified view and vice versa.
public struct JSBeautified: Sendable {
    public let text: String
    /// Parallel arrays, sorted: original token start → beautified token start.
    public let originalStarts: [Int]
    public let newStarts: [Int]

    /// Beautified offset for an original offset (start of the containing token, plus the delta inside it).
    public func newOffset(forOriginal o: Int) -> Int {
        guard let i = Self.floorIndex(originalStarts, o) else { return 0 }
        return newStarts[i] + (o - originalStarts[i])
    }

    public func originalOffset(forNew n: Int) -> Int {
        guard let i = Self.floorIndex(newStarts, n) else { return 0 }
        return originalStarts[i] + (n - newStarts[i])
    }

    static func floorIndex(_ a: [Int], _ v: Int) -> Int? {
        guard !a.isEmpty, v >= a[0] else { return a.isEmpty ? nil : 0 }
        var lo = 0, hi = a.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if a[mid] <= v { lo = mid } else { hi = mid - 1 }
        }
        return lo
    }
}

/// Token-based pretty printer for minified JavaScript (it works even where parsing fails).
public enum JSBeautifier {
    struct Frame {
        var open: String // "{", "(", "[", "${"
        var isBlockLike = true
        var ternaries = 0
        var caseBody = false
        var keywordParen = false // for (…) / if (…)
    }

    static let spaceAfterKeywords: Set<String> = ["if", "for", "while", "switch", "catch", "return", "typeof", "instanceof", "in", "of",
                                                  "new", "delete", "void", "throw", "case", "var", "let", "const", "function", "class",
                                                  "extends", "else", "do", "try", "finally", "yield", "await", "async", "export", "import",
                                                  "from", "as", "default", "get", "set", "static"]
    static let binaryPuncts: Set<String> = ["=", "==", "===", "!=", "!==", "<", ">", "<=", ">=", "+", "-", "*", "/", "%", "**", "&&", "||",
                                            "??", "&", "|", "^", "<<", ">>", ">>>", "=>", "+=", "-=", "*=", "/=", "%=", "**=", "<<=",
                                            ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="]

    public static func beautify(_ source: String, indent: String = "  ") -> JSBeautified { beautify(Array(source.utf8), indent: indent) }

    public static func beautify(_ bytes: [UInt8], indent: String = "  ") -> JSBeautified {
        let (tokens, comments) = JSLexer.tokenize(bytes)
        var out = ""
        out.reserveCapacity(bytes.count + bytes.count / 3)
        var outBytes = 0 // UTF-8 length of `out`
        var origStarts: [Int] = []
        var newStarts: [Int] = []
        origStarts.reserveCapacity(tokens.count)
        newStarts.reserveCapacity(tokens.count)
        var level = 0
        var stack: [Frame] = []
        var atLineStart = true
        var prev: JSToken?
        var commentIndex = 0
        var prevUnary = false

        func emit(_ s: String) {
            out += s
            outBytes += s.utf8.count
        }
        func newline() {
            guard !atLineStart else { return }
            // Drop trailing spaces.
            while out.last == " " { out.removeLast(); outBytes -= 1 }
            emit("\n")
            atLineStart = true
        }
        func writeIndent() {
            guard atLineStart else { return }
            let extra = stack.reduce(0) { $0 + ($1.caseBody ? 1 : 0) }
            emit(String(repeating: indent, count: max(0, level + extra)))
            atLineStart = false
        }
        func space() {
            if !atLineStart, out.last != " " { emit(" ") }
        }
        func raw(_ t: JSToken) -> String { String(decoding: bytes[t.start..<t.end], as: UTF8.self) }

        func flushComments(before offset: Int) {
            while commentIndex < comments.count, comments[commentIndex].start < offset {
                let c = comments[commentIndex]
                commentIndex += 1
                let text = String(decoding: bytes[c.start..<c.end], as: UTF8.self)
                if c.isBlock, !text.contains("\n") {
                    writeIndent(); space(); emit(text); emit(" ")
                } else {
                    if !atLineStart { if c.isBlock { space() } else { emit(" ") } }
                    writeIndent()
                    emit(text)
                    newline()
                }
            }
        }

        for (i, t) in tokens.enumerated() {
            flushComments(before: t.start)
            let next = i + 1 < tokens.count ? tokens[i + 1] : nil
            let top = stack.last
            let inParens = stack.contains { $0.open == "(" && $0.keywordParen }
            // Preserve newlines that matter for automatic semicolon insertion.
            if t.newlineBefore, let p = prev, !atLineStart, !(p.isPunct(";") || p.isPunct("{") || p.isPunct("}") || p.isPunct(",")),
               top?.open != "(", top?.open != "[" {
                newline()
            }

            if t.kind == .punct {
                switch t.value {
                case "{":
                    let blockLike = !(prev.map(isExpressionEnd) ?? false) || prev?.isPunct(")") == true || prev.map(isKeyword) ?? false
                    if !atLineStart, let p = prev, !(p.isPunct("(") || p.isPunct("[") || p.isPunct("${")) { space() }
                    writeIndent()
                    record(t)
                    emit("{")
                    if next?.isPunct("}") == true {
                        stack.append(Frame(open: "{", isBlockLike: blockLike))
                    } else {
                        stack.append(Frame(open: "{", isBlockLike: blockLike))
                        level += 1
                        newline()
                    }
                case "}":
                    let wasEmpty = prev?.isPunct("{") == true
                    if let f = stack.last, f.open == "{" {
                        stack.removeLast()
                        if !wasEmpty { level -= 1 }
                    }
                    if !wasEmpty { newline() }
                    writeIndent()
                    record(t)
                    emit("}")
                    if let n = next {
                        if n.isName("else") || n.isName("catch") || n.isName("finally") || n.isName("while") { emit(" ") }
                        else if n.isPunct(")") || n.isPunct(",") || n.isPunct(";") || n.isPunct(".") || n.isPunct("?.") || n.isPunct("]")
                                    || n.isPunct("(") || n.isPunct(":") || n.isPunct("?") || n.kind == .template && bytes[n.start] == 0x7D { }
                        else if n.kind == .punct, binaryPuncts.contains(n.value) { }
                        else { newline() }
                    }
                case "(", "[":
                    if let p = prev, isKeyword(p), !p.isName("function"), !p.isName("import") { space() }
                    else if let p = prev, p.kind == .punct, binaryPuncts.contains(p.value) || p.value == "," || p.value == ":" || p.value == "?" { space() }
                    writeIndent()
                    record(t)
                    emit(t.value)
                    var f = Frame(open: t.value, isBlockLike: false)
                    if t.value == "(", let p = prev, p.isName("for") { f.keywordParen = true }
                    stack.append(f)
                case ")", "]":
                    if let f = stack.last, f.open == t.value.replacingOccurrences(of: ")", with: "(").replacingOccurrences(of: "]", with: "[") {
                        stack.removeLast()
                    }
                    writeIndent()
                    record(t)
                    emit(t.value)
                case ";":
                    writeIndent()
                    record(t)
                    emit(";")
                    if inParens { emit(" ") } else {
                        if stack.last?.caseBody == true, next.map({ $0.isName("case") || $0.isName("default") }) ?? false { stack[stack.count - 1].caseBody = false }
                        newline()
                    }
                case ",":
                    record(t)
                    emit(",")
                    if stack.last?.open == "{", !inParens { newline() } else { emit(" ") }
                case ":":
                    record(t)
                    if var f = stack.last, f.ternaries > 0 {
                        f.ternaries -= 1
                        stack[stack.count - 1] = f
                        space(); emit(": ")
                    } else if let f = stack.last, f.open == "{", f.isBlockLike, caseLabelPending(tokens, i) {
                        emit(":")
                        stack[stack.count - 1].caseBody = true
                        newline()
                    } else {
                        emit(": ")
                    }
                case "?":
                    if !stack.isEmpty { stack[stack.count - 1].ternaries += 1 }
                    space(); writeIndent(); record(t); emit("? ")
                case ".", "?.":
                    writeIndent(); record(t); emit(t.value)
                case "...":
                    if let p = prev, p.isPunct(",") { space() }
                    writeIndent(); record(t); emit("...")
                case "!", "~":
                    if let p = prev, isExpressionEnd(p) { space() } else if let p = prev, p.kind == .punct, binaryPuncts.contains(p.value) { space() }
                    writeIndent(); record(t); emit(t.value)
                case "++", "--":
                    let prefix = !(prev.map(isExpressionEnd) ?? false) || t.newlineBefore
                    if prefix, let p = prev, p.kind == .punct, binaryPuncts.contains(p.value) { space() }
                    writeIndent(); record(t); emit(t.value)
                case "+", "-":
                    let unary = !(prev.map(isExpressionEnd) ?? false)
                    if unary {
                        if let p = prev, p.kind == .punct, binaryPuncts.contains(p.value) || p.value == "?" || p.value == ":" { space() }
                        else if let p = prev, p.kind == .name { space() }
                        writeIndent(); record(t); emit(t.value)
                    } else {
                        space(); writeIndent(); record(t); emit(t.value); emit(" ")
                    }
                    prevUnary = unary
                    prev = t
                    continue
                default:
                    if binaryPuncts.contains(t.value) {
                        space(); writeIndent(); record(t); emit(t.value); emit(" ")
                    } else {
                        writeIndent(); record(t); emit(t.value)
                    }
                }
            } else {
                // Words, literals, templates, regexes.
                if t.isName("case") || t.isName("default") && next?.isPunct(":") == true {
                    if let f = stack.last, f.caseBody { stack[stack.count - 1].caseBody = false }
                    newline()
                }
                let resumesTemplate = t.kind == .template && bytes[t.start] == 0x7D
                if let p = prev, !prevUnary, !resumesTemplate, needsSpace(p, t) { space() }
                writeIndent()
                record(t)
                emit(raw(t))
                if t.kind == .template {
                    // A chunk starting with '}' resumes a template: it closes the substitution frame.
                    if bytes[t.start] == 0x7D, stack.last?.open == "${" { stack.removeLast() }
                    if !t.tail { stack.append(Frame(open: "${", isBlockLike: false)) }
                }
            }
            prevUnary = t.isPunct("!") || t.isPunct("~") || (t.isPunct("++") || t.isPunct("--")) && !(prev.map(isExpressionEnd) ?? false)
            prev = t
        }
        flushComments(before: Int.max)
        while out.last == " " || out.last == "\n" { out.removeLast() }
        out += "\n"
        return JSBeautified(text: out, originalStarts: origStarts, newStarts: newStarts)

        func record(_ t: JSToken) {
            origStarts.append(t.start)
            newStarts.append(outBytes)
        }
    }

    static func isKeyword(_ t: JSToken) -> Bool { t.kind == .name && spaceAfterKeywords.contains(t.value) }

    /// Token that ends an operand (so a following +/- is binary and '{' is not a block).
    static func isExpressionEnd(_ t: JSToken) -> Bool {
        switch t.kind {
        case .name: return !JSParser.reserved.contains(t.value) || ["this", "super", "null", "true", "false"].contains(t.value)
        case .number, .bigint, .string, .regex, .privateName: return true
        case .template: return t.tail
        case .punct: return t.value == ")" || t.value == "]" || t.value == "}" || t.value == "++" || t.value == "--"
        default: return false
        }
    }

    static func needsSpace(_ p: JSToken, _ t: JSToken) -> Bool {
        if p.kind == .punct {
            if p.value == "(" || p.value == "[" || p.value == "." || p.value == "?." || p.value == "..." || p.value == "!" || p.value == "~" { return false }
            if p.value == "++" || p.value == "--" { return false }
            if p.value == ")" || p.value == "]" { return true }
            return p.value != "{" || true
        }
        if p.kind == .template, !p.tail { return false }
        if t.kind == .template, p.kind == .name, !isKeyword(p) { return false } // tagged template
        return true
    }

    /// Whether the ':' at `i` ends a `case …:` / `default:` label.
    static func caseLabelPending(_ tokens: [JSToken], _ i: Int) -> Bool {
        var depth = 0
        var j = i - 1
        while j >= 0 {
            let t = tokens[j]
            if t.kind == .punct {
                switch t.value {
                case ")", "]", "}": depth += 1
                case "(", "[", "{": if depth == 0 { return false }; depth -= 1
                case ";" where depth == 0, ":" where depth == 0: return false
                default: break
                }
            } else if depth == 0, t.isName("case") || t.isName("default") {
                return true
            }
            j -= 1
        }
        return false
    }
}
