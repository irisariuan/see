import SeeCore

/// Lexer and constant-expression evaluator for assembly operands.
///
/// Expressions: numbers (`0x1f`, `0b101`, `017` is decimal 17, `42`), symbols (binary
/// symbols, local labels, `.` for the current instruction), unary `- ~ +`, binary
/// `* / % + - << >> & ^ |` with C precedence, and parentheses.
enum AsmExpr {
    enum Token: Hashable {
        case number(UInt64)
        case ident(String)
        case punct(String)

        var text: String {
            switch self {
            case .number(let n): "0x" + String(n, radix: 16)
            case .ident(let s): s
            case .punct(let p): p
            }
        }
    }

    static func isIdentStart(_ c: Character) -> Bool { c.isLetter || c == "_" || c == "." || c == "$" || c == "%" }
    static func isIdentBody(_ c: Character) -> Bool { c.isLetter || c.isNumber || c == "_" || c == "." || c == "$" || c == "%" }

    /// Split `s` into numbers, identifiers and punctuation (whitespace dropped).
    static func tokens(_ s: String) -> [Token] {
        var out: [Token] = []
        let chars = Array(s)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c.isWhitespace { i += 1; continue }
            if c.isNumber {
                var j = i
                while j < chars.count, chars[j].isLetter || chars[j].isNumber || chars[j] == "_" { j += 1 }
                let lit = String(chars[i..<j]).replacingOccurrences(of: "_", with: "")
                if let n = parseLiteral(lit) {
                    out.append(.number(n))
                } else {
                    out.append(.ident(lit))
                }
                i = j
                continue
            }
            if isIdentStart(c) {
                var j = i + 1
                while j < chars.count, isIdentBody(chars[j]) { j += 1 }
                out.append(.ident(String(chars[i..<j])))
                i = j
                continue
            }
            if i + 1 < chars.count, (c == "<" && chars[i + 1] == "<") || (c == ">" && chars[i + 1] == ">") {
                out.append(.punct(String([c, c])))
                i += 2
                continue
            }
            out.append(.punct(String(c)))
            i += 1
        }
        return out
    }

    static func parseLiteral(_ lit: String) -> UInt64? {
        let l = lit.lowercased()
        if l.hasPrefix("0x") { return l.count > 2 ? UInt64(l.dropFirst(2), radix: 16) : nil }
        if l.hasPrefix("0b") { return l.count > 2 ? UInt64(l.dropFirst(2), radix: 2) : nil }
        if l.hasSuffix("h"), l.dropLast().allSatisfy(\.isHexDigit), l.first?.isNumber == true { return UInt64(l.dropLast(), radix: 16) }
        return UInt64(l)
    }

    /// Parses an expression starting at `tokens[start]`. Returns the value and the index after
    /// the last consumed token, or nil when no expression starts there. `symbol` resolves
    /// identifiers (nil: not a symbol, so not part of an expression).
    static func parse(_ tokens: [Token], from start: Int, symbol: (String) -> UInt64?) -> (value: UInt64, end: Int)? {
        withoutActuallyEscaping(symbol) { sym in
            var p = Parser(tokens: tokens, pos: start, symbol: sym)
            guard let v = p.binary(0) else { return nil }
            return (v, p.pos)
        }
    }

    /// Value of `text` when the whole string is one constant expression (a leading `#` is
    /// allowed). Nil when it contains anything else (registers, memory syntax, …).
    static func evaluate(_ text: String, symbol: (String) -> UInt64?) -> UInt64? {
        var t = text.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("#") { t.removeFirst() }
        let toks = tokens(t)
        guard !toks.isEmpty, let r = parse(toks, from: 0, symbol: symbol), r.end == toks.count else { return nil }
        return r.value
    }

    /// True when the expression text names at least one symbol (not only numbers).
    static func mentionsIdentifier(_ text: String) -> Bool {
        tokens(text).contains { if case .ident = $0 { true } else { false } }
    }

    private struct Parser {
        let tokens: [Token]
        var pos: Int
        let symbol: (String) -> UInt64?

        static let precedence: [String: Int] = ["|": 1, "^": 2, "&": 3, "<<": 4, ">>": 4, "+": 5, "-": 5, "*": 6, "/": 6, "%": 6]

        mutating func binary(_ minPrec: Int) -> UInt64? {
            let save = pos
            guard var lhs = unary() else { pos = save; return nil }
            while pos < tokens.count, case .punct(let op) = tokens[pos], let prec = Self.precedence[op], prec > minPrec {
                let before = pos
                pos += 1
                guard let rhs = binary(prec) else { pos = before; break }
                switch op {
                case "|": lhs |= rhs
                case "^": lhs ^= rhs
                case "&": lhs &= rhs
                case "<<": lhs = rhs >= 64 ? 0 : lhs << rhs
                case ">>": lhs = rhs >= 64 ? 0 : lhs >> rhs
                case "+": lhs = lhs &+ rhs
                case "-": lhs = lhs &- rhs
                case "*": lhs = lhs &* rhs
                case "/": guard rhs != 0 else { pos = before; return lhs }; lhs = UInt64(bitPattern: Int64(bitPattern: lhs) / Int64(bitPattern: rhs))
                case "%": guard rhs != 0 else { pos = before; return lhs }; lhs = UInt64(bitPattern: Int64(bitPattern: lhs) % Int64(bitPattern: rhs))
                default: break
                }
            }
            return lhs
        }

        mutating func unary() -> UInt64? {
            guard pos < tokens.count else { return nil }
            switch tokens[pos] {
            case .punct("-"):
                pos += 1
                guard let v = unary() else { pos -= 1; return nil }
                return 0 &- v
            case .punct("~"):
                pos += 1
                guard let v = unary() else { pos -= 1; return nil }
                return ~v
            case .punct("+"):
                pos += 1
                guard let v = unary() else { pos -= 1; return nil }
                return v
            case .punct("("):
                let save = pos
                pos += 1
                guard let v = binary(0), pos < tokens.count, tokens[pos] == .punct(")") else { pos = save; return nil }
                pos += 1
                return v
            case .number(let n):
                pos += 1
                return n
            case .ident(let s):
                guard let v = symbol(s) else { return nil }
                pos += 1
                return v
            default:
                return nil
            }
        }
    }
}
