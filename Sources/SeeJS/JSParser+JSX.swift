import Foundation

/// JSX: elements, fragments, attributes, expression containers and text. Child text is scanned
/// directly from the bytes (it may contain quotes and apostrophes that are not strings).
extension JSParser {
    /// At '<' in expression position.
    mutating func parseJSX() throws(Abort) -> JSNode {
        let el = try parseJSXElementRaw()
        advance() // the closing '>'
        return el
    }

    /// The current token is '>' (possibly scanned as '>>' or '>='): treat its first byte as the '>'.
    mutating func expectJSXGreater() throws(Abort) {
        guard tok.kind == .punct, tok.value.hasPrefix(">") else { throw unexpected("expected '>'") }
        if tok.value != ">" { tok.end = tok.start + 1; tok.value = ">" }
    }

    mutating func parseJSXName() throws(Abort) -> String {
        guard tok.kind == .name else { throw unexpected("expected JSX tag name") }
        tok = lx.rescanJSXName(tok)
        var name = tok.value
        advance()
        while isP(".") || isP(":") {
            name += tok.value
            advance()
            guard tok.kind == .name else { throw unexpected("expected JSX name") }
            tok = lx.rescanJSXName(tok)
            name += tok.value
            advance()
        }
        return name
    }

    /// Parses `<…>…</…>` or `<… />` and leaves the final '>' as the current token, unconsumed.
    mutating func parseJSXElementRaw() throws(Abort) -> JSNode {
        try enter()
        defer { depth -= 1 }
        let start = tok.start
        advance() // <
        if isP(">") {
            let frag = JSNode(.jsxFragment, start, start)
            frag.list2 = try parseJSXChildren(from: tok.end)
            // At '<' '/' of '</>'.
            advance()
            try expect("/")
            try expectJSXGreater()
            frag.end = tok.end
            return frag
        }
        let el = JSNode(.jsxElement, start, start)
        el.name = try parseJSXName()
        // Attributes.
        while !(tok.kind == .punct && (tok.value.hasPrefix(">") || tok.value == "/")) {
            guard tok.kind != .eof else { throw unexpected("expected '>'") }
            let s = tok.start
            if eat("{") {
                try expect("...")
                let sp = JSNode(.jsxSpreadAttribute, s, s)
                sp.a = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
                try expect("}")
                el.list.append(finish(sp))
                continue
            }
            let attr = JSNode(.jsxAttribute, s, s)
            attr.name = try parseJSXName()
            if eat("=") {
                if tok.kind == .string || tok.kind == .error {
                    tok = lx.rescanJSXString(tok)
                    attr.a = parseLiteralToken()
                } else if isP("{") {
                    let cs = tok.start
                    advance()
                    let c = JSNode(.jsxExpressionContainer, cs, cs)
                    c.a = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
                    try expect("}")
                    attr.a = finish(c)
                } else if isP("<") {
                    attr.a = try parseJSX()
                } else {
                    throw unexpected("expected JSX attribute value")
                }
            }
            el.list.append(finish(attr))
        }
        if isP("/") {
            advance()
            try expectJSXGreater()
            el.end = tok.end
            return el
        }
        try expectJSXGreater()
        el.list2 = try parseJSXChildren(from: tok.end)
        advance() // '/'
        try expect("/")
        if tok.kind == .name {
            let closing = try parseJSXName()
            if closing != el.name { errors.append(JSSyntaxError(message: "JSX closing tag </\(closing)> does not match <\(el.name ?? "")>", offset: tok.start)) }
        }
        try expectJSXGreater()
        el.end = tok.end
        return el
    }

    /// Children from byte offset `p` up to the closing `</`. Returns with the current token at that '<'.
    mutating func parseJSXChildren(from offset: Int) throws(Abort) -> [JSNode] {
        var kids: [JSNode] = []
        var p = offset
        while true {
            let text = lx.scanJSXText(at: p)
            if text.end > text.start {
                let t = JSNode(.jsxText, text.start, text.end)
                t.name = text.value
                if !text.value.allSatisfy(\.isWhitespace) { kids.append(t) }
            }
            lastEnd = text.end
            tok = lx.next()
            if tok.kind == .eof { throw unexpected("unterminated JSX element") }
            if isP("{") {
                let cs = tok.start
                advance()
                let c = JSNode(.jsxExpressionContainer, cs, cs)
                if !isP("}") {
                    c.a = try withIn { (p: inout JSParser) throws(Abort) in try p.parseExpression() }
                }
                guard isP("}") else { throw unexpected("expected '}'") }
                c.end = tok.end
                kids.append(c)
                p = tok.end
                continue
            }
            if isP("<") {
                if peek().isPunct("/") { return kids }
                let child = try parseJSXElementRaw()
                kids.append(child)
                p = tok.end
                continue
            }
            throw unexpected("unexpected token in JSX children")
        }
    }
}
