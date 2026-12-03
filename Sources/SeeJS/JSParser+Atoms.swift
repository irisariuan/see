import Foundation

extension JSParser {
    // MARK: Primary expressions

    mutating func parseExprAtom() throws(Abort) -> JSNode {
        let start = tok.start
        switch tok.kind {
        case .name where !tok.escaped:
            switch tok.value {
            case "function": return try parseFunction(declaration: false, isAsync: false, start: start)
            case "async":
                let nx = peek()
                if nx.isName("function"), !nx.newlineBefore {
                    advance()
                    return try parseFunction(declaration: false, isAsync: true, start: start)
                }
            case "class": return try parseClass(declaration: false)
            case "this": advance(); return node(.thisExpression, start)
            case "super": advance(); return node(.superExpression, start)
            case "null":
                advance()
                let n = node(.literal, start); n.value = .null; return n
            case "true", "false":
                let v = tok.value == "true"
                advance()
                let n = node(.literal, start); n.value = .bool(v); return n
            case "new": return try parseNew()
            case "import":
                advance()
                if eat(".") {
                    let prop = try parseIdentifier(allowReserved: true)
                    let n = node(.metaProperty, start)
                    n.name = "import." + (prop.name ?? "")
                    sawModuleSyntax = true
                    return n
                }
                try expect("(")
                let n = JSNode(.importExpression, start, start)
                n.a = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
                if eat(","), !isP(")") { _ = try parseAssignment(); _ = eat(",") }
                try expect(")")
                return finish(n)
            default: break
            }
            return try parseIdentifier()
        case .name:
            return try parseIdentifier()
        case .string, .number, .bigint:
            return parseLiteralToken()
        case .template:
            return try parseTemplate()
        case .privateName:
            let n = JSNode(.privateIdentifier, tok.start, tok.end)
            n.name = tok.value
            advance()
            return n
        case .punct:
            switch tok.value {
            case "/", "/=":
                tok = lx.rescanRegex(tok)
                guard tok.kind == .regex else { throw unexpected() }
                let n = JSNode(.literal, tok.start, tok.end)
                n.value = .regex(pattern: tok.value, flags: tok.flags)
                advance()
                return n
            case "(":
                advance()
                let e = try withIn { (p: inout JSParser) throws(Abort) in try p.parseExpression() }
                try expect(")")
                e.flags.insert(.parenthesized)
                return e
            case "[": return try parseArrayLiteral()
            case "{": return try parseObjectLiteral()
            case "<" where jsx: return try parseJSX()
            case "@":
                // Decorators: skip `@expr` and parse what follows.
                advance()
                _ = try parseSubscripts(try parseExprAtom(), start: tok.start, noCalls: false)
                return try parseExprAtom()
            default: break
            }
        default: break
        }
        throw unexpected()
    }

    mutating func parseNew() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        if eat(".") {
            let prop = try parseIdentifier(allowReserved: true)
            let n = node(.metaProperty, start)
            n.name = "new." + (prop.name ?? "")
            return n
        }
        let n = JSNode(.newExpression, start, start)
        let cs = tok.start
        let calleeAtom = isN("new") ? try parseNew() : try parseExprAtom()
        n.a = try parseSubscripts(calleeAtom, start: cs, noCalls: true)
        if isP("(") { n.list = try parseArguments() }
        return finish(n)
    }

    mutating func parseLiteralToken() -> JSNode {
        let n = JSNode(.literal, tok.start, tok.end)
        switch tok.kind {
        case .string: n.value = .string(tok.value)
        case .bigint: n.value = .bigint(tok.value)
        default: n.value = .number(Self.numberValue(tok.value))
        }
        advance()
        return n
    }

    static func numberValue(_ raw: String) -> Double {
        let t = raw.replacingOccurrences(of: "_", with: "")
        let lower = t.lowercased()
        if lower.hasPrefix("0x") { return Double(UInt64(lower.dropFirst(2), radix: 16) ?? 0) }
        if lower.hasPrefix("0o") { return Double(UInt64(lower.dropFirst(2), radix: 8) ?? 0) }
        if lower.hasPrefix("0b") { return Double(UInt64(lower.dropFirst(2), radix: 2) ?? 0) }
        if t.count > 1, t.hasPrefix("0"), t.allSatisfy({ ("0"..."7").contains($0) }) { return Double(UInt64(t, radix: 8) ?? 0) }
        return Double(t) ?? .nan
    }

    mutating func parseTemplate() throws(Abort) -> JSNode {
        let start = tok.start
        let n = JSNode(.templateLiteral, start, start)
        while true {
            guard tok.kind == .template else { throw unexpected("expected template continuation") }
            let q = JSNode(.templateElement, tok.start, tok.end)
            q.name = tok.value
            n.list.append(q)
            if tok.tail { q.flags.insert(.tail); advance(); break }
            advance()
            n.list2.append(try withIn { (p: inout JSParser) throws(Abort) in try p.parseExpression() })
            guard isP("}") else { throw unexpected("expected '}' in template") }
            tok = lx.rescanTemplateContinuation(tok)
        }
        return finish(n)
    }

    // MARK: Arrays and objects

    mutating func parseArrayLiteral() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let saved = noIn
        noIn = false
        defer { noIn = saved }
        let n = JSNode(.arrayExpression, start, start)
        while !isP("]") {
            if isP(",") {
                n.list.append(JSNode(.hole, tok.start, tok.start))
                advance()
                continue
            }
            if isP("...") {
                let s = tok.start
                advance()
                let sp = JSNode(.spreadElement, s, s)
                sp.a = try parseAssignment()
                n.list.append(finish(sp))
            } else {
                n.list.append(try parseAssignment())
            }
            if !eat(",") { break }
        }
        try expect("]")
        return finish(n)
    }

    mutating func parseObjectLiteral() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let saved = noIn
        noIn = false
        defer { noIn = saved }
        let n = JSNode(.objectExpression, start, start)
        while !isP("}") {
            n.list.append(try parseObjectMember())
            if !eat(",") { break }
        }
        try expect("}")
        return finish(n)
    }

    /// True if the current token can start a property key (so a preceding get/set/async/static is a modifier).
    mutating func modifierApplies() -> Bool {
        let nx = peek()
        if nx.newlineBefore, tok.value == "async" { return false }
        if nx.kind == .punct { return nx.value == "[" || nx.value == "*" || nx.value == "{" && tok.value == "static" }
        return nx.kind != .eof && nx.kind != .error
    }

    mutating func parseObjectMember() throws(Abort) -> JSNode {
        let start = tok.start
        if isP("...") {
            advance()
            let sp = JSNode(.spreadElement, start, start)
            sp.a = try parseAssignment()
            return finish(sp)
        }
        let p = JSNode(.property, start, start)
        p.name = "init"
        var isAsync = false, isGen = false
        if tok.kind == .name, !tok.escaped, ["async", "get", "set"].contains(tok.value), modifierApplies() {
            if tok.value == "async" { isAsync = true } else { p.name = tok.value }
            advance()
        }
        if eat("*") { isGen = true }
        let keyIsIdent = tok.kind == .name
        p.a = try parsePropertyKey(p)
        if isP("(") || isAsync || isGen || p.name != "init" {
            p.flags.insert(.method)
            p.b = try parseMethod(start: tok.start, isAsync: isAsync, isGenerator: isGen)
            return finish(p)
        }
        if eat(":") {
            p.b = try parseAssignment()
            return finish(p)
        }
        // Shorthand `{ a }` or cover-initialised `{ a = 1 }` (only valid as a pattern).
        guard keyIsIdent, let key = p.a, key.kind == .identifier else { throw unexpected("expected ':'") }
        p.flags.insert(.shorthand)
        let local = JSNode(.identifier, key.start, key.end)
        local.name = key.name
        if isP("=") {
            advance()
            let ap = JSNode(.assignmentPattern, key.start, key.start)
            ap.a = local
            ap.b = try parseAssignment()
            p.b = finish(ap)
        } else {
            p.b = local
        }
        return finish(p)
    }

    mutating func parsePropertyKey(_ owner: JSNode) throws(Abort) -> JSNode {
        switch tok.kind {
        case .string, .number, .bigint: return parseLiteralToken()
        case .privateName:
            let n = JSNode(.privateIdentifier, tok.start, tok.end)
            n.name = tok.value
            advance()
            return n
        case .name: return try parseIdentifier(allowReserved: true)
        case .punct where tok.value == "[":
            advance()
            owner.flags.insert(.computed)
            let k = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
            try expect("]")
            return k
        default: throw unexpected("expected property name")
        }
    }

    mutating func parseMethod(start: Int, isAsync: Bool, isGenerator: Bool) throws(Abort) -> JSNode {
        let f = JSNode(.functionExpression, start, start)
        if isAsync { f.flags.insert(.async) }
        if isGenerator { f.flags.insert(.generator) }
        let saved = (inFunction, inAsync, inGenerator, noIn)
        inFunction = true; inAsync = isAsync; inGenerator = isGenerator; noIn = false
        defer { (inFunction, inAsync, inGenerator, noIn) = saved }
        f.list = try parseParams()
        f.b = try parseBlock()
        return finish(f)
    }
}
