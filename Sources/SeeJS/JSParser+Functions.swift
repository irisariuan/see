import Foundation

extension JSParser {
    // MARK: Functions

    /// At `function` (after any `async`).
    mutating func parseFunction(declaration: Bool, isAsync: Bool, start: Int, optionalName: Bool = false) throws(Abort) -> JSNode {
        advance() // function
        let n = JSNode(declaration ? .functionDeclaration : .functionExpression, start, start)
        if isAsync { n.flags.insert(.async) }
        if eat("*") { n.flags.insert(.generator) }
        if tok.kind == .name, !isP("(") {
            n.a = try parseIdentifier()
        } else if declaration, !optionalName {
            throw unexpected("expected function name")
        }
        let saved = (inFunction, inAsync, inGenerator, noIn)
        inFunction = true; inAsync = isAsync; inGenerator = n.isGenerator; noIn = false
        defer { (inFunction, inAsync, inGenerator, noIn) = saved }
        n.list = try parseParams()
        n.b = try parseBlock()
        return finish(n)
    }

    mutating func parseParams() throws(Abort) -> [JSNode] {
        try expect("(")
        var out: [JSNode] = []
        while !isP(")") {
            if isP("...") {
                let s = tok.start
                advance()
                let r = JSNode(.restElement, s, s)
                r.a = try parseBindingTarget()
                out.append(finish(r))
                _ = eat(",")
                break
            }
            out.append(try parseBindingElement())
            if !eat(",") { break }
        }
        try expect(")")
        return out
    }

    // MARK: Classes

    mutating func parseClass(declaration: Bool, optionalName: Bool = false) throws(Abort) -> JSNode {
        let start = tok.start
        advance() // class
        let n = JSNode(declaration ? .classDeclaration : .classExpression, start, start)
        if tok.kind == .name, !isN("extends"), !isP("{") {
            n.a = try parseIdentifier()
        } else if declaration, !optionalName {
            throw unexpected("expected class name")
        }
        if eatName("extends") {
            let s = tok.start
            n.b = try parseSubscripts(try parseExprAtom(), start: s, noCalls: false)
        }
        try expect("{")
        while !isP("}") {
            if eat(";") { continue }
            guard tok.kind != .eof else { throw unexpected("expected '}'") }
            n.list.append(try parseClassMember())
        }
        advance()
        return finish(n)
    }

    mutating func parseClassMember() throws(Abort) -> JSNode {
        let start = tok.start
        var isStatic = false
        if isN("static"), modifierApplies() {
            advance()
            isStatic = true
            if isP("{") {
                let b = JSNode(.staticBlock, start, start)
                let saved = (inFunction, inAsync, inGenerator)
                inFunction = true; inAsync = false; inGenerator = false
                defer { (inFunction, inAsync, inGenerator) = saved }
                b.list = try parseBlock().list
                return finish(b)
            }
        }
        var kind = "method"
        var isAsync = false, isGen = false
        if tok.kind == .name, !tok.escaped, ["async", "get", "set"].contains(tok.value), modifierApplies() {
            if tok.value == "async" { isAsync = true } else { kind = tok.value }
            advance()
        }
        if eat("*") { isGen = true }
        let m = JSNode(.methodDefinition, start, start)
        if isStatic { m.flags.insert(.isStatic) }
        m.a = try parsePropertyKey(m)
        if isP("(") {
            if kind == "method", !isStatic, !m.isComputed, m.keyName == "constructor" { kind = "constructor" }
            m.name = kind
            m.b = try parseMethod(start: tok.start, isAsync: isAsync, isGenerator: isGen)
            return finish(m)
        }
        // Field.
        let f = JSNode(.propertyDefinition, start, start)
        f.flags = m.flags
        f.a = m.a
        if eat("=") {
            let saved = (inFunction, inAsync, inGenerator)
            inFunction = true; inAsync = false; inGenerator = false
            defer { (inFunction, inAsync, inGenerator) = saved }
            f.b = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
        }
        try semicolon()
        return finish(f)
    }

    // MARK: Patterns

    mutating func parseBindingElement() throws(Abort) -> JSNode {
        let start = tok.start
        let target = try parseBindingTarget()
        guard isP("=") else { return target }
        advance()
        let n = JSNode(.assignmentPattern, start, start)
        n.a = target
        n.b = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
        return finish(n)
    }

    mutating func parseBindingTarget() throws(Abort) -> JSNode {
        let start = tok.start
        if eat("[") {
            let n = JSNode(.arrayPattern, start, start)
            while !isP("]") {
                if isP(",") { n.list.append(JSNode(.hole, tok.start, tok.start)); advance(); continue }
                if isP("...") {
                    let s = tok.start
                    advance()
                    let r = JSNode(.restElement, s, s)
                    r.a = try parseBindingTarget()
                    n.list.append(finish(r))
                } else {
                    n.list.append(try parseBindingElement())
                }
                if !eat(",") { break }
            }
            try expect("]")
            return finish(n)
        }
        if eat("{") {
            let n = JSNode(.objectPattern, start, start)
            while !isP("}") {
                let ps = tok.start
                if isP("...") {
                    advance()
                    let r = JSNode(.restElement, ps, ps)
                    r.a = try parseBindingTarget()
                    n.list.append(finish(r))
                } else {
                    let p = JSNode(.property, ps, ps)
                    p.name = "init"
                    let keyIsIdent = tok.kind == .name
                    p.a = try parsePropertyKey(p)
                    if eat(":") {
                        p.b = try parseBindingElement()
                    } else {
                        guard keyIsIdent, let key = p.a, key.kind == .identifier else { throw unexpected("expected ':'") }
                        p.flags.insert(.shorthand)
                        let local = JSNode(.identifier, key.start, key.end)
                        local.name = key.name
                        if eat("=") {
                            let ap = JSNode(.assignmentPattern, key.start, key.start)
                            ap.a = local
                            ap.b = try withIn { (p: inout JSParser) throws(Abort) in try p.parseAssignment() }
                            p.b = finish(ap)
                        } else {
                            p.b = local
                        }
                    }
                    n.list.append(finish(p))
                }
                if !eat(",") { break }
            }
            try expect("}")
            return finish(n)
        }
        return try parseIdentifier()
    }

    /// Reinterpret an expression as an assignment target (destructuring assignment, arrow params, for-in/of heads).
    func toPattern(_ e: JSNode) -> JSNode {
        switch e.kind {
        case .arrayExpression:
            e.kind = .arrayPattern
            e.list = e.list.map(toPattern)
        case .objectExpression:
            e.kind = .objectPattern
            e.list = e.list.map(toPattern)
        case .property:
            if let v = e.b { e.b = toPattern(v) }
        case .spreadElement:
            e.kind = .restElement
            if let a = e.a { e.a = toPattern(a) }
        case .assignmentExpression where e.name == "=":
            e.kind = .assignmentPattern
            e.name = nil
            if let a = e.a { e.a = toPattern(a) }
        default: break
        }
        return e
    }
}
