import Foundation

extension JSParser {
    struct State {
        var lx: JSLexer
        var tok: JSToken
        var lastEnd: Int
        var errors: Int
        var depth: Int
    }
    func save() -> State { State(lx: lx, tok: tok, lastEnd: lastEnd, errors: errors.count, depth: depth) }
    mutating func restore(_ s: State) {
        lx = s.lx; tok = s.tok; lastEnd = s.lastEnd; depth = s.depth
        if errors.count > s.errors { errors.removeLast(errors.count - s.errors) }
    }

    // MARK: Sequence and assignment

    mutating func parseExpression() throws(Abort) -> JSNode {
        let start = tok.start
        let first = try parseAssignment()
        guard isP(",") else { return first }
        let n = JSNode(.sequenceExpression, start, start)
        n.list.append(first)
        while eat(",") { n.list.append(try parseAssignment()) }
        return finish(n)
    }

    static let assignOps: Set<String> = ["=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="]

    mutating func parseAssignment() throws(Abort) -> JSNode {
        try enter()
        defer { depth -= 1 }
        if inGenerator, isN("yield") { return try parseYield() }
        if let arrow = try tryArrow() { return arrow }
        let start = tok.start
        let left = try parseConditional()
        if tok.kind == .punct, Self.assignOps.contains(tok.value) {
            let op = tok.value
            advance()
            let n = JSNode(.assignmentExpression, start, start)
            n.name = op
            n.a = op == "=" ? toPattern(left) : left
            n.b = try parseAssignment()
            return finish(n)
        }
        return left
    }

    mutating func parseYield() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let n = JSNode(.yieldExpression, start, start)
        if eat("*") { n.flags.insert(.delegate); n.a = try parseAssignment(); return finish(n) }
        if !tok.newlineBefore, !(tok.kind == .punct && [")", "]", "}", ",", ";", ":"].contains(tok.value)), tok.kind != .eof {
            n.a = try parseAssignment()
        }
        return finish(n)
    }

    /// Arrow functions: `x =>`, `(a, b) =>`, `async x =>`, `async (a) =>`. Parenthesised forms are
    /// parsed speculatively as parameter lists and abandoned when no `=>` follows.
    mutating func tryArrow() throws(Abort) -> JSNode? {
        let start = tok.start
        let before = save()
        var isAsync = false
        if isN("async") {
            let nx = peek()
            guard !nx.newlineBefore, (nx.kind == .name && !nx.isName("function")) || nx.isPunct("(") else { return nil }
            advance()
            isAsync = true
        }
        if tok.kind == .name, !Self.reserved.contains(tok.value) || tok.escaped {
            let nx = peek()
            if nx.isPunct("=>"), !nx.newlineBefore {
                let param = try parseIdentifier()
                advance() // =>
                return try parseArrowBody(start: start, params: [param], isAsync: isAsync)
            }
            if isAsync { restore(before) }
            return nil
        }
        guard isP("(") else { if isAsync { restore(before) }; return nil }
        let spec = save()
        do throws(Abort) {
            let params = try parseParams()
            if isP("=>"), !tok.newlineBefore {
                advance()
                return try parseArrowBody(start: start, params: params, isAsync: isAsync)
            }
        } catch {
            // Not a parameter list (or a genuine error inside the body: re-raise it below).
            if lx.pos > spec.lx.pos, error.message.contains("nesting too deep") { throw error }
        }
        restore(isAsync ? before : spec)
        return nil
    }

    mutating func parseArrowBody(start: Int, params: [JSNode], isAsync: Bool) throws(Abort) -> JSNode {
        let n = JSNode(.arrowFunctionExpression, start, start)
        n.list = params
        if isAsync { n.flags.insert(.async) }
        let saved = (inFunction, inAsync, inGenerator, noIn)
        inFunction = true; inAsync = isAsync; inGenerator = false
        defer { (inFunction, inAsync, inGenerator, noIn) = saved }
        if isP("{") {
            noIn = false
            n.b = try parseBlock()
        } else {
            n.flags.insert(.expressionBody)
            n.b = try parseAssignment()
        }
        return finish(n)
    }

    // MARK: Conditional and binary

    mutating func parseConditional() throws(Abort) -> JSNode {
        let start = tok.start
        let test = try parseBinary(0)
        guard isP("?") else { return test }
        advance()
        let n = JSNode(.conditionalExpression, start, start)
        n.a = test
        let saved = noIn
        noIn = false
        n.b = try parseAssignment()
        noIn = saved
        try expect(":")
        n.c = try parseAssignment()
        return finish(n)
    }

    static let precedence: [String: Int] = [
        "??": 1, "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "===": 6, "!==": 6,
        "<": 7, ">": 7, "<=": 7, ">=": 7, "instanceof": 7, "in": 7, "<<": 8, ">>": 8, ">>>": 8,
        "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 11,
    ]

    func binaryPrecedence() -> Int? {
        if tok.kind == .punct { return Self.precedence[tok.value] }
        if tok.kind == .name, !tok.escaped {
            if tok.value == "instanceof" { return 7 }
            if tok.value == "in", !noIn { return 7 }
        }
        return nil
    }

    mutating func parseBinary(_ minPrec: Int) throws(Abort) -> JSNode {
        let start = tok.start
        var left: JSNode
        if tok.kind == .privateName, peek().isName("in") { // #x in obj
            left = JSNode(.privateIdentifier, tok.start, tok.end)
            left.name = String(tok.value)
            advance()
        } else {
            left = try parseUnary()
        }
        while let prec = binaryPrecedence(), prec > minPrec {
            let op = tok.value
            advance()
            // `**` is right-associative.
            let right = try parseBinary(op == "**" ? prec - 1 : prec)
            let n = JSNode(op == "||" || op == "&&" || op == "??" ? .logicalExpression : .binaryExpression, start, start)
            n.name = op
            n.a = left
            n.b = right
            left = finish(n)
        }
        return left
    }

    // MARK: Unary and postfix

    static let unaryOps: Set<String> = ["!", "~", "+", "-"]
    static let unaryWords: Set<String> = ["typeof", "void", "delete"]

    mutating func parseUnary() throws(Abort) -> JSNode {
        try enter()
        defer { depth -= 1 }
        let start = tok.start
        if tok.kind == .punct, Self.unaryOps.contains(tok.value) || tok.value == "++" || tok.value == "--" {
            let op = tok.value
            advance()
            let n = JSNode(op == "++" || op == "--" ? .updateExpression : .unaryExpression, start, start)
            n.name = op
            n.flags.insert(.prefix)
            n.a = try parseUnary()
            return finish(n)
        }
        if tok.kind == .name, !tok.escaped, Self.unaryWords.contains(tok.value) {
            let op = tok.value
            advance()
            let n = JSNode(.unaryExpression, start, start)
            n.name = op
            n.flags.insert(.prefix)
            n.a = try parseUnary()
            return finish(n)
        }
        if isN("await"), inAsync || (!inFunction && awaitStartsExpression()) {
            advance()
            let n = JSNode(.awaitExpression, start, start)
            n.a = try parseUnary()
            return finish(n)
        }
        let e = try parseSubscripts(try parseExprAtom(), start: start, noCalls: false)
        if tok.kind == .punct, tok.value == "++" || tok.value == "--", !tok.newlineBefore {
            let n = JSNode(.updateExpression, start, start)
            n.name = tok.value
            n.a = e
            advance()
            return finish(n)
        }
        return e
    }

    /// Top-level `await` in scripts is an identifier unless an operand follows on the same line.
    mutating func awaitStartsExpression() -> Bool {
        let nx = peek()
        if nx.newlineBefore || nx.kind == .eof { return false }
        if nx.kind == .punct { return ["(", "[", "{", "!", "~", "-", "+", "`", "/"].contains(nx.value) }
        return !(nx.isName("in") || nx.isName("instanceof") || nx.isName("of"))
    }

    // MARK: Calls and members

    mutating func parseSubscripts(_ base: JSNode, start: Int, noCalls: Bool) throws(Abort) -> JSNode {
        var e = base
        var chained = false
        while true {
            if isP(".") {
                advance()
                let n = JSNode(.memberExpression, start, start)
                n.a = e
                n.b = try parseMemberName()
                e = finish(n)
            } else if isP("?.") {
                if noCalls { break }
                advance()
                chained = true
                if isP("(") {
                    let n = JSNode(.callExpression, start, start)
                    n.a = e
                    n.flags.insert(.optional)
                    n.list = try parseArguments()
                    e = finish(n)
                } else if eat("[") {
                    let n = JSNode(.memberExpression, start, start)
                    n.a = e
                    n.flags.formUnion([.computed, .optional])
                    n.b = try withIn { (p: inout JSParser) throws(Abort) in try p.parseExpression() }
                    try expect("]")
                    e = finish(n)
                } else {
                    let n = JSNode(.memberExpression, start, start)
                    n.a = e
                    n.flags.insert(.optional)
                    n.b = try parseMemberName()
                    e = finish(n)
                }
            } else if isP("[") {
                advance()
                let n = JSNode(.memberExpression, start, start)
                n.a = e
                n.flags.insert(.computed)
                n.b = try withIn { (p: inout JSParser) throws(Abort) in try p.parseExpression() }
                try expect("]")
                e = finish(n)
            } else if !noCalls, isP("(") {
                let n = JSNode(.callExpression, start, start)
                n.a = e
                n.list = try parseArguments()
                e = finish(n)
            } else if tok.kind == .template {
                let n = JSNode(.taggedTemplateExpression, start, start)
                n.a = e
                n.b = try parseTemplate()
                e = finish(n)
            } else {
                break
            }
        }
        if chained {
            let c = JSNode(.chainExpression, start, lastEnd)
            c.a = e
            return c
        }
        return e
    }

    mutating func parseMemberName() throws(Abort) -> JSNode {
        if tok.kind == .privateName {
            let n = JSNode(.privateIdentifier, tok.start, tok.end)
            n.name = tok.value
            advance()
            return n
        }
        return try parseIdentifier(allowReserved: true)
    }

    mutating func withIn<T>(_ body: (inout JSParser) throws(Abort) -> T) throws(Abort) -> T {
        let saved = noIn
        noIn = false
        defer { noIn = saved }
        return try body(&self)
    }

    mutating func parseArguments() throws(Abort) -> [JSNode] {
        try expect("(")
        let saved = noIn
        noIn = false
        defer { noIn = saved }
        var args: [JSNode] = []
        while !isP(")") {
            if isP("...") {
                let s = tok.start
                advance()
                let sp = JSNode(.spreadElement, s, s)
                sp.a = try parseAssignment()
                args.append(finish(sp))
            } else {
                args.append(try parseAssignment())
            }
            if !eat(",") { break }
        }
        try expect(")")
        return args
    }
}
