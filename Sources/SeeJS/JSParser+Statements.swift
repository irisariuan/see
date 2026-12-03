import Foundation

extension JSParser {
    mutating func parseStatement(topLevel: Bool = false) throws(Abort) -> JSNode {
        try enter()
        defer { depth -= 1 }
        let start = tok.start
        if tok.kind == .punct {
            switch tok.value {
            case "{": return try parseBlock()
            case ";": advance(); return node(.emptyStatement, start)
            default: break
            }
        }
        if tok.kind == .name, !tok.escaped {
            switch tok.value {
            case "var", "const": return try parseVarStatement()
            case "let":
                let nx = peek()
                if nx.kind == .name || nx.isPunct("[") || nx.isPunct("{") { return try parseVarStatement() }
            case "function": return try parseFunction(declaration: true, isAsync: false, start: start)
            case "async":
                let nx = peek()
                if nx.isName("function"), !nx.newlineBefore {
                    advance()
                    return try parseFunction(declaration: true, isAsync: true, start: start)
                }
            case "class": return try parseClass(declaration: true)
            case "if": return try parseIf()
            case "for": return try parseFor()
            case "while":
                advance()
                let n = JSNode(.whileStatement, start, start)
                n.a = try parseParenExpression()
                n.d = try parseStatement()
                return finish(n)
            case "do":
                advance()
                let n = JSNode(.doWhileStatement, start, start)
                n.d = try parseStatement()
                guard eatName("while") else { throw unexpected("expected 'while'") }
                n.a = try parseParenExpression()
                _ = eat(";")
                return finish(n)
            case "return":
                advance()
                let n = JSNode(.returnStatement, start, start)
                if !isP(";"), !isP("}"), tok.kind != .eof, !tok.newlineBefore { n.a = try parseExpression() }
                try semicolon()
                return finish(n)
            case "throw":
                advance()
                let n = JSNode(.throwStatement, start, start)
                n.a = try parseExpression()
                try semicolon()
                return finish(n)
            case "break", "continue":
                let n = JSNode(tok.value == "break" ? .breakStatement : .continueStatement, start, start)
                advance()
                if tok.kind == .name, !tok.newlineBefore, !Self.reserved.contains(tok.value) { n.name = tok.value; advance() }
                try semicolon()
                return finish(n)
            case "switch": return try parseSwitch()
            case "try": return try parseTry()
            case "debugger": advance(); try semicolon(); return node(.debuggerStatement, start)
            case "with":
                advance()
                let n = JSNode(.withStatement, start, start)
                n.a = try parseParenExpression()
                n.d = try parseStatement()
                return finish(n)
            case "import":
                let nx = peek()
                if !(nx.isPunct("(") || nx.isPunct(".")) { return try parseImport() }
            case "export": return try parseExport()
            default: break
            }
            // Labeled statement.
            if !Self.reserved.contains(tok.value), peek().isPunct(":") {
                let label = tok.value
                advance()
                advance()
                let n = JSNode(.labeledStatement, start, start)
                n.name = label
                n.a = try parseStatement()
                return finish(n)
            }
        }
        let n = JSNode(.expressionStatement, start, start)
        let isDirectiveCandidate = tok.kind == .string
        n.a = try parseExpression()
        if isDirectiveCandidate, n.a?.kind == .literal { n.name = n.a?.value?.stringValue }
        try semicolon()
        return finish(n)
    }

    mutating func parseBlock() throws(Abort) -> JSNode {
        let start = tok.start
        try expect("{")
        let n = JSNode(.blockStatement, start, start)
        while !isP("}") {
            guard tok.kind != .eof else { throw unexpected("expected '}'") }
            n.list.append(try parseStatement())
        }
        advance()
        return finish(n)
    }

    mutating func parseParenExpression() throws(Abort) -> JSNode {
        try expect("(")
        let e = try parseExpression()
        try expect(")")
        return e
    }

    mutating func parseVarStatement() throws(Abort) -> JSNode {
        let d = try parseVarDeclarations()
        try semicolon()
        return finish(d)
    }

    /// `var|let|const a = 1, b` (no trailing semicolon).
    mutating func parseVarDeclarations() throws(Abort) -> JSNode {
        let start = tok.start
        let n = JSNode(.variableDeclaration, start, start)
        n.name = tok.value
        advance()
        repeat {
            let ds = tok.start
            let d = JSNode(.variableDeclarator, ds, ds)
            d.a = try parseBindingTarget()
            if eat("=") { d.b = try parseAssignment() }
            n.list.append(finish(d))
        } while eat(",")
        return finish(n)
    }

    mutating func parseIf() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let n = JSNode(.ifStatement, start, start)
        n.a = try parseParenExpression()
        n.b = try parseStatement()
        if eatName("else") { n.c = try parseStatement() }
        return finish(n)
    }

    mutating func parseFor() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        var isAwait = false
        if isN("await") { advance(); isAwait = true }
        try expect("(")
        var initNode: JSNode?
        if isP(";") {
            // no init
        } else if isN("var") || isN("const") || (isN("let") && { let nx = peek(); return nx.kind == .name || nx.isPunct("[") || nx.isPunct("{") }()) {
            let save = noIn
            noIn = true
            initNode = try parseVarDeclarations()
            noIn = save
        } else {
            let save = noIn
            noIn = true
            initNode = try parseExpression()
            noIn = save
        }
        if let i = initNode, isN("of") || isN("in") {
            let n = JSNode(isN("of") ? .forOfStatement : .forInStatement, start, start)
            if isAwait { n.flags.insert(.await) }
            advance()
            n.a = i.kind == .variableDeclaration ? i : toPattern(i)
            n.b = n.kind == .forOfStatement ? try parseAssignment() : try parseExpression()
            try expect(")")
            n.d = try parseStatement()
            return finish(n)
        }
        let n = JSNode(.forStatement, start, start)
        n.a = initNode
        try expect(";")
        if !isP(";") { n.b = try parseExpression() }
        try expect(";")
        if !isP(")") { n.c = try parseExpression() }
        try expect(")")
        n.d = try parseStatement()
        return finish(n)
    }

    mutating func parseSwitch() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let n = JSNode(.switchStatement, start, start)
        n.a = try parseParenExpression()
        try expect("{")
        while !isP("}") {
            let cs = tok.start
            let c = JSNode(.switchCase, cs, cs)
            if eatName("case") {
                c.a = try parseExpression()
            } else if !eatName("default") {
                throw unexpected("expected 'case' or 'default'")
            }
            try expect(":")
            while !isP("}"), !isN("case"), !isN("default") {
                guard tok.kind != .eof else { throw unexpected("expected '}'") }
                c.list.append(try parseStatement())
            }
            n.list.append(finish(c))
        }
        advance()
        return finish(n)
    }

    mutating func parseTry() throws(Abort) -> JSNode {
        let start = tok.start
        advance()
        let n = JSNode(.tryStatement, start, start)
        n.a = try parseBlock()
        if isN("catch") {
            let cs = tok.start
            advance()
            let c = JSNode(.catchClause, cs, cs)
            if eat("(") {
                c.a = try parseBindingTarget()
                try expect(")")
            }
            c.b = try parseBlock()
            n.b = finish(c)
        }
        if eatName("finally") { n.c = try parseBlock() }
        guard n.b != nil || n.c != nil else { throw unexpected("expected 'catch' or 'finally'") }
        return finish(n)
    }

    // MARK: Modules

    mutating func parseModuleSource() throws(Abort) -> JSNode {
        guard tok.kind == .string else { throw unexpected("expected module specifier string") }
        let s = parseLiteralToken()
        // Import attributes: `with { type: "json" }` / legacy `assert { … }`.
        if (isN("with") || isN("assert")) && !tok.newlineBefore, peek().isPunct("{") {
            advance()
            _ = try parseObjectLiteral()
        }
        return s
    }

    /// Module export names may be strings (`export { a as "b-c" }`).
    mutating func parseModuleExportName() throws(Abort) -> JSNode {
        if tok.kind == .string { return parseLiteralToken() }
        return try parseIdentifier(allowReserved: true)
    }

    mutating func parseImport() throws(Abort) -> JSNode {
        sawModuleSyntax = true
        let start = tok.start
        advance()
        let n = JSNode(.importDeclaration, start, start)
        if tok.kind == .string {
            n.a = try parseModuleSource()
            try semicolon()
            return finish(n)
        }
        if tok.kind == .name, !isP("{") {
            let s = JSNode(.importDefaultSpecifier, tok.start, tok.start)
            s.b = try parseIdentifier()
            n.list.append(finish(s))
            _ = eat(",")
        }
        if isP("*") {
            let ss = tok.start
            advance()
            guard eatName("as") else { throw unexpected("expected 'as'") }
            let s = JSNode(.importNamespaceSpecifier, ss, ss)
            s.b = try parseIdentifier()
            n.list.append(finish(s))
        } else if eat("{") {
            while !isP("}") {
                let ss = tok.start
                let s = JSNode(.importSpecifier, ss, ss)
                s.a = try parseModuleExportName()
                if eatName("as") { s.b = try parseIdentifier() } else {
                    let local = JSNode(.identifier, s.a!.start, s.a!.end)
                    local.name = s.a!.name ?? s.a!.value?.stringValue
                    s.b = local
                }
                n.list.append(finish(s))
                if !eat(",") { break }
            }
            try expect("}")
        }
        guard eatName("from") else { throw unexpected("expected 'from'") }
        n.a = try parseModuleSource()
        try semicolon()
        return finish(n)
    }

    mutating func parseExport() throws(Abort) -> JSNode {
        sawModuleSyntax = true
        let start = tok.start
        advance()
        if isP("*") {
            advance()
            let n = JSNode(.exportAllDeclaration, start, start)
            if eatName("as") { n.a = try parseModuleExportName() }
            guard eatName("from") else { throw unexpected("expected 'from'") }
            n.b = try parseModuleSource()
            try semicolon()
            return finish(n)
        }
        if isN("default") {
            advance()
            let n = JSNode(.exportDefaultDeclaration, start, start)
            let ds = tok.start
            if isN("function") {
                n.a = try parseFunction(declaration: true, isAsync: false, start: ds, optionalName: true)
            } else if isN("async"), peek().isName("function") {
                advance()
                n.a = try parseFunction(declaration: true, isAsync: true, start: ds, optionalName: true)
            } else if isN("class") {
                n.a = try parseClass(declaration: true, optionalName: true)
            } else {
                n.a = try parseAssignment()
                try semicolon()
            }
            return finish(n)
        }
        let n = JSNode(.exportNamedDeclaration, start, start)
        if eat("{") {
            while !isP("}") {
                let ss = tok.start
                let s = JSNode(.exportSpecifier, ss, ss)
                s.a = try parseModuleExportName()
                s.b = eatName("as") ? try parseModuleExportName() : s.a
                n.list.append(finish(s))
                if !eat(",") { break }
            }
            try expect("}")
            if eatName("from") { n.b = try parseModuleSource() }
            try semicolon()
            return finish(n)
        }
        n.a = try parseStatement()
        return finish(n)
    }
}
