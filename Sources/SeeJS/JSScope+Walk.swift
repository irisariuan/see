import Foundation

/// Pass 1: build the scope tree and declare every binding (hoisting needs all of them before any
/// reference is resolved).
struct Declarer {
    let analysis: JSScopeAnalysis

    func newScope(_ kind: JSScope.Kind, _ node: JSNode, _ parent: JSScope) -> JSScope {
        let s = JSScope(kind: kind, node: node, parent: parent)
        analysis.scopeOf[ObjectIdentifier(node)] = s
        return s
    }

    func declarePattern(_ p: JSNode, _ kind: JSBindingKind, _ scope: JSScope) {
        var ids: [JSNode] = []
        JSScopeAnalysis.patternIdentifiers(p, into: &ids)
        for id in ids { analysis.declare(id, kind, in: scope) }
    }

    mutating func visitChildren(_ n: JSNode, _ scope: JSScope) {
        n.forEachChild { visit($0, scope) }
    }

    mutating func visitFunction(_ n: JSNode, _ scope: JSScope) {
        let fs = newScope(.function, n, scope)
        if n.kind != .functionDeclaration, let id = n.a { analysis.declare(id, .functionName, in: fs) }
        for p in n.list {
            declarePattern(p, .parameter, fs)
            visit(p, fs)
        }
        guard let body = n.b else { return }
        if body.kind == .blockStatement {
            analysis.scopeOf[ObjectIdentifier(body)] = fs
            for s in body.list { visit(s, fs) }
        } else {
            visit(body, fs)
        }
    }

    mutating func visit(_ n: JSNode, _ scope: JSScope) {
        switch n.kind {
        case .variableDeclaration:
            let kind: JSBindingKind = n.name == "let" ? .let : n.name == "const" ? .const : .var
            for d in n.list {
                if let id = d.a { declarePattern(id, kind, scope); visit(id, scope) }
                if let i = d.b { visit(i, scope) }
            }
        case .functionDeclaration:
            if let id = n.a { analysis.declare(id, .function, in: scope) }
            visitFunction(n, scope)
        case .functionExpression, .arrowFunctionExpression:
            visitFunction(n, scope)
        case .classDeclaration, .classExpression:
            if n.kind == .classDeclaration, let id = n.a { analysis.declare(id, .class, in: scope) }
            if let sup = n.b { visit(sup, scope) }
            let cs = newScope(.class, n, scope)
            if let id = n.a { analysis.declare(id, .className, in: cs) }
            for m in n.list { visit(m, cs) }
        case .staticBlock:
            let fs = newScope(.function, n, scope)
            for s in n.list { visit(s, fs) }
        case .blockStatement:
            let bs = newScope(.block, n, scope)
            for s in n.list { visit(s, bs) }
        case .forStatement, .forInStatement, .forOfStatement:
            visitChildren(n, newScope(.for, n, scope))
        case .switchStatement:
            if let d = n.a { visit(d, scope) }
            let ss = newScope(.switch, n, scope)
            for c in n.list { visit(c, ss) }
        case .catchClause:
            let cs = newScope(.catch, n, scope)
            if let p = n.a { declarePattern(p, .catch, cs); visit(p, cs) }
            if let body = n.b {
                analysis.scopeOf[ObjectIdentifier(body)] = cs
                for s in body.list { visit(s, cs) }
            }
        case .importDeclaration:
            for s in n.list { if let local = s.b { analysis.declare(local, .import, in: analysis.root) } }
        default:
            visitChildren(n, scope)
        }
    }
}

/// Pass 2: resolve identifiers in reference position.
struct Resolver {
    let analysis: JSScopeAnalysis

    func reference(_ id: JSNode, _ scope: JSScope, write: Bool = false, readWrite: Bool = false) {
        guard id.kind == .identifier, let name = id.name else { return }
        let r = JSReference(node: id, isWrite: write || readWrite, isReadWrite: readWrite)
        if let b = scope.lookup(name) {
            b.references.append(r)
            analysis.byNode[ObjectIdentifier(id)] = b
        } else {
            analysis.globals[name, default: []].append(r)
        }
    }

    func scope(_ n: JSNode, _ outer: JSScope) -> JSScope { analysis.scopeOf[ObjectIdentifier(n)] ?? outer }

    /// A declaration pattern: identifiers are already declared; default values and computed keys are reads.
    mutating func visitDeclPattern(_ p: JSNode, _ scope: JSScope) {
        switch p.kind {
        case .identifier: break
        case .assignmentPattern:
            if let l = p.a { visitDeclPattern(l, scope) }
            if let r = p.b { visit(r, scope) }
        case .arrayPattern: for e in p.list { visitDeclPattern(e, scope) }
        case .objectPattern:
            for prop in p.list {
                if prop.kind == .restElement { if let a = prop.a { visitDeclPattern(a, scope) }; continue }
                if prop.isComputed, let k = prop.a { visit(k, scope) }
                if let v = prop.b { visitDeclPattern(v, scope) }
            }
        case .restElement: if let a = p.a { visitDeclPattern(a, scope) }
        default: visit(p, scope)
        }
    }

    /// An assignment target: identifiers are writes; member expressions are evaluated (reads).
    mutating func visitWritePattern(_ p: JSNode, _ scope: JSScope, readWrite: Bool) {
        switch p.kind {
        case .identifier: reference(p, scope, write: true, readWrite: readWrite)
        case .assignmentPattern:
            if let l = p.a { visitWritePattern(l, scope, readWrite: false) }
            if let r = p.b { visit(r, scope) }
        case .arrayPattern, .arrayExpression: for e in p.list { visitWritePattern(e, scope, readWrite: false) }
        case .objectPattern, .objectExpression:
            for prop in p.list {
                if prop.kind == .restElement || prop.kind == .spreadElement { if let a = prop.a { visitWritePattern(a, scope, readWrite: false) }; continue }
                if prop.isComputed, let k = prop.a { visit(k, scope) }
                if let v = prop.b { visitWritePattern(v, scope, readWrite: false) }
            }
        case .restElement, .spreadElement: if let a = p.a { visitWritePattern(a, scope, readWrite: false) }
        default: visit(p, scope)
        }
    }

    mutating func visit(_ n: JSNode, _ outer: JSScope) {
        let s = scope(n, outer)
        switch n.kind {
        case .identifier:
            reference(n, outer)
        case .memberExpression:
            if let o = n.a { visit(o, outer) }
            if n.isComputed, let p = n.b { visit(p, outer) }
        case .property, .methodDefinition, .propertyDefinition:
            if n.isComputed, let k = n.a { visit(k, outer) }
            if let v = n.b {
                if n.kind == .property, n.parent?.kind == .objectPattern { visitDeclPattern(v, outer) } else { visit(v, outer) }
            }
        case .variableDeclarator:
            if let id = n.a { visitDeclPattern(id, outer) }
            if let i = n.b { visit(i, outer) }
        case .functionDeclaration, .functionExpression, .arrowFunctionExpression:
            for p in n.list { visitDeclPattern(p, s) }
            if let body = n.b {
                if body.kind == .blockStatement { for st in body.list { visit(st, s) } } else { visit(body, s) }
            }
        case .classDeclaration, .classExpression:
            if let sup = n.b { visit(sup, outer) }
            for m in n.list { visit(m, s) }
        case .catchClause:
            if let p = n.a { visitDeclPattern(p, s) }
            if let body = n.b { for st in body.list { visit(st, s) } }
        case .assignmentExpression:
            if let l = n.a { visitWritePattern(l, outer, readWrite: n.name != "=") }
            if let r = n.b { visit(r, outer) }
        case .updateExpression:
            if let a = n.a { if a.kind == .identifier { reference(a, outer, readWrite: true) } else { visit(a, outer) } }
        case .forInStatement, .forOfStatement:
            if let l = n.a { if l.kind == .variableDeclaration { visit(l, s) } else { visitWritePattern(l, s, readWrite: false) } }
            if let r = n.b { visit(r, s) }
            if let body = n.d { visit(body, s) }
        case .importDeclaration, .importSpecifier, .importDefaultSpecifier, .importNamespaceSpecifier, .exportAllDeclaration:
            break
        case .exportSpecifier:
            if n.parent?.b == nil, let local = n.a, local.kind == .identifier { reference(local, outer) }
        case .exportNamedDeclaration:
            if let d = n.a { visit(d, outer) }
            if n.b == nil { for sp in n.list { visit(sp, outer) } }
        case .switchStatement:
            if let d = n.a { visit(d, outer) }
            for c in n.list { visit(c, s) }
        default:
            n.forEachChild { visit($0, s) }
        }
    }
}
