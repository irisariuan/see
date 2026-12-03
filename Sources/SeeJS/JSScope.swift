import Foundation

public enum JSBindingKind: String, Sendable, Codable {
    case `var`, `let`, const, function, `class`, parameter, `import`, `catch`, functionName = "function-name", className = "class-name"
}

/// A declared name and every place it is used.
public final class JSBinding: @unchecked Sendable {
    public let name: String
    public let kind: JSBindingKind
    public unowned let scope: JSScope
    /// Identifier nodes that declare it (several for repeated `var`).
    public internal(set) var declarations: [JSNode] = []
    public internal(set) var references: [JSReference] = []
    /// Stable id within the file (declaration order).
    public internal(set) var index = 0

    init(name: String, kind: JSBindingKind, scope: JSScope) {
        self.name = name
        self.kind = kind
        self.scope = scope
    }

    /// The node holding the declaration: VariableDeclarator, FunctionDeclaration, ClassDeclaration, ImportSpecifier, parameter…
    public var declaringNode: JSNode? {
        guard let id = declarations.first else { return nil }
        var n = id
        while let p = n.parent {
            switch p.kind {
            case .variableDeclarator, .functionDeclaration, .functionExpression, .arrowFunctionExpression, .classDeclaration,
                 .classExpression, .importSpecifier, .importDefaultSpecifier, .importNamespaceSpecifier, .catchClause:
                return p
            default: n = p
            }
        }
        return id
    }

    /// The initial value: declarator init, or the function/class itself.
    public var initialValue: JSNode? {
        guard let d = declaringNode else { return nil }
        switch d.kind {
        case .variableDeclarator: return d.a?.kind == .identifier ? d.b : nil
        case .functionDeclaration, .classDeclaration: return d
        default: return nil
        }
    }
}

public struct JSReference: Sendable {
    public let node: JSNode
    public let isWrite: Bool
    /// `x += 1`, `x++`: both read and write.
    public let isReadWrite: Bool
}

public final class JSScope: @unchecked Sendable {
    public enum Kind: String, Sendable { case program, function, block, `catch`, `class`, `for`, `switch` }
    public let kind: Kind
    public unowned let node: JSNode
    public weak var parent: JSScope?
    public internal(set) var children: [JSScope] = []
    public internal(set) var bindings: [String: JSBinding] = [:]

    init(kind: Kind, node: JSNode, parent: JSScope?) {
        self.kind = kind
        self.node = node
        self.parent = parent
        parent?.children.append(self)
    }

    var isVarScope: Bool { kind == .program || kind == .function }

    public func lookup(_ name: String) -> JSBinding? {
        var s: JSScope? = self
        while let c = s {
            if let b = c.bindings[name] { return b }
            s = c.parent
        }
        return nil
    }
}

/// Scope analysis of one file: bindings, their references, and unresolved (global) names.
public final class JSScopeAnalysis: @unchecked Sendable {
    public let root: JSScope
    public internal(set) var bindings: [JSBinding] = []
    /// Identifier nodes that resolve to no declaration, by name (globals, `require`, `module`…).
    public internal(set) var globals: [String: [JSReference]] = [:]
    /// Identifier node → binding, for every declaration and reference.
    var byNode: [ObjectIdentifier: JSBinding] = [:]
    var scopeOf: [ObjectIdentifier: JSScope] = [:]

    public func binding(for identifier: JSNode) -> JSBinding? { byNode[ObjectIdentifier(identifier)] }

    /// The innermost scope created by `node` (functions, blocks, classes…), if it creates one.
    public func scope(createdBy node: JSNode) -> JSScope? { scopeOf[ObjectIdentifier(node)] }

    init(root: JSScope) { self.root = root }

    public static func analyze(_ program: JSNode) -> JSScopeAnalysis {
        let root = JSScope(kind: .program, node: program, parent: nil)
        let a = JSScopeAnalysis(root: root)
        a.scopeOf[ObjectIdentifier(program)] = root
        var d = Declarer(analysis: a)
        for s in program.list { d.visit(s, root) }
        var r = Resolver(analysis: a)
        for s in program.list { r.visit(s, root) }
        for (i, b) in a.bindings.enumerated() { b.index = i }
        return a
    }

    func declare(_ id: JSNode, _ kind: JSBindingKind, in scope: JSScope) {
        guard id.kind == .identifier, let name = id.name else { return }
        var target = scope
        if kind == .var || kind == .function && scope.kind != .block {
            while !target.isVarScope, let p = target.parent { target = p }
        }
        let b: JSBinding
        if let existing = target.bindings[name] {
            b = existing
        } else {
            b = JSBinding(name: name, kind: kind, scope: target)
            target.bindings[name] = b
            bindings.append(b)
        }
        b.declarations.append(id)
        byNode[ObjectIdentifier(id)] = b
    }

    /// Identifiers bound by a pattern (not default values or computed keys).
    static func patternIdentifiers(_ p: JSNode, into out: inout [JSNode]) {
        switch p.kind {
        case .identifier: out.append(p)
        case .arrayPattern, .arrayExpression: for e in p.list { patternIdentifiers(e, into: &out) }
        case .objectPattern, .objectExpression:
            for prop in p.list {
                if prop.kind == .restElement || prop.kind == .spreadElement { if let a = prop.a { patternIdentifiers(a, into: &out) } }
                else if let v = prop.b { patternIdentifiers(v, into: &out) }
            }
        case .restElement, .spreadElement: if let a = p.a { patternIdentifiers(a, into: &out) }
        case .assignmentPattern: if let l = p.a { patternIdentifiers(l, into: &out) }
        default: break
        }
    }
}
