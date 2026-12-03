import Foundation

/// Named views of the generic slots (see the table on `JSNode`).
extension JSNode {
    public var expression: JSNode? { a }
    public var test: JSNode? { a }
    public var consequent: JSNode? { b }
    public var alternate: JSNode? { c }
    public var argument: JSNode? { a }
    public var callee: JSNode? { a }
    public var arguments: [JSNode] { list }
    public var object: JSNode? { a }
    public var property: JSNode? { b }
    public var left: JSNode? { a }
    public var right: JSNode? { b }
    public var id: JSNode? { a }
    public var initializer: JSNode? { b }
    public var params: [JSNode] { list }
    public var body: JSNode? { kind == .forStatement || kind == .forInStatement || kind == .forOfStatement || kind == .whileStatement || kind == .doWhileStatement ? d : kind == .labeledStatement ? a : b }
    public var key: JSNode? { a }
    public var source: JSNode? { kind == .importDeclaration ? a : b }
    public var superClass: JSNode? { b }
    public var op: String { name ?? "" }

    public var isAsync: Bool { flags.contains(.async) }
    public var isGenerator: Bool { flags.contains(.generator) }
    public var isComputed: Bool { flags.contains(.computed) }
    public var isStatic: Bool { flags.contains(.isStatic) }

    /// The string value of a string literal or of a template literal without substitutions.
    public var staticString: String? {
        if kind == .literal { return value?.stringValue }
        if kind == .templateLiteral, list2.isEmpty, list.count == 1 { return list[0].name }
        return nil
    }

    /// Property key text: identifier name, string or number literal, private name. Nil when computed and not constant.
    public var keyName: String? {
        guard let k = a else { return nil }
        if isComputed { return k.staticString }
        switch k.kind {
        case .identifier, .privateIdentifier: return k.name
        case .literal:
            if case .number(let d)? = k.value { return d == d.rounded() && abs(d) < 1e15 ? String(Int64(d)) : String(d) }
            return k.value?.stringValue
        default: return nil
        }
    }

    /// The property name of a member expression (`a.b` → "b", `a["b"]` → "b").
    public var memberName: String? {
        guard kind == .memberExpression, let p = b else { return nil }
        if isComputed { return p.staticString }
        return p.name
    }

    /// `a.b.c` as a dotted path when every part is an identifier or constant key.
    public var dottedPath: String? {
        switch kind {
        case .identifier: return name
        case .thisExpression: return "this"
        case .memberExpression:
            guard let o = a?.dottedPath, let p = memberName else { return nil }
            return o + "." + p
        case .chainExpression: return a?.dottedPath
        default: return nil
        }
    }

    /// Whether this is `require("x")` (any callee spelled `require`), returning the specifier.
    public var requireSpecifier: String? {
        guard kind == .callExpression, let c = a, c.kind == .identifier, c.name == "require", list.count == 1 else { return nil }
        return list[0].staticString
    }
}
