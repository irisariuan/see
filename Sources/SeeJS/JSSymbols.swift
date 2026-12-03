public import Foundation

/// A navigable item: function, class, method, export or string literal.
public struct JSSymbol: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case function, method, `class`, export, string, variable }
    public var kind: Kind
    public var name: String
    public var file: String
    /// Innermost module id.
    public var module: String
    public var line: Int
    public var column: Int
    public var offset: Int
    public var end: Int
    /// Parameters, superclass, string length… depending on kind.
    public var detail: String?
    /// Name recovered from the source map (`names`), when it differs.
    public var originalName: String?
    /// Original location from the source map.
    public var original: String?
}

public enum JSSymbols {
    /// A display name for a function or class node, inferred from where it is defined.
    public static func inferName(_ fn: JSNode) -> String? {
        if let n = fn.a?.name, fn.kind != .arrowFunctionExpression { return n }
        guard let p = fn.parent else { return nil }
        switch p.kind {
        case .variableDeclarator where p.b === fn:
            return p.a?.name
        case .assignmentExpression where p.b === fn:
            return p.a?.dottedPath
        case .assignmentPattern where p.b === fn:
            return p.a?.name
        case .property where p.b === fn:
            guard let k = p.keyName else { return nil }
            if let obj = p.parent, let owner = objectOwnerName(obj) { return owner + "." + k }
            return k
        case .methodDefinition, .propertyDefinition:
            guard let k = p.keyName else { return nil }
            let cls = p.parent.flatMap { inferName($0) }
            let sep = p.isStatic ? "." : "#"
            let key = p.name == "get" ? "get " + k : p.name == "set" ? "set " + k : k
            return cls.map { $0 + sep + key } ?? key
        case .exportDefaultDeclaration:
            return "default"
        case .callExpression, .newExpression:
            guard p.a !== fn else { return nil }
            let callee = p.a?.dottedPath ?? (p.a?.kind == .memberExpression ? p.a?.memberName.map { "…." + $0 } : nil)
            guard let c = callee else { return nil }
            if let first = p.list.first, first !== fn, let s = first.staticString { return "\(c)(\"\(s)\") callback" }
            return "\(c) callback"
        default:
            return nil
        }
    }

    /// `const api = {…}` / `module.exports = {…}` / `x.y = {…}` → the owner's name.
    static func objectOwnerName(_ obj: JSNode) -> String? {
        guard obj.kind == .objectExpression, let p = obj.parent else { return nil }
        if p.kind == .variableDeclarator, p.b === obj { return p.a?.name }
        if p.kind == .assignmentExpression, p.b === obj { return p.a?.dottedPath }
        if p.kind == .property, p.b === obj, let k = p.keyName { return p.parent.flatMap(objectOwnerName).map { $0 + "." + k } ?? k }
        return nil
    }

    static func make(_ kind: JSSymbol.Kind, _ name: String, _ node: JSNode, _ file: JSFile, nameNode: JSNode? = nil, detail: String? = nil,
                     named: [JSPosition: String]?) -> JSSymbol {
        let pos = file.position(node.start)
        var s = JSSymbol(kind: kind, name: name, file: file.path, module: file.module(at: node.start)?.id ?? file.path,
                         line: pos.line, column: pos.column, offset: node.start, end: node.end, detail: detail)
        if let map = file.sourceMap {
            let at = file.position((nameNode ?? node).start)
            if let o = map.originalPosition(line: at.line, column: at.column) {
                s.original = "\(o.source):\(o.line):\(o.column)"
                if let n = o.name, n != name, !name.hasSuffix("." + n) { s.originalName = n }
            }
            if s.originalName == nil, let n = named?[at], n != name { s.originalName = n }
        }
        return s
    }

    /// Functions, methods and classes of a file.
    public static func definitions(_ file: JSFile) -> [JSSymbol] {
        var out: [JSSymbol] = []
        let named = file.sourceMap?.namedMappings
        file.parse.program.walk { n in
            switch n.kind {
            case .functionDeclaration, .functionExpression, .arrowFunctionExpression:
                let isMethod = n.parent?.kind == .methodDefinition || (n.parent?.kind == .property && n.parent?.flags.contains(.method) == true)
                let name = inferName(n) ?? "<anonymous>"
                var flags: [String] = []
                if n.isAsync { flags.append("async") }
                if n.isGenerator { flags.append("generator") }
                if n.kind == .arrowFunctionExpression { flags.append("arrow") }
                let params = "(" + n.list.map { paramText($0, file) }.joined(separator: ", ") + ")"
                let detail = ([params] + flags).joined(separator: " ")
                out.append(make(isMethod ? .method : .function, name, n, file, nameNode: n.a ?? n.parent?.a, detail: detail, named: named))
            case .classDeclaration, .classExpression:
                let sup = n.b.map { file.parse.text($0) }
                out.append(make(.class, inferName(n) ?? "<anonymous class>", n, file, nameNode: n.a, detail: sup.map { "extends " + $0 }, named: named))
            default: break
            }
            return true
        }
        return out
    }

    static func paramText(_ p: JSNode, _ file: JSFile) -> String {
        switch p.kind {
        case .identifier: return p.name ?? "?"
        case .restElement: return "..." + (p.a.map { paramText($0, file) } ?? "")
        case .assignmentPattern: return (p.a.map { paramText($0, file) } ?? "") + " = …"
        case .objectPattern: return "{…}"
        case .arrayPattern: return "[…]"
        default: return "?"
        }
    }

    /// String literals and constant templates (property keys excluded).
    public static func strings(_ file: JSFile, minLength: Int = 1) -> [JSSymbol] {
        var out: [JSSymbol] = []
        file.parse.program.walk { n in
            if let s = n.staticString, n.kind == .literal || n.kind == .templateLiteral, s.count >= minLength {
                if let p = n.parent, (p.kind == .property || p.kind == .methodDefinition) && p.a === n && !p.isComputed { return true }
                let pos = file.position(n.start)
                out.append(JSSymbol(kind: .string, name: s, file: file.path, module: file.module(at: n.start)?.id ?? file.path,
                                    line: pos.line, column: pos.column, offset: n.start, end: n.end, detail: nil))
            }
            return true
        }
        return out
    }

    /// Exports of every module of the file.
    public static func exports(_ file: JSFile) -> [JSSymbol] {
        file.modules.flatMap { m in
            m.exports.map { e in
                let pos = file.position(m.start)
                return JSSymbol(kind: .export, name: e, file: file.path, module: m.id, line: pos.line, column: pos.column,
                                offset: m.start, end: m.end, detail: m.name)
            }
        }
    }

    /// The name of the function containing an offset ("<top level>" outside functions).
    public static func enclosingFunctionName(_ file: JSFile, offset: Int) -> String {
        var best: JSNode?
        var node: JSNode? = file.parse.program
        // Descend to the innermost function containing the offset.
        while let n = node {
            var nextNode: JSNode?
            n.forEachChild { c in if nextNode == nil, c.start <= offset, offset < c.end { nextNode = c } }
            if let c = nextNode, c.kind.isFunction { best = c }
            node = nextNode
        }
        guard let f = best else { return "<top level>" }
        return inferName(f) ?? "<anonymous>"
    }

    /// The innermost node whose range contains `offset`.
    public static func node(at offset: Int, in file: JSFile) -> JSNode {
        var node = file.parse.program
        while true {
            var nextNode: JSNode?
            node.forEachChild { c in if nextNode == nil, c.start <= offset, offset < c.end { nextNode = c } }
            guard let c = nextNode else { return node }
            node = c
        }
    }
}
