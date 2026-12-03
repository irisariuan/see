import Foundation

/// ESTree-style node kinds.
public enum JSNodeKind: String, Sendable {
    case program = "Program"
    // Statements
    case expressionStatement = "ExpressionStatement", blockStatement = "BlockStatement", emptyStatement = "EmptyStatement"
    case debuggerStatement = "DebuggerStatement", withStatement = "WithStatement", returnStatement = "ReturnStatement"
    case labeledStatement = "LabeledStatement", breakStatement = "BreakStatement", continueStatement = "ContinueStatement"
    case ifStatement = "IfStatement", switchStatement = "SwitchStatement", switchCase = "SwitchCase", throwStatement = "ThrowStatement"
    case tryStatement = "TryStatement", catchClause = "CatchClause", whileStatement = "WhileStatement", doWhileStatement = "DoWhileStatement"
    case forStatement = "ForStatement", forInStatement = "ForInStatement", forOfStatement = "ForOfStatement"
    // Declarations
    case functionDeclaration = "FunctionDeclaration", variableDeclaration = "VariableDeclaration", variableDeclarator = "VariableDeclarator"
    case classDeclaration = "ClassDeclaration", methodDefinition = "MethodDefinition", propertyDefinition = "PropertyDefinition"
    case staticBlock = "StaticBlock"
    // Modules
    case importDeclaration = "ImportDeclaration", importSpecifier = "ImportSpecifier", importDefaultSpecifier = "ImportDefaultSpecifier"
    case importNamespaceSpecifier = "ImportNamespaceSpecifier", exportNamedDeclaration = "ExportNamedDeclaration"
    case exportSpecifier = "ExportSpecifier", exportDefaultDeclaration = "ExportDefaultDeclaration", exportAllDeclaration = "ExportAllDeclaration"
    // Expressions
    case identifier = "Identifier", privateIdentifier = "PrivateIdentifier", literal = "Literal", templateLiteral = "TemplateLiteral"
    case templateElement = "TemplateElement", taggedTemplateExpression = "TaggedTemplateExpression", thisExpression = "ThisExpression"
    case superExpression = "Super", arrayExpression = "ArrayExpression", objectExpression = "ObjectExpression", property = "Property"
    case functionExpression = "FunctionExpression", arrowFunctionExpression = "ArrowFunctionExpression", classExpression = "ClassExpression"
    case unaryExpression = "UnaryExpression", updateExpression = "UpdateExpression", binaryExpression = "BinaryExpression"
    case logicalExpression = "LogicalExpression", assignmentExpression = "AssignmentExpression", conditionalExpression = "ConditionalExpression"
    case callExpression = "CallExpression", newExpression = "NewExpression", memberExpression = "MemberExpression"
    case chainExpression = "ChainExpression", sequenceExpression = "SequenceExpression", yieldExpression = "YieldExpression"
    case awaitExpression = "AwaitExpression", spreadElement = "SpreadElement", metaProperty = "MetaProperty", importExpression = "ImportExpression"
    /// Array hole (`[a, , b]`).
    case hole = "Hole"
    // Patterns
    case restElement = "RestElement", arrayPattern = "ArrayPattern", objectPattern = "ObjectPattern", assignmentPattern = "AssignmentPattern"
    // JSX
    case jsxElement = "JSXElement", jsxFragment = "JSXFragment", jsxText = "JSXText", jsxExpressionContainer = "JSXExpressionContainer"
    case jsxAttribute = "JSXAttribute", jsxSpreadAttribute = "JSXSpreadAttribute"
    /// A statement the parser could not parse; it skipped to a recovery point.
    case errorStatement = "ErrorStatement"

    public var isFunction: Bool { self == .functionDeclaration || self == .functionExpression || self == .arrowFunctionExpression }
    public var isClass: Bool { self == .classDeclaration || self == .classExpression }
}

public enum JSLiteralValue: Sendable, Hashable {
    case string(String), number(Double), bigint(String), bool(Bool), null, regex(pattern: String, flags: String)

    public var stringValue: String? { if case .string(let s) = self { s } else { nil } }
}

/// One AST node. Children live in generic slots; each kind documents what they mean and the
/// accessors in `JSNode+Accessors` name them. This keeps traversal uniform and cheap.
///
/// | kind | a | b | c | d | list | list2 | name |
/// |---|---|---|---|---|---|---|---|
/// | Program | | | | | body | | "script"/"module" |
/// | ExpressionStatement | expression | | | | | | directive |
/// | If / Conditional | test | consequent | alternate | | | | |
/// | For | init | test | update | body | | | |
/// | ForIn/ForOf | left | right | | body | | | |
/// | While/DoWhile | test | | | body | | | |
/// | Return/Throw/Spread/Rest/Await/Yield/Chain/ImportExpression | argument | | | | | | |
/// | Switch | discriminant | | | | cases | | |
/// | SwitchCase | test | | | | consequent | | |
/// | Try | block | handler | finalizer | | | | |
/// | CatchClause | param | body | | | | | |
/// | Function* / Arrow | id | body | | | params | | |
/// | VariableDeclaration | | | | | declarations | | var/let/const |
/// | VariableDeclarator | id | init | | | | | |
/// | Class* | id | superClass | | | members | | |
/// | MethodDefinition | key | value | | | | | method/get/set/constructor |
/// | PropertyDefinition | key | value | | | | | |
/// | Property | key | value | | | | | init/get/set |
/// | Import | source | | | | specifiers | | |
/// | ImportSpecifier | imported | local | | | | | |
/// | ImportDefault/Namespace | | local | | | | | |
/// | ExportNamed | declaration | source | | | specifiers | | |
/// | ExportSpecifier | local | exported | | | | | |
/// | ExportDefault | declaration | | | | | | |
/// | ExportAll | exported | source | | | | | |
/// | Unary/Update/Binary/Logical/Assignment | left/argument | right | | | | | operator |
/// | Call/New | callee | | | | arguments | | |
/// | Member | object | property | | | | | |
/// | TaggedTemplate | tag | quasi | | | | | |
/// | TemplateLiteral | | | | | quasis | expressions | |
/// | Labeled | body | | | | | | label |
/// | AssignmentPattern | left | right | | | | | |
/// | JSXElement | | | | | attributes | children | tag name |
/// | JSXAttribute | value | | | | | | attribute name |
public final class JSNode: @unchecked Sendable {
    public internal(set) var kind: JSNodeKind
    public var start: Int
    public var end: Int
    public var a: JSNode?
    public var b: JSNode?
    public var c: JSNode?
    public var d: JSNode?
    public var list: [JSNode] = []
    public var list2: [JSNode] = []
    public var name: String?
    public var value: JSLiteralValue?
    public var flags: Flags = []
    /// Set by `JSParser` once the tree is complete.
    public weak var parent: JSNode?

    public struct Flags: OptionSet, Sendable {
        public let rawValue: UInt16
        public init(rawValue: UInt16) { self.rawValue = rawValue }
        public static let async = Flags(rawValue: 1 << 0)
        public static let generator = Flags(rawValue: 1 << 1)
        public static let computed = Flags(rawValue: 1 << 2)
        public static let isStatic = Flags(rawValue: 1 << 3)
        public static let shorthand = Flags(rawValue: 1 << 4)
        public static let method = Flags(rawValue: 1 << 5)
        public static let optional = Flags(rawValue: 1 << 6)
        public static let prefix = Flags(rawValue: 1 << 7)
        public static let delegate = Flags(rawValue: 1 << 8)
        public static let expressionBody = Flags(rawValue: 1 << 9)
        public static let parenthesized = Flags(rawValue: 1 << 10)
        public static let await = Flags(rawValue: 1 << 11)
        public static let tail = Flags(rawValue: 1 << 12)
    }

    public init(_ kind: JSNodeKind, _ start: Int, _ end: Int) {
        self.kind = kind
        self.start = start
        self.end = end
    }

    /// All children in source order.
    public var children: [JSNode] {
        var out: [JSNode] = []
        forEachChild { out.append($0) }
        return out.sorted { $0.start < $1.start }
    }

    /// Visit children (not in strict source order; use `children` for that).
    @inline(__always) public func forEachChild(_ body: (JSNode) -> Void) {
        if let a { body(a) }
        if let b { body(b) }
        if let c { body(c) }
        if let d { body(d) }
        for n in list { body(n) }
        for n in list2 { body(n) }
    }

    /// Pre-order walk. Return false from `enter` to skip a subtree.
    public func walk(_ enter: (JSNode) -> Bool) {
        var stack: [JSNode] = [self]
        while let n = stack.popLast() {
            guard enter(n) else { continue }
            var kids: [JSNode] = []
            n.forEachChild { kids.append($0) }
            kids.sort { $0.start > $1.start }
            stack.append(contentsOf: kids)
        }
    }

    /// Ancestors from the parent outwards.
    public var ancestors: some Sequence<JSNode> {
        sequence(first: parent) { $0?.parent }.lazy.compactMap { $0 }
    }

    /// Releasing a deep tree recursively would overflow small thread stacks: children that are
    /// about to die are detached into a work list first, so every release is flat.
    deinit {
        guard a != nil || b != nil || c != nil || d != nil || !list.isEmpty || !list2.isEmpty else { return }
        var stack: [JSNode] = []
        Self.take(self, into: &stack)
        while var n = stack.popLast() {
            if isKnownUniquelyReferenced(&n) { Self.take(n, into: &stack) }
        }
    }

    private static func take(_ n: JSNode, into stack: inout [JSNode]) {
        if let x = n.a { stack.append(x); n.a = nil }
        if let x = n.b { stack.append(x); n.b = nil }
        if let x = n.c { stack.append(x); n.c = nil }
        if let x = n.d { stack.append(x); n.d = nil }
        if !n.list.isEmpty { stack.append(contentsOf: n.list); n.list = [] }
        if !n.list2.isEmpty { stack.append(contentsOf: n.list2); n.list2 = [] }
    }

    /// The nearest enclosing function (not this node).
    public var enclosingFunction: JSNode? { ancestors.first { $0.kind.isFunction } }
}
