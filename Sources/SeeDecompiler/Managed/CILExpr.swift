import SeeCore
import SeeLoaders

/// A C# expression built from the CIL evaluation stack. Precedences follow C#: 16 primary,
/// 14 unary/cast, 13 multiplicative, 12 additive, 11 shift, 10 relational/`as`, 9 equality,
/// 8 `&`, 7 `^`, 6 `|`, 5 `&&`, 4 `||`, 3 `?:`, 1 assignment.
struct CExpr {
    final class Box { let e: CExpr; init(_ e: CExpr) { self.e = e } }

    var tokens: [CodeToken]
    var prec: Int
    /// Signature type of the value (`int`, `string`, `System.Exception`) when known.
    var type: String?
    /// Contains a call, allocation or assignment: never dropped or duplicated.
    var sideEffect = false
    /// A plain variable (`this`, a parameter, `V_0`, `s0`, `t1`).
    var variable: String?
    var constant: Int64?
    var isNull = false
    /// `ref x` from ldloca / ldarga / ldflda / ldelema: the referenced lvalue.
    var refOf: Box?
    /// A comparison `lhs op rhs`, so a branch can invert it.
    var relation: (lhs: Box, op: String, rhs: Box)?
    /// `!x`: the operand.
    var notOf: Box?

    static func text(_ s: String, _ at: Address?) -> CodeToken { CodeToken(kind: .text, text: s, address: at) }

    static func atom(_ kind: CodeTokenKind, _ text: String, at: Address?, target: Address? = nil, type: String? = nil) -> CExpr {
        CExpr(tokens: [CodeToken(kind: kind, text: text, address: at, target: target)], prec: 16, type: type)
    }

    static func variable(_ name: String, kind: CodeTokenKind = .variable, at: Address?, type: String?) -> CExpr {
        var e = atom(kind, name, at: at, type: type)
        e.variable = name
        return e
    }

    static func int(_ v: Int64, at: Address?, type: String = "int") -> CExpr {
        var e = atom(.constant, type == "long" ? "\(v)L" : "\(v)", at: at, type: type)
        e.constant = v
        if v < 0 { e.prec = 14 }
        return e
    }

    /// A single token that reads nothing mutable: safe to keep on the stack across statements.
    var isPure: Bool { !sideEffect && (variable != nil || constant != nil || isNull || (tokens.count == 1 && tokens[0].kind == .constant)) }

    func wrapped(_ min: Int, at: Address?) -> [CodeToken] {
        prec >= min ? tokens : [Self.text("(", at)] + tokens + [Self.text(")", at)]
    }

    static func binary(_ a: CExpr, _ op: String, _ b: CExpr, prec: Int, at: Address?, type: String? = nil) -> CExpr {
        var e = CExpr(tokens: a.wrapped(prec, at: at) + [text(" \(op) ", at)] + b.wrapped(prec + 1, at: at), prec: prec,
                      type: type ?? a.type ?? b.type)
        e.sideEffect = a.sideEffect || b.sideEffect
        return e
    }

    static let relationalOps: Set<String> = ["==", "!=", "<", ">", "<=", ">="]

    static func compare(_ a: CExpr, _ op: String, _ b: CExpr, at: Address?) -> CExpr {
        var e = binary(a, op, b, prec: op == "==" || op == "!=" ? 9 : 10, at: at, type: "bool")
        e.relation = (Box(a), op, Box(b))
        return e
    }

    static func unary(_ op: String, _ a: CExpr, at: Address?, type: String? = nil) -> CExpr {
        var e = CExpr(tokens: [text(op, at)] + a.wrapped(14, at: at), prec: 14, type: type ?? a.type)
        e.sideEffect = a.sideEffect
        return e
    }

    static func cast(_ type: String, display: String, _ a: CExpr, at: Address?) -> CExpr {
        var e = CExpr(tokens: [text("(", at), CodeToken(kind: .type, text: display, address: at), text(")", at)] + a.wrapped(14, at: at),
                      prec: 14, type: type)
        e.sideEffect = a.sideEffect
        return e
    }

    /// `!e`, folding comparisons and double negation.
    func negated(at: Address?) -> CExpr {
        if let r = relation {
            let flip = ["==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"][r.op] ?? r.op
            return Self.compare(r.lhs.e, flip, r.rhs.e, at: at)
        }
        if let n = notOf { return n.e }
        if type == "bool", let c = constant { var e = Self.atom(.keyword, c == 0 ? "true" : "false", at: at, type: "bool"); e.constant = c == 0 ? 1 : 0; return e }
        var e = Self.unary("!", self, at: at, type: "bool")
        e.notOf = Box(self)
        return e
    }

    static func argumentList(_ args: [CExpr], at: Address?, open: String = "(", close: String = ")") -> [CodeToken] {
        var t = [text(open, at)]
        for (i, a) in args.enumerated() {
            if i > 0 { t.append(text(", ", at)) }
            t += a.tokens
        }
        t.append(text(close, at))
        return t
    }
}

/// C# names for signature types: `System.Collections.Generic.List<int>` → `List<int>`,
/// `Sample.Outer/Inner` → `Outer.Inner`, `!0`/`!!0` → the generic parameter's name.
struct CSharpNames {
    var typeParams: [String] = []
    var methodParams: [String] = []

    static let primitives: Set<String> = ["void", "bool", "char", "sbyte", "byte", "short", "ushort", "int", "uint", "long", "ulong",
                                          "float", "double", "string", "object", "nint", "nuint", "typedref", "decimal"]
    static let integers: Set<String> = ["sbyte", "byte", "short", "ushort", "int", "uint", "long", "ulong", "nint", "nuint", "char"]
    static let aliases: [String: String] = [
        "System.Object": "object", "System.String": "string", "System.Int32": "int", "System.Int64": "long", "System.Boolean": "bool",
        "System.Void": "void", "System.Char": "char", "System.Byte": "byte", "System.SByte": "sbyte", "System.Int16": "short",
        "System.UInt16": "ushort", "System.UInt32": "uint", "System.UInt64": "ulong", "System.Single": "float", "System.Double": "double",
        "System.Decimal": "decimal", "System.IntPtr": "nint", "System.UIntPtr": "nuint",
    ]

    func type(_ s: String) -> String {
        var out = "", word = ""
        func flush() {
            guard !word.isEmpty else { return }
            out += name(word)
            word = ""
        }
        for c in s {
            if "<>,[]&* ()".contains(c) { flush(); out.append(c) } else { word.append(c) }
        }
        flush()
        return out.replacingOccurrences(of: " pinned", with: "")
    }

    private func name(_ w: String) -> String {
        if w.hasPrefix("!!"), let n = Int(w.dropFirst(2)) { return n < methodParams.count ? methodParams[n] : "TM\(n)" }
        if w.hasPrefix("!"), let n = Int(w.dropFirst()) { return n < typeParams.count ? typeParams[n] : "T\(n)" }
        if let a = Self.aliases[w] { return a }
        if Self.primitives.contains(w) { return w }
        var parts = w.split(separator: "/").map(String.init)
        if let first = parts.first, let dot = first.lastIndex(of: ".") { parts[0] = String(first[first.index(after: dot)...]) }
        return parts.map { p in p.firstIndex(of: "`").map { String(p[..<$0]) } ?? p }.joined(separator: ".")
    }

    static func isReference(_ t: String?) -> Bool {
        guard let t else { return false }
        if t == "string" || t == "object" || t.hasSuffix("[]") { return true }
        if primitives.contains(t) || t.hasSuffix("*") || t.hasSuffix("&") || t.hasPrefix("!") { return false }
        return t != "System.ValueType" && !t.hasPrefix("System.Nullable")
    }
}
