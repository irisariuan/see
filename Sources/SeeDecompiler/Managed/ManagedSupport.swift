import SeeCore
import SeeLoaders

/// An expression being built from bytecode: tokens plus precedence (Java's, 16 = primary).
struct MExpr {
    var tokens: [CodeToken]
    var prec: Int
    /// Takes two JVM stack slots (long, double).
    var wide = false
    /// Contains a call or allocation (not safe to drop or duplicate).
    var sideEffect = false
    /// JVM `new` result before its constructor ran (id of the allocation).
    var uninit: Int?
    /// Pending comparison from lcmp/fcmpl/…: the following ifXX compares these.
    var cmp: (MExpr, MExpr)? {
        get { cmpBox.map { ($0[0], $0[1]) } }
        set { cmpBox = newValue.map { [$0.0, $0.1] } }
    }
    private var cmpBox: [MExpr]?

    static func atom(_ kind: CodeTokenKind, _ text: String, at: Address?, target: Address? = nil, wide: Bool = false) -> MExpr {
        MExpr(tokens: [CodeToken(kind: kind, text: text, address: at, target: target)], prec: 16, wide: wide)
    }

    func wrapped(_ min: Int, at: Address?) -> [CodeToken] {
        prec >= min ? tokens : [CodeToken(kind: .text, text: "(", address: at)] + tokens + [CodeToken(kind: .text, text: ")", address: at)]
    }

    static func binary(_ a: MExpr, _ op: String, _ b: MExpr, prec: Int, at: Address?, wide: Bool = false) -> MExpr {
        // Left-associative: the right operand needs strictly higher precedence.
        var e = MExpr(tokens: a.wrapped(prec, at: at) + [CodeToken(kind: .text, text: " \(op) ", address: at)] + b.wrapped(prec + 1, at: at),
                      prec: prec, wide: wide)
        e.sideEffect = a.sideEffect || b.sideEffect
        return e
    }

    static func unary(_ op: String, _ a: MExpr, at: Address?, wide: Bool = false) -> MExpr {
        var e = MExpr(tokens: [CodeToken(kind: .text, text: op, address: at)] + a.wrapped(14, at: at), prec: 14, wide: wide)
        e.sideEffect = a.sideEffect
        return e
    }

    static func cast(_ type: String, _ a: MExpr, at: Address?, wide: Bool = false) -> MExpr {
        var e = MExpr(tokens: [CodeToken(kind: .text, text: "(", address: at), CodeToken(kind: .type, text: type, address: at),
                               CodeToken(kind: .text, text: ")", address: at)] + a.wrapped(14, at: at), prec: 14, wide: wide)
        e.sideEffect = a.sideEffect
        return e
    }

    /// `name(args)` / `recv.name(args)`.
    static func call(receiver: MExpr?, owner: String?, name: String, target: Address?, args: [MExpr], at: Address?, wide: Bool) -> MExpr {
        var t: [CodeToken] = []
        if let r = receiver { t += r.wrapped(16, at: at) + [CodeToken(kind: .text, text: ".", address: at)] }
        else if let o = owner { t += [CodeToken(kind: .type, text: o, address: at), CodeToken(kind: .text, text: ".", address: at)] }
        t.append(CodeToken(kind: .function, text: name, address: at, target: target))
        t += argumentList(args, at: at)
        var e = MExpr(tokens: t, prec: 16, wide: wide)
        e.sideEffect = true
        return e
    }

    static func argumentList(_ args: [MExpr], at: Address?) -> [CodeToken] {
        var t = [CodeToken(kind: .text, text: "(", address: at)]
        for (i, a) in args.enumerated() {
            if i > 0 { t.append(CodeToken(kind: .text, text: ", ", address: at)) }
            t += a.tokens
        }
        t.append(CodeToken(kind: .text, text: ")", address: at))
        return t
    }
}

/// Helpers shared by the JVM and Dalvik pseudocode writers.
enum ManagedText {
    /// `java.lang.String` → `String`; keeps array suffixes.
    static func simpleName(_ dotted: String) -> String {
        guard let dot = dotted.lastIndex(of: ".") else { return dotted }
        return String(dotted[dotted.index(after: dot)...])
    }

    static func modifiers(_ access: UInt32, isMethod: Bool) -> String {
        var m: [String] = []
        if access & 0x1 != 0 { m.append("public") }
        if access & 0x2 != 0 { m.append("private") }
        if access & 0x4 != 0 { m.append("protected") }
        if access & 0x8 != 0 { m.append("static") }
        if access & 0x10 != 0 { m.append("final") }
        if isMethod {
            if access & 0x20 != 0 { m.append("synchronized") }
            if access & 0x100 != 0 { m.append("native") }
            if access & 0x400 != 0 { m.append("abstract") }
        }
        return m.joined(separator: " ")
    }

    static func label(_ a: Address) -> String { String(format: "L_%llx", a) }

    /// Literal text of a double/float constant.
    static func floating(_ v: Double, float: Bool) -> String {
        if v.isNaN { return float ? "Float.NaN" : "Double.NaN" }
        if v.isInfinite { return (v < 0 ? "-" : "") + (float ? "Float.POSITIVE_INFINITY" : "Double.POSITIVE_INFINITY") }
        return "\(v)" + (float ? "f" : "")
    }
}

/// Collects pseudocode lines.
struct LineWriter {
    var lines: [CodeLine] = []

    mutating func line(_ indent: Int, _ tokens: [CodeToken]) { lines.append(CodeLine(indent: indent, tokens: tokens)) }

    mutating func comment(_ indent: Int, _ text: String, at: Address? = nil) {
        line(indent, [CodeToken(kind: .comment, text: "// " + text, address: at)])
    }

    /// Method header: `// declared in pkg.Class` and `modifiers Ret name(Type p, …) {`.
    mutating func header(method m: ManagedMetadata.Method, owner: String, returnType: String, params: [(type: String, name: String)]) {
        comment(0, "\(owner)\(m.address.map { String(format: " @ 0x%llx", $0) } ?? "")")
        var t: [CodeToken] = []
        let isCtor = m.name == "<init>", isClinit = m.name == "<clinit>"
        let mods = isClinit ? "" : ManagedText.modifiers(m.access, isMethod: true)
        if !mods.isEmpty { t.append(CodeToken(kind: .keyword, text: mods + " ")) }
        if isClinit {
            t.append(CodeToken(kind: .keyword, text: "static"))
            t.append(CodeToken(kind: .text, text: " {"))
            line(0, t)
            return
        }
        if !isCtor { t += [CodeToken(kind: .type, text: returnType), CodeToken(kind: .text, text: " ")] }
        t.append(CodeToken(kind: .function, text: isCtor ? ManagedText.simpleName(owner) : m.name, target: m.address))
        t.append(CodeToken(kind: .text, text: "("))
        for (i, p) in params.enumerated() {
            if i > 0 { t.append(CodeToken(kind: .text, text: ", ")) }
            t += [CodeToken(kind: .type, text: p.type), CodeToken(kind: .text, text: " "), CodeToken(kind: .parameter, text: p.name)]
        }
        t.append(CodeToken(kind: .text, text: ") {"))
        line(0, t)
    }
}

/// One basic block's output.
struct MBlock {
    var start: Int
    var statements: [[CodeToken]] = []
    var reached = false
}
