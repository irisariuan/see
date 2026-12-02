public import SeeCore
public import SeeSleigh
public import SeeAnalysis

/// Program facts the emitter prints with. Built once per decompilation.
public struct NEmitContext: Sendable {
    public var name: @Sendable (Address) -> String?
    public var isFunction: @Sendable (Address) -> Bool
    public var string: @Sendable (Address) -> String?
    public var comment: @Sendable (Address) -> String?

    public init(name: @escaping @Sendable (Address) -> String?, isFunction: @escaping @Sendable (Address) -> Bool,
                string: @escaping @Sendable (Address) -> String?, comment: @escaping @Sendable (Address) -> String?) {
        self.name = name
        self.isFunction = isFunction
        self.string = string
        self.comment = comment
    }

    public init(program: Program) {
        self.init(name: { program.name(at: $0) },
                  isFunction: { program.function(at: $0) != nil },
                  string: { program.string(at: $0)?.value },
                  comment: { program.decompilerComment(at: $0) })
    }

    /// No program: raw addresses only (tests).
    public static let empty = NEmitContext(name: { _ in nil }, isFunction: { _ in false }, string: { _ in nil }, comment: { _ in nil })
}

/// Prints structured statements as C-like `CodeLine`s. Every token carries the address of the
/// statement it came from so the editor links pseudocode and listing.
public struct NEmitter {
    let f: NFunction
    let ctx: NEmitContext
    let indentWidth = 4
    private(set) var lines: [CodeLine] = []
    private var current: [CodeToken] = []
    private var depth = 0
    private var at: Address?
    private var commented = Set<Address>()

    public init(function: NFunction, context: NEmitContext) {
        f = function
        ctx = context
    }

    public static func emit(_ body: [NStmt], function: NFunction, context: NEmitContext) -> [CodeLine] {
        var e = NEmitter(function: function, context: context)
        e.signature()
        e.depth = 1
        e.block(body)
        e.depth = 0
        e.tok(.text, "}")
        e.newline()
        return e.lines
    }

    // MARK: Tokens

    private mutating func tok(_ kind: CodeTokenKind, _ text: String, target: Address? = nil) {
        current.append(CodeToken(kind: kind, text: text, address: at, target: target))
    }

    private mutating func newline() {
        lines.append(CodeLine(indent: depth * indentWidth, tokens: current))
        current = []
    }

    static func typeName(_ size: Int32, signed: Bool = false, float: Bool = false) -> String {
        if float { return size == 4 ? "float" : size == 8 ? "double" : "float\(size * 8)" }
        switch size {
        case 1, 2, 4, 8, 16: return (signed ? "int" : "uint") + "\(size * 8)_t"
        case 0: return "void"
        default: return "undefined\(size)"
        }
    }

    // MARK: Declarations

    private mutating func signature() {
        at = f.address
        tok(.type, Self.typeName(f.returnSize))
        tok(.text, " ")
        tok(.function, f.name, target: f.address)
        tok(.text, "(")
        if f.parameters.isEmpty {
            tok(.type, "void")
        } else {
            for (i, p) in f.parameters.enumerated() {
                if i > 0 { tok(.text, ", ") }
                let v = f.variables[Int(p)]
                tok(.type, Self.typeName(v.size))
                tok(.text, " ")
                tok(.parameter, v.name)
            }
        }
        tok(.text, ")")
        newline()
        tok(.text, "{")
        newline()
    }

    // MARK: Statements

    private mutating func block(_ body: [NStmt]) {
        for s in body { stmt(s) }
    }

    private mutating func lead(_ address: Address) {
        at = address
        if !commented.contains(address), let c = ctx.comment(address) {
            commented.insert(address)
            for line in c.split(separator: "\n", omittingEmptySubsequences: false) {
                tok(.comment, "// " + line)
                newline()
            }
        }
    }

    private func labelName(_ b: NBlockID) -> (String, Address) {
        let a = f.blocks[Int(b)].start
        return (ctx.name(a).map { $0 } ?? "LAB_\(String(a, radix: 16))", a)
    }

    private mutating func stmt(_ s: NStmt) {
        switch s {
        case .assign(let l, let r, let a):
            lead(a); expr(l); tok(.text, " = "); expr(r); tok(.text, ";"); newline()
        case .store(let addr, let v, let size, let a):
            lead(a); deref(addr, size: size); tok(.text, " = "); expr(v); tok(.text, ";"); newline()
        case .expr(let e, let a):
            lead(a); expr(e); tok(.text, ";"); newline()
        case .return(let e, let a):
            lead(a); tok(.keyword, "return")
            if let e { tok(.text, " "); expr(e) }
            tok(.text, ";"); newline()
        case .goto(let b, let a):
            lead(a); gotoTokens(b); newline()
        case .gotoIndirect(let e, let a):
            lead(a); tok(.keyword, "goto"); tok(.text, " *"); expr(e, 14); tok(.text, ";"); newline()
        case .label(let b):
            let (n, a) = labelName(b)
            at = a
            let saved = depth
            depth = 0
            tok(.label, n, target: a); tok(.text, ":"); newline()
            depth = saved
        case .branch(let c, let b, let a):
            lead(a); tok(.keyword, "if"); tok(.text, " ("); expr(c); tok(.text, ") "); gotoTokens(b); newline()
        case .if(let c, let t, let e):
            tok(.keyword, "if"); tok(.text, " ("); expr(c); tok(.text, ") {"); newline()
            nested(t)
            if e.isEmpty {
                tok(.text, "}"); newline()
            } else if e.count == 1, case .if = e[0] {
                tok(.text, "} "); tok(.keyword, "else"); tok(.text, " ")
                stmt(e[0])
            } else {
                tok(.text, "} "); tok(.keyword, "else"); tok(.text, " {"); newline()
                nested(e)
                tok(.text, "}"); newline()
            }
        case .while(let c, let b):
            tok(.keyword, "while"); tok(.text, " ("); expr(c); tok(.text, ") {"); newline()
            nested(b)
            tok(.text, "}"); newline()
        case .doWhile(let b, let c):
            tok(.keyword, "do"); tok(.text, " {"); newline()
            nested(b)
            tok(.text, "} "); tok(.keyword, "while"); tok(.text, " ("); expr(c); tok(.text, ");"); newline()
        case .loop(let b):
            tok(.keyword, "while"); tok(.text, " ("); tok(.constant, "true"); tok(.text, ") {"); newline()
            nested(b)
            tok(.text, "}"); newline()
        case .break:
            tok(.keyword, "break"); tok(.text, ";"); newline()
        case .continue:
            tok(.keyword, "continue"); tok(.text, ";"); newline()
        case .switch(let e, let cases, let d):
            tok(.keyword, "switch"); tok(.text, " ("); expr(e); tok(.text, ") {"); newline()
            for c in cases {
                for v in c.values {
                    tok(.keyword, "case"); tok(.text, " "); tok(.constant, v < 0 ? "-0x\(String(-v, radix: 16))" : Self.literal(UInt64(v))); tok(.text, ":"); newline()
                }
                nested(c.body)
            }
            if !d.isEmpty {
                tok(.keyword, "default"); tok(.text, ":"); newline()
                nested(d)
            }
            tok(.text, "}"); newline()
        case .comment(let c):
            tok(.comment, "/* \(c) */"); newline()
        }
    }

    private mutating func nested(_ b: [NStmt]) {
        depth += 1
        block(b)
        depth -= 1
    }

    private mutating func gotoTokens(_ b: NBlockID) {
        let (n, a) = labelName(b)
        tok(.keyword, "goto"); tok(.text, " "); tok(.label, n, target: a); tok(.text, ";")
    }

    // MARK: Expressions

    static func literal(_ v: UInt64) -> String { v < 10 ? String(v) : "0x" + String(v, radix: 16) }

    /// Constants print unsigned unless they look like a small negative number.
    static func constantText(_ v: UInt64, size: Int32) -> String {
        let bits = UInt64(max(1, min(8, size))) * 8
        let mask: UInt64 = bits == 64 ? .max : (1 << bits) - 1
        let x = v & mask
        let sign: UInt64 = 1 << (bits - 1)
        if bits >= 16, x & sign != 0 {
            let neg = (~x &+ 1) & mask
            if neg < 0x10000 { return "-" + literal(neg) }
        }
        return literal(x)
    }

    private mutating func addressTokens(_ a: Address) {
        if let s = ctx.string(a) {
            tok(.constant, "\"" + Self.escape(s) + "\"", target: a)
        } else if let n = ctx.name(a) {
            tok(ctx.isFunction(a) ? .function : .global, n, target: a)
        } else if ctx.isFunction(a) {
            tok(.function, "sub_\(String(a, radix: 16))", target: a)
        } else {
            tok(.constant, Self.literal(a), target: a)
        }
    }

    static func escape(_ s: String) -> String {
        var out = ""
        for c in s.prefix(200) {
            switch c {
            case "\n": out += "\\n"
            case "\t": out += "\\t"
            case "\r": out += "\\r"
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            default: out.append(c)
            }
        }
        return s.count > 200 ? out + "..." : out
    }

    private mutating func deref(_ addr: NExpr, size: Int32) {
        if case .address(let a, _) = addr, ctx.string(a) == nil, ctx.name(a) != nil {
            addressTokens(a)
            return
        }
        tok(.text, "*("); tok(.type, Self.typeName(size)); tok(.text, " *)")
        expr(addr, 14)
    }

    static func binary(_ op: PcodeOpcode) -> (String, Int, signed: Bool)? {
        switch op {
        case .intMult, .floatMult: ("*", 13, false)
        case .intDiv, .floatDiv: ("/", 13, false)
        case .intSDiv: ("/", 13, true)
        case .intRem: ("%", 13, false)
        case .intSRem: ("%", 13, true)
        case .intAdd, .floatAdd, .ptradd: ("+", 12, false)
        case .intSub, .floatSub: ("-", 12, false)
        case .intLeft: ("<<", 11, false)
        case .intRight: (">>", 11, false)
        case .intSRight: (">>", 11, true)
        case .intLess, .floatLess: ("<", 10, false)
        case .intSLess: ("<", 10, true)
        case .intLessEqual, .floatLessEqual: ("<=", 10, false)
        case .intSLessEqual: ("<=", 10, true)
        case .intEqual, .floatEqual: ("==", 9, false)
        case .intNotEqual, .floatNotEqual: ("!=", 9, false)
        case .intAnd: ("&", 8, false)
        case .intXor, .boolXor: ("^", 7, false)
        case .intOr: ("|", 6, false)
        case .boolAnd: ("&&", 5, false)
        case .boolOr: ("||", 4, false)
        default: nil
        }
    }

    static func isFloat(_ op: PcodeOpcode) -> Bool { (41...59).contains(op.rawValue) }

    static func precedence(_ e: NExpr) -> Int {
        switch e {
        case .op(let o, _, _):
            if let b = binary(o) { return b.1 }
            switch o {
            case .select: return 3
            case .int2Comp, .intNegate, .boolNegate, .floatNeg, .intZext, .intSext, .subpiece,
                 .floatInt2Float, .floatFloat2Float, .floatTrunc, .cast: return 14
            default: return 16
            }
        case .load: return 14
        default: return 16
        }
    }

    /// Prints `e`, parenthesised when its precedence is below `min`.
    private mutating func expr(_ e: NExpr, _ min: Int = 0) {
        let paren = Self.precedence(e) < min
        if paren { tok(.text, "(") }
        exprBody(e)
        if paren { tok(.text, ")") }
    }

    private mutating func castTo(_ size: Int32, signed: Bool = false, float: Bool = false) {
        tok(.text, "("); tok(.type, Self.typeName(size, signed: signed, float: float)); tok(.text, ")")
    }

    private mutating func call(_ name: String, kind: CodeTokenKind = .function, _ args: [NExpr]) {
        tok(kind, name)
        tok(.text, "(")
        for (i, a) in args.enumerated() {
            if i > 0 { tok(.text, ", ") }
            expr(a)
        }
        tok(.text, ")")
    }

    private mutating func exprBody(_ e: NExpr) {
        switch e {
        case .variable(let n, let k, _):
            tok(k == .parameter ? .parameter : .variable, n)
        case .constant(let v, let size):
            tok(.constant, Self.constantText(v, size: size))
        case .address(let a, _):
            addressTokens(a)
        case .load(let a, let size):
            deref(a, size: size)
        case .call(let target, let args, _):
            if case .address(let a, _) = target {
                addressTokens(a)
            } else {
                tok(.text, "(*"); expr(target, 14); tok(.text, ")")
            }
            tok(.text, "(")
            for (i, a) in args.enumerated() {
                if i > 0 { tok(.text, ", ") }
                expr(a)
            }
            tok(.text, ")")
        case .intrinsic(let n, let args, _):
            call(n, args)
        case .op(let o, let a, let size):
            opBody(o, a, size)
        }
    }

    private mutating func opBody(_ o: PcodeOpcode, _ a: [NExpr], _ size: Int32) {
        if let (sym, p, signed) = Self.binary(o), a.count == 2 {
            operand(a[0], p, signed: signed)
            tok(.text, " \(sym) ")
            operand(a[1], p + 1, signed: signed)
            return
        }
        switch o {
        case .select where a.count == 3:
            expr(a[0], 4); tok(.text, " ? "); expr(a[1], 4); tok(.text, " : "); expr(a[2], 3)
        case .int2Comp, .floatNeg: tok(.text, "-"); expr(a[0], 14)
        case .intNegate: tok(.text, "~"); expr(a[0], 14)
        case .boolNegate: tok(.text, "!"); expr(a[0], 14)
        case .intZext, .cast: castTo(size); expr(a[0], 14)
        case .intSext: castTo(size, signed: true); castTo(a[0].size, signed: true); expr(a[0], 14)
        case .floatInt2Float: castTo(size, float: true); expr(a[0], 14)
        case .floatFloat2Float: castTo(size, float: true); expr(a[0], 14)
        case .floatTrunc: castTo(size, signed: true); expr(a[0], 14)
        case .subpiece:
            castTo(size)
            if case .constant(let k, _)? = a.dropFirst().first, k != 0 {
                tok(.text, "(")
                expr(a[0], 12)
                tok(.text, " >> "); tok(.constant, String(k * 8)); tok(.text, ")")
            } else {
                expr(a[0], 14)
            }
        case .piece: call("CONCAT\(a.first?.size ?? 0)\(a.dropFirst().first?.size ?? 0)", kind: .function, a)
        case .intCarry: call("CARRY\(a.first?.size ?? 0)", a)
        case .intSCarry: call("SCARRY\(a.first?.size ?? 0)", a)
        case .intSBorrow: call("SBORROW\(a.first?.size ?? 0)", a)
        case .floatNan: call("NAN", a)
        case .floatAbs: call("ABS", a)
        case .floatSqrt: call("SQRT", a)
        case .floatCeil: call("CEIL", a)
        case .floatFloor: call("FLOOR", a)
        case .floatRound: call("ROUND", a)
        case .popcount: call("POPCOUNT", a)
        case .lzcount: call("LZCOUNT", a)
        default: call(o.description, a)
        }
    }

    private mutating func operand(_ e: NExpr, _ min: Int, signed: Bool) {
        if signed, !Self.isConstant(e) {
            castTo(e.size, signed: true)
            expr(e, 14)
        } else {
            expr(e, min)
        }
    }

    static func isConstant(_ e: NExpr) -> Bool {
        if case .constant = e { return true }
        return false
    }
}
