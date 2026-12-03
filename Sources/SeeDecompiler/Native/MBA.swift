public import SeeCore
public import SeeSleigh

// Mixed Boolean-Arithmetic simplification.
//
// Linear MBA (a sum of constant multiples of bitwise functions of the variables) is decided by
// its signature: for x_i ∈ {0, -1} every bitwise term is 0 or -1, so g(b) = -E(-b) over
// b ∈ {0,1}^n determines E completely (bit j of E only sees bit j of every variable). The
// Möbius transform of g gives E in the conjunction basis Σ c_S·(x_S1 & x_S2 & …) with the
// empty conjunction = -1; from g we then pick the shortest of a few equivalent forms (one
// scaled bitwise function, a linear combination of the variables plus one bitwise term, the
// conjunction basis).
//
// Polynomial MBA is handled the same way one level up: every bitwise subterm is rewritten in
// the conjunction basis and products are expanded as polynomials over the conjunctions
// (treated as free variables). That expansion is an identity of the ring Z/2^w, so whatever
// cancels (e.g. (x&y)*(x|y) + (x&~y)*(~x&y) = x*y) cancels soundly. A small set of named rewrite
// rules handles the common polynomial forms whose operands are larger subterms (the rules bind
// whole subtrees, so they also apply when there are too many leaves for the signature method).

/// A side-effect-free integer expression over numbered variables, at one width.
indirect enum MBAExpr: Hashable, Sendable {
    case v(Int)
    case c(UInt64)
    case op(MBAOp, [MBAExpr])

    static func add(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.add, [a, b]) }
    static func sub(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.sub, [a, b]) }
    static func mul(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.mul, [a, b]) }
    static func and(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.and, [a, b]) }
    static func or(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.or, [a, b]) }
    static func xor(_ a: MBAExpr, _ b: MBAExpr) -> MBAExpr { .op(.xor, [a, b]) }
    static func not(_ a: MBAExpr) -> MBAExpr { .op(.not, [a]) }
    static func neg(_ a: MBAExpr) -> MBAExpr { .op(.neg, [a]) }

    /// Node count (the cost the simplifier minimises).
    var cost: Int {
        switch self {
        case .v, .c: 1
        case .op(_, let xs): xs.reduce(1) { $0 + $1.cost }
        }
    }

    var hasBitwise: Bool {
        switch self {
        case .v, .c: false
        case .op(let o, let xs): o.isBitwise || xs.contains { $0.hasBitwise }
        }
    }

    var hasArithmetic: Bool {
        switch self {
        case .v, .c: false
        case .op(let o, let xs): !o.isBitwise || xs.contains { $0.hasArithmetic }
        }
    }

    func variables(into s: inout Set<Int>) {
        switch self {
        case .v(let i): s.insert(i)
        case .c: break
        case .op(_, let xs): for x in xs { x.variables(into: &s) }
        }
    }

    func eval(_ env: [UInt64], mask m: UInt64) -> UInt64 {
        switch self {
        case .v(let i): return env[i] & m
        case .c(let k): return k & m
        case .op(let o, let xs):
            let a = xs[0].eval(env, mask: m)
            let b = xs.count > 1 ? xs[1].eval(env, mask: m) : 0
            switch o {
            case .add: return (a &+ b) & m
            case .sub: return (a &- b) & m
            case .mul: return (a &* b) & m
            case .neg: return (0 &- a) & m
            case .not: return ~a & m
            case .and: return a & b
            case .or: return a | b
            case .xor: return a ^ b
            case .shl: return b >= 64 ? 0 : (a << b) & m
            }
        }
    }

    /// Replaces variables by expressions.
    func substituting(_ sub: [Int: MBAExpr]) -> MBAExpr {
        switch self {
        case .v(let i): sub[i] ?? self
        case .c: self
        case .op(let o, let xs): .op(o, xs.map { $0.substituting(sub) })
        }
    }

    /// C-like text with variable names from `name`.
    func text(_ name: (Int) -> String) -> String {
        switch self {
        case .v(let i): return name(i)
        case .c(let k): return k < 10 ? "\(k)" : "0x" + String(k, radix: 16)
        case .op(let o, let xs):
            switch o {
            case .neg: return "-" + xs[0].atom(name)
            case .not: return "~" + xs[0].atom(name)
            default: return xs[0].atom(name) + " " + o.symbol + " " + xs[1].atom(name)
            }
        }
    }

    private func atom(_ name: (Int) -> String) -> String {
        if case .op(let o, _) = self, o != .neg, o != .not { return "(" + text(name) + ")" }
        return text(name)
    }
}

enum MBAOp: Hashable, Sendable {
    case add, sub, mul, neg, not, and, or, xor, shl
    var isBitwise: Bool { self == .not || self == .and || self == .or || self == .xor }
    var commutative: Bool { self == .add || self == .mul || self == .and || self == .or || self == .xor }
    var symbol: String {
        switch self {
        case .add: "+"
        case .sub: "-"
        case .mul: "*"
        case .neg: "-"
        case .not: "~"
        case .and: "&"
        case .or: "|"
        case .xor: "^"
        case .shl: "<<"
        }
    }
}

/// The MBA simplifier: `simplify(e, width:)` returns a cheaper equivalent of `e` or nil.
enum MBASimplifier {
    /// Variables the signature method enumerates (opaque subterms included).
    static let maxVariables = 4
    /// Leaves of one bitwise subtree expanded into the conjunction basis (64-row truth tables).
    static let maxTableVariables = 6
    /// Variables of a whole expression handled by partitioning it into independent groups.
    static let maxPartitionedVariables = 16
    static let maxTerms = 128
    static let maxDegree = 4

    struct Result {
        var expr: MBAExpr
        /// Which method produced it (`linear`, `polynomial`, or a rule name).
        var method: String
    }

    static func simplify(_ e: MBAExpr, width: Int32) -> Result? {
        let m = nMask(width)
        var best: Result?
        var bestCost = e.cost
        func offer(_ x: MBAExpr, _ method: String) {
            let c = x.cost
            guard c < bestCost, equivalent(x, e, mask: m) else { return }
            best = Result(expr: x, method: method)
            bestCost = c
        }
        // 1. Named rewrite rules (bind whole subtrees).
        var ruleNames: [String] = []
        let ruled = MBARules.apply(e, mask: m, names: &ruleNames)
        if ruled != e { offer(ruled, ruleNames.first ?? "rule") }
        // 2. Signature / basis expansion, on the rule output and on the original.
        for start in Set([e, ruled]) {
            if let x = basisSimplify(start, mask: m) { offer(x.expr, x.method) }
        }
        // 3. Sub-expression solving: when the whole tree has too many leaves, simplify each
        //    operand on its own and retry on the rebuilt tree.
        if best == nil, case .op(let o, let xs) = e {
            var vars = Set<Int>()
            e.variables(into: &vars)
            if vars.count > maxVariables {
                let kids = xs.map { simplify($0, width: width)?.expr ?? $0 }
                if kids != xs {
                    let rebuilt = MBAExpr.op(o, kids)
                    offer(rebuilt, "sub-expressions")
                    if let x = basisSimplify(rebuilt, mask: m) { offer(x.expr, x.method + " (sub-expressions)") }
                }
            }
        }
        return best
    }

    /// Random and corner-case agreement (a guard against bugs: the methods are exact).
    static func equivalent(_ a: MBAExpr, _ b: MBAExpr, mask m: UInt64) -> Bool {
        var vars = Set<Int>()
        a.variables(into: &vars)
        b.variables(into: &vars)
        let n = (vars.max() ?? -1) + 1
        var rng = SplitMix(seed: 0x5EE_DE0B)
        let corners: [UInt64] = [0, 1, m, m >> 1, (m >> 1) &+ 1, 2, 0x5555_5555_5555_5555 & m]
        for t in 0..<48 {
            var env = [UInt64](repeating: 0, count: max(n, 1))
            for i in 0..<n { env[i] = t < corners.count * 2 ? corners[(t + i * 3) % corners.count] : rng.next() & m }
            if a.eval(env, mask: m) != b.eval(env, mask: m) { return false }
        }
        return true
    }

    // MARK: Basis expansion

    /// A monomial: a sorted list of conjunction atoms (bitmasks of variable indices); [] = 1.
    typealias Monomial = [UInt16]
    typealias Poly = [Monomial: UInt64]

    struct Context {
        var mask: UInt64
        /// Variable index → expression it stands for (opaque subterms get new indices).
        var opaque: [MBAExpr: Int] = [:]
        var meaning: [Int: MBAExpr] = [:]
        var nextVar: Int
        var usedVars = Set<Int>()
        var failed = false
    }

    static func basisSimplify(_ e: MBAExpr, mask m: UInt64) -> Result? {
        var vars = Set<Int>()
        e.variables(into: &vars)
        var ctx = Context(mask: m, nextVar: (vars.max() ?? -1) + 1)
        guard let p = poly(e, &ctx), !ctx.failed else { return nil }
        // Variables actually used, renumbered densely for the truth tables.
        let used = ctx.usedVars.sorted()
        let degree = p.keys.map(\.count).max() ?? 0
        let method = degree >= 2 || e.hasNonlinearProduct ? "polynomial" : "linear"
        guard used.count <= maxVariables else {
            // Too many variables for one signature: solve independent groups separately.
            guard used.count <= maxPartitionedVariables, var out = renderPartitioned(p, mask: m) else { return nil }
            out = out.substituting(ctx.meaning)
            return Result(expr: out, method: method + " (partitioned)")
        }
        var dense: [Int: Int] = [:]
        for (i, v) in used.enumerated() { dense[v] = i }
        let n = used.count
        func remap(_ atom: UInt16) -> UInt16 {
            var r: UInt16 = 0
            for (v, i) in dense where atom & (1 << UInt16(v)) != 0 { r |= 1 << UInt16(i) }
            return r
        }
        var q: Poly = [:]
        for (mono, c) in p {
            let mm = mono.map(remap).sorted()
            q[mm, default: 0] = (q[mm, default: 0] &+ c) & m
        }
        q = q.filter { $0.value & m != 0 }
        let names = used.map { MBAExpr.v($0) }
        guard var out = render(q, n: n, vars: names, mask: m) else { return nil }
        // Opaque subterms back in.
        out = out.substituting(ctx.meaning)
        return Result(expr: out, method: method)
    }

    /// Variable partitioning: the monomials of `p` split into groups that share no variable
    /// (union-find over the variables each monomial reads). Each group of at most
    /// `maxVariables` variables is rendered by the signature method on its own; a larger group
    /// stays in the conjunction basis. The constant term is added once at the end.
    static func renderPartitioned(_ p: Poly, mask m: UInt64) -> MBAExpr? {
        var parent = Array(0..<16)
        func find(_ i: Int) -> Int {
            var i = i
            while parent[i] != i { parent[i] = parent[parent[i]]; i = parent[i] }
            return i
        }
        func varsOf(_ mono: Monomial) -> UInt16 { mono.reduce(0) { $0 | $1 } }
        for mono in p.keys {
            let vs = varsOf(mono)
            guard vs != 0 else { continue }
            let first = vs.trailingZeroBitCount
            for i in 0..<16 where vs & (1 << UInt16(i)) != 0 { parent[find(i)] = find(first) }
        }
        var groups: [Int: Poly] = [:]
        for (mono, c) in p where !mono.isEmpty {
            groups[find(varsOf(mono).trailingZeroBitCount), default: [:]][mono] = c
        }
        let allVars = (0..<16).map { MBAExpr.v($0) }
        var parts: [MBAExpr] = []
        for key in groups.keys.sorted() {
            let q = groups[key]!
            let vs = q.keys.reduce(UInt16(0)) { $0 | varsOf($1) }
            let used = (0..<16).filter { vs & (1 << UInt16($0)) != 0 }
            if used.count <= maxVariables {
                var dense: [Int: Int] = [:]
                for (i, v) in used.enumerated() { dense[v] = i }
                var r: Poly = [:]
                for (mono, c) in q {
                    let mm = mono.map { atom -> UInt16 in
                        var x: UInt16 = 0
                        for (v, i) in dense where atom & (1 << UInt16(v)) != 0 { x |= 1 << UInt16(i) }
                        return x
                    }.sorted()
                    r[mm, default: 0] = (r[mm, default: 0] &+ c) & m
                }
                guard let part = render(r.filter { $0.value != 0 }, n: used.count, vars: used.map { MBAExpr.v($0) }, mask: m) else { return nil }
                parts.append(part)
            } else {
                // Conjunction basis, products for higher degrees.
                let terms = q.sorted { $0.key.lexicographicallyPrecedes($1.key) }.map { mono, c -> (UInt64, MBAExpr) in
                    var prod = conj(mono[0], allVars)
                    for atom in mono.dropFirst() { prod = .mul(prod, conj(atom, allVars)) }
                    return (c, prod)
                }
                parts.append(sum(terms, constant: 0, mask: m))
            }
        }
        var out: MBAExpr = .c(0)
        for part in parts {
            if case .c(0) = part { continue }
            if case .c(0) = out { out = part } else { out = combine(out, part, mask: m) }
        }
        let k = (p[[]] ?? 0) & m
        if k != 0 {
            if case .c(0) = out { return .c(k) }
            out = isNegative(k, m) ? .sub(out, .c((0 &- k) & m)) : .add(out, .c(k))
        }
        return out
    }

    /// `e` as a polynomial over conjunction atoms (nil when it cannot be expressed).
    static func poly(_ e: MBAExpr, _ ctx: inout Context) -> Poly? {
        let m = ctx.mask
        switch e {
        case .c(let k): return k & m == 0 ? [:] : [[]: k & m]
        case .v:
            return opaqueVar(e, &ctx)
        case .op(let o, let xs):
            if o.isBitwise { return bitwisePoly(e, &ctx) }
            switch o {
            case .add, .sub:
                guard let a = poly(xs[0], &ctx), let b = poly(xs[1], &ctx) else { return nil }
                return addPoly(a, b, scale: o == .add ? 1 : m, mask: m)
            case .neg:
                guard let a = poly(xs[0], &ctx) else { return nil }
                return addPoly([:], a, scale: m, mask: m)
            case .mul:
                guard let a = poly(xs[0], &ctx), let b = poly(xs[1], &ctx) else { return nil }
                return mulPoly(a, b, mask: m)
            case .shl:
                guard case .c(let k) = xs[1], let a = poly(xs[0], &ctx) else { return nil }
                let f: UInt64 = k >= 64 ? 0 : (1 << k)
                return addPoly([:], a, scale: f & m, mask: m)
            default: return nil
            }
        }
    }

    static func addPoly(_ a: Poly, _ b: Poly, scale: UInt64, mask m: UInt64) -> Poly? {
        var r = a
        for (k, v) in b { r[k, default: 0] = (r[k, default: 0] &+ v &* scale) & m }
        r = r.filter { $0.value != 0 }
        return r.count <= maxTerms ? r : nil
    }

    static func mulPoly(_ a: Poly, _ b: Poly, mask m: UInt64) -> Poly? {
        guard a.count * b.count <= maxTerms * 4 else { return nil }
        var r: Poly = [:]
        for (ka, va) in a {
            for (kb, vb) in b {
                let k = (ka + kb).sorted()
                guard k.count <= maxDegree else { return nil }
                r[k, default: 0] = (r[k, default: 0] &+ va &* vb) & m
            }
        }
        r = r.filter { $0.value != 0 }
        return r.count <= maxTerms ? r : nil
    }

    /// A subterm the basis cannot express directly: a fresh variable standing for it.
    /// `whole` = simplify the subterm itself (a strict subterm of what is being simplified);
    /// otherwise only its operands are simplified (it is the node being expanded).
    static func opaqueVar(_ e: MBAExpr, _ ctx: inout Context, whole: Bool = true) -> Poly? {
        if case .v(let i) = e {
            guard i < 16 else { ctx.failed = true; return nil }
            ctx.usedVars.insert(i)
            return [[UInt16(1) << UInt16(i)]: 1]
        }
        let width = Int32(ctx.mask.nonzeroBitCount / 8)
        // Simplify first so equal subterms share a variable.
        var inner = e
        if whole {
            inner = simplify(e, width: width)?.expr ?? e
        } else if case .op(let o, let xs) = e {
            inner = .op(o, xs.map { simplify($0, width: width)?.expr ?? $0 })
        }
        if case .v = inner { return opaqueVar(inner, &ctx) }
        let i: Int
        if let known = ctx.opaque[inner] { i = known } else {
            i = ctx.nextVar
            ctx.nextVar += 1
            ctx.opaque[inner] = i
            ctx.meaning[i] = inner
        }
        guard i < 16 else { ctx.failed = true; return nil }
        ctx.usedVars.insert(i)
        return [[UInt16(1) << UInt16(i)]: 1]
    }

    /// A bitwise subtree over variables (and 0 / all-ones) in the conjunction basis. Children
    /// that are not bitwise become opaque variables; a bitwise node with any other constant
    /// operand becomes one as a whole.
    static func bitwisePoly(_ e: MBAExpr, _ ctx: inout Context) -> Poly? {
        let m = ctx.mask
        // Leaves of the bitwise tree.
        var leaves: [Int] = []
        var leafExpr: [Int: MBAExpr] = [:]
        func collect(_ x: MBAExpr) -> Bool {
            switch x {
            case .c(let k): return k & m == 0 || k & m == m
            case .op(let o, let xs) where o.isBitwise:
                return xs.allSatisfy(collect)
            default:
                // A variable or non-bitwise child.
                var tmp = ctx
                guard let p = opaqueVar(x, &tmp), let atom = p.keys.first?.first else { return false }
                ctx = tmp
                let i = atom.trailingZeroBitCount
                if !leaves.contains(i) { leaves.append(i) }
                leafExpr[i] = x
                return true
            }
        }
        guard collect(e) else { return opaqueVar(e, &ctx, whole: false) }
        guard leaves.count <= maxTableVariables else { ctx.failed = true; return nil }
        // Truth table: leaf k's column is the bits b with bit k set.
        let rows = 1 << leaves.count
        var column: [Int: UInt64] = [:]
        for (k, v) in leaves.enumerated() {
            var c: UInt64 = 0
            for b in 0..<rows where (b >> k) & 1 == 1 { c |= 1 << UInt64(b) }
            column[v] = c
        }
        let full: UInt64 = rows == 64 ? .max : (1 << UInt64(rows)) - 1
        func table(_ x: MBAExpr) -> UInt64 {
            switch x {
            case .c(let k): return k & m == 0 ? 0 : full
            case .op(let o, let xs) where o.isBitwise:
                let a = table(xs[0])
                switch o {
                case .not: return ~a & full
                case .and: return a & table(xs[1])
                case .or: return a | table(xs[1])
                default: return a ^ table(xs[1])
                }
            default:
                for (i, le) in leafExpr where le == x { return column[i]! }
                return 0   // unreachable: every leaf was collected
            }
        }
        let t = table(e)
        // Möbius transform over subsets of the leaves.
        var coef = [UInt64](repeating: 0, count: rows)
        for s in 0..<rows { coef[s] = (t >> UInt64(s)) & 1 }
        for k in 0..<leaves.count {
            for s in 0..<rows where (s >> k) & 1 == 1 { coef[s] = coef[s] &- coef[s ^ (1 << k)] }
        }
        var p: Poly = [:]
        for s in 0..<rows {
            let c = coef[s] & m
            guard c != 0 else { continue }
            if s == 0 { p[[], default: 0] = (p[[], default: 0] &+ (0 &- c)) & m; continue }   // AND_∅ = -1
            var atom: UInt16 = 0
            for (k, v) in leaves.enumerated() where (s >> k) & 1 == 1 { atom |= 1 << UInt16(v) }
            p[[atom], default: 0] = (p[[atom], default: 0] &+ c) & m
        }
        return p.filter { $0.value != 0 }
    }

    // MARK: Rendering

    /// The shortest expression found for polynomial `q` over `n` dense variables.
    static func render(_ q: Poly, n: Int, vars: [MBAExpr], mask m: UInt64) -> MBAExpr? {
        let k0 = q[[]] ?? 0
        let linear = q.filter { $0.key.count == 1 }
        let higher = q.filter { $0.key.count >= 2 }.sorted { $0.key.lexicographicallyPrecedes($1.key) }
        // g(b) = Σ_{S ⊆ b} c_S − K over b ∈ {0,1}^n.
        let rows = 1 << n
        var g = [UInt64](repeating: 0, count: rows)
        for b in 0..<rows {
            var s: UInt64 = 0 &- k0
            for (mono, c) in linear where Int(mono[0]) & ~b == 0 { s = s &+ c }
            g[b] = s & m
        }
        var candidates: [MBAExpr] = []
        // (a) conjunction basis.
        var terms: [(UInt64, MBAExpr)] = linear.sorted { $0.key[0] < $1.key[0] }.map { ($0.value, conj($0.key[0], vars)) }
        candidates.append(sum(terms, constant: k0, mask: m))
        let distinct = Array(Set(g))
        if distinct.count == 1 {
            candidates.append(.c((0 &- distinct[0]) & m))
        } else if distinct.count == 2 {
            // (b) one scaled bitwise function: E = −v + (u − v)·h, h = [g == u].
            for (u, v) in [(distinct[0], distinct[1]), (distinct[1], distinct[0])] {
                var tt: UInt16 = 0
                for b in 0..<rows where g[b] == u { tt |= 1 << UInt16(b) }
                if let h = MBABitwiseTable.expression(tt, n: n, vars: vars) {
                    candidates.append(sum([((u &- v) & m, h)], constant: (0 &- v) & m, mask: m))
                }
            }
        }
        // (c) linear in the variables plus one bitwise term.
        let base = g[0]
        var a = [UInt64](repeating: 0, count: n)
        for i in 0..<n { a[i] = (g[1 << i] &- base) & m }
        var r = [UInt64](repeating: 0, count: rows)
        for b in 0..<rows {
            var s = g[b] &- base
            for i in 0..<n where (b >> i) & 1 == 1 { s = s &- a[i] }
            r[b] = s & m
        }
        let rd = Set(r).subtracting([0])
        if rd.count <= 1 {
            terms = (0..<n).filter { a[$0] != 0 }.map { (a[$0], vars[$0]) }
            var ok = true
            if let amp = rd.first {
                var tt: UInt16 = 0
                for b in 0..<rows where r[b] == amp { tt |= 1 << UInt16(b) }
                if let h = MBABitwiseTable.expression(tt, n: n, vars: vars) { terms.append((amp, h)) } else { ok = false }
            }
            if ok { candidates.append(sum(terms, constant: (0 &- base) & m, mask: m)) }
        }
        guard var lin = candidates.min(by: { $0.cost < $1.cost }) else { return nil }
        // Higher-degree monomials: products of conjunctions.
        if !higher.isEmpty {
            var hterms: [(UInt64, MBAExpr)] = []
            for (mono, c) in higher {
                var prod = conj(mono[0], vars)
                for atom in mono.dropFirst() { prod = .mul(prod, conj(atom, vars)) }
                hterms.append((c, prod))
            }
            let h = sum(hterms, constant: 0, mask: m)
            if case .c(0) = lin { lin = h } else { lin = combine(h, lin, mask: m) }
        }
        return lin
    }

    /// `a + b`, folding a leading negation into a subtraction.
    static func combine(_ a: MBAExpr, _ b: MBAExpr, mask m: UInt64) -> MBAExpr {
        if case .op(.neg, let xs) = b { return .sub(a, xs[0]) }
        if case .c(let k) = b, isNegative(k, m) { return .sub(a, .c((0 &- k) & m)) }
        return .add(a, b)
    }

    static func isNegative(_ k: UInt64, _ m: UInt64) -> Bool { k & m > (m >> 1) }

    /// Σ c_i·t_i + constant, with subtraction for negative coefficients.
    static func sum(_ terms: [(UInt64, MBAExpr)], constant k: UInt64, mask m: UInt64) -> MBAExpr {
        var acc: MBAExpr?
        for (c0, t) in terms {
            let c = c0 & m
            guard c != 0 else { continue }
            let neg = isNegative(c, m)
            let mag = neg ? (0 &- c) & m : c
            let term: MBAExpr
            if mag == 1 { term = t }
            else if mag >= 16, mag & (mag &- 1) == 0 { term = .op(.shl, [t, .c(UInt64(mag.trailingZeroBitCount))]) }
            else { term = .mul(t, .c(mag)) }
            if let a = acc { acc = neg ? .sub(a, term) : .add(a, term) } else { acc = neg ? .neg(term) : term }
        }
        let kk = k & m
        guard let a = acc else { return .c(kk) }
        if kk == 0 { return a }
        if isNegative(kk, m) { return .sub(a, .c((0 &- kk) & m)) }
        return .add(a, .c(kk))
    }

    static func conj(_ atom: UInt16, _ vars: [MBAExpr]) -> MBAExpr {
        var e: MBAExpr?
        for i in 0..<16 where atom & (1 << UInt16(i)) != 0 {
            e = e.map { .and($0, vars[i]) } ?? vars[i]
        }
        return e ?? .c(0)
    }
}

extension MBAExpr {
    /// A product of two non-constant factors somewhere.
    var hasNonlinearProduct: Bool {
        switch self {
        case .v, .c: return false
        case .op(let o, let xs):
            if o == .mul, xs.allSatisfy({ if case .c = $0 { false } else { true } }) { return true }
            return xs.contains { $0.hasNonlinearProduct }
        }
    }
}

/// Minimal bitwise expressions for truth tables over up to 3 variables (all 256 functions,
/// found once by a cost-ordered search), and a Shannon decomposition beyond.
enum MBABitwiseTable {
    /// Truth table (3 variables, bit b = value at assignment b) → cheapest expression over
    /// `.v(0)`, `.v(1)`, `.v(2)`.
    static let best: [MBAExpr] = {
        var best = [MBAExpr?](repeating: nil, count: 256)
        var byCost: [[UInt8]] = [[]]
        func put(_ t: UInt8, _ e: MBAExpr, _ c: Int) {
            guard best[Int(t)] == nil else { return }
            best[Int(t)] = e
            while byCost.count <= c { byCost.append([]) }
            byCost[c].append(t)
        }
        put(0xAA, .v(0), 1); put(0xCC, .v(1), 1); put(0xF0, .v(2), 1)
        put(0x00, .c(0), 1); put(0xFF, .c(UInt64.max), 1)
        var filled = 5
        var cost = 2
        while filled < 256, cost < 32 {
            var made: [(UInt8, MBAExpr)] = []
            if cost - 1 < byCost.count { for t in byCost[cost - 1] { made.append((~t, .not(best[Int(t)]!))) } }
            for ca in 1..<(cost - 1) {
                let cb = cost - 1 - ca
                guard ca <= cb, ca < byCost.count, cb < byCost.count else { continue }
                for ta in byCost[ca] {
                    for tb in byCost[cb] {
                        let ea = best[Int(ta)]!, eb = best[Int(tb)]!
                        made.append((ta & tb, .and(ea, eb)))
                        made.append((ta | tb, .or(ea, eb)))
                        made.append((ta ^ tb, .xor(ea, eb)))
                    }
                }
            }
            for (t, e) in made where best[Int(t)] == nil { put(t, e, cost); filled += 1 }
            cost += 1
        }
        return best.map { $0 ?? .c(0) }
    }()

    /// Expression for truth table `tt` over `n` variables (bit b = value at assignment b).
    static func expression(_ tt: UInt16, n: Int, vars: [MBAExpr]) -> MBAExpr? {
        if n <= 3 {
            // Extend to 3 variables (the missing ones do not matter).
            var t3: UInt8 = 0
            let rows = 1 << n
            for b in 0..<8 where (tt >> UInt16(b % rows)) & 1 == 1 { t3 |= 1 << UInt8(b) }
            var sub: [Int: MBAExpr] = [:]
            for i in 0..<3 { sub[i] = i < vars.count ? vars[i] : .c(0) }
            return best[Int(t3)].substituting(sub)
        }
        guard n == 4 else { return nil }
        // Shannon expansion on the last variable.
        let lo = UInt16(tt & 0xFF), hi = UInt16(tt >> 8)
        let x = vars[3]
        guard let e0 = expression(lo, n: 3, vars: vars), let e1 = expression(hi, n: 3, vars: vars) else { return nil }
        if lo == hi { return e0 }
        if lo == 0 { return .and(x, e1) }
        if hi == 0 { return .and(.not(x), e0) }
        if lo == 0xFF { return .or(.not(x), e1) }
        if hi == 0xFF { return .or(x, e0) }
        if hi == ~lo & 0xFF { return .xor(x, e0) }
        return .or(.and(x, e1), .and(.not(x), e0))
    }
}

/// Named rewrite rules for common polynomial and linear MBA forms. Patterns bind metavariables
/// to whole subtrees (matched structurally, commutative operators in either order).
enum MBARules {
    indirect enum P {
        case meta(Int)
        case lit(UInt64)   // UInt64.max = all ones at the expression's width
        case op(MBAOp, [P])
    }

    struct Rule {
        var name: String
        var pattern: P
        var replacement: P
    }

    static let x = P.meta(0), y = P.meta(1)
    static func a(_ l: P, _ r: P) -> P { .op(.add, [l, r]) }
    static func s(_ l: P, _ r: P) -> P { .op(.sub, [l, r]) }
    static func mu(_ l: P, _ r: P) -> P { .op(.mul, [l, r]) }
    static func an(_ l: P, _ r: P) -> P { .op(.and, [l, r]) }
    static func o(_ l: P, _ r: P) -> P { .op(.or, [l, r]) }
    static func xo(_ l: P, _ r: P) -> P { .op(.xor, [l, r]) }
    static func n(_ l: P) -> P { .op(.not, [l]) }
    static func ng(_ l: P) -> P { .op(.neg, [l]) }

    static let rules: [Rule] = [
        // Polynomial forms.
        Rule(name: "product: (x&y)*(x|y) + (x&~y)*(~x&y) = x*y",
             pattern: a(mu(an(x, y), o(x, y)), mu(an(x, n(y)), an(n(x), y))), replacement: mu(x, y)),
        Rule(name: "product: (x&y)*(x|y) + (~(x|~y))*(x&~y) = x*y",
             pattern: a(mu(an(x, y), o(x, y)), mu(n(o(x, n(y))), an(x, n(y)))), replacement: mu(x, y)),
        Rule(name: "product: x*y - (x&~y)*(~x&y) = (x&y)*(x|y)",
             pattern: s(mu(x, y), mu(an(x, n(y)), an(n(x), y))), replacement: mu(an(x, y), o(x, y))),
        Rule(name: "square: ((x|y) - (x&y))^2 expanded = (x^y)*(x^y)",
             pattern: a(s(mu(o(x, y), o(x, y)), mu(mu(o(x, y), an(x, y)), .lit(2))), mu(an(x, y), an(x, y))),
             replacement: mu(xo(x, y), xo(x, y))),
        // Linear forms (cheap fast paths; the signature method finds these too).
        Rule(name: "sum: (x^y) + 2*(x&y) = x+y", pattern: a(xo(x, y), mu(an(x, y), .lit(2))), replacement: a(x, y)),
        Rule(name: "sum: (x|y) + (x&y) = x+y", pattern: a(o(x, y), an(x, y)), replacement: a(x, y)),
        Rule(name: "sum: 2*(x|y) - (x^y) = x+y", pattern: s(mu(o(x, y), .lit(2)), xo(x, y)), replacement: a(x, y)),
        Rule(name: "xor: (x|y) - (x&y) = x^y", pattern: s(o(x, y), an(x, y)), replacement: xo(x, y)),
        Rule(name: "xor: (x+y) - 2*(x&y) = x^y", pattern: s(a(x, y), mu(an(x, y), .lit(2))), replacement: xo(x, y)),
        Rule(name: "and: (x|y) - (x^y) = x&y", pattern: s(o(x, y), xo(x, y)), replacement: an(x, y)),
        Rule(name: "and: (x+y) - (x|y) = x&y", pattern: s(a(x, y), o(x, y)), replacement: an(x, y)),
        Rule(name: "or: (x&y) + (x^y) = x|y", pattern: a(an(x, y), xo(x, y)), replacement: o(x, y)),
        Rule(name: "or: (x+y) - (x&y) = x|y", pattern: s(a(x, y), an(x, y)), replacement: o(x, y)),
        Rule(name: "andnot: x - (x&y) = x&~y", pattern: s(x, an(x, y)), replacement: an(x, n(y))),
        Rule(name: "sub: x + ~y + 1 = x-y", pattern: a(a(x, n(y)), .lit(1)), replacement: s(x, y)),
        Rule(name: "neg: ~x + 1 = -x", pattern: a(n(x), .lit(1)), replacement: ng(x)),
        Rule(name: "neg: -~x = x+1", pattern: ng(n(x)), replacement: a(x, .lit(1))),
        Rule(name: "not: -x - 1 = ~x", pattern: s(ng(x), .lit(1)), replacement: n(x)),
    ]

    /// Applies the rules bottom-up to a fixed point (bounded).
    static func apply(_ e: MBAExpr, mask m: UInt64, names: inout [String]) -> MBAExpr {
        var cur = e
        for _ in 0..<8 {
            let next = rewrite(cur, mask: m, names: &names)
            if next == cur { break }
            cur = next
        }
        return cur
    }

    static func rewrite(_ e: MBAExpr, mask m: UInt64, names: inout [String]) -> MBAExpr {
        var node = e
        if case .op(let o, let xs) = e { node = .op(o, xs.map { rewrite($0, mask: m, names: &names) }) }
        for r in rules {
            var bind: [Int: MBAExpr] = [:]
            if match(r.pattern, node, mask: m, &bind) {
                names.append(r.name)
                return build(r.replacement, bind, mask: m)
            }
        }
        return node
    }

    static func match(_ p: P, _ e: MBAExpr, mask m: UInt64, _ bind: inout [Int: MBAExpr]) -> Bool {
        switch p {
        case .meta(let i):
            if let b = bind[i] { return b == e }
            bind[i] = e
            return true
        case .lit(let k):
            guard case .c(let c) = e else { return false }
            return c & m == k & m
        case .op(let po, let ps):
            guard case .op(let eo, let es) = e, eo == po, es.count == ps.count else { return false }
            let saved = bind
            if zip(ps, es).allSatisfy({ match($0.0, $0.1, mask: m, &bind) }) { return true }
            bind = saved
            if po.commutative, ps.count == 2 {
                if match(ps[0], es[1], mask: m, &bind), match(ps[1], es[0], mask: m, &bind) { return true }
                bind = saved
            }
            return false
        }
    }

    static func build(_ p: P, _ bind: [Int: MBAExpr], mask m: UInt64) -> MBAExpr {
        switch p {
        case .meta(let i): bind[i]!
        case .lit(let k): .c(k & m)
        case .op(let o, let ps): .op(o, ps.map { build($0, bind, mask: m) })
        }
    }
}

/// Deterministic pseudo-random numbers (SplitMix64).
struct SplitMix {
    var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

// MARK: Pass

/// Rewrites MBA expressions in SSA (after `SimplifyPass`). Every op computing an integer of at
/// most 8 bytes is a candidate root; its expression tree is read through the defining ops of
/// the same width (add, sub, mult, negation, not, and, or, xor, shift by a constant, copy).
/// A tree that mixes bitwise and arithmetic operators is replaced when the simplifier finds a
/// strictly cheaper equivalent; the old ops die and the following `SimplifyPass` removes them.
public struct MBAPass: NativePass {
    public let name = "mba"
    public init() {}

    static let maxNodes = 96
    static let maxDepth = 14

    public func run(_ f: inout NFunction) {
        f.markDeobfuscationPass("mba")
        guard f.isSSA else { return }
        let pinned = f.pinnedOps()
        for b in f.blocks.indices {
            var k = 0
            while k < f.blocks[b].ops.count {
                let id = f.blocks[b].ops[k]
                k += 1
                let op = f.ops[Int(id)]
                guard !op.dead, op.output >= 0, Int(id) >= pinned.count || !pinned[Int(id)],
                      Self.opcode(op.opcode) != nil else { continue }
                let size = f[op.output].loc.size
                guard size >= 1, size <= 8 else { continue }
                var leaves: [NValueID] = []
                var nodes = 0
                guard let tree = Self.tree(f, op.output, size, depth: 0, &leaves, &nodes, pinned: pinned, root: true),
                      tree.hasBitwise, tree.hasArithmetic,
                      let r = MBASimplifier.simplify(tree, width: size) else { continue }
                let inserted = Self.materialize(&f, r.expr, root: id, block: b, leaves: leaves, size: size)
                k += inserted
                let names: (Int) -> String = { i in i < leaves.count ? NDeobfuscationText.name(f, leaves[i]) : "v\(i)" }
                f.noteDeobfuscation("mba", op.address, "\(r.method): \(tree.text(names)) → \(r.expr.text(names))")
                f.deobfuscation!.mbaSimplified += 1
            }
        }
    }

    static func opcode(_ o: PcodeOpcode) -> MBAOp? {
        switch o {
        case .intAdd: .add
        case .intSub: .sub
        case .intMult: .mul
        case .int2Comp: .neg
        case .intNegate: .not
        case .intAnd: .and
        case .intOr: .or
        case .intXor: .xor
        case .intLeft: .shl
        default: nil
        }
    }

    static func pcode(_ o: MBAOp) -> PcodeOpcode {
        switch o {
        case .add: .intAdd
        case .sub: .intSub
        case .mul: .intMult
        case .neg: .int2Comp
        case .not: .intNegate
        case .and: .intAnd
        case .or: .intOr
        case .xor: .intXor
        case .shl: .intLeft
        }
    }

    /// The expression tree of `v` (nil when the root itself is not an MBA operator).
    static func tree(_ f: NFunction, _ v: NValueID, _ size: Int32, depth: Int, _ leaves: inout [NValueID], _ nodes: inout Int,
                     pinned: [Bool], root: Bool = false) -> MBAExpr? {
        nodes += 1
        func leaf() -> MBAExpr {
            if let i = leaves.firstIndex(of: v) { return .v(i) }
            leaves.append(v)
            return .v(leaves.count - 1)
        }
        let val = f[v]
        if val.kind == .constant { return .c(val.loc.offset & nMask(size)) }
        let d = val.def
        guard d >= 0, val.version >= 0, case let op = f.ops[Int(d)], !op.dead, op.output == v,
              Int(d) >= pinned.count || !pinned[Int(d)], depth < maxDepth, nodes < maxNodes else { return root ? nil : leaf() }
        if op.opcode == .copy, !root, f[op.inputs[0]].loc.size == size {
            return tree(f, op.inputs[0], size, depth: depth + 1, &leaves, &nodes, pinned: pinned)
        }
        guard let mo = opcode(op.opcode) else { return root ? nil : leaf() }
        if mo == .shl {
            guard op.inputs.count == 2, f[op.inputs[1]].kind == .constant, f[op.inputs[0]].loc.size == size else { return root ? nil : leaf() }
            guard let a = tree(f, op.inputs[0], size, depth: depth + 1, &leaves, &nodes, pinned: pinned) else { return nil }
            return .op(.shl, [a, .c(f[op.inputs[1]].loc.offset)])
        }
        guard op.inputs.allSatisfy({ f[$0].loc.size == size }) else { return root ? nil : leaf() }
        var kids: [MBAExpr] = []
        for x in op.inputs {
            guard let t = tree(f, x, size, depth: depth + 1, &leaves, &nodes, pinned: pinned) else { return nil }
            kids.append(t)
        }
        return .op(mo, kids)
    }

    /// Emits `e` before `root` (whose output keeps its id). Returns the number of ops inserted.
    static func materialize(_ f: inout NFunction, _ e: MBAExpr, root: NOpID, block b: Int, leaves: [NValueID], size: Int32) -> Int {
        let address = f.ops[Int(root)].address
        var inserted: [NOpID] = []
        func value(_ x: MBAExpr) -> NValueID {
            switch x {
            case .v(let i): return leaves[i]
            case .c(let k): return f.constant(k & nMask(size), size: size)
            case .op(let o, let xs):
                let ins = xs.map(value)
                let id = f.detachedOp(NOp(opcode: pcode(o), output: -1, inputs: ins, address: address, block: NBlockID(b)))
                let t = f.freshTemp(size: size, def: id)
                f.ops[Int(id)].output = t
                inserted.append(id)
                return t
            }
        }
        switch e {
        case .op(let o, let xs):
            let ins = xs.map(value)
            f.ops[Int(root)].opcode = pcode(o)
            f.ops[Int(root)].inputs = ins
        default:
            f.ops[Int(root)].opcode = .copy
            f.ops[Int(root)].inputs = [value(e)]
        }
        if !inserted.isEmpty, let k = f.blocks[b].ops.firstIndex(of: root) {
            f.blocks[b].ops.insert(contentsOf: inserted, at: k)
        }
        return inserted.count
    }
}
