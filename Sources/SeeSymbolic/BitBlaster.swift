/// Bit-blasts `Expr` into CNF (Tseitin) on a `SATSolver`, and answers bit-vector queries:
/// satisfiability, models, value enumeration and unsigned minimum/maximum.
public final class BVSolver {
    public typealias Lit = SATSolver.Lit
    public enum Result: Sendable, Equatable { case sat, unsat, unknown }

    let sat = SATSolver()
    private let T: Lit
    private var F: Lit { SATSolver.neg(T) }
    private var memo: [ObjectIdentifier: [Lit]] = [:]
    private var keep: [Expr] = []          // keeps memo keys alive
    private var symbolBits: [String: [Lit]] = [:]
    private var andCache: [Int64: Lit] = [:]
    private var xorCache: [Int64: Lit] = [:]
    /// Maximum conflicts per SAT call.
    public var conflictBudget = 200_000
    /// Set when a query ran out of budget.
    public private(set) var hitBudget = false

    public init() {
        let v = sat.newVariable()
        T = SATSolver.lit(v, true)
        sat.addClause([T])
    }

    public var variableCount: Int { sat.variableCount }
    public var clauseCount: Int { sat.clauseCount }

    // MARK: Gates

    private func fresh() -> Lit { SATSolver.lit(sat.newVariable(), true) }
    @inline(__always) private func n(_ a: Lit) -> Lit { SATSolver.neg(a) }

    private func and2(_ a0: Lit, _ b0: Lit) -> Lit {
        var a = a0, b = b0
        if a == F || b == F || a == n(b) { return F }
        if a == T { return b }
        if b == T || a == b { return a }
        if a > b { swap(&a, &b) }
        let key = Int64(a) << 32 | Int64(b)
        if let o = andCache[key] { return o }
        let o = fresh()
        sat.addClause([n(o), a]); sat.addClause([n(o), b]); sat.addClause([o, n(a), n(b)])
        andCache[key] = o
        return o
    }

    private func or2(_ a: Lit, _ b: Lit) -> Lit { n(and2(n(a), n(b))) }

    private func xor2(_ a0: Lit, _ b0: Lit) -> Lit {
        var a = a0, b = b0
        if a == F { return b }
        if b == F { return a }
        if a == T { return n(b) }
        if b == T { return n(a) }
        if a == b { return F }
        if a == n(b) { return T }
        // Normalise polarity: xor(¬a, b) = ¬xor(a, b).
        var flip = false
        if (a & 1) == 1 { a = n(a); flip.toggle() }
        if (b & 1) == 1 { b = n(b); flip.toggle() }
        if a > b { swap(&a, &b) }
        let key = Int64(a) << 32 | Int64(b)
        let o: Lit
        if let c = xorCache[key] { o = c } else {
            o = fresh()
            sat.addClause([n(o), a, b]); sat.addClause([n(o), n(a), n(b)])
            sat.addClause([o, n(a), b]); sat.addClause([o, a, n(b)])
            xorCache[key] = o
        }
        return flip ? n(o) : o
    }

    private func mux(_ c: Lit, _ t: Lit, _ f: Lit) -> Lit {
        if c == T { return t }
        if c == F { return f }
        if t == f { return t }
        if t == T && f == F { return c }
        if t == F && f == T { return n(c) }
        if t == T { return or2(c, f) }
        if t == F { return and2(n(c), f) }
        if f == T { return or2(n(c), t) }
        if f == F { return and2(c, t) }
        let o = fresh()
        sat.addClause([n(c), n(t), o]); sat.addClause([n(c), t, n(o)])
        sat.addClause([c, n(f), o]); sat.addClause([c, f, n(o)])
        return o
    }

    private func andAll(_ xs: [Lit]) -> Lit { xs.reduce(T) { and2($0, $1) } }

    // MARK: Word circuits (bit 0 = least significant)

    private func addBits(_ a: [Lit], _ b: [Lit], carryIn: Lit) -> [Lit] {
        var c = carryIn
        var out: [Lit] = []
        out.reserveCapacity(a.count)
        for i in a.indices {
            let x = xor2(a[i], b[i])
            out.append(xor2(x, c))
            c = or2(and2(a[i], b[i]), and2(c, x))
        }
        return out
    }

    private func negBits(_ a: [Lit]) -> [Lit] { addBits(a.map(n), a.map { _ in F }, carryIn: T) }
    private func subBits(_ a: [Lit], _ b: [Lit]) -> [Lit] { addBits(a, b.map(n), carryIn: T) }

    private func mulBits(_ a: [Lit], _ b: [Lit]) -> [Lit] {
        let w = a.count
        var acc = [Lit](repeating: F, count: w)
        for i in 0..<w where b[i] != F {
            var partial = [Lit](repeating: F, count: w)
            for j in 0..<(w - i) { partial[i + j] = and2(a[j], b[i]) }
            acc = addBits(acc, partial, carryIn: F)
        }
        return acc
    }

    private func ultBits(_ a: [Lit], _ b: [Lit]) -> Lit {
        var lt = F
        for i in a.indices {
            let eqi = n(xor2(a[i], b[i]))
            lt = or2(and2(n(a[i]), b[i]), and2(eqi, lt))
        }
        return lt
    }

    private func eqBits(_ a: [Lit], _ b: [Lit]) -> Lit { andAll(a.indices.map { n(xor2(a[$0], b[$0])) }) }

    /// Unsigned division: (quotient, remainder). Division by zero gives all-ones / the dividend.
    private func divBits(_ a: [Lit], _ b: [Lit]) -> ([Lit], [Lit]) {
        let w = a.count
        var rem = [Lit](repeating: F, count: w + 1)
        let bw = b + [F]
        var q = [Lit](repeating: F, count: w)
        for i in stride(from: w - 1, through: 0, by: -1) {
            rem = [a[i]] + rem.dropLast()
            let ge = n(ultBits(rem, bw))
            let diff = subBits(rem, bw)
            rem = rem.indices.map { mux(ge, diff[$0], rem[$0]) }
            q[i] = ge
        }
        return (q, Array(rem.prefix(w)))
    }

    private func absBits(_ a: [Lit]) -> [Lit] {
        let s = a[a.count - 1]
        let ng = negBits(a)
        return a.indices.map { mux(s, ng[$0], a[$0]) }
    }

    private func shiftBits(_ a: [Lit], _ amt: [Lit], kind: Expr.Op) -> [Lit] {
        let w = a.count
        let fill = kind == .ashr ? a[w - 1] : F
        var r = a
        for k in amt.indices {
            let s = k < 62 ? 1 << k : Int.max
            if s >= w {
                r = r.map { mux(amt[k], fill, $0) }
                continue
            }
            let shifted: [Lit] = (0..<w).map { i in
                switch kind {
                case .shl: i >= s ? r[i - s] : F
                default: i + s < w ? r[i + s] : fill
                }
            }
            r = (0..<w).map { mux(amt[k], shifted[$0], r[$0]) }
        }
        return r
    }

    // MARK: Blasting

    public func bits(_ e: Expr) -> [Lit] {
        if let b = memo[ObjectIdentifier(e)] { return b }
        let r = blast(e)
        memo[ObjectIdentifier(e)] = r
        keep.append(e)
        return r
    }

    private func blast(_ e: Expr) -> [Lit] {
        let w = e.width
        func a(_ i: Int) -> [Lit] { bits(e.args[i]) }
        switch e.op {
        case .const: return (0..<w).map { (e.value >> UInt128($0)) & 1 == 1 ? T : F }
        case .sym:
            if let b = symbolBits[e.name], b.count == w { return b }
            let b = (0..<w).map { _ in fresh() }
            symbolBits[e.name] = b
            return b
        case .add: return addBits(a(0), a(1), carryIn: F)
        case .sub: return subBits(a(0), a(1))
        case .neg: return negBits(a(0))
        case .mul: return mulBits(a(0), a(1))
        case .udiv: return divBits(a(0), a(1)).0
        case .urem: return divBits(a(0), a(1)).1
        case .sdiv:
            let x = a(0), y = a(1)
            let q = divBits(absBits(x), absBits(y)).0
            let s = xor2(x[w - 1], y[w - 1])
            let nq = negBits(q)
            return q.indices.map { mux(s, nq[$0], q[$0]) }
        case .srem:
            let x = a(0), y = a(1)
            let r = divBits(absBits(x), absBits(y)).1
            let nr = negBits(r)
            return r.indices.map { mux(x[w - 1], nr[$0], r[$0]) }
        case .and: let x = a(0), y = a(1); return x.indices.map { and2(x[$0], y[$0]) }
        case .or: let x = a(0), y = a(1); return x.indices.map { or2(x[$0], y[$0]) }
        case .xor: let x = a(0), y = a(1); return x.indices.map { xor2(x[$0], y[$0]) }
        case .not: return a(0).map(n)
        case .shl, .lshr, .ashr: return shiftBits(a(0), a(1), kind: e.op)
        case .eq: return [eqBits(a(0), a(1))]
        case .ult: return [ultBits(a(0), a(1))]
        case .ule: return [n(ultBits(a(1), a(0)))]
        case .slt, .sle:
            var x = a(0), y = a(1)
            x[w0(e) - 1] = n(x[w0(e) - 1]); y[w0(e) - 1] = n(y[w0(e) - 1])
            return e.op == .slt ? [ultBits(x, y)] : [n(ultBits(y, x))]
        case .zext: let x = a(0); return x + [Lit](repeating: F, count: w - x.count)
        case .sext: let x = a(0); return x + [Lit](repeating: x[x.count - 1], count: w - x.count)
        case .extract: let x = a(0); let lo = Int(e.value); return Array(x[lo..<(lo + w)])
        case .concat: return a(1) + a(0)
        case .ite:
            let c = a(0)[0], t = a(1), f = a(2)
            return t.indices.map { mux(c, t[$0], f[$0]) }
        }
    }

    private func w0(_ e: Expr) -> Int { e.args[0].width }

    // MARK: Queries

    /// Assert a boolean permanently.
    public func assert(_ e: Expr) {
        precondition(e.width == 1)
        if e.isTrue { return }
        sat.addClause([bits(e)[0]])
    }

    public func check(assuming extra: [Expr] = []) -> Result {
        let lits = extra.map { bits($0)[0] }
        return run(lits)
    }

    private func run(_ lits: [Lit]) -> Result {
        switch sat.solve(assumptions: lits, conflictBudget: conflictBudget) {
        case .sat: return .sat
        case .unsat: return .unsat
        case .unknown: hitBudget = true; return .unknown
        }
    }

    /// Symbol values of the last satisfying assignment (symbols never blasted are absent).
    public func model() -> [String: UInt128] {
        var m: [String: UInt128] = [:]
        for (name, b) in symbolBits {
            var v: UInt128 = 0
            for (i, l) in b.enumerated() where sat.modelValue(lit: l) { v |= UInt128(1) << UInt128(i) }
            m[name] = v
        }
        return m
    }

    /// Value of `e` in the last satisfying assignment (blasts `e` if needed: call after check).
    public func modelValue(_ e: Expr) -> UInt128 {
        var v: UInt128 = 0
        for (i, l) in bits(e).enumerated() where l == T || (l != F && sat.modelValue(lit: l)) { v |= UInt128(1) << UInt128(i) }
        return v
    }

    /// Up to `limit` distinct values of `e` under the assertions plus `assuming`.
    /// `complete` is true when every value was found.
    public func values(of e: Expr, assuming extra: [Expr] = [], limit: Int) -> (values: [UInt128], complete: Bool) {
        if let c = e.constValue { return check(assuming: extra) == .sat ? ([c], true) : ([], true) }
        let base = extra.map { bits($0)[0] }
        let eb = bits(e)
        let act = fresh()           // activates this query's blocking clauses
        var out: [UInt128] = []
        while out.count < limit {
            let r = run(base + [act])
            if r == .unsat { return (out, true) }
            if r == .unknown { return (out, false) }
            var v: UInt128 = 0
            for (i, l) in eb.enumerated() where l == T || (l != F && sat.modelValue(lit: l)) { v |= UInt128(1) << UInt128(i) }
            out.append(v)
            // ¬act ∨ e ≠ v
            var clause: [Lit] = [n(act)]
            for (i, l) in eb.enumerated() { clause.append((v >> UInt128(i)) & 1 == 1 ? n(l) : l) }
            sat.addClause(clause)
        }
        let r = run(base + [act])
        sat.addClause([n(act)])
        return (out, r == .unsat)
    }

    /// Unsigned maximum (or minimum) of `e`, nil when unsatisfiable or out of budget.
    public func extreme(of e: Expr, assuming extra: [Expr] = [], maximum: Bool) -> UInt128? {
        let base = extra.map { bits($0)[0] }
        guard run(base) == .sat else { return nil }
        let eb = bits(e)
        var fixed: [Lit] = []
        var v: UInt128 = 0
        for i in stride(from: eb.count - 1, through: 0, by: -1) {
            let want = maximum ? eb[i] : n(eb[i])
            let r = run(base + fixed + [want])
            if r == .unknown { return nil }
            if r == .sat {
                fixed.append(want)
                if maximum { v |= UInt128(1) << UInt128(i) }
            } else {
                fixed.append(n(want))
                if !maximum { v |= UInt128(1) << UInt128(i) }
            }
        }
        return v
    }
}
