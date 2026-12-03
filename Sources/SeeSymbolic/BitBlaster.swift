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

    private func isConstant(_ x: [Lit]) -> Bool { x.allSatisfy { $0 == T || $0 == F } }

    private func constantValue(_ x: [Lit]) -> UInt128 {
        var v: UInt128 = 0
        for (i, l) in x.enumerated() where l == T && i < 128 { v |= UInt128(1) << UInt128(i) }
        return v
    }

    private func mulBits(_ a0: [Lit], _ b0: [Lit]) -> [Lit] {
        let w = a0.count
        // Rows come from `b`: use the operand with more known-zero bits.
        let f = F
        let zeros = { (x: [Lit]) in x.filter { $0 == f }.count }
        let (a, b) = zeros(a0) > zeros(b0) ? (b0, a0) : (a0, b0)
        if isConstant(b) {
            // Constant multiplier: non-adjacent form, one add or subtract per non-zero digit.
            var c = constantValue(b) & Expr.mask(w)
            var acc = [Lit](repeating: F, count: w)
            var i = 0
            while c != 0 && i < w {
                if c & 1 == 1 {
                    let digitNegative = (c & 3) == 3 && i + 1 < w
                    let shifted: [Lit] = (0..<w).map { $0 >= i ? a[$0 - i] : F }
                    acc = digitNegative ? subBits(acc, shifted) : addBits(acc, shifted, carryIn: F)
                    c = digitNegative ? c &+ 1 : c &- 1
                }
                c >>= 1
                i += 1
            }
            return acc
        }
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
        if isConstant(b) {
            // Division by a constant: fresh quotient and remainder with a = q·c + r, r < c
            // (in 2w bits, so nothing wraps). Multiplying by a constant is cheap.
            let c = constantValue(b)
            if c == 0 { return (a.map { _ in T }, a) }
            let q = (0..<w).map { _ in fresh() }, r = (0..<w).map { _ in fresh() }
            let pad = [Lit](repeating: F, count: w)
            let prod = mulBits(q + pad, b + pad)
            let sum = addBits(prod, r + pad, carryIn: F)
            sat.addClause([eqBits(sum, a + pad)])
            sat.addClause([ultBits(r, b)])
            return (q, r)
        }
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
        return run(lits, cone: extra)
    }

    /// Statistics of the non-linear strategy (for tests and tuning).
    public private(set) var underApproximationHits = 0
    public private(set) var unsatCacheHits = 0
    private var unsatCache = Set<[Lit]>()
    private var nonlinearMemo: [ObjectIdentifier: Bool] = [:]

    /// Products and quotients of two non-constant operands under `roots`.
    private func nonlinearNodes(_ roots: [Expr]) -> [Expr] {
        var out: [Expr] = []
        var seen = Set<ObjectIdentifier>()
        func has(_ e: Expr) -> Bool {
            if let m = nonlinearMemo[ObjectIdentifier(e)] { return m }
            var r = false
            switch e.op {
            case .mul, .udiv, .urem, .sdiv, .srem: r = !e.args[0].isConst && !e.args[1].isConst && e.width >= 8
            default: break
            }
            for a in e.args where has(a) { r = true }
            nonlinearMemo[ObjectIdentifier(e)] = r
            keep.append(e)
            return r
        }
        func walk(_ e: Expr) {
            guard has(e), seen.insert(ObjectIdentifier(e)).inserted else { return }
            switch e.op {
            case .mul, .udiv, .urem, .sdiv, .srem where !e.args[0].isConst && !e.args[1].isConst && e.width >= 8: out.append(e)
            default: break
            }
            for a in e.args { walk(a) }
        }
        for r in roots { walk(r) }
        return out
    }

    /// Assumptions that keep every operand of `nodes` below 2^(w/den): small operands make
    /// the multiplier and divider circuits collapse under propagation.
    private func narrowing(_ nodes: [Expr], den: Int) -> [Lit] {
        var lits: [Lit] = []
        for e in nodes {
            let keepBits = max(1, e.width / den)
            for a in e.args.prefix(2) {
                let b = bits(a)
                for k in keepBits..<b.count where b[k] != F { lits.append(n(b[k])) }
            }
        }
        return lits
    }

    /// Solve under assumptions. Queries whose cone holds non-linear operations first try
    /// under-approximations (narrow operands, a small budget): a model found there is a real
    /// model; otherwise the full query runs. Unsatisfiable assumption sets are cached
    /// (assertions only grow, so they stay unsatisfiable).
    private func run(_ lits: [Lit], cone: [Expr] = []) -> Result {
        let key = lits.sorted()
        if unsatCache.contains(key) { unsatCacheHits += 1; return .unsat }
        let nodes = cone.isEmpty ? [] : nonlinearNodes(cone)
        if !nodes.isEmpty {
            for den in [4, 2] {
                let extra = narrowing(nodes, den: den)
                guard !extra.isEmpty else { continue }
                if sat.solve(assumptions: lits + extra, conflictBudget: max(1000, conflictBudget / 8)) == .sat {
                    underApproximationHits += 1
                    return .sat
                }
            }
        }
        switch sat.solve(assumptions: lits, conflictBudget: conflictBudget) {
        case .sat: return .sat
        case .unsat: unsatCache.insert(key); return .unsat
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
            let r = run(base + [act], cone: extra + [e])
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
        guard run(base, cone: extra) == .sat else { return nil }
        let eb = bits(e)
        var fixed: [Lit] = []
        var v: UInt128 = 0
        for i in stride(from: eb.count - 1, through: 0, by: -1) {
            let want = maximum ? eb[i] : n(eb[i])
            let r = run(base + fixed + [want], cone: extra + [e])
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
