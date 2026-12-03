import SeeDecompiler
import SeeSleigh
import SeeSymbolic

/// Opaque-predicate prover for the native decompiler (docs/deobfuscation.md): conditions the
/// built-in analyses leave open are bit-blasted with SeeSymbolic's solver. A condition is
/// always false when it is unsatisfiable, always true when its negation is.
enum SymbolicPredicateProver {
    /// Conflicts per query before giving up (keeps a decompile with passes on fast).
    static let conflictBudget = 5_000

    /// Installed once per process, on first use of a session.
    static let installed: Void = { NPredicateSolver.install { prove($0) } }()

    static func prove(_ t: NPredicateTerm) -> Bool? {
        guard let e = expr(t) else { return nil }
        let cond = Expr.truth(e)
        if cond.isTrue { return true }
        if cond.isFalse { return false }
        let solver = BVSolver()
        solver.conflictBudget = conflictBudget
        if solver.check(assuming: [cond]) == .unsat { return false }
        if solver.check(assuming: [Expr.not(cond)]) == .unsat { return true }
        return nil
    }

    static func expr(_ t: NPredicateTerm) -> Expr? {
        switch t {
        case .symbol(let i, let s): return Expr.sym("v\(i)", 8 * Int(s))
        case .constant(let c, let s): return Expr.const_(c, 8 * Int(s))
        case .op(let o, let xs, let s):
            let w = 8 * Int(s)
            var a: [Expr] = []
            for x in xs { guard let e = expr(x) else { return nil }; a.append(e) }
            func fit(_ e: Expr) -> Expr { e.width == w ? e : (e.width < w ? Expr.zext(e, w) : Expr.extract(e, 0, w)) }
            func same(_ x: Expr, _ y: Expr) -> (Expr, Expr) {
                if x.width == y.width { return (x, y) }
                return x.width > y.width ? (x, Expr.zext(y, x.width)) : (Expr.zext(x, y.width), y)
            }
            func bool(_ e: Expr) -> Expr { Expr.zext(e, w) }
            func one() -> Expr { Expr.const_(1, w) }
            switch o {
            case .copy: return fit(a[0])
            case .intAdd: return fit(Expr.add(fit(a[0]), fit(a[1])))
            case .intSub: return fit(Expr.sub(fit(a[0]), fit(a[1])))
            case .intMult: return fit(Expr.mul(fit(a[0]), fit(a[1])))
            case .int2Comp: return Expr.neg(fit(a[0]))
            case .intNegate: return Expr.not(fit(a[0]))
            case .intAnd: return Expr.and(fit(a[0]), fit(a[1]))
            case .intOr: return Expr.or(fit(a[0]), fit(a[1]))
            case .intXor: return Expr.xor(fit(a[0]), fit(a[1]))
            case .intLeft: return Expr.shl(fit(a[0]), fit(a[1]))
            case .intRight: return Expr.lshr(fit(a[0]), fit(a[1]))
            case .intSRight: return Expr.ashr(fit(a[0]), fit(a[1]))
            case .intDiv: return Expr.udiv(fit(a[0]), fit(a[1]))
            case .intRem: return Expr.urem(fit(a[0]), fit(a[1]))
            case .intSDiv: return Expr.sdiv(fit(a[0]), fit(a[1]))
            case .intSRem: return Expr.srem(fit(a[0]), fit(a[1]))
            case .intZext: return Expr.zext(a[0], w)
            case .intSext: return Expr.sext(a[0], w)
            case .subpiece:
                guard case .constant(let off, _) = xs[1] else { return nil }
                let lo = 8 * Int(off)
                if lo >= a[0].width { return Expr.const_(0, w) }
                return fit(Expr.extract(a[0], lo, min(w, a[0].width - lo)))
            case .intEqual: let (x, y) = same(a[0], a[1]); return bool(Expr.eq(x, y))
            case .intNotEqual: let (x, y) = same(a[0], a[1]); return bool(Expr.ne(x, y))
            case .intLess: let (x, y) = same(a[0], a[1]); return bool(Expr.ult(x, y))
            case .intLessEqual: let (x, y) = same(a[0], a[1]); return bool(Expr.ule(x, y))
            case .intSLess: let (x, y) = same(a[0], a[1]); return bool(Expr.slt(x, y))
            case .intSLessEqual: let (x, y) = same(a[0], a[1]); return bool(Expr.sle(x, y))
            case .boolNegate: return Expr.xor(Expr.and(fit(a[0]), one()), one())
            case .boolAnd: return Expr.and(Expr.and(fit(a[0]), fit(a[1])), one())
            case .boolOr: return Expr.and(Expr.or(fit(a[0]), fit(a[1])), one())
            case .boolXor: return Expr.and(Expr.xor(fit(a[0]), fit(a[1])), one())
            default: return nil
            }
        }
    }
}
