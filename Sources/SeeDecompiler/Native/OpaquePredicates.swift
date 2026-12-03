public import SeeCore
public import SeeSleigh

// Opaque predicate removal.
//
// A conditional branch whose condition has the same value on every execution is folded: the
// branch becomes a goto (always true) or disappears (always false), the edge that is never
// taken goes, and blocks only that edge reached are removed (phis lose their inputs).
//
// Conditions are decided by three analyses over SSA, all sound under machine (mod 2^w)
// arithmetic:
//   • known bits: per value, the bits known to be 0 / 1 (masks, shifts, extensions, unsigned
//     remainders and divisions, phis as a meet of their inputs);
//   • ranges: unsigned / signed bounds that follow from the known bits;
//   • low-bit enumeration: the low k bits of + − × & | ^ ~ << trees depend only on the low k
//     bits of their leaves, so enumerating the leaves mod 2^k (≤ 4 leaves) proves facts such
//     as x·(x+1) being even, x² mod 4 ∈ {0,1}, or 7y² − 1 ≠ x² (the residues never meet mod 8).

/// Bits known to be 0 and 1 within a value's width.
struct NKnownBits: Equatable {
    var zero: UInt64
    var one: UInt64
    static let unknown = NKnownBits(zero: 0, one: 0)
    static func constant(_ c: UInt64, _ m: UInt64) -> NKnownBits { NKnownBits(zero: ~c & m, one: c & m) }
    func isConstant(_ m: UInt64) -> Bool { (zero | one) & m == m }
    func umin(_ m: UInt64) -> UInt64 { one & m }
    func umax(_ m: UInt64) -> UInt64 { ~zero & m }
    func meet(_ o: NKnownBits) -> NKnownBits { NKnownBits(zero: zero & o.zero, one: one & o.one) }
}

/// Known-bits, range and modular analysis of SSA values (memoised per value).
struct NBitAnalysis {
    let f: NFunction
    let pinned: [Bool]
    private var memo: [NValueID: NKnownBits] = [:]
    private var visiting = Set<NValueID>()
    /// Low bits enumerated (with up to 3 leaves; 3 bits with 4 leaves).
    static let lowBits = 4
    static let maxLeaves = 4
    /// Leaves enumerated for a comparison (fewer low bits each).
    static let maxConditionLeaves = 6
    static let maxNodes = 48

    init(_ f: NFunction) {
        self.f = f
        pinned = f.pinnedOps()
    }

    func size(_ v: NValueID) -> Int32 { f[v].loc.size }
    func mask(_ v: NValueID) -> UInt64 { nMask(size(v)) }

    func defOp(_ v: NValueID) -> NOp? {
        let x = f[v]
        guard x.def >= 0, x.version >= 0 else { return nil }
        let op = f.ops[Int(x.def)]
        guard !op.dead, op.output == v, Int(x.def) >= pinned.count || !pinned[Int(x.def)] else { return nil }
        return op
    }

    func constant(_ v: NValueID) -> UInt64? { f[v].kind == .constant ? f[v].loc.offset & mask(v) : nil }

    // MARK: Known bits

    mutating func bits(_ v: NValueID) -> NKnownBits {
        let m = mask(v)
        if let c = constant(v) { return .constant(c, m) }
        if let k = memo[v] { return k }
        guard !visiting.contains(v), let op = defOp(v) else { return .unknown }
        visiting.insert(v)
        var k = structural(op, m)
        // Low bits of arithmetic trees by enumeration.
        switch op.opcode {
        case .intAdd, .intSub, .intMult, .int2Comp:
            if let low = lowKnown(v) {
                k.zero |= low.zero
                k.one |= low.one
            }
        default: break
        }
        k.zero &= m
        k.one &= m & ~k.zero
        visiting.remove(v)
        memo[v] = k
        return k
    }

    private mutating func structural(_ op: NOp, _ m: UInt64) -> NKnownBits {
        let ins = op.inputs
        func c(_ i: Int) -> UInt64? { i < ins.count ? constant(ins[i]) : nil }
        func highZero(above bits: Int) -> UInt64 { bits >= 64 ? 0 : ~((UInt64(1) << UInt64(bits)) &- 1) & m }
        func bitLength(_ x: UInt64) -> Int { 64 - x.leadingZeroBitCount }
        switch op.opcode {
        case .intEqual, .intNotEqual, .intLess, .intLessEqual, .intSLess, .intSLessEqual,
             .boolNegate, .boolAnd, .boolOr, .boolXor, .intCarry, .intSCarry, .intSBorrow,
             .floatEqual, .floatNotEqual, .floatLess, .floatLessEqual, .floatNan:
            return NKnownBits(zero: m & ~1, one: 0)
        case .copy:
            return size(ins[0]) == size(op.output) ? bits(ins[0]) : .unknown
        case .intAnd:
            let a = bits(ins[0]), b = bits(ins[1])
            return NKnownBits(zero: a.zero | b.zero, one: a.one & b.one)
        case .intOr:
            let a = bits(ins[0]), b = bits(ins[1])
            return NKnownBits(zero: a.zero & b.zero, one: a.one | b.one)
        case .intXor:
            let a = bits(ins[0]), b = bits(ins[1])
            let known = (a.zero | a.one) & (b.zero | b.one)
            let one = (a.one ^ b.one) & known
            return NKnownBits(zero: known & ~one, one: one)
        case .intNegate:
            let a = bits(ins[0])
            return NKnownBits(zero: a.one, one: a.zero)
        case .intZext:
            let a = bits(ins[0])
            return NKnownBits(zero: a.zero | (m & ~mask(ins[0])), one: a.one)
        case .intSext:
            let a = bits(ins[0])
            let mi = mask(ins[0])
            let sign = (mi >> 1) &+ 1
            if a.zero & sign != 0 { return NKnownBits(zero: a.zero | (m & ~mi), one: a.one) }
            if a.one & sign != 0 { return NKnownBits(zero: a.zero, one: a.one | (m & ~mi)) }
            return NKnownBits(zero: a.zero & mi & ~sign, one: a.one & mi & ~sign)
        case .subpiece:
            guard let k = c(1) else { return .unknown }
            let a = bits(ins[0])
            let sh = k * 8
            guard sh < 64 else { return NKnownBits(zero: m, one: 0) }
            let za = a.zero | ~mask(ins[0])
            return NKnownBits(zero: (za >> sh) & m, one: (a.one >> sh) & m)
        case .intLeft:
            guard let k = c(1) else { return .unknown }
            guard k < 64 else { return NKnownBits(zero: m, one: 0) }
            let a = bits(ins[0])
            return NKnownBits(zero: ((a.zero << k) | ((UInt64(1) << k) &- 1)) & m, one: (a.one << k) & m)
        case .intRight:
            guard let k = c(1) else { return .unknown }
            guard k < 64 else { return NKnownBits(zero: m, one: 0) }
            let a = bits(ins[0])
            return NKnownBits(zero: ((a.zero | ~m) >> k) & m, one: (a.one >> k) & m)
        case .intAdd:
            // No carry past the top bit of the larger operand.
            let a = bits(ins[0]), b = bits(ins[1])
            let top = max(bitLength(a.umax(m)), bitLength(b.umax(m))) + 1
            return NKnownBits(zero: highZero(above: top), one: 0)
        case .intMult:
            let a = bits(ins[0]), b = bits(ins[1])
            let tz = min(64, (~a.zero & m | ~m).trailingZeroBitCount + (~b.zero & m | ~m).trailingZeroBitCount)
            var z: UInt64 = tz >= 64 ? m : ((UInt64(1) << UInt64(tz)) &- 1)
            let la = bitLength(a.umax(m)), lb = bitLength(b.umax(m))
            if la + lb < 64 { z |= highZero(above: la + lb) }
            return NKnownBits(zero: z & m, one: 0)
        case .intRem:
            guard let k = c(1), k != 0 else { return .unknown }
            if k & (k &- 1) == 0 {
                let a = bits(ins[0])
                return NKnownBits(zero: a.zero | (m & ~(k &- 1)), one: a.one & (k &- 1))
            }
            return NKnownBits(zero: highZero(above: bitLength(k &- 1)), one: 0)
        case .intSRem:
            // x srem 2^j ≡ x (mod 2^j): zero when the low j bits of x are.
            guard let k = c(1), k != 0, k & (k &- 1) == 0 else { return .unknown }
            let a = bits(ins[0])
            if (k &- 1) & ~a.zero == 0 { return NKnownBits(zero: m, one: 0) }
            return .unknown
        case .intDiv:
            guard let k = c(1), k != 0 else { return .unknown }
            return NKnownBits(zero: highZero(above: bitLength(bits(ins[0]).umax(m) / k)), one: 0)
        case .popcount:
            return NKnownBits(zero: highZero(above: bitLength(UInt64(size(ins[0])) * 8)), one: 0)
        case .multiequal:
            var acc: NKnownBits?
            for x in ins where x >= 0 && x != op.output {
                let k = bits(x)
                acc = acc.map { $0.meet(k) } ?? k
                if acc == .unknown { break }
            }
            return acc ?? .unknown
        default:
            return .unknown
        }
    }

    // MARK: Low-bit enumeration

    /// Collects the leaves of `v`'s low-bit tree; false when it has too many leaves or nodes.
    func lowLeaves(_ v: NValueID, _ leaves: inout [NValueID], _ nodes: inout Int, depth: Int = 0) -> Bool {
        nodes += 1
        guard nodes <= Self.maxNodes else { return false }
        if constant(v) != nil { return true }
        func leaf() -> Bool {
            if !leaves.contains(v) { leaves.append(v) }
            return leaves.count <= Self.maxConditionLeaves
        }
        guard depth < 12, let op = defOp(v) else { return leaf() }
        switch op.opcode {
        case .intAdd, .intSub, .intMult, .intAnd, .intOr, .intXor:
            return lowLeaves(op.inputs[0], &leaves, &nodes, depth: depth + 1) && lowLeaves(op.inputs[1], &leaves, &nodes, depth: depth + 1)
        case .intNegate, .int2Comp, .copy, .intZext, .intSext:
            return lowLeaves(op.inputs[0], &leaves, &nodes, depth: depth + 1)
        case .subpiece where constant(op.inputs[1]) == 0:
            return lowLeaves(op.inputs[0], &leaves, &nodes, depth: depth + 1)
        case .intLeft where constant(op.inputs[1]) != nil:
            return lowLeaves(op.inputs[0], &leaves, &nodes, depth: depth + 1)
        case .intRem where constant(op.inputs[1]).map({ $0 != 0 && $0 & ($0 &- 1) == 0 }) == true:
            return lowLeaves(op.inputs[0], &leaves, &nodes, depth: depth + 1)
        default:
            return leaf()
        }
    }

    /// The low `k` bits of `v` given its leaves' low bits.
    func evalLow(_ v: NValueID, _ env: [NValueID: UInt64], _ km: UInt64) -> UInt64 {
        if let c = constant(v) { return c & km }
        if let x = env[v] { return x }
        guard let op = defOp(v) else { return 0 }
        func e(_ i: Int) -> UInt64 { evalLow(op.inputs[i], env, km) }
        switch op.opcode {
        case .intAdd: return (e(0) &+ e(1)) & km
        case .intSub: return (e(0) &- e(1)) & km
        case .intMult: return (e(0) &* e(1)) & km
        case .intAnd: return e(0) & e(1)
        case .intOr: return e(0) | e(1)
        case .intXor: return e(0) ^ e(1)
        case .intNegate: return ~e(0) & km
        case .int2Comp: return (0 &- e(0)) & km
        case .copy, .intZext, .intSext, .subpiece: return e(0)
        case .intLeft:
            let s = constant(op.inputs[1]) ?? 64
            return s >= 64 ? 0 : (e(0) << s) & km
        case .intRem: return e(0) & ((constant(op.inputs[1]) ?? 1) &- 1) & km
        default: return 0
        }
    }

    /// Runs `body` on every assignment of the leaves' low bits consistent with their known
    /// bits. Returns the number of bits enumerated, or nil when there are too many leaves.
    /// `limit`: most leaves (up to 3 get 4 bits, 4 get 3 bits, 5–6 get 2 bits).
    mutating func enumerate(_ roots: [NValueID], limit: Int = maxLeaves, _ body: ([NValueID: UInt64], UInt64) -> Bool) -> Int? {
        var leaves: [NValueID] = []
        var nodes = 0
        for r in roots { guard lowLeaves(r, &leaves, &nodes) else { return nil } }
        guard leaves.count <= limit else { return nil }
        let k = leaves.count <= 3 ? Self.lowBits : leaves.count == 4 ? 3 : 2
        let km: UInt64 = (1 << UInt64(k)) - 1
        let known = leaves.map { bits($0) }
        var env: [NValueID: UInt64] = [:]
        let total = 1 << (k * leaves.count)
        outer: for code in 0..<total {
            for (i, l) in leaves.enumerated() {
                let x = UInt64((code >> (i * k)) & Int(km))
                // Skip assignments contradicting what is known about the leaf.
                if x & known[i].zero != 0 || ~x & known[i].one & km != 0 { continue outer }
                env[l] = x
            }
            if !body(env, km) { break }
        }
        return k
    }

    /// Low bits of `v` that are the same in every assignment.
    mutating func lowKnown(_ v: NValueID) -> NKnownBits? {
        var allOne: UInt64 = .max, allZero: UInt64 = .max
        let snapshot = self
        guard let k = enumerate([v], { env, km in
            let x = snapshot.evalLow(v, env, km)
            allOne &= x
            allZero &= ~x
            return allOne & km != 0 || allZero & km != 0
        }) else { return nil }
        let km: UInt64 = (1 << UInt64(k)) - 1
        return NKnownBits(zero: allZero & km, one: allOne & km)
    }

    // MARK: Conditions

    /// The value of a condition when it is the same on every execution, with the reason.
    mutating func condition(_ c: NValueID, depth: Int = 0) -> (Bool, String)? {
        let m = mask(c)
        if let k = constant(c) { return (k != 0, "constant") }
        let kb = bits(c)
        if kb.one != 0 { return (true, "known bits") }
        if kb.zero & m == m { return (false, "known bits") }
        guard depth < 8, let op = defOp(c) else { return nil }
        let ins = op.inputs
        switch op.opcode {
        case .copy, .intZext:
            return condition(ins[0], depth: depth + 1)
        case .boolNegate:
            return condition(ins[0], depth: depth + 1).map { (!$0.0, $0.1) }
        case .boolAnd, .boolOr:
            let a = condition(ins[0], depth: depth + 1), b = condition(ins[1], depth: depth + 1)
            let and = op.opcode == .boolAnd
            if let a, a.0 != and { return (a.0, a.1) }
            if let b, b.0 != and { return (b.0, b.1) }
            if let a, let b { return (a.0, a.1 == b.1 ? a.1 : a.1 + ", " + b.1) }
            return nil
        case .boolXor:
            guard let a = condition(ins[0], depth: depth + 1), let b = condition(ins[1], depth: depth + 1) else { return nil }
            return (a.0 != b.0, a.1)
        case .intEqual, .intNotEqual:
            guard let eq = equality(ins[0], ins[1]) ?? moduloEquality(ins[0], ins[1]) else { return nil }
            return (op.opcode == .intEqual ? eq.0 : !eq.0, eq.1)
        case .intLess, .intLessEqual, .intSLess, .intSLessEqual:
            return ordering(op.opcode, ins[0], ins[1])
        default:
            return nil
        }
    }

    /// Whether `a == b` always holds (true) or never holds (false).
    mutating func equality(_ a: NValueID, _ b: NValueID) -> (Bool, String)? {
        if a == b { return (true, "same value") }
        let m = mask(a)
        let ka = bits(a), kb = bits(b)
        if (ka.zero & kb.one) | (ka.one & kb.zero) != 0 { return (false, "known bits") }
        if ka.isConstant(m), kb.isConstant(m) { return (ka.one == kb.one, "known bits") }
        // Low-bit enumeration.
        var allDiffer = true, allEqual = true
        let snapshot = self
        guard let k = enumerate([a, b], limit: Self.maxConditionLeaves, { env, km in
            let x = snapshot.evalLow(a, env, km), y = snapshot.evalLow(b, env, km)
            if x == y { allDiffer = false } else { allEqual = false }
            return allDiffer || allEqual
        }) else { return nil }
        let why = "modular arithmetic (mod \(1 << k))"
        if allDiffer { return (false, why) }
        let high = ~((UInt64(1) << UInt64(k)) - 1) & m
        if allEqual, ka.zero & high == high, kb.zero & high == high { return (true, why) }
        return nil
    }

    /// Unsigned / signed comparisons decided by bounds.
    mutating func ordering(_ opc: PcodeOpcode, _ a: NValueID, _ b: NValueID) -> (Bool, String)? {
        let m = mask(a)
        let ka = bits(a), kb = bits(b)
        let strict = opc == .intLess || opc == .intSLess
        var lo1: Int64, hi1: Int64, lo2: Int64, hi2: Int64
        if opc == .intLess || opc == .intLessEqual {
            // Unsigned bounds compared as unsigned (map into a signed-safe order).
            let (amin, amax, bmin, bmax) = (ka.umin(m), ka.umax(m), kb.umin(m), kb.umax(m))
            if strict {
                if amax < bmin { return (true, "value range") }
                if amin >= bmax { return (false, "value range") }
            } else {
                if amax <= bmin { return (true, "value range") }
                if amin > bmax { return (false, "value range") }
            }
            return nil
        }
        let sign = (m >> 1) &+ 1
        func bounds(_ k: NKnownBits) -> (Int64, Int64) {
            var lo = k.one, hi = ~k.zero & m
            if k.zero & sign == 0 && k.one & sign == 0 { lo |= sign; hi &= ~sign }
            return (NConst.sext(lo, size(a)), NConst.sext(hi, size(a)))
        }
        (lo1, hi1) = bounds(ka)
        (lo2, hi2) = bounds(kb)
        if strict {
            if hi1 < lo2 { return (true, "value range") }
            if lo1 >= hi2 { return (false, "value range") }
        } else {
            if hi1 <= lo2 { return (true, "value range") }
            if lo1 > hi2 { return (false, "value range") }
        }
        return nil
    }

    // MARK: Odd moduli (no wrap)

    /// Unsigned bounds of `v` when every op of its +, −, × tree provably stays in range (no
    /// wrap), so its value is the integer the tree computes. nil when a step may wrap.
    mutating func exactBounds(_ v: NValueID, depth: Int = 0) -> (lo: UInt64, hi: UInt64)? {
        let m = mask(v)
        if let c = constant(v) { return (c, c) }
        let k = bits(v)
        let leaf = (k.umin(m), k.umax(m))
        guard depth < 12, let op = defOp(v) else { return leaf }
        func sub(_ i: Int) -> (lo: UInt64, hi: UInt64)? { exactBounds(op.inputs[i], depth: depth + 1) }
        switch op.opcode {
        case .copy, .intZext:
            return sub(0)
        case .intAdd:
            guard let a = sub(0), let b = sub(1) else { return nil }
            let (hi, o) = a.hi.addingReportingOverflow(b.hi)
            guard !o, hi <= m else { return nil }
            return (a.lo + b.lo, hi)
        case .intSub:
            guard let a = sub(0), let b = sub(1), a.lo >= b.hi else { return nil }
            return (a.lo - b.hi, a.hi - b.lo)
        case .intMult:
            guard let a = sub(0), let b = sub(1) else { return nil }
            let (hi, o) = a.hi.multipliedReportingOverflow(by: b.hi)
            guard !o, hi <= m else { return nil }
            return (a.lo * b.lo, hi)
        default:
            return leaf
        }
    }

    /// Leaves of an exact (non-wrapping) +, −, × tree.
    func exactLeaves(_ v: NValueID, _ leaves: inout [NValueID], depth: Int = 0) -> Bool {
        if constant(v) != nil { return true }
        guard depth < 12, let op = defOp(v) else {
            if !leaves.contains(v) { leaves.append(v) }
            return leaves.count <= 6
        }
        switch op.opcode {
        case .copy, .intZext: return exactLeaves(op.inputs[0], &leaves, depth: depth + 1)
        case .intAdd, .intSub, .intMult:
            return exactLeaves(op.inputs[0], &leaves, depth: depth + 1) && exactLeaves(op.inputs[1], &leaves, depth: depth + 1)
        default:
            if !leaves.contains(v) { leaves.append(v) }
            return leaves.count <= 6
        }
    }

    /// `v` mod `n` from its leaves' residues (the tree is exact, so residues are homomorphic).
    func evalMod(_ v: NValueID, _ env: [NValueID: UInt64], _ n: UInt64, depth: Int = 0) -> UInt64 {
        if let c = constant(v) { return c % n }
        if let x = env[v] { return x }
        guard depth < 12, let op = defOp(v) else { return 0 }
        func e(_ i: Int) -> UInt64 { evalMod(op.inputs[i], env, n, depth: depth + 1) }
        switch op.opcode {
        case .copy, .intZext: return e(0)
        case .intAdd: return (e(0) + e(1)) % n
        case .intSub: return (e(0) + n - e(1)) % n
        case .intMult: return (e(0) * e(1)) % n
        default: return 0
        }
    }

    /// `x % n == c` (unsigned, or signed with a non-negative x) for a small modulus n that is
    /// not a power of two, decided by enumerating the leaves' residues mod n. Sound only
    /// because `exactBounds` shows the tree never wraps.
    mutating func moduloEquality(_ a: NValueID, _ b: NValueID) -> (Bool, String)? {
        var (r, c) = (a, b)
        if constant(r) != nil { swap(&r, &c) }
        guard let k = constant(c), let op = defOp(r), op.opcode == .intRem || op.opcode == .intSRem,
              let n = constant(op.inputs[1]), n >= 3, n <= 64, n & (n - 1) != 0 else { return nil }
        let x = op.inputs[0]
        guard let bounds = exactBounds(x) else { return nil }
        if op.opcode == .intSRem, bounds.hi > mask(x) >> 1 { return nil }
        guard k < n else { return (false, "remainder range") }
        var leaves: [NValueID] = []
        guard exactLeaves(x, &leaves) else { return nil }
        var total: UInt64 = 1
        for _ in leaves { total *= n; guard total <= 1 << 16 else { return nil } }
        var allEqual = true, allDiffer = true
        var env: [NValueID: UInt64] = [:]
        for code in 0..<total {
            var rest = code
            for l in leaves { env[l] = rest % n; rest /= n }
            if evalMod(x, env, n) == k { allDiffer = false } else { allEqual = false }
            if !allEqual && !allDiffer { return nil }
        }
        let why = "modular arithmetic (mod \(n), no overflow)"
        return allEqual ? (true, why) : (false, why)
    }

    // MARK: Prover

    /// The condition as a term for `NPredicateSolver` (nil when too large or unsupported).
    func term(_ v: NValueID, _ leaves: inout [NValueID], _ nodes: inout Int, depth: Int = 0) -> NPredicateTerm? {
        nodes += 1
        guard nodes <= 96 else { return nil }
        let s = size(v)
        if let c = constant(v) { return .constant(c, size: s) }
        func leaf() -> NPredicateTerm {
            if let i = leaves.firstIndex(of: v) { return .symbol(i, size: s) }
            leaves.append(v)
            return .symbol(leaves.count - 1, size: s)
        }
        guard depth < 16, s >= 1, s <= 8, let op = defOp(v), NPredicateSolver.supported(op.opcode),
              op.inputs.allSatisfy({ size($0) >= 1 && size($0) <= 8 }) else { return leaf() }
        if op.opcode == .copy { return term(op.inputs[0], &leaves, &nodes, depth: depth + 1) }
        var kids: [NPredicateTerm] = []
        for x in op.inputs {
            guard let t = term(x, &leaves, &nodes, depth: depth + 1) else { return nil }
            kids.append(t)
        }
        return .op(op.opcode, kids, size: s)
    }

    /// Asks the installed prover about a condition the other analyses left open.
    func prove(_ c: NValueID) -> (Bool, String)? {
        guard let prover = NPredicateSolver.current else { return nil }
        var leaves: [NValueID] = []
        var nodes = 0
        // Bounded: at most about two 64-bit multiplications (or one 32-bit division) per query.
        guard let t = term(c, &leaves, &nodes), !leaves.isEmpty, t.opCount >= 3, t.blastCost <= 16 else { return nil }
        return prover(t).map { ($0, "bit-vector solver") }
    }
}

/// Folds conditional branches whose condition is constant (see the file comment).
public struct OpaquePredicatePass: NativePass {
    public let name = "opaque-predicates"
    public init() {}

    public func run(_ f: inout NFunction) {
        f.markDeobfuscationPass("opaque_predicates")
        guard f.isSSA else { return }
        let at = f.blockIndex()
        var analysis = NBitAnalysis(f)
        var folded = 0
        for b in f.blocks.indices {
            guard let last = f.lastLiveOp(NBlockID(b)) else { continue }
            let op = f.ops[Int(last)]
            guard op.opcode == .cbranch, op.inputs.count == 2, let taken = f.branchTarget(last, at),
                  Int(last) >= analysis.pinned.count || !analysis.pinned[Int(last)] else { continue }
            let ft = f.blocks[b].fallthroughBlock
            guard ft >= 0, let (value, why) = analysis.condition(op.inputs[1]) ?? analysis.prove(op.inputs[1]) else { continue }
            let text = NDeobfuscationText.expression(f, op.inputs[1])
            let removed = value ? ft : taken
            if value {
                f.ops[Int(last)].opcode = .branch
                f.ops[Int(last)].inputs = [op.inputs[0]]
                f.blocks[b].fallthroughBlock = -1
                if ft != taken { f.removeEdge(NBlockID(b), ft) }
            } else {
                f.ops[Int(last)].dead = true
                if ft != taken { f.removeEdge(NBlockID(b), taken) }
            }
            folded += 1
            f.noteDeobfuscationEdge("opaque_predicates", .neverTaken, from: op.address, to: f.blocks[Int(removed)].start)
            f.noteDeobfuscation("opaque_predicates", op.address,
                                "\(text) is always \(value) (\(why)); edge to \(f.blocks[Int(removed)].start.hex) removed")
        }
        guard folded > 0 else { return }
        f.deobfuscation!.opaquePredicatesRemoved += folded
        f.deobfuscation!.blocksRemoved += f.removeUnreachableBlocks()
    }
}

extension NDeobfuscationText {
    /// A condition or expression as short C-like text (depth-limited).
    static func expression(_ f: NFunction, _ v: NValueID, depth: Int = 0) -> String {
        let x = f[v]
        guard depth < 6, x.kind != .constant, x.def >= 0, x.version >= 0, case let op = f.ops[Int(x.def)],
              !op.dead, op.output == v else { return name(f, v) }
        func e(_ i: Int) -> String {
            let s = expression(f, op.inputs[i], depth: depth + 1)
            return s.contains(" ") ? "(" + s + ")" : s
        }
        let binary: [PcodeOpcode: String] = [
            .intAdd: "+", .intSub: "-", .intMult: "*", .intAnd: "&", .intOr: "|", .intXor: "^",
            .intLeft: "<<", .intRight: ">>", .intSRight: ">>", .intEqual: "==", .intNotEqual: "!=",
            .intLess: "<", .intLessEqual: "<=", .intSLess: "<", .intSLessEqual: "<=",
            .boolAnd: "&&", .boolOr: "||", .boolXor: "^", .intRem: "%", .intSRem: "%", .intDiv: "/", .intSDiv: "/",
        ]
        if let sym = binary[op.opcode], op.inputs.count == 2 { return e(0) + " " + sym + " " + e(1) }
        switch op.opcode {
        case .copy, .intZext, .intSext: return expression(f, op.inputs[0], depth: depth + 1)
        case .boolNegate: return "!" + e(0)
        case .intNegate: return "~" + e(0)
        case .int2Comp: return "-" + e(0)
        default: return name(f, v)
        }
    }
}
