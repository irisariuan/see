public import SeeCore
public import SeeSleigh

// Simplification over SSA, in one dominator-tree sweep plus a dead-code worklist:
//   • constant propagation and folding, algebraic identities (x+0, x-x, x&mask, (x+c1)+c2, …)
//   • flag idioms: AArch64 NZCV / x86 SF ZF CF OF from a compare become `a < b`, `a == b`, …
//     (conditions are tracked as {LT, EQ, GT} sets over an operand pair, so b.gt = !Z && N==V
//     collapses to GT, b.ls = !C || Z to unsigned LT|EQ, and so on)
//   • dead code: unused pure defs (flags, return-address writes, epilogue restores) go
// A rewrite reads an SSA value at a new point only when that value is still in its register
// there (the sweep tracks the current version of every storage group), so coalescing back to
// one name per register rarely needs a copy.

public struct SimplifyPass: NativePass {
    public let name = "simplify"
    public init() {}

    public func run(_ f: inout NFunction) {
        guard f.isSSA else { return }
        var s = NSimplifier(f: NFunction(address: f.address, name: "", arch: f.arch))
        swap(&s.f, &f)
        s.run()
        swap(&s.f, &f)
    }
}

/// A condition as a set of outcomes of comparing `a` with `b`.
struct NCond {
    static let lt: UInt8 = 1, eq: UInt8 = 2, gt: UInt8 = 4
    enum Kind: UInt8 { case none, sub, ng, ov, cond }
    var kind: Kind = .none
    /// Outcomes (cond only).
    var set: UInt8 = 0
    /// 0 = sign-agnostic (only EQ / LT|GT), 1 = signed, 2 = unsigned.
    var domain: UInt8 = 0
    var a: NValueID = -1
    var b: NValueID = -1
    /// `a - b` when known (eq / ne only).
    var res: NValueID = -1

    static func cond(_ set: UInt8, _ domain: UInt8, _ a: NValueID, _ b: NValueID, res: NValueID = -1) -> NCond {
        var c = NCond(kind: .cond, set: set, domain: domain, a: a, b: b, res: res)
        c.normalize()
        return c
    }

    mutating func normalize() {
        if set == NCond.eq || set == NCond.lt | NCond.gt || set == 0 || set == 7 { domain = 0 }
        if set != NCond.eq && set != NCond.lt | NCond.gt { res = -1 }
    }

    var negated: NCond {
        var c = self
        c.set = ~set & 7
        c.normalize()
        c.res = (c.set == NCond.eq || c.set == NCond.lt | NCond.gt) ? res : -1
        return c
    }

    var swapped: NCond {
        var c = self
        c.a = b
        c.b = a
        c.set = (set & NCond.eq) | (set & NCond.lt != 0 ? NCond.gt : 0) | (set & NCond.gt != 0 ? NCond.lt : 0)
        c.res = -1
        return c
    }

    /// Combines two conditions over the same operand pair (AND = intersection, OR = union).
    static func combine(_ p: NCond, _ q: NCond, and: Bool) -> NCond? {
        guard p.kind == .cond, q.kind == .cond else { return nil }
        var q = q
        if q.a != p.a || q.b != p.b {
            guard q.a == p.b, q.b == p.a else { return nil }
            q = q.swapped
        }
        if p.domain != 0, q.domain != 0, p.domain != q.domain { return nil }
        let set = and ? p.set & q.set : p.set | q.set
        let domain = max(p.domain, q.domain)
        var c = NCond(kind: .cond, set: set, domain: domain, a: p.a, b: p.b, res: p.res >= 0 ? p.res : q.res)
        c.normalize()
        if (set == NCond.lt || set == NCond.gt || set == NCond.lt | NCond.eq || set == NCond.gt | NCond.eq), c.domain == 0 { return nil }
        return c
    }

    /// The comparison op computing this condition: (opcode, swap operands). nil for constant sets.
    var comparison: (PcodeOpcode, Bool)? {
        let signed = domain == 1
        switch set {
        case NCond.eq: return (.intEqual, false)
        case NCond.lt | NCond.gt: return (.intNotEqual, false)
        case NCond.lt: return (signed ? .intSLess : .intLess, false)
        case NCond.lt | NCond.eq: return (signed ? .intSLessEqual : .intLessEqual, false)
        case NCond.gt: return (signed ? .intSLess : .intLess, true)
        case NCond.gt | NCond.eq: return (signed ? .intSLessEqual : .intLessEqual, true)
        default: return nil
        }
    }
}

/// Constant evaluation of p-code on ≤ 8-byte values.
enum NConst {
    @inline(__always) static func sext(_ v: UInt64, _ size: Int32) -> Int64 {
        guard size < 8 else { return Int64(bitPattern: v) }
        let bits = UInt64(size) * 8
        let s = 64 - bits
        return Int64(bitPattern: v << s) >> Int64(s)
    }

    static func eval(_ op: PcodeOpcode, _ x: [UInt64], _ inSize: [Int32], _ outSize: Int32) -> UInt64? {
        guard outSize <= 8, inSize.allSatisfy({ $0 <= 8 }) else { return nil }
        let m = nMask(outSize)
        let a = x.first ?? 0
        let b = x.count > 1 ? x[1] : 0
        let im = nMask(inSize.first ?? 8)
        let bits = UInt64(max(inSize.first ?? 8, 1)) * 8
        func bool(_ c: Bool) -> UInt64 { c ? 1 : 0 }
        switch op {
        case .copy: return a & m
        case .intAdd: return (a &+ b) & m
        case .intSub: return (a &- b) & m
        case .intMult: return (a &* b) & m
        case .intAnd: return a & b & m
        case .intOr: return (a | b) & m
        case .intXor: return (a ^ b) & m
        case .intNegate: return ~a & m
        case .int2Comp: return (0 &- a) & m
        case .intZext: return a & im
        case .intSext: return UInt64(bitPattern: sext(a, inSize[0])) & m
        case .intLeft: return b >= bits ? 0 : (a << b) & m
        case .intRight: return b >= bits ? 0 : ((a & im) >> b) & m
        case .intSRight:
            let s = sext(a, inSize[0])
            return UInt64(bitPattern: s >> Int64(min(b, 63))) & m
        case .intDiv: return b & im == 0 ? nil : ((a & im) / (b & im)) & m
        case .intRem: return b & im == 0 ? nil : ((a & im) % (b & im)) & m
        case .intSDiv, .intSRem:
            let sa = sext(a, inSize[0]), sb = sext(b, inSize[1])
            guard sb != 0, !(sb == -1 && sa == .min) else { return nil }
            return UInt64(bitPattern: op == .intSDiv ? sa / sb : sa % sb) & m
        case .intEqual: return bool(a & im == b & im)
        case .intNotEqual: return bool(a & im != b & im)
        case .intLess: return bool(a & im < b & im)
        case .intLessEqual: return bool(a & im <= b & im)
        case .intSLess: return bool(sext(a, inSize[0]) < sext(b, inSize[1]))
        case .intSLessEqual: return bool(sext(a, inSize[0]) <= sext(b, inSize[1]))
        case .intCarry: return bool((a &+ b) & im < a & im)
        case .intSCarry:
            let r = (a &+ b) & im
            return bool(((a ^ r) & (b ^ r)) >> (bits - 1) & 1 == 1)
        case .intSBorrow:
            let r = (a &- b) & im
            return bool(((a ^ b) & (a ^ r)) >> (bits - 1) & 1 == 1)
        case .boolNegate: return a & 1 ^ 1
        case .boolAnd: return a & b & 1
        case .boolOr: return (a | b) & 1
        case .boolXor: return (a ^ b) & 1
        case .subpiece: return b >= 8 ? 0 : (a >> (b * 8)) & m
        case .piece:
            guard inSize.count == 2 else { return nil }
            return ((a << (UInt64(inSize[1]) * 8)) | (b & nMask(inSize[1]))) & m
        case .popcount: return UInt64((a & im).nonzeroBitCount)
        case .select: return x.count == 3 ? (a & 1 != 0 ? x[1] : x[2]) & m : nil
        default: return nil
        }
    }
}

struct NSimplifier {
    var f: NFunction
    var st: NStorage!
    var pinned: [Bool] = []
    var global: [Bool] = []
    var uses: [Int32] = []
    var repl: [NValueID] = []
    var desc: [NCond] = []
    /// Temp → the register it was last copied into (`x0 = COPY t`).
    var regCopy: [NValueID] = []
    var stacks: [[NValueID]] = []

    init(f: NFunction) { self.f = f }

    mutating func grow() {
        let n = f.values.count
        guard uses.count < n else { return }
        let k = n - uses.count
        uses.append(contentsOf: repeatElement(0, count: k))
        repl.append(contentsOf: repeatElement(-1, count: k))
        desc.append(contentsOf: repeatElement(NCond(), count: k))
        regCopy.append(contentsOf: repeatElement(-1, count: k))
    }

    mutating func run() {
        st = NStorage(f)
        pinned = f.pinnedOps()
        global = Array(repeating: false, count: st.count)
        stacks = Array(repeating: [], count: st.count)
        grow()
        for b in f.blocks.indices {
            for id in f.blocks[b].ops {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                for (i, v) in op.inputs.enumerated() where v >= 0 {
                    if op.opcode == .return && i == 0 { continue }
                    uses[Int(v)] += 1
                    let g = st.renamable(v)
                    if g >= 0 {
                        let d = f.values[Int(v)].def
                        if d < 0 || f.ops[Int(d)].block != Int32(b) { global[Int(g)] = true }
                    }
                }
            }
        }
        if f.arch.isX86 { keepComparedOperands() }
        let dom = NDominators(f)
        var log: [Int32] = []
        var marks: [Int] = []
        for e in dom.walk {
            if e < 0 {
                let m = marks.removeLast()
                while log.count > m { stacks[Int(log.removeLast())].removeLast() }
                continue
            }
            let b = Int(e)
            marks.append(log.count)
            var out: [NOpID] = []
            let ids = f.blocks[b].ops
            out.reserveCapacity(ids.count + 2)
            for id in ids {
                if !f.ops[Int(id)].dead { visit(id, b, &out) }
                out.append(id)
                let o = f.ops[Int(id)].output
                if o >= 0, case let g = st.renamable(o), g >= 0 { stacks[Int(g)].append(o); log.append(g) }
            }
            f.blocks[b].ops = out
        }
        deadCode()
        for _ in 0..<4 where removeDeadWideTemps() { deadCode() }
        f.syncCallInputs()
    }

    /// x86 reuses one compare's flags in later blocks (`cmp; jg A; jge B`). Treat the compared
    /// operands (often a temp loaded from memory) as live across blocks, so the later branch
    /// can read them and print `a < b` rather than `SBORROW(a, b) != (a - b < 0)`.
    mutating func keepComparedOperands() {
        func mark(_ v: NValueID) {
            let g = st.renamable(v)
            if g >= 0 { global[Int(g)] = true }
        }
        for b in f.blocks.indices {
            for id in f.blocks[b].ops where !f.ops[Int(id)].dead {
                for v in f.ops[Int(id)].inputs where v >= 0 {
                    let val = f.values[Int(v)]
                    guard val.kind == .register, val.loc.size == 1, val.def >= 0 else { continue }
                    let flag = f.ops[Int(val.def)]
                    guard flag.block != Int32(b), !flag.dead, flag.opcode != .multiequal, flag.opcode != .indirect else { continue }
                    for x in flag.inputs where x >= 0 && f.values[Int(x)].kind != .constant {
                        mark(x)
                        // Through the compare's `a - b` / `a & b`.
                        let d = f.values[Int(x)].def
                        if d >= 0, f.values[Int(x)].kind == .temp, case let o = f.ops[Int(d)],
                           o.address == flag.address, o.opcode == .intSub || o.opcode == .intAnd {
                            for y in o.inputs where y >= 0 && f.values[Int(y)].kind != .constant { mark(y) }
                        }
                    }
                }
            }
        }
    }

    // MARK: Values

    @inline(__always) func constant(_ v: NValueID) -> UInt64? {
        let x = f.values[Int(v)]
        return x.kind == .constant ? x.loc.offset : nil
    }

    @inline(__always) func size(_ v: NValueID) -> Int32 { f.values[Int(v)].loc.size }

    @inline(__always) func defOp(_ v: NValueID) -> NOp? {
        let d = f.values[Int(v)].def
        guard d >= 0, f.values[Int(v)].version >= 0 else { return nil }
        let op = f.ops[Int(d)]
        return op.dead || op.output != v ? nil : op
    }

    /// Whether `v` can be read at the current point of the sweep in block `b` and still mean
    /// the same thing once versions share one name.
    func current(_ v: NValueID, _ b: Int) -> Bool {
        let x = f.values[Int(v)]
        if x.kind == .constant { return true }
        // Values bound to a variable (parameters) are not storage: always readable.
        if (x.kind == .register || x.kind == .temp), st.group(v) < 0 { return true }
        let g = st.renamable(v)
        guard g >= 0, x.version >= 0 else { return false }
        if let t = stacks[Int(g)].last {
            guard t == v else { return false }
        } else if x.def >= 0 { return false }
        if x.def < 0 || global[Int(g)] { return true }
        return f.ops[Int(x.def)].block == Int32(b)
    }

    mutating func makeConstant(_ c: UInt64, size: Int32) -> NValueID {
        let v = f.constant(c & nMask(size), size: size)
        grow()
        return v
    }

    mutating func setInput(_ id: NOpID, _ i: Int, _ v: NValueID) {
        let old = f.ops[Int(id)].inputs[i]
        if old == v { return }
        if old >= 0 { uses[Int(old)] -= 1 }
        uses[Int(v)] += 1
        f.ops[Int(id)].inputs[i] = v
    }

    mutating func setOp(_ id: NOpID, _ opcode: PcodeOpcode, _ inputs: [NValueID]) {
        for v in inputs { uses[Int(v)] += 1 }
        for v in f.ops[Int(id)].inputs where v >= 0 { uses[Int(v)] -= 1 }
        f.ops[Int(id)].opcode = opcode
        f.ops[Int(id)].inputs = inputs
    }

    // MARK: Sweep

    mutating func mapInput(_ id: NOpID, _ i: Int) {
        let v = f.ops[Int(id)].inputs[i]
        guard v >= 0, Int(v) < repl.count else { return }
        let r = repl[Int(v)]
        if r >= 0 { setInput(id, i, r) }
    }

    mutating func visit(_ id: NOpID, _ b: Int, _ out: inout [NOpID]) {
        let opcode = f.ops[Int(id)].opcode
        switch opcode {
        case .multiequal:
            // Same constant on every edge → the constant.
            let op = f.ops[Int(id)]
            guard let first = op.inputs.first, first >= 0, let c = constant(first),
                  op.inputs.allSatisfy({ $0 >= 0 && constant($0) == c }) else { return }
            repl[Int(op.output)] = first
            return
        case .call, .callind:
            for i in f.ops[Int(id)].inputs.indices where f.printsInput(id, i) { mapInput(id, i) }
            if f.arch.isX86 { dropReturnAddressPush(id, out) }
            return
        case .return:
            if f.returns[id] != nil, f.ops[Int(id)].inputs.count == 2 { mapInput(id, 1) }
            return
        case .indirect, .branch:
            return
        case .cbranch:
            mapInput(id, 1)
            conditionInput(id, 1, b, &out)
            return
        case .select:
            for i in f.ops[Int(id)].inputs.indices { mapInput(id, i) }
            conditionInput(id, 0, b, &out)
            simplifySelect(id, b, &out)
        case .intZext where f.values[Int(f.ops[Int(id)].inputs[0])].loc.size == 1:
            // cset: (uint64_t)(a == b) rather than the flag.
            mapInput(id, 0)
            conditionInput(id, 0, b, &out)
        case .intDiv, .intRem, .intSDiv, .intSRem:
            for i in f.ops[Int(id)].inputs.indices { mapInput(id, i) }
            narrowDivision(id, b, &out)
        default:
            for i in f.ops[Int(id)].inputs.indices { mapInput(id, i) }
        }
        guard f.ops[Int(id)].output >= 0 else { return }
        describe(id, b)
        for _ in 0..<4 where simplify(id, b) {}
        if opcode == .select, case let o = f.ops[Int(id)].opcode, o == .boolAnd || o == .boolOr,
           desc[Int(f.ops[Int(id)].output)].kind != .cond {
            // c && x from a flattened ccmp: print both sides as comparisons.
            conditionInput(id, 0, b, &out)
            conditionInput(id, 1, b, &out)
        }
        let op = f.ops[Int(id)]
        // Ops of instructions with internal branches run conditionally: rewrite them in place
        // only, never forward their results.
        if isPinned(id) { desc[Int(op.output)] = NCond(); return }
        // Only SSA values: a stack slot or wide temp keeps one value id for every write to it.
        if op.opcode == .copy, constant(op.inputs[0]) != nil, f.values[Int(op.output)].version >= 0 {
            repl[Int(op.output)] = op.inputs[0]
        }
    }

    @inline(__always) func isPinned(_ id: NOpID) -> Bool { id >= 0 && Int(id) < pinned.count && pinned[Int(id)] }

    /// x86 `call` pushes its return address; the callee pops it. Drop the push so the stack
    /// pointer after the call is the one before it (as the real machine has it).
    mutating func dropReturnAddressPush(_ id: NOpID, _ out: [NOpID]) {
        let addr = f.ops[Int(id)].address
        var k = out.count - 1
        while k >= 0, f.ops[Int(out[k])].address == addr {
            let st = f.ops[Int(out[k])]
            if st.opcode == .store, !st.dead, st.inputs.count == 3, constant(st.inputs[2]) != nil,
               let sub = defOp(st.inputs[1]), sub.opcode == .intSub || sub.opcode == .intAdd, sub.address == addr,
               self.st.renamable(sub.inputs[0]) >= 0, self.st.renamable(sub.inputs[0]) == self.st.renamable(st.inputs[1]) {
                f.ops[Int(out[k])].dead = true
                for v in st.inputs where v >= 0 { uses[Int(v)] -= 1 }
                setOp(f.values[Int(st.inputs[1])].def, .copy, [sub.inputs[0]])
                return
            }
            k -= 1
        }
    }

    // MARK: Conditions

    mutating func describe(_ id: NOpID, _ b: Int) {
        let op = f.ops[Int(id)]
        let out = Int(op.output)
        let ins = op.inputs
        func flagPair(_ x: NValueID, _ y: NValueID) -> (NValueID, NValueID)? {
            let p = desc[Int(x)], q = desc[Int(y)]
            if p.kind == .ng, q.kind == .ov, p.a == q.a, p.b == q.b { return (p.a, p.b) }
            if p.kind == .ov, q.kind == .ng, p.a == q.a, p.b == q.b { return (p.a, p.b) }
            return nil
        }
        var d = NCond()
        switch op.opcode {
        case .copy:
            d = desc[Int(ins[0])]
            if st.renamable(ins[0]) >= 0, f.values[Int(ins[0])].kind == .temp, f.values[out].kind == .register {
                regCopy[Int(ins[0])] = op.output
            }
        case .intSub:
            d = NCond(kind: .sub, a: ins[0], b: ins[1], res: op.output)
        case .intSBorrow:
            d = NCond(kind: .ov, a: ins[0], b: ins[1])
        case .intSLess:
            let s = desc[Int(ins[0])]
            if constant(ins[1]) == 0, s.kind == .sub { d = NCond(kind: .ng, a: s.a, b: s.b) }
            else { d = .cond(NCond.lt, 1, ins[0], ins[1]) }
        case .intSLessEqual: d = .cond(NCond.lt | NCond.eq, 1, ins[0], ins[1])
        case .intLess: d = .cond(NCond.lt, 2, ins[0], ins[1])
        case .intLessEqual: d = .cond(NCond.lt | NCond.eq, 2, ins[0], ins[1])
        case .intEqual, .intNotEqual:
            let ne = op.opcode == .intNotEqual
            var x = ins[0], y = ins[1]
            if constant(x) != nil, constant(y) == nil { swap(&x, &y) }
            let s = desc[Int(x)]
            if constant(y) == 0, s.kind == .sub {
                d = .cond(ne ? NCond.lt | NCond.gt : NCond.eq, 0, s.a, s.b, res: x)
            } else if let (a, bb) = flagPair(x, y) {
                d = .cond(ne ? NCond.lt : NCond.gt | NCond.eq, 1, a, bb)
            } else if s.kind == .cond, let c = constant(y), c <= 1 {
                d = (c == 1) != ne ? s : s.negated
            } else {
                d = .cond(ne ? NCond.lt | NCond.gt : NCond.eq, 0, x, y, res: constant(y) == 0 ? x : -1)
                if constant(y) == 0 { d.a = x; d.b = y }
            }
        case .boolXor:
            if let (a, bb) = flagPair(ins[0], ins[1]) { d = .cond(NCond.lt, 1, a, bb) }
        case .boolNegate:
            if desc[Int(ins[0])].kind == .cond { d = desc[Int(ins[0])].negated }
        case .boolAnd, .boolOr:
            if let c = NCond.combine(desc[Int(ins[0])], desc[Int(ins[1])], and: op.opcode == .boolAnd) { d = c }
        default: break
        }
        desc[out] = d
        // Combinators (flag tests, negations, and/or of compares) become one comparison here
        // when the compared values are still live in their registers.
        guard d.kind == .cond else { return }
        let combinator: Bool = switch op.opcode {
        case .boolNegate, .boolAnd, .boolOr, .boolXor: true
        case .intEqual, .intNotEqual:
            desc[Int(ins[0])].kind != .sub && (desc[Int(ins[0])].kind != .none || desc[Int(ins[1])].kind != .none)
        default: false
        }
        if combinator { _ = rewriteAsComparison(id, d, b) }
    }

    /// Rewrites op `id` to compute condition `d` directly; false if its operands are not current.
    mutating func rewriteAsComparison(_ id: NOpID, _ d: NCond, _ b: Int) -> Bool {
        if d.set == 0 || d.set == 7 {
            setOp(id, .copy, [makeConstant(d.set == 7 ? 1 : 0, size: size(f.ops[Int(id)].output))])
            return true
        }
        guard let (opc, swapped) = d.comparison, d.a >= 0, d.b >= 0, current(d.a, b), current(d.b, b) else { return false }
        var x = d.a, y = d.b
        if opc == .intEqual || opc == .intNotEqual { offsetEquality(&x, &y, b) }
        setOp(id, opc, swapped ? [y, x] : [x, y])
        return true
    }

    /// `(y + c) == k` → `y == k - c` (exact for ==/!=) when `y` is current.
    mutating func offsetEquality(_ x: inout NValueID, _ y: inout NValueID, _ b: Int) {
        if constant(x) != nil, constant(y) == nil { swap(&x, &y) }
        guard let k = constant(y), let d = defOp(x), d.opcode == .intAdd || d.opcode == .intSub, d.inputs.count == 2,
              let c = constant(d.inputs[1]), current(d.inputs[0], b) else { return }
        let s = size(x)
        x = d.inputs[0]
        y = makeConstant(d.opcode == .intAdd ? k &- c : k &+ c, size: s)
    }

    /// `if (flags…)` → `if (a < b)`: builds the comparison right before the op (a branch, a
    /// select) from values that are current there (the compared operands, or the compare's
    /// result register for ==/!=), and makes it input `i`.
    mutating func conditionInput(_ id: NOpID, _ i: Int, _ b: Int, _ out: inout [NOpID]) {
        let c = f.ops[Int(id)].inputs[i]
        guard c >= 0 else { return }
        let d = desc[Int(c)]
        guard d.kind == .cond else { return }
        if d.set == 0 || d.set == 7 {
            setInput(id, i, makeConstant(d.set == 7 ? 1 : 0, size: size(c)))
            return
        }
        guard let (opc, swapped) = d.comparison else { return }
        var x = d.a, y = d.b
        if !(x >= 0 && y >= 0 && current(x, b) && current(y, b)) {
            guard d.res >= 0 else { return }
            var r = d.res
            if !current(r, b) {
                r = regCopy[Int(r)]
                guard r >= 0, current(r, b) else { return }
            }
            x = r
            y = makeConstant(0, size: size(r))
        }
        if opc == .intEqual || opc == .intNotEqual { offsetEquality(&x, &y, b) }
        let ins = swapped ? [y, x] : [x, y]
        if let def = defOp(c), def.opcode == opc, def.inputs == ins { return }
        let nid = f.detachedOp(NOp(opcode: opc, inputs: [], address: f.ops[Int(id)].address, block: Int32(b)))
        let v = f.freshTemp(size: 1, def: nid)
        grow()
        f.ops[Int(nid)].output = v
        setOp(nid, opc, ins)
        desc[Int(v)] = d
        out.append(nid)
        setInput(id, i, v)
    }

    /// A new boolean op computing `opc(ins)` placed before the op being visited.
    mutating func insertBool(_ opc: PcodeOpcode, _ ins: [NValueID], at id: NOpID, _ b: Int, _ out: inout [NOpID]) -> NValueID {
        let nid = f.detachedOp(NOp(opcode: opc, inputs: [], address: f.ops[Int(id)].address, block: Int32(b)))
        let v = f.freshTemp(size: 1, def: nid)
        grow()
        f.ops[Int(nid)].output = v
        setOp(nid, opc, ins)
        out.append(nid)
        return v
    }

    /// `!c` for a boolean `c`: its operand when `c` is a negation, the inverse comparison, or a
    /// new negation.
    mutating func negation(_ c: NValueID, at id: NOpID, _ b: Int, _ out: inout [NOpID]) -> NValueID {
        if let d = defOp(c) {
            if d.opcode == .boolNegate, current(d.inputs[0], b) { return d.inputs[0] }
            if let inv = Self.inverse(d.opcode), d.inputs.count == 2, current(d.inputs[0], b), current(d.inputs[1], b) {
                let v = insertBool(inv.0, inv.1 ? [d.inputs[1], d.inputs[0]] : d.inputs, at: id, b, &out)
                desc[Int(v)] = desc[Int(c)].kind == .cond ? desc[Int(c)].negated : NCond()
                return v
            }
        }
        let v = insertBool(.boolNegate, [c], at: id, b, &out)
        desc[Int(v)] = desc[Int(c)].kind == .cond ? desc[Int(c)].negated : NCond()
        return v
    }

    /// Same value: one id, or the same pure op over the same inputs (two copies of one condition).
    func same(_ a: NValueID, _ c: NValueID) -> Bool {
        if a == c { return true }
        guard let x = defOp(a), let y = defOp(c), x.opcode == y.opcode, x.inputs == y.inputs,
              Self.removable(x.opcode), x.opcode != .load else { return false }
        return true
    }

    func isBool(_ v: NValueID) -> Bool {
        if let c = constant(v) { return c <= 1 }
        if desc[Int(v)].kind != .none { return true }
        guard let d = defOp(v) else { return false }
        return Self.isBoolean(d.opcode) || (d.opcode == .select && size(v) == 1 && isBool(d.inputs[1]) && isBool(d.inputs[2]))
    }

    /// `c ? a : b` identities: constant or negated condition, equal arms, and boolean selects
    /// (a flattened ccmp's flags) as `&&` / `||`.
    mutating func simplifySelect(_ id: NOpID, _ b: Int, _ out: inout [NOpID]) {
        for _ in 0..<4 {
            let op = f.ops[Int(id)]
            guard op.opcode == .select, op.inputs.count == 3 else { return }
            // Read through copies (the flattening copies flags through temps).
            for i in 0...2 {
                let v = f.ops[Int(id)].inputs[i]
                if let d = defOp(v), d.opcode == .copy, d.inputs[0] >= 0, current(d.inputs[0], b) { setInput(id, i, d.inputs[0]) }
            }
            let c = f.ops[Int(id)].inputs[0], x = f.ops[Int(id)].inputs[1], y = f.ops[Int(id)].inputs[2]
            if let k = constant(c) { setOp(id, .copy, [k & 1 != 0 ? x : y]); return }
            if x == y { setOp(id, .copy, [x]); return }
            if let d = defOp(c), d.opcode == .boolNegate, current(d.inputs[0], b) {
                setOp(id, .select, [d.inputs[0], y, x])
                continue
            }
            // c ? (c ? x : _) : (c ? _ : y) → c ? x : y (flags merged twice by one ccmp).
            if let d = defOp(x), d.opcode == .select, same(d.inputs[0], c), current(d.inputs[1], b) {
                setOp(id, .select, [c, d.inputs[1], y])
                continue
            }
            if let d = defOp(y), d.opcode == .select, same(d.inputs[0], c), current(d.inputs[2], b) {
                setOp(id, .select, [c, x, d.inputs[2]])
                continue
            }
            guard size(op.output) == 1, isBool(x), isBool(y) else { return }
            conditionInput(id, 1, b, &out)
            conditionInput(id, 2, b, &out)
            let x2 = f.ops[Int(id)].inputs[1], y2 = f.ops[Int(id)].inputs[2]
            let kx = constant(x2), ky = constant(y2)
            switch (kx, ky) {
            case (1, 0): setOp(id, .copy, [c])
            case (0, 1): setOp(id, .boolNegate, [c])
            case (_, 0): setOp(id, .boolAnd, [c, x2])
            case (1, _): setOp(id, .boolOr, [c, y2])
            case (0, _): setOp(id, .boolAnd, [negation(c, at: id, b, &out), y2])
            case (_, 1): setOp(id, .boolOr, [negation(c, at: id, b, &out), x2])
            default: return
            }
            return
        }
    }

    /// x86 `div`/`idiv` divide rdx:rax; with rdx zero (or rax's sign) both operands are
    /// extensions of 64-bit values: `zext(a) / zext(b)` → `zext(a / b)` at the narrow width.
    mutating func narrowDivision(_ id: NOpID, _ b: Int, _ out: inout [NOpID]) {
        let op = f.ops[Int(id)]
        guard f.arch.isX86, op.output >= 0, op.inputs.count == 2, size(op.output) == 8 || size(op.output) == 16 else { return }
        let half = size(op.output) / 2
        let signed = op.opcode == .intSDiv || op.opcode == .intSRem
        let ext: PcodeOpcode = signed ? .intSext : .intZext
        // Wide temps stay out of SSA: their def is the last op of this instruction writing them.
        let outSoFar = out
        func def(_ v: NValueID, at addr: Address? = nil) -> NOp? {
            if let d = defOp(v) { return d }
            guard f.values[Int(v)].kind == .temp else { return nil }
            let a = addr ?? op.address
            var seen = false
            for k in outSoFar.indices.reversed() {
                let o = f.ops[Int(outSoFar[k])]
                if o.address != a { if seen { return nil }; continue }
                seen = true
                if o.output == v { return o.dead ? nil : o }
            }
            return nil
        }
        /// `x`, read by `user`, can be read by the division: SSA-current, or a stack/memory
        /// variable read earlier in this same instruction (nothing writes it in between).
        func readable(_ x: NValueID, _ user: NOp) -> Bool {
            if current(x, b) { return true }
            let k = f.values[Int(x)].kind
            return user.address == op.address && (k == .stack || k == .memory)
        }
        func narrow(_ v: NValueID, _ depth: Int = 0) -> NValueID? {
            guard depth < 6 else { return nil }
            if let c = constant(v) {
                // Fits the narrow width (as a signed value for idiv).
                let m = nMask(half)
                let fits = signed ? (NConst.sext(c & m, half) == Int64(bitPattern: c) || size(v) <= half) : c & ~m == 0
                return fits ? makeConstant(c, size: half) : nil
            }
            guard let d = def(v) else { return nil }
            if d.opcode == .copy { return narrow(d.inputs[0], depth + 1) }
            if d.opcode == ext, size(d.inputs[0]) == half, readable(d.inputs[0], d) { return d.inputs[0] }
            guard d.opcode == .intOr, d.inputs.count == 2 else { return nil }
            for (hi, lo) in [(d.inputs[0], d.inputs[1]), (d.inputs[1], d.inputs[0])] {
                guard let l = def(lo), l.opcode == .intZext || l.opcode == .copy else { continue }
                if !signed {
                    // (0 << 64) | zext(x): the high half is zero.
                    if let h = def(hi), h.opcode == .intLeft, isZero(h.inputs[0], depth + 1), let n = narrow(lo, depth + 1) { return n }
                    if isZero(hi, depth + 1), let n = narrow(lo, depth + 1) { return n }
                } else if l.opcode == .intZext, size(l.inputs[0]) == half, readable(l.inputs[0], l),
                          let h = def(hi), h.opcode == .intLeft, constant(h.inputs[1]) == UInt64(half) * 8,
                          signOf(h.inputs[0], l.inputs[0], depth + 1) {
                    // (zext(x s>> 63) << 64) | zext(x): cqo/cdq's sign extension of x.
                    return l.inputs[0]
                }
            }
            return nil
        }
        /// `v` is `x`'s sign fill (`x s>> (bits - 1)`), through extensions and copies.
        func signOf(_ v: NValueID, _ x: NValueID, _ depth: Int) -> Bool {
            guard depth < 8, let d = def(v) else { return false }
            switch d.opcode {
            case .copy, .intZext: return signOf(d.inputs[0], x, depth + 1)
            case .intSRight: return constant(d.inputs[1]) == UInt64(half) * 8 - 1 && same(d.inputs[0], x)
            case .subpiece:
                // cqo: rdx = SUBPIECE(sext(rax), 8).
                guard constant(d.inputs[1]) == UInt64(half), let e = def(d.inputs[0], at: d.address), e.opcode == .intSext else { return false }
                return same(e.inputs[0], x)
            default: return false
            }
        }
        func isZero(_ v: NValueID, _ depth: Int) -> Bool {
            if let c = constant(v) { return c == 0 }
            guard depth < 6, let d = def(v) else { return false }
            if d.opcode == .copy || d.opcode == .intZext { return isZero(d.inputs[0], depth + 1) }
            if d.opcode == .intLeft { return isZero(d.inputs[0], depth + 1) }
            return false
        }
        guard let x = narrow(op.inputs[0]), let y = narrow(op.inputs[1]) else { return }
        // The quotient's sibling remainder (or vice versa) reads the same operands, but the
        // instruction overwrites rax before it: narrow both here.
        let ids = f.blocks[b].ops
        var group = [id]
        if let k = ids.firstIndex(of: id) {
            for j in ids[(k + 1)...] {
                let o = f.ops[Int(j)]
                if o.address != op.address { break }
                if !o.dead, o.inputs == op.inputs, o.output >= 0, size(o.output) == size(op.output),
                   [PcodeOpcode.intDiv, .intRem, .intSDiv, .intSRem].contains(o.opcode),
                   (o.opcode == .intSDiv || o.opcode == .intSRem) == signed {
                    group.append(j)
                }
            }
        }
        for g in group {
            let opc = f.ops[Int(g)].opcode
            let nid = f.detachedOp(NOp(opcode: opc, inputs: [], address: op.address, block: Int32(b)))
            let v = f.freshTemp(size: half, def: nid)
            grow()
            f.ops[Int(nid)].output = v
            setOp(nid, opc, [x, y])
            out.append(nid)
            setOp(g, ext, [v])
        }
    }

    // MARK: Algebra

    /// One rewrite step; true if the op changed.
    mutating func simplify(_ id: NOpID, _ b: Int) -> Bool {
        let op = f.ops[Int(id)]
        let ins = op.inputs
        let outSize = size(op.output)
        guard !ins.isEmpty else { return false }
        if op.opcode == .copy {
            // Copy chains: d = COPY x, x = COPY y → d = COPY y while y is current.
            if let d = defOp(ins[0]), d.opcode == .copy, d.inputs[0] >= 0, constant(d.inputs[0]) == nil,
               current(d.inputs[0], b) {
                setOp(id, .copy, [d.inputs[0]])
                return true
            }
            return false
        }

        // All-constant ops fold.
        var cs: [UInt64] = []
        var sizes: [Int32] = []
        var allConst = op.opcode != .load && op.opcode != .callother
        for v in ins {
            guard allConst, let c = constant(v) else { allConst = false; break }
            cs.append(c)
            sizes.append(size(v))
        }
        if allConst, let r = NConst.eval(op.opcode, cs, sizes, outSize) {
            setOp(id, .copy, [makeConstant(r, size: outSize)])
            return true
        }
        let c0 = constant(ins[0])
        let c1 = ins.count > 1 ? constant(ins[1]) : nil
        let m = nMask(outSize)
        func copy(_ v: NValueID) -> Bool { setOp(id, .copy, [v]); return true }
        func const(_ c: UInt64) -> Bool { setOp(id, .copy, [makeConstant(c, size: outSize)]); return true }
        func isNegative(_ c: UInt64, _ s: Int32) -> Bool {
            let mm = nMask(s)
            let x = c & mm
            guard s >= 2, x >> (UInt64(s) * 8 - 1) & 1 == 1 else { return false }
            return (0 &- x) & mm < 0x1_0000_0000
        }

        switch op.opcode {
        case .intAdd, .intSub:
            let add = op.opcode == .intAdd
            if add, c0 != nil, c1 == nil { setOp(id, .intAdd, [ins[1], ins[0]]); return true }
            guard let k = c1 else {
                if !add, ins[0] == ins[1] { return const(0) }
                return false
            }
            if k & m == 0 { return copy(ins[0]) }
            // (y ± c2) ± k → y ± (c2 ± k) when y is still current.
            if let inner = defOp(ins[0]), inner.opcode == .intAdd || inner.opcode == .intSub,
               let k2 = constant(inner.inputs[1]), current(inner.inputs[0], b),
               !isPinned(f.values[Int(ins[0])].def) {
                let net = (inner.opcode == .intAdd ? k2 : 0 &- k2) &+ (add ? k : 0 &- k)
                if net & m == 0 { return copy(inner.inputs[0]) }
                setOp(id, .intAdd, [inner.inputs[0], makeConstant(net, size: outSize)])
                return true
            }
            if isNegative(k, outSize) {
                setOp(id, add ? .intSub : .intAdd, [ins[0], makeConstant(0 &- k, size: outSize)])
                return true
            }
        case .intOr, .intXor:
            if c0 != nil, c1 == nil { setOp(id, op.opcode, [ins[1], ins[0]]); return true }
            if c1.map({ $0 & m == 0 }) == true { return copy(ins[0]) }
            if ins[0] == ins[1] { return op.opcode == .intOr ? copy(ins[0]) : const(0) }
        case .intAnd:
            if c0 != nil, c1 == nil { setOp(id, .intAnd, [ins[1], ins[0]]); return true }
            if let k = c1 {
                if k & m == 0 { return const(0) }
                if k & m == m { return copy(ins[0]) }
                // Re-merging into a merge: (((x & k) | zext(z)) & k) → x & k when z only fills ~k.
                if let or = defOp(ins[0]), or.opcode == .intOr, or.inputs.count == 2,
                   let z = defOp(or.inputs[1]), z.opcode == .intZext, nMask(size(z.inputs[0])) & k == 0,
                   let a = defOp(or.inputs[0]), a.opcode == .intAnd, constant(a.inputs[1]) == k,
                   current(a.inputs[0], b) {
                    setOp(id, .intAnd, [a.inputs[0], ins[1]])
                    return true
                }
            }
            if ins[0] == ins[1] { return copy(ins[0]) }
        case .intMult:
            if c0 != nil, c1 == nil { setOp(id, .intMult, [ins[1], ins[0]]); return true }
            if let k = c1 {
                if k & m == 1 { return copy(ins[0]) }
                if k & m == 0 { return const(0) }
            }
        case .intLeft, .intRight, .intSRight:
            if c1 == 0 { return copy(ins[0]) }
            if c0 == 0 { return const(0) }
        case .intLess:
            if c1 == 0 { return const(0) }
        case .intLessEqual:
            if c0 == 0 { return const(1) }
        case .intEqual, .intNotEqual:
            let ne = op.opcode == .intNotEqual
            if ins[0] == ins[1] { return const(ne ? 0 : 1) }
            if c0 != nil, c1 == nil { setOp(id, op.opcode, [ins[1], ins[0]]); return true }
            guard let k = c1 else { return false }
            // bool == 1 → bool, bool == 0 → !bool
            if let d = defOp(ins[0]), Self.isBoolean(d.opcode), k <= 1 {
                if (k == 1) != ne { return copy(ins[0]) }
                setOp(id, .boolNegate, [ins[0]])
                return true
            }
            // Bit test: ((x >> n) & 1) ==/!= 0 → (x & 1<<n) ==/!= 0, or a sign test.
            if k == 0, let and = defOp(ins[0]), and.opcode == .intAnd, constant(and.inputs[1]) == 1,
               uses[Int(ins[0])] == 1, let sh = defOp(and.inputs[0]), sh.opcode == .intRight,
               let n = constant(sh.inputs[1]), current(sh.inputs[0], b) {
                let x = sh.inputs[0]
                let aid = f.values[Int(ins[0])].def
                guard !isPinned(aid), size(x) == size(ins[0]), n < UInt64(size(x)) * 8 else { return false }
                if n == UInt64(size(x)) * 8 - 1 {
                    let zero = makeConstant(0, size: size(x))
                    setOp(id, ne ? .intSLess : .intSLessEqual, ne ? [x, zero] : [zero, x])
                } else {
                    setOp(aid, .intAnd, [x, makeConstant(UInt64(1) << n, size: size(x))])
                }
                return true
            }
        case .boolNegate:
            if let d = defOp(ins[0]) {
                if d.opcode == .boolNegate, current(d.inputs[0], b) { return copy(d.inputs[0]) }
                if let inv = Self.inverse(d.opcode), d.inputs.count == 2,
                   current(d.inputs[0], b), current(d.inputs[1], b) {
                    setOp(id, inv.0, inv.1 ? [d.inputs[1], d.inputs[0]] : d.inputs)
                    return true
                }
            }
        case .intZext:
            // Wider than constant folding goes (x86 rdx:rax).
            if let c = c0 { return const(c) }
        case .subpiece:
            // Narrow read of a merged narrow write (x86 `eax = …; rax = zext(eax)`).
            if c1 == 0, let v = lowPart(ins[0], outSize, b, depth: 0) { return copy(v) }
            // (uint32_t)(x | 0x100000000) → (uint32_t)x: a constant above the read bits.
            if let k = c1, let d = defOp(ins[0]), d.opcode == .intOr || d.opcode == .intXor, d.inputs.count == 2,
               !isPinned(f.values[Int(ins[0])].def) {
                let lowMask = nMask(outSize) << (k * 8)
                for (x, c) in [(d.inputs[0], d.inputs[1]), (d.inputs[1], d.inputs[0])] {
                    if let cv = constant(c), cv & lowMask == 0, current(x, b) {
                        setOp(id, .subpiece, [x, ins[1]])
                        return true
                    }
                }
            }
            // (uint32_t)(uint64_t)y → y / (uint32_t)y.
            // (Other uses of the wide value are often dead phis or copies that DCE drops.)
            if c1 == 0, let d = defOp(ins[0]) ?? wideDef(ins[0], at: id, b), d.inputs.count >= 1,
               !isPinned(f.values[Int(ins[0])].def), current(d.inputs[0], b) {
                let y = d.inputs[0]
                switch d.opcode {
                case .intZext, .intSext:
                    if size(y) == outSize { return copy(y) }
                    if size(y) < outSize { setOp(id, d.opcode, [y]); return true }
                    setOp(id, .subpiece, [y, ins[1]]); return true
                case .subpiece where constant(d.inputs[1]) == 0, .copy:
                    setOp(id, .subpiece, [y, ins[1]]); return true
                default: break
                }
            }
        default: break
        }
        return false
    }

    /// The def of a temp outside SSA (wide x86 temps): the last op of the same instruction
    /// before `id` that writes it.
    func wideDef(_ v: NValueID, at id: NOpID, _ b: Int) -> NOp? {
        guard f.values[Int(v)].kind == .temp, f.values[Int(v)].version < 0 else { return nil }
        let ids = f.blocks[b].ops
        guard let k = ids.firstIndex(of: id) else { return nil }
        let addr = f.ops[Int(id)].address
        var j = k - 1
        while j >= 0 {
            let o = f.ops[Int(ids[j])]
            if o.address != addr { return nil }
            if o.output == v { return o.dead ? nil : o }
            j -= 1
        }
        return nil
    }

    /// A value equal to the low `s` bytes of `v`, seen through narrow-write merges.
    mutating func lowPart(_ v: NValueID, _ s: Int32, _ b: Int, depth: Int) -> NValueID? {
        guard depth < 4, let d = defOp(v) else { return nil }
        switch d.opcode {
        case .intAnd:
            if let k = constant(d.inputs[1]), k & nMask(s) == 0 { return makeConstant(0, size: s) }
        case .intOr:
            guard d.inputs.count == 2 else { return nil }
            if let a = defOp(d.inputs[0]), a.opcode == .intAnd, let k = constant(a.inputs[1]), k & nMask(s) == 0 {
                if let c = constant(d.inputs[1]) { return makeConstant(c, size: s) }
                return lowPart(d.inputs[1], s, b, depth: depth + 1)
            }
        case .intZext:
            if size(d.inputs[0]) == s, current(d.inputs[0], b) { return d.inputs[0] }
        case .copy:
            if let c = constant(d.inputs[0]) { return makeConstant(c, size: s) }
            return lowPart(d.inputs[0], s, b, depth: depth + 1)
        default: break
        }
        return nil
    }

    static func isBoolean(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .intEqual, .intNotEqual, .intLess, .intLessEqual, .intSLess, .intSLessEqual,
             .boolNegate, .boolAnd, .boolOr, .boolXor, .intCarry, .intSCarry, .intSBorrow,
             .floatEqual, .floatNotEqual, .floatLess, .floatLessEqual, .floatNan: true
        default: false
        }
    }

    /// !(a op b) as (op', swap operands).
    static func inverse(_ o: PcodeOpcode) -> (PcodeOpcode, Bool)? {
        switch o {
        case .intEqual: (.intNotEqual, false)
        case .intNotEqual: (.intEqual, false)
        case .intLess: (.intLessEqual, true)
        case .intLessEqual: (.intLess, true)
        case .intSLess: (.intSLessEqual, true)
        case .intSLessEqual: (.intSLess, true)
        default: nil
        }
    }

    // MARK: Dead code

    static func removable(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .store, .branch, .cbranch, .branchind, .call, .callind, .callother, .return, .new: false
        default: true
        }
    }

    /// Temps outside SSA (wider than a register, e.g. x86 rdx:rax) never cross instructions:
    /// per-block backward liveness by offset drops the unread ones. True if any op died.
    mutating func removeDeadWideTemps() -> Bool {
        var changed = false
        var live = Set<UInt64>()
        for b in f.blocks.indices {
            live.removeAll(keepingCapacity: true)
            for id in f.blocks[b].ops.reversed() {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                if op.output >= 0, case let o = f.values[Int(op.output)], o.kind == .temp, o.version < 0,
                   st.renamable(op.output) < 0, Int(op.output) < st.groupOf.count {
                    if Self.removable(op.opcode), !isPinned(id), !live.contains(o.loc.offset) {
                        f.ops[Int(id)].dead = true
                        changed = true
                        continue
                    }
                    live.remove(o.loc.offset)
                }
                for v in op.inputs where v >= 0 && f.values[Int(v)].kind == .temp { live.insert(f.values[Int(v)].loc.offset) }
            }
        }
        return changed
    }

    mutating func deadCode() {
        for i in uses.indices { uses[i] = 0 }
        grow()
        for b in f.blocks {
            for id in b.ops {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                // x86: a return the ABI pass found returns nothing does not read rax.
                let voidReturn = op.opcode == .return && f.arch.isX86 && f.returnSize == 0 && f.returns[id] == nil
                for (i, v) in op.inputs.enumerated() where v >= 0 && !(op.opcode == .return && (i == 0 || voidReturn)) { uses[Int(v)] += 1 }
            }
        }
        func candidate(_ id: NOpID) -> Bool {
            let op = f.ops[Int(id)]
            // Pass-made temps (comparisons built for a condition) postdate `st`.
            let made = Int(op.output) >= st.groupOf.count && f.values[Int(op.output)].kind == .temp
            return !op.dead && op.output >= 0 && Self.removable(op.opcode)
                && (st.renamable(op.output) >= 0 || made) && f.values[Int(op.output)].version >= 0
                && (Int(id) >= pinned.count || !pinned[Int(id)])
        }
        guard f.arch.isX86 else {
            // Unused definitions, transitively.
            var work: [NOpID] = []
            for b in f.blocks { for id in b.ops where candidate(id) && uses[Int(f.ops[Int(id)].output)] == 0 { work.append(id) } }
            while let id = work.popLast() {
                guard candidate(id), uses[Int(f.ops[Int(id)].output)] == 0 else { continue }
                f.ops[Int(id)].dead = true
                for (i, v) in f.ops[Int(id)].inputs.enumerated() where v >= 0 {
                    if f.ops[Int(id)].opcode == .return && i == 0 { continue }
                    uses[Int(v)] -= 1
                    if uses[Int(v)] == 0, case let d = f.values[Int(v)].def, d >= 0, f.ops[Int(d)].output == v { work.append(d) }
                }
            }
            return
        }
        // x86: mark live from the ops that must stay, through definitions (so dead phi cycles
        // around loops go too — flags and scratch registers make many), then drop every
        // unmarked candidate.
        var live = [Bool](repeating: false, count: f.ops.count)
        var work: [NOpID] = []
        for b in f.blocks {
            for id in b.ops where !f.ops[Int(id)].dead && !candidate(id) {
                live[Int(id)] = true
                work.append(id)
            }
        }
        while let id = work.popLast() {
            let op = f.ops[Int(id)]
            let voidReturn = op.opcode == .return && f.arch.isX86 && f.returnSize == 0 && f.returns[id] == nil
            for (i, v) in op.inputs.enumerated() where v >= 0 {
                if op.opcode == .return && (i == 0 || voidReturn) { continue }
                let d = f.values[Int(v)].def
                if d >= 0, Int(d) < live.count, !live[Int(d)], f.ops[Int(d)].output == v, !f.ops[Int(d)].dead {
                    live[Int(d)] = true
                    work.append(d)
                }
            }
        }
        for b in f.blocks {
            for id in b.ops where !live[Int(id)] && candidate(id) {
                f.ops[Int(id)].dead = true
                for v in f.ops[Int(id)].inputs where v >= 0 { uses[Int(v)] -= 1 }
            }
        }
    }
}

// MARK: Folding

/// Marks single-use defs `fold` so lowering nests them into their use. A def moves to its use
/// only within a block, and only if nothing in between writes what it reads (registers it reads,
/// memory for loads — stores and calls are barriers — and caller-saved registers across calls).
/// A narrow read of a register (`SUBPIECE(x0, 0)`) that would fold becomes the register's own
/// narrow name (`w0`) instead.
enum NFolder {
    nonisolated(unsafe) static var useNarrowNames = false
    static func markFolds(_ f: inout NFunction) {
        let st = NStorage(f)
        let roles = NRegisterRoles(f, st)
        let pinned = f.pinnedOps()
        var uses = [Int32](repeating: 0, count: f.values.count)
        var user = [NOpID](repeating: -1, count: f.values.count)
        var userIndex = [Int32](repeating: -1, count: f.values.count)
        for b in f.blocks {
            for id in b.ops {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                for (i, v) in op.inputs.enumerated() where v >= 0 && !(op.opcode == .return && i == 0) {
                    uses[Int(v)] += 1
                    user[Int(v)] = id
                    userIndex[Int(v)] = Int32(i)
                }
            }
        }
        var pos = [Int32](repeating: -1, count: f.ops.count)
        // Narrow names (`w0` for `(uint32_t)x0`) read well with raw register names, but the
        // register naming pass numbers w0 and x0 as different variables; keep the cast then.
        if NFolder.useNarrowNames { narrowNames(&f, st, roles, pinned, uses) }
        uses = [Int32](repeating: 0, count: f.values.count)
        user = [NOpID](repeating: -1, count: f.values.count)
        userIndex = [Int32](repeating: -1, count: f.values.count)
        for b in f.blocks {
            for id in b.ops {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                for (i, v) in op.inputs.enumerated() where v >= 0 && !(op.opcode == .return && i == 0) {
                    uses[Int(v)] += 1
                    user[Int(v)] = id
                    userIndex[Int(v)] = Int32(i)
                }
            }
        }
        var leafGroups: [Int32] = []
        for bi in f.blocks.indices {
            let ids = f.blocks[bi].ops
            for (k, id) in ids.enumerated() { pos[Int(id)] = Int32(k) }
            for (k, id) in ids.enumerated() {
                let op = f.ops[Int(id)]
                guard !op.dead, op.output >= 0, !pinned[Int(id)], foldable(op.opcode),
                      st.renamable(op.output) >= 0, uses[Int(op.output)] == 1 else { continue }
                let u = user[Int(op.output)]
                let ui = Int(userIndex[Int(op.output)])
                let uop = f.ops[Int(u)]
                guard uop.block == Int32(bi), pos[Int(u)] > Int32(k), pos[Int(u)] - Int32(k) <= 512 else { continue }
                if !f.printsInput(u, ui) { continue }
                // What the folded expression reads.
                leafGroups.removeAll(keepingCapacity: true)
                var readsMemory = false
                var nodes = 0
                var ok = true
                func collect(_ o: NOp) {
                    nodes += 1
                    if nodes > 64 { ok = false; return }
                    if o.opcode == .load { readsMemory = true }
                    for v in o.inputs where v >= 0 {
                        let x = f.values[Int(v)]
                        if x.def >= 0, f.ops[Int(x.def)].fold, f.ops[Int(x.def)].output == v, !f.ops[Int(x.def)].dead {
                            collect(f.ops[Int(x.def)])
                        } else if x.kind == .memory || x.kind == .stack || x.kind == .other {
                            readsMemory = true
                        } else if x.kind != .constant {
                            let g = st.group(v)
                            if g >= 0, !leafGroups.contains(g) { leafGroups.append(g) }
                        }
                    }
                }
                collect(op)
                guard ok else { continue }
                var j = k + 1
                let end = Int(pos[Int(u)])
                while ok, j < end {
                    let x = f.ops[Int(ids[j])]
                    j += 1
                    if x.dead || x.fold { continue }
                    if x.output >= 0 {
                        let g = st.group(x.output)
                        if g >= 0, leafGroups.contains(g) { ok = false }
                        let kind = f.values[Int(x.output)].kind
                        if readsMemory, kind == .memory || kind == .stack || kind == .other { ok = false }
                    }
                    switch x.opcode {
                    case .call, .callind:
                        if readsMemory || leafGroups.contains(where: { $0 < roles.isClobbered.count && roles.isClobbered[Int($0)] }) { ok = false }
                    case .store, .callother:
                        if readsMemory { ok = false }
                    default: break
                    }
                }
                guard ok else { continue }
                f.ops[Int(id)].fold = true
            }
            // `x22 = x22` once names are shared: nothing to print.
            for id in ids {
                let op = f.ops[Int(id)]
                guard op.opcode == .copy, !op.dead, !op.fold, op.output >= 0, !pinned[Int(id)] else { continue }
                let x = op.inputs[0]
                let xv = f.values[Int(x)], ov = f.values[Int(op.output)]
                guard xv.kind == .register || xv.kind == .temp, xv.loc == ov.loc, xv.version == ov.version,
                      xv.version >= 0, xv.def < 0 || !f.ops[Int(xv.def)].fold else { continue }
                f.ops[Int(id)].dead = true
            }
        }
    }

    static func foldable(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .multiequal, .indirect, .call, .callind, .callother, .store, .branch, .cbranch, .branchind, .return, .new: false
        default: true
        }
    }

    /// Replaces `SUBPIECE(x0, 0)` by the register's narrow name (`w0`) where every use of it sits
    /// later in the same block with no write to x0 in between. The wide def stays as written.
    static func narrowNames(_ f: inout NFunction, _ st: NStorage, _ roles: NRegisterRoles, _ pinned: [Bool], _ uses: [Int32]) {
        for bi in f.blocks.indices {
            let ids = f.blocks[bi].ops
            for (k, id) in ids.enumerated() {
                let op = f.ops[Int(id)]
                guard op.opcode == .subpiece, !op.dead, !pinned[Int(id)], op.output >= 0, uses[Int(op.output)] > 0,
                      let alias = narrowName(&f, st, op) else { continue }
                let out = op.output
                let g = st.groupOf[Int(op.inputs[0])]
                var need = uses[Int(out)]
                var j = k + 1
                var ok = true
                while ok, need > 0, j < ids.count, j - k <= 512 {
                    let x = f.ops[Int(ids[j])]
                    j += 1
                    if x.dead { continue }
                    for (i, v) in x.inputs.enumerated() where v == out {
                        if !f.printsInput(ids[j - 1], i) { ok = false }
                        need -= 1
                    }
                    if x.output >= 0, st.group(x.output) == g, need > 0 { ok = false }
                    if (x.opcode == .call || x.opcode == .callind), need > 0, roles.isClobbered[Int(g)] { ok = false }
                }
                guard ok, need == 0 else { continue }
                for jj in (k + 1)..<j {
                    let xid = Int(ids[jj])
                    for i in f.ops[xid].inputs.indices where f.ops[xid].inputs[i] == out { f.ops[xid].inputs[i] = alias }
                }
                f.ops[Int(id)].dead = true
            }
        }
    }

    /// `SUBPIECE(x0, 0)` → the value named `w0` when the narrow register has a name.
    static func narrowName(_ f: inout NFunction, _ st: NStorage, _ op: NOp) -> NValueID? {
        guard op.inputs.count == 2 else { return nil }
        let x = op.inputs[0]
        let xv = f.values[Int(x)]
        guard xv.kind == .register, xv.version == 0, f.values[Int(op.inputs[1])].kind == .constant else { return nil }
        let g = st.groupOf[Int(x)]
        guard g >= 0, xv.loc == st.spans[Int(g)] else { return nil }
        let k = f.values[Int(op.inputs[1])].loc.offset
        let loc = Varnode(space: xv.loc.space, offset: xv.loc.offset &+ k, size: f.values[Int(op.output)].loc.size)
        guard f.arch.registerNames[loc] != nil else { return nil }
        return f.value(loc)
    }
}
