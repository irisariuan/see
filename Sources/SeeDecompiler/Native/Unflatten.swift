public import SeeCore
public import SeeSleigh

// Control-flow flattening recovery, in the style of the published OLLVM unflattening tools
// (find the dispatcher, recover each case block's next state, reconnect the case blocks).
//
// Runs before SSA (after `StackFramePass`, so a state variable kept in a stack slot is a plain
// location), where an edge can be redirected without phi bookkeeping:
//
// 1. Dispatcher. A head block whose code only reads one location S (the state variable) and
//    ends in a conditional branch, grown into a region of side-effect-free blocks that compare
//    values derived from S (comparison chains, binary-search trees, jump tables in read-only
//    memory). Every region block other than the head is reached only from the region and
//    never writes S. The blocks the region branches to are the case blocks.
// 2. Transitions. For every edge that leads back to the head (directly, or through blocks
//    that only move S around and jump), the value of S at the end of the source block is found
//    by constant propagation inside that block (seeded with the state the dispatcher selected
//    it for when only the dispatcher reaches it). `S = c` gives one successor; `S = cond ? a : b`
//    (a select, x86 cmov, AArch64 csel) gives a conditional branch on `cond`.
// 3. Rebuild. Running the dispatcher on the constant gives the case block it selects; the edge
//    is redirected there when nothing the skipped blocks wrote is live in that block. When no
//    edge reaches the dispatcher any more its blocks are removed, and so are the now-dead writes
//    of S if nothing else reads it.
public struct UnflattenPass: NativePass {
    public let name = "unflatten"
    public init() {}

    static let maxDispatchers = 8
    static let maxDispatchSteps = 512
    static let maxChain = 8
    /// Block copies made per dispatcher for shared tails.
    static let maxClones = 32

    public func run(_ f: inout NFunction) {
        f.markDeobfuscationPass("flattening")
        guard !f.isSSA, f.blocks.count >= 3 else { return }
        var tried = Set<NBlockID>()
        for _ in 0..<Self.maxDispatchers {
            guard let d = NFlattening.findDispatcher(f, excluding: tried) else { break }
            tried.insert(d.head)
            NFlattening.recover(&f, d)
        }
    }
}

enum NFlattening {
    struct Dispatcher {
        var head: NBlockID
        /// The state locations the head reads (one, or a state spread over up to
        /// `maxStateLocations` locations, e.g. two halves or a state and a key).
        var states: [Varnode]
        var region: Set<NBlockID>
        /// Locations the region writes.
        var written: [Varnode]
        /// The region stores to memory (replayed on redirected edges).
        var hasStores = false

        var state: Varnode { states[0] }
    }

    static let maxStateLocations = 3

    @inline(__always) static func overlaps(_ a: Varnode, _ b: Varnode) -> Bool {
        a.space == b.space && a.offset < b.offset &+ UInt64(b.size) && b.offset < a.offset &+ UInt64(a.size)
    }

    @inline(__always) static func covers(_ outer: Varnode, _ inner: Varnode) -> Bool {
        outer.space == inner.space && outer.offset <= inner.offset
            && inner.offset &+ UInt64(inner.size) <= outer.offset &+ UInt64(outer.size)
    }

    /// Ops a dispatcher block may contain (no side effects).
    static func isDispatchOp(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .copy, .intAdd, .intSub, .intMult, .intAnd, .intOr, .intXor, .intNegate, .int2Comp,
             .intLeft, .intRight, .intSRight, .intEqual, .intNotEqual, .intLess, .intLessEqual,
             .intSLess, .intSLessEqual, .intCarry, .intSCarry, .intSBorrow, .boolNegate, .boolAnd,
             .boolOr, .boolXor, .intZext, .intSext, .subpiece, .piece, .popcount, .select,
             .intDiv, .intRem, .intSDiv, .intSRem,
             .load, .branch, .cbranch, .branchind:
            true
        default: false
        }
    }

    /// Inputs of an op that are read as values (not branch destinations or space ids).
    static func valueInputs(_ f: NFunction, _ op: NOp) -> ArraySlice<NValueID> {
        switch op.opcode {
        case .branch, .call: return op.inputs[op.inputs.count...]
        case .cbranch: return op.inputs.dropFirst()
        case .load, .store: return op.inputs.dropFirst()
        default: return op.inputs[...]
        }
    }

    // MARK: Detection

    static func findDispatcher(_ f: NFunction, excluding tried: Set<NBlockID>) -> Dispatcher? {
        let live = f.reachableBlocks()
        for h in f.blocks.indices where live[h] && !tried.contains(NBlockID(h)) && f.blocks[h].preds.count >= 2 {
            if let d = dispatcher(at: NBlockID(h), f) { return d }
        }
        return nil
    }

    /// Locations a block reads before writing them (nil when it has an op a dispatcher block
    /// may not contain, or a load the region cannot evaluate).
    /// A STORE whose space operand (an engine space id, or a space index in hand-built IR)
    /// selects RAM.
    static func isRAMStore(_ f: NFunction, _ op: NOp) -> Bool {
        guard op.opcode == .store, let s = op.inputs.first, s >= 0, f[s].kind == .constant else { return false }
        let k = f[s].loc.offset
        if let i = f.arch.spaceIDs[k] { return i == f.arch.ramSpace }
        return k == UInt64(UInt32(bitPattern: f.arch.ramSpace))
    }

    /// Stores (to RAM) are accepted and reported in `stores`: the rebuild replays them on each
    /// redirected edge with the values the dispatcher would have stored.
    static func externalReads(_ f: NFunction, _ b: NBlockID, written: inout [Varnode], stores: inout Bool) -> [Varnode]? {
        var reads: [Varnode] = []
        var local: [Varnode] = []
        for id in f.liveOps(b) {
            let op = f.ops[Int(id)]
            if op.opcode == .store {
                guard op.inputs.count == 3, isRAMStore(f, op) else { return nil }
                stores = true
            } else {
                guard isDispatchOp(op.opcode) else { return nil }
            }
            if op.opcode == .load, f.memory == nil { return nil }
            if op.opcode == .branch, let d = op.inputs.first, f[d].kind == .constant { return nil }   // p-code relative
            for v in valueInputs(f, op) where v >= 0 {
                let loc = f[v].loc
                guard f[v].kind != .constant else { continue }
                if local.contains(where: { covers($0, loc) }) { continue }
                if !reads.contains(loc) { reads.append(loc) }
            }
            if op.output >= 0 {
                let o = f[op.output].loc
                local.append(o)
                if !written.contains(o) { written.append(o) }
            }
        }
        return reads
    }

    static func dispatcher(at h: NBlockID, _ f: NFunction) -> Dispatcher? {
        guard let last = f.lastLiveOp(h), f.ops[Int(last)].opcode == .cbranch || f.ops[Int(last)].opcode == .branchind else { return nil }
        var written: [Varnode] = []
        var stores = false
        guard let reads = externalReads(f, h, written: &written, stores: &stores), (1...maxStateLocations).contains(reads.count) else { return nil }
        for s in reads {
            let kind = f.arch.kind(of: s)
            guard kind == .register || kind == .stack || kind == .memory, !written.contains(where: { overlaps($0, s) }) else { return nil }
            // A stack slot whose address is taken may change behind our back.
            if kind == .stack, f.values.contains(where: { $0.loc.space == StackFramePass.addressOfSpace
                && Int64(bitPattern: $0.loc.offset) <= Int64(bitPattern: s.offset)
                && Int64(bitPattern: s.offset) - Int64(bitPattern: $0.loc.offset) < 0x100 }) { return nil }
        }
        // Stores in the dispatcher may not write the state (a RAM state is a plain location).
        if stores, reads.contains(where: { f.arch.kind(of: $0) == .memory }) { return nil }

        var region: Set<NBlockID> = [h]
        var changed = true
        while changed {
            changed = false
            for b in region {
                for x in f.blocks[Int(b)].succs where !region.contains(x) && x != h {
                    let blk = f.blocks[Int(x)]
                    guard !blk.preds.isEmpty, blk.preds.allSatisfy(region.contains), f.lastLiveOp(x) != nil else { continue }
                    var w = written
                    var st = stores
                    guard let r = externalReads(f, x, written: &w, stores: &st),
                          r.allSatisfy({ loc in reads.contains(loc) || written.contains(where: { covers($0, loc) }) }),
                          !w.contains(where: { loc in reads.contains { overlaps(loc, $0) } }),
                          !(st && reads.contains(where: { f.arch.kind(of: $0) == .memory })) else { continue }
                    // Ends in a branch (a block that falls out of the region is a case block).
                    if let l = f.lastLiveOp(x), case let o = f.ops[Int(l)].opcode, o != .branch && o != .cbranch && o != .branchind { continue }
                    written = w
                    stores = st
                    region.insert(x)
                    changed = true
                }
            }
        }
        var exits = Set<NBlockID>()
        for b in region { for x in f.blocks[Int(b)].succs where !region.contains(x) { exits.insert(x) } }
        guard exits.count >= 2 else { return nil }
        return Dispatcher(head: h, states: reads, region: region, written: written, hasStores: stores)
    }

    // MARK: Evaluation

    struct Env {
        var vals: [Varnode: UInt64] = [:]
        let constSpace: Int32

        func get(_ v: Varnode) -> UInt64? {
            if v.space == constSpace { return v.offset & nMask(v.size) }
            if let x = vals[v] { return x }
            for (w, x) in vals where covers(w, v) {
                let sh = (v.offset - w.offset) * 8
                return sh >= 64 ? 0 : (x >> sh) & nMask(v.size)
            }
            return nil
        }

        mutating func set(_ v: Varnode, _ x: UInt64) {
            kill(v)
            vals[v] = x & nMask(v.size)
        }

        mutating func kill(_ v: Varnode) {
            for w in vals.keys where overlaps(w, v) { vals[w] = nil }
        }

        mutating func killSpace(_ space: Int32) {
            for w in vals.keys where w.space == space { vals[w] = nil }
        }
    }

    /// Evaluates a value-producing op; nil when an input is unknown.
    static func eval(_ f: NFunction, _ op: NOp, _ env: Env, memory: Bool) -> UInt64? {
        guard op.output >= 0 else { return nil }
        let outSize = f[op.output].loc.size
        if op.opcode == .load {
            guard memory, op.inputs.count == 2, let mem = f.memory, let a = env.get(f[op.inputs[1]].loc) else { return nil }
            return mem.read(a, size: Int(outSize))
        }
        var xs: [UInt64] = []
        var sizes: [Int32] = []
        for v in op.inputs {
            guard let x = env.get(f[v].loc) else { return nil }
            xs.append(x)
            sizes.append(f[v].loc.size)
        }
        return NConst.eval(op.opcode, xs, sizes, outSize)
    }

    /// The case block the dispatcher selects when S = `c` (nil when it cannot tell, or loops).
    /// `exact` is set when the path to it passes a test `S == c` (taken) or `S != c` (not
    /// taken), so no other state value reaches that block through the dispatcher.
    /// A store the dispatcher performs on the way to a case block (constant address and value).
    struct Store: Hashable {
        /// The original op's space operand.
        var space: NValueID
        var address: UInt64
        var value: UInt64
        var size: Int32
    }

    static func target(_ f: NFunction, _ d: Dispatcher, _ c: [UInt64], _ at: [Address: NBlockID]) -> NBlockID? {
        var exact = false
        var stores: [Store] = []
        return target(f, d, c, at, exact: &exact, stores: &stores)
    }

    static func target(_ f: NFunction, _ d: Dispatcher, _ c: [UInt64], _ at: [Address: NBlockID], exact: inout Bool,
                       stores: inout [Store]) -> NBlockID? {
        guard c.count == d.states.count else { return nil }
        var env = Env(constSpace: f.arch.constSpace)
        for (s, x) in zip(d.states, c) { env.set(s, x) }
        var cur = d.head
        for _ in 0..<UnflattenPass.maxDispatchSteps {
            var next: NBlockID = f.blocks[Int(cur)].fallthroughBlock
            ops: for id in f.liveOps(cur) {
                let op = f.ops[Int(id)]
                switch op.opcode {
                case .branch:
                    guard let t = f.branchTarget(id, at) else { return nil }
                    next = t
                    break ops
                case .cbranch:
                    guard let cv = env.get(f[op.inputs[1]].loc) else { return nil }
                    if d.states.count == 1, isStateTest(f, cur, op.inputs[1], d.state, c[0], taken: cv != 0) { exact = true }
                    if cv != 0 {
                        guard let t = f.branchTarget(id, at) else { return nil }
                        next = t
                        break ops
                    }
                case .branchind:
                    guard let a = env.get(f[op.inputs[0]].loc), let t = at[a] else { return nil }
                    next = t
                    break ops
                case .store:
                    guard let a = env.get(f[op.inputs[1]].loc), let v = env.get(f[op.inputs[2]].loc) else { return nil }
                    stores.append(Store(space: op.inputs[0], address: a, value: v, size: f[op.inputs[2]].loc.size))
                default:
                    guard let x = eval(f, op, env, memory: true) else { return nil }
                    env.set(f[op.output].loc, x)
                }
            }
            guard next >= 0 else { return nil }
            if !d.region.contains(next) { return next == d.head ? nil : next }
            cur = next
        }
        return nil
    }

    /// Whether `cond` (in block `b`) is `S == c` and the branch went its way, or `S != c` and
    /// it did not.
    /// Flag forms count too: x86 `cmp S, k; je` (ZF = (S − k) == 0), `jne` (a negated flag),
    /// `xor`/`add −k` based tests and AArch64 `subs`.
    static func isStateTest(_ f: NFunction, _ b: NBlockID, _ cond: NValueID, _ s: Varnode, _ c: UInt64, taken: Bool) -> Bool {
        guard let (isEqual, k) = stateEquality(f, b, f[cond].loc, s, depth: 0) else { return false }
        return isEqual == taken && k & nMask(s.size) == c & nMask(s.size)
    }

    /// The last op of `b` defining `loc`.
    static func lastDef(_ f: NFunction, _ b: NBlockID, _ loc: Varnode) -> NOp? {
        Array(f.liveOps(b)).last(where: { f.ops[Int($0)].output >= 0 && f[f.ops[Int($0)].output].loc == loc }).map { f.ops[Int($0)] }
    }

    /// `loc` (in block `b`) is `S == k` (true, k) or `S != k` (false, k).
    static func stateEquality(_ f: NFunction, _ b: NBlockID, _ loc: Varnode, _ s: Varnode, depth: Int) -> (Bool, UInt64)? {
        guard depth < 4, let op = lastDef(f, b, loc) else { return nil }
        switch op.opcode {
        case .boolNegate:
            return stateEquality(f, b, f[op.inputs[0]].loc, s, depth: depth + 1).map { (!$0.0, $0.1) }
        case .copy, .intZext:
            return stateEquality(f, b, f[op.inputs[0]].loc, s, depth: depth + 1)
        case .intEqual, .intNotEqual:
            guard op.inputs.count == 2 else { return nil }
            let eq = op.opcode == .intEqual
            let a = f[op.inputs[0]], k = f[op.inputs[1]]
            let (v, kc) = a.kind == .constant ? (k, a) : (a, k)
            guard kc.kind == .constant else { return nil }
            if v.loc == s { return (eq, kc.loc.offset) }
            // (S − k) == 0, (S ^ k) == 0, (S + (−k)) == 0.
            guard kc.loc.offset & nMask(v.loc.size) == 0, let d = lastDef(f, b, v.loc), d.inputs.count == 2 else { return nil }
            let x = f[d.inputs[0]], y = f[d.inputs[1]]
            guard x.loc == s, y.kind == .constant else { return nil }
            switch d.opcode {
            case .intSub, .intXor: return (eq, y.loc.offset)
            case .intAdd: return (eq, (0 &- y.loc.offset) & nMask(s.size))
            default: return nil
            }
        default:
            return nil
        }
    }

    /// The state at the end of an edge's source block (and chain), one value per location.
    enum Exit {
        case constant([UInt64])
        /// `cond ? t : f` per location, with `cond` readable at the end of the source block.
        case choice(cond: Varnode, t: [UInt64], f: [UInt64])
        case unknown
    }

    /// A value that depends only on one condition: `t` when `cond` is non-zero, else `f`.
    struct Choice: Equatable {
        var cond: Varnode
        var t: UInt64
        var f: UInt64
    }

    static func isBoolean(_ o: PcodeOpcode) -> Bool {
        switch o {
        case .intEqual, .intNotEqual, .intLess, .intLessEqual, .intSLess, .intSLessEqual, .intCarry, .intSCarry,
             .intSBorrow, .boolNegate, .boolAnd, .boolOr, .boolXor: true
        default: false
        }
    }

    /// Constant propagation through `blocks` (the source, then the chain), from `seed`.
    /// Values that depend on one unknown condition are tracked as choices through arithmetic
    /// (`S = B + (A − B) * cond`), selects (cmov / csel) and table loads (`S = table[cond]`, read-only
    /// memory), so the state can be a function of a branch condition, not only a constant.
    /// `chainFrom`: index in `blocks` where the skipped chain starts (earlier blocks run anyway:
    /// a predecessor, then the source).
    static func exit(_ f: NFunction, _ states: [Varnode], _ blocks: [NBlockID], seed: [UInt64]?, chainFrom: Int = 1) -> (Exit, chainWrites: [Varnode]) {
        var env = Env(constSpace: f.arch.constSpace)
        if let seed { for (s, x) in zip(states, seed) { env.set(s, x) } }
        var choices: [Varnode: Choice] = [:]
        var chainWrites: [Varnode] = []
        func wrote(_ w: Varnode, inChain: Bool) {
            for (k, c) in choices where overlaps(k, w) || overlaps(c.cond, w) { choices[k] = nil }
            if inChain, !chainWrites.contains(w) { chainWrites.append(w) }
        }
        /// Both arms of an op whose unknown inputs are choices on one condition.
        func arms(_ op: NOp) -> Choice? {
            var cond: Varnode?
            var tEnv = env, fEnv = env
            for v in op.inputs where f[v].kind != .constant {
                let loc = f[v].loc
                if env.get(loc) != nil { continue }
                guard let c = choices[loc], cond == nil || cond == c.cond else { return nil }
                cond = c.cond
                tEnv.set(loc, c.t)
                fEnv.set(loc, c.f)
            }
            guard let cond, let t = eval(f, op, tEnv, memory: true), let fv = eval(f, op, fEnv, memory: true) else { return nil }
            return Choice(cond: cond, t: t, f: fv)
        }
        for (i, b) in blocks.enumerated() {
            let inChain = i >= chainFrom
            for id in f.liveOps(b) {
                let op = f.ops[Int(id)]
                switch op.opcode {
                case .branch, .cbranch, .branchind, .return:
                    continue
                case .call, .callind:
                    // The callee may change registers and memory (the state's stack slot does not
                    // escape: detection refused those).
                    env.killSpace(f.arch.registerSpace)
                    env.killSpace(f.arch.ramSpace)
                    for (k, c) in choices where k.space != f.arch.stackSpace || c.cond.space != f.arch.stackSpace { choices[k] = nil }
                    if inChain { chainWrites.append(Varnode(space: f.arch.registerSpace, offset: 0, size: Int32.max)) }
                    continue
                case .store:
                    env.killSpace(f.arch.ramSpace)
                    for (k, c) in choices where k.space == f.arch.ramSpace || c.cond.space == f.arch.ramSpace { choices[k] = nil }
                    continue
                default: break
                }
                guard op.output >= 0 else { continue }
                let out = f[op.output].loc
                if let x = eval(f, op, env, memory: true) {
                    wrote(out, inChain: inChain); env.set(out, x)
                    continue
                }
                let arm = arms(op)
                wrote(out, inChain: inChain); env.kill(out)
                if let arm {
                    if arm.t == arm.f { env.set(out, arm.t) } else if !overlaps(arm.cond, out) { choices[out] = arm }
                    continue
                }
                // select(cond, a, b) on a condition not tracked yet.
                if op.opcode == .select, op.inputs.count == 3, f[op.inputs[0]].kind != .constant,
                   let tv = env.get(f[op.inputs[1]].loc), let fv = env.get(f[op.inputs[2]].loc) {
                    let cond = f[op.inputs[0]].loc
                    if tv == fv { env.set(out, tv) } else if !overlaps(cond, out) { choices[out] = Choice(cond: cond, t: tv, f: fv) }
                    continue
                }
                // An unknown comparison is itself a choice: 1 or 0.
                if isBoolean(op.opcode), out.size == 1 { choices[out] = Choice(cond: out, t: 1, f: 0) }
            }
        }
        var consts: [UInt64] = []
        var cond: Varnode?
        var ts: [UInt64] = [], fs: [UInt64] = []
        for s in states {
            if let c = env.get(s) {
                consts.append(c); ts.append(c); fs.append(c)
            } else if let c = choices[s], cond == nil || cond == c.cond, !chainWrites.contains(where: { overlaps($0, c.cond) }) {
                cond = c.cond
                ts.append(c.t); fs.append(c.f)
            } else {
                return (.unknown, chainWrites)
            }
        }
        if let cond { return (.choice(cond: cond, t: ts, f: fs), chainWrites) }
        return (.constant(consts), chainWrites)
    }

    // MARK: Liveness

    /// Registers a call or return reads implicitly: argument registers and the stack pointer at
    /// calls; the return register, callee-saved registers and the stack pointer at returns.
    /// Without a calling convention, the whole register file (conservative).
    static func implicitReads(_ f: NFunction, _ o: PcodeOpcode) -> [Varnode] {
        guard o == .call || o == .callind || o == .return else { return [] }
        guard let cc = NCallingConvention.for(f.arch) else {
            return [Varnode(space: f.arch.registerSpace, offset: 0, size: Int32.max)]
        }
        var regs = [cc.stackPointer]
        if o == .return {
            regs.append(cc.gprVarnode(cc.returnRegister))
            for r in 0..<32 where cc.calleeSaved & (1 << UInt64(r)) != 0 { regs.append(cc.gprVarnode(r)) }
            // x86 returns read RDX for 128-bit results and the flags never; AArch64 x1 likewise.
            regs.append(cc.gprVarnode(cc.kind == .aapcs64Apple ? 1 : 2))
        } else {
            regs += cc.argRegisters.map(cc.gprVarnode)
            if cc.kind == .sysV64 { regs.append(cc.gprVarnode(0)) }   // AL: vector-register count for varargs
        }
        return regs
    }

    /// Locations live on entry to each block (by overlap), with the registers calls and returns
    /// read implicitly.
    static func liveIn(_ f: NFunction) -> [[Varnode]] {
        let n = f.blocks.count
        var use = [[Varnode]](repeating: [], count: n)
        var def = [[Varnode]](repeating: [], count: n)
        for b in 0..<n {
            for id in f.liveOps(NBlockID(b)) {
                let op = f.ops[Int(id)]
                for v in valueInputs(f, op) where v >= 0 && f[v].kind != .constant {
                    let loc = f[v].loc
                    if !def[b].contains(where: { covers($0, loc) }), !use[b].contains(loc) { use[b].append(loc) }
                }
                for loc in implicitReads(f, op.opcode) where !def[b].contains(where: { covers($0, loc) }) && !use[b].contains(loc) {
                    use[b].append(loc)
                }
                if op.output >= 0 { def[b].append(f[op.output].loc) }
            }
        }
        var live = use
        var changed = true
        var rounds = 0
        while changed, rounds < 64 {
            changed = false
            rounds += 1
            for b in (0..<n).reversed() {
                for s in f.blocks[b].succs {
                    for loc in live[Int(s)] where !live[b].contains(loc) && !def[b].contains(where: { covers($0, loc) }) {
                        live[b].append(loc)
                        changed = true
                    }
                }
            }
        }
        return live
    }

    // MARK: Recovery

    struct Edge {
        var source: NBlockID
        var first: NBlockID
        var chain: [NBlockID]
    }

    static func isTransparent(_ f: NFunction, _ b: NBlockID) -> Bool {
        guard f.blocks[Int(b)].succs.count == 1 else { return false }
        for id in f.liveOps(b) {
            switch f.ops[Int(id)].opcode {
            case .store, .call, .callind, .callother, .load, .return, .branchind, .cbranch, .new: return false
            default: continue
            }
        }
        return true
    }

    /// A block that may be copied: small, no calls, returns or computed jumps.
    static func isDuplicable(_ f: NFunction, _ b: NBlockID) -> Bool {
        guard f.switches[b] == nil, f.indirectJumps[b] == nil else { return false }
        var n = 0
        for id in f.liveOps(b) {
            n += 1
            switch f.ops[Int(id)].opcode {
            case .call, .callind, .callother, .return, .branchind, .cbranch, .new: return false
            default: continue
            }
        }
        return n <= 48
    }

    /// Appends a copy of block `b` (same successors, no predecessors yet). The copy gets a
    /// synthetic start address (blocks are found by start address) outside any real code.
    static func duplicate(_ f: inout NFunction, _ b: NBlockID) -> NBlockID {
        let orig = f.blocks[Int(b)]
        let serial = 1 + f.blocks.reduce(0) { $0 + ($1.start >> 56 == 0xFD ? 1 : 0) }
        // 0xFD in the top byte, the copy number, then the original 48-bit address.
        let start = 0xFD00_0000_0000_0000 | (UInt64(serial & 0xFF) << 48) | (orig.start & 0xFFFF_FFFF_FFFF)
        var blk = NBlock(start: start, end: start &+ (orig.end &- orig.start))
        blk.succs = orig.succs
        blk.fallthroughBlock = orig.fallthroughBlock
        let id = NBlockID(f.blocks.count)
        f.blocks.append(blk)
        for op in f.liveOps(b).map({ f.ops[Int($0)] }) {
            var c = op
            c.block = id
            let oid = f.detachedOp(c)
            f.blocks[Int(id)].ops.append(oid)
        }
        for s in orig.succs { f.blocks[Int(s)].preds.append(id) }
        return id
    }

    static func recover(_ f: inout NFunction, _ d: Dispatcher, allowDuplication: Bool = true) {
        let at = f.blockIndex()
        let live = f.reachableBlocks()
        // Edges into the head, through transparent blocks.
        var edges: [Edge] = []
        for p in f.blocks.indices where live[p] && !d.region.contains(NBlockID(p)) {
            for x in f.blocks[p].succs {
                var chain: [NBlockID] = []
                var cur = x
                var ok = true
                while cur != d.head {
                    guard !d.region.contains(cur), chain.count < UnflattenPass.maxChain, !chain.contains(cur), cur != NBlockID(p),
                          isTransparent(f, cur) else { ok = false; break }
                    chain.append(cur)
                    cur = f.blocks[Int(cur)].succs[0]
                }
                if ok { edges.append(Edge(source: NBlockID(p), first: x, chain: chain)) }
            }
        }
        guard !edges.isEmpty else { return }
        let liveIn = liveIn(f)
        let sName = d.states.map { s in
            NDeobfuscationText.name(f, f.values.firstIndex { $0.loc == s && $0.version < 0 }.map(NValueID.init) ?? -1)
        }.joined(separator: ":")

        // States the dispatcher is entered with (to seed blocks only the dispatcher reaches).
        var exits: [(Edge, Exit, [Varnode])] = edges.map { e in
            let (x, w) = exit(f, d.states, [e.source] + e.chain, seed: nil)
            // A block with one predecessor (such as a duplicated tail) continues its state.
            if case .unknown = x, case let preds = f.blocks[Int(e.source)].preds, preds.count == 1,
               case let p = preds[0], !d.region.contains(p), p != e.source, f.blocks[Int(p)].succs == [e.source] {
                let (y, w2) = exit(f, d.states, [p, e.source] + e.chain, seed: nil, chainFrom: 2)
                return (e, y, w2)
            }
            return (e, x, w)
        }
        var states = Set<[UInt64]>()
        for (_, x, _) in exits {
            switch x {
            case .constant(let c): states.insert(c)
            case .choice(_, let t, let fv): states.insert(t); states.insert(fv)
            case .unknown: break
            }
        }
        // Blocks only one known state reaches, through an equality test on it (one-location
        // states; x86 / AArch64 flag tests count).
        var selected: [NBlockID: [UInt64]] = [:]
        if d.states.count == 1 {
            for c in states {
                var exact = false
                var stores: [Store] = []
                if let t = target(f, d, c, at, exact: &exact, stores: &stores) { selected[t, default: []].append(exact ? c[0] : .max) }
            }
        }
        selected = selected.filter { !$0.value.contains(.max) }
        for i in exits.indices {
            guard case .unknown = exits[i].1 else { continue }
            let p = exits[i].0.source
            guard f.blocks[Int(p)].preds.allSatisfy(d.region.contains), let ks = selected[p], ks.count == 1 else { continue }
            let (x, w) = exit(f, d.states, [p] + exits[i].0.chain, seed: ks)
            exits[i] = (exits[i].0, x, w)
        }

        func safe(_ t: NBlockID, _ chainWrites: [Varnode]) -> Bool {
            let skipped = d.written + chainWrites
            return !liveIn[Int(t)].contains { loc in skipped.contains { overlaps($0, loc) } }
        }

        // Shared tails: a block that does work and sets the state from a value its predecessors
        // computed differently is duplicated once per predecessor, then everything is redone.
        if allowDuplication {
            let resolved = exits.filter { if case .unknown = $0.1 { false } else { true } }.count
            var clones: [(tail: NBlockID, pred: NBlockID)] = []
            for (e, x, _) in exits {
                guard case .unknown = x, clones.count < UnflattenPass.maxClones else { continue }
                let t = e.source
                let preds = f.blocks[Int(t)].preds
                guard preds.count >= 2, preds.count <= 8, isDuplicable(f, t), f.blocks[Int(t)].succs == [e.first],
                      preds.allSatisfy({ !d.region.contains($0) && $0 != t && live[Int($0)] }) else { continue }
                let ok = preds.allSatisfy { p in
                    switch exit(f, d.states, [p, t] + e.chain, seed: nil, chainFrom: 2).0 {
                    case .constant(let c): return target(f, d, c, at) != nil
                    case .choice: return false   // the branch would have to go into the copy's end
                    case .unknown: return false
                    }
                }
                if ok { for p in preds { clones.append((t, p)) } }
            }
            if !clones.isEmpty, resolved + clones.count >= 2 {
                for (t, p) in clones where f.blocks[Int(p)].succs.contains(t) {
                    let copy = duplicate(&f, t)
                    retarget(&f, p, from: t, to: copy, at)
                }
                f.removeUnreachableBlocks()
                f.noteDeobfuscation("flattening", f.blocks[Int(d.head)].start,
                                    "\(Set(clones.map(\.tail)).count) shared tail block\(Set(clones.map(\.tail)).count == 1 ? "" : "s") duplicated for \(clones.count) predecessors")
                recover(&f, d, allowDuplication: false)
                return
            }
        }

        // Plan first: a real dispatcher has several constant transitions; a loop entered once
        // with a constant (an ordinary counted loop) is left alone.
        enum Action {
            case retarget(Edge, NBlockID, [Store], String)
            case branch(Edge, Varnode, NBlockID, NBlockID, [Store], String)
        }
        func select(_ c: [UInt64]) -> (NBlockID, [Store])? {
            var exact = false
            var stores: [Store] = []
            guard let t = target(f, d, c, at, exact: &exact, stores: &stores) else { return nil }
            return (t, stores)
        }
        var plan: [Action] = []
        for (e, x, chainWrites) in exits {
            let from = f.blocks[Int(e.source)].start.hex
            switch x {
            case .constant(let c):
                guard let (t, st) = select(c), safe(t, chainWrites) else { continue }
                plan.append(.retarget(e, t, st, "\(from): \(sName) = \(hex(c)) → \(f.blocks[Int(t)].start.hex)"))
            case .choice(let cond, let tv, let fv):
                // Stores on the two paths must agree: they are replayed before the branch.
                guard let (ta, sa) = select(tv), let (tb, sb) = select(fv), sa == sb,
                      safe(ta, chainWrites), safe(tb, chainWrites),
                      f.blocks[Int(e.source)].succs == [e.first] else { continue }
                let text = "\(from): \(sName) = cond ? \(hex(tv)) : \(hex(fv)) → \(f.blocks[Int(ta)].start.hex) / \(f.blocks[Int(tb)].start.hex)"
                plan.append(ta == tb ? .retarget(e, ta, sa, text) : .branch(e, cond, ta, tb, sa, text))
            case .unknown:
                continue
            }
        }
        guard plan.count >= 2 else { return }
        var recovered = 0
        var details: [String] = []
        for a in plan {
            switch a {
            case .retarget(let e, let t, let stores, let text):
                f.noteDeobfuscationEdge("flattening", .recovered, from: jumpAddress(f, e.source), to: f.blocks[Int(t)].start)
                replay(&f, stores, before: e.source)
                retarget(&f, e.source, from: e.first, to: t, at)
                recovered += 1
                details.append(text + (stores.isEmpty ? "" : " (\(stores.count) dispatcher store\(stores.count == 1 ? "" : "s") replayed)"))
            case .branch(let e, let cond, let ta, let tb, let stores, let text):
                let jump = jumpAddress(f, e.source)
                guard branchOn(&f, e.source, from: e.first, cond: cond, taken: ta, otherwise: tb, at) else { continue }
                f.noteDeobfuscationEdge("flattening", .recovered, from: jump, to: f.blocks[Int(ta)].start)
                f.noteDeobfuscationEdge("flattening", .recovered, from: jump, to: f.blocks[Int(tb)].start)
                replay(&f, stores, before: e.source)
                recovered += 1
                details.append(text)
            }
        }
        guard recovered > 0 else { return }
        let removed = f.removeUnreachableBlocks()
        let reach = f.reachableBlocks()
        let gone = d.region.allSatisfy { !reach[Int($0)] }
        // A state location's writes are dead once nothing reads it (implicit reads included).
        if gone {
            for s in d.states {
                var read = false
                for b in f.blocks.indices where reach[b] {
                    for id in f.liveOps(NBlockID(b)) {
                        let op = f.ops[Int(id)]
                        if valueInputs(f, op).contains(where: { $0 >= 0 && overlaps(f[$0].loc, s) })
                            || implicitReads(f, op.opcode).contains(where: { overlaps($0, s) }) { read = true; break }
                    }
                    if read { break }
                }
                guard !read else { continue }
                for b in f.blocks.indices where reach[b] {
                    for id in f.blocks[b].ops where !f.ops[Int(id)].dead {
                        let op = f.ops[Int(id)]
                        if op.output >= 0, overlaps(f[op.output].loc, s), isDispatchOp(op.opcode), op.opcode != .load {
                            f.ops[Int(id)].dead = true
                        }
                    }
                }
            }
        }
        let headAddress = f.blocks[Int(d.head)].start
        let unrecovered = exits.count - recovered
        f.markDeobfuscationPass("flattening")
        f.noteDeobfuscation("flattening", headAddress,
                            "dispatcher on \(sName) (\(d.region.count) block\(d.region.count == 1 ? "" : "s")): \(recovered) transition\(recovered == 1 ? "" : "s") recovered"
                                + (unrecovered > 0 ? ", \(unrecovered) left" : "") + (gone ? ", dispatcher removed" : ""))
        for line in details.prefix(64) { f.noteDeobfuscation("flattening", headAddress, line) }
        f.deobfuscation!.stateTransitionsRecovered += recovered
        f.deobfuscation!.blocksRemoved += removed
        if gone { f.deobfuscation!.dispatchersRemoved += 1 }
    }

    static func hex(_ c: UInt64) -> String { "0x" + String(c, radix: 16) }
    static func hex(_ c: [UInt64]) -> String { c.count == 1 ? hex(c[0]) : "(" + c.map(hex).joined(separator: ", ") + ")" }

    /// Address of the instruction that leaves block `b` (its last live op).
    static func jumpAddress(_ f: NFunction, _ b: NBlockID) -> Address {
        f.lastLiveOp(b).map { f.ops[Int($0)].address } ?? f.blocks[Int(b)].start
    }

    /// Inserts the dispatcher's stores before `p`'s terminator (or at its end).
    static func replay(_ f: inout NFunction, _ stores: [Store], before p: NBlockID) {
        guard !stores.isEmpty else { return }
        let last = f.lastLiveOp(p)
        let terminator = last.map { [.branch, .cbranch, .branchind].contains(f.ops[Int($0)].opcode) } ?? false
        let address = last.map { f.ops[Int($0)].address } ?? f.blocks[Int(p)].start
        var ids: [NOpID] = []
        for s in stores {
            let a = f.constant(s.address, size: Int32(f.arch.pointerSize))
            let v = f.constant(s.value & nMask(s.size), size: s.size)
            ids.append(f.detachedOp(NOp(opcode: .store, output: -1, inputs: [s.space, a, v], address: address, block: p)))
        }
        if terminator, let last, let k = f.blocks[Int(p)].ops.firstIndex(of: last) {
            f.blocks[Int(p)].ops.insert(contentsOf: ids, at: k)
        } else {
            f.blocks[Int(p)].ops += ids
        }
    }

    /// Redirects the edge `p → x` to `p → t`.
    static func retarget(_ f: inout NFunction, _ p: NBlockID, from x: NBlockID, to t: NBlockID, _ at: [Address: NBlockID]) {
        let wasFall = f.blocks[Int(p)].fallthroughBlock == x
        if let last = f.lastLiveOp(p), f.branchTarget(last, at) == x {
            f.ops[Int(last)].inputs[0] = f.destination(t)
        }
        f.removeEdge(p, x)
        f.addEdge(p, t)
        if wasFall { f.blocks[Int(p)].fallthroughBlock = t }
    }

    /// Replaces `p`'s only edge (`p → x`) by `if (cond) goto taken; else goto fallthrough`.
    static func branchOn(_ f: inout NFunction, _ p: NBlockID, from x: NBlockID, cond: Varnode, taken: NBlockID, otherwise: NBlockID,
                         _ at: [Address: NBlockID]) -> Bool {
        let c = f.value(cond)
        let dest = f.destination(taken)
        if let last = f.lastLiveOp(p), f.ops[Int(last)].opcode == .branch {
            guard f.branchTarget(last, at) == x else { return false }
            f.ops[Int(last)].opcode = .cbranch
            f.ops[Int(last)].inputs = [dest, c]
        } else {
            guard f.blocks[Int(p)].fallthroughBlock == x else { return false }
            let address = f.lastLiveOp(p).map { f.ops[Int($0)].address } ?? f.blocks[Int(p)].start
            f.appendOp(NOp(opcode: .cbranch, inputs: [dest, c], address: address, block: p))
        }
        f.removeEdge(p, x)
        f.addEdge(p, taken)
        f.addEdge(p, otherwise)
        f.blocks[Int(p)].fallthroughBlock = otherwise
        return true
    }
}
