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
        var state: Varnode
        var region: Set<NBlockID>
        /// Locations the region writes.
        var written: [Varnode]
    }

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
    static func externalReads(_ f: NFunction, _ b: NBlockID, written: inout [Varnode]) -> [Varnode]? {
        var reads: [Varnode] = []
        var local: [Varnode] = []
        for id in f.liveOps(b) {
            let op = f.ops[Int(id)]
            guard isDispatchOp(op.opcode) else { return nil }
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
        guard let reads = externalReads(f, h, written: &written), reads.count == 1 else { return nil }
        let s = reads[0]
        let kind = f.arch.kind(of: s)
        guard kind == .register || kind == .stack || kind == .memory, !written.contains(where: { overlaps($0, s) }) else { return nil }
        // A stack slot whose address is taken may change behind our back.
        if kind == .stack, f.values.contains(where: { $0.loc.space == StackFramePass.addressOfSpace
            && Int64(bitPattern: $0.loc.offset) <= Int64(bitPattern: s.offset)
            && Int64(bitPattern: s.offset) - Int64(bitPattern: $0.loc.offset) < 0x100 }) { return nil }

        var region: Set<NBlockID> = [h]
        var changed = true
        while changed {
            changed = false
            for b in region {
                for x in f.blocks[Int(b)].succs where !region.contains(x) && x != h {
                    let blk = f.blocks[Int(x)]
                    guard !blk.preds.isEmpty, blk.preds.allSatisfy(region.contains), f.lastLiveOp(x) != nil else { continue }
                    var w = written
                    guard let r = externalReads(f, x, written: &w),
                          r.allSatisfy({ loc in loc == s || written.contains(where: { covers($0, loc) }) }),
                          !w.contains(where: { overlaps($0, s) }) else { continue }
                    // Ends in a branch (a block that falls out of the region is a case block).
                    if let l = f.lastLiveOp(x), case let o = f.ops[Int(l)].opcode, o != .branch && o != .cbranch && o != .branchind { continue }
                    written = w
                    region.insert(x)
                    changed = true
                }
            }
        }
        var exits = Set<NBlockID>()
        for b in region { for x in f.blocks[Int(b)].succs where !region.contains(x) { exits.insert(x) } }
        guard exits.count >= 2 else { return nil }
        return Dispatcher(head: h, state: s, region: region, written: written)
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
    static func target(_ f: NFunction, _ d: Dispatcher, _ c: UInt64, _ at: [Address: NBlockID]) -> NBlockID? {
        var exact = false
        return target(f, d, c, at, exact: &exact)
    }

    static func target(_ f: NFunction, _ d: Dispatcher, _ c: UInt64, _ at: [Address: NBlockID], exact: inout Bool) -> NBlockID? {
        var env = Env(constSpace: f.arch.constSpace)
        env.set(d.state, c)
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
                    if isStateTest(f, cur, op.inputs[1], d.state, c, taken: cv != 0) { exact = true }
                    if cv != 0 {
                        guard let t = f.branchTarget(id, at) else { return nil }
                        next = t
                        break ops
                    }
                case .branchind:
                    guard let a = env.get(f[op.inputs[0]].loc), let t = at[a] else { return nil }
                    next = t
                    break ops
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
    static func isStateTest(_ f: NFunction, _ b: NBlockID, _ cond: NValueID, _ s: Varnode, _ c: UInt64, taken: Bool) -> Bool {
        let loc = f[cond].loc
        guard let def = Array(f.liveOps(b)).last(where: { f.ops[Int($0)].output >= 0 && f[f.ops[Int($0)].output].loc == loc }) else { return false }
        let op = f.ops[Int(def)]
        guard (op.opcode == .intEqual && taken) || (op.opcode == .intNotEqual && !taken), op.inputs.count == 2 else { return false }
        let a = f[op.inputs[0]], k = f[op.inputs[1]]
        let (v, kc) = a.kind == .constant ? (k, a) : (a, k)
        return v.loc == s && kc.kind == .constant && kc.loc.offset & nMask(s.size) == c & nMask(s.size)
    }

    /// The state at the end of an edge's source block (and chain).
    enum Exit {
        case constant(UInt64)
        /// `cond ? t : f`, with `cond` readable at the end of the source block.
        case choice(cond: Varnode, t: UInt64, f: UInt64)
        case unknown
    }

    struct Choice {
        var cond: Varnode
        var t: UInt64
        var f: UInt64
    }

    /// Constant propagation through `blocks` (the source, then the chain), from `seed`.
    static func exit(_ f: NFunction, _ s: Varnode, _ blocks: [NBlockID], seed: UInt64?) -> (Exit, chainWrites: [Varnode]) {
        var env = Env(constSpace: f.arch.constSpace)
        if let seed { env.set(s, seed) }
        var choices: [Varnode: Choice] = [:]
        var chainWrites: [Varnode] = []
        func wrote(_ w: Varnode, inChain: Bool) {
            for (k, c) in choices where overlaps(k, w) || overlaps(c.cond, w) { choices[k] = nil }
            if inChain, !chainWrites.contains(w) { chainWrites.append(w) }
        }
        for (i, b) in blocks.enumerated() {
            let inChain = i > 0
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
                if op.opcode == .select, op.inputs.count == 3 {
                    let tv = env.get(f[op.inputs[1]].loc), fv = env.get(f[op.inputs[2]].loc)
                    if let cv = env.get(f[op.inputs[0]].loc), let r = cv & 1 != 0 ? tv : fv {
                        wrote(out, inChain: inChain); env.set(out, r)
                    } else if let tv, let fv, tv == fv {
                        wrote(out, inChain: inChain); env.set(out, tv)
                    } else if let tv, let fv, f[op.inputs[0]].kind != .constant {
                        let cond = f[op.inputs[0]].loc
                        wrote(out, inChain: inChain); env.kill(out)
                        if !overlaps(cond, out) { choices[out] = Choice(cond: cond, t: tv, f: fv) }
                    } else {
                        wrote(out, inChain: inChain); env.kill(out)
                    }
                    continue
                }
                if op.opcode == .copy, case let src = f[op.inputs[0]].loc, let c = choices[src] {
                    wrote(out, inChain: inChain); env.kill(out)
                    if !overlaps(c.cond, out) { choices[out] = c }
                    continue
                }
                let x = eval(f, op, env, memory: false)
                wrote(out, inChain: inChain)
                if let x { env.set(out, x) } else { env.kill(out) }
            }
        }
        if let c = env.get(s) { return (.constant(c), chainWrites) }
        if let c = choices[s], !chainWrites.contains(where: { overlaps($0, c.cond) }) {
            return (.choice(cond: c.cond, t: c.t, f: c.f), chainWrites)
        }
        return (.unknown, chainWrites)
    }

    // MARK: Liveness

    /// Locations live on entry to each block (by overlap; calls and returns read nothing here).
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

    static func recover(_ f: inout NFunction, _ d: Dispatcher) {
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
        let sName = NDeobfuscationText.name(f, f.values.firstIndex { $0.loc == d.state && $0.version < 0 }.map(NValueID.init) ?? -1)

        // States the dispatcher is entered with (to seed blocks only the dispatcher reaches).
        var exits: [(Edge, Exit, [Varnode])] = edges.map { e in
            let (x, w) = exit(f, d.state, [e.source] + e.chain, seed: nil)
            return (e, x, w)
        }
        var states = Set<UInt64>()
        for (_, x, _) in exits {
            switch x {
            case .constant(let c): states.insert(c)
            case .choice(_, let t, let fv): states.insert(t); states.insert(fv)
            case .unknown: break
            }
        }
        // Blocks only one known state reaches, through an equality test on it.
        var selected: [NBlockID: [UInt64]] = [:]
        for c in states {
            var exact = false
            if let t = target(f, d, c, at, exact: &exact) { selected[t, default: []].append(exact ? c : .max) }
        }
        selected = selected.filter { !$0.value.contains(.max) }
        for i in exits.indices {
            guard case .unknown = exits[i].1 else { continue }
            let p = exits[i].0.source
            guard f.blocks[Int(p)].preds.allSatisfy(d.region.contains), let ks = selected[p], ks.count == 1 else { continue }
            let (x, w) = exit(f, d.state, [p] + exits[i].0.chain, seed: ks[0])
            exits[i] = (exits[i].0, x, w)
        }

        func safe(_ t: NBlockID, _ chainWrites: [Varnode]) -> Bool {
            let skipped = d.written + chainWrites
            return !liveIn[Int(t)].contains { loc in skipped.contains { overlaps($0, loc) } }
        }

        // Plan first: a real dispatcher has several constant transitions; a loop entered once
        // with a constant (an ordinary counted loop) is left alone.
        enum Action {
            case retarget(Edge, NBlockID, String)
            case branch(Edge, Varnode, NBlockID, NBlockID, String)
        }
        var plan: [Action] = []
        for (e, x, chainWrites) in exits {
            let from = f.blocks[Int(e.source)].start.hex
            switch x {
            case .constant(let c):
                guard let t = target(f, d, c, at), safe(t, chainWrites) else { continue }
                plan.append(.retarget(e, t, "\(from): \(sName) = \(hex(c)) → \(f.blocks[Int(t)].start.hex)"))
            case .choice(let cond, let tv, let fv):
                guard let ta = target(f, d, tv, at), let tb = target(f, d, fv, at),
                      safe(ta, chainWrites), safe(tb, chainWrites),
                      f.blocks[Int(e.source)].succs == [e.first] else { continue }
                let text = "\(from): \(sName) = cond ? \(hex(tv)) : \(hex(fv)) → \(f.blocks[Int(ta)].start.hex) / \(f.blocks[Int(tb)].start.hex)"
                plan.append(ta == tb ? .retarget(e, ta, text) : .branch(e, cond, ta, tb, text))
            case .unknown:
                continue
            }
        }
        guard plan.count >= 2 else { return }
        var recovered = 0
        var details: [String] = []
        for a in plan {
            switch a {
            case .retarget(let e, let t, let text):
                retarget(&f, e.source, from: e.first, to: t, at)
                recovered += 1
                details.append(text)
            case .branch(let e, let cond, let ta, let tb, let text):
                guard branchOn(&f, e.source, from: e.first, cond: cond, taken: ta, otherwise: tb, at) else { continue }
                recovered += 1
                details.append(text)
            }
        }
        guard recovered > 0 else { return }
        let removed = f.removeUnreachableBlocks()
        let reach = f.reachableBlocks()
        let gone = d.region.allSatisfy { !reach[Int($0)] }
        // The state's writes are dead once nothing reads it.
        if gone {
            var read = false
            for b in f.blocks.indices where reach[b] {
                for id in f.liveOps(NBlockID(b)) {
                    let op = f.ops[Int(id)]
                    if valueInputs(f, op).contains(where: { $0 >= 0 && overlaps(f[$0].loc, d.state) }) { read = true; break }
                }
                if read { break }
            }
            if !read {
                for b in f.blocks.indices where reach[b] {
                    for id in f.blocks[b].ops where !f.ops[Int(id)].dead {
                        let op = f.ops[Int(id)]
                        if op.output >= 0, overlaps(f[op.output].loc, d.state), isDispatchOp(op.opcode), op.opcode != .load {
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
