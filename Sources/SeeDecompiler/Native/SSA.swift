public import SeeCore
public import SeeSleigh

// SSA for the native decompiler.
//
//   SSAPass       dominators (Cooper–Harvey–Kennedy), semi-pruned phi placement, renaming
//   SimplifyPass  (Simplify.swift) propagation, folding, flag idioms, dead code
//   CoalescePass  back out of SSA: every version of a storage group prints under one name; a use
//                 that would read a clobbered name gets a copy (`x0_1 = x0`) instead
//
// Register and temp varnodes take part; memory, stack and >8-byte (vector) registers stay as
// they are. Overlapping registers (w0/x0, eax/rax) form one storage group: a narrow read becomes
// SUBPIECE of the group, a narrow write merges into it. Calls clobber caller-saved groups
// (INDIRECT ops after the call), read argument registers and returns read the return register
// (extra inputs appended to the CALL/RETURN op; lowering ignores them).
//
// Every pass is linear or near-linear in ops + blocks, uses arrays indexed by ids, and bails out
// (warning, pipeline continues without SSA) above `NSSALimits`.

public enum NSSALimits {
    public static let maxOps = 400_000
    public static let maxBlocks = 40_000
    /// Phi budget (groups × blocks with a phi) before SSA gives up.
    public static let maxPhis = 400_000
}

// MARK: Storage groups

/// Register/temp storage split into non-overlapping groups. A group's span covers every varnode
/// that overlaps it; values index groups through `groupOf`.
public struct NStorage: Sendable {
    /// Value → group (-1 = constant, memory or other).
    public private(set) var groupOf: [Int32]
    public private(set) var spans: [Varnode] = []
    /// Too wide to track (vector registers): left out of SSA.
    public private(set) var opaque: [Bool] = []
    public private(set) var isTemp: [Bool] = []
    public var count: Int { spans.count }

    public init(_ f: NFunction) {
        let vals = f.values
        groupOf = Array(repeating: -1, count: vals.count)
        var ids: [Int32] = []
        ids.reserveCapacity(vals.count / 2)
        // Register values bound to a variable (ABI parameter entry values) are fixed leaves,
        // not storage: SSA leaves them alone and they never conflict with the register.
        var bound = [Bool](repeating: false, count: vals.count)
        for k in f.variableOf.keys where k >= 0 && Int(k) < vals.count { bound[Int(k)] = true }
        for i in vals.indices where (vals[i].kind == .register || vals[i].kind == .temp) && !bound[i] { ids.append(Int32(i)) }
        ids.sort { a, b in
            let x = vals[Int(a)].loc, y = vals[Int(b)].loc
            if x.space != y.space { return x.space < y.space }
            if x.offset != y.offset { return x.offset < y.offset }
            return x.size > y.size
        }
        var g: Int32 = -1
        var space: Int32 = 0
        var start: UInt64 = 0
        var end: UInt64 = 0
        var temp = false
        func close() {
            guard g >= 0 else { return }
            spans.append(Varnode(space: space, offset: start, size: Int32(truncatingIfNeeded: end &- start)))
            opaque.append(end &- start > 8)
            isTemp.append(temp)
        }
        for id in ids {
            let l = vals[Int(id)].loc
            let e = l.offset &+ UInt64(max(l.size, 1))
            if g >= 0, l.space == space, l.offset < end {
                if e > end { end = e }
            } else {
                close()
                g += 1
                space = l.space
                start = l.offset
                end = e
                temp = vals[Int(id)].kind == .temp
            }
            groupOf[Int(id)] = g
        }
        close()
    }

    /// Group of any value (-1 for constants, memory, and values made after this was built).
    @inline(__always) public func group(_ v: NValueID) -> Int32 {
        v >= 0 && Int(v) < groupOf.count ? groupOf[Int(v)] : -1
    }

    /// Group of a value that SSA renames (-1 otherwise).
    @inline(__always) public func renamable(_ v: NValueID) -> Int32 {
        guard v >= 0, Int(v) < groupOf.count else { return -1 }
        let g = groupOf[Int(v)]
        return g >= 0 && !opaque[Int(g)] ? g : -1
    }

    @inline(__always) public func isWhole(_ f: NFunction, _ v: NValueID) -> Bool {
        f.values[Int(v)].loc == spans[Int(groupOf[Int(v)])]
    }

    /// The group whose span is exactly the named register (lower-case compare), if any.
    func group(named n: String, _ f: NFunction) -> Int32? {
        for (i, s) in spans.enumerated() where !opaque[i] && !isTemp[i] {
            if f.arch.registerNames[s]?.lowercased() == n { return Int32(i) }
        }
        return nil
    }
}

// MARK: Calling-convention facts

/// Conservative per-architecture register roles (the ABI pass refines calls and returns).
struct NRegisterRoles {
    /// Groups a call may clobber (every non-temp register group that is not callee-saved).
    var clobbered: [Int32] = []
    var isClobbered: [Bool]
    /// Argument registers in order, returns' result register.
    var args: [Int32] = []
    var rets: [Int32] = []

    init(_ f: NFunction, _ st: NStorage) {
        isClobbered = Array(repeating: false, count: st.count)
        let callee: Set<String>
        let argNames: [String]
        let retNames: [String]
        if f.arch.isAArch64 {
            callee = ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "fp", "sp"]
            argNames = (0...7).map { "x\($0)" }
            retNames = ["x0"]
        } else if f.arch.pointerSize == 8 {
            callee = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"]
            argNames = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            retNames = ["rax"]
        } else {
            callee = ["ebx", "esi", "edi", "ebp", "esp"]
            argNames = []
            retNames = ["eax"]
        }
        let sp = f.arch.stackPointer
        for i in 0..<st.count where !st.opaque[i] && !st.isTemp[i] {
            let span = st.spans[i]
            if let sp, span.space == sp.space, sp.offset >= span.offset, sp.offset < span.offset + UInt64(span.size) { continue }
            if let n = f.arch.registerNames[span]?.lowercased(), callee.contains(n) { continue }
            clobbered.append(Int32(i))
            isClobbered[i] = true
        }
        args = argNames.compactMap { st.group(named: $0, f) }
        rets = retNames.compactMap { st.group(named: $0, f) }
    }
}

// MARK: Dominators

/// Dominator tree over the blocks plus a virtual root (index `n`) that precedes the entry block
/// and every block the entry cannot reach, so unreachable code (landing pads, unresolved jump
/// targets) gets SSA too.
public struct NDominators: Sendable {
    public let n: Int
    /// Immediate dominator per block (`n` = virtual root).
    public private(set) var idom: [Int32]
    public private(set) var isRoot: [Bool]
    /// Dominance frontier per block.
    public private(set) var frontier: [[Int32]]
    /// Dominator-tree preorder walk: `b` enters block b, `~b` leaves it.
    public private(set) var walk: [Int32] = []

    public init(_ f: NFunction) {
        let n = f.blocks.count
        self.n = n
        let root = Int32(n)
        var isRoot = [Bool](repeating: false, count: n)
        // Reverse postorder from each root (entry first).
        var postorder: [Int32] = []
        postorder.reserveCapacity(n + 1)
        var visited = [Bool](repeating: false, count: n)
        var stack: [(Int32, Int32)] = []
        func dfs(_ r: Int) {
            visited[r] = true
            isRoot[r] = true
            stack.append((Int32(r), 0))
            while let (b, i) = stack.last {
                let succs = f.blocks[Int(b)].succs
                if Int(i) < succs.count {
                    stack[stack.count - 1].1 = i + 1
                    let s = Int(succs[Int(i)])
                    if !visited[s] { visited[s] = true; stack.append((Int32(s), 0)) }
                } else {
                    postorder.append(b)
                    stack.removeLast()
                }
            }
        }
        if n > 0 { dfs(Int(f.entry)) }
        for b in 0..<n where !visited[b] { dfs(b) }
        postorder.append(root)
        var rpoNum = [Int32](repeating: 0, count: n + 1)
        let rpo = Array(postorder.reversed())
        for (i, b) in rpo.enumerated() { rpoNum[Int(b)] = Int32(i) }

        // Cooper–Harvey–Kennedy.
        var idom = [Int32](repeating: -1, count: n + 1)
        idom[n] = root
        func intersect(_ x: Int32, _ y: Int32) -> Int32 {
            var a = x, b = y
            while a != b {
                while rpoNum[Int(a)] > rpoNum[Int(b)] { a = idom[Int(a)] }
                while rpoNum[Int(b)] > rpoNum[Int(a)] { b = idom[Int(b)] }
            }
            return a
        }
        var changed = true
        while changed {
            changed = false
            for b in rpo.dropFirst() {
                var new: Int32 = isRoot[Int(b)] ? root : -1
                for p in f.blocks[Int(b)].preds where idom[Int(p)] >= 0 {
                    new = new < 0 ? p : intersect(p, new)
                }
                if new >= 0, idom[Int(b)] != new { idom[Int(b)] = new; changed = true }
            }
        }
        self.idom = idom
        self.isRoot = isRoot

        // Dominance frontiers.
        var df = [[Int32]](repeating: [], count: n)
        for b in 0..<n {
            let preds = f.blocks[b].preds
            guard preds.count + (isRoot[b] ? 1 : 0) >= 2 else { continue }
            for p in preds {
                var r = p
                while r != idom[b], r != root {
                    if df[Int(r)].last != Int32(b) { df[Int(r)].append(Int32(b)) }
                    r = idom[Int(r)]
                }
            }
        }
        frontier = df

        // Children (CSR) and the preorder walk.
        var count = [Int32](repeating: 0, count: n + 2)
        for b in 0..<n { count[Int(idom[b]) + 1] += 1 }
        for i in 0..<(n + 1) { count[i + 1] += count[i] }
        var fill = count
        var children = [Int32](repeating: 0, count: n)
        for b in rpo where Int(b) < n {
            let p = Int(idom[Int(b)])
            children[Int(fill[p])] = b
            fill[p] += 1
        }
        var w: [Int32] = []
        w.reserveCapacity(2 * n)
        var st: [(Int32, Int32)] = [(root, count[n])]
        while let (b, i) = st.last {
            if i < count[Int(b) + 1] {
                st[st.count - 1].1 = i + 1
                let c = children[Int(i)]
                w.append(c)
                st.append((c, count[Int(c)]))
            } else {
                if b != root { w.append(~b) }
                st.removeLast()
            }
        }
        walk = w
    }
}

// MARK: Shared helpers

extension NFunction {
    /// Appends an op without placing it in a block (callers splice it into `blocks[b].ops`).
    @inline(__always) mutating func detachedOp(_ op: NOp) -> NOpID {
        ops.append(op)
        return NOpID(ops.count - 1)
    }

    /// A fresh single-def temp (pass-made), named after its value id so it never collides.
    mutating func freshTemp(size: Int32, def: NOpID) -> NValueID {
        let off = 0x1000_0000 &+ UInt64(values.count) &* 0x10
        return newValue(Varnode(space: arch.tempSpace, offset: off, size: size), version: 0, def: def)
    }

    /// Copies the SSA ids of call arguments and return values (extra op inputs) back into
    /// `calls` / `returns`, which lowering prints from.
    mutating func syncCallInputs() {
        for (id, c) in calls {
            let op = ops[Int(id)]
            if op.inputs.count == c.args.count + 1 { calls[id]?.args = Array(op.inputs.dropFirst()) }
        }
        for (id, _) in returns {
            let op = ops[Int(id)]
            if op.inputs.count == 2 { returns[id] = op.inputs[1] }
        }
    }

    /// Whether input `i` of `op` is printed by lowering (so it may be folded or propagated into).
    func printsInput(_ id: NOpID, _ i: Int) -> Bool {
        switch ops[Int(id)].opcode {
        case .multiequal, .indirect: false
        case .call: i >= 1 && calls[id] != nil
        case .callind: i == 0 || calls[id] != nil
        case .return: i >= 1 && returns[id] != nil
        default: true
        }
    }

    /// Ops that sit in an instruction with p-code-relative branches: their order is not straight
    /// line, so dataflow passes must neither move, simplify nor remove them.
    func pinnedOps() -> [Bool] {
        var pinned = [Bool](repeating: false, count: ops.count)
        for b in blocks {
            var k = 0
            let ids = b.ops
            while k < ids.count {
                let a = ops[Int(ids[k])].address
                var e = k
                var relative = false
                while e < ids.count, ops[Int(ids[e])].address == a {
                    let op = ops[Int(ids[e])]
                    if (op.opcode == .branch || op.opcode == .cbranch), !op.inputs.isEmpty,
                       values[Int(op.inputs[0])].kind == .constant { relative = true }
                    e += 1
                }
                if relative { for j in k..<e { pinned[Int(ids[j])] = true } }
                k = e
            }
        }
        return pinned
    }
}

@inline(__always) func nMask(_ size: Int32) -> UInt64 { size >= 8 ? .max : (UInt64(1) << (UInt64(max(size, 0)) * 8)) &- 1 }

// MARK: SSA construction

/// Builds SSA over register and temp storage. Skips (with a warning) functions over the limits
/// and architectures without calling-convention facts; later passes then fall back to the
/// per-instruction temp fold.
public struct SSAPass: NativePass {
    public let name = "ssa"
    public init() {}

    public func run(_ f: inout NFunction) {
        guard !f.isSSA, !f.blocks.isEmpty, f.arch.isAArch64 || f.arch.isX86 else { return }
        guard f.ops.count <= NSSALimits.maxOps, f.blocks.count <= NSSALimits.maxBlocks else {
            f.warnings.append("dataflow skipped: \(f.ops.count) ops / \(f.blocks.count) blocks over the SSA limit")
            return
        }
        let st = NStorage(f)
        let roles = NRegisterRoles(f, st)
        let dom = NDominators(f)
        let G = st.count
        let nb = f.blocks.count

        // 1. Which groups are read before written in some block (need phis), and where defined.
        var global = [Bool](repeating: false, count: G)
        var everRead = [Bool](repeating: false, count: G)
        var defBlocks = [[Int32]](repeating: [], count: G)
        var stamp = [Int32](repeating: -1, count: G)
        for b in 0..<nb {
            let bb = Int32(b)
            @inline(__always) func read(_ g: Int32) {
                everRead[Int(g)] = true
                if stamp[Int(g)] != bb { global[Int(g)] = true }
            }
            @inline(__always) func def(_ g: Int32) {
                if stamp[Int(g)] != bb { stamp[Int(g)] = bb; defBlocks[Int(g)].append(bb) }
            }
            for id in f.blocks[b].ops {
                let op = f.ops[Int(id)]
                if op.dead { continue }
                for v in op.inputs { let g = st.renamable(v); if g >= 0 { read(g) } }
                switch op.opcode {
                case .call, .callind:
                    if let c = f.calls[id] {
                        for v in c.args { let g = st.renamable(v); if g >= 0 { read(g) } }
                    } else {
                        for g in roles.args { read(g) }
                    }
                    for g in roles.clobbered { def(g) }
                case .return:
                    if let r = f.returns[id] {
                        let g = st.renamable(r)
                        if g >= 0 { read(g) }
                    } else {
                        for g in roles.rets { read(g) }
                    }
                default: break
                }
                if op.output >= 0 {
                    let g = st.renamable(op.output)
                    if g >= 0 {
                        if !st.isTemp[Int(g)], !st.isWhole(f, op.output) { read(g) }
                        def(g)
                    }
                }
            }
        }
        let clobbers = roles.clobbered.filter { everRead[Int($0)] }

        // 2. Phi placement on the iterated dominance frontier of each global group's defs.
        var phiGroups = [[Int32]](repeating: [], count: nb)
        var hasPhi = [Int32](repeating: -1, count: nb)
        var queued = [Int32](repeating: -1, count: nb)
        var work: [Int32] = []
        var phiCount = 0
        for g in 0..<G where global[g] {
            let gg = Int32(g)
            work.removeAll(keepingCapacity: true)
            for b in defBlocks[g] { queued[Int(b)] = gg; work.append(b) }
            while let x = work.popLast() {
                for y in dom.frontier[Int(x)] where hasPhi[Int(y)] != gg {
                    hasPhi[Int(y)] = gg
                    phiGroups[Int(y)].append(gg)
                    phiCount += 1
                    if queued[Int(y)] != gg { queued[Int(y)] = gg; work.append(y) }
                }
            }
            if phiCount > NSSALimits.maxPhis {
                f.warnings.append("dataflow skipped: more than \(NSSALimits.maxPhis) phi nodes")
                return
            }
        }
        var phiOps = [[NOpID]](repeating: [], count: nb)
        for b in 0..<nb where !phiGroups[b].isEmpty {
            let n = f.blocks[b].preds.count + (dom.isRoot[b] ? 1 : 0)
            for _ in phiGroups[b] {
                phiOps[b].append(f.detachedOp(NOp(opcode: .multiequal, inputs: Array(repeating: -1, count: n),
                                                  address: f.blocks[b].start, block: Int32(b))))
            }
        }

        // 3. Renaming along the dominator tree.
        var stacks = [[NValueID]](repeating: [], count: G)
        var inputVersion = [NValueID](repeating: -1, count: G)
        var nextVersion = [Int32](repeating: 1, count: G)
        var log: [Int32] = []
        var marks: [Int] = []
        // Per-block CSE of narrow reads: the last SUBPIECE made per group (block, source, loc).
        var subBlock = [Int32](repeating: -1, count: G)
        var subSource = [NValueID](repeating: -1, count: G)
        var subLoc = [Varnode](repeating: Varnode(space: -1, offset: 0, size: 0), count: G)
        var subTemp = [NValueID](repeating: -1, count: G)
        func top(_ g: Int32) -> NValueID {
            if let t = stacks[Int(g)].last { return t }
            if inputVersion[Int(g)] < 0 { inputVersion[Int(g)] = f.newValue(st.spans[Int(g)], version: 0, def: -1) }
            return inputVersion[Int(g)]
        }
        func fresh(_ g: Int32, _ def: NOpID) -> NValueID {
            let v = f.newValue(st.spans[Int(g)], version: nextVersion[Int(g)], def: def)
            nextVersion[Int(g)] += 1
            stacks[Int(g)].append(v)
            log.append(g)
            return v
        }
        for e in dom.walk {
            if e < 0 {
                let m = marks.removeLast()
                while log.count > m { stacks[Int(log.removeLast())].removeLast() }
                continue
            }
            let b = Int(e)
            marks.append(log.count)
            for (k, g) in phiGroups[b].enumerated() {
                let pid = phiOps[b][k]
                if dom.isRoot[b] { let t = top(g); f.ops[Int(pid)].inputs[f.ops[Int(pid)].inputs.count - 1] = t }
                f.ops[Int(pid)].output = fresh(g, pid)
            }
            var out = phiOps[b]
            out.reserveCapacity(out.count + f.blocks[b].ops.count + 8)
            for id in f.blocks[b].ops {
                var op = f.ops[Int(id)]
                if op.dead { out.append(id); continue }
                func renameRead(_ v: NValueID) -> NValueID {
                    let g = st.renamable(v)
                    guard g >= 0 else { return v }
                    if st.isWhole(f, v) { return top(g) }
                    // Narrow read: SUBPIECE of the group.
                    let loc = f.values[Int(v)].loc
                    let src = top(g)
                    if subBlock[Int(g)] == Int32(b), subSource[Int(g)] == src, subLoc[Int(g)] == loc {
                        return subTemp[Int(g)]
                    }
                    let shift = f.constant(loc.offset &- st.spans[Int(g)].offset, size: 4)
                    let sid = f.detachedOp(NOp(opcode: .subpiece, inputs: [src, shift], address: op.address, block: Int32(b)))
                    let t = f.freshTemp(size: loc.size, def: sid)
                    f.ops[Int(sid)].output = t
                    out.append(sid)
                    subBlock[Int(g)] = Int32(b); subSource[Int(g)] = src; subLoc[Int(g)] = loc; subTemp[Int(g)] = t
                    return t
                }
                for i in op.inputs.indices { op.inputs[i] = renameRead(op.inputs[i]) }
                // Calls read their arguments (the ABI pass's, else every argument register);
                // returns read the return value. They ride along as extra inputs.
                switch op.opcode {
                case .call, .callind:
                    if let c = f.calls[id] {
                        for v in c.args { op.inputs.append(renameRead(v)) }
                    } else {
                        for g in roles.args { op.inputs.append(top(g)) }
                    }
                case .return:
                    if let r = f.returns[id] { op.inputs.append(renameRead(r)) }
                    else { for g in roles.rets { op.inputs.append(top(g)) } }
                default: break
                }
                var after: [NOpID] = []
                if op.output >= 0, case let g = st.renamable(op.output), g >= 0 {
                    if st.isWhole(f, op.output) {
                        op.output = fresh(g, id)
                    } else {
                        // Narrow write: compute into a temp, then merge into the group.
                        let loc = f.values[Int(op.output)].loc
                        let span = st.spans[Int(g)]
                        let shift = loc.offset &- span.offset
                        let t = f.freshTemp(size: loc.size, def: id)
                        op.output = t
                        var val = t
                        if loc.size < span.size {
                            let z = f.detachedOp(NOp(opcode: .intZext, inputs: [t], address: op.address, block: Int32(b)))
                            val = f.freshTemp(size: span.size, def: z)
                            f.ops[Int(z)].output = val
                            after.append(z)
                        }
                        if shift > 0 {
                            let c = f.constant(shift * 8, size: 4)
                            let s = f.detachedOp(NOp(opcode: .intLeft, inputs: [val, c], address: op.address, block: Int32(b)))
                            val = f.freshTemp(size: span.size, def: s)
                            f.ops[Int(s)].output = val
                            after.append(s)
                        }
                        if st.isTemp[Int(g)] {
                            // SLEIGH temps are instruction-local: no merge with a stale value.
                            let c = f.detachedOp(NOp(opcode: .copy, inputs: [val], address: op.address, block: Int32(b)))
                            f.ops[Int(c)].output = fresh(g, c)
                            after.append(c)
                        } else {
                            let keep = ~((nMask(loc.size) << (shift * 8))) & nMask(span.size)
                            let m = f.constant(keep, size: span.size)
                            let a = f.detachedOp(NOp(opcode: .intAnd, inputs: [top(g), m], address: op.address, block: Int32(b)))
                            let av = f.freshTemp(size: span.size, def: a)
                            f.ops[Int(a)].output = av
                            let o = f.detachedOp(NOp(opcode: .intOr, inputs: [av, val], address: op.address, block: Int32(b)))
                            f.ops[Int(o)].output = fresh(g, o)
                            after.append(a)
                            after.append(o)
                        }
                    }
                }
                f.ops[Int(id)] = op
                out.append(id)
                out.append(contentsOf: after)
                if op.opcode == .call || op.opcode == .callind {
                    let ref = f.constant(UInt64(id), size: 4)
                    let result = f.calls[id]?.result ?? -1
                    let resultGroup = result >= 0 ? st.renamable(result) : -1
                    for g in clobbers {
                        let iop = f.detachedOp(NOp(opcode: .indirect, inputs: [ref], address: op.address, block: Int32(b)))
                        let v = fresh(g, iop)
                        f.ops[Int(iop)].output = v
                        out.append(iop)
                        // The call defines its result: the clobber of the result's register.
                        if g == resultGroup { f.calls[id]?.result = v }
                    }
                }
            }
            f.blocks[b].ops = out
            for s in f.blocks[b].succs where !phiGroups[Int(s)].isEmpty {
                guard let j = f.blocks[Int(s)].preds.firstIndex(of: Int32(b)) else { continue }
                for (k, g) in phiGroups[Int(s)].enumerated() {
                    let t = top(g)
                    f.ops[Int(phiOps[Int(s)][k])].inputs[j] = t
                }
            }
        }
        f.isSSA = true
        f.syncCallInputs()
    }
}

// MARK: Out of SSA

/// Leaves the IR lowerable: every version of a storage group prints under the group's name, a
/// use that would see a clobbered name reads a copy made right after its def instead, and
/// single-use defs fold into their use (`fold`). Runs last among the IR passes.
public struct CoalescePass: NativePass {
    public let name = "coalesce"
    public init() {}

    public func run(_ f: inout NFunction) {
        guard f.isSSA else { TempFoldPass().run(&f); return }
        for i in f.ops.indices where f.ops[i].fold { f.ops[i].fold = false }
        let st = NStorage(f)
        let dom = NDominators(f)
        let G = st.count
        resolveConflicts(&f, st, dom, G)
        // One name per group: versions back to 0 except the copies made above.
        for i in f.values.indices where f.values[i].version >= 0 && f.values[i].version < Int32.max / 2 {
            f.values[i].version = 0
        }
        for i in f.values.indices where f.values[i].version >= Int32.max / 2 {
            f.values[i].version -= Int32.max / 2
        }
        NFolder.markFolds(&f)
        f.syncCallInputs()
    }

    /// Walks the dominator tree tracking which version each group's name holds; a use of any
    /// other version gets a copy of it taken where it was still current.
    private func resolveConflicts(_ f: inout NFunction, _ st: NStorage, _ dom: NDominators, _ G: Int) {
        var stacks = [[NValueID]](repeating: [], count: G)
        var log: [Int32] = []
        var marks: [Int] = []
        var needsCopy = [Bool](repeating: false, count: f.values.count)
        var conflicts: [(op: NOpID, index: Int32, value: NValueID)] = []
        @inline(__always) func current(_ v: NValueID, _ g: Int32) -> Bool {
            if let t = stacks[Int(g)].last { return t == v }
            return f.values[Int(v)].def < 0
        }
        for e in dom.walk {
            if e < 0 {
                let m = marks.removeLast()
                while log.count > m { stacks[Int(log.removeLast())].removeLast() }
                continue
            }
            let b = Int(e)
            marks.append(log.count)
            for id in f.blocks[b].ops {
                let op = f.ops[Int(id)]
                let isPhi = op.opcode == .multiequal
                if op.dead, !isPhi, op.opcode != .indirect { continue }
                if !op.dead, !isPhi {
                    let first = op.opcode == .return ? 1 : 0
                    if first < op.inputs.count {
                        for i in first..<op.inputs.count {
                            let v = op.inputs[i]
                            let g = st.renamable(v)
                            guard g >= 0, f.values[Int(v)].version >= 0, !current(v, g) else { continue }
                            // Input versions outside the entry's subtree: the name is all we have.
                            if f.values[Int(v)].def < 0 && stacks[Int(g)].isEmpty { continue }
                            needsCopy[Int(v)] = true
                            conflicts.append((id, Int32(i), v))
                        }
                    }
                }
                if op.output >= 0 {
                    let g = st.renamable(op.output)
                    if g >= 0 { stacks[Int(g)].append(op.output); log.append(g) }
                }
            }
            for s in f.blocks[b].succs {
                guard let j = f.blocks[Int(s)].preds.firstIndex(of: Int32(b)) else { continue }
                for id in f.blocks[Int(s)].ops {
                    let op = f.ops[Int(id)]
                    guard op.opcode == .multiequal else { break }
                    guard !op.dead, j < op.inputs.count else { continue }
                    let v = op.inputs[j]
                    let g = st.renamable(v)
                    if g >= 0, v >= 0, !current(v, g) {
                        f.warnings.append("phi input not current at \(f.blocks[b].end.hex); names may be stale")
                    }
                }
            }
        }
        guard !conflicts.isEmpty else { return }

        // One copy per conflicting value, right after its def (after the phis / the call's INDIRECTs).
        var copyOf = [NValueID](repeating: -1, count: f.values.count)
        var nextName = [Int32](repeating: 1, count: G)
        var insertAfter: [NOpID: [NOpID]] = [:]
        var atBlockStart: [Int32: [NOpID]] = [:]
        for v in 0..<needsCopy.count where needsCopy[v] {
            let g = st.groupOf[v]
            let def = f.values[v].def
            let block: Int32 = def >= 0 ? f.ops[Int(def)].block : f.entry
            let addr = def >= 0 ? f.ops[Int(def)].address : f.blocks[Int(block)].start
            let cid = f.detachedOp(NOp(opcode: .copy, inputs: [NValueID(v)], address: addr, block: block))
            // Copies keep a distinct name: version offset by Int32.max/2 survives the reset.
            let c = f.newValue(st.spans[Int(g)], version: Int32.max / 2 + nextName[Int(g)], def: cid)
            nextName[Int(g)] += 1
            f.ops[Int(cid)].output = c
            copyOf[v] = c
            if def >= 0, f.ops[Int(def)].opcode != .multiequal {
                var anchor = def
                if f.ops[Int(def)].opcode == .indirect, case let call = NOpID(f.values[Int(f.ops[Int(def)].inputs[0])].loc.offset) {
                    anchor = call
                }
                insertAfter[anchor, default: []].append(cid)
            } else {
                atBlockStart[block, default: []].append(cid)
            }
        }
        for (op, i, v) in conflicts { f.ops[Int(op)].inputs[Int(i)] = copyOf[Int(v)] }
        var touched = Set<Int32>()
        for k in insertAfter.keys { touched.insert(f.ops[Int(k)].block) }
        for k in atBlockStart.keys { touched.insert(k) }
        for b in touched {
            var out: [NOpID] = []
            let ids = f.blocks[Int(b)].ops
            out.reserveCapacity(ids.count + 4)
            var k = 0
            while k < ids.count, f.ops[Int(ids[k])].opcode == .multiequal { out.append(ids[k]); k += 1 }
            out.append(contentsOf: atBlockStart[b] ?? [])
            while k < ids.count {
                let id = ids[k]
                out.append(id)
                k += 1
                if f.ops[Int(id)].opcode == .call || f.ops[Int(id)].opcode == .callind {
                    // Clobbers belong to the call: copies of them go after its INDIRECTs.
                    while k < ids.count, f.ops[Int(ids[k])].opcode == .indirect { out.append(ids[k]); k += 1 }
                }
                if let extra = insertAfter[id] { out.append(contentsOf: extra) }
            }
            f.blocks[Int(b)].ops = out
        }
    }
}
