public import SeeCore
public import SeeSleigh

// Shared pieces of the deobfuscation passes (MBAPass, OpaquePredicatePass, UnflattenPass):
// pipeline wiring, the per-function report, and CFG edits that keep `succs`/`preds`,
// `fallthroughBlock` and (in SSA) phi inputs consistent.

extension NPipeline {
    /// This pipeline with the deobfuscation passes `options` asks for:
    ///   - `UnflattenPass` right after `StackFramePass` (pre-SSA, where stack slots are values and
    ///     edges can be redirected without phi bookkeeping),
    ///   - `MBAPass` and `OpaquePredicatePass` after the first `SimplifyPass` (SSA, constants
    ///     propagated), followed by another `SimplifyPass` that drops what they left dead.
    public func deobfuscating(_ options: DeobfuscationOptions) -> NPipeline {
        guard !options.isEmpty else { return self }
        var passes: [any NativePass] = []
        var sawSimplify = false
        for p in irPasses {
            passes.append(p)
            if p is StackFramePass, options.contains(.flattening) { passes.append(UnflattenPass()) }
            if p is SimplifyPass, !sawSimplify {
                sawSimplify = true
                if options.contains(.mba) { passes.append(MBAPass()) }
                if options.contains(.opaquePredicates) { passes.append(OpaquePredicatePass()) }
                if options.contains(.mba) || options.contains(.opaquePredicates) { passes.append(SimplifyPass()) }
            }
        }
        // Pipelines without a stack-frame pass still get unflattening, first.
        if options.contains(.flattening), !irPasses.contains(where: { $0 is StackFramePass }) {
            passes.insert(UnflattenPass(), at: 0)
        }
        return NPipeline(irPasses: passes, structurer: structurer, astPasses: astPasses)
    }
}

extension NFunction {
    /// Records a change in the deobfuscation report (created on first use).
    mutating func noteDeobfuscation(_ pass: String, _ address: Address, _ detail: String) {
        if deobfuscation == nil { deobfuscation = DeobfuscationReport() }
        deobfuscation!.changes.append(.init(pass: pass, address: address, detail: detail))
    }

    /// Records a changed control-flow edge. Synthetic starts of duplicated blocks map back to
    /// the original block's address.
    mutating func noteDeobfuscationEdge(_ pass: String, _ kind: DeobfuscationReport.ControlEdge.Kind, from: Address, to: Address) {
        if deobfuscation == nil { deobfuscation = DeobfuscationReport() }
        let real = to >> 56 == 0xFD ? to & 0xFFFF_FFFF_FFFF : to
        deobfuscation!.edges = (deobfuscation!.edges ?? []) + [.init(pass: pass, kind: kind, from: from, to: real)]
    }

    mutating func markDeobfuscationPass(_ pass: String) {
        if deobfuscation == nil { deobfuscation = DeobfuscationReport() }
        if !deobfuscation!.passes.contains(pass) { deobfuscation!.passes.append(pass) }
    }

    /// Block starting at `address`.
    func blockIndex() -> [Address: NBlockID] {
        var m: [Address: NBlockID] = [:]
        for (i, b) in blocks.enumerated() { m[b.start] = NBlockID(i) }
        return m
    }

    /// Last live op of a block.
    func lastLiveOp(_ b: NBlockID) -> NOpID? {
        blocks[Int(b)].ops.last { !ops[Int($0)].dead }
    }

    /// The block a BRANCH / CBRANCH op jumps to (nil for p-code-relative or outside targets).
    func branchTarget(_ id: NOpID, _ at: [Address: NBlockID]) -> NBlockID? {
        let op = ops[Int(id)]
        guard op.opcode == .branch || op.opcode == .cbranch, let d = op.inputs.first, d >= 0 else { return nil }
        let v = values[Int(d)]
        guard v.kind != .constant else { return nil }
        return at[v.loc.offset]
    }

    /// The destination operand for a branch to block `b`.
    mutating func destination(_ b: NBlockID) -> NValueID {
        value(Varnode(space: arch.ramSpace, offset: blocks[Int(b)].start, size: Int32(arch.pointerSize)))
    }

    /// Removes the edge `p → x` (both directions). In SSA, the phi inputs of `x` for `p` go too.
    mutating func removeEdge(_ p: NBlockID, _ x: NBlockID) {
        blocks[Int(p)].succs.removeAll { $0 == x }
        if blocks[Int(p)].fallthroughBlock == x { blocks[Int(p)].fallthroughBlock = -1 }
        guard let j = blocks[Int(x)].preds.firstIndex(of: p) else { return }
        blocks[Int(x)].preds.remove(at: j)
        guard isSSA else { return }
        for id in blocks[Int(x)].ops {
            guard ops[Int(id)].opcode == .multiequal else { continue }
            if j < ops[Int(id)].inputs.count { ops[Int(id)].inputs.remove(at: j) }
        }
    }

    /// Adds the edge `p → x` (pre-SSA only: no phi inputs are made).
    mutating func addEdge(_ p: NBlockID, _ x: NBlockID) {
        precondition(!isSSA)
        if !blocks[Int(p)].succs.contains(x) { blocks[Int(p)].succs.append(x) }
        if !blocks[Int(x)].preds.contains(p) { blocks[Int(x)].preds.append(p) }
    }

    /// Blocks reachable from the entry.
    func reachableBlocks() -> [Bool] {
        var seen = [Bool](repeating: false, count: blocks.count)
        guard !blocks.isEmpty else { return seen }
        var work = [entry]
        seen[Int(entry)] = true
        while let b = work.popLast() {
            for s in blocks[Int(b)].succs where !seen[Int(s)] {
                seen[Int(s)] = true
                work.append(s)
            }
        }
        return seen
    }

    /// Empties every block the entry no longer reaches (ops dead, edges gone) and turns phis
    /// left with one input into copies. Returns how many blocks were emptied.
    @discardableResult
    mutating func removeUnreachableBlocks() -> Int {
        let live = reachableBlocks()
        var removed = 0
        for b in blocks.indices where !live[b] {
            let hadCode = blocks[b].ops.contains { !ops[Int($0)].dead } || !blocks[b].preds.isEmpty
            for s in blocks[b].succs { removeEdge(NBlockID(b), s) }
            for p in blocks[b].preds { removeEdge(p, NBlockID(b)) }
            for id in blocks[b].ops { ops[Int(id)].dead = true }
            blocks[b].succs = []
            blocks[b].preds = []
            blocks[b].fallthroughBlock = -1
            switches[NBlockID(b)] = nil
            indirectJumps[NBlockID(b)] = nil
            if hadCode { removed += 1 }
        }
        if isSSA { collapseTrivialPhis() }
        return removed
    }

    /// Phis with a single input (left by edge removal) become copies after the block's phis.
    mutating func collapseTrivialPhis() {
        for b in blocks.indices {
            var phis: [NOpID] = []
            var copies: [NOpID] = []
            var rest: [NOpID] = []
            var changed = false
            for id in blocks[b].ops {
                let op = ops[Int(id)]
                guard op.opcode == .multiequal, !op.dead else {
                    if op.opcode == .multiequal { phis.append(id) } else { rest.append(id) }
                    continue
                }
                // Inputs equal to the phi's own output (a loop that lost its entry) do not count.
                let ins = op.inputs.filter { $0 != op.output }
                if !ins.isEmpty, ins.allSatisfy({ $0 == ins[0] }), b != Int(entry) {
                    ops[Int(id)].opcode = .copy
                    ops[Int(id)].inputs = [ins[0]]
                    copies.append(id)
                    changed = true
                } else {
                    phis.append(id)
                }
            }
            if changed { blocks[b].ops = phis + copies + rest }
        }
    }
}

/// Short text for an SSA value in reports (`x0_2`, `local_18`, `0x10`).
enum NDeobfuscationText {
    static func name(_ f: NFunction, _ v: NValueID) -> String {
        switch NLowering.leaf(f, v) {
        case .constant(let c, _): return c < 10 ? "\(c)" : "0x" + String(c, radix: 16)
        case .variable(let n, _, _): return n
        default: return "v\(v)"
        }
    }
}
