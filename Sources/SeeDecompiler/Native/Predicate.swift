public import SeeSleigh

/// Flattens an instruction's internal control flow (p-code-relative BRANCH/CBRANCH, or a
/// branch to the instruction's own fall-through address before its last op) into straight-line
/// p-code: every op that runs only on some paths computes into a fresh temp and is merged with
/// `out = SELECT(pred, new, out)`. Covers AArch64 csel/csinc/cinc/ccmp/fcsel/fcmp as both
/// lifters emit them and x86 cmov; loops inside an instruction (x86 `rep`) are left alone.
///
/// Path predicates are truth tables over the instruction's conditions (at most 6), so joins
/// (`if/else` inside one instruction) collapse back to `true` without any boolean algebra.
enum NPredication {
    /// Temp offsets used for the flattened values (`base + size << 20 + n * 16`): clear of SLEIGH
    /// temps (< 0x0100_0000), native temps (0x0800_0000…), `freshTemp` (0x1000_0000…, grows
    /// with the function) and banked SLEIGH temps (0x4000_0000…).
    static let tempBase: UInt64 = 0x3000_0000

    /// Whether `pcode` has a branch that stays inside the instruction.
    @inline(__always)
    static func hasInternalBranch(_ pcode: [PcodeOp], fallthrough ft: UInt64, constSpace: Int32) -> Bool {
        let last = pcode.count - 1
        for (i, op) in pcode.enumerated() where op.opcode == .branch || op.opcode == .cbranch {
            guard let d = op.inputs.first else { continue }
            if d.space == constSpace || (i < last && d.offset == ft) { return true }
        }
        return false
    }

    /// Straight-line equivalent of `pcode`, or nil when it cannot be flattened (backward branch,
    /// a side effect on only some paths, an exit before the last op, too many conditions).
    static func flatten(_ pcode: [PcodeOp], fallthrough ft: UInt64, constSpace: Int32, tempSpace: Int32) -> [PcodeOp]? {
        let n = pcode.count
        // Internal branch targets (op index; n = end of instruction), -1 = not an internal branch.
        var target = [Int](repeating: -1, count: n)
        var condIndex = [Int](repeating: -1, count: n)
        var conds = 0
        for i in 0..<n where pcode[i].opcode == .branch || pcode[i].opcode == .cbranch {
            guard let d = pcode[i].inputs.first else { return nil }
            let t: Int
            if d.space == constSpace {
                t = i + Int(NConst.sext(d.offset, d.size))
            } else if d.offset == ft {
                t = n
            } else {
                guard i == n - 1 else { return nil }   // a real exit, only as the terminator
                continue
            }
            guard t > i, t <= n else { return nil }
            target[i] = t
            if pcode[i].opcode == .cbranch {
                guard pcode[i].inputs.count == 2 else { return nil }
                condIndex[i] = conds
                conds += 1
            }
        }
        guard conds <= 6 else { return nil }
        let rows = 1 << conds
        let full: UInt64 = rows == 64 ? .max : (UInt64(1) << UInt64(rows)) &- 1
        func literal(_ k: Int) -> UInt64 {
            var m: UInt64 = 0
            for r in 0..<rows where (r >> k) & 1 == 1 { m |= UInt64(1) << UInt64(r) }
            return m
        }
        let lits = (0..<conds).map(literal)

        // Reachability predicate of each op (branches only go forward, so one pass).
        var reach = [UInt64](repeating: 0, count: n + 1)
        reach[0] = full
        for i in 0..<n {
            let p = reach[i]
            let t = target[i]
            if t >= 0 {
                if pcode[i].opcode == .cbranch {
                    let c = lits[condIndex[i]]
                    reach[t] |= p & c
                    reach[i + 1] |= p & ~c & full
                } else {
                    reach[t] |= p
                }
            } else {
                reach[i + 1] |= p
            }
        }

        var out: [PcodeOp] = []
        out.reserveCapacity(n * 2)
        var serial: UInt64 = 0
        func fresh(_ size: Int32) -> Varnode {
            serial += 1
            return Varnode(space: tempSpace, offset: tempBase &+ (UInt64(size) << 20) &+ serial &* 16, size: size)
        }
        var condVar: [Varnode] = []
        condVar.reserveCapacity(conds)
        var predCache: [UInt64: Varnode] = [:]
        func boolConst(_ b: Bool) -> Varnode { Varnode(space: constSpace, offset: b ? 1 : 0, size: 1) }
        func emit(_ code: PcodeOpcode, _ ins: [Varnode]) -> Varnode {
            let o = fresh(1)
            out.append(PcodeOp(opcode: code, output: o, inputs: ins))
            return o
        }
        /// A boolean varnode for truth table `p` (over the conditions seen so far).
        func materialize(_ p: UInt64) -> Varnode {
            if p == full { return boolConst(true) }
            if p == 0 { return boolConst(false) }
            if let v = predCache[p] { return v }
            var v: Varnode?
            for k in condVar.indices {
                if p == lits[k] { v = condVar[k]; break }
                if p == ~lits[k] & full { v = emit(.boolNegate, [condVar[k]]); break }
            }
            if v == nil {
                // Shannon expansion on the latest condition p depends on.
                let shift = { (k: Int) in UInt64(1) << UInt64(k) }
                for k in condVar.indices.reversed() {
                    let hi = p & lits[k], lo = p & ~lits[k] & full
                    let p1 = hi | (hi >> shift(k)), p0 = lo | (lo << shift(k))
                    guard p1 != p0 else { continue }
                    let c = condVar[k]
                    if p0 == 0 { v = emit(.boolAnd, [c, materialize(p1)]) }
                    else if p1 == full { v = emit(.boolOr, [c, materialize(p0)]) }
                    else if p1 == 0 { v = emit(.boolAnd, [materialize(~lits[k] & full), materialize(p0)]) }
                    else if p0 == full { v = emit(.boolOr, [materialize(~lits[k] & full), materialize(p1)]) }
                    else {
                        let a = emit(.boolAnd, [c, materialize(p1)])
                        let b = emit(.boolAnd, [materialize(~lits[k] & full), materialize(p0)])
                        v = emit(.boolOr, [a, b])
                    }
                    break
                }
            }
            let r = v ?? boolConst(true)
            predCache[p] = r
            return r
        }
        /// A temp written once, at `i`, and read only where `i` has run: no merge needed.
        func directWrite(_ i: Int, _ o: Varnode) -> Bool {
            guard o.space == tempSpace else { return false }
            let p = reach[i]
            for j in 0..<n where j != i {
                let op = pcode[j]
                if op.output == o { return false }
                if j < i, op.inputs.contains(o) { return false }
                if j > i, reach[j] & ~p != 0, op.inputs.contains(o) { return false }
            }
            return true
        }

        for i in 0..<n {
            let p = reach[i]
            if p == 0 { continue }
            let op = pcode[i]
            if target[i] >= 0 {
                // Snapshot the condition: later ops may overwrite it.
                if op.opcode == .cbranch {
                    let c = fresh(1)
                    out.append(PcodeOp(opcode: .copy, output: c, inputs: [op.inputs[1]]))
                    condVar.append(c)
                }
                continue
            }
            if p == full { out.append(op); continue }
            switch op.opcode {
            case .store, .call, .callind, .callother, .branch, .cbranch, .branchind, .return, .new:
                return nil
            default: break
            }
            guard let o = op.output else { return nil }
            if directWrite(i, o) { out.append(op); continue }
            let t = fresh(o.size)
            out.append(PcodeOp(opcode: op.opcode, output: t, inputs: op.inputs))
            let pv = materialize(p)
            out.append(PcodeOp(opcode: .select, output: o, inputs: [pv, t, o]))
        }
        return out
    }
}
