public import SeeCore
public import SeeSleigh
public import SeeAnalysis
public import SeeLoaders

// Indirect jumps (BRANCHIND) in the native decompiler.
//
// A BRANCHIND is one of:
//   - a jump table:  target = base + ext(load(table + idx * esize)) * mult  (Apple arm64
//                    `adr`/`ldrb|ldrh|ldrsw`/`add`/`br`, x86-64 `movsxd`/`add`/`jmp reg`), or an
//                    absolute table `load(table + idx * ptrSize)`, guarded by an unsigned bounds
//                    check `idx > n → default` in a dominating block. Becomes `switch (idx)`.
//   - a trap:        target computed by a CALLOTHER (`brk`, `udf`): the intrinsic, then return.
//   - a tail call:   target is a register or a pointer loaded without any table indexing
//                    (`br x4`, `braa x7, x6`, `jmp [rip + slot]`): `return target();`.
// Anything else (table-shaped but unrecovered) stays `goto *target`, which the auto backend
// sends to Ghidra.
//
// Case blocks are not found by analysis (it stops at indirect jumps), so `NSwitchDiscovery`
// lifts once, recovers the tables on the SSA IR, extends the function's blocks from the table
// targets and lifts again. `SwitchPass` then recovers the same tables on the final IR and
// rewrites the CFG so lowering and the structurer see a `switch` terminator.

/// Read-only program memory for jump tables.
public protocol NMemory: Sendable {
    /// Little-endian integer of `size` bytes at `address`, only from file-backed, non-writable
    /// memory (a table in writable memory could change at run time).
    func read(_ address: Address, size: Int) -> UInt64?
    func isCode(_ address: Address) -> Bool
}

/// `NMemory` over a loaded image.
public struct NImageMemory: NMemory {
    public let image: LoadedImage
    public init(image: LoadedImage) { self.image = image }

    public func read(_ address: Address, size: Int) -> UInt64? {
        guard size > 0, size <= 8, let seg = image.segment(containing: address), !seg.protection.contains(.write),
              let b = image.bytes(at: address, count: size) else { return nil }
        var v: UInt64 = 0
        for i in stride(from: size - 1, through: 0, by: -1) { v = v << 8 | UInt64(b[i]) }
        return v
    }

    public func isCode(_ address: Address) -> Bool { image.isExecutable(address) }
}

/// A recovered jump table, attached to the block whose terminator becomes the `switch`.
public struct NSwitch: Sendable, Hashable {
    /// Value printed as the switch expression, truncated to `indexSize` bytes.
    public var index: NValueID
    public var indexSize: Int32
    /// Case values (in terms of `index`) and their target blocks, one entry per value.
    public var values: [Int64]
    public var targets: [NBlockID]
    /// Out-of-range target (-1: none, the index is proven in range).
    public var defaultTarget: NBlockID

    /// Cases grouped by target, ordered by their smallest value.
    public var groups: [(values: [Int64], target: NBlockID)] {
        var order: [NBlockID] = []
        var by: [NBlockID: [Int64]] = [:]
        for (v, t) in zip(values, targets) {
            if by[t] == nil { order.append(t) }
            by[t, default: []].append(v)
        }
        return order.map { (by[$0]!.sorted(), $0) }.sorted { $0.values[0] < $1.values[0] }
    }
}

/// How a BRANCHIND that is not a recovered switch is printed.
public enum NIndirectKind: UInt8, Sendable, Hashable {
    case trap, tailCall
}

// MARK: Recovery

public enum NSwitchRecovery {
    public static let maxCases = 1024

    /// One table found on SSA IR.
    public struct Table: Sendable {
        public var tableBlock: NBlockID
        public var branchOp: NOpID
        /// Canonical index value (the one the bounds check compares).
        public var root: NValueID
        /// The value the bounds check compares (narrowest form of the index).
        public var compared: NValueID
        /// Raw table index used in the address computation.
        public var tableIndex: NValueID
        public var targets: [Address]
        public var boundsBlock: NBlockID
        public var boundsOp: NOpID
        public var defaultBlock: NBlockID
    }

    @inline(__always) static func def(_ f: NFunction, _ v: NValueID) -> NOp? {
        let d = f[v].def
        return d >= 0 ? f.ops[Int(d)] : nil
    }

    static func strip(_ f: NFunction, _ v: NValueID) -> NValueID {
        var v = v
        for _ in 0..<16 {
            guard let op = def(f, v), op.opcode == .copy else { break }
            v = op.inputs[0]
        }
        return v
    }

    /// Constant value, also through phis whose inputs are all the same constant (a table base
    /// kept in a register across a loop).
    static func constant(_ f: NFunction, _ v: NValueID) -> UInt64? {
        var seen = Set<NValueID>()
        return constant(f, v, &seen)
    }

    private static func constant(_ f: NFunction, _ v: NValueID, _ seen: inout Set<NValueID>) -> UInt64? {
        let s = strip(f, v)
        if f[s].isConstant { return f[s].loc.offset }
        guard seen.count < 32, seen.insert(s).inserted, let op = def(f, s), op.opcode == .multiequal else { return nil }
        var c: UInt64?
        for i in op.inputs where !seen.contains(strip(f, i)) {
            guard let k = constant(f, i, &seen), c == nil || c == k else { return nil }
            c = k
        }
        return c
    }

    /// Strips copies, extensions and low truncations: the value a bounds check and a table
    /// index share.
    static func canon(_ f: NFunction, _ v: NValueID) -> NValueID {
        var v = v
        for _ in 0..<16 {
            guard let op = def(f, v) else { break }
            switch op.opcode {
            case .copy, .intZext, .intSext: v = op.inputs[0]
            case .subpiece where constant(f, op.inputs[1]) == 0: v = op.inputs[0]
            default: return v
            }
        }
        return v
    }

    /// Recover every jump table in `f` (SSA form). Tables that are ambiguous in any way are
    /// left out.
    public static func find(_ f: NFunction, memory: some NMemory, isForeignCode: (Address) -> Bool = { _ in false }) -> [Table] {
        guard f.isSSA else { return [] }
        var out: [Table] = []
        for bi in f.blocks.indices {
            guard let last = f.liveOps(NBlockID(bi)).reversed().first(where: { _ in true }),
                  f.ops[Int(last)].opcode == .branchind, let t = table(f, NBlockID(bi), last, memory, isForeignCode)
            else { continue }
            out.append(t)
        }
        return out
    }

    struct Shape {
        var base: UInt64          // added to each scaled entry (0: absolute entries)
        var mult: UInt64
        var signed: Bool
        var esize: Int
        var table: UInt64
        var index: NValueID
    }

    /// arm64e hardened tables clamp the index (`csel x16, x16, xzr, ls`): a SELECT (or phi) of the index and 0
    /// reads entry 0 out of range, which the bounds check before it already excludes.
    static func unclamped(_ f: NFunction, _ v: NValueID) -> NValueID {
        guard let op = def(f, v) else { return v }
        let a: NValueID, b: NValueID
        switch op.opcode {
        case .multiequal where op.inputs.count == 2:
            a = strip(f, op.inputs[0]); b = strip(f, op.inputs[1])
        case .select where op.inputs.count == 3:
            // `SELECT(pred, ifTrue, ifFalse)`: the flattened `csel` (see `NPredication`).
            a = strip(f, op.inputs[1]); b = strip(f, op.inputs[2])
        default:
            return v
        }
        if constant(f, a) == 0, constant(f, b) == nil { return b }
        if constant(f, b) == 0, constant(f, a) == nil { return a }
        return v
    }

    /// The block above `b` that every path to it passes through: its only predecessor, or the
    /// top of a two-armed diamond (a `csel` split into blocks).
    static func up(_ f: NFunction, _ b: NBlockID) -> NBlockID? {
        let preds = f.blocks[Int(b)].preds
        if preds.count == 1 { return preds[0] }
        guard preds.count == 2 else { return nil }
        let a = preds[0], c = preds[1]
        let pa = f.blocks[Int(a)].preds, pc = f.blocks[Int(c)].preds
        if pa == [c] { return c }
        if pc == [a] { return a }
        if pa.count == 1, pa == pc { return pa[0] }
        return nil
    }

    /// `base + ext(load(table + idx * esize)) * mult`, or `load(table + idx * ptrSize)`.
    static func shape(_ f: NFunction, _ target: NValueID) -> Shape? {
        var v = strip(f, target)
        var base: UInt64 = 0
        if let op = def(f, v), op.opcode == .intAdd {
            if let c = constant(f, op.inputs[0]) { base = c; v = op.inputs[1] }
            else if let c = constant(f, op.inputs[1]) { base = c; v = op.inputs[0] }
            else { return nil }
            v = strip(f, v)
        }
        var mult: UInt64 = 1
        if let op = def(f, v) {
            if op.opcode == .intMult, let m = constant(f, op.inputs[1]) { mult = m; v = strip(f, op.inputs[0]) }
            else if op.opcode == .intLeft, let k = constant(f, op.inputs[1]), k < 8 { mult = 1 << k; v = strip(f, op.inputs[0]) }
        }
        var signed = false, extended = false
        if let op = def(f, v), op.opcode == .intSext || op.opcode == .intZext {
            signed = op.opcode == .intSext
            extended = true
            v = strip(f, op.inputs[0])
        }
        guard let load = def(f, v), load.opcode == .load else { return nil }
        let esize = Int(f[v].loc.size)
        guard [1, 2, 4, 8].contains(esize) else { return nil }
        if base == 0 {
            // Absolute entries: a full pointer, used as is.
            guard !extended, mult == 1, esize == f.arch.pointerSize else { return nil }
        }
        guard let add = def(f, strip(f, load.inputs[1])), add.opcode == .intAdd else { return nil }
        let table: UInt64, scaled: NValueID
        if let c = constant(f, add.inputs[0]) { table = c; scaled = add.inputs[1] }
        else if let c = constant(f, add.inputs[1]) { table = c; scaled = add.inputs[0] }
        else { return nil }
        var idx = strip(f, scaled)
        var scale: UInt64 = 1
        if let op = def(f, idx) {
            if op.opcode == .intMult, let m = constant(f, op.inputs[1]) { scale = m; idx = op.inputs[0] }
            else if op.opcode == .intLeft, let k = constant(f, op.inputs[1]), k < 8 { scale = 1 << k; idx = op.inputs[0] }
        }
        idx = unclamped(f, strip(f, idx))
        guard scale == UInt64(esize), !f[idx].isConstant else { return nil }
        return Shape(base: base, mult: mult, signed: signed, esize: esize, table: table, index: idx)
    }

    static func table(_ f: NFunction, _ b: NBlockID, _ branch: NOpID, _ memory: some NMemory, _ isForeignCode: (Address) -> Bool) -> Table? {
        guard let s = shape(f, f.ops[Int(branch)].inputs[0]) else { return nil }
        let root = canon(f, s.index)
        guard let (count, boundsBlock, boundsOp, defaultBlock, compared) = bounds(f, b, root) ?? masked(f, root),
              count > 0, count <= maxCases else { return nil }
        let ptrMask: UInt64 = f.arch.pointerSize >= 8 ? ~0 : (1 << UInt64(f.arch.pointerSize * 8)) - 1
        var targets: [Address] = []
        targets.reserveCapacity(count)
        for i in 0..<count {
            guard let raw = memory.read(s.table &+ UInt64(i * s.esize), size: s.esize) else { return nil }
            var e = raw
            if s.signed, s.esize < 8, raw & (1 << UInt64(s.esize * 8 - 1)) != 0 { e |= ~0 << UInt64(s.esize * 8) }
            let t = (s.base == 0 ? e : s.base &+ e &* s.mult) & ptrMask
            guard memory.isCode(t), !isForeignCode(t) else { return nil }
            targets.append(t)
        }
        return Table(tableBlock: b, branchOp: branch, root: root, compared: compared, tableIndex: s.index, targets: targets,
                     boundsBlock: boundsBlock, boundsOp: boundsOp, defaultBlock: defaultBlock)
    }

    /// The unsigned bounds check guarding the table: the closest conditional branch on the
    /// single-predecessor chain above `b` that compares `root` with a constant.
    /// Returns (entry count, block, CBRANCH op, block taken when out of range).
    static func bounds(_ f: NFunction, _ b: NBlockID, _ root: NValueID) -> (Int, NBlockID, NOpID, NBlockID, NValueID)? {
        var cur = b
        for _ in 0..<4 {
            guard let p = up(f, cur), p != cur, p != b else { return nil }
            if let last = f.liveOps(p).reversed().first(where: { _ in true }), f.ops[Int(last)].opcode == .cbranch {
                let op = f.ops[Int(last)]
                let dst = f[op.inputs[0]]
                guard dst.kind != .constant, let taken = f.blocks.firstIndex(where: { $0.start == dst.loc.offset }).map(NBlockID.init) else { return nil }
                let fall = f.blocks[Int(p)].fallthroughBlock
                if taken != fall, taken == cur || fall == cur, let r = relation(f, op.inputs[1], root) {
                    let tableOnTaken = taken == cur
                    let other = tableOnTaken ? fall : taken
                    guard other >= 0 else { return nil }
                    // r: (op, N, idxOnLeft) with the condition `cond` meaning `idx op N` or
                    // `N op idx`; the table runs when cond == tableOnTaken.
                    let holds = tableOnTaken != r.negated
                    let count: Int?
                    switch (r.op, r.idxLeft, holds) {
                    case (.intLess, true, true): count = Int(exactly: r.n)                      // idx < N
                    case (.intLessEqual, true, true): count = Int(exactly: r.n).map { $0 + 1 }  // idx <= N
                    case (.intLess, false, false): count = Int(exactly: r.n).map { $0 + 1 }     // !(N < idx)
                    case (.intLessEqual, false, false): count = Int(exactly: r.n)               // !(N <= idx)
                    default: count = nil
                    }
                    guard let count else { return nil }
                    return (count, p, last, other, r.compared)
                }
            }
            cur = p
        }
        return nil
    }

    /// One value, or two reads of one register's entry value (a parameter read once where it
    /// may still be the entry value and once where it must be, x86 `cmp edx, 7; mov eax, edx`).
    static func sameIndex(_ f: NFunction, _ a: NValueID, _ b: NValueID) -> Bool {
        if a == b { return true }
        let x = f[a], y = f[b]
        guard x.def < 0, y.def < 0, x.version <= 0, y.version <= 0, x.kind == y.kind, x.kind == .register else { return false }
        if let vx = f.variableOf[a], let vy = f.variableOf[b] { return vx == vy }
        return x.loc.space == y.loc.space && x.loc.offset == y.loc.offset
    }

    /// An index masked into range (`idx & 7`), with no bounds check: every entry is a case.
    static func masked(_ f: NFunction, _ root: NValueID) -> (Int, NBlockID, NOpID, NBlockID, NValueID)? {
        guard let op = def(f, root), op.opcode == .intAnd, op.inputs.count == 2,
              let m = constant(f, op.inputs[1]) ?? constant(f, op.inputs[0]),
              m < UInt64(maxCases), (m + 1) & m == 0 else { return nil }
        return (Int(m) + 1, -1, -1, -1, root)
    }

    struct Relation { var op: PcodeOpcode; var n: UInt64; var idxLeft: Bool; var negated: Bool; var compared: NValueID }

    static func relation(_ f: NFunction, _ cond: NValueID, _ root: NValueID) -> Relation? {
        var v = strip(f, cond)
        var negated = false
        while let op = def(f, v), op.opcode == .boolNegate { negated.toggle(); v = strip(f, op.inputs[0]) }
        guard let op = def(f, v), op.opcode == .intLess || op.opcode == .intLessEqual else { return nil }
        if let n = constant(f, op.inputs[1]), sameIndex(f, canon(f, op.inputs[0]), root) {
            return Relation(op: op.opcode, n: n, idxLeft: true, negated: negated, compared: strip(f, op.inputs[0]))
        }
        if let n = constant(f, op.inputs[0]), sameIndex(f, canon(f, op.inputs[1]), root) {
            return Relation(op: op.opcode, n: n, idxLeft: false, negated: negated, compared: strip(f, op.inputs[1]))
        }
        return nil
    }

    /// True when the target is computed from a load indexed by a non-constant offset from a
    /// mapped constant address (a table we could not recover, as opposed to a function pointer).
    static func tableShaped(_ f: NFunction, _ target: NValueID, _ memory: some NMemory) -> Bool {
        var stack = [target]
        var seen = Set<NValueID>()
        while let v = stack.popLast(), seen.count < 48 {
            guard seen.insert(v).inserted, let op = def(f, v) else { continue }
            switch op.opcode {
            case .load:
                // `table + index`: a mapped constant plus an integer index (scaled or extended), or
                // a constant beyond the first pages (images based at 0 map small offsets too).
                if let a = def(f, strip(f, op.inputs[1])), a.opcode == .intAdd {
                    for (k, i) in a.inputs.enumerated() {
                        guard let c = constant(f, i), memory.read(c, size: 1) != nil else { continue }
                        let other = strip(f, a.inputs[1 - k])
                        let indexLike = def(f, other).map { [.intMult, .intLeft, .intZext, .intSext].contains($0.opcode) } ?? false
                        if indexLike || c >= 0x10000 { return true }
                    }
                }
                stack.append(op.inputs[1])
            case .copy, .intAdd, .intSub, .intMult, .intLeft, .intZext, .intSext, .subpiece, .intAnd, .intOr:
                stack.append(contentsOf: op.inputs)
            default:
                break
            }
        }
        return false
    }
}

// MARK: Pass

/// Turns recovered jump tables into `switch` terminators and classifies the other indirect
/// jumps (traps, tail calls). Runs last among the IR passes (after `CoalescePass`): it only
/// marks ops dead / not folded and rewrites block edges.
public struct SwitchPass: NativePass {
    public let name = "switch"
    public init() {}

    public func run(_ f: inout NFunction) {
        guard f.isSSA else { return }
        var branches: [(NBlockID, NOpID)] = []
        for bi in f.blocks.indices {
            if let last = f.liveOps(NBlockID(bi)).reversed().first(where: { _ in true }), f.ops[Int(last)].opcode == .branchind {
                branches.append((NBlockID(bi), last))
            }
        }
        guard !branches.isEmpty else { return }
        var blockAt: [Address: NBlockID] = [:]
        for (i, b) in f.blocks.enumerated() { blockAt[b.start] = NBlockID(i) }

        var handled = Set<NBlockID>()
        if let memory = f.memory {
            for t in NSwitchRecovery.find(f, memory: memory) where !handled.contains(t.tableBlock) {
                if apply(&f, t, blockAt) { handled.insert(t.tableBlock) }
            }
        }
        for (b, op) in branches where !handled.contains(b) {
            let target = NSwitchRecovery.strip(f, f.ops[Int(op)].inputs[0])
            if let d = NSwitchRecovery.def(f, target), d.opcode == .callother {
                f.indirectJumps[b] = .trap
            } else if f.blocks[Int(b)].succs.isEmpty,
                      !(f.memory.map { NSwitchRecovery.tableShaped(f, target, $0) } ?? true) {
                f.indirectJumps[b] = .tailCall
            }
        }
    }

    /// Rewrites the CFG for one table. With the bounds check in the table block's only
    /// predecessor and nothing else computed in the table block, the check and the table merge
    /// into one `switch` with a default; otherwise the switch sits in the table block.
    private func apply(_ f: inout NFunction, _ t: NSwitchRecovery.Table, _ blockAt: [Address: NBlockID]) -> Bool {
        var targets: [NBlockID] = []
        for a in t.targets {
            guard let b = blockAt[a] else { return false }   // case code not lifted
            targets.append(b)
        }
        let tb = t.tableBlock
        let mergeable = f.blocks[Int(tb)].preds == [t.boundsBlock] && tableBlockIsPure(f, t)
        let at = mergeable ? t.boundsBlock : tb

        // Switch expression: the value the bounds check compares, with a constant offset folded
        // into the case values (`switch (c)`, `case 0x25:` rather than `switch (c - 0x25)`)
        // when the value before the offset can be named at the switch.
        let compared = t.compared
        let width = Int(f[compared].loc.size) * 8
        var index: NValueID = -1
        var offset: UInt64 = 0
        var inner = compared
        if let op = NSwitchRecovery.def(f, compared), op.opcode == .subpiece, NSwitchRecovery.constant(f, op.inputs[1]) == 0 {
            inner = NSwitchRecovery.strip(f, op.inputs[0])
        }
        if let op = NSwitchRecovery.def(f, inner), op.opcode == .intAdd || op.opcode == .intSub,
           let c = NSwitchRecovery.constant(f, op.inputs[1]), !f[op.inputs[0]].isConstant,
           f[op.inputs[0]].loc.size >= f[compared].loc.size, nameable(f, op.inputs[0], at: at) {
            index = op.inputs[0]
            offset = op.opcode == .intAdd ? 0 &- c : c   // x = v - c  /  x = v + c
        } else if nameable(f, compared, at: at) {
            index = compared
        } else if nameable(f, t.root, at: at) {
            index = t.root
        } else if nameable(f, t.tableIndex, at: at) {
            index = t.tableIndex
        } else {
            return false
        }
        let indexSize = min(f[index].loc.size, f[compared].loc.size)

        var values: [Int64] = []
        var caseTargets: [NBlockID] = []
        let defaultTarget: NBlockID = mergeable ? t.defaultBlock : -1
        for (i, target) in targets.enumerated() {
            if mergeable, target == defaultTarget { continue }
            values.append(Self.signed(UInt64(i) &+ offset, width: width))
            caseTargets.append(target)
        }
        f.switches[at] = NSwitch(index: index, indexSize: indexSize, values: values, targets: caseTargets, defaultTarget: defaultTarget)

        // Edges.
        var succs: [NBlockID] = []
        for b in caseTargets + (defaultTarget >= 0 ? [defaultTarget] : []) where !succs.contains(b) { succs.append(b) }
        for old in f.blocks[Int(at)].succs { f.blocks[Int(old)].preds.removeAll { $0 == at } }
        if mergeable {
            for old in f.blocks[Int(tb)].succs { f.blocks[Int(old)].preds.removeAll { $0 == tb } }
            f.blocks[Int(tb)].succs = []
            f.blocks[Int(tb)].preds = []
            for id in f.blocks[Int(tb)].ops { f.ops[Int(id)].dead = true }
            f.ops[Int(t.boundsOp)].dead = true
        } else {
            f.ops[Int(t.branchOp)].dead = true
        }
        f.blocks[Int(at)].succs = succs
        f.blocks[Int(at)].fallthroughBlock = -1
        for s in succs where !f.blocks[Int(s)].preds.contains(at) { f.blocks[Int(s)].preds.append(at) }

        if let d = f[index].def as NOpID?, d >= 0 { f.ops[Int(d)].fold = false }
        deadCode(&f, keep: index)
        return true
    }

    static func signed(_ v: UInt64, width: Int) -> Int64 {
        guard width > 0, width < 64 else { return Int64(bitPattern: v) }
        let m = v & ((1 << UInt64(width)) - 1)
        return m & (1 << UInt64(width - 1)) != 0 ? Int64(bitPattern: m | ~((1 << UInt64(width)) - 1)) : Int64(m)
    }

    /// Every live op of the table block is part of the target computation (no stores, calls,
    /// or values used elsewhere).
    private func tableBlockIsPure(_ f: NFunction, _ t: NSwitchRecovery.Table) -> Bool {
        let tb = t.tableBlock
        var defs = Set<NValueID>()
        for id in f.liveOps(tb) where id != t.branchOp {
            let op = f.ops[Int(id)]
            guard NSimplifier.removable(op.opcode), op.opcode != .multiequal, op.opcode != .indirect else { return false }
            if op.output >= 0 { defs.insert(op.output) }
        }
        if defs.isEmpty { return true }
        for (bi, b) in f.blocks.enumerated() where NBlockID(bi) != tb {
            for id in b.ops where !f.ops[Int(id)].dead {
                if f.ops[Int(id)].inputs.contains(where: defs.contains) { return false }
            }
        }
        return true
    }

    /// `v` can be printed by name at the end of block `at`: no other write to its storage on
    /// the (single-predecessor) path from its definition.
    private func nameable(_ f: NFunction, _ v: NValueID, at: NBlockID) -> Bool {
        let val = f[v]
        guard val.kind == .register || val.kind == .temp || val.kind == .stack || f.variableOf[v] != nil else { return false }
        let d = val.def
        if d >= 0, f.ops[Int(d)].dead { return false }
        // A parameter's entry value prints as the parameter, which nothing reassigns.
        if d < 0, let vi = f.variableOf[v], f.variables[Int(vi)].kind == .parameter { return true }
        let defBlock: NBlockID = d >= 0 ? f.ops[Int(d)].block : -1
        func clobbers(_ o: NValueID) -> Bool {
            guard o >= 0, o != v else { return false }
            let l = f[o].loc
            return l.space == val.loc.space && l.offset < val.loc.offset + UInt64(val.loc.size)
                && val.loc.offset < l.offset + UInt64(l.size)
        }
        var cur = at
        for _ in 0..<64 {
            for id in f.blocks[Int(cur)].ops.reversed() {
                if cur == defBlock, id == d { return true }
                let op = f.ops[Int(id)]
                if !op.dead, clobbers(op.output) { return false }
            }
            let preds = f.blocks[Int(cur)].preds
            if preds.isEmpty { return d < 0 && cur == f.entry }
            guard preds.count == 1 else { return false }
            cur = preds[0]
        }
        return false
    }

    /// Removes pure ops left without uses once the table computation is gone.
    private func deadCode(_ f: inout NFunction, keep: NValueID) {
        var uses = [Int32](repeating: 0, count: f.values.count)
        for op in f.ops where !op.dead { for v in op.inputs where v >= 0 { uses[Int(v)] += 1 } }
        for c in f.calls.values { for v in c.args where v >= 0 { uses[Int(v)] += 1 } }
        for v in f.returns.values where v >= 0 { uses[Int(v)] += 1 }
        uses[Int(keep)] += 1
        var work = f.ops.indices.filter { !f.ops[$0].dead && f.ops[$0].output >= 0 && uses[Int(f.ops[$0].output)] == 0 }
        while let i = work.popLast() {
            let op = f.ops[i]
            guard !op.dead, op.output >= 0, uses[Int(op.output)] == 0, NSimplifier.removable(op.opcode),
                  f[op.output].kind == .register || f[op.output].kind == .temp,
                  op.opcode != .multiequal, op.opcode != .indirect else { continue }
            f.ops[i].dead = true
            for v in op.inputs where v >= 0 {
                uses[Int(v)] -= 1
                if uses[Int(v)] == 0, f[v].def >= 0 { work.append(Int(f[v].def)) }
            }
        }
    }
}

// MARK: Discovery

/// Lifts a function, recovering jump tables and following their targets into code analysis
/// did not reach (it stops at indirect jumps).
public enum NSwitchDiscovery {
    /// Lift `info`; when it has table-shaped indirect jumps, recover the tables on a copy run
    /// through `passes`, add the case code to the function and lift again (up to 3 rounds, for
    /// switches inside case code).
    public static func lift(_ info: FunctionInfo, name: String, source: some NInstructionSource, memory: some NMemory,
                            passes: [any NativePass], program: Program?) -> NFunction {
        var info = info
        let foreign: (Address) -> Bool = { a in
            guard a != info.address, let p = program else { return false }
            return p.function(at: a)?.address == a
        }
        // Exception edges (try-region calls → landing pads / handler blocks; docs/exceptions.md).
        var eh: [Address: [Address]] = [:]
        for e in program?.exceptionEdgeSites(of: info) ?? [] { eh[e.site, default: []].append(e.handler) }
        for _ in 0..<3 {
            var f = NLifter.lift(info, name: name, source: source, exceptionEdges: eh)
            f.memory = memory
            applyKnownCallees(&f, program: program)
            guard candidate(f) else { return f }
            var g = f
            for p in passes where !(p is SwitchPass) { p.run(&g) }
            let tables = NSwitchRecovery.find(g, memory: memory, isForeignCode: foreign)
            var edges: [Address: [Address]] = [:]
            for t in tables {
                let blockStart = g.blocks[Int(t.tableBlock)].start
                // The lifter makes one block per analysis block (exception-edge splits aside).
                guard let b = info.blocks.first(where: { $0.start == blockStart }) else { continue }
                var uniq: [Address] = []
                for a in t.targets where !uniq.contains(a) { uniq.append(a) }
                if Set(b.successors) != Set(uniq) { edges[blockStart] = uniq }
            }
            guard !edges.isEmpty,
                  let extended = NFlowExtension.extend(info, edges: edges, source: source, memory: memory, program: program)
            else { return f }
            info = extended
        }
        var f = NLifter.lift(info, name: name, source: source, exceptionEdges: eh)
        f.memory = memory
        applyKnownCallees(&f, program: program)
        return f
    }

    /// Records the direct callees the program knows the register arguments of (Objective-C
    /// selector stubs), and turns a tail branch to one into a call followed by a return, so the
    /// tail send gets its receiver and arguments like any other call.
    static func applyKnownCallees(_ f: inout NFunction, program: Program?) {
        guard let program else { return }
        var known: [Address: NKnownCallee] = [:]
        var tailBranches: [NOpID] = []
        for (i, op) in f.ops.enumerated() where (op.opcode == .call || op.opcode == .branch) && !op.inputs.isEmpty {
            let dst = f[op.inputs[0]]
            guard dst.kind != .constant else { continue }
            let target = dst.loc.offset
            if op.opcode == .branch {
                // Only a branch out of the function, ending its block.
                let b = f.blocks[Int(op.block)]
                guard b.succs.isEmpty, b.ops.last == NOpID(i), !f.blocks.contains(where: { $0.start == target }) else { continue }
            }
            if known[target] == nil, let stub = ObjCStubs.stub(at: target, in: program.image) {
                known[target] = NKnownCallee(argumentCount: 2 + stub.argumentCount, unreadSlots: 1 << 1)
            }
            if op.opcode == .branch, known[target] != nil { tailBranches.append(NOpID(i)) }
        }
        for id in tailBranches {
            let op = f.ops[Int(id)]
            f.ops[Int(id)].opcode = .call
            f.appendOp(NOp(opcode: .return, inputs: [f.constant(0, size: Int32(f.arch.pointerSize))],
                           address: op.address, block: op.block))
        }
        f.knownCallees = known
    }

    /// A block ending in BRANCHIND that loads something (traps and register jumps skip the
    /// extra passes).
    static func candidate(_ f: NFunction) -> Bool {
        for b in f.blocks.indices {
            guard let last = f.blocks[b].ops.last, f.ops[Int(last)].opcode == .branchind else { continue }
            var load = false
            for id in f.blocks[b].ops {
                switch f.ops[Int(id)].opcode {
                case .load: load = true
                case .callother, .call, .callind: load = false
                default: break
                }
            }
            if load { return true }
        }
        return false
    }
}

/// Adds code reached from new edges to a function's blocks, following flow like analysis does.
public enum NFlowExtension {
    public static let maxNewInstructions = 20_000

    /// `edges`: start of a block ending in an indirect jump → its targets. nil when a target is
    /// not at an instruction boundary of the function or not decodable.
    public static func extend(_ info: FunctionInfo, edges: [Address: [Address]], source: some NInstructionSource,
                              memory: some NMemory, program: Program?) -> FunctionInfo? {
        var blocks: [Address: BasicBlock] = [:]
        var visited = Set<Address>()
        var starts = Set<Address>()
        for b in info.blocks {
            var nb = b
            if let e = edges[b.start] { nb.successors = e }
            blocks[b.start] = nb
            starts.insert(b.start)
            for a in b.instructionAddresses { visited.insert(a) }
        }
        var work: [Address] = []
        for ts in edges.values { for t in ts where !starts.contains(t) { starts.insert(t); work.append(t) } }
        func known(_ a: Address) -> Bool {
            guard a != info.address, let p = program else { return false }
            return p.function(at: a)?.address == a
        }
        func noReturn(_ a: Address) -> Bool { program?.function(at: a)?.isNoReturn ?? false }

        var total = 0
        while let start = work.popLast() {
            if visited.contains(start) { continue }   // mid-block target: split below
            var lengths: [UInt8] = []
            var succ: [Address] = []
            var a = start
            decode: while total < maxNewInstructions {
                if a != start, starts.contains(a) || visited.contains(a) {
                    succ.append(a)
                    starts.insert(a)
                    break
                }
                if a != start, known(a) { break }
                guard memory.isCode(a), let insn = source.instruction(at: a) else {
                    if a == start { return nil }
                    break
                }
                visited.insert(a)
                lengths.append(UInt8(clamping: insn.length))
                total += 1
                let next = a + UInt64(insn.length)
                switch insn.flow {
                case .fallthrough, .indirectCall, .conditionalReturn:
                    a = next
                case .call:
                    if let t = insn.target, noReturn(t) { break decode }
                    a = next
                case .jump:
                    if let t = insn.target, !known(t), memory.isCode(t) {
                        succ.append(t)
                        if !starts.contains(t) { starts.insert(t); work.append(t) }
                    }
                    break decode
                case .conditionalJump:
                    if let t = insn.target, memory.isCode(t) {
                        succ.append(t)
                        if !known(t), !starts.contains(t) { starts.insert(t); work.append(t) }
                    }
                    succ.append(next)
                    if !starts.contains(next) { starts.insert(next); work.append(next) }
                    break decode
                case .indirectJump, .return, .invalid:
                    break decode
                }
            }
            if !lengths.isEmpty { blocks[start] = BasicBlock(start: start, lengths: lengths, successors: succ) }
        }
        // Every target must now be a block start or an instruction of the function.
        for ts in edges.values { for t in ts where !visited.contains(t) { return nil } }

        // Split blocks at starts that fall inside them.
        var final: [BasicBlock] = []
        for b in blocks.values.sorted(by: { $0.start < $1.start }) {
            var cur = BasicBlock(start: b.start, lengths: [], successors: [])
            var addr = b.start
            for l in b.lengths {
                if addr != cur.start, starts.contains(addr) {
                    cur.successors = [addr]
                    final.append(cur)
                    cur = BasicBlock(start: addr, lengths: [], successors: [])
                }
                cur.lengths.append(l)
                addr += UInt64(l)
            }
            cur.successors = b.successors
            final.append(cur)
        }
        var out = info
        out.blocks = final
        return out
    }
}
