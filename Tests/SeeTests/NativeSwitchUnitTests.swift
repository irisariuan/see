import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeLoaders
@testable import SeeDecompiler

/// Jump-table recovery on hand-built SSA: every table shape, bounds-check form, guard and
/// index choice, plus flow extension from table targets, without a binary.
@Suite struct NativeSwitchUnitTests {
    typealias B = NIRBuilder

    static let table: UInt64 = 0x8000
    static let base: Address = 0x1000

    struct Spec {
        /// Bounds check: `cmp(idx, n)` when `idxLeft`, else `cmp(n, idx)`.
        var cmp: PcodeOpcode = .intLess
        var idxLeft = false
        var n: UInt64 = 2
        /// The table block is the branch's taken edge (else its fall-through).
        var tableOnTaken = false
        var negate = false
        var esize = 4
        /// `base + sext(entry) * mult`; base 0 = absolute pointer entries.
        var tableBase: UInt64 = NativeSwitchUnitTests.base
        var baseOnRight = false
        var mult: UInt64 = 1
        var shiftScale = false
        var extend = true
        var pointerSize = 8
        var cases = 3
    }

    /// Blocks: 0 bounds check, 1 table, 2 default, 3… cases. The index is `x0` on entry.
    static func make(_ s: Spec) -> (B, FakeMemory) {
        var arch = B.arm
        arch.pointerSize = s.pointerSize
        var b = B(arch: arch, blocks: 3 + s.cases)
        b.f.isSSA = true
        let idx = b.ver(B.x(0), 0)
        let n = b.cst(s.n)
        var cond = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, s.cmp, cond, s.idxLeft ? [idx, n] : [n, idx])
        if s.negate {
            let nc = b.ver(B.t(0x18, 1), 1)
            b.ssa(0, .boolNegate, nc, [cond])
            cond = nc
        }
        let taken = s.tableOnTaken ? 1 : 2
        b.ssa(0, .cbranch, -1, [b.val(B.dest(taken)), cond])
        b.edge(0, taken)
        b.edge(0, 3 - taken, fall: true)
        // Table block.
        let scaled = b.ver(B.t(0x20), 1)
        if s.shiftScale {
            b.ssa(1, .intLeft, scaled, [idx, b.cst(UInt64(s.esize.trailingZeroBitCount))])
        } else {
            b.ssa(1, .intMult, scaled, [idx, b.cst(UInt64(s.esize))])
        }
        let addr = b.ver(B.t(0x28), 1)
        b.ssa(1, .intAdd, addr, [b.cst(table), scaled])
        let entry = b.ver(B.t(0x30, Int32(s.esize)), 1)
        b.ssa(1, .load, entry, [b.cst(UInt64(B.ramSpace)), addr])
        var target = entry
        if s.extend {
            let e = b.ver(B.t(0x40), 1)
            b.ssa(1, .intSext, e, [entry])
            target = e
        }
        if s.mult != 1 {
            let m = b.ver(B.t(0x48), 1)
            b.ssa(1, .intMult, m, [target, b.cst(s.mult)])
            target = m
        }
        if s.tableBase != 0 {
            let t = b.ver(B.t(0x50), 1)
            b.ssa(1, .intAdd, t, s.baseOnRight ? [target, b.cst(s.tableBase)] : [b.cst(s.tableBase), target])
            target = t
        }
        b.ssa(1, .branchind, -1, [target])
        // Entries: case i → block 3 + (i % cases).
        var mem = FakeMemory()
        let count = Int(min(s.n, 6)) + 2
        for i in 0..<count {
            let dst = B.blockStart(3 + i % s.cases)
            let raw = s.tableBase == 0 ? dst : (dst &- s.tableBase) / s.mult
            mem.write(table + UInt64(i * s.esize), raw, size: s.esize)
        }
        mem.codeRange = 0x1000..<0x2000
        return (b, mem)
    }

    static func count(_ s: Spec) -> Int? {
        let (b, mem) = make(s)
        return NSwitchRecovery.find(b.f, memory: mem).first?.targets.count
    }

    @Test func boundsCheckForms() {
        // !(2 < idx): 3 entries.
        #expect(Self.count(Spec()) == 3)
        // idx < 2 (table taken): 2.
        #expect(Self.count(Spec(idxLeft: true, tableOnTaken: true)) == 2)
        // idx <= 2 (table taken): 3.
        #expect(Self.count(Spec(cmp: .intLessEqual, idxLeft: true, tableOnTaken: true)) == 3)
        // !(2 <= idx): 2.
        #expect(Self.count(Spec(cmp: .intLessEqual)) == 2)
        // idx < 2 taken to the default: the table runs when idx >= 2, not a bounds check.
        #expect(Self.count(Spec(idxLeft: true)) == nil)
        // !(2 < idx) taken to the table: 3.
        #expect(Self.count(Spec(tableOnTaken: true, negate: true)) == 3)
        // A bound too large for an entry count.
        #expect(Self.count(Spec(idxLeft: true, n: .max, tableOnTaken: true)) == nil)
        // Not on the find path at all without SSA.
        var (b, mem) = Self.make(Spec())
        b.f.isSSA = false
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
    }

    @Test func tableShapes() {
        #expect(Self.count(Spec(baseOnRight: true)) == 3)
        #expect(Self.count(Spec(mult: 4)) == 3)
        #expect(Self.count(Spec(shiftScale: true)) == 3)
        #expect(Self.count(Spec(esize: 8, tableBase: 0, extend: false)) == 3)     // absolute pointers
        #expect(Self.count(Spec(tableBase: 0)) == nil)                            // extended absolute entry
        #expect(Self.count(Spec(esize: 3, extend: false)) == nil)                 // no 3-byte entries
        #expect(Self.count(Spec(pointerSize: 4)) == 3)                            // 32-bit targets
    }

    @Test func unreadableOrNonCodeEntriesAreRejected() {
        var (b, mem) = Self.make(Spec())
        mem.bytes = [:]
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
        (b, mem) = Self.make(Spec())
        mem.codeRange = nil
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
        // The table address is not a constant plus the index.
        (b, mem) = Self.make(Spec())
        let add = b.f.blocks[1].ops[1]
        let base = b.ver(B.x(7), 0)
        b.f.ops[Int(add)].inputs[0] = base
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
    }

    @Test func boundsBranchMustReachABlock() {
        // A p-code-relative CBRANCH is not a bounds check.
        var (b, mem) = Self.make(Spec())
        let br = b.f.blocks[0].ops.last!
        let rel = b.cst(1, 4)
        b.f.ops[Int(br)].inputs[0] = rel
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
        // Table on the taken edge with no fall-through block: no default.
        (b, mem) = Self.make(Spec(idxLeft: true, tableOnTaken: true))
        b.f.blocks[0].fallthroughBlock = -1
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
    }

    /// Bounds check above a two-block diamond (a `csel` split into blocks): the table block's
    /// predecessors are not the bounds block.
    static func diamond(direct: Bool, clamp: Bool = true) -> (B, FakeMemory) {
        // 0 bounds → 1 (diamond top) or 2 (default). 1 → 3 / 5 (direct) or 3 / 4; 3 → 5; 4 → 5;
        // 5 table; 6, 7, 8 cases.
        var b = B(blocks: 9)
        b.f.isSSA = true
        let idx = b.ver(B.x(0), 0)
        let cond = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intLess, cond, [b.cst(2), idx])
        b.ssa(0, .cbranch, -1, [b.val(B.dest(2)), cond])
        b.edge(0, 2); b.edge(0, 1, fall: true)
        let other = b.ver(B.t(0x14, 1), 1)
        b.ssa(1, .intEqual, other, [b.ver(B.x(9), 0), b.cst(0)])
        b.ssa(1, .cbranch, -1, [b.val(B.dest(3)), other])
        b.edge(1, 3)
        let zero = b.ver(B.x(0), 2)
        if direct {
            // Block 5's preds are [3, 1]: the top is the second.
            b.ssa(3, .copy, zero, [b.cst(0)])
            b.edge(3, 5, fall: true)
            b.edge(1, 5, fall: true)
        } else {
            b.edge(1, 4, fall: true)
            b.ssa(4, .copy, zero, [b.cst(0)])
            b.edge(3, 5, fall: true); b.edge(4, 5, fall: true)
        }
        let phi = b.ver(B.x(0), 3)
        let alt = b.ver(B.x(0), 4)
        b.ssa(5, .multiequal, phi, [idx, clamp ? zero : alt])
        let scaled = b.ver(B.t(0x20), 1)
        b.ssa(5, .intMult, scaled, [phi, b.cst(4)])
        let addr = b.ver(B.t(0x28), 1)
        b.ssa(5, .intAdd, addr, [b.cst(table), scaled])
        let entry = b.ver(B.t(0x30, 4), 1)
        b.ssa(5, .load, entry, [b.cst(UInt64(B.ramSpace)), addr])
        let e = b.ver(B.t(0x40), 1)
        b.ssa(5, .intSext, e, [entry])
        let t = b.ver(B.t(0x50), 1)
        b.ssa(5, .intAdd, t, [b.cst(base), e])
        b.ssa(5, .branchind, -1, [t])
        var mem = FakeMemory()
        for i in 0..<3 { mem.write(table + UInt64(i * 4), B.blockStart(6 + i) - base, size: 4) }
        mem.codeRange = 0x1000..<0x2000
        return (b, mem)
    }

    @Test func boundsCheckAboveAClampDiamond() {
        for direct in [true, false] {
            let (b, mem) = Self.diamond(direct: direct)
            let t = NSwitchRecovery.find(b.f, memory: mem)
            #expect(t.first?.targets.count == 3, "direct: \(direct)")
            #expect(t.first?.boundsBlock == 0)
        }
        // A phi of two non-constants is not a clamp.
        let (b, mem) = Self.diamond(direct: false, clamp: false)
        #expect(NSwitchRecovery.find(b.f, memory: mem).isEmpty)
    }

    // MARK: SwitchPass

    @Test func switchPassMergesBoundsAndTable() throws {
        var (b, mem) = Self.make(Spec())
        b.f.memory = mem
        SwitchPass().run(&b.f)
        let sw = try #require(b.f.switches[0])
        #expect(sw.values == [0, 1, 2])
        #expect(sw.defaultTarget == 2)
        #expect(b.f.blocks[1].ops.allSatisfy { b.f.ops[Int($0)].dead })
    }

    @Test func switchPassNeedsLiftedCaseBlocks() {
        var (b, mem) = Self.make(Spec())
        mem.write(Self.table, 0x1f00 - Self.base, size: 4)     // code, but no block starts there
        b.f.memory = mem
        SwitchPass().run(&b.f)
        #expect(b.f.switches.isEmpty)
    }

    @Test func tableComputedInTheBoundsBlock() throws {
        // The Self.table block holds only the BRANCHIND (nothing to check for purity).
        var (b, mem) = Self.make(Spec())
        let ops = b.f.blocks[1].ops
        let moved = ops.dropLast()
        for id in moved { b.f.ops[Int(id)].block = 0 }
        b.f.blocks[0].ops.insert(contentsOf: moved, at: b.f.blocks[0].ops.count - 1)
        b.f.blocks[1].ops = [ops.last!]
        b.f.memory = mem
        SwitchPass().run(&b.f)
        #expect(b.f.switches[0] != nil)
    }

    /// Index naming: the compared value, the canonical index, the Self.table index, or nothing.
    @Test func switchIndexChoices() {
        // compared = zext(x0) (clobbered after the check), root = x0, Self.table index = zext(x0) in
        // the Self.table block, which also stores (so the switch stays in the Self.table block).
        func make(clobberRoot: Bool, clobberTableIndex: Bool) -> NFunction {
            var b = B(blocks: 6)
            b.f.isSSA = true
            let x0 = b.ver(B.x(0, 4), 0)
            let compared = b.ver(B.t(0x60), 1)
            b.ssa(0, .intZext, compared, [x0])
            let cond = b.ver(B.t(0x10, 1), 1)
            b.ssa(0, .intLess, cond, [b.cst(2), compared])
            b.ssa(0, .copy, b.ver(B.t(0x60), 2), [b.cst(9)])
            if clobberRoot { b.ssa(0, .copy, b.ver(B.x(0, 4), 2), [b.cst(9, 4)]) }
            b.ssa(0, .cbranch, -1, [b.val(B.dest(2)), cond])
            b.edge(0, 2); b.edge(0, 1, fall: true)
            let ti = b.ver(B.t(0x70), 1)
            b.ssa(1, .intZext, ti, [x0])
            b.ssa(1, .store, -1, [b.cst(UInt64(B.ramSpace)), b.cst(0x9000), b.cst(1)])
            let scaled = b.ver(B.t(0x20), 1)
            b.ssa(1, .intMult, scaled, [ti, b.cst(4)])
            if clobberTableIndex { b.ssa(1, .copy, b.ver(B.t(0x70), 2), [b.cst(0)]) }
            let addr = b.ver(B.t(0x28), 1)
            b.ssa(1, .intAdd, addr, [b.cst(Self.table), scaled])
            let entry = b.ver(B.t(0x30, 4), 1)
            b.ssa(1, .load, entry, [b.cst(UInt64(B.ramSpace)), addr])
            let e = b.ver(B.t(0x40), 1)
            b.ssa(1, .intSext, e, [entry])
            let t = b.ver(B.t(0x50), 1)
            b.ssa(1, .intAdd, t, [b.cst(Self.base), e])
            b.ssa(1, .branchind, -1, [t])
            var mem = FakeMemory()
            for i in 0..<3 { mem.write(Self.table + UInt64(i * 4), B.blockStart(3 + i) - Self.base, size: 4) }
            mem.codeRange = 0x1000..<0x2000
            b.f.memory = mem
            SwitchPass().run(&b.f)
            return b.f
        }
        let byRoot = make(clobberRoot: false, clobberTableIndex: false)
        #expect(byRoot.switches[1].map { byRoot[$0.index].loc } == B.x(0, 4))
        let byTableIndex = make(clobberRoot: true, clobberTableIndex: false)
        #expect(byTableIndex.switches[1].map { byTableIndex[$0.index].loc } == B.t(0x70))
        let none = make(clobberRoot: true, clobberTableIndex: true)
        #expect(none.switches.isEmpty)
    }

    @Test func memoryIndexIsNotNameable() {
        // The index is a global in memory: never printable by name at the switch.
        var (b, mem) = Self.make(Spec())
        let g = b.val(B.ram(0x9100))
        for id in b.f.blocks[0].ops + b.f.blocks[1].ops {
            for (i, v) in b.f.ops[Int(id)].inputs.enumerated() where b.f[v].loc == B.x(0) { b.f.ops[Int(id)].inputs[i] = g }
        }
        b.f.memory = mem
        SwitchPass().run(&b.f)
        #expect(b.f.switches.isEmpty)
    }

    @Test func deadIndexDefinitionIsNotNameable() {
        var (b, mem) = Self.make(Spec())
        // idx = x0 + 0 defined (then removed) in the bounds block.
        let idx = b.ver(B.x(0), 7)
        let def = b.ssa(0, .intAnd, idx, [b.ver(B.x(1), 0), b.cst(0xff)])
        b.f.blocks[0].ops.removeLast()
        b.f.blocks[0].ops.insert(def, at: 0)
        for id in b.f.blocks[0].ops + b.f.blocks[1].ops where id != def {
            for (i, v) in b.f.ops[Int(id)].inputs.enumerated() where b.f[v].loc == B.x(0) { b.f.ops[Int(id)].inputs[i] = idx }
        }
        b.f.ops[Int(def)].dead = true
        b.f.memory = mem
        SwitchPass().run(&b.f)
        #expect(b.f.switches.isEmpty)
    }

    @Test func indexDefinedTooFarAboveIsNotNameable() {
        // 70 single-predecessor blocks between the index definition and the switch.
        var (b, mem) = Self.make(Spec())
        let start = b.f.blocks.count
        let chain = 70
        for i in 0..<chain {
            let s = 0x5000 + UInt64(i) * 0x10
            b.f.blocks.append(NBlock(start: s, end: s + 0x10))
            if i > 0 { b.edge(start + i - 1, start + i, fall: true) }
        }
        b.edge(start + chain - 1, 0, fall: true)
        b.f.entry = NBlockID(start)
        let idx = b.ver(B.x(0), 7)
        b.ssa(start, .intAnd, idx, [b.ver(B.x(1), 0), b.cst(0xff)])
        for id in b.f.blocks[0].ops + b.f.blocks[1].ops {
            for (i, v) in b.f.ops[Int(id)].inputs.enumerated() where b.f[v].loc == B.x(0) { b.f.ops[Int(id)].inputs[i] = idx }
        }
        b.f.memory = mem
        SwitchPass().run(&b.f)
        #expect(b.f.switches.isEmpty)
    }

    @Test func imageMemoryReadsOnlyMappedReadOnlyBytes() throws {
        let p = try #require(NativeSwitchTests.lsArm)
        let mem = NImageMemory(image: p.image)
        let main = try #require(p.resolve("main"))
        #expect(mem.read(main, size: 4) != nil)
        #expect(mem.read(main, size: 0) == nil)
        #expect(mem.read(main, size: 9) == nil)
        #expect(mem.read(0x10, size: 4) == nil)
        #expect(mem.isCode(main))
    }

    /// Four levels of switches, each table's cases holding the next switch: discovery stops
    /// after three rounds and lifts what it has.
    @Test func discoveryStopsAfterThreeRoundsOfNestedSwitches() throws {
        typealias I = FakeInstructionSource
        let base: UInt64 = 0x1000
        func level(_ k: Int) -> Address { 0x1000 * UInt64(k) }
        var insns: [Address: Instruction] = [0x200: I.insn(0x200, [PcodeOp(opcode: .return, output: nil, inputs: [B.k(0)])], flow: .return)]
        var mem = FakeMemory()
        mem.codeRange = 0..<0x10000
        for k in 1...4 {
            let a = level(k)
            let tbl = 0x8000 + 0x100 * UInt64(k)
            let c = B.t(0x10, 1)
            insns[a] = I.insn(a, [PcodeOp(opcode: .intLess, output: c, inputs: [B.k(2), B.x(0)]),
                                  PcodeOp(opcode: .cbranch, output: nil, inputs: [B.ram(0x200), c])],
                              flow: .conditionalJump, target: 0x200)
            insns[a + 4] = I.insn(a + 4, [
                PcodeOp(opcode: .intMult, output: B.t(0x20), inputs: [B.x(0), B.k(4)]),
                PcodeOp(opcode: .intAdd, output: B.t(0x28), inputs: [B.k(tbl), B.t(0x20)]),
                PcodeOp(opcode: .load, output: B.t(0x30, 4), inputs: [B.ramID, B.t(0x28)]),
                PcodeOp(opcode: .intSext, output: B.t(0x40), inputs: [B.t(0x30, 4)]),
                PcodeOp(opcode: .intAdd, output: B.t(0x50), inputs: [B.k(base), B.t(0x40)]),
                PcodeOp(opcode: .branchind, output: nil, inputs: [B.t(0x50)]),
            ], flow: .indirectJump)
            for i in 0..<3 { mem.write(tbl + UInt64(i * 4), level(k + 1) - base, size: 4) }
        }
        insns[level(5)] = I.insn(level(5), [PcodeOp(opcode: .return, output: nil, inputs: [B.k(0)])], flow: .return)
        let src = FakeInstructionSource(arch: B.arm, instructions: insns)
        let info = Self.info([BasicBlock(start: level(1), lengths: [4], successors: [level(1) + 4, 0x200]),
                              BasicBlock(start: level(1) + 4, lengths: [4], successors: []),
                              BasicBlock(start: 0x200, lengths: [4], successors: [])])
        let f = NSwitchDiscovery.lift(info, name: "f", source: src, memory: mem,
                                      passes: NPipeline.standard.irPasses, program: nil)
        let starts = Set(f.blocks.map(\.start))
        #expect(starts.isSuperset(of: [level(2), level(3), level(4)]))
        #expect(!starts.contains(level(5)))
    }

    // MARK: Flow extension

    static func fallthroughs(_ from: Address, _ count: Int) -> [Address: Instruction] {
        var out: [Address: Instruction] = [:]
        for i in 0..<count {
            let a = from + UInt64(i) * 4
            out[a] = FakeInstructionSource.insn(a, [])
        }
        return out
    }

    static func info(_ blocks: [BasicBlock]) -> FunctionInfo {
        FunctionInfo(address: blocks[0].start, kind: .normal, blocks: blocks, callees: [], isNoReturn: false,
                     hasIndirectJumps: true, importName: nil)
    }

    @Test func flowExtensionFollowsCallsWithoutAProgram() throws {
        // 0x100: br (indirect) → 0x200: call 0x300; ret
        var insns: [Address: Instruction] = [0x100: FakeInstructionSource.insn(0x100, [], flow: .indirectJump)]
        insns[0x200] = FakeInstructionSource.insn(0x200, [], flow: .call, target: 0x300)
        insns[0x204] = FakeInstructionSource.insn(0x204, [], flow: .return)
        let src = FakeInstructionSource(arch: B.arm, instructions: insns)
        var mem = FakeMemory()
        mem.codeRange = 0..<0x1000
        let info = Self.info([BasicBlock(start: 0x100, lengths: [4], successors: [])])
        let out = try #require(NFlowExtension.extend(info, edges: [0x100: [0x200]], source: src, memory: mem, program: nil))
        #expect(out.blocks.map(\.start) == [0x100, 0x200])
        #expect(out.blocks[1].lengths.count == 2)
    }

    @Test func flowExtensionStopsAtUndecodableTargetsAndTheBudget() {
        let src = FakeInstructionSource(arch: B.arm, instructions: [0x100: FakeInstructionSource.insn(0x100, [], flow: .indirectJump)])
        var mem = FakeMemory()
        mem.codeRange = 0..<0x1000
        let info = Self.info([BasicBlock(start: 0x100, lengths: [4], successors: [])])
        #expect(NFlowExtension.extend(info, edges: [0x100: [0x200]], source: src, memory: mem, program: nil) == nil)
        // The first target runs past the instruction budget; the second is never decoded.
        var insns = Self.fallthroughs(0x10_0000, NFlowExtension.maxNewInstructions + 1)
        insns[0x100] = FakeInstructionSource.insn(0x100, [], flow: .indirectJump)
        insns[0x200] = FakeInstructionSource.insn(0x200, [], flow: .return)
        let big = FakeInstructionSource(arch: B.arm, instructions: insns)
        mem.codeRange = 0..<0x100_0000
        #expect(NFlowExtension.extend(info, edges: [0x100: [0x200, 0x10_0000]], source: big, memory: mem, program: nil) == nil)
    }

    @Test func flowExtensionStopsAtAnotherFunction() throws {
        let p = try #require(NativeSwitchTests.lsArm)
        let main = try #require(p.resolve("main"))
        // A fake case body right before `main` falls through into it.
        let pre = main - 8
        var insns = Self.fallthroughs(pre, 2)
        insns[0x100] = FakeInstructionSource.insn(0x100, [], flow: .indirectJump)
        let src = FakeInstructionSource(arch: B.arm, instructions: insns)
        var mem = FakeMemory()
        mem.code = [0x100, pre, pre + 4, main]
        let info = Self.info([BasicBlock(start: 0x100, lengths: [4], successors: [])])
        let out = try #require(NFlowExtension.extend(info, edges: [0x100: [pre]], source: src, memory: mem, program: p))
        #expect(out.blocks.first { $0.start == pre }?.lengths.count == 2)
    }
}
