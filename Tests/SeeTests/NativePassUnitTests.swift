import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeDecompiler

/// ABI, SSA construction, out-of-SSA and stack-frame passes on hand-built IR: the limits,
/// guards and conflict repairs real binaries rarely reach.
@Suite struct NativePassUnitTests {
    typealias B = NIRBuilder

    // MARK: ABI

    @Test func callingConventionArgumentSlotsFollowTheRegisterList() throws {
        var cc = try #require(NCallingConvention.for(B.arm))
        #expect(cc.argIndex(1) == 1)
        cc.argRegisters = [3, 1]
        #expect(cc.argIndex(1) == 1)
        #expect(cc.argIndex(3) == 0)
        #expect(cc.argIndex(0) == -1)
    }

    @Test func abiPassNeedsACallingConvention() {
        var b = B(arch: B.plain)
        b.op(0, .call, nil, [B.dest(0)])
        ABIPass().run(&b.f)
        #expect(b.f.calls.isEmpty)
    }

    /// `x0 = …; call`: whether the argument definition folds into the call.
    static func argumentFolds(_ build: (inout B) -> Void) -> Bool? {
        var b = B()
        build(&b)
        ABIPass().run(&b.f)
        guard let c = b.f.calls.values.first, let arg = c.args.first,
              let def = b.f.ops.lastIndex(where: { $0.output == arg && $0.opcode != .call }) else { return nil }
        return b.f.ops[def].fold
    }

    @Test func argumentDefinitionsThatCannotFoldIntoTheCall() {
        // Plain copy: folds.
        #expect(Self.argumentFolds { b in
            b.op(0, .copy, B.x(0), [B.k(1)])
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == true)
        // Already folded elsewhere.
        #expect(Self.argumentFolds { b in
            let d = b.op(0, .copy, B.x(0), [B.k(1)])
            b.f.ops[Int(d)].fold = true
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == true)
        // A user op result stays a statement.
        #expect(Self.argumentFolds { b in
            b.op(0, .callother, B.x(0), [B.k(1)])
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == false)
        // A chain of folded temps deeper than 8 within one instruction.
        #expect(Self.argumentFolds { b in
            let a = b.address()
            var prev = B.k(1)
            for i in 0..<9 {
                let t = B.t(UInt64(i) * 8)
                let id = b.op(0, .intAdd, t, [prev, B.k(1)], at: a)
                b.f.ops[Int(id)].fold = true
                prev = t
            }
            b.op(0, .copy, B.x(0), [prev], at: a)
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == false)
        // A short chain of folded temps within the instruction folds too.
        #expect(Self.argumentFolds { b in
            let a = b.address()
            let t = b.op(0, .copy, B.t(0), [B.k(1)], at: a)
            b.f.ops[Int(t)].fold = true
            b.op(0, .intAdd, B.x(0), [B.t(0), B.k(1)], at: a)
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == true)
        // A temp from an earlier instruction.
        #expect(Self.argumentFolds { b in
            let t = b.op(0, .copy, B.t(0), [B.k(1)])
            b.f.ops[Int(t)].fold = true
            b.op(0, .copy, B.x(0), [B.t(0)])
            b.op(0, .call, nil, [B.ram(0x5000)])
        } == false)
        // The value is also the indirect call's target.
        #expect(Self.argumentFolds { b in
            b.op(0, .copy, B.x(0), [B.k(0x5000)])
            b.op(0, .callind, nil, [B.x(0)])
        } == false)
    }

    @Test func blocksWithoutPredecessorsStartWithNoArgumentsSet() throws {
        // Block 1 is unreachable: its call has no argument registers known to be set.
        var b = B(blocks: 2)
        b.op(0, .return, nil, [B.k(0)])
        let call = b.op(1, .call, nil, [B.ram(0x5000)])
        ABIPass().run(&b.f)
        #expect(try #require(b.f.calls[call]).args.isEmpty)
    }

    // MARK: SSA construction

    @Test func ssaSkipsFunctionsOverTheLimits() {
        var b = B(blocks: NSSALimits.maxBlocks + 1)
        b.op(0, .return, nil, [B.k(0)])
        SSAPass().run(&b.f)
        #expect(!b.f.isSSA)
        #expect(b.f.warnings.contains { $0.contains("over the SSA limit") })
    }

    @Test func ssaSkipsFunctionsNeedingTooManyPhis() {
        // Blocks 0…3 chain into block 4, which loops back to each: every register it updates
        // needs a phi in all four.
        let headers = 4
        var b = B(blocks: headers + 1)
        for i in 0..<headers { b.edge(i, i + 1, fall: true) }
        for i in 0..<headers { b.edge(headers, i) }
        let groups = NSSALimits.maxPhis / headers + 1
        let a = b.address()
        for r in 0..<groups {
            let reg = Varnode(space: B.regSpace, offset: 0x10_0000 + UInt64(r) * 8, size: 8)
            b.op(headers, .intAdd, reg, [reg, B.k(1)], at: a)
        }
        SSAPass().run(&b.f)
        #expect(!b.f.isSSA)
        #expect(b.f.warnings.contains { $0.contains("phi nodes") })
    }

    @Test func ssaWithoutRecoveredCallsReadsEveryArgumentRegister() throws {
        var b = B()
        b.op(0, .copy, B.x(0), [B.k(1)])
        b.op(0, .copy, B.x(1), [B.k(2)])
        // A read overlapping x1 and x2 joins them into one storage group.
        b.op(0, .store, nil, [B.ramID, B.k(0x9000), Varnode(space: B.regSpace, offset: 0x400c, size: 8)])
        let call = b.op(0, .call, nil, [B.ram(0x5000)])
        b.op(0, .return, nil, [B.k(0)])
        SSAPass().run(&b.f)
        #expect(b.f.isSSA)
        // No ABI facts: no recovered arguments or result.
        #expect(b.f.calls[call] == nil)
    }

    @Test func ssaOn32BitX86UsesItsRegisterRoles() {
        var arch = B.plain
        arch.languageID = "x86:LE:32:default"
        arch.pointerSize = 4
        let esp = Varnode(space: B.regSpace, offset: 0x10, size: 4)
        arch.stackPointer = esp
        arch.registerNames[esp] = "esp"
        let eax = Varnode(space: B.regSpace, offset: 0, size: 4)
        arch.registerNames[eax] = "eax"
        var b = B(arch: arch)
        b.op(0, .copy, eax, [B.k(1, 4)])
        b.op(0, .call, nil, [B.ram(0x5000)])
        b.op(0, .return, nil, [B.k(0)])
        SSAPass().run(&b.f)
        #expect(b.f.isSSA)
    }

    @Test func dominatorsOfUnreachableBlocks() {
        var b = B(blocks: 3)
        b.edge(0, 1, fall: true)
        let dom = NDominators(b.f)
        #expect(dom.walk.contains(2))
        let phi = b.op(1, .multiequal, B.x(0), [B.x(0)])
        #expect(b.f.printsInput(phi, 0) == false)
    }

    // MARK: Out of SSA

    @Test func coalesceWithoutSSAFoldsTemps() {
        var b = B()
        let a = b.address()
        b.op(0, .copy, B.t(0), [B.k(1)], at: a)
        let s = b.op(0, .store, nil, [B.ramID, B.k(0x9000), B.t(0)], at: a)
        CoalescePass().run(&b.f)
        #expect(b.f.ops[Int(s)].opcode == .store)
        #expect(b.f.ops.contains { $0.fold })
    }

    /// Hand-built SSA where uses read versions whose name was overwritten: each gets a copy
    /// taken while the value was current.
    @Test func coalesceCopiesValuesReadAfterTheirNameIsReused() throws {
        // 0 → 1, 2 → 3.
        var b = B(blocks: 4)
        b.f.isSSA = true
        b.edge(0, 1, fall: true); b.edge(0, 2); b.edge(1, 3, fall: true); b.edge(2, 3)
        let ram = b.cst(UInt64(B.ramSpace))
        // Redefined register.
        let x0v1 = b.ver(B.x(0), 1)
        let defA = b.ssa(0, .copy, x0v1, [b.cst(1)])
        b.ssa(0, .copy, b.ver(B.x(0), 2), [b.cst(2)])
        let s1 = b.ssa(0, .store, -1, [ram, b.cst(0x9000), x0v1])
        // Entry value read after a redefinition.
        let x1v0 = b.ver(B.x(1), 0)
        b.ssa(0, .copy, b.ver(B.x(1), 1), [b.cst(3)])
        let s2 = b.ssa(0, .store, -1, [ram, b.cst(0x9008), x1v0])
        // A call's clobber read after a redefinition.
        let call = b.ssa(0, .call, -1, [b.val(B.ram(0x5000))])
        let x2v1 = b.ver(B.x(2), 1)
        let ind = b.ssa(0, .indirect, x2v1, [b.cst(UInt64(call), 4)], at: b.f.ops[Int(call)].address)
        b.ssa(0, .copy, b.ver(B.x(2), 2), [b.cst(4)])
        let s3 = b.ssa(0, .store, -1, [ram, b.cst(0x9010), x2v1])
        // Phi inputs; block 1 overwrites x4 after the phi input's def.
        let x3v1 = b.ver(B.x(3), 1), x3v2 = b.ver(B.x(3), 2)
        let x4v1 = b.ver(B.x(4), 1), x4v2 = b.ver(B.x(4), 2)
        b.ssa(1, .copy, x3v1, [b.cst(1)])
        b.ssa(1, .copy, x4v1, [b.cst(5)])
        b.ssa(1, .copy, b.ver(B.x(4), 5), [b.cst(6)])
        b.ssa(2, .copy, x3v2, [b.cst(2)])
        b.ssa(2, .copy, x4v2, [b.cst(7)])
        // A conflict in a block with no phis.
        let x5v1 = b.ver(B.x(5), 1)
        b.ssa(2, .copy, x5v1, [b.cst(8)])
        b.ssa(2, .copy, b.ver(B.x(5), 2), [b.cst(9)])
        let s5 = b.ssa(2, .store, -1, [ram, b.cst(0x9020), x5v1])
        let x3v3 = b.ver(B.x(3), 3)
        let phi = b.ssa(3, .multiequal, x3v3, [x3v1, x3v2])
        b.ssa(3, .multiequal, b.ver(B.x(4), 3), [x4v1, x4v2])
        b.ssa(3, .copy, b.ver(B.x(3), 4), [b.cst(5)])
        let s4 = b.ssa(3, .store, -1, [ram, b.cst(0x9018), x3v3])
        b.ssa(3, .return, -1, [b.cst(0)])

        CoalescePass().run(&b.f)
        let f = b.f
        func copied(_ store: NOpID) -> (NOpID, NValueID)? {
            let v = f.ops[Int(store)].inputs[2]
            let d = f[v].def
            guard d >= 0, f.ops[Int(d)].opcode == .copy else { return nil }
            return (d, f.ops[Int(d)].inputs[0])
        }
        let b0 = f.blocks[0].ops
        let (c1, in1) = try #require(copied(s1))
        #expect(in1 == x0v1)
        #expect(b0.firstIndex(of: c1) == b0.firstIndex(of: defA)! + 1)
        let (c2, in2) = try #require(copied(s2))
        #expect(in2 == x1v0)
        #expect(b0.first == c2)
        let (c3, in3) = try #require(copied(s3))
        #expect(in3 == x2v1)
        #expect(b0.firstIndex(of: c3) == b0.firstIndex(of: ind)! + 1)
        let (c4, in4) = try #require(copied(s4))
        #expect(in4 == x3v3)
        #expect(f.blocks[3].ops.firstIndex(of: c4) == f.blocks[3].ops.firstIndex(of: phi)! + 2)
        #expect(try #require(copied(s5)).1 == x5v1)
        #expect(f.warnings.contains { $0.contains("phi input not current") })
    }

    // MARK: Stack frame

    @Test func stackFramePassNeedsACallingConvention() {
        var b = B(arch: B.plain)
        let s = b.op(0, .store, nil, [B.ramID, B.sp, B.x(0)])
        StackFramePass().run(&b.f)
        #expect(b.f.ops[Int(s)].opcode == .store)
    }

    @Test func stackFrameTracksPhisPopsAndUnreadAddresses() {
        var b = B(blocks: 2)
        b.edge(0, 1, fall: true)
        // Stack pointer through a phi of equal values, and of different ones.
        let same = b.op(0, .multiequal, B.x(9), [B.sp, B.sp])
        b.op(0, .multiequal, B.x(10), [B.sp, B.x(1)])
        let st = b.op(0, .store, nil, [B.ramID, B.x(9), B.x(0)])
        // A callee-saved register set to a stack address nobody reads.
        let unread = b.op(0, .intAdd, B.x(19), [B.sp, B.k(16)])
        // sp loaded from the stack by an ordinary instruction.
        b.op(1, .load, B.sp, [B.ramID, B.sp])
        b.op(1, .return, nil, [B.k(0)])
        StackFramePass().run(&b.f)
        #expect(b.f.ops[Int(same)].dead || b.f.ops[Int(same)].opcode == .copy)
        #expect(b.f.ops[Int(st)].opcode == .copy)
        #expect(b.f.ops[Int(unread)].dead)
    }

    @Test func deadTempRemovalKeepsCallArguments() {
        var b = B()
        let t = b.op(0, .copy, B.t(0), [B.k(1)])
        let call = b.op(0, .call, nil, [B.ram(0x5000)])
        b.f.calls[call] = NCall(args: [b.val(B.t(0))])
        let unused = b.op(0, .copy, B.t(8), [B.k(2)])
        StackFramePass.removeDeadTemps(&b.f)
        #expect(!b.f.ops[Int(t)].dead)
        #expect(b.f.ops[Int(unused)].dead)
    }
}
