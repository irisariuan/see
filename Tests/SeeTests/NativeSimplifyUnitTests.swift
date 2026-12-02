import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeDecompiler

/// `SimplifyPass` and `NFolder` on hand-built SSA: rewrites whose preconditions (stale names,
/// dead defs, pinned instructions, flag pairs) real lifts rarely line up.
@Suite struct NativeSimplifyUnitTests {
    typealias B = NIRBuilder

    static func ssa(blocks: Int = 1, arch: NArch = B.arm) -> B {
        var b = B(arch: arch, blocks: blocks)
        b.f.isSSA = true
        return b
    }

    static func simplified(_ b: B) -> NFunction {
        var f = b.f
        SimplifyPass().run(&f)
        return f
    }

    /// Keeps `v` alive (a store reads it).
    static func keep(_ b: inout B, _ blk: Int, _ v: NValueID) -> NOpID {
        let ram = b.cst(UInt64(B.ramSpace))
        let addr = b.cst(0x9000 + UInt64(b.f.ops.count) * 8)
        return b.ssa(blk, .store, -1, [ram, addr, v])
    }

    static func op(_ f: NFunction, defining v: NValueID) -> NOp { f.ops[Int(f[v].def)] }

    @Test func deadAndNotYetVisitedDefinitionsAreNotLookedThrough() {
        // 0 → 1; block 0 reads a value block 1 defines.
        var b = Self.ssa(blocks: 2)
        b.edge(0, 1, fall: true)
        let x0v1 = b.ver(B.x(0), 1)
        let dead = b.ssa(0, .intAdd, x0v1, [b.ver(B.x(9), 0), b.cst(4)])
        b.f.ops[Int(dead)].dead = true
        let x2v1 = b.ver(B.x(2), 1)
        b.ssa(0, .intAdd, x2v1, [x0v1, b.cst(4)])
        let x1v1 = b.ver(B.x(1), 1)
        let x3v1 = b.ver(B.x(3), 1)
        b.ssa(0, .intAdd, x3v1, [x1v1, b.cst(4)])
        let x4v1 = b.ver(B.x(4), 1)
        b.ssa(0, .intAdd, x4v1, [x3v1, b.cst(4)])
        _ = Self.keep(&b, 0, x2v1)
        _ = Self.keep(&b, 0, x4v1)
        b.ssa(1, .copy, x1v1, [b.ver(B.x(8), 0)])
        let f = Self.simplified(b)
        #expect(Self.op(f, defining: x2v1).inputs[0] == x0v1)
        #expect(Self.op(f, defining: x4v1).inputs[0] == x3v1)
    }

    @Test func phiOfOneConstantIsThatConstant() {
        var b = Self.ssa(blocks: 4)
        b.edge(0, 1, fall: true); b.edge(0, 2); b.edge(1, 3, fall: true); b.edge(2, 3)
        let same = b.ver(B.x(0), 3)
        b.ssa(3, .multiequal, same, [b.cst(1), b.cst(1)])
        let mixed = b.ver(B.x(1), 3)
        b.ssa(3, .multiequal, mixed, [b.cst(1), b.cst(2)])
        let s1 = Self.keep(&b, 3, same)
        let s2 = Self.keep(&b, 3, mixed)
        let f = Self.simplified(b)
        #expect(f.ops[Int(s1)].inputs[2] == b.f.constant(1, size: 8))
        #expect(f.ops[Int(s2)].inputs[2] == mixed)
    }

    @Test func x86CallDropsAReturnAddressPushWrittenAsAnAdd() {
        var arch = B.plain
        arch.languageID = "x86:LE:64:default"
        let rsp = Varnode(space: B.regSpace, offset: 0x20, size: 8)
        arch.stackPointer = rsp
        arch.registerNames[rsp] = "rsp"
        var b = Self.ssa(arch: arch)
        let a = b.address()
        let rsp1 = b.ver(rsp, 1)
        let push = b.ssa(0, .intAdd, rsp1, [b.ver(rsp, 0), b.cst(8)], at: a)
        let store = b.ssa(0, .store, -1, [b.cst(UInt64(B.ramSpace)), rsp1, b.cst(0x1234)], at: a)
        b.ssa(0, .call, -1, [b.val(B.ram(0x5000))], at: a)
        let f = Self.simplified(b)
        #expect(f.ops[Int(store)].dead)
        #expect(f.ops[Int(push)].opcode == .copy)
    }

    @Test func signedLessEqualAndFlagPairsDescribeComparisons() {
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0), x1 = b.ver(B.x(1), 0)
        let le = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intSLessEqual, le, [x0, x1])
        let sub = b.ver(B.x(5), 1)
        b.ssa(0, .intSub, sub, [x0, x1])
        let ng = b.ver(B.t(0x18, 1), 1)
        b.ssa(0, .intSLess, ng, [sub, b.cst(0)])
        let ov = b.ver(B.t(0x20, 1), 1)
        b.ssa(0, .intSBorrow, ov, [x0, x1])
        let lt = b.ver(B.t(0x28, 1), 1)
        let xor = b.ssa(0, .boolXor, lt, [ng, ov])
        _ = Self.keep(&b, 0, le)
        _ = Self.keep(&b, 0, lt)
        let f = Self.simplified(b)
        // N != V after a subtraction: a signed less-than of its operands.
        #expect(f.ops[Int(xor)].opcode == .intSLess)
        #expect(f.ops[Int(xor)].inputs == [x0, x1])
    }

    @Test func selectNegatesASignTestByItsInverse() throws {
        // c = (x0 - x1) < 0 (a sign flag, not a comparison); c ? 0 : z → !c && z.
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0), x1 = b.ver(B.x(1), 0)
        let sub = b.ver(B.x(5), 1)
        b.ssa(0, .intSub, sub, [x0, x1])
        let c = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intSLess, c, [sub, b.cst(0)])
        let z = b.ver(B.t(0x18, 1), 1)
        b.ssa(0, .intEqual, z, [b.ver(B.x(2), 0), b.ver(B.x(3), 0)])
        let r = b.ver(B.t(0x20, 1), 1)
        let sel = b.ssa(0, .select, r, [c, b.cst(0, 1), z])
        _ = Self.keep(&b, 0, r)
        let f = Self.simplified(b)
        #expect(f.ops[Int(sel)].opcode == .boolAnd)
        let neg = Self.op(f, defining: f.ops[Int(sel)].inputs[0])
        #expect(neg.opcode == .intSLessEqual)
    }

    @Test func selectNegatesAStaleComparisonWithANegation() {
        // c = x0 < x1, then x0 is overwritten: !c cannot be rebuilt from x0, so it is `!c`.
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0), x1 = b.ver(B.x(1), 0)
        let c = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intLess, c, [x0, x1])
        let x0v1 = b.ver(B.x(0), 1)
        b.ssa(0, .intAdd, x0v1, [x0, b.cst(5)])
        let z = b.ver(B.t(0x18, 1), 1)
        b.ssa(0, .intEqual, z, [b.ver(B.x(2), 0), b.ver(B.x(3), 0)])
        let r = b.ver(B.t(0x20, 1), 1)
        let sel = b.ssa(0, .select, r, [c, b.cst(0, 1), z])
        _ = Self.keep(&b, 0, r)
        _ = Self.keep(&b, 0, x0v1)
        let f = Self.simplified(b)
        #expect(f.ops[Int(sel)].opcode == .boolAnd)
        #expect(Self.op(f, defining: f.ops[Int(sel)].inputs[0]).opcode == .boolNegate)
    }

    @Test func booleanSelectOfOneAndZeroIsTheCondition() {
        var b = Self.ssa()
        let c = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intEqual, c, [b.ver(B.x(2), 0), b.ver(B.x(3), 0)])
        let r = b.ver(B.t(0x20, 1), 1)
        let sel = b.ssa(0, .select, r, [c, b.cst(1, 1), b.cst(0, 1)])
        _ = Self.keep(&b, 0, r)
        let f = Self.simplified(b)
        #expect(f.ops[Int(sel)].opcode == .copy)
        #expect(f.ops[Int(sel)].inputs == [c])
    }

    @Test func selectRewritesStopAfterFourRounds() {
        // c1 = !c2, c2 = !c3, … (variables, so always readable, defined in a block visited
        // later): each round swaps the arms through one negation; the fourth leaves the rest.
        var b = Self.ssa(blocks: 2)
        b.edge(0, 1, fall: true)
        b.f.variables.append(NVariable(name: "c", kind: .local, size: 1))
        let cs = (1...5).map { b.ver(B.t(0x100 + UInt64($0) * 8, 1), 1) }
        for v in cs { b.f.variableOf[v] = 0 }
        let x = b.ver(B.x(4), 0), y = b.ver(B.x(5), 0)
        let r = b.ver(B.x(6), 1)
        let sel = b.ssa(0, .select, r, [cs[0], x, y])
        _ = Self.keep(&b, 0, r)
        for k in 0..<4 { b.ssa(1, .boolNegate, cs[k], [cs[k + 1]]) }
        let f = Self.simplified(b)
        #expect(f.ops[Int(sel)].inputs == [cs[4], x, y])
    }

    @Test func selectOfASelectOnTheSameConditionInTheFalseArm() {
        var b = Self.ssa()
        let c = b.ver(B.t(0x10, 1), 1)
        b.ssa(0, .intEqual, c, [b.ver(B.x(2), 0), b.ver(B.x(3), 0)])
        let x = b.ver(B.x(4), 0), a = b.ver(B.x(6), 0), y2 = b.ver(B.x(5), 0)
        let inner = b.ver(B.x(7), 1)
        b.ssa(0, .select, inner, [c, a, y2])
        let outer = b.ver(B.x(8), 1)
        let sel = b.ssa(0, .select, outer, [c, x, inner])
        _ = Self.keep(&b, 0, outer)
        let f = Self.simplified(b)
        #expect(f.ops[Int(sel)].opcode == .select)
        #expect(f.ops[Int(sel)].inputs == [c, x, y2])
    }

    @Test func identitiesOnEqualOperandsBooleansAndWideShifts() {
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0)
        // x | x → x
        let or = b.ver(B.x(1), 1)
        let orOp = b.ssa(0, .intOr, or, [x0, x0])
        // x != x → 0
        let ne = b.ver(B.t(0x10, 1), 1)
        let neOp = b.ssa(0, .intNotEqual, ne, [x0, x0])
        // (float bool) == 0 → !bool
        let fl = b.ver(B.t(0x18, 1), 1)
        b.ssa(0, .floatLess, fl, [b.ver(B.x(2), 0), b.ver(B.x(3), 0)])
        let notFl = b.ver(B.t(0x20, 1), 1)
        let notOp = b.ssa(0, .intEqual, notFl, [fl, b.cst(0, 1)])
        // ((x >> 64) & 1) == 0: no bit 64 to test.
        let sh = b.ver(B.x(4), 1)
        b.ssa(0, .intRight, sh, [x0, b.cst(64)])
        let and = b.ver(B.x(5), 1)
        b.ssa(0, .intAnd, and, [sh, b.cst(1)])
        let bit = b.ver(B.t(0x28, 1), 1)
        let bitOp = b.ssa(0, .intEqual, bit, [and, b.cst(0)])
        for v in [or, ne, notFl, bit] { _ = Self.keep(&b, 0, v) }
        let f = Self.simplified(b)
        #expect(f.ops[Int(orOp)].opcode == .copy && f.ops[Int(orOp)].inputs == [x0])
        #expect(f.ops[Int(neOp)].opcode == .copy && f[f.ops[Int(neOp)].inputs[0]].loc.offset == 0)
        #expect(f.ops[Int(notOp)].opcode == .boolNegate)
        #expect(f.ops[Int(bitOp)].opcode == .intEqual)
    }

    @Test func reMergingIntoAMergeKeepsTheOriginalBits() {
        // r = ((x & ~0xff) | zext(z:1)) & ~0xff → x & ~0xff: the merged byte is masked off again.
        var b = Self.ssa()
        let x = b.ver(B.x(0), 0)
        let k = b.cst(~UInt64(0xff))
        let a = b.ver(B.x(1), 1)
        b.ssa(0, .intAnd, a, [x, k])
        let z = b.ver(B.t(0x10), 1)
        b.ssa(0, .intZext, z, [b.ver(B.x(2, 1), 0)])
        let or = b.ver(B.x(3), 1)
        b.ssa(0, .intOr, or, [a, z])
        let r = b.ver(B.x(4), 1)
        let and = b.ssa(0, .intAnd, r, [or, k])
        // A mask that overlaps the merged byte is left alone.
        let k2 = b.cst(~UInt64(0xf))
        let r2 = b.ver(B.x(5), 1)
        let and2 = b.ssa(0, .intAnd, r2, [or, k2])
        _ = Self.keep(&b, 0, r)
        _ = Self.keep(&b, 0, r2)
        let f = Self.simplified(b)
        #expect(f.ops[Int(and)].opcode == .intAnd)
        #expect(f.ops[Int(and)].inputs == [x, k])
        #expect(f.ops[Int(and2)].inputs == [or, k2])
    }

    @Test func narrowReadOfAPinnedConstantCopyIsTheConstant() {
        // A constant copy inside an instruction with an internal branch is not forwarded, but a
        // narrow read of it later still folds.
        var b = Self.ssa()
        let a = b.address()
        let x0v1 = b.ver(B.x(0), 1)
        b.ssa(0, .copy, x0v1, [b.cst(0x1_2345_6789)], at: a)
        b.ssa(0, .cbranch, -1, [b.cst(1, 4), b.ver(B.t(0x40, 1), 0)], at: a)
        let w = b.ver(B.x(1, 4), 1)
        let sp = b.ssa(0, .subpiece, w, [x0v1, b.cst(0, 4)])
        _ = Self.keep(&b, 0, w)
        let f = Self.simplified(b)
        #expect(f.ops[Int(sp)].opcode == .copy)
        #expect(f[f.ops[Int(sp)].inputs[0]].loc.offset == 0x2345_6789)
    }

    @Test func callInputsWithoutRecoveredArgumentsDoNotFold() {
        var b = Self.ssa()
        let x0v1 = b.ver(B.x(0), 1)
        let add = b.ssa(0, .intAdd, x0v1, [b.ver(B.x(1), 0), b.cst(1)])
        b.ssa(0, .call, -1, [b.val(B.ram(0x5000)), x0v1])
        let w = b.ver(B.x(2), 1)
        let other = b.ssa(0, .intAdd, w, [b.ver(B.x(1), 0), b.cst(2)])
        _ = Self.keep(&b, 0, w)
        NFolder.markFolds(&b.f)
        #expect(!b.f.ops[Int(add)].fold)
        #expect(b.f.ops[Int(other)].fold)
    }
}
