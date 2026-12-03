import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// The native decompiler's deobfuscation passes on hand-built expressions and IR:
/// MBA simplification, opaque predicate removal and control-flow flattening recovery.
@Suite struct DeobfuscationTests {
    typealias B = NIRBuilder
    typealias E = MBAExpr

    static let x = E.v(0), y = E.v(1), z = E.v(2)

    static func simplified(_ e: E, width: Int32 = 8) -> E? { MBASimplifier.simplify(e, width: width)?.expr }

    static func agrees(_ a: E, _ b: E, width: Int32 = 8) -> Bool { MBASimplifier.equivalent(a, b, mask: nMask(width)) }

    // MARK: MBA engine

    @Test func linearMBAToAddition() throws {
        let e = E.add(.xor(Self.x, Self.y), .mul(.and(Self.x, Self.y), .c(2)))
        let r = try #require(Self.simplified(e))
        #expect(r.cost == 3)
        #expect(Self.agrees(r, .add(Self.x, Self.y)))
    }

    @Test func linearMBAToBitwise() throws {
        // (x | y) − (x & y) = x ^ y; (x + y) − 2(x & y) written with the conjunction basis.
        let a = try #require(Self.simplified(.sub(.or(Self.x, Self.y), .and(Self.x, Self.y))))
        #expect(a == .xor(Self.x, Self.y) || a == .xor(Self.y, Self.x))
        // −x − 1 = ~x.
        let b = try #require(Self.simplified(.sub(.neg(Self.x), .c(1))))
        #expect(b == .not(Self.x))
    }

    @Test func linearMBAThatIsConstant() throws {
        // (x | y) − (x & y) − (x ^ y) = 0 and (x ^ y) + 2(x & y) − x − y + 7 = 7.
        let zero = E.sub(.sub(.or(Self.x, Self.y), .and(Self.x, Self.y)), .xor(Self.x, Self.y))
        #expect(Self.simplified(zero) == .c(0))
        let seven = E.add(.sub(.sub(.add(.xor(Self.x, Self.y), .mul(.and(Self.x, Self.y), .c(2))), Self.x), Self.y), .c(7))
        #expect(Self.simplified(seven) == .c(7))
    }

    @Test func threeVariableLinearMBA() throws {
        // x + y + z obfuscated: (x ^ y) + 2(x & y) + (z | x) + (z & x) − x.
        let e = E.sub(.add(.add(.xor(Self.x, Self.y), .mul(.and(Self.x, Self.y), .c(2))), .add(.or(Self.z, Self.x), .and(Self.z, Self.x))), Self.x)
        let r = try #require(Self.simplified(e))
        #expect(Self.agrees(r, .add(.add(Self.x, Self.y), Self.z)))
        #expect(r.cost <= 5)
    }

    @Test func linearMBAWithScaledBitwiseResult() throws {
        // 3·(x & ~y) obfuscated as 3x − 3(x & y).
        let e = E.sub(.mul(Self.x, .c(3)), .mul(.and(Self.x, Self.y), .c(3)))
        let r = try #require(Self.simplified(e))
        #expect(Self.agrees(r, .mul(.and(Self.x, .not(Self.y)), .c(3))))
        #expect(r.cost < e.cost)
    }

    @Test func polynomialMBAProduct() throws {
        // (x & y)(x | y) + (x & ~y)(~x & y) = x·y.
        let e = E.add(.mul(.and(Self.x, Self.y), .or(Self.x, Self.y)), .mul(.and(Self.x, .not(Self.y)), .and(.not(Self.x), Self.y)))
        let r = try #require(MBASimplifier.simplify(e, width: 8))
        #expect(r.expr == .mul(Self.x, Self.y) || r.expr == .mul(Self.y, Self.x))
        // The same with the factors in another order is found by the basis expansion.
        let swapped = E.add(.mul(.and(.not(Self.x), Self.y), .and(Self.x, .not(Self.y))), .mul(.or(Self.y, Self.x), .and(Self.y, Self.x)))
        let r2 = try #require(Self.simplified(swapped))
        #expect(r2.cost == 3)
    }

    @Test func polynomialMBAOverLargeSubterms() throws {
        // The rule binds whole subtrees: a = p + q, b = r * s (5 leaves, beyond the signature method).
        let a = E.add(.v(0), .v(1)), b = E.mul(.v(2), .v(3))
        let e = E.add(.mul(.and(a, b), .or(a, b)), .mul(.and(a, .not(b)), .and(.not(a), b)))
        let r = try #require(Self.simplified(e))
        #expect(Self.agrees(r, .mul(a, b)))
        #expect(r.cost == E.mul(a, b).cost)
    }

    @Test func mbaInsideABitwiseContext() throws {
        // ((x ^ y) + 2(x & y)) & z: the arithmetic operand simplifies to x + y.
        let e = E.and(.add(.xor(Self.x, Self.y), .mul(.and(Self.x, Self.y), .c(2))), Self.z)
        let r = try #require(Self.simplified(e))
        #expect(Self.agrees(r, .and(.add(Self.x, Self.y), Self.z)))
        #expect(r.cost == 5)
    }

    @Test func ordinaryExpressionsAreLeftAlone() {
        #expect(Self.simplified(.add(.and(Self.x, .c(0xff)), .c(1))) == nil)
        #expect(Self.simplified(.add(Self.x, Self.y)) == nil)
        #expect(Self.simplified(.mul(.xor(Self.x, .c(0x5a)), .c(3))) == nil)
    }

    @Test func narrowWidthsWrap() throws {
        // At 1 byte, x + y obfuscated with a 0x100 constant that wraps to 0.
        let e = E.add(.add(.xor(Self.x, Self.y), .mul(.and(Self.x, Self.y), .c(2))), .c(0x100))
        let r = try #require(Self.simplified(e, width: 1))
        #expect(Self.agrees(r, .add(Self.x, Self.y), width: 1))
        #expect(r.cost == 3)
    }

    @Test func bitwiseTableCoversEveryThreeVariableFunction() {
        let vars = [E.v(0), E.v(1), E.v(2)]
        for t in 0..<256 {
            let e = MBABitwiseTable.best[t]
            var tt = 0
            for b in 0..<8 {
                let env: [UInt64] = (0..<3).map { (b >> $0) & 1 == 1 ? 1 : 0 }
                if e.eval(env, mask: 1) & 1 == 1 { tt |= 1 << b }
            }
            #expect(tt == t, "table entry \(t)")
        }
        // Four variables through Shannon expansion.
        let f = MBABitwiseTable.expression(0x6996, n: 4, vars: vars + [E.v(3)])
        #expect(f != nil)
    }

    // MARK: MBA pass (SSA)

    static func ssa(blocks: Int = 1) -> B {
        var b = B(blocks: blocks)
        b.f.isSSA = true
        return b
    }

    static func keep(_ b: inout B, _ blk: Int, _ v: NValueID) -> NOpID {
        b.ssa(blk, .store, -1, [b.cst(UInt64(B.ramSpace)), b.cst(0x9000 + UInt64(b.f.ops.count) * 8), v])
    }

    @Test func mbaPassRewritesTheRootOp() {
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0), x1 = b.ver(B.x(1), 0)
        let t1 = b.ver(B.t(0x10), 1), t2 = b.ver(B.t(0x20), 1), t3 = b.ver(B.t(0x30), 1), x2 = b.ver(B.x(2), 1)
        b.ssa(0, .intXor, t1, [x0, x1])
        b.ssa(0, .intAnd, t2, [x0, x1])
        b.ssa(0, .intLeft, t3, [t2, b.cst(1)])
        let root = b.ssa(0, .intAdd, x2, [t1, t3])
        _ = Self.keep(&b, 0, x2)
        var f = b.f
        MBAPass().run(&f)
        #expect(f.ops[Int(root)].opcode == .intAdd)
        #expect(Set(f.ops[Int(root)].inputs) == [x0, x1])
        #expect(f.deobfuscation?.mbaSimplified == 1)
        #expect(f.deobfuscation?.changes.first?.pass == "mba")
        // The old ops are now unused; the following simplify pass drops them.
        SimplifyPass().run(&f)
        #expect(f.ops[Int(f[t1].def)].dead)
    }

    @Test func mbaPassBuildsNewOpsForLargerResults() {
        // (x | y) * 3 − (x & y) * 3 − 3(x ^ y)... = 3 * (x & y)·... check value equivalence only.
        var b = Self.ssa()
        let x0 = b.ver(B.x(0), 0), x1 = b.ver(B.x(1), 0)
        let o = b.ver(B.t(0x10), 1), a = b.ver(B.t(0x20), 1), s = b.ver(B.t(0x30), 1), r = b.ver(B.x(2), 1)
        b.ssa(0, .intOr, o, [x0, x1])
        b.ssa(0, .intAnd, a, [x0, x1])
        b.ssa(0, .intSub, s, [o, a])            // x ^ y
        let m = b.ver(B.t(0x40), 1)
        b.ssa(0, .intMult, m, [s, b.cst(5)])     // 5·(x ^ y)
        b.ssa(0, .intAdd, r, [m, x0])
        _ = Self.keep(&b, 0, r)
        var f = b.f
        MBAPass().run(&f)
        #expect(f.deobfuscation?.mbaSimplified ?? 0 >= 1)
        // Evaluate the rewritten r for a few inputs through the IR.
        func eval(_ v: NValueID, _ env: [NValueID: UInt64]) -> UInt64 {
            if let c = env[v] { return c }
            if f[v].kind == .constant { return f[v].loc.offset }
            let op = f.ops[Int(f[v].def)]
            let xs = op.inputs.map { eval($0, env) }
            return NConst.eval(op.opcode, xs, op.inputs.map { f[$0].loc.size }, 8)!
        }
        for (p, q) in [(UInt64(3), UInt64(5)), (0xdead_beef, 0x1234_5678), (UInt64.max, 7)] {
            #expect(eval(r, [x0: p, x1: q]) == 5 &* (p ^ q) &+ p)
        }
    }

    // MARK: Opaque predicates

    /// 0 → {1, 2} → 3; block 0 branches to 2 on `cond`, block 3 has a phi of 1 and 2.
    static func diamond(_ cond: (inout B, NValueID) -> NValueID) -> (B, phi: NValueID, fromOne: NValueID, fromTwo: NValueID) {
        var b = Self.ssa(blocks: 4)
        b.edge(0, 1, fall: true); b.edge(0, 2); b.edge(1, 3); b.edge(2, 3, fall: true)
        let x0 = b.ver(B.x(0), 0)
        let c = cond(&b, x0)
        b.ssa(0, .cbranch, -1, [b.val(B.dest(2)), c])
        let one = b.ver(B.x(5), 1), two = b.ver(B.x(5), 2)
        b.ssa(1, .copy, one, [b.cst(1)])
        _ = Self.keep(&b, 1, x0)
        b.ssa(1, .branch, -1, [b.val(B.dest(3))])
        b.ssa(2, .copy, two, [b.cst(2)])
        let phi = b.ver(B.x(5), 3)
        b.ssa(3, .multiequal, phi, [one, two])
        _ = Self.keep(&b, 3, phi)
        b.ssa(3, .return, -1, [b.cst(0)])
        return (b, phi, one, two)
    }

    @Test func productOfConsecutiveValuesIsEven() {
        let (b, phi, _, two) = Self.diamond { b, x in
            let t1 = b.ver(B.t(0x10), 1), t2 = b.ver(B.t(0x20), 1), t3 = b.ver(B.t(0x30), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intAdd, t1, [x, b.cst(1)])
            b.ssa(0, .intMult, t2, [x, t1])
            b.ssa(0, .intAnd, t3, [t2, b.cst(1)])
            b.ssa(0, .intEqual, c, [t3, b.cst(0)])
            return c
        }
        var f = b.f
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        #expect(f.deobfuscation?.blocksRemoved == 1)
        // Always taken: block 0 now jumps to 2; block 1 is gone; the phi is a copy of block 2's value.
        let last = f.lastLiveOp(0)!
        #expect(f.ops[Int(last)].opcode == .branch)
        #expect(f.blocks[0].succs == [2])
        #expect(f.blocks[1].ops.allSatisfy { f.ops[Int($0)].dead })
        let pop = f.ops[Int(f[phi].def)]
        #expect(pop.opcode == .copy && pop.inputs == [two])
        #expect(f.deobfuscation!.changes[0].detail.contains("always true"))
    }

    @Test func signedRemainderOfSquareMinusValueIsZero() {
        // (x*x − x) % 2 != 0 is never true (srem by 2 of an even number is 0).
        let (b, phi, one, _) = Self.diamond { b, x in
            let sq = b.ver(B.t(0x10), 1), d = b.ver(B.t(0x20), 1), r = b.ver(B.t(0x30), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intMult, sq, [x, x])
            b.ssa(0, .intSub, d, [sq, x])
            b.ssa(0, .intSRem, r, [d, b.cst(2)])
            b.ssa(0, .intNotEqual, c, [r, b.cst(0)])
            return c
        }
        var f = b.f
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        // Never taken: the branch is gone, block 2 removed, the phi keeps block 1's value.
        #expect(f.blocks[0].succs == [1])
        #expect(f.ops[Int(f[phi].def)].inputs == [one])
    }

    @Test func residuesThatNeverMeet() {
        // 7y² − 1 == x²: squares mod 8 are {0, 1, 4}, 7y² − 1 mod 8 is {3, 6, 7}.
        let (b, _, _, _) = Self.diamond { b, x in
            let y = b.ver(B.x(1), 0)
            let x2 = b.ver(B.t(0x10), 1), y2 = b.ver(B.t(0x20), 1), y7 = b.ver(B.t(0x30), 1), l = b.ver(B.t(0x50), 1)
            let c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intMult, x2, [x, x])
            b.ssa(0, .intMult, y2, [y, y])
            b.ssa(0, .intMult, y7, [y2, b.cst(7)])
            b.ssa(0, .intSub, l, [y7, b.cst(1)])
            b.ssa(0, .intEqual, c, [l, x2])
            return c
        }
        var f = b.f
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        #expect(f.deobfuscation!.changes[0].detail.contains("always false"))
    }

    @Test func rangeOfAMaskedValue() {
        // (x & 0xff) < 0x100 always holds.
        let (b, _, _, _) = Self.diamond { b, x in
            let m = b.ver(B.t(0x10), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intAnd, m, [x, b.cst(0xff)])
            b.ssa(0, .intLess, c, [m, b.cst(0x100)])
            return c
        }
        var f = b.f
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        #expect(f.deobfuscation!.changes[0].detail.contains("value range"))
    }

    @Test func realConditionsStay() {
        let (b, _, _, _) = Self.diamond { b, x in
            let t1 = b.ver(B.t(0x10), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intMult, t1, [x, b.cst(3)])
            b.ssa(0, .intEqual, c, [t1, b.cst(9)])
            return c
        }
        var f = b.f
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 0)
        #expect(f.blocks[0].succs.count == 2)
    }

    // MARK: Control-flow flattening

    static let state = B.x(9, 4)

    /// A flattened function: entry sets the state to 0x11 and enters the dispatcher (blocks 1,
    /// 2, 6 compare the state with 0x11, 0x22, 0x33); case blocks 3 and 4 do work and set the
    /// next state; case 5 returns. `case3Next` builds block 3's state update.
    static func flattened(_ case3Next: (inout B) -> Void = { b in b.op(3, .copy, NIRBuilder.x(9, 4), [NIRBuilder.k(0x22, 4)]) }) -> B {
        var b = B(blocks: 7)
        b.edge(0, 1)
        b.op(0, .copy, state, [B.k(0x11, 4)])
        b.op(0, .branch, nil, [B.dest(1)])
        // Dispatcher.
        b.edge(1, 3); b.edge(1, 2, fall: true)
        b.op(1, .intEqual, B.t(0x100, 1), [state, B.k(0x11, 4)])
        b.op(1, .cbranch, nil, [B.dest(1 + 2), B.t(0x100, 1)])
        b.edge(2, 4); b.edge(2, 6, fall: true)
        b.op(2, .intEqual, B.t(0x110, 1), [state, B.k(0x22, 4)])
        b.op(2, .cbranch, nil, [B.dest(4), B.t(0x110, 1)])
        b.edge(6, 5); b.edge(6, 1, fall: true)
        b.op(6, .intEqual, B.t(0x120, 1), [state, B.k(0x33, 4)])
        b.op(6, .cbranch, nil, [B.dest(5), B.t(0x120, 1)])
        // Case 0x11.
        b.op(3, .intAdd, B.x(0), [B.x(0), B.k(1)])
        case3Next(&b)
        b.op(3, .branch, nil, [B.dest(1)])
        b.edge(3, 1)
        // Case 0x22.
        b.op(4, .intMult, B.x(0), [B.x(0), B.k(3)])
        b.op(4, .copy, state, [B.k(0x33, 4)])
        b.op(4, .branch, nil, [B.dest(1)])
        b.edge(4, 1)
        // Case 0x33: return.
        b.op(5, .return, nil, [B.k(0)])
        return b
    }

    @Test func dispatcherIsRemovedAndTransitionsRecovered() {
        var f = Self.flattened().f
        UnflattenPass().run(&f)
        let r = try! #require(f.deobfuscation)
        #expect(r.stateTransitionsRecovered == 3)
        #expect(r.dispatchersRemoved == 1)
        #expect(r.blocksRemoved == 3)
        #expect(f.blocks[0].succs == [3])
        #expect(f.blocks[3].succs == [4])
        #expect(f.blocks[4].succs == [5])
        for b in [1, 2, 6] { #expect(f.blocks[b].ops.allSatisfy { f.ops[Int($0)].dead }) }
        // The state writes are dead.
        let stateWrites = f.ops.filter { !$0.dead && $0.output >= 0 && f[$0.output].loc == Self.state }
        #expect(stateWrites.isEmpty)
        #expect(r.changes.first?.detail.contains("dispatcher removed") == true)
    }

    @Test func conditionalTransitionBecomesABranch() {
        // Block 3: state = x0 < 10 ? 0x22 : 0x33 (a select, as from cmov / csel).
        var f = Self.flattened { b in
            b.op(3, .intSLess, B.t(0x200, 1), [B.x(0), B.k(10)])
            b.op(3, .select, Self.state, [B.t(0x200, 1), B.k(0x22, 4), B.k(0x33, 4)])
        }.f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        #expect(f.deobfuscation?.dispatchersRemoved == 1)
        let last = f.lastLiveOp(3)!
        #expect(f.ops[Int(last)].opcode == .cbranch)
        #expect(Set(f.blocks[3].succs) == [4, 5])
        #expect(f.blocks[3].fallthroughBlock == 5)
        #expect(f[f.ops[Int(last)].inputs[0]].loc.offset == B.blockStart(4))
    }

    @Test func stateComputedFromTheDispatchedValue() {
        // Block 3: state = state + 0x11 (only knowable from the state that selected block 3).
        var f = Self.flattened { b in b.op(3, .intAdd, Self.state, [Self.state, B.k(0x11, 4)]) }.f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        #expect(f.blocks[3].succs == [4])
    }

    @Test func liveDispatcherWritesBlockRecovery() {
        // A case block reads the dispatcher's comparison temp: redirecting would change it.
        var b = Self.flattened()
        b.op(5, .intZext, B.x(1), [B.t(0x120, 1)], at: nil)
        // Move the return after the read.
        let ops = b.f.blocks[5].ops
        b.f.blocks[5].ops = [ops[1], ops[0]]
        var f = b.f
        UnflattenPass().run(&f)
        #expect(f.blocks[4].succs == [1])
        #expect(f.deobfuscation?.dispatchersRemoved == 0)
    }

    @Test func ordinaryLoopIsLeftAlone() {
        // for (i = 0; i != 10; i++): only the entry edge has a constant state.
        var b = B(blocks: 4)
        b.edge(0, 1)
        b.op(0, .copy, Self.state, [B.k(0, 4)])
        b.op(0, .branch, nil, [B.dest(1)])
        b.edge(1, 3); b.edge(1, 2, fall: true)
        b.op(1, .intEqual, B.t(0x100, 1), [Self.state, B.k(10, 4)])
        b.op(1, .cbranch, nil, [B.dest(3), B.t(0x100, 1)])
        b.edge(2, 1)
        b.op(2, .intAdd, Self.state, [Self.state, B.k(1, 4)])
        b.op(2, .branch, nil, [B.dest(1)])
        b.op(3, .return, nil, [B.k(0)])
        var f = b.f
        let before = f.blocks.map(\.succs)
        UnflattenPass().run(&f)
        #expect(f.blocks.map(\.succs) == before)
        #expect(f.deobfuscation?.stateTransitionsRecovered ?? 0 == 0)
    }

    @Test func fullPipelinePrintsStraightLineCode() {
        var f = Self.flattened().f
        f.returnSize = 0
        let pipeline = NPipeline.standard.deobfuscating(.flattening)
        let (body, _) = pipeline.run(&f)
        let text = NEmitter.emit(body, function: f, context: .empty).map(\.text).joined(separator: "\n")
        #expect(!text.contains("while"))
        #expect(!text.contains("0x22"))
        #expect(!text.contains("goto"))
        #expect(f.deobfuscation?.dispatchersRemoved == 1)
    }

    // MARK: Options and wiring

    @Test func optionsParseAndPipelineOrder() throws {
        #expect(try DeobfuscationOptions.parse(["mba", "opaque", "cff"]) == .all)
        #expect(try DeobfuscationOptions.parse(["all"]) == .all)
        #expect(try DeobfuscationOptions.parse([]) == [])
        #expect(throws: SeeError.self) { try DeobfuscationOptions.parse(["bogus"]) }
        #expect(DeobfuscationOptions.all.nameList == ["mba", "opaque_predicates", "flattening"])

        let std = NPipeline.standard
        #expect(std.deobfuscating([]).irPasses.map(\.name) == std.irPasses.map(\.name))
        let names = std.deobfuscating(.all).irPasses.map(\.name)
        #expect(names.firstIndex(of: "unflatten")! == names.firstIndex(of: "stack-frame")! + 1)
        #expect(names.firstIndex(of: "mba")! > names.firstIndex(of: "ssa")!)
        #expect(names.filter { $0 == "simplify" }.count == 2)
        #expect(names.firstIndex(of: "opaque-predicates")! < names.lastIndex(of: "simplify")!)

        // Part of the cache key.
        #expect(DecompileOptions() != DecompileOptions(deobfuscation: .mba))
    }

    @Test func reportSummary() {
        var r = DeobfuscationReport()
        #expect(r.summary == "no changes")
        r.mbaSimplified = 2
        r.opaquePredicatesRemoved = 1
        #expect(r.summary == "2 MBA expressions simplified, 1 opaque predicate removed")
    }

    // MARK: Whole pipeline

    @Test func mbaThroughTheWholePipeline() {
        // x0 = (x0 ^ x1) + ((x0 & x1) << 1); return.
        var b = B(blocks: 1)
        b.op(0, .intXor, B.x(2), [B.x(0), B.x(1)])
        b.op(0, .intAnd, B.x(3), [B.x(0), B.x(1)])
        b.op(0, .intLeft, B.x(3), [B.x(3), B.k(1)])
        b.op(0, .intAdd, B.x(0), [B.x(2), B.x(3)])
        b.op(0, .return, nil, [B.k(0)])
        var f = b.f
        let (body, _) = NPipeline.standard.deobfuscating(.mba).run(&f)
        let text = NEmitter.emit(body, function: f, context: .empty).map(\.text).joined(separator: "\n")
        #expect(f.deobfuscation?.mbaSimplified == 1)
        #expect(!text.contains("^"))
        #expect(!text.contains("<<"))
    }

    static let program: Program? = try? EngineTests.analysed()

    @Test func everyLsFunctionDecompilesWithAllPasses() throws {
        let p = try #require(Self.program)
        let dec = Decompiler(program: p)
        var failures = 0, changed = 0
        for info in p.functions().filter({ $0.kind == .normal }) {
            do {
                let r = try dec.decompile(info.address, options: .init(deobfuscation: .all), backend: "native")
                #expect(r.deobfuscation?.passes == DeobfuscationOptions.all.nameList)
                if let d = r.deobfuscation, !d.isEmpty { changed += 1; for c in d.changes { print("CHG \(info.address.hex) \(c.pass): \(c.detail)") } }
            } catch {
                failures += 1
            }
        }
        print("ls with deobfuscation: \(failures) failures, \(changed) functions changed")
        #expect(failures == 0)
    }
}
