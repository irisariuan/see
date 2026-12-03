import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// Deobfuscation beyond the first version's limits: MBA over more than 4 leaves, wider opaque
/// predicates (odd moduli, more leaves, the bit-vector prover), and flattening with flag tests,
/// multi-location state, computed and table-driven next states, dispatcher stores, implicit
/// register liveness and shared tails; plus the Ghidra routing and the listing write-back.
@Suite struct DeobfuscationLimitsTests {
    typealias B = NIRBuilder
    typealias E = MBAExpr

    static func v(_ i: Int) -> E { .v(i) }
    static func agrees(_ a: E, _ b: E) -> Bool { MBASimplifier.equivalent(a, b, mask: nMask(8)) }
    /// (x ^ y) + 2(x & y), an obfuscated x + y.
    static func obfAdd(_ x: E, _ y: E) -> E { .add(.xor(x, y), .mul(.and(x, y), .c(2))) }

    // MARK: MBA

    @Test func sixLeafLinearMBAIsPartitioned() throws {
        // (a+b) + (c^d) + (e+f), every part obfuscated: 6 leaves, three independent groups.
        let a = Self.v(0), b = Self.v(1), c = Self.v(2), d = Self.v(3), e = Self.v(4), f = Self.v(5)
        let expr = E.add(.add(Self.obfAdd(a, b), .sub(.or(c, d), .and(c, d))), Self.obfAdd(e, f))
        let r = try #require(MBASimplifier.simplify(expr, width: 8))
        let want = E.add(.add(.add(a, b), .xor(c, d)), .add(e, f))
        #expect(Self.agrees(r.expr, want))
        #expect(r.expr.cost <= want.cost)
        // The basis method alone (no rewrite rules) solves it by partitioning the variables.
        let basis = try #require(MBASimplifier.basisSimplify(expr, mask: nMask(8)))
        #expect(basis.method.contains("partitioned"))
        #expect(Self.agrees(basis.expr, want))
        #expect(basis.expr.cost <= want.cost + 2)
    }

    @Test func sixLeafProductIsSolvedBySubExpressions() throws {
        // ((v0 ^ v1) + 2(v0 & v1) + v2) * ((v3 | v4) + (v3 & v4) + v5) = (v0+v1+v2)(v3+v4+v5).
        let l = E.add(Self.obfAdd(Self.v(0), Self.v(1)), Self.v(2))
        let r0 = E.add(.add(.or(Self.v(3), Self.v(4)), .and(Self.v(3), Self.v(4))), Self.v(5))
        let expr = E.mul(l, r0)
        let r = try #require(MBASimplifier.simplify(expr, width: 8))
        let want = E.mul(.add(.add(Self.v(0), Self.v(1)), Self.v(2)), .add(.add(Self.v(3), Self.v(4)), Self.v(5)))
        #expect(Self.agrees(r.expr, want))
        #expect(r.expr.cost <= want.cost)
    }

    @Test func fiveLeafBitwiseSubtreeExpands() throws {
        // (a & b & c & d & e) + (a | b | c | d | e) − ((a & b & c & d & e) + (a | b | c | d | e)) + x = x
        // needs the 5-leaf truth table.
        let a = Self.v(0), b = Self.v(1), c = Self.v(2), d = Self.v(3), e = Self.v(4)
        let all = E.and(.and(.and(.and(a, b), c), d), e)
        let any = E.or(.or(.or(.or(a, b), c), d), e)
        let expr = E.sub(.add(.add(all, any), Self.v(5)), .add(any, all))
        let r = try #require(MBASimplifier.simplify(expr, width: 8))
        #expect(r.expr == Self.v(5))
    }

    // MARK: Opaque predicates

    static func diamond(_ cond: (inout B, NValueID) -> NValueID) -> NFunction {
        var b = B(blocks: 4)
        b.f.isSSA = true
        b.edge(0, 2); b.edge(0, 1, fall: true); b.edge(1, 3); b.edge(2, 3)
        let x = b.ver(B.x(0), 0)
        let c = cond(&b, x)
        b.ssa(0, .cbranch, -1, [b.f.value(B.dest(2)), c])
        let one = b.ver(B.x(3), 1), two = b.ver(B.x(3), 2), phi = b.ver(B.x(3), 3)
        b.ssa(1, .copy, one, [b.cst(1)])
        b.ssa(1, .branch, -1, [b.f.value(B.dest(3))])
        b.ssa(2, .copy, two, [b.cst(2)])
        b.ssa(3, .multiequal, phi, [one, two])
        b.ssa(3, .store, -1, [b.cst(UInt64(B.ramSpace)), b.cst(0x9000), phi])
        b.ssa(3, .return, -1, [b.cst(0)])
        return b.f
    }

    @Test func productOfThreeConsecutiveIsDivisibleByThree() {
        // x = zext(w0 as 2 bytes): x(x+1)(x+2) < 2^64, so % 3 == 0 holds (mod 3, no overflow).
        var f = Self.diamond { b, _ in
            let w = b.ver(B.x(1, 2), 0)
            let x = b.ver(B.t(0x08), 1), x1 = b.ver(B.t(0x10), 1), x2 = b.ver(B.t(0x18), 1)
            let p = b.ver(B.t(0x20), 1), q = b.ver(B.t(0x28), 1), r = b.ver(B.t(0x30), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intZext, x, [w])
            b.ssa(0, .intAdd, x1, [x, b.cst(1)])
            b.ssa(0, .intAdd, x2, [x, b.cst(2)])
            b.ssa(0, .intMult, p, [x, x1])
            b.ssa(0, .intMult, q, [p, x2])
            b.ssa(0, .intRem, r, [q, b.cst(3)])
            b.ssa(0, .intEqual, c, [r, b.cst(0)])
            return c
        }
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        #expect(f.deobfuscation?.changes.first?.detail.contains("mod 3") == true)
        #expect(f.deobfuscation?.edges?.first?.kind == .neverTaken)
    }

    @Test func wrappingProductModThreeStays() {
        // With a full 64-bit x the product wraps: not provable, so it stays.
        var f = Self.diamond { b, x in
            let x1 = b.ver(B.t(0x10), 1), x2 = b.ver(B.t(0x18), 1)
            let p = b.ver(B.t(0x20), 1), q = b.ver(B.t(0x28), 1), r = b.ver(B.t(0x30), 1), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intAdd, x1, [x, b.cst(1)])
            b.ssa(0, .intAdd, x2, [x, b.cst(2)])
            b.ssa(0, .intMult, p, [x, x1])
            b.ssa(0, .intMult, q, [p, x2])
            b.ssa(0, .intRem, r, [q, b.cst(3)])
            b.ssa(0, .intEqual, c, [r, b.cst(0)])
            return c
        }
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 0)
    }

    @Test func fiveLeafParityPredicate() {
        // a(a+1) + b(b+1) + c(c+1) + d(d+1) + 2e is even: 5 leaves, enumerated mod 4.
        var f = Self.diamond { b, a in
            var acc: NValueID = -1
            var off: UInt64 = 0x100
            func t() -> NValueID { off += 8; return b.ver(B.t(off), 1) }
            for leaf in [a, b.ver(B.x(1), 0), b.ver(B.x(2), 0), b.ver(B.x(4), 0)] {
                let s = t(), m = t()
                b.ssa(0, .intAdd, s, [leaf, b.cst(1)])
                b.ssa(0, .intMult, m, [leaf, s])
                if acc < 0 { acc = m } else { let n = t(); b.ssa(0, .intAdd, n, [acc, m]); acc = n }
            }
            let e2 = t(), sum = t(), low = t(), c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intMult, e2, [b.ver(B.x(5), 0), b.cst(2)])
            b.ssa(0, .intAdd, sum, [acc, e2])
            b.ssa(0, .intAnd, low, [sum, b.cst(1)])
            b.ssa(0, .intEqual, c, [low, b.cst(0)])
            return c
        }
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
    }

    @Test func bitVectorProverDecidesWhatBitsCannot() {
        // ((x ^ y) & ~(x | y)) == 0 always holds; known bits and low-bit enumeration miss it.
        NPredicateSolver.install(SymbolicPredicateProver.prove)
        var f = Self.diamond { b, x in
            let y = b.ver(B.x(1), 0)
            let xo = b.ver(B.t(0x10), 1), o = b.ver(B.t(0x18), 1), n = b.ver(B.t(0x20), 1), a = b.ver(B.t(0x28), 1)
            let c = b.ver(B.t(0x40, 1), 1)
            b.ssa(0, .intXor, xo, [x, y])
            b.ssa(0, .intOr, o, [x, y])
            b.ssa(0, .intNegate, n, [o])
            b.ssa(0, .intAnd, a, [xo, n])
            b.ssa(0, .intEqual, c, [a, b.cst(0)])
            return c
        }
        OpaquePredicatePass().run(&f)
        #expect(f.deobfuscation?.opaquePredicatesRemoved == 1)
        #expect(f.deobfuscation?.changes.first?.detail.contains("bit-vector solver") == true)
    }

    @Test func proverLeavesRealConditions() {
        let x = NPredicateTerm.symbol(0, size: 8)
        let t = NPredicateTerm.op(.intEqual, [.op(.intMult, [x, .constant(3, size: 8)], size: 8), .constant(9, size: 8)], size: 1)
        #expect(SymbolicPredicateProver.prove(t) == nil)
        let sq = NPredicateTerm.op(.intMult, [x, x], size: 8)
        let never = NPredicateTerm.op(.intEqual, [.op(.intAnd, [sq, .constant(3, size: 8)], size: 8), .constant(2, size: 8)], size: 1)
        #expect(SymbolicPredicateProver.prove(never) == false)
    }

    // MARK: Flattening

    static let state = B.x(9, 4)

    /// Entry → dispatcher (blocks 1, 2, 6 test the state for 0x11, 0x22, 0x33) → cases 3, 4, 5
    /// (5 returns). `test(b, block, k, flag)` builds a block's comparison into `flag`.
    static func flattened(test: (inout B, Int, UInt64, Varnode) -> Void = { b, blk, k, flag in
                              b.op(blk, .intEqual, flag, [state, B.k(k, 4)]) },
                          entry: (inout B) -> Void = { b in b.op(0, .copy, state, [B.k(0x11, 4)]) },
                          case3: (inout B) -> Void = { b in b.op(3, .copy, state, [B.k(0x22, 4)]) },
                          case4: (inout B) -> Void = { b in b.op(4, .copy, state, [B.k(0x33, 4)]) },
                          blocks: Int = 7) -> B {
        var b = B(blocks: blocks)
        b.edge(0, 1)
        entry(&b)
        b.op(0, .branch, nil, [B.dest(1)])
        for (blk, k, hit, miss, flag) in [(1, UInt64(0x11), 3, 2, B.t(0x100, 1)), (2, 0x22, 4, 6, B.t(0x110, 1)), (6, 0x33, 5, 1, B.t(0x120, 1))] {
            b.edge(blk, hit); b.edge(blk, miss, fall: true)
            test(&b, blk, k, flag)
            b.op(blk, .cbranch, nil, [B.dest(hit), flag])
        }
        b.op(3, .intAdd, B.x(0), [B.x(0), B.k(1)])
        case3(&b)
        b.op(3, .branch, nil, [B.dest(1)])
        b.edge(3, 1)
        b.op(4, .intMult, B.x(0), [B.x(0), B.k(3)])
        case4(&b)
        b.op(4, .branch, nil, [B.dest(1)])
        b.edge(4, 1)
        b.op(5, .return, nil, [B.k(0)])
        return b
    }

    static func expectStraightLine(_ f: NFunction) {
        #expect(f.deobfuscation?.dispatchersRemoved == 1)
        #expect(f.blocks[0].succs == [3])
        #expect(f.blocks[3].succs == [4])
        #expect(f.blocks[4].succs == [5])
    }

    @Test func flagTestsSeedRelativeUpdates() {
        // x86 `sub eax, k; je`: flag = (state − k) == 0; case 3 does state += 0x11.
        var f = Self.flattened(test: { b, blk, k, flag in
            let t = B.t(0x200 + UInt64(blk) * 8, 4)
            b.op(blk, .intSub, t, [Self.state, B.k(k, 4)])
            b.op(blk, .intEqual, flag, [t, B.k(0, 4)])
        }, case3: { b in b.op(3, .intAdd, Self.state, [Self.state, B.k(0x11, 4)]) }).f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        Self.expectStraightLine(f)
    }

    @Test func negatedFlagTestIsAStateTest() {
        // `jne` over an inverted zero flag still identifies the dispatched state.
        var b = B(blocks: 1)
        let t = B.t(0x200, 4), z = B.t(0x208, 1), nz = B.t(0x210, 1)
        b.op(0, .intXor, t, [Self.state, B.k(0x44, 4)])
        b.op(0, .intEqual, z, [t, B.k(0, 4)])
        b.op(0, .boolNegate, nz, [z])
        let f = b.f
        let cond = f.values.firstIndex { $0.loc == nz }.map(NValueID.init)!
        #expect(NFlattening.isStateTest(f, 0, cond, Self.state, 0x44, taken: false))
        #expect(!NFlattening.isStateTest(f, 0, cond, Self.state, 0x44, taken: true))
    }

    @Test func stateSpreadOverTwoLocations() {
        // The dispatcher switches on s1 ^ s2; every case writes both halves.
        let s2 = B.x(10, 4)
        var f = Self.flattened(test: { b, blk, k, flag in
            let t = B.t(0x200 + UInt64(blk) * 8, 4)
            b.op(blk, .intXor, t, [Self.state, s2])
            b.op(blk, .intEqual, flag, [t, B.k(k, 4)])
        }, entry: { b in
            b.op(0, .copy, Self.state, [B.k(0x10, 4)]); b.op(0, .copy, s2, [B.k(0x01, 4)])
        }, case3: { b in
            b.op(3, .copy, Self.state, [B.k(0x20, 4)]); b.op(3, .copy, s2, [B.k(0x02, 4)])
        }, case4: { b in
            b.op(4, .copy, Self.state, [B.k(0x30, 4)]); b.op(4, .copy, s2, [B.k(0x03, 4)])
        }).f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        Self.expectStraightLine(f)
        #expect(f.deobfuscation?.changes.first?.detail.contains(":") == true)
    }

    @Test func nextStateComputedArithmetically() {
        // state = 0x22 + 0x11 * (x0 < 10): no select, just arithmetic on the condition.
        var f = Self.flattened(case3: { b in
            b.op(3, .intSLess, B.t(0x300, 1), [B.x(0), B.k(10)])
            b.op(3, .intZext, B.t(0x308, 4), [B.t(0x300, 1)])
            b.op(3, .intMult, B.t(0x310, 4), [B.t(0x308, 4), B.k(0x11, 4)])
            b.op(3, .intAdd, Self.state, [B.t(0x310, 4), B.k(0x22, 4)])
        }).f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        let last = f.lastLiveOp(3)!
        #expect(f.ops[Int(last)].opcode == .cbranch)
        #expect(Set(f.blocks[3].succs) == [4, 5])
        #expect(f.deobfuscation?.dispatchersRemoved == 1)
    }

    @Test func nextStateFromALookupTable() {
        // state = table[1] with the table in read-only memory.
        var b = Self.flattened(case3: { b in
            b.op(3, .copy, B.t(0x300), [B.k(1)])
            b.op(3, .intMult, B.t(0x308), [B.t(0x300), B.k(4)])
            b.op(3, .intAdd, B.t(0x310), [B.t(0x308), B.k(0x8000)])
            b.op(3, .load, Self.state, [B.ramID, B.t(0x310)])
        })
        var mem = FakeMemory()
        mem.write(0x8000, 0x11, size: 4)
        mem.write(0x8004, 0x22, size: 4)
        b.f.memory = mem
        var f = b.f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        Self.expectStraightLine(f)
    }

    @Test func dispatcherStoresAreReplayed() {
        // The head spills the state to a global before testing it.
        var b = Self.flattened(test: { b, blk, k, flag in
            if blk == 1 { b.op(1, .store, nil, [B.ramID, B.k(0xA000), Self.state]) }
            b.op(blk, .intEqual, flag, [Self.state, B.k(k, 4)])
        })
        b.f.memory = FakeMemory()
        var f = b.f
        UnflattenPass().run(&f)
        #expect(f.deobfuscation?.stateTransitionsRecovered == 3)
        Self.expectStraightLine(f)
        // Block 3 (state 0x22 next) now stores 0x22 to the global itself.
        let stores = f.liveOps(3).map { f.ops[Int($0)] }.filter { $0.opcode == .store }
        #expect(stores.count == 1)
        #expect(stores.first.map { f[$0.inputs[2]].loc.offset } == 0x22)
        #expect(f.deobfuscation?.changes.contains { $0.detail.contains("replayed") } == true)
    }

    @Test func returnRegisterLivenessBlocksRedirect() {
        // The last test leaves its flag in w0 (the return register); case 5 returns it unset.
        var f = Self.flattened(test: { b, blk, k, flag in
            b.op(blk, .intEqual, flag, [Self.state, B.k(k, 4)])
            if blk == 6 { b.op(6, .intZext, B.x(0, 4), [flag]) }
        }).f
        UnflattenPass().run(&f)
        // Edges into case 5 would skip the write of x0 that the return reads.
        #expect(f.blocks[4].succs != [5])
        #expect(f.deobfuscation?.dispatchersRemoved == 0)
    }

    @Test func implicitReadsCoverCallsAndReturns() {
        let f = B(blocks: 1).f
        let call = NFlattening.implicitReads(f, .call)
        let ret = NFlattening.implicitReads(f, .return)
        #expect(call.contains(B.x(0)) && call.contains(B.x(7)))
        #expect(ret.contains(B.x(0)) && ret.contains(B.x(19)))
        #expect(NFlattening.implicitReads(f, .intAdd).isEmpty)
        let plain = B(arch: B.plain, blocks: 1).f
        #expect(NFlattening.implicitReads(plain, .return).first?.size == Int32.max)
    }

    @Test func sharedTailIsDuplicated() {
        // Cases 3 and 4 put the next state in x5 and jump to tail 7, which stores x0 (real work)
        // and then sets state = x5: resolvable only per predecessor.
        var b = Self.flattened(case3: { b in
            b.op(3, .copy, B.x(5, 4), [B.k(0x22, 4)])
        }, case4: { b in
            b.op(4, .copy, B.x(5, 4), [B.k(0x33, 4)])
        }, blocks: 8)
        // Redirect 3 and 4 to the tail.
        for c in [3, 4] {
            b.f.blocks[c].succs = [7]
            b.f.blocks[1].preds.removeAll { $0 == NBlockID(c) }
            let last = b.f.lastLiveOp(NBlockID(c))!
            b.f.ops[Int(last)].inputs[0] = b.f.value(B.dest(7))
            b.edge(c, 7)
        }
        b.op(7, .store, nil, [B.ramID, B.k(0xB000), B.x(0)])
        b.op(7, .copy, Self.state, [B.x(5, 4)])
        b.op(7, .branch, nil, [B.dest(1)])
        b.edge(7, 1)
        var f = b.f
        UnflattenPass().run(&f)
        let r = f.deobfuscation!
        #expect(r.changes.contains { $0.detail.contains("duplicated") })
        #expect(r.dispatchersRemoved == 1)
        #expect(r.stateTransitionsRecovered == 3)
        // The original tail is gone; each case reaches its own copy, which goes to the next case.
        #expect(f.blocks[7].ops.allSatisfy { f.ops[Int($0)].dead })
        let c3 = f.blocks[3].succs, c4 = f.blocks[4].succs
        #expect(c3.count == 1 && c4.count == 1 && c3 != c4)
        #expect(f.blocks[Int(c3[0])].succs == [4])
        #expect(f.blocks[Int(c4[0])].succs == [5])
        #expect(r.edges?.allSatisfy { $0.to >> 56 != 0xFD } == true)
    }

    @Test func duplicatedTailsPrintWithoutGotos() {
        var b = Self.flattened(case3: { b in b.op(3, .copy, B.x(5, 4), [B.k(0x22, 4)]) },
                               case4: { b in b.op(4, .copy, B.x(5, 4), [B.k(0x33, 4)]) }, blocks: 8)
        for c in [3, 4] {
            b.f.blocks[c].succs = [7]
            b.f.blocks[1].preds.removeAll { $0 == NBlockID(c) }
            let last = b.f.lastLiveOp(NBlockID(c))!
            b.f.ops[Int(last)].inputs[0] = b.f.value(B.dest(7))
            b.edge(c, 7)
        }
        b.op(7, .store, nil, [B.ramID, B.k(0xB000), B.x(0)])
        b.op(7, .copy, Self.state, [B.x(5, 4)])
        b.op(7, .branch, nil, [B.dest(1)])
        b.edge(7, 1)
        var f = b.f
        f.returnSize = 0
        let (body, _) = NPipeline.standard.deobfuscating(.flattening).run(&f)
        let text = NEmitter.emit(body, function: f, context: .empty).map(\.text).joined(separator: "\n")
        #expect(!text.contains("goto"))
        #expect(!text.contains("while"))
    }

    @Test func recoveredEdgesAreReported() {
        var f = Self.flattened().f
        UnflattenPass().run(&f)
        let edges = f.deobfuscation?.edges ?? []
        #expect(edges.count == 3)
        #expect(edges.allSatisfy { $0.kind == .recovered && $0.pass == "flattening" })
        #expect(Set(edges.map(\.to)) == [B.blockStart(3), B.blockStart(4), B.blockStart(5)])
    }

    // MARK: Backends and the listing

    static let program: Program? = try? EngineTests.analysed()

    @Test func ghidraWithPassesUsesTheNativeDecompiler() throws {
        let p = try #require(Self.program)
        let dec = Decompiler(program: p)
        // A function the native decompiler handles completely.
        let fn = try #require(p.functions().filter { $0.kind == .normal }.first { info in
            (try? dec.decompile(info.address, backend: "auto"))?.backend == "native"
        })
        let r = try dec.decompile(fn.address, options: .init(deobfuscation: .all), backend: "ghidra")
        #expect(r.backend == "native")
        #expect(r.deobfuscation != nil)
        #expect(r.warnings.contains { $0.contains("instead of ghidra") })
        // Without passes Ghidra still runs.
        #expect(try dec.decompile(fn.address, backend: "ghidra").backend == "ghidra")
    }

    @Test func annotationsWriteCommentsAndReferences() throws {
        let p = try #require(Self.program)
        let s = Session(id: "deobf-annotate", program: p, store: nil)
        let fn = try #require(p.functions().first { $0.kind == .normal })
        var d = DeobfuscationReport()
        let from = fn.address, to = fn.address + 0x40
        d.edges = [.init(pass: "flattening", kind: .recovered, from: from, to: to),
                   .init(pass: "opaque_predicates", kind: .neverTaken, from: from + 4, to: to + 8)]
        let (comments, refs) = annotateDeobfuscation(s, d)
        #expect(comments == 2)
        #expect(refs == 1)
        #expect(p.xrefs(from: from).contains(XRef(from: from, to: to, kind: .jump)))
        let text = ListingAnnotations.forProgram(p).comment(at: from + 4, kind: .post) ?? ""
        #expect(text.contains("opaque predicate"))
        // Idempotent.
        #expect(annotateDeobfuscation(s, d) == (0, 0))
        ListingAnnotationEditor.setComment(p, at: from, kind: .post, text: nil)
        ListingAnnotationEditor.setComment(p, at: from + 4, kind: .post, text: nil)
    }
}
