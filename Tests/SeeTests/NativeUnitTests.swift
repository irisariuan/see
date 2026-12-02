import Testing
import Foundation
@testable import SeeCore
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Native decompiler stages driven directly with hand-built IR, statements and p-code: AST
/// helpers, the emitter, lowering, the flat and region structurers, predication, constant
/// folding and fallback assessment. No binary needed.
@Suite struct NativeUnitTests {
    typealias B = NIRBuilder

    // MARK: AST

    @Test func expressionEffectsAndMemoryReads() {
        let v = NExpr.variable("a", kind: .register, size: 8)
        let call = NExpr.call(target: .address(0x10, size: 8), args: [], size: 8)
        let intrinsic = NExpr.intrinsic("brk", [], size: 0)
        let load = NExpr.load(v, size: 8)
        #expect(call.hasSideEffects && intrinsic.hasSideEffects)
        #expect(!load.hasSideEffects && NExpr.load(call, size: 8).hasSideEffects)
        #expect(NExpr.op(.intAdd, [v, call], size: 8).hasSideEffects)
        #expect(!v.hasSideEffects)
        for e in [load, call, intrinsic, NExpr.op(.intAdd, [v, load], size: 8)] { #expect(e.readsMemory) }
        #expect(!NExpr.op(.intAdd, [v, .constant(1, size: 8)], size: 8).readsMemory)
        #expect(!v.readsMemory)
    }

    // MARK: Emitter

    static func emit(_ body: [NStmt], _ f: NFunction? = nil, context: NEmitContext = .empty) -> String {
        var fn = f ?? B(blocks: 2).f
        if f == nil { fn.returnSize = 0 }
        return NEmitter.emit(body, function: fn, context: context).map(\.text).joined(separator: "\n")
    }

    @Test func emitterTypeNames() {
        #expect(NEmitter.typeName(4, float: true) == "float")
        #expect(NEmitter.typeName(8, float: true) == "double")
        #expect(NEmitter.typeName(10, float: true) == "float80")
        #expect(NEmitter.typeName(3) == "undefined3")
        #expect(NEmitter.typeName(0) == "void")
        #expect(NEmitter.typeName(4, signed: true) == "int32_t")
    }

    @Test func emitterCommentsLabelsAndAddresses() {
        var b = B(blocks: 2)
        b.f.variables = [NVariable(name: "param_1", kind: .parameter, size: 4)]
        b.f.parameters = [0]
        b.f.returnSize = 8
        let at: Address = 0x1000
        let ctx = NEmitContext(
            name: { $0 == B.blockStart(1) ? "named_label" : ($0 == 0x500 ? "g_value" : nil) },
            isFunction: { $0 == 0x600 },
            string: { $0 == 0x700 ? "a\nb\tc\rd\"e\\f" : ($0 == 0x800 ? String(repeating: "x", count: 250) : nil) },
            comment: { $0 == at ? "first\nsecond" : nil })
        let body: [NStmt] = [
            .assign(.variable("a", kind: .local, size: 8), .address(0x600, size: 8), at: at),
            .expr(.call(target: .address(0x700, size: 8), args: [.address(0x800, size: 8)], size: 0), at: at),
            .store(.address(0x500, size: 8), .constant(1, size: 8), size: 8, at: at),
            .label(1),
            .goto(1, at: at),
        ]
        let text = Self.emit(body, b.f, context: ctx)
        #expect(text.hasPrefix("uint64_t f(uint32_t param_1)"))
        // The comment is printed once even though three statements share its address.
        #expect(text.components(separatedBy: "// first").count == 2)
        #expect(text.contains("// second"))
        #expect(text.contains("a = sub_600;"))
        #expect(text.contains(#""a\nb\tc\rd\"e\\f"("#))
        #expect(text.contains(String(repeating: "x", count: 200) + "...\""))
        #expect(text.contains("g_value = 1;"))
        #expect(text.contains("named_label:"))
        #expect(text.contains("goto named_label;"))
    }

    @Test func emitterOperatorsAndIntrinsics() {
        let a = NExpr.variable("a", kind: .local, size: 4)
        let d = NExpr.variable("d", kind: .local, size: 8)
        let cases: [(NExpr, String)] = [
            (.op(.floatFloat2Float, [a], size: 8), "(double)a"),
            (.op(.floatTrunc, [d], size: 4), "(int32_t)d"),
            (.op(.piece, [], size: 8), "CONCAT00()"),
            (.op(.piece, [a, a], size: 8), "CONCAT44(a, a)"),
            (.op(.intCarry, [], size: 1), "CARRY0()"),
            (.op(.intSCarry, [], size: 1), "SCARRY0()"),
            (.op(.intSBorrow, [], size: 1), "SBORROW0()"),
            (.op(.floatAbs, [d], size: 8), "ABS(d)"),
            (.op(.floatSqrt, [d], size: 8), "SQRT(d)"),
            (.op(.floatCeil, [d], size: 8), "CEIL(d)"),
            (.op(.floatFloor, [d], size: 8), "FLOOR(d)"),
            (.op(.floatRound, [d], size: 8), "ROUND(d)"),
            (.op(.cpoolref, [d], size: 8), "CPOOLREF(d)"),
        ]
        for (e, s) in cases {
            let text = Self.emit([.expr(e, at: 0x1000)])
            #expect(text.contains("    \(s);"), "\(e) → \(text)")
        }
    }

    // MARK: IR

    @Test func instructionCountCountsAddresses() {
        var b = B()
        let at = b.address()
        b.op(0, .copy, B.x(0), [B.k(1)], at: at)
        b.op(0, .copy, B.x(1), [B.k(2)], at: at)
        b.op(0, .return, nil, [B.x(30)])
        #expect(b.f.instructionCount == 2)
    }

    // MARK: Lowering

    @Test func leafNamesEveryLocationKind() {
        var arch = B.plain
        arch.stackSpace = 5
        var f = NFunction(address: 0, name: "f", arch: arch)
        let r = f.newValue(Varnode(space: B.regSpace, offset: 0x20, size: 8), version: 3)
        let t = f.newValue(B.t(0x40, 4), version: 2)
        let s = f.value(Varnode(space: 5, offset: 0x18, size: 8))
        let o = f.value(Varnode(space: 9, offset: 0x30, size: 2))
        #expect(NLowering.leaf(f, r) == .variable("r20_8_3", kind: .register, size: 8))
        #expect(NLowering.leaf(f, t) == .variable("t40_2", kind: .temp, size: 4))
        #expect(NLowering.leaf(f, s) == .variable("stack_18", kind: .stack, size: 8))
        #expect(NLowering.leaf(f, o) == .variable("space9_30", kind: .temp, size: 2))
    }

    @Test func lowersMidBlockGotoTrapAndBareCalls() throws {
        var b = B(arch: B.plain, blocks: 3)
        // Block 0: a mid-block BRANCH, then a CALL and a CALLIND without ABI info, then a
        // nameless CALLOTHER.
        b.op(0, .branch, nil, [B.dest(2)])
        b.op(0, .call, nil, [B.ram(0x9000)])
        b.op(0, .callind, nil, [B.x(5)])
        b.op(0, .callother, B.x(1), [B.k(77, 4), B.x(2)])
        b.op(0, .branch, nil, [B.dest(1)])
        // Block 1: a trap whose target is a folded intrinsic.
        let brk = b.op(1, .callother, B.t(0x10), [B.k(3, 4)])
        b.f.ops[Int(brk)].fold = true
        b.f.arch.userOps[3] = "SoftwareBreakpoint"
        b.op(1, .branchind, nil, [B.t(0x10)])
        b.f.indirectJumps[1] = .trap
        b.op(2, .return, nil, [B.x(30)])
        let code = NLowering.lower(b.f)
        #expect(code[0].body.first == .goto(2, at: 0x1000))
        if case .expr(.call(.address(0x9000, _), let args, 0), _) = code[0].body[1] { #expect(args.isEmpty) } else { Issue.record("\(code[0].body)") }
        if case .expr(.call(.variable, _, 0), _) = code[0].body[2] {} else { Issue.record("\(code[0].body)") }
        if case .assign(_, .intrinsic("callother", let a, 8), _) = code[0].body[3] { #expect(a.count == 1) } else { Issue.record("\(code[0].body)") }
        if case .expr(.intrinsic("SoftwareBreakpoint", let a, 8), _)? = code[1].body.first { #expect(a.isEmpty) } else { Issue.record("\(code[1].body)") }
        if case .return(nil, _)? = code[1].terminator {} else { Issue.record("\(String(describing: code[1].terminator))") }
    }

    @Test func lowersAMidBlockConditionalBranch() {
        var b = B(arch: B.plain, blocks: 2)
        b.op(0, .cbranch, nil, [B.dest(1), B.x(3, 1)])
        b.op(0, .copy, B.x(1), [B.k(1)])
        b.op(0, .branch, nil, [B.dest(1)])
        b.op(1, .return, nil, [B.k(0)])
        let code = NLowering.lower(b.f)
        if case .branch(_, taken: 1, _)? = code[0].body.first {} else { Issue.record("\(code[0].body)") }
    }

    // MARK: Phase 0 passes and the flat structurer

    @Test func tempFoldFoldsSingleUsesWithinAnInstruction() {
        var b = B(arch: B.plain)
        let a = b.address()
        let once = b.op(0, .intAdd, B.t(0x10), [B.x(1), B.k(8)], at: a)       // used once → folds
        b.op(0, .copy, B.x(2), [B.t(0x10)], at: a)
        let load = b.op(0, .load, B.t(0x20), [B.ramID, B.x(3)], at: a)        // read after a store → stays
        b.op(0, .store, nil, [B.ramID, B.x(4), B.x(5)], at: a)
        let deadOp = b.op(0, .copy, B.x(9), [B.t(0x20)], at: a)
        b.f.ops[Int(deadOp)].dead = true
        b.op(0, .copy, B.x(6), [B.t(0x20)], at: a)
        let twice = b.op(0, .intAdd, B.t(0x30), [B.x(1), B.k(1)], at: a)      // used twice → stays
        b.op(0, .intAdd, B.x(7), [B.t(0x30), B.t(0x30)], at: a)
        let redefined = b.op(0, .copy, B.t(0x40), [B.x(1)], at: a)            // redefined before use
        b.op(0, .copy, B.t(0x40), [B.x(2)], at: a)
        let crosses = b.op(0, .copy, B.t(0x50), [B.x(1)], at: a)              // used by the next instruction
        b.op(0, .copy, B.x(8), [B.t(0x50)])
        let skipped = b.op(0, .copy, B.x(10), [B.x(1)])                       // not a temp
        var f = b.f
        TempFoldPass().run(&f)
        #expect(f.ops[Int(once)].fold)
        #expect(!f.ops[Int(load)].fold)
        #expect(!f.ops[Int(twice)].fold)
        #expect(!f.ops[Int(redefined)].fold)
        #expect(!f.ops[Int(crosses)].fold)
        #expect(!f.ops[Int(skipped)].fold)
        // Without SSA, coalescing falls back to the temp fold.
        var g = b.f
        CoalescePass().run(&g)
        #expect(g.ops[Int(once)].fold)
    }

    @Test func flatStructurerGotosAFallthroughThatIsNotNext() {
        var b = B(arch: B.plain, blocks: 3)
        b.edge(0, 1)
        b.edge(0, 2, fall: true)
        let c = NExpr.variable("c", kind: .register, size: 1)
        let code = [NBlockCode(body: [], terminator: .branch(c, taken: 1, at: 0x1000)),
                    NBlockCode(body: [], terminator: .return(nil, at: 0x1100)),
                    NBlockCode(body: [], terminator: .return(nil, at: 0x1200))]
        let out = FlatStructurer().structure(b.f, code)
        #expect(out.contains(.goto(2, at: 0x1000)))
        #expect(out.contains(.label(1)) && out.contains(.label(2)))
    }

    @Test func unusedLabelsAreDroppedInsideLoops() {
        let c = NExpr.constant(1, size: 1)
        let body: [NStmt] = [
            .while(c, [.label(1), .label(2), .goto(2, at: 0)]),
            .doWhile([.label(3), .break], c),
        ]
        let out = NStmt.removingUnusedLabels(body)
        #expect(out == [.while(c, [.label(2), .goto(2, at: 0)]), .doWhile([.break], c)])
    }

    // MARK: Region structurer

    static func cfg(_ n: Int) -> B { B(arch: B.plain, blocks: n) }

    /// Every statement, nested ones included.
    static func all(_ body: [NStmt]) -> [NStmt] {
        body.flatMap { s -> [NStmt] in
            switch s {
            case .if(_, let a, let b): [s] + all(a) + all(b)
            case .while(_, let a), .doWhile(let a, _), .loop(let a): [s] + all(a)
            case .switch(_, let cs, let d): [s] + cs.flatMap { all($0.body) } + all(d)
            default: [s]
            }
        }
    }

    @Test func negatesFloatComparisons() {
        let a = NExpr.variable("a", kind: .local, size: 8)
        #expect(NExpr.op(.floatEqual, [a, a], size: 1).negatedCondition == .op(.floatNotEqual, [a, a], size: 1))
        #expect(NExpr.op(.floatNotEqual, [a, a], size: 1).negatedCondition == .op(.floatEqual, [a, a], size: 1))
    }

    @Test func tooDeepNestingFallsBackToFlat() {
        // 0 → 1 → 2 → 3, each inlined into its predecessor.
        var b = Self.cfg(4)
        var code: [NBlockCode] = []
        for i in 0..<3 {
            b.edge(i, i + 1)
            code.append(NBlockCode(body: [.comment("B\(i)")], terminator: .goto(NBlockID(i + 1), at: 0)))
        }
        code.append(NBlockCode(body: [], terminator: .return(nil, at: 0)))
        let out = RegionStructurer(maxDepth: 0).structure(b.f, code)
        #expect(out == FlatStructurer().structure(b.f, code))
    }

    @Test func depthLimitHitInsideBothArmsOfABranchFallsBackToFlat() {
        // 0 → 1 / 2 → 3: both arms are inlined and both abort, leaving two empty arms.
        var b = Self.cfg(4)
        b.edge(0, 1); b.edge(0, 2, fall: true); b.edge(1, 3); b.edge(2, 3)
        let c = NExpr.call(target: .address(0x5000, size: 8), args: [], size: 1)
        let code = [NBlockCode(body: [], terminator: .branch(c, taken: 1, at: 0)),
                    NBlockCode(body: [.comment("one")], terminator: .goto(3, at: 0)),
                    NBlockCode(body: [.comment("two")], terminator: .goto(3, at: 0)),
                    NBlockCode(body: [], terminator: .return(nil, at: 0))]
        let out = RegionStructurer(maxDepth: 0).structure(b.f, code)
        #expect(out == FlatStructurer().structure(b.f, code))
    }

    @Test func switchTerminatorsThatAreNotGotoTablesStayAsIs() {
        let e = NExpr.variable("i", kind: .local, size: 4)
        for (cases, dflt) in [([NCase(values: [0], body: [.return(nil, at: 0)])], [NStmt]()),
                              ([NCase(values: [0], body: [.goto(1, at: 0)])], [NStmt.return(nil, at: 0)])] {
            var b = Self.cfg(2)
            b.edge(0, 1)
            let sw = NStmt.switch(e, cases, default: dflt)
            let code = [NBlockCode(body: [], terminator: sw), NBlockCode(body: [], terminator: .return(nil, at: 0))]
            let out = RegionStructurer().structure(b.f, code)
            #expect(out.contains(sw))
        }
    }

    @Test func sideEffectConditionsAreKeptWhenBothEdgesMeet() {
        let call = NExpr.call(target: .address(0x9000, size: 8), args: [], size: 1)
        // 0: if (c) goto 1 else 2;  1: if (call()) goto 2 (no fallthrough);  2: return
        var b = Self.cfg(3)
        b.edge(0, 1)
        b.edge(0, 2, fall: true)
        b.edge(1, 2)
        let c = NExpr.variable("c", kind: .local, size: 1)
        let code = [NBlockCode(body: [], terminator: .branch(c, taken: 1, at: 0)),
                    NBlockCode(body: [], terminator: .branch(call, taken: 2, at: 0x1100)),
                    NBlockCode(body: [], terminator: .return(nil, at: 0))]
        let out = RegionStructurer().structure(b.f, code)
        #expect(Self.all(out).contains(.expr(call, at: 0x1100)))

        // Branch whose taken edge is also its fallthrough.
        var b2 = Self.cfg(2)
        b2.edge(0, 1, fall: true)
        let code2 = [NBlockCode(body: [], terminator: .branch(call, taken: 1, at: 0)),
                     NBlockCode(body: [], terminator: .return(nil, at: 0))]
        let out2 = RegionStructurer().structure(b2.f, code2)
        #expect(out2.first == .expr(call, at: 0))
    }

    @Test func loopWithSeveralExitsBreaksToTheLargest() {
        // 0: switch → 1 (body, back to 0), 2 (exit, returns), 3 (exit, 3 → 4 → return)
        var b = Self.cfg(5)
        for t in [1, 2, 3] { b.edge(0, t) }
        b.edge(1, 0)
        b.edge(3, 4)
        let e = NExpr.variable("i", kind: .local, size: 4)
        let code = [
            NBlockCode(body: [], terminator: .switch(e, [NCase(values: [0], body: [.goto(1, at: 0)]),
                                                        NCase(values: [1], body: [.goto(2, at: 0)]),
                                                        NCase(values: [2], body: [.goto(3, at: 0)])], default: [])),
            NBlockCode(body: [.comment("body")], terminator: .goto(0, at: 0)),
            NBlockCode(body: [.comment("exit2")], terminator: .return(nil, at: 0)),
            NBlockCode(body: [.comment("exit3")], terminator: .goto(4, at: 0)),
            NBlockCode(body: [.comment("tail")], terminator: .return(nil, at: 0)),
        ]
        let out = RegionStructurer().structure(b.f, code)
        guard case .loop(let body)? = out.first else { Issue.record("\(out)"); return }
        #expect("\(body)".contains("exit2"))
        #expect(!"\(body)".contains("exit3"))
        #expect("\(out.dropFirst())".contains("exit3"))
    }

    @Test func unreachableBlocksKeepTheirTerminators() {
        // Block 0 returns; 1 (switch) and 2 (no terminator, falls into nothing) are unreachable.
        var b = Self.cfg(3)
        let e = NExpr.variable("i", kind: .local, size: 4)
        let sw = NStmt.switch(e, [NCase(values: [5], body: [.goto(0, at: 0x1100)])], default: [.goto(2, at: 0x1100)])
        let code = [NBlockCode(body: [], terminator: .return(nil, at: 0)),
                    NBlockCode(body: [.comment("one")], terminator: sw),
                    NBlockCode(body: [.comment("two")], terminator: nil)]
        b.f.blocks[1].end = 0x1100
        let out = RegionStructurer().structure(b.f, code)
        #expect(out.contains(.switch(e, [NCase(values: [5], body: [.goto(0, at: 0x1100)])], default: [.goto(2, at: 0x1100)])))
        #expect(out.contains(.comment("two")))
        let noDefault = NStmt.switch(e, [NCase(values: [5], body: [.goto(0, at: 0x1100)])], default: [])
        let out2 = RegionStructurer().structure(b.f, [code[0], NBlockCode(body: [.comment("one")], terminator: noDefault), code[2]])
        #expect(out2.contains(noDefault))
    }

    @Test func terminalAndRefineHelpers() {
        let c = NExpr.variable("c", kind: .local, size: 1)
        #expect(!RegionBuilder.terminal([]))
        #expect(RegionBuilder.terminal([.if(c, then: [.break], else: [.return(nil, at: 0)])]))
        #expect(!RegionBuilder.terminal([.if(c, then: [.break], else: [.comment("x")])]))
        // refine recurses through already-structured loops.
        let inner = NStmt.loop([.if(c, then: [.break], else: []), .comment("x")])
        let out = RegionBuilder.refine([.while(c, [inner]), .doWhile([inner], c)])
        let refined = NStmt.while(c.negatedCondition, [.comment("x")])
        #expect(out == [.while(c, [refined]), .doWhile([refined], c)])
    }

    // MARK: Fallback assessment

    @Test func fallbackReasonsAndSummaries() {
        for r in NativeFallbackReason.allCases { #expect(!r.summary.isEmpty) }
        var f = B().f
        #expect(NativeFallbackReason.assess(B(arch: B.plain).f, []) == .architecture)
        f.warnings = ["dataflow skipped: too big"]
        #expect(NativeFallbackReason.assess(f, []) == .dataflowLimit)
        f.isSSA = true
        f.warnings = ["cannot decode instruction at 0x10"]
        #expect(NativeFallbackReason.assess(f, []) == .undecodable)
        f.warnings = ["phi input not current at 0x10; names may be stale"]
        #expect(NativeFallbackReason.assess(f, []) == .staleNames)
        f.warnings = []
        #expect(NativeFallbackReason.assess(f, []) == nil)
        let gi = NStmt.gotoIndirect(.variable("x", kind: .local, size: 8), at: 0)
        #expect(NativeFallbackReason.containsIndirectJump([.switch(.constant(0, size: 4), [NCase(values: [0], body: [gi])], default: [])]))
        #expect(NativeFallbackReason.containsIndirectJump([.switch(.constant(0, size: 4), [], default: [gi])]))
        #expect(!NativeFallbackReason.containsIndirectJump([.switch(.constant(0, size: 4), [], default: [])]))
    }

    @Test func autoReasonForEachError() {
        #expect(AutoBackend.reason(for: .notFound("x")) == nil)
        #expect(AutoBackend.reason(for: .invalidArgument(field: "a", message: "b")) == nil)
        #expect(AutoBackend.reason(for: .analysisPending("x")) == nil)
        #expect(AutoBackend.reason(for: .engine("cancelled")) == nil)
        #expect(AutoBackend.reason(for: .unsupported("x")) == .tooLarge)
        #expect(AutoBackend.reason(for: .engine("boom")) == .error)
        #expect(AutoBackend.reason(for: .io("x")) == .error)
    }

    // MARK: Lifter

    @Test func fallbackSourcePrefersPrimaryAndAsksFallback() {
        let r = B.x(0)
        var pa = B.arm
        pa.registerNames[r] = "primary"
        pa.spaceIDs[1] = 1
        var fa = B.arm
        fa.registerNames[r] = "fallback"
        fa.spaceIDs[1] = 7
        fa.spaceIDs[2] = 2
        let insn = FakeInstructionSource.insn(0x10, [])
        let p = FakeInstructionSource(arch: pa, instructions: [:], names: [:], userOps: [1: "one"])
        let fb = FakeInstructionSource(arch: fa, instructions: [0x10: insn], names: [r: "x0"], userOps: [2: "two"])
        let s = FallbackInstructionSource(primary: p, fallback: fb)
        #expect(s.arch.registerNames[r] == "primary")
        #expect(s.arch.spaceIDs[1] == 1 && s.arch.spaceIDs[2] == 2)
        #expect(s.instruction(at: 0x10) == insn)
        #expect(s.registerName(r) == "x0")
        #expect(s.userOpName(1) == "one")
        #expect(s.userOpName(2) == "two")
        #expect(s.userOpName(3) == nil)
    }

    // MARK: Constant folding

    @Test func constantEvaluation() {
        func ev(_ op: PcodeOpcode, _ x: [UInt64], _ s: [Int32], _ o: Int32) -> UInt64? { NConst.eval(op, x, s, o) }
        #expect(ev(.copy, [0x1ff], [8], 1) == 0xff)
        #expect(ev(.copy, [], [], 8) == 0)
        #expect(ev(.intRight, [0xff, 70], [8, 8], 8) == 0)
        #expect(ev(.intDiv, [7, 2], [4, 4], 4) == 3)
        #expect(ev(.intDiv, [7, 0], [4, 4], 4) == nil)
        #expect(ev(.intRem, [7, 2], [4, 4], 4) == 1)
        #expect(ev(.intRem, [7, 0], [4, 4], 4) == nil)
        #expect(ev(.intSDiv, [0xffff_fff9, 2], [4, 4], 4) == 0xffff_fffd)   // -7 / 2 = -3
        #expect(ev(.intSRem, [0xffff_fff9, 2], [4, 4], 4) == 0xffff_ffff)   // -7 % 2 = -1
        #expect(ev(.intSDiv, [1, 0], [4, 4], 4) == nil)
        #expect(ev(.intSDiv, [UInt64(bitPattern: .min), UInt64.max], [8, 8], 8) == nil)
        #expect(ev(.intSLessEqual, [0xff, 1], [1, 1], 1) == 1)
        #expect(ev(.subpiece, [0x1122, 9], [8, 4], 1) == 0)
        #expect(ev(.piece, [0x11, 0x22], [1, 1], 2) == 0x1122)
        #expect(ev(.piece, [0x11], [1], 2) == nil)
        #expect(ev(.select, [1, 5, 6], [1, 8, 8], 8) == 5)
        #expect(ev(.select, [0, 5, 6], [1, 8, 8], 8) == 6)
        #expect(ev(.select, [0, 5], [1, 8], 8) == nil)
    }

    @Test func conditionAlgebra() {
        let lt = NCond.cond(NCond.lt, 1, 1, 2)
        let ult = NCond.cond(NCond.lt, 2, 1, 2)
        #expect(NCond.combine(lt, ult, and: false) == nil)          // signed vs unsigned
        let ne = NCond.cond(NCond.lt | NCond.gt, 0, 1, 2)
        let eq = NCond.cond(NCond.eq, 0, 1, 2)
        #expect(NCond.combine(ne, NCond.cond(NCond.lt | NCond.gt, 0, 1, 2), and: true)?.set == NCond.lt | NCond.gt)
        #expect(NCond.combine(eq, NCond.cond(NCond.eq | NCond.lt, 0, 1, 2), and: false) == nil)  // ≤ with no sign
        #expect(NCond.cond(7, 0, 1, 2).comparison == nil)
    }

    // MARK: Predication

    static let cs = B.constSpace, ts = B.tempSpace
    static func rel(_ n: Int) -> Varnode { B.k(UInt64(bitPattern: Int64(n)), 4) }
    static func cb(_ n: Int, _ c: Varnode) -> PcodeOp { PcodeOp(opcode: .cbranch, output: nil, inputs: [rel(n), c]) }
    static func br(_ n: Int) -> PcodeOp { PcodeOp(opcode: .branch, output: nil, inputs: [rel(n)]) }
    static func cond(_ i: Int) -> Varnode { Varnode(space: B.regSpace, offset: 0x100 + UInt64(i), size: 1) }
    static let out = B.x(0)
    static let x = PcodeOp(opcode: .copy, output: out, inputs: [B.k(1)])

    static func flatten(_ p: [PcodeOp]) -> [PcodeOp]? { NPredication.flatten(p, fallthrough: 0x2000, constSpace: cs, tempSpace: ts) }

    /// The predicate SELECT merging `out` is built from boolean ops over the conditions.
    static func selectPredicateOps(_ p: [PcodeOp]) -> [PcodeOpcode] {
        p.filter { [.boolAnd, .boolOr, .boolNegate].contains($0.opcode) }.map(\.opcode)
    }

    @Test func malformedOrUnsupportedInternalBranches() {
        #expect(!NPredication.hasInternalBranch([PcodeOp(opcode: .branch, output: nil, inputs: [])], fallthrough: 0, constSpace: Self.cs))
        #expect(Self.flatten([PcodeOp(opcode: .branch, output: nil, inputs: []), Self.x]) == nil)
        // A real exit before the last op.
        #expect(Self.flatten([PcodeOp(opcode: .branch, output: nil, inputs: [B.ram(0x5000)]), Self.x]) == nil)
        #expect(Self.flatten([PcodeOp(opcode: .cbranch, output: nil, inputs: [Self.rel(2)]), Self.x]) == nil)
        // Seven conditions.
        let seven = (0..<7).map { Self.cb(1, Self.cond($0)) } + [Self.x]
        #expect(Self.flatten(seven) == nil)
        // A conditional op without an output.
        #expect(Self.flatten([Self.cb(2, Self.cond(0)), PcodeOp(opcode: .copy, output: nil, inputs: [B.k(1)])]) == nil)
    }

    @Test func sixConditionsFlatten() throws {
        let six = (0..<6).map { Self.cb(1, Self.cond($0)) } + [Self.x]
        let flat = try #require(Self.flatten(six))
        #expect(flat.last == Self.x)
    }

    @Test func unreachableOpsAreDropped() throws {
        let skipped = PcodeOp(opcode: .copy, output: B.x(5), inputs: [B.k(9)])
        let flat = try #require(Self.flatten([Self.br(2), skipped, Self.x]))
        #expect(flat == [Self.x])
    }

    @Test func predicatesNeedingShannonExpansion() throws {
        let c0 = Self.cond(0), c1 = Self.cond(1), c2 = Self.cond(2)
        // X runs when (!c0 && c1) || (c0 && !c2): both cofactors of c2 are non-trivial.
        let xor = [Self.cb(3, c0), Self.cb(3, c1), Self.br(3), Self.cb(2, c2), Self.x]
        let a = try #require(Self.flatten(xor))
        #expect(a.last?.opcode == .select)
        #expect(Self.selectPredicateOps(a).filter { $0 == .boolOr }.count >= 1)
        // X runs when c0 && c1 (c2 is evaluated but irrelevant).
        let indep = [Self.cb(2, c0), Self.br(5), Self.cb(2, c1), Self.br(3), Self.cb(1, c2), Self.x]
        let b = try #require(Self.flatten(indep))
        #expect(b.last?.opcode == .select)
        #expect(Self.selectPredicateOps(b) == [.boolAnd])
        // X runs when c2 || (c0 && c1).
        let or = [Self.cb(2, c0), Self.br(2), Self.cb(3, c1), Self.cb(2, c2), Self.br(2), Self.x]
        let c = try #require(Self.flatten(or))
        #expect(Self.selectPredicateOps(c).contains(.boolOr))
        // X runs when !c2 || (c0 && c1).
        let nor = [Self.cb(2, c0), Self.br(2), Self.cb(3, c1), Self.cb(3, c2), Self.br(1), Self.x]
        let d = try #require(Self.flatten(nor))
        #expect(Self.selectPredicateOps(d).contains(.boolNegate))
    }

    @Test func tempsReadOutsideTheirPathAreMerged() throws {
        let t = B.t(0x10)
        // t is read before its conditional write: merged with SELECT.
        let readBefore = [PcodeOp(opcode: .copy, output: B.x(1), inputs: [t]), Self.cb(2, Self.cond(0)),
                          PcodeOp(opcode: .copy, output: t, inputs: [B.k(1)])]
        let a = try #require(Self.flatten(readBefore))
        #expect(a.last?.opcode == .select)
        // t is read after the join, where its write may not have run.
        let readAfter = [Self.cb(2, Self.cond(0)), PcodeOp(opcode: .copy, output: t, inputs: [B.k(1)]),
                         PcodeOp(opcode: .copy, output: B.x(1), inputs: [t])]
        let b = try #require(Self.flatten(readAfter))
        #expect(b.contains { $0.opcode == .select && $0.output == t })
    }
}
