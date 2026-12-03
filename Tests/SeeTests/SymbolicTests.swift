import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeSymbolic
@testable import SeeTools

@Suite struct SymbolicSolverTests {
    @Test func satBasics() {
        let s = SATSolver()
        let a = s.newVariable(), b = s.newVariable()
        s.addClause([SATSolver.lit(a, true), SATSolver.lit(b, true)])
        s.addClause([SATSolver.lit(a, false)])
        #expect(s.solve() == .sat)
        #expect(s.modelValue(b))
        #expect(s.solve(assumptions: [SATSolver.lit(b, false)]) == .unsat)
        #expect(s.solve() == .sat)
        s.addClause([SATSolver.lit(b, false)])
        #expect(s.solve() == .unsat)
    }

    /// Pigeonhole 6→5 is unsatisfiable and needs real conflict analysis.
    @Test func pigeonhole() {
        let s = SATSolver()
        let p = 6, h = 5
        var v: [[Int32]] = []
        for _ in 0..<p { v.append((0..<h).map { _ in s.newVariable() }) }
        for i in 0..<p { s.addClause(v[i].map { SATSolver.lit($0, true) }) }
        for j in 0..<h { for i in 0..<p { for k in (i + 1)..<p { s.addClause([SATSolver.lit(v[i][j], false), SATSolver.lit(v[k][j], false)]) } } }
        #expect(s.solve() == .unsat)
    }

    @Test func bitVectorArithmetic() {
        let x = Expr.sym("x", 8)
        let solver = BVSolver()
        // x * 3 + 5 == 26  →  x == 7 (mod 256, 3 is invertible: unique)
        let c = Expr.eq(Expr.add(Expr.mul(x, Expr.const_(3, 8)), Expr.const_(5, 8)), Expr.const_(26, 8))
        #expect(solver.check(assuming: [c]) == .sat)
        #expect(solver.model()["x"] == 7)
        let (vals, complete) = solver.values(of: x, assuming: [c], limit: 4)
        #expect(vals == [7] && complete)
        // x & 3 takes 4 values; x ≤ 9 bounds it.
        let low = Expr.and(x, Expr.const_(3, 8))
        let r = solver.values(of: low, assuming: [], limit: 10)
        #expect(Set(r.values) == [0, 1, 2, 3] && r.complete)
        let bound = Expr.ule(x, Expr.const_(9, 8))
        #expect(solver.extreme(of: x, assuming: [bound], maximum: true) == 9)
        #expect(solver.extreme(of: x, assuming: [Expr.ult(Expr.const_(200, 8), x)], maximum: false) == 201)
        // Unsatisfiable: x < 3 and x > 5
        #expect(solver.check(assuming: [Expr.ult(x, Expr.const_(3, 8)), Expr.ult(Expr.const_(5, 8), x)]) == .unsat)
    }

    @Test func divisionAndShifts() {
        let x = Expr.sym("x", 16), y = Expr.sym("y", 16)
        let solver = BVSolver()
        // x / y == 7, x % y == 3, y == 10  →  x == 73
        let cs = [Expr.eq(Expr.udiv(x, y), Expr.const_(7, 16)), Expr.eq(Expr.urem(x, y), Expr.const_(3, 16)), Expr.eq(y, Expr.const_(10, 16))]
        #expect(solver.check(assuming: cs) == .sat)
        #expect(solver.model()["x"] == 73)
        // Signed: x /s -3 == 5  with x in [-17, -15]
        let sdiv = Expr.eq(Expr.sdiv(x, Expr.const_(UInt64(bitPattern: -3), 16)), Expr.const_(5, 16))
        let vs = solver.values(of: x, assuming: [sdiv], limit: 8)
        #expect(Set(vs.values.map { Int16(bitPattern: UInt16($0)) }) == [-15, -16, -17] && vs.complete)
        // Symbolic shift: 1 << y == 0x100  →  y == 8
        let sh = Expr.eq(Expr.shl(Expr.const_(1, 16), y), Expr.const_(0x100, 16))
        let ys = solver.values(of: y, assuming: [sh], limit: 4)
        #expect(ys.values == [8] && ys.complete)
    }

    @Test func simplifierFoldsAndMerges() {
        let x = Expr.sym("x", 64)
        // Byte-wise reassembly collapses back to x.
        var acc = Expr.extract(x, 0, 8)
        for i in 1..<8 { acc = Expr.concat(Expr.extract(x, 8 * i, 8), acc) }
        #expect(acc == x)
        #expect(Expr.add(Expr.add(x, Expr.const_(3, 64)), Expr.const_(4, 64)) == Expr.add(x, Expr.const_(7, 64)))
        let c = Expr.ult(x, Expr.const_(5, 64))
        #expect(Expr.truth(Expr.zext(c, 8)) == c)
        #expect(Expr.const_(0xff, 8).evaluate([:]) == 0xff)
        #expect(Expr.sub(Expr.const_(1, 8), Expr.const_(2, 8)).constValue == 0xff)
    }
}

@Suite struct SymbolicExecutionTests {
    static func words(_ w: [UInt32]) -> [UInt8] { w.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32(8 * $0)) } } }

    static func program(_ bytes: [UInt8], arch: CPUArchitecture = .arm64, base: Address = 0x1000) throws -> Program {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-sym-\(UUID().uuidString).bin")
        try Data(bytes).write(to: url)
        let img = try Loader.load(url: url, options: .init(architecture: arch, rawBase: base))
        return Program(id: "sym", image: img, url: url)
    }

    // 0x1000 mov x1, #0x1337 ; cmp x0, x1 ; b.ne 0x1010 ; mov x0, #1 ; ret
    static let magic = words([0xd28266e1, 0xeb01001f, 0x54000041, 0xd2800020, 0xd65f03c0])

    // 0x1000 and x0, x0, #7 ; cmp x0, #8 ; b.hs 0x1010 ; ret ; mov x0, #0 (0x1010) ; ret
    static let masked = words([0x92400800, 0xf100201f, 0x54000042, 0xd65f03c0, 0xd2800000, 0xd65f03c0])

    @Test func reachFindsMagicInput() throws {
        let p = try Self.program(Self.magic)
        var o = SymbolicOptions()
        o.callPolicy = .skipAll
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x100c)
            #expect(r.reached.count == 1)
            guard let s = r.reached.first else { return }
            let x0 = e.inputs(of: s).first { $0.name == "x0" }
            #expect(x0?.value == "0x1337")
            #expect(x0?.constrained == true)
            #expect(s.decisions.count == 1)
        }
    }

    @Test func valuesAndBranchFeasibility() throws {
        let p = try Self.program(Self.masked)
        try SymbolicEngine.with(program: p) { e throws(SeeError) in
            // At the conditional branch, x0 ∈ [0, 7] and the taken edge is infeasible.
            let r = try e.explore(from: 0x1000, target: 0x1008)
            #expect(r.reached.count == 1)
            guard let s = r.reached.first else { return }
            let x0 = try e.register("x0", in: s)
            let f = e.facts(x0, in: s, limit: 16)
            #expect(f.complete && f.values == ([0, 1, 2, 3, 4, 5, 6, 7] as [UInt128]))
            guard let br = e.branchCondition(in: s) else { Issue.record("no branch"); return }
            #expect(br.taken == 0x1010, "\(br.cond) \(String(describing: br.taken)) \(br.fallthrough)")
            #expect(e.solver.check(assuming: s.constraints + [br.cond]) == .unsat)
            #expect(e.solver.check(assuming: s.constraints + [Expr.not(br.cond)]) == .sat)
            // The never-taken target is unreachable; the search is exhaustive.
            let r2 = try e.explore(from: 0x1000, target: 0x1010)
            #expect(r2.reached.isEmpty && r2.stats.exhaustive)
        }
    }

    // switch (w0) { case 0..3: x0 = 10..13 } through a jump table at 0x1040; default returns.
    // 0x1000 cmp w0,#3 ; b.hi 0x1030 ; adr x8,0x1040 ; ldr x9,[x8,w0,uxtw #3] ; br x9
    // 0x1014/0x101c/0x1024: mov x0,#N ; ret   0x102c mov x0,#13   0x1030 ret
    static var jumpTable: [UInt8] {
        let code = words([0x71000c1f, 0x54000168, 0x100001c8, 0xf8605909, 0xd61f0120,
                          0xd2800140, 0xd65f03c0, 0xd2800160, 0xd65f03c0, 0xd2800180, 0xd65f03c0,
                          0xd28001a0, 0xd65f03c0, 0xd503201f, 0xd503201f, 0xd503201f])
        let table: [UInt64] = [0x1014, 0x101c, 0x1024, 0x102c]
        return code + table.flatMap { v in (0..<8).map { UInt8(truncatingIfNeeded: v >> UInt64(8 * $0)) } }
    }

    static var jumpTableFunction: FunctionInfo {
        func b(_ s: Address, _ n: Int, _ succ: [Address]) -> BasicBlock { BasicBlock(start: s, lengths: [UInt8](repeating: 4, count: n), successors: succ) }
        return FunctionInfo(address: 0x1000, kind: .normal,
                            blocks: [b(0x1000, 2, [0x1030, 0x1008]), b(0x1008, 3, []), b(0x1014, 2, []), b(0x101c, 2, []),
                                     b(0x1024, 2, []), b(0x102c, 1, [0x1030]), b(0x1030, 1, [])],
                            callees: [], isNoReturn: false, hasIndirectJumps: true, importName: nil)
    }

    @Test func valueSetResolvesJumpTable() throws {
        let p = try Self.program(Self.jumpTable)
        let f = Self.jumpTableFunction
        try ValueSetAnalysis.with(program: p) { vsa throws(SeeError) in
            let r = vsa.analyze(f)
            #expect(r.converged)
            let res = r.resolutions.first { $0.site == 0x1010 }
            #expect(res?.kind == .jump)
            #expect(res?.targets == [0x1014, 0x101c, 0x1024, 0x102c])
            #expect(res?.resolved == true)
            let w0 = try vsa.registerLocation("w0")
            if case .num(let n)? = vsa.value(of: w0, at: 0x100c, in: r, function: f) {
                #expect(n.elements(limit: 8) == [0, 1, 2, 3])
            } else {
                Issue.record("w0 not bounded at the table load")
            }
            let refs = ValueSetAnalysis.references(r)
            #expect(refs.count == 4 && refs.allSatisfy { $0.from == 0x1010 && $0.kind == .jump })
        }
    }

    @Test func reachThroughJumpTable() throws {
        let p = try Self.program(Self.jumpTable)
        try SymbolicEngine.with(program: p) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1024)
            #expect(r.reached.count == 1)
            guard let s = r.reached.first else { return }
            let x0 = UInt64(e.inputs(of: s).first { $0.name == "x0" }?.value.dropFirst(2) ?? "", radix: 16)
            #expect(x0.map { $0 & 0xffff_ffff } == 2)
        }
    }

    @Test func tools() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-sym-tool-\(UUID().uuidString).bin")
        try Data(Self.jumpTable).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "arm64", "base": "0x1000"])
        let id = ws.sessions()[0].id
        _ = try await reg.call("wait_for_analysis", arguments: ["binary_id": .string(id)])

        let reach = try await reg.call("symbolic_reach", arguments: ["binary_id": .string(id), "address": "0x1000", "target": "0x102c"])
        #expect(reach.structured["found"]?.boolValue == true)
        let x0 = reach.structured["paths"]?.arrayValue?.first?["inputs"]?.arrayValue?.first { $0["name"]?.stringValue == "x0" }
        #expect(x0?["value"]?.stringValue.flatMap { UInt64($0.dropFirst(2), radix: 16) }.map { $0 & 0xffff_ffff } == 3)

        let br = try await reg.call("symbolic_solve", arguments: ["binary_id": .string(id), "address": "0x1000", "at": "0x1004", "query": "branch"])
        #expect(br.structured["taken_feasible"]?.boolValue == true)
        #expect(br.structured["fallthrough_feasible"]?.boolValue == true)
        #expect(br.structured["taken_target"]?.stringValue == "0x1030")

        let vals = try await reg.call("symbolic_solve", arguments: ["binary_id": .string(id), "address": "0x1000", "at": "0x1010", "register": "x9"])
        #expect(vals.structured["values"]?.arrayValue?.compactMap(\.stringValue) == ["0x1014", "0x101c", "0x1024", "0x102c"])
        #expect(vals.structured["complete"]?.boolValue == true)

        let vs = try await reg.call("value_set", arguments: ["binary_id": .string(id), "address": "0x1000", "apply": true,
                                                            "register": "w0", "at": "0x100c"])
        let site = vs.structured["indirect"]?.arrayValue?.first
        #expect(site?["resolved"]?.boolValue == true)
        #expect(site?["targets"]?.arrayValue?.count == 4)
        #expect(vs.structured["value"]?["value"]?.stringValue == "{0x0, 0x1, 0x2, 0x3}")
        let p = ws.sessions()[0].program
        #expect(Set(p.xrefs(from: 0x1010).filter { $0.kind == .jump }.map(\.to)).isSuperset(of: [0x1014, 0x101c, 0x1024, 0x102c]))

        await #expect(throws: SeeError.self) {
            _ = try await reg.call("symbolic_solve", arguments: ["binary_id": .string(id), "at": "0x1010"])
        }
    }
}
