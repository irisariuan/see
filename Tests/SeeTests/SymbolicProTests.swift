import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeSymbolic

/// IEEE ops built from bit-vector expressions fold to constants on constant inputs: compare
/// them with the host's arithmetic.
@Suite struct SymbolicFloatTests {
    static let doubles: [Double] = [0, -0.0, 1, -1, 0.1, 3, 1e308, -1e308, 2.2250738585072014e-308, 5e-324, -5e-324,
                                    .infinity, -.infinity, .nan, 1.5, 2.5, -2.5, 123456.789, 0.49999999999999994, 4503599627370497]
    static let floats: [Float] = [0, -0.0, 1, -1, 0.1, 3, 3.4e38, 1.17549435e-38, 1e-45, .infinity, -.infinity, .nan, 2.5, -0.5, 16777217]

    static func d(_ e: Expr) -> Double? { e.constValue.map { Double(bitPattern: UInt64(truncatingIfNeeded: $0)) } }
    static func f(_ e: Expr) -> Float? { e.constValue.map { Float(bitPattern: UInt32(truncatingIfNeeded: $0)) } }
    static func cd(_ x: Double) -> Expr { Expr.const_(x.bitPattern, 64) }
    static func cf(_ x: Float) -> Expr { Expr.const_(x.bitPattern, 32) }

    static func same(_ a: Double?, _ b: Double) -> Bool { a.map { b.isNaN ? $0.isNaN : $0.bitPattern == b.bitPattern } ?? false }
    static func same(_ a: Float?, _ b: Float) -> Bool { a.map { b.isNaN ? $0.isNaN : $0.bitPattern == b.bitPattern } ?? false }

    @Test func doubleArithmeticMatchesHost() {
        var rng = SystemRandomNumberGenerator()
        var xs = Self.doubles
        for _ in 0..<40 { xs.append(Double(bitPattern: rng.next())) }
        for a in xs { for b in xs.prefix(24) {
            #expect(Self.same(Self.d(FloatOps.add(Self.cd(a), Self.cd(b), .double)), a + b), "\(a) + \(b)")
            #expect(Self.same(Self.d(FloatOps.add(Self.cd(a), Self.cd(b), .double, subtract: true)), a - b), "\(a) - \(b)")
            #expect(Self.same(Self.d(FloatOps.mul(Self.cd(a), Self.cd(b), .double)), a * b), "\(a) * \(b)")
            #expect(Self.same(Self.d(FloatOps.div(Self.cd(a), Self.cd(b), .double)), a / b), "\(a) / \(b)")
            #expect(FloatOps.less(Self.cd(a), Self.cd(b), .double).isTrue == (a < b), "\(a) < \(b)")
            #expect(FloatOps.equal(Self.cd(a), Self.cd(b), .double).isTrue == (a == b), "\(a) == \(b)")
        } }
        for a in xs {
            #expect(Self.same(Self.d(FloatOps.sqrt(Self.cd(a), .double)), a.squareRoot()), "sqrt \(a)")
            #expect(Self.same(Self.d(FloatOps.roundIntegral(Self.cd(a), .double, .floor)), a.rounded(.down)), "floor \(a)")
            #expect(Self.same(Self.d(FloatOps.roundIntegral(Self.cd(a), .double, .ceil)), a.rounded(.up)), "ceil \(a)")
            #expect(Self.same(Self.d(FloatOps.roundIntegral(Self.cd(a), .double, .round)), a.rounded(.toNearestOrAwayFromZero)), "round \(a)")
            #expect(Self.same(Self.f(FloatOps.float2float(Self.cd(a), from: .double, to: .single)), Float(a)), "float(\(a))")
            let t = FloatOps.trunc(Self.cd(a), .double, width: 64).constValue.map { Int64(bitPattern: UInt64(truncatingIfNeeded: $0)) }
            let want: Int64 = a.isNaN ? 0 : (a >= 0x1p63 ? .max : (a < -0x1p63 ? .min : Int64(a.rounded(.towardZero))))
            #expect(t == want, "trunc \(a)")
        }
    }

    @Test func singleArithmeticAndConversions() {
        for a in Self.floats { for b in Self.floats {
            #expect(Self.same(Self.f(FloatOps.add(Self.cf(a), Self.cf(b), .single)), a + b), "\(a) + \(b)")
            #expect(Self.same(Self.f(FloatOps.mul(Self.cf(a), Self.cf(b), .single)), a * b), "\(a) * \(b)")
            #expect(Self.same(Self.f(FloatOps.div(Self.cf(a), Self.cf(b), .single)), a / b), "\(a) / \(b)")
        } }
        for a in Self.floats {
            #expect(Self.same(Self.d(FloatOps.float2float(Self.cf(a), from: .single, to: .double)), Double(a)), "double(\(a))")
            #expect(Self.same(Self.f(FloatOps.sqrt(Self.cf(a), .single)), a.squareRoot()), "sqrt \(a)")
        }
        for i: Int64 in [0, 1, -1, 16777217, -16777217, .max, .min, 123456789123] {
            #expect(Self.same(Self.d(FloatOps.int2float(Expr.const_(UInt64(bitPattern: i), 64), .double)), Double(i)), "double(\(i))")
            #expect(Self.same(Self.f(FloatOps.int2float(Expr.const_(UInt64(bitPattern: i), 64), .single)), Float(i)), "float(\(i))")
        }
    }

    /// The solver inverts a float multiply: x * 2.0 == 6.0 has the single solution 3.0.
    @Test func solveFloatEquation() {
        let x = Expr.sym("x", 32)
        let c = FloatOps.equal(FloatOps.mul(x, Self.cf(2), .single), Self.cf(6), .single)
        let s = BVSolver()
        let r = s.values(of: x, assuming: [c], limit: 4)
        #expect(r.complete && r.values == [UInt128(Float(3).bitPattern)])
    }
}

/// A minimal p-code machine over byte stores, for evaluator tests.
struct TestMachine: PcodeMachine {
    var regs: ByteStore
    var mem: ByteStore
    var count = 0
    let bigEndian: Bool
    init(bigEndian: Bool = false) {
        self.bigEndian = bigEndian
        regs = ByteStore(bigEndian: bigEndian); mem = ByteStore(bigEndian: bigEndian)
    }
    mutating func readRegister(_ offset: UInt64, _ size: Int) -> Expr { regs.read(offset, size) { _, _ in Expr.const_(0, 8) } }
    mutating func writeRegister(_ offset: UInt64, _ value: Expr) { regs.write(offset, value) }
    mutating func load(_ address: Expr, _ size: Int, space: SpaceKind) -> Expr {
        mem.read(UInt64(truncatingIfNeeded: address.constValue ?? 0), size) { _, _ in Expr.const_(0, 8) }
    }
    mutating func store(_ address: Expr, _ value: Expr, space: SpaceKind) { mem.write(UInt64(truncatingIfNeeded: address.constValue ?? 0), value) }
    mutating func fresh(_ hint: String, _ width: Int) -> Expr { count += 1; return Expr.sym("\(hint)#\(count)", width) }
}

@Suite struct SymbolicWideAndEndianTests {
    static func reg(_ o: UInt64, _ n: Int) -> LVar { LVar(kind: .register, offset: o, size: n) }
    static func cst(_ v: UInt64, _ n: Int) -> LVar { LVar(kind: .constant, offset: v, size: n) }

    static func run(_ ops: [LOp], _ m: inout TestMachine) {
        let insn = LInsn(address: 0, next: 4, text: "test", ops: ops, unimplemented: false)
        var u = ByteStore()
        _ = PcodeEvaluator.run(insn, from: 0, machine: &m, unique: &u)
    }

    @Test(arguments: [false, true]) func wideAddCarriesAndShifts(bigEndian: Bool) {
        var m = TestMachine(bigEndian: bigEndian)
        // a = 2^128 - 1 (32-byte register), b = 1.
        var u = ByteStore()
        PcodeEvaluator.writeWide(Self.reg(0x100, 32), WideValue([Expr.const_(UInt128.max, 128), Expr.const_(0, 128)]), &m, &u)
        PcodeEvaluator.writeWide(Self.reg(0x200, 32), WideValue([Expr.const_(1, 128), Expr.const_(0, 128)]), &m, &u)
        Self.run([LOp(code: .intAdd, out: Self.reg(0x300, 32), ins: [Self.reg(0x100, 32), Self.reg(0x200, 32)], space: .other),
                  LOp(code: .intLeft, out: Self.reg(0x400, 32), ins: [Self.reg(0x200, 32), Self.cst(200, 4)], space: .other),
                  LOp(code: .intEqual, out: Self.reg(0x500, 1), ins: [Self.reg(0x100, 32), Self.reg(0x100, 32)], space: .other),
                  LOp(code: .subpiece, out: Self.reg(0x600, 8), ins: [Self.reg(0x300, 32), Self.cst(16, 4)], space: .other)], &m)
        let sum = PcodeEvaluator.readWide(Self.reg(0x300, 32), &m, &u)
        #expect(sum.bits(0, 128).constValue == 0 && sum.bits(128, 128).constValue == 1)
        let sh = PcodeEvaluator.readWide(Self.reg(0x400, 32), &m, &u)
        #expect(sh.bits(0, 128).constValue == 0 && sh.bits(128, 128).constValue == UInt128(1) << 72)
        #expect(m.readRegister(0x500, 1).constValue == 1)
        #expect(m.readRegister(0x600, 8).constValue == 1)
    }

    @Test func bigEndianByteOrder() {
        var s = ByteStore(bigEndian: true)
        s.write(0x10, Expr.const_(0x1122_3344, 32))
        #expect(s.bytes[0x10]?.constValue == 0x11 && s.bytes[0x13]?.constValue == 0x44)
        #expect(s.read(0x10, 4) { _, _ in Expr.const_(0, 8) }.constValue == 0x1122_3344)
        #expect(s.read(0x10, 2) { _, _ in Expr.const_(0, 8) }.constValue == 0x1122)
    }
}

@Suite struct SymbolicSolverStrategyTests {
    /// Factor a 64-bit product of two 32-bit primes: needs the narrowed multiplier.
    @Test func nonlinearFactoring() {
        let x = Expr.sym("x", 64), y = Expr.sym("y", 64)
        let n: UInt64 = 4_294_967_291 * 65_521
        let s = BVSolver()
        s.conflictBudget = 100_000
        let c = [Expr.eq(Expr.mul(x, y), Expr.const_(n, 64)), Expr.ult(Expr.const_(1, 64), x), Expr.ult(Expr.const_(1, 64), y),
                 Expr.ult(x, Expr.const_(UInt64(1) << 32, 64)), Expr.ult(y, Expr.const_(UInt64(1) << 32, 64))]
        #expect(s.check(assuming: c) == .sat)
        let m = s.model()
        #expect(UInt64(truncatingIfNeeded: m["x"]!) &* UInt64(truncatingIfNeeded: m["y"]!) == n)
    }

    @Test func divisionByConstantAndUnsatCache() {
        let x = Expr.sym("x", 32)
        let s = BVSolver()
        let c = Expr.eq(Expr.udiv(x, Expr.const_(7, 32)), Expr.const_(5, 32))
        let r = s.values(of: x, assuming: [c], limit: 10)
        #expect(r.complete && r.values.sorted() == Array(35...41).map { UInt128($0) })
        #expect(Expr.urem(x, Expr.const_(7, 32)).width == 32)
        let bad = [Expr.ult(x, Expr.const_(3, 32)), Expr.ult(Expr.const_(9, 32), x)]
        #expect(s.check(assuming: bad) == .unsat)
        #expect(s.check(assuming: bad) == .unsat)
        #expect(s.unsatCacheHits >= 1)
        // zext(a:8) * zext(b:8) narrows to a 16-bit product.
        let a = Expr.sym("a", 8), b = Expr.sym("b", 8)
        let p = Expr.mul(Expr.zext(a, 64), Expr.zext(b, 64))
        #expect(p.op == .zext && p.args[0].width == 16)
    }
}

@Suite struct SymbolicMemoryAndOSTests {
    static func words(_ w: [UInt32]) -> [UInt8] { SymbolicExecutionTests.words(w) }
    /// Code at 0x1000, padded with `ret` up to 0x1200 (so `bl .+0x100` lands in the image).
    static func program(_ w: [UInt32], extra: [UInt8] = []) throws -> Program {
        var bytes = words(w) + extra
        while bytes.count < 0x200 { bytes += words([0xd65f03c0]) }
        return try SymbolicExecutionTests.program(bytes)
    }
    static func value(_ e: SymbolicEngine, _ s: SymState, _ name: String) -> UInt64? {
        e.inputs(of: s).first { $0.name == name }.flatMap { UInt64($0.value.dropFirst(2), radix: 16) }
    }
    static var zeros: [(address: Address, bytes: [UInt8])] { [(0x200000, [UInt8](repeating: 0, count: 16))] }

    /// A store through a pointer with two possible addresses is a conditional write at both.
    @Test func storeThroughBoundedPointer() throws {
        let p = try Self.program([0xd2a00408, 0x92400001, 0xd2800aa9, 0xf8217909, 0xf9400103, 0xf101547f, 0x54000041, 0xd503201f, 0xd65f03c0])
        var o = SymbolicOptions()
        o.memory = Self.zeros
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x101c)
            #expect(r.reached.count == 1)
            if let s = r.reached.first { #expect(Self.value(e, s, "x0").map { $0 & 1 } == 0) }
        }
    }

    /// A store through an unconstrained pointer is kept symbolic: a later load can alias it.
    @Test func storeThroughUnboundedPointer() throws {
        let p = try Self.program([0xd2a00408, 0xd2800aa9, 0xf9000009, 0xf9400103, 0xf101547f, 0x54000041, 0xd503201f, 0xd65f03c0])
        var o = SymbolicOptions()
        o.memory = Self.zeros
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1018)
            #expect(r.reached.count == 1)
            if let s = r.reached.first { #expect(Self.value(e, s, "x0") == 0x200000) }
        }
    }

    /// read(0, buf, 4) fills the buffer with stdin symbols; exit ends the path.
    @Test func syscallReadAndExit() throws {
        let p = try Self.program([0xd28007e8, 0xd2800000, 0xd2a00401, 0xd2800082, 0xd4000001, 0x39400023, 0x7101047f,
                                  0x54000041, 0xd503201f, 0xd2800ba8, 0xd28000e0, 0xd4000001])
        var o = SymbolicOptions()
        o.syscalls = .linux
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1020)
            #expect(r.reached.count == 1)
            if let s = r.reached.first { #expect(e.inputs(of: s).first { $0.name == "stdin[0]" }?.value == "0x41") }
            let all = try e.explore(from: 0x1000, target: nil)
            #expect(all.stats.ends["exited"] == 2)
        }
    }

    /// A skipped call overwrites caller-saved registers.
    @Test func skippedCallClobbers() throws {
        let p = try Self.program([0xd28000a1, 0x94000040, 0xf100143f, 0x54000040, 0xd503201f, 0xd65f03c0])
        var o = SymbolicOptions()
        o.callPolicy = .skipAll
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            #expect(try e.explore(from: 0x1000, target: 0x1010).reached.count == 1)
        }
        o.clobberCallerSaved = false
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1010)
            #expect(r.reached.isEmpty)
        }
    }

    /// A skipped malloc returns heap memory from the model.
    @Test func mallocModel() throws {
        let p = try Self.program([0xd2800200, 0x94000040, 0xd503201f, 0xd65f03c0])
        p.apply(.rename(0x1104, "_malloc"))
        var o = SymbolicOptions()
        o.callPolicy = .skipAll
        try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1008)
            guard let s = r.reached.first else { Issue.record("not reached"); return }
            let x0 = try e.register("x0", in: s)
            #expect(x0.constValue != nil)
            #expect(s.regions.count == 1 && s.regions[0].size == 16 && UInt128(s.regions[0].base) == x0.constValue)
        }
    }

    /// x * 2.0 == 6.0 through AArch64 fmul/fcmp: the input is 3.0f.
    @Test func reachThroughFloatCompare() throws {
        let p = try Self.program([0x1e270000, 0x1e201001, 0x1e210802, 0x1e231003, 0x1e232040, 0x54000041, 0xd503201f, 0xd65f03c0])
        try SymbolicEngine.with(program: p) { e throws(SeeError) in
            let r = try e.explore(from: 0x1000, target: 0x1018)
            #expect(r.reached.count == 1)
            if let s = r.reached.first { #expect(Self.value(e, s, "x0").map { $0 & 0xffff_ffff } == UInt64(Float(3).bitPattern)) }
        }
    }
}

@Suite struct ValueSetProTests {
    static func block(_ s: Address, _ n: Int, _ succ: [Address]) -> BasicBlock { BasicBlock(start: s, lengths: [UInt8](repeating: 4, count: n), successors: succ) }
    static func fn(_ blocks: [BasicBlock]) -> FunctionInfo {
        FunctionInfo(address: 0x1000, kind: .normal, blocks: blocks, callees: [], isNoReturn: false, hasIndirectJumps: true, importName: nil)
    }

    /// A function pointer stored into malloc'd memory and called back: the heap a-loc keeps it.
    @Test func heapFunctionPointer() throws {
        let p = try SymbolicMemoryAndOSTests.program([0xd2800200, 0x94000040, 0x100000a9, 0xf9000409, 0xf940040a, 0xd63f0140, 0xd65f03c0, 0xd65f03c0])
        p.apply(.rename(0x1104, "_malloc"))
        let f = Self.fn([Self.block(0x1000, 4, [0x1010]), Self.block(0x1010, 3, [])])
        try ValueSetAnalysis.with(program: p) { vsa throws(SeeError) in
            let r = vsa.analyze(f)
            let res = r.resolutions.first { $0.site == 0x1014 }
            #expect(res?.resolved == true && res?.targets == [0x101c], "\(String(describing: res?.value))")
        }
    }

    /// `cmp w0,#0; b.lt; cmp w0,#3; b.gt` bounds a signed index to 0…3.
    @Test func signedBoundsResolveTable() throws {
        let table: [UInt64] = [0x101c, 0x101c, 0x101c, 0x101c]
        let code = SymbolicMemoryAndOSTests.words([0x7100001f, 0x540000cb, 0x71000c1f, 0x5400008c, 0x10000088, 0xf860d909, 0xd61f0120, 0xd65f03c0])
        let p = try SymbolicExecutionTests.program(code + table.flatMap { v in (0..<8).map { UInt8(truncatingIfNeeded: v >> UInt64(8 * $0)) } })
        let f = Self.fn([Self.block(0x1000, 2, [0x101c, 0x1008]), Self.block(0x1008, 2, [0x101c, 0x1010]), Self.block(0x1010, 3, []), Self.block(0x101c, 1, [])])
        try ValueSetAnalysis.with(program: p) { vsa throws(SeeError) in
            let r = vsa.analyze(f)
            let res = r.resolutions.first { $0.site == 0x1018 }
            #expect(res?.resolved == true, "\(String(describing: res?.value))")
            var o = ValueSetOptions()
            o.signedRefinement = false
            #expect(vsa.analyze(f, options: o).resolutions.first { $0.site == 0x1018 }?.resolved == false)
        }
    }

    /// Case blocks the descent never found are disassembled from the resolved table.
    @Test func recoverJumpTableBlocks() throws {
        let p = try SymbolicExecutionTests.program(SymbolicExecutionTests.jumpTable)
        var f = SymbolicExecutionTests.jumpTableFunction
        f.blocks = f.blocks.filter { ![0x1014, 0x101c, 0x1024, 0x102c].contains($0.start) }
        try ValueSetAnalysis.with(program: p) { vsa throws(SeeError) in
            let rec = vsa.analyzeRecovering(f)
            #expect(Set(rec.addedBlocks).isSuperset(of: [0x1014, 0x101c, 0x1024, 0x102c]))
            #expect(rec.rounds >= 2)
            let site = rec.function.blocks.first { 0x1010 >= $0.start && 0x1010 < $0.end }
            let succ: Set<Address> = Set(site?.successors ?? [])
            #expect(succ.isSuperset(of: [0x1014, 0x101c, 0x1024, 0x102c]))
            #expect(rec.result.resolutions.first { $0.site == 0x1010 }?.resolved == true)
        }
    }
}
