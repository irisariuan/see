import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeLoaders
@testable import SeeSleigh

/// Jump tables → `switch`, and the other indirect jumps (traps, tail calls) kept native.
@Suite(.serialized) struct NativeSwitchTests {
    static let lsArm: Program? = try? EngineTests.analysed()
    static let lsX86: Program? = try? EngineTests.analysed(EngineTests.ls, arch: .x86_64)

    static func indirectJumpFunctions(_ p: Program) -> [FunctionInfo] {
        p.functions().filter { f in f.kind == .normal && p.disassemble(function: f).contains { $0.flow == .indirectJump } }
    }

    static func caseValues(_ text: String) -> Set<Int64> {
        var out = Set<Int64>()
        let re = try! NSRegularExpression(pattern: #"case (-?)(0x[0-9a-fA-F]+|[0-9]+):"#)
        let ns = text as NSString
        for m in re.matches(in: text, range: NSRange(location: 0, length: ns.length)) {
            let digits = ns.substring(with: m.range(at: 2))
            var v = digits.hasPrefix("0x") ? Int64(digits.dropFirst(2), radix: 16)! : Int64(digits)!
            if ns.substring(with: m.range(at: 1)) == "-" { v = -v }
            out.insert(v)
        }
        return out
    }

    /// /bin/ls arm64e: every function with an indirect jump (pointer-auth `brk` traps, `udf`,
    /// a `braaz` tail call) now stays native.
    @Test func lsArmIndirectJumpsStayNative() throws {
        let p = try #require(Self.lsArm)
        let native = NativeBackend(program: p)
        let fs = Self.indirectJumpFunctions(p)
        #expect(fs.count >= 5)
        var traps = 0, tails = 0
        for f in fs {
            let (out, reason) = try native.decompileAssessed(function: f.address, options: .init())
            #expect(reason != .indirectJump, "\(f.address.hex)")
            // `main`'s getopt table is arm64e-hardened (`csel` clamp): internal_branch until csel
            // lifts without p-code branches.
            if reason == nil { #expect(!out.text.contains("goto *"), "\(f.address.hex)") }
            if out.text.contains("SoftwareBreakpoint(") || out.text.contains("UndefinedInstructionException(") { traps += 1 }
            if out.text.contains("return (*") || out.text.contains("return (**") { tails += 1 }
        }
        print("ls arm64e indirect-jump functions: \(fs.count), with trap: \(traps), with indirect tail call: \(tails)")
        #expect(traps >= 4)
    }

    /// /bin/ls `main`: the getopt jump table (x86-64 `movsxd`/`jmp`, arm64e hardened `csel`-clamped
    /// `ldrsw`/`adr`/`br`) becomes a switch with the case values Ghidra gives on x86-64.
    @Test(arguments: [false, true]) func lsGetoptSwitchMatchesGhidra(arm: Bool) throws {
        let p = try #require(arm ? Self.lsArm : Self.lsX86)
        let main = try #require(p.image.entryPoints.first?.address)
        let (out, reason) = try NativeBackend(program: p).decompileAssessed(function: main, options: .init())
        #expect(reason == nil)
        let text = out.text
        #expect(text.contains("switch ("))
        #expect(!text.contains("goto *"))
        let native = Self.caseValues(text)
        #expect(native.contains(0x25))   // '%'
        #expect(native.contains(0x6c))   // 'l'
        // Ghidra does not recover the arm64e hardened table ("Treating indirect jump as call"):
        // compare with its x86-64 output of the same `main`.
        let x86 = try #require(Self.lsX86)
        let x86Main = try #require(x86.image.entryPoints.first?.address)
        let ghidra = try Decompiler(program: x86).decompile(x86Main, backend: "ghidra").text
        let expected = Self.caseValues(ghidra)
        #expect(!expected.isEmpty)
        #expect(native == expected, "native-only \(native.subtracting(expected).sorted()), ghidra-only \(expected.subtracting(native).sorted())")
        if let r = text.range(of: "switch (") {
            print(text[r.lowerBound...].prefix(900))
        }
    }

    /// Every function of both binaries decompiles; none of /bin/ls falls back for an indirect jump.
    @Test func noFailuresAndNoLsIndirectJumpFallbacks() async throws {
        // CPU-heavy (four binaries): kept apart from wall-time-gated tests.
        try await TimingLock.exclusive { try Self.sweep() }
    }

    static func sweep() throws {
        var lines: [String] = []
        for (path, arch) in [(EngineTests.ls, CPUArchitecture.arm64e), (EngineTests.ls, .x86_64),
                             ("/usr/lib/dyld", .arm64e), ("/usr/lib/dyld", .x86_64)] {
            let p = try EngineTests.analysed(path, arch: arch)
            let native = NativeBackend(program: p)
            var counts: [String: Int] = [:]
            var switches = 0
            for f in p.functions() where f.kind == .normal {
                do {
                    let (out, reason) = try native.decompileAssessed(function: f.address, options: .init())
                    counts[reason?.rawValue ?? "native", default: 0] += 1
                    if out.text.contains("switch (") { switches += 1 }
                } catch {
                    Issue.record("\(path) \(arch) \(f.address.hex): \(error)")
                }
            }
            if path == EngineTests.ls { #expect(counts["indirect_jump"] == nil, "\(arch)") }
            lines.append("\(path) \(arch): \(switches) with switch, \(counts.sorted { $0.key < $1.key })")
        }
        print(lines.joined(separator: "\n"))
    }

    // MARK: Synthetic AArch64 tables

    struct Memory: NMemory {
        var bytes: [Address: UInt8]
        var code: Range<Address>
        func read(_ address: Address, size: Int) -> UInt64? {
            var v: UInt64 = 0
            for i in stride(from: size - 1, through: 0, by: -1) {
                guard let b = bytes[address + UInt64(i)] else { return nil }
                v = v << 8 | UInt64(b)
            }
            return v
        }
        func isCode(_ address: Address) -> Bool { code.contains(address) }
    }

    struct Source: NInstructionSource {
        var arch: NArch
        var insns: [Address: Instruction]
        var names: [Varnode: String]
        func instruction(at address: Address) -> Instruction? { insns[address] }
        func registerName(_ v: Varnode) -> String? { names[v] }
        func userOpName(_ index: UInt64) -> String? { nil }
    }

    /// Apple arm64 tables: `ldrsw` entries relative to an `adr` anchor, and `ldrb` entries
    /// scaled by 4. Case code is found from the table (analysis only knows the entry blocks).
    @Test(arguments: [false, true]) func armTable(byteEntries: Bool) throws {
        let p = try #require(Self.lsArm)
        let text: String = try p.engines.withEngine(priority: .normal) { engine in
            var arch = SleighInstructionSource(engine: engine).arch
            func reg(_ n: String) -> Varnode { engine.registerVarnode(named: n)! }
            let x0 = reg("x0"), x16 = reg("x16"), x17 = reg("x17"), x30 = reg("x30")
            for (v, n) in [(x0, "x0"), (x16, "x16"), (x17, "x17"), (x30, "x30")] { arch.registerNames[v] = n }
            let c = arch.constSpace, ram = arch.ramSpace, tmp = arch.tempSpace
            let ramID = arch.spaceIDs.first { $0.value == ram }!.key
            func k(_ v: UInt64, _ s: Int32 = 8) -> Varnode { Varnode(space: c, offset: v, size: s) }
            func t(_ o: UInt64, _ s: Int32 = 8) -> Varnode { Varnode(space: tmp, offset: o, size: s) }
            func code(_ a: Address) -> Varnode { Varnode(space: ram, offset: a, size: 8) }
            var insns: [Address: Instruction] = [:]
            func insn(_ a: Address, _ flow: FlowKind, _ target: Address? = nil, _ ops: [PcodeOp]) {
                insns[a] = Instruction(address: a, length: 4, mnemonic: "", operands: "", flow: flow, target: target,
                                       hasFallthrough: flow == .fallthrough || flow == .conditionalJump, pcode: ops, unimplemented: false)
            }
            // cmp x0, #3; b.hi default
            insn(0x1000, .conditionalJump, 0x1100, [PcodeOp(opcode: .intLess, output: t(0x10, 1), inputs: [k(3), x0]),
                                                    PcodeOp(opcode: .cbranch, output: nil, inputs: [code(0x1100), t(0x10, 1)])])
            insn(0x1004, .fallthrough, nil, [PcodeOp(opcode: .copy, output: x17, inputs: [k(0x2000)])])
            let anchor: Address = 0x100c
            if byteEntries {
                // ldrb w16, [x17, x0]
                insn(0x1008, .fallthrough, nil, [PcodeOp(opcode: .intAdd, output: t(0x20), inputs: [x17, x0]),
                                                 PcodeOp(opcode: .load, output: t(0x28, 1), inputs: [k(ramID), t(0x20)]),
                                                 PcodeOp(opcode: .intZext, output: x16, inputs: [t(0x28, 1)])])
                insn(0x100c, .fallthrough, nil, [PcodeOp(opcode: .copy, output: x17, inputs: [k(anchor)])])
                // add x16, x17, x16, lsl #2
                insn(0x1010, .fallthrough, nil, [PcodeOp(opcode: .intLeft, output: t(0x30), inputs: [x16, k(2)]),
                                                 PcodeOp(opcode: .intAdd, output: x16, inputs: [x17, t(0x30)])])
            } else {
                // ldrsw x16, [x17, x0, lsl #2]
                insn(0x1008, .fallthrough, nil, [PcodeOp(opcode: .intLeft, output: t(0x18), inputs: [x0, k(2)]),
                                                 PcodeOp(opcode: .intAdd, output: t(0x20), inputs: [x17, t(0x18)]),
                                                 PcodeOp(opcode: .load, output: t(0x28, 4), inputs: [k(ramID), t(0x20)]),
                                                 PcodeOp(opcode: .intSext, output: x16, inputs: [t(0x28, 4)])])
                insn(0x100c, .fallthrough, nil, [PcodeOp(opcode: .copy, output: x17, inputs: [k(anchor)])])
                insn(0x1010, .fallthrough, nil, [PcodeOp(opcode: .intAdd, output: x16, inputs: [x17, x16])])
            }
            insn(0x1014, .indirectJump, nil, [PcodeOp(opcode: .branchind, output: nil, inputs: [x16])])
            func ret(_ a: Address, _ value: UInt64) {
                insn(a, .fallthrough, nil, [PcodeOp(opcode: .copy, output: x0, inputs: [k(value)])])
                insn(a + 4, .return, nil, [PcodeOp(opcode: .return, output: nil, inputs: [x30])])
            }
            ret(0x1100, 0xffff_ffff_ffff_ffff)
            ret(0x1200, 10)
            ret(0x1210, 20)
            ret(0x1220, 30)
            // Cases 0 and 2 share a target.
            let targets: [Address] = [0x1200, 0x1210, 0x1200, 0x1220]
            var bytes: [Address: UInt8] = [:]
            for (i, tg) in targets.enumerated() {
                if byteEntries {
                    bytes[0x2000 + UInt64(i)] = UInt8((tg - anchor) / 4)
                } else {
                    let e = UInt32(truncatingIfNeeded: Int64(tg) - Int64(anchor))
                    for b in 0..<4 { bytes[0x2000 + UInt64(i * 4 + b)] = UInt8(truncatingIfNeeded: e >> (8 * UInt32(b))) }
                }
            }
            let memory = Memory(bytes: bytes, code: 0x1000..<0x1300)
            let source = Source(arch: arch, insns: insns, names: arch.registerNames)
            // What analysis gives: it stops at the indirect jump.
            let info = FunctionInfo(address: 0x1000, kind: .normal,
                                    blocks: [BasicBlock(start: 0x1000, lengths: [4], successors: [0x1100, 0x1004]),
                                             BasicBlock(start: 0x1004, lengths: [4, 4, 4, 4, 4], successors: []),
                                             BasicBlock(start: 0x1100, lengths: [4, 4], successors: [])],
                                    callees: [], isNoReturn: false, hasIndirectJumps: true, importName: nil)
            let pipeline = NPipeline.standard
            var f = NSwitchDiscovery.lift(info, name: "f", source: source, memory: memory, passes: pipeline.irPasses, program: nil)
            #expect(f.blocks.count == 6)
            let (body, _) = pipeline.run(&f)
            #expect(NativeFallbackReason.assess(f, body) == nil)
            return NEmitter.emit(body, function: f, context: NEmitContext(program: p)).map(\.text).joined(separator: "\n")
        }
        print(text)
        #expect(text.contains("switch ("))
        #expect(!text.contains("goto *"))
        #expect(Self.caseValues(text) == [0, 1, 2, 3])
        #expect(text.contains("default:"))
        #expect(text.contains("return 0x14;"))
        #expect(text.contains("return 0x1e;"))
    }
}
