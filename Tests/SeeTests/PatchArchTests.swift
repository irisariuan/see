import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeePatch

/// Assembler and patching beyond arm64/x86: 32-bit ARM/Thumb (clang), MIPS, PowerPC, RISC-V,
/// SPARC, AVR and MSP430 (llvm-mc when installed, else the SLEIGH-based assembler), plus
/// constant expressions and AT&T RIP-relative rewriting.
@Suite(.serialized) struct PatchArchTests {
    static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    static func target(_ name: String, context: [String: UInt32] = [:]) throws -> AssemblyTarget {
        AssemblyTarget(architecture: try #require(CPUArchitecture(rawValue: name)), context: context)
    }

    /// Assemble with the SLEIGH backend and check bytes and the decoded text of each statement.
    static func expectSLEIGH(_ arch: String, at: Address, _ source: String, bytes: String, texts: [String],
                             context: [String: UInt32] = [:]) throws {
        let r = try Assembler.assemble(source, at: at, target: try target(arch, context: context), backend: .sleigh)
        #expect(r.backend == .sleigh)
        #expect(hex(r.bytes) == bytes, "\(arch): \(r.instructions.map(\.text))")
        #expect(r.instructions.map { $0.text.replacingOccurrences(of: " ", with: "").lowercased() } ==
                texts.map { $0.replacingOccurrences(of: " ", with: "").lowercased() }, "\(arch)")
    }

    // MARK: SLEIGH backend, one test per family

    @Test func mipsBigAndLittleEndian() throws {
        try Self.expectSLEIGH("mips", at: 0x40_0000, "addiu a0, a0, 1; lw t0, 16(sp); beq a0, a1, 0x400100; nop; jal 0x400800; nop; jr ra; nop",
                              bytes: "248400018fa800101085003d000000000c1002000000000003e0000800000000",
                              texts: ["addiu a0,a0,0x1", "lw t0,0x10(sp)", "beq a0,a1,0x400100", "nop", "jal 0x400800", "nop", "jr ra", "nop"])
        // Numeric register names and an expression target; little-endian bytes.
        try Self.expectSLEIGH("mipsel", at: 0x40_0000, "addiu $4, $4, -4; sw $31, 0x1c($29); bne a0, zero, 0x400000-0x10",
                              bytes: "fcff84241c00bfaff9ff8014",
                              texts: ["addiu a0,a0,-0x4", "sw ra,0x1c(sp)", "bne a0,zero,0x3ffff0"])
    }

    @Test func mips64AndMicroMIPS() throws {
        try Self.expectSLEIGH("mips64", at: 0x1_2000_0000, "daddiu a0, a0, 8; ld t0, 8(sp)",
                              bytes: "64840008dfa80008", texts: ["daddiu a0,a0,0x8", "ld t0,0x8(sp)"])
        let r = try Assembler.assemble("addiu a0, a0, 1", at: 0x40_0000, target: try Self.target("micromips"), backend: .sleigh)
        #expect(r.instructions.first?.text == "addiu a0, a0, 0x1")
        #expect(r.bytes.count == 4)
    }

    @Test func powerPC32And64() throws {
        try Self.expectSLEIGH("ppc", at: 0x1000_0000, "addi r3, r3, 1; lwz r4, 8(r1); b 0x10000100; bl 0x10000200; blr",
                              bytes: "3863000180810008480000f8480001f54e800020",
                              texts: ["addi r3,r3,0x1", "lwz r4,0x8(r1)", "b 0x10000100", "bl 0x10000200", "blr"])
        try Self.expectSLEIGH("ppc64le", at: 0x1000_0000, "addi r3, r3, 1; ld r4, 16(r1)",
                              bytes: "01006338100081e8", texts: ["addi r3,r3,0x1", "ld r4,0x10(r1)"])
    }

    @Test func riscv32And64() throws {
        try Self.expectSLEIGH("riscv64", at: 0x1_0000, "addi a0, a0, 1; ld a1, 8(sp); beq a0, a1, 0x10100; jal ra, 0x10400; c.addi a0, 1",
                              bytes: "1305150083358100630cb50eef00403f0505",
                              texts: ["addi a0,a0,0x1", "ld a1,0x8(sp)", "beq a0,a1,0x10100", "jal ra,0x10400", "c.addi a0,0x1"])
        // x-register names alias the ABI names.
        try Self.expectSLEIGH("riscv32", at: 0x1_0000, "addi x10, x10, -1; lw a1, 4(sp); lui a2, 0x12345",
                              bytes: "1305f5ff8325410037563412", texts: ["addi a0,a0,-0x1", "lw a1,0x4(sp)", "lui a2,0x12345"])
    }

    @Test func sparc() throws {
        try Self.expectSLEIGH("sparc", at: 0x1_0000, "add %o0, 1, %o0; ld [%sp+0x40], %o1; st %o1, [%fp-8]; ld [%o1], %o2; call 0x10400",
                              bytes: "90022001d203a040d227bff8d4024000400000fc",
                              texts: ["add %o0,0x1,%o0", "lduw [%sp+0x40],%o1", "stw %o1,[%fp+-0x8]", "lduw [%o1+%g0],%o2", "call 0x10400"])
    }

    @Test func avrAndMSP430() throws {
        try Self.expectSLEIGH("avr8", at: 0x100, "ldi r24, 0x10; rjmp 0x120", bytes: "80e10ec0", texts: ["ldi R24,0x10", "rjmp 0x120"])
        try Self.expectSLEIGH("msp430", at: 0x4400, "mov #5, r12; add.w r12, r13; jmp 0x4410", bytes: "3c4005000d5c043c",
                              texts: ["MOV.W #0x5, R12", "ADD.W R12, R13", "JMP 0x4410"])
    }

    @Test func sleighLabelsAndDataDirectives() throws {
        let r = try Assembler.assemble("loop: addi a0, a0, -1\nbnez a0, loop\n.word 0x12345678", at: 0x1_0000,
                                       target: try Self.target("riscv64"), backend: .sleigh)
        #expect(r.instructions[0].text == "addi a0,a0,-0x1")
        #expect(r.instructions[1].target == 0x1_0000)
        #expect(Array(r.bytes.suffix(4)) == [0x78, 0x56, 0x34, 0x12])
    }

    @Test func sleighReportsUnknownMnemonicsAndClosestMatch() throws {
        #expect(throws: SeeError.self) {
            try Assembler.assemble("frobnicate a0", at: 0x1_0000, target: try Self.target("riscv64"), backend: .sleigh)
        }
        do {
            _ = try Assembler.assemble("addi a0, a0, 0x12345", at: 0x1_0000, target: try Self.target("riscv64"), backend: .sleigh)
            Issue.record("an out-of-range immediate must not assemble")
        } catch {
            #expect("\(error)".contains("addi"))
        }
    }

    // MARK: LLVM backend (clang): 32-bit ARM and Thumb

    @Test(.enabled(if: Assembler.toolchainAvailable)) func armA32WithInterworkingBranches() throws {
        let r = try Assembler.assemble("mov r0, #1; bl 0x8100; blx 0x8200; bleq 0x8300; b 0x8000; ldr r1, 0x8040; adr r2, 0x8040; bx lr",
                                       at: 0x8000, target: AssemblyTarget(architecture: .arm))
        #expect(r.backend == .llvm)
        #expect(r.instructions.map(\.target) == [nil, 0x8100, 0x8200, 0x8300, 0x8000, nil, nil, nil])
        #expect(Self.hex(r.bytes) == "0100a0e33d0000eb7c0000fabb00000bfaffffea24109fe520208fe21eff2fe1")
        #expect(r.instructions[5].text.contains("0x8040") && r.instructions[6].text.contains("0x8040"))
    }

    @Test(.enabled(if: Assembler.toolchainAvailable)) func thumbFromContext() throws {
        let t = AssemblyTarget(architecture: .arm, context: ["TMode": 1])
        #expect(t.isThumb)
        let r = try Assembler.assemble("movs r0, #1; bl 0x8100; blx 0x8200; cbz r0, 0x8020; beq 0x7f00; bx lr", at: 0x8000, target: t)
        #expect(r.instructions.map(\.target) == [nil, 0x8100, 0x8200, 0x8020, 0x7f00, nil])
        #expect(r.instructions.first?.bytes == [0x01, 0x20])
        // Thumb instructions are 2-byte aligned; A32 ones 4.
        #expect(throws: SeeError.self) { try Assembler.assemble("nop", at: 0x8001, target: t) }
        #expect(throws: SeeError.self) { try Assembler.assemble("nop", at: 0x8002, target: AssemblyTarget(architecture: .arm)) }
    }

    @Test(.enabled(if: Assembler.toolchainAvailable)) func armBigEndian() throws {
        let r = try Assembler.assemble("bl 0x9000; mov r0, #2", at: 0x8000, target: try Self.target("armbe"))
        #expect(Self.hex(r.bytes) == "eb0003fee3a00002")
        #expect(r.instructions[0].target == 0x9000)
    }

    // MARK: Expressions and AT&T

    @Test func expressionEvaluator() {
        let sym: (String) -> UInt64? = { $0 == "main" ? 0x1000 : nil }
        #expect(AsmExpr.evaluate("0x1000+4", symbol: sym) == 0x1004)
        #expect(AsmExpr.evaluate("#main + 2*8", symbol: sym) == 0x1010)
        #expect(AsmExpr.evaluate("(main | 0xf) - 1", symbol: sym) == 0x100e)
        #expect(AsmExpr.evaluate("1 << 12", symbol: sym) == 0x1000)
        #expect(AsmExpr.evaluate("-4", symbol: sym) == UInt64(bitPattern: -4))
        #expect(AsmExpr.evaluate("x0 + 4", symbol: sym) == nil)
        #expect(AsmExpr.evaluate("[0x10]", symbol: sym) == nil)
    }

    @Test(.enabled(if: Assembler.toolchainAvailable)) func expressionTargetsOnLLVMPaths() throws {
        let a = try Assembler.assemble("b 0x100003f00+0x20; adrp x0, 0x100008000+0x1000", at: 0x1_0000_3f00, architecture: .arm64)
        #expect(a.instructions[0].target == 0x1_0000_3f20)
        #expect(a.instructions[1].text.contains("0x100009000"))
        let x = try Assembler.assemble("jmp 0x100001000+4; lea rax, [0x100008000+8]", at: 0x1_0000_1000, architecture: .x86_64)
        #expect(x.instructions[0].target == 0x1_0000_1004)
        #expect(x.instructions[1].text.contains("0x100008008"))
        #expect(x.absoluteTargets == [0x1_0000_1004, 0x1_0000_8008])
    }

    @Test(.enabled(if: Assembler.toolchainAvailable)) func attAbsoluteMemoryBecomesRIPRelative() throws {
        let r = try Assembler.assemble("movq 0x100008000, %rax; call *0x100008008; movl $1, 0x100008010+4; jmp *0x100008000",
                                       at: 0x1_0000_1000, architecture: .x86_64, syntax: .att)
        #expect(Self.hex(r.bytes) == "488b05f96f0000ff15fb6f0000c705fd6f000001000000ff25e36f0000")
        #expect(r.instructions.map(\.text).allSatisfy { $0.contains("0x1000080") })
        #expect(r.assemblerSource.contains("(%rip)"))
        // Immediates, registers and based operands are untouched.
        let k = try Assembler.assemble("movl $0x100, %eax; movq 8(%rsp), %rax", at: 0x1000, architecture: .x86_64, syntax: .att)
        #expect(k.absoluteTargets.isEmpty)
    }

    // MARK: Backend selection

    @Test func backendSelection() throws {
        #expect(Assembler.preferredBackend(for: AssemblyTarget(architecture: .arm64)) == (Assembler.toolchainAvailable ? .llvm : .sleigh))
        let mips = try Self.target("mips")
        let r = try Assembler.assemble("addiu a0, a0, 1", at: 0x40_0000, target: mips)
        #expect(r.bytes == [0x24, 0x84, 0x00, 0x01])
        #expect(r.backend == Assembler.preferredBackend(for: mips))
        if Assembler.llvmMCPath == nil {
            #expect(r.backend == .sleigh)
            #expect(throws: SeeError.self) { try Assembler.assemble("nop", at: 0x40_0000, target: mips, backend: .llvm) }
        }
    }

    /// With an llvm-mc that has the targets, each family also assembles through LLVM.
    @Test(.enabled(if: Assembler.llvmMCPath != nil)) func llvmMCTargets() throws {
        let cases: [(String, Address, String, String)] = [
            ("mips", 0x40_0000, "addiu $4, $4, 1; beq $4, $5, 0x400100; nop", "addiu a0, a0, 0x1"),
            ("ppc", 0x1000_0000, "addi 3, 3, 1; b 0x10000100", "addi r3,r3,0x1"),
            ("riscv64", 0x1_0000, "addi a0, a0, 1; beq a0, a1, 0x10100", "addi a0,a0,0x1"),
            ("sparc", 0x1_0000, "add %o0, 1, %o0; call 0x10400; nop", "add %o0,0x1,%o0"),
            ("msp430", 0x4400, "mov #5, r12; jmp 0x4410", "MOV.W #0x5, R12"),
        ]
        for (arch, at, src, first) in cases {
            let t = try Self.target(arch)
            guard Assembler.preferredBackend(for: t) == .llvm else { continue }
            let r = try Assembler.assemble(src, at: at, target: t, backend: .llvm)
            #expect(r.instructions.first?.text == first, "\(arch)")
        }
    }

    // MARK: NOPs and patching through a Program

    @Test func nopsPerTarget() throws {
        #expect(try Patcher.nopFill(count: 6, target: try Self.target("riscv64")) == [0x13, 0, 0, 0, 0x01, 0])
        #expect(try Patcher.nopFill(count: 4, target: try Self.target("ppc")) == [0x60, 0, 0, 0])
        #expect(try Patcher.nopFill(count: 4, target: try Self.target("ppc64le")) == [0, 0, 0, 0x60])
        #expect(try Patcher.nopFill(count: 4, target: AssemblyTarget(architecture: .arm, context: ["TMode": 1])) == [0x00, 0xbf, 0x00, 0xbf])
        #expect(try Patcher.nopFill(count: 2, target: try Self.target("msp430")) == [0x03, 0x43])
        #expect(throws: SeeError.self) { try Patcher.nopFill(count: 2, target: try Self.target("mips")) }
    }

    /// A raw image of NOPs for `arch`, analysed.
    static func rawProgram(_ arch: String, base: Address, nops: Int) throws -> (Program, URL) {
        let t = try target(arch)
        let bytes = try Patcher.nopFill(count: nops * (t.nops.first?.count ?? 1), target: t)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-patch-\(arch)-\(UUID().uuidString).bin")
        try Data(bytes).write(to: url)
        let img = try Loader.load(url: url, options: LoadOptions(architecture: t.architecture, rawBase: base))
        let p = Program(id: "t-\(arch)", image: img, url: url)
        Analyzer(program: p).run()
        return (p, url)
    }

    @Test func patchAndDecodeBackPerArchitecture() throws {
        let cases: [(String, Address, String, [String])] = [
            ("mips", 0x40_0000, "addiu v0, zero, 1; jr ra; nop", ["li v0,0x1", "jr ra", "nop"]),
            ("mipsel", 0x40_0000, "beq a0, a1, 0x400020; nop", ["beq a0,a1,0x400020", "nop"]),
            ("ppc", 0x1000_0000, "li r3, 1; blr", ["li r3,0x1", "blr"]),
            ("ppc64le", 0x1000_0000, "addi r3, r3, 4; blr", ["addi r3,r3,0x4", "blr"]),
            ("riscv64", 0x1_0000, "addi a0, a0, 2; ret", ["addi a0,a0,0x2", "ret"]),
            ("sparc", 0x1_0000, "add %o0, 1, %o0; retl; nop", ["add %o0,0x1,%o0", "retl", "nop"]),
            ("msp430", 0x4400, "mov #1, r12", ["MOV.W #0x1, R12"]),
            ("avr8", 0x100, "ldi r24, 1; ret", ["ldi R24,0x1", "ret"]),
        ]
        for (arch, base, src, want) in cases {
            let (p, url) = try Self.rawProgram(arch, base: base, nops: 8)
            defer { try? FileManager.default.removeItem(at: url) }
            let at = base + 8
            let (plan, asm) = try Patcher.plan(assembly: src, at: at, in: p)
            #expect(asm.languageID == p.image.languageID)
            let now = try Patcher.apply(plan, to: p)
            let texts = now.prefix(want.count).map { $0.text.replacingOccurrences(of: " ", with: "") }
            #expect(texts == want.map { $0.replacingOccurrences(of: " ", with: "") }, "\(arch): \(now.map(\.text))")
            // The program decodes the patched bytes too, and the patch reverts.
            #expect(p.instruction(at: at)?.text.replacingOccurrences(of: " ", with: "") == want[0].replacingOccurrences(of: " ", with: ""), "\(arch)")
            try Patcher.revert(p)
            #expect(!p.image.isPatched)
            // NOP replacement uses the target's NOP.
            let nop = try Patcher.planNop(at: at, instructions: 1, in: p)
            #expect(nop.bytes == AssemblyTarget(image: p.image, at: at).nops.first)
        }
    }

    /// A raw image of NOPs with `branch` written at base+8.
    static func branchProgram(_ arch: String, base: Address, branch: [UInt8]) throws -> (Program, URL) {
        let t = try target(arch)
        let nop = t.nops.last ?? [0]
        var bytes = try Patcher.nopFill(count: 8, target: t) + branch
        while bytes.count < 64 { bytes += nop }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-br-\(arch)-\(UUID().uuidString).bin")
        try Data(bytes).write(to: url)
        let img = try Loader.load(url: url, options: LoadOptions(architecture: t.architecture, rawBase: base))
        let p = Program(id: "br-\(arch)", image: img, url: url)
        Analyzer(program: p).run()
        return (p, url)
    }

    @Test func patchBranchOnEveryArchitecture() throws {
        // (arch, base, branch bytes, inverted bytes, unconditional bytes or nil to only check flow)
        let cases: [(String, Address, [UInt8], [UInt8], [UInt8]?)] = [
            ("mips", 0x40_0000, [0x10, 0x85, 0x00, 0x03], [0x14, 0x85, 0x00, 0x03], [0x10, 0x00, 0x00, 0x03]),
            ("mipsel", 0x40_0000, [0x03, 0x00, 0x85, 0x10], [0x03, 0x00, 0x85, 0x14], [0x03, 0x00, 0x00, 0x10]),
            ("ppc", 0x1000_0000, [0x41, 0x82, 0x00, 0x10], [0x40, 0x82, 0x00, 0x10], [0x42, 0x80, 0x00, 0x10]),
            ("ppc64le", 0x1000_0000, [0x10, 0x00, 0x82, 0x41], [0x10, 0x00, 0x82, 0x40], [0x10, 0x00, 0x80, 0x42]),
            ("riscv64", 0x1_0000, [0x63, 0x08, 0xb5, 0x00], [0x63, 0x18, 0xb5, 0x00], [0x6f, 0x00, 0x00, 0x01]),
            ("sparc", 0x1_0000, [0x12, 0x80, 0x00, 0x04], [0x02, 0x80, 0x00, 0x04], [0x10, 0x80, 0x00, 0x04]),
            ("avr8", 0x100, [0x21, 0xf4], [0x21, 0xf0], nil),
            ("msp430", 0x4400, [0x04, 0x20], [0x04, 0x24], [0x04, 0x3c]),
            ("arm", 0x8000, [0x02, 0x00, 0x00, 0x1a], [0x02, 0x00, 0x00, 0x0a], [0x02, 0x00, 0x00, 0xea]),
        ]
        for (arch, base, branch, inverted, uncond) in cases {
            let (p, url) = try Self.branchProgram(arch, base: base, branch: branch)
            defer { try? FileManager.default.removeItem(at: url) }
            let at = base + 8
            guard let insn = p.instruction(at: at), insn.flow == .conditionalJump, let target = insn.target else {
                Issue.record("\(arch): no conditional branch decoded at \(at.hex): \(p.instruction(at: at)?.text ?? "nil")"); continue
            }
            let inv = try Patcher.planBranch(.invert, at: at, in: p)
            #expect(inv.bytes == inverted, "\(arch) invert: \(Self.hex(inv.bytes)) \(inv.after.map(\.text))")
            let un = try Patcher.planBranch(.unconditional, at: at, in: p)
            if let uncond { #expect(un.bytes == uncond, "\(arch) unconditional: \(Self.hex(un.bytes)) \(un.after.map(\.text))") }
            #expect(un.bytes.count == branch.count)
            try Patcher.apply(inv, to: p)
            #expect(p.instruction(at: at)?.flow == .conditionalJump, "\(arch)")
            #expect(p.instruction(at: at)?.text != insn.text, "\(arch)")
            #expect(p.instruction(at: at)?.target == target, "\(arch)")
            try Patcher.revert(p)
            try Patcher.apply(try Patcher.planBranch(.unconditional, at: at, in: p), to: p)
            #expect(p.instruction(at: at)?.flow != .conditionalJump, "\(arch): \(p.instruction(at: at)?.text ?? "")")
            #expect(p.instruction(at: at)?.target == target, "\(arch)")
        }
    }

    @Test(.enabled(if: Assembler.toolchainAvailable)) func patchThumbImage() throws {
        let (p, url) = try Self.rawProgram("thumb", base: 0x8000, nops: 8)
        defer { try? FileManager.default.removeItem(at: url) }
        let t = AssemblyTarget(image: p.image, at: 0x8004)
        #expect(t.isThumb)
        let (plan, asm) = try Patcher.plan(assembly: "movs r0, #1; bx lr", at: 0x8004, in: p)
        #expect(asm.backend == .llvm)
        #expect(plan.bytes == [0x01, 0x20, 0x70, 0x47])
        let now = try Patcher.apply(plan, to: p)
        #expect(now.map(\.text) == ["movs r0,#0x1", "bx lr"])
    }
}
