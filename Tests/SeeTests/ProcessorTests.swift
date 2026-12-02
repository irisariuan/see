import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// One hand-assembled function per processor family: decode it through the bundled SLEIGH spec
/// and decompile it with the Ghidra backend. Each fixture computes "first argument + second".
struct ProcessorFixture: CustomTestStringConvertible, Sendable {
    var language: String
    var bytes: [UInt8]
    /// Expected mnemonics in order (lower-case, compared by prefix so `add.l` matches `add`).
    var mnemonics: [String]
    var base: Address = 0x1000
    /// The Ghidra decompiler output must contain "return" (false for specs whose calling
    /// convention leaves the result unnamed).
    var decompiles = true

    var testDescription: String { language }

    static let all: [ProcessorFixture] = [
        // MIPS32 BE: addu v0,a0,a1; jr ra; nop (delay slot)
        .init(language: "mips", bytes: [0x00, 0x85, 0x10, 0x21, 0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00],
              mnemonics: ["addu", "jr", "nop"]),
        .init(language: "mipsel", bytes: [0x21, 0x10, 0x85, 0x00, 0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00],
              mnemonics: ["addu", "jr", "nop"]),
        // MIPS64 BE: daddu v0,a0,a1; jr ra; nop
        .init(language: "mips64", bytes: [0x00, 0x85, 0x10, 0x2d, 0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00],
              mnemonics: ["daddu", "jr", "nop"]),
        // microMIPS BE (ISA_MODE = 1): 32-bit addu v0,a0,a1 (0x00a41150); jrc ra (0x45bf)
        .init(language: "micromips", bytes: [0x00, 0xa4, 0x11, 0x50, 0x45, 0xbf],
              mnemonics: ["addu", "jrc"]),
        // PowerPC 32 BE: add r3,r3,r4; blr
        .init(language: "ppc", bytes: [0x7c, 0x63, 0x22, 0x14, 0x4e, 0x80, 0x00, 0x20], mnemonics: ["add", "blr"]),
        // PowerPC 64 LE
        .init(language: "ppc64le", bytes: [0x14, 0x22, 0x63, 0x7c, 0x20, 0x00, 0x80, 0x4e], mnemonics: ["add", "blr"]),
        .init(language: "ppc64", bytes: [0x7c, 0x63, 0x22, 0x14, 0x4e, 0x80, 0x00, 0x20], mnemonics: ["add", "blr"]),
        // RISC-V RV64: add a0,a0,a1; ret
        .init(language: "riscv64", bytes: [0x33, 0x05, 0xb5, 0x00, 0x67, 0x80, 0x00, 0x00], mnemonics: ["add", "ret"]),
        // RISC-V RV32 with the C extension: c.add a0,a1; c.jr ra
        .init(language: "riscv32", bytes: [0x2e, 0x95, 0x82, 0x80], mnemonics: ["c.add", "ret"]),
        // SPARC: retl; add %o0,%o1,%o0 (delay slot)
        .init(language: "sparc", bytes: [0x81, 0xc3, 0xe0, 0x08, 0x90, 0x02, 0x00, 0x09], mnemonics: ["retl", "add"]),
        // 68000: move.l (4,SP),D0; add.l (8,SP),D0; rts
        .init(language: "m68k", bytes: [0x20, 0x2f, 0x00, 0x04, 0xd0, 0xaf, 0x00, 0x08, 0x4e, 0x75],
              mnemonics: ["move", "add", "rts"]),
        // AVR8: add r24,r22; adc r25,r23; ret
        .init(language: "avr8", bytes: [0x86, 0x0f, 0x97, 0x1f, 0x08, 0x95], mnemonics: ["add", "adc", "ret"], base: 0x100),
        // MSP430: add r13,r12; ret
        .init(language: "msp430", bytes: [0x0c, 0x5d, 0x30, 0x41], mnemonics: ["add", "ret"]),
        // SuperH SH-4 LE: mov r4,r0; rts; add r5,r0 (delay slot)
        .init(language: "sh4", bytes: [0x43, 0x60, 0x0b, 0x00, 0x5c, 0x30], mnemonics: ["mov", "rts", "add"]),
        // SuperH SH-2A BE: same sequence
        .init(language: "sh", bytes: [0x60, 0x43, 0x00, 0x0b, 0x30, 0x5c], mnemonics: ["mov", "rts", "add"]),
        // V850: add r7,r6; jmp [lp]
        .init(language: "v850", bytes: [0xc7, 0x31, 0x7f, 0x00], mnemonics: ["add", "jmp"]),
        // 8051: mov a,r7; add a,r5; mov r7,a; ret
        .init(language: "8051", bytes: [0xef, 0x2d, 0xff, 0x22], mnemonics: ["mov", "add", "mov", "ret"], base: 0x100),
        // Xtensa LE: add a2,a2,a3; ret
        .init(language: "xtensa", bytes: [0x30, 0x22, 0x80, 0x80, 0x00, 0x00], mnemonics: ["add", "ret"]),
        // TriCore: add d2,d4 (16-bit, 0x42); ret (16-bit)
        .init(language: "tricore", bytes: [0x42, 0x42, 0x00, 0x90], mnemonics: ["add", "ret"]),
        // eBPF: mov64 r0,r1; add64 r0,r2; exit
        .init(language: "ebpf", bytes: [0xbf, 0x10, 0, 0, 0, 0, 0, 0, 0x0f, 0x20, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0],
              mnemonics: ["mov", "add", "exit"]),
        // ARM big-endian: add r0,r0,r1; bx lr
        .init(language: "armbe", bytes: [0xe0, 0x80, 0x00, 0x01, 0xe1, 0x2f, 0xff, 0x1e], mnemonics: ["add", "bx"]),
        // ARMv7 LE (another ARM version)
        .init(language: "ARM:LE:32:v7", bytes: [0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1], mnemonics: ["add", "bx"]),
        // AArch64 big-endian data, little-endian instructions: add x0,x0,x1; ret
        .init(language: "arm64be", bytes: [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6], mnemonics: ["add", "ret"]),
        // x86 16-bit real mode: mov ax,bx; add ax,cx; ret
        .init(language: "x86_16", bytes: [0x89, 0xd8, 0x01, 0xc8, 0xc3], mnemonics: ["mov", "add", "ret"], base: 0x100),
    ]
}

@Suite(.serialized) struct ProcessorTests {
    static func image(_ fx: ProcessorFixture) throws -> LoadedImage {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-proc-tests", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(fx.language.replacingOccurrences(of: ":", with: "_") + ".bin")
        try Data(fx.bytes).write(to: url)
        let arch = try LanguageSelection.architecture(language: fx.language)
        return try Loader.load(url: url, options: LoadOptions(architecture: arch, rawBase: fx.base))
    }

    @Test(arguments: ProcessorFixture.all) func decodesAndDecompiles(_ fx: ProcessorFixture) throws {
        let img = try Self.image(fx)
        #expect(img.format == .raw)
        let p = Program(id: "proc", image: img, url: img.file.url)
        try p.engines.withEngine { _ in }  // surfaces spec errors before analysis
        Analyzer(program: p).run()
        var seen: [String] = []
        try p.engines.withEngine { e in
            var a = fx.base
            while a < fx.base + Address(fx.bytes.count), let insn = e.decode(at: a) {
                seen.append(insn.mnemonic.lowercased())
                a += Address(max(1, insn.length))
            }
        }
        #expect(seen.count == fx.mnemonics.count, "\(img.languageID): \(seen)")
        for (got, want) in zip(seen, fx.mnemonics) {
            #expect(got.hasPrefix(want) || got.hasPrefix("_" + want), "\(img.languageID): \(seen) vs \(fx.mnemonics)")
        }
        let fn = try #require(p.function(at: fx.base), "\(img.languageID): no function at entry")
        let out = try Decompiler(program: p).decompile(fn.address, backend: "ghidra")
        if fx.decompiles {
            #expect(out.text.contains("return"), "\(img.languageID):\n\(out.text)")
        }
    }

    /// Every bundled language (and each of its compiler specs) builds a native engine: catches
    /// spec incompatibilities between Ghidra's Java side and the C++ runtime.
    @Test func everyLanguageCreatesAnEngine() throws {
        let bytes = [UInt8](repeating: 0, count: 16)
        var failures: [String] = []
        try bytes.withUnsafeBytes { buf in
            let region = MemoryRegion(vmaddr: 0x1000, vmsize: 16, data: buf.baseAddress, dataSize: 16, writable: false)
            for l in LanguageRegistry.shared.languages {
                for c in l.compilers {
                    do { _ = try SleighEngine(languageID: l.fullID(compiler: c.id), regions: [region], owner: nil) }
                    catch { failures.append("\(l.fullID(compiler: c.id)): \(error)") }
                }
            }
        }
        #expect(failures.isEmpty, "\(failures.joined(separator: "\n"))")
    }

    @Test func everyShortNameResolves() throws {
        for (name, _, language) in CPUArchitecture.shortNames {
            let pair = try LanguageRegistry.shared.resolve(language: language)
            #expect(pair.fullID == language, "\(name)")
            #expect(CPUArchitecture(language: language).rawValue == name || name == "arm64e")
        }
    }

    @Test func registryCoversRequestedFamilies() {
        let processors = Set(LanguageRegistry.shared.languages.map(\.processor))
        for p in ["x86", "ARM", "AARCH64", "MIPS", "PowerPC", "RISCV", "Sparc", "68000", "AVR8", "TI_MSP430", "SuperH",
                  "SuperH4", "V850", "8051", "Xtensa", "tricore", "eBPF"] {
            #expect(processors.contains(p), "\(p)")
        }
        #expect(LanguageRegistry.shared.language("MIPS:LE:32:micro:default")?.available == true)
        #expect(LanguageRegistry.shared.language("x86:LE:16:Real Mode")?.available == true)
    }

    @Test func languageToolAndCompilerSelection() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out = try await reg.call("list_languages", arguments: ["query": .string("mips little 64")])
        let ids = (out.structured["languages"]?.arrayValue ?? []).compactMap { $0["id"]?.stringValue }
        #expect(ids.contains("MIPS:LE:64:default"), "\(ids)")
        #expect(!ids.contains { !$0.hasPrefix("MIPS:LE:64") })

        let eabi = try LanguageSelection.architecture(language: "mips", compiler: "eabi")
        #expect(eabi.languageID == "MIPS:BE:32:default:eabi")
        #expect(throws: SeeError.self) { try LanguageSelection.architecture(language: "MIPS:BE:32:default", compiler: "nope") }
        #expect(throws: SeeError.self) { try LanguageSelection.architecture(language: "Z80:LE:16:default") }

        let fx = ProcessorFixture.all[0]
        let url = try Self.image(fx).file.url
        let opened = try await reg.call("open_binary", arguments: ["path": .string(url.path), "language": .string("MIPS:BE:32:default"),
                                                                    "compiler": .string("eabi"), "base": .string("0x1000")])
        #expect(opened.structured["language"]?.stringValue == "MIPS:BE:32:default:eabi")
    }
}

// MARK: - Load by machine

/// Minimal ELF / PE headers: enough for the loaders to pick a language by machine id.
enum MachineFixture {
    static func elf(machine: UInt16, is64: Bool, bigEndian: Bool, flags: UInt32 = 0, code: [UInt8]) -> [UInt8] {
        var b: [UInt8] = []
        func put(_ v: UInt64, _ n: Int) {
            for i in 0..<n { b.append(UInt8(truncatingIfNeeded: v >> (8 * UInt64(bigEndian ? n - 1 - i : i)))) }
        }
        let ehsize = is64 ? 64 : 52, phsize = is64 ? 56 : 32
        let codeOff = UInt64(ehsize + phsize), vaddr: UInt64 = 0x10000
        b += [0x7f, 0x45, 0x4c, 0x46, is64 ? 2 : 1, bigEndian ? 2 : 1, 1, 0] + [UInt8](repeating: 0, count: 8)
        put(2, 2); put(UInt64(machine), 2); put(1, 4)              // ET_EXEC, machine, version
        put(vaddr + codeOff, is64 ? 8 : 4)                           // entry
        put(UInt64(ehsize), is64 ? 8 : 4); put(0, is64 ? 8 : 4)      // phoff, shoff
        put(UInt64(flags), 4); put(UInt64(ehsize), 2); put(UInt64(phsize), 2); put(1, 2)
        put(is64 ? 64 : 40, 2); put(0, 2); put(0, 2)                 // shentsize, shnum, shstrndx
        let total = codeOff + UInt64(code.count)
        if is64 {
            put(1, 4); put(5, 4); put(0, 8); put(vaddr, 8); put(vaddr, 8); put(total, 8); put(total, 8); put(0x1000, 8)
        } else {
            put(1, 4); put(0, 4); put(vaddr, 4); put(vaddr, 4); put(total, 4); put(total, 4); put(5, 4); put(0x1000, 4)
        }
        return b + code
    }

    /// PE32 with one executable section holding `code`.
    static func pe(machine: UInt16, code: [UInt8]) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 0x400)
        func w16(_ o: Int, _ v: UInt16) { b[o] = UInt8(v & 0xff); b[o + 1] = UInt8(v >> 8) }
        func w32(_ o: Int, _ v: UInt32) { for i in 0..<4 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
        w16(0, 0x5a4d); w32(0x3c, 0x80)
        w32(0x80, 0x0000_4550)
        let coff = 0x84
        w16(coff, machine); w16(coff + 2, 1); w16(coff + 16, 224); w16(coff + 18, 0x0102)
        let opt = coff + 20
        w16(opt, 0x10b); w32(opt + 16, 0x1000); w32(opt + 28, 0x40_0000)
        w32(opt + 32, 0x1000); w32(opt + 36, 0x200); w16(opt + 40, 4)
        w32(opt + 56, 0x2000); w32(opt + 60, 0x200); w16(opt + 68, 3); w32(opt + 92, 16)
        let sec = opt + 224
        for (i, c) in ".text".utf8.enumerated() { b[sec + i] = c }
        w32(sec + 8, UInt32(code.count)); w32(sec + 12, 0x1000); w32(sec + 16, 0x200); w32(sec + 20, 0x200)
        w32(sec + 36, 0x6000_0020)
        b.replaceSubrange(0x200..<(0x200 + code.count), with: code)
        return b
    }
}

@Suite(.serialized) struct LoadByMachineTests {
    static func load(_ bytes: [UInt8], _ name: String) throws -> LoadedImage {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-machine-tests", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try Data(bytes).write(to: url)
        return try Loader.load(url: url)
    }

    struct ELFCase: Sendable, CustomTestStringConvertible {
        var machine: UInt16; var is64: Bool; var bigEndian: Bool; var flags: UInt32 = 0
        var language: String; var code: [UInt8]; var first: String
        var testDescription: String { language }
    }

    static let elfCases: [ELFCase] = [
        .init(machine: 8, is64: false, bigEndian: true, flags: 0x5000_1000, language: "MIPS:BE:32:default",
              code: [0x00, 0x85, 0x10, 0x21, 0x03, 0xe0, 0x00, 0x08, 0, 0, 0, 0], first: "addu"),
        .init(machine: 8, is64: false, bigEndian: false, flags: 0x7000_1000, language: "MIPS:LE:32:default",
              code: [0x21, 0x10, 0x85, 0x00, 0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0], first: "addu"),
        .init(machine: 8, is64: true, bigEndian: true, flags: 0x8000_0000, language: "MIPS:BE:64:default",
              code: [0x00, 0x85, 0x10, 0x2d, 0x03, 0xe0, 0x00, 0x08, 0, 0, 0, 0], first: "daddu"),
        .init(machine: 20, is64: false, bigEndian: true, language: "PowerPC:BE:32:default",
              code: [0x7c, 0x63, 0x22, 0x14, 0x4e, 0x80, 0x00, 0x20], first: "add"),
        .init(machine: 21, is64: true, bigEndian: false, flags: 2, language: "PowerPC:LE:64:default",
              code: [0x14, 0x22, 0x63, 0x7c, 0x20, 0x00, 0x80, 0x4e], first: "add"),
        .init(machine: 243, is64: true, bigEndian: false, flags: 5, language: "RISCV:LE:64:default",
              code: [0x33, 0x05, 0xb5, 0x00, 0x67, 0x80, 0x00, 0x00], first: "add"),
        .init(machine: 243, is64: false, bigEndian: false, flags: 1, language: "RISCV:LE:32:default",
              code: [0x2e, 0x95, 0x82, 0x80], first: "c.add"),
        .init(machine: 2, is64: false, bigEndian: true, language: "sparc:BE:32:default",
              code: [0x81, 0xc3, 0xe0, 0x08, 0x90, 0x02, 0x00, 0x09], first: "retl"),
        .init(machine: 4, is64: false, bigEndian: true, language: "68000:BE:32:default",
              code: [0x20, 0x2f, 0x00, 0x04, 0xd0, 0xaf, 0x00, 0x08, 0x4e, 0x75], first: "move"),
        .init(machine: 42, is64: false, bigEndian: false, language: "SuperH4:LE:32:default",
              code: [0x43, 0x60, 0x0b, 0x00, 0x5c, 0x30], first: "mov"),
        .init(machine: 94, is64: false, bigEndian: false, language: "Xtensa:LE:32:default",
              code: [0x30, 0x22, 0x80, 0x80, 0x00, 0x00], first: "add"),
        .init(machine: 247, is64: true, bigEndian: false, language: "eBPF:LE:64:default",
              code: [0xbf, 0x10, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0], first: "mov"),
        .init(machine: 83, is64: false, bigEndian: false, language: "avr8:LE:16:",
              code: [0x86, 0x0f, 0x97, 0x1f, 0x08, 0x95], first: "add"),
        .init(machine: 105, is64: false, bigEndian: false, language: "TI_MSP430",
              code: [0x0c, 0x5d, 0x30, 0x41], first: "add"),
        .init(machine: 87, is64: false, bigEndian: false, language: "V850:LE:32:",
              code: [0xc7, 0x31, 0x7f, 0x00], first: "add"),
        .init(machine: 44, is64: false, bigEndian: false, language: "tricore:LE:32:",
              code: [0x42, 0x42, 0x00, 0x90], first: "add"),
        .init(machine: 40, is64: false, bigEndian: true, language: "ARM:BE:32:v8",
              code: [0xe0, 0x80, 0x00, 0x01, 0xe1, 0x2f, 0xff, 0x1e], first: "add"),
    ]

    @Test(arguments: elfCases) func elfMachine(_ c: ELFCase) throws {
        let img = try Self.load(MachineFixture.elf(machine: c.machine, is64: c.is64, bigEndian: c.bigEndian, flags: c.flags, code: c.code),
                                "m\(c.machine)-\(c.is64)-\(c.bigEndian)-\(c.flags).elf")
        #expect(img.languageID.hasPrefix(c.language.hasSuffix(":") || !c.language.contains(":") ? c.language : c.language + ":"), "\(img.languageID)")
        let entry = try #require(img.entryPoints.first?.address)
        let p = Program(id: "m", image: img, url: img.file.url)
        let insn = try p.engines.withEngine { $0.decode(at: entry) }
        #expect(insn?.mnemonic.lowercased().hasPrefix(c.first) == true, "\(img.languageID): \(insn?.text ?? "nil")")
    }

    @Test func peMachines() throws {
        // IMAGE_FILE_MACHINE_R4000 (MIPS LE) and POWERPC (LE)
        let mips = try Self.load(MachineFixture.pe(machine: 0x166, code: [0x21, 0x10, 0x85, 0x00, 0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0]), "mips.exe")
        #expect(mips.languageID == "MIPS:LE:32:default:windows", "\(mips.languageID)")
        let ppc = try Self.load(MachineFixture.pe(machine: 0x1f0, code: [0x14, 0x22, 0x63, 0x7c, 0x20, 0x00, 0x80, 0x4e]), "ppc.exe")
        #expect(ppc.languageID.hasPrefix("PowerPC:LE:32:"), "\(ppc.languageID)")
        let sh = try Self.load(MachineFixture.pe(machine: 0x1a6, code: [0x43, 0x60, 0x0b, 0x00, 0x09, 0x00]), "sh4.exe")
        #expect(sh.languageID.hasPrefix("SuperH4:LE:32:"), "\(sh.languageID)")
        // ARMNT (0x1c4): Thumb-2 Windows, mapped by ARM.opinion
        let armnt = try Self.load(MachineFixture.pe(machine: 0x1c4, code: [0x08, 0x44, 0x70, 0x47]), "armnt.exe")
        #expect(armnt.languageID.hasPrefix("ARM:LE:32:"), "\(armnt.languageID)")
        let p = Program(id: "pe", image: mips, url: mips.file.url)
        let insn = try p.engines.withEngine { $0.decode(at: 0x40_1000) }
        #expect(insn?.mnemonic.lowercased() == "addu", "\(insn?.text ?? "nil")")
    }

    @Test func languageOverrideBeatsHeader() throws {
        // An x86-64 ELF opened as RISC-V because the user asked for it.
        let bytes = MachineFixture.elf(machine: 62, is64: true, bigEndian: false, code: [0x33, 0x05, 0xb5, 0x00])
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-machine-tests", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("override.elf")
        try Data(bytes).write(to: url)
        let img = try Loader.load(url: url, options: LoadOptions(architecture: CPUArchitecture(rawValue: "riscv64")))
        #expect(img.languageID == "RISCV:LE:64:default:gcc")
        #expect(img.architecture.rawValue == "riscv64")
    }
}

