import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeTools

/// Calling conventions read from each language's compiler spec: `arguments` land in the right
/// registers and stack slots, the return value is read from the right register and returning to
/// the sentinel (link register or pushed return address) stops the run.
@Suite struct EmulatorABITests {
    static func program(_ bytes: [UInt8], arch: String, base: Address = 0x1000) throws -> Program {
        try EmulatorTests.program(bytes, arch: try #require(CPUArchitecture(rawValue: arch)), base: base)
    }

    static func be32(_ w: [UInt32]) -> [UInt8] { w.flatMap { v in (0..<4).reversed().map { UInt8(truncatingIfNeeded: v >> UInt32(8 * $0)) } } }
    static func le16(_ w: [UInt16]) -> [UInt8] { w.flatMap { [UInt8(truncatingIfNeeded: $0), UInt8(truncatingIfNeeded: $0 >> 8)] } }

    static func run(_ p: Program, start: Address = 0x1000, _ args: [UInt64], convention: String? = nil,
                    options: (inout EmulatorOptions) -> Void = { _ in }) throws -> EmulationResult {
        var o = EmulatorOptions()
        o.maxSteps = 100
        o.callingConvention = convention
        options(&o)
        return try Emulator.run(program: p, start: start, options: o) { emu throws(SeeError) in emu.arguments = args }
    }

    // f(a, b, c, d, e) = a + b + c - d + e; e is the first stack argument (o32: sp+16), added in
    // the delay slot of `jr ra`.
    static let mipsWords: [UInt32] = [0x8FA80010, 0x00851021, 0x00461021, 0x00471023, 0x03E00008, 0x00481021]

    @Test func mipsBigEndianRegistersStackAndDelaySlot() throws {
        let p = try Self.program(Self.be32(Self.mipsWords), arch: "mips")
        let r = try Self.run(p, [10, 20, 30, 5, 100])
        #expect(r.stop == .returned)
        #expect(r.returnValue?.name == "v0")
        #expect(r.returnValue?.uint64 == 155)
        #expect(r.callingConvention == "__stdcall")
        #expect(r.steps == 5)  // the delay slot decodes with `jr ra`
    }

    @Test func mipsLittleEndian() throws {
        let p = try Self.program(EmulatorTests.words(Self.mipsWords), arch: "mipsel")
        let r = try Self.run(p, [1, 2, 3, 4, 0x1000])
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 0x1002)
    }

    // f(a, b, c, p) { *p = a * b + c; return *p; }
    @Test func powerPCBigEndianMemory() throws {
        let p = try Self.program(Self.be32([0x7c6321d6, 0x7c632a14, 0x90660000, 0x80660000, 0x4e800020]), arch: "ppc")
        let r = try Self.run(p, [6, 7, 0x100, 0x20_0000]) { o in o.lenientMemory = true }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.name.lowercased() == "r3")
        #expect(r.returnValue?.uint64 == 0x12A)
        // Stored big-endian.
        #expect(r.memoryWrites.first { $0.address == 0x20_0000 }?.bytes == [0, 0, 0x01, 0x2A])
    }

    // f(a0..a7, s0) = a0 - a1 + s0, where s0 is the ninth argument (first stack slot, sp+0).
    @Test func riscv32NinthArgumentOnStack() throws {
        let p = try Self.program(EmulatorTests.words([0x40b50533, 0x00012283, 0x00550533, 0x00008067]), arch: "riscv32")
        let r = try Self.run(p, [50, 8, 0, 0, 0, 0, 0, 0, 1000])
        #expect(r.stop == .returned)
        #expect(r.returnValue?.name == "a0")
        #expect(r.returnValue?.uint64 == 1042)
    }

    // MSP430 (16-bit): f(a, b, c, d, e) = a + b - c + e; R12–R15 then the stack above the
    // pushed return address (SP+2); `ret` pops the 16-bit sentinel.
    @Test func msp430SixteenBit() throws {
        let p = try Self.program(Self.le16([0x5D0C, 0x8E0C, 0x511C, 0x0002, 0x4130]), arch: "msp430", base: 0x4400)
        let r = try Self.run(p, start: 0x4400, [100, 20, 5, 0, 7])
        #expect(r.stop == .returned)
        #expect(r.returnValue?.name == "R12")
        #expect(r.returnValue?.uint64 == 122)
        #expect(r.sentinel <= 0xFFFF)
    }

    // f(a, b) = a + b, cdecl: both on the stack above the return address.
    @Test func x86CdeclStackArguments() throws {
        let p = try Self.program([0x8B, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xC3], arch: "x86")
        let r = try Self.run(p, [3, 4])
        #expect(r.stop == .returned)
        #expect(r.returnValue?.name == "EAX")
        #expect(r.returnValue?.uint64 == 7)
    }

    @Test func x86_64Win64() throws {
        // lea rax, [rcx + rdx]; ret
        let p = try Self.program([0x48, 0x8D, 0x04, 0x11, 0xC3], arch: "x86_64")
        let r = try Self.run(p, [3, 4], convention: "win64")
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 7)
        #expect(r.callingConvention == "__fastcall")
        // System V (default) passes in rdi/rsi, so rcx/rdx stay zero.
        #expect(try Self.run(p, [3, 4]).returnValue?.uint64 == 0)
        #expect(try Self.run(p, [3, 4], convention: "MSABI").returnValue?.uint64 == 7)

        // mov rax, [rsp + 0x28]; ret: the fifth argument sits above the 32-byte shadow space.
        let p5 = try Self.program([0x48, 0x8B, 0x44, 0x24, 0x28, 0xC3], arch: "x86_64")
        #expect(try Self.run(p5, [1, 2, 3, 4, 99], convention: "win64").returnValue?.uint64 == 99)
    }

    @Test func unknownConventionIsAnError() throws {
        let p = try Self.program(Self.be32(Self.mipsWords), arch: "mips")
        #expect(throws: SeeError.self) { try Self.run(p, [1], convention: "nonsense") }
    }

    @Test func conventionsFromCompilerSpecs() throws {
        let mips = try CallingConventions.resolve(languageID: "MIPS:BE:32:default:default", name: nil)
        #expect(mips.inputRegisters.map(\.name) == ["a0", "a1", "a2", "a3"])
        #expect(mips.stackOffset == 16)
        #expect(mips.outputRegisters.first?.name == "v0")
        #expect(mips.returnAddress == .register("ra"))

        let x86 = try CallingConventions.resolve(languageID: "x86:LE:32:default:gcc", name: nil)
        #expect(x86.name == "__cdecl" && x86.inputRegisters.isEmpty && x86.stackOffset == 4 && x86.stackShift == 4)

        let a64 = try CallingConventions.resolve(languageID: "AARCH64:LE:64:AppleSilicon:default", name: nil)
        #expect(a64.inputRegisters.map(\.name) == (0..<8).map { "x\($0)" })

        let names = CallingConventions.available(languageID: "x86:LE:64:default:gcc").map { $0.qualifiedName(relativeTo: "gcc") }
        #expect(names.first == "__stdcall")
        #expect(names.contains("MSABI") && names.contains("windows:__fastcall"))

        let avr = try CallingConventions.resolve(languageID: "avr8:LE:16:default:gcc", name: nil)
        #expect(avr.inputRegisters.prefix(2).map(\.name) == ["R25", "R24"])
        #expect(avr.pointerSize == 2)
    }

    @Test func toolAcceptsCallingConvention() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-abi-\(UUID().uuidString).bin")
        try Data([0x48, 0x8D, 0x04, 0x11, 0xC3]).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        let open = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "x86_64", "base": "0x1000"])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let out = try await reg.call("emulate", arguments: ["binary_id": .string(id), "address": "0x1000", "arguments": [5, 6],
                                                            "calling_convention": "win64"])
        #expect(out.structured["return_value"]?["value"]?.stringValue == "0xb")
        #expect(out.structured["calling_convention"]?.stringValue == "__fastcall")
        let list = try await reg.call("list_calling_conventions", arguments: ["binary_id": .string(id)])
        #expect((list.structured["conventions"]?.arrayValue ?? []).contains { (c: JSONValue) in c["name"]?.stringValue == "MSABI" })
    }
}
