import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeTools

/// Self-overwriting instructions, sub-register diffs, word-addressed spaces, extended floats
/// and the grown OS model, on small hand-assembled samples.
@Suite struct EmulatorLimitsTests {
    static let base: Address = 0x40_0000

    static func program(_ pieces: [(Int, [UInt8])], arch: CPUArchitecture = .x86_64) throws -> Program {
        try EmulatorTests.program(EmulatorUnpackTests.image(pieces), arch: arch, base: base)
    }

    // rep stosb overwrites itself and the six bytes after it with nops; eax = ecx afterwards.
    static let repOverwrite: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x8D, 0x3D, 0x07, 0x00, 0x00, 0x00]),     // lea rdi, [0x40000e]
        (0x07, [0xB0, 0x90]),                                   // mov al, 0x90
        (0x09, [0xB9, 0x08, 0x00, 0x00, 0x00]),                 // mov ecx, 8
        (0x0E, [0xF3, 0xAA]),                                   // rep stosb
        (0x16, [0x89, 0xC8, 0xC3]),                             // mov eax, ecx; ret
    ]

    @Test func repThatOverwritesItselfRunsToCompletion() throws {
        let p = try Self.program(Self.repOverwrite)
        let r = try Emulator.run(program: p, start: Self.base)
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 0)
        #expect(r.selfOverwrites == 1)
        #expect(r.memoryWrites.first?.bytes == [UInt8](repeating: 0x90, count: 8))
    }

    // AVR program memory is word-addressed: rcall pushes and ret pops word addresses, ijmp
    // jumps to the word address in Z. The stack lives in the separate data memory.
    static let avr: [UInt8] = [
        0x85, 0xE0,     // 0: ldi r24, 5
        0x01, 0xD0,     // 2: rcall 6
        0x08, 0x95,     // 4: ret
        0x97, 0xE0,     // 6: ldi r25, 7
        0x08, 0x95,     // 8: ret
        0xE3, 0xE0,     // a: ldi r30, 3   (Z = word 3 = byte 6)
        0xF0, 0xE0,     // c: ldi r31, 0
        0x09, 0x94,     // e: ijmp
    ]

    @Test func wordAddressedCodeSpace() throws {
        let p = try EmulatorTests.program(Self.avr, arch: try #require(CPUArchitecture(rawValue: "avr8")), base: 0)
        var o = EmulatorOptions()
        o.readMemory = [(0x80_0018, 2)]   // R24, R25 are mapped at data addresses 24, 25
        let r = try Emulator.run(program: p, start: 0, options: o)
        #expect(r.stop == .returned)
        #expect(r.memoryReads.first?.bytes == [5, 7])
        #expect(r.calls.first?.target == 6)
        // Registers and pushes went to data memory (0x800000 + address), not over the flash image.
        #expect(r.memoryWrites.allSatisfy { $0.address >= 0x80_0000 })

        let j = try Emulator.run(program: p, start: 0xA, options: o)
        #expect(j.stop == .returned)
        #expect(j.memoryReads.first?.bytes?.last == 7)
    }

    @Test func subRegistersInDiff() throws {
        let p = try Self.program([(0, [0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3])])   // mov eax, 5; ret
        let top = try Emulator.run(program: p, start: Self.base)
        #expect(top.changedRegisters.contains { $0.name == "RAX" })
        #expect(!top.changedRegisters.contains { $0.name == "EAX" })
        var o = EmulatorOptions()
        o.includeSubRegisters = true
        let all = try Emulator.run(program: p, start: Self.base, options: o)
        let names = Set(all.changedRegisters.map(\.name))
        #expect(names.isSuperset(of: ["RAX", "EAX", "AX", "AL"]))
        #expect(!names.contains("AH"))   // unchanged sub-registers are left out
        #expect(all.changedRegisters.first { $0.name == "AL" }?.after.uint64 == 5)
    }
}
