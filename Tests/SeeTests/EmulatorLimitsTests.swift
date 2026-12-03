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

    // MARK: Extended precision

    static func u128(_ hex: String) -> UInt128 { UInt128(hex, radix: 16)! }

    @Test func softFloatExtendedAndQuad() {
        let one = SoftFloat(Int128(1)), three = SoftFloat(Int128(3)), ten = SoftFloat(Int128(10)), two = SoftFloat(Int128(2))
        // Expected patterns: exact values rounded to nearest-even (computed with rationals).
        #expect((one / three).bits(.x87) == Self.u128("3ffdaaaaaaaaaaaaaaab"))
        #expect((one / ten).bits(.x87) == Self.u128("3ffbcccccccccccccccd"))
        #expect(two.squareRoot().bits(.x87) == Self.u128("3fffb504f333f9de6484"))
        #expect((SoftFloat(Int128(355)) / SoftFloat(Int128(113))).bits(.x87) == Self.u128("4000c90fdbc090fdbc09"))
        #expect((one / three).bits(.quad) == Self.u128("3ffd5555555555555555555555555555"))
        #expect((one / ten).bits(.quad) == Self.u128("3ffb999999999999999999999999999a"))
        #expect(two.squareRoot().bits(.quad) == Self.u128("3fff6a09e667f3bcc908b2fb1366ea95"))
        // 64 significant bits survive: (2^62 + 1) + 1 is exact in x87, not in a double.
        let big = SoftFloat(Int128(1) << 62 + 1) + one
        #expect(SoftFloat(bits: big.bits(.x87), format: .x87).truncatedInteger(bits: 64) == Int128(1) << 62 + 2)
        // Round trip, specials, comparisons, rounding.
        let third = SoftFloat(bits: (one / three).bits(.x87), format: .x87)
        #expect((third * three).bits(.x87) == one.bits(.x87))
        #expect(SoftFloat.compare(third, one) == -1)
        #expect(SoftFloat.compare(.nan, one) == nil)
        #expect((one / SoftFloat.zero(false)).kind == .infinity)
        #expect(SoftFloat(Int128(-1)).squareRoot().isNaN)
        #expect(SoftFloat(-2.5).rounded(.nearestAway).double == -3)
        #expect(SoftFloat(-2.5).rounded(.down).double == -3)
        #expect(SoftFloat(2.5).rounded(.towardZero).double == 2)
        #expect(SoftFloat(1e300).truncatedInteger(bits: 32) == Int128(Int32.max))
    }

    /// The soft float agrees with the host's correctly rounded double, float and half arithmetic.
    @Test func softFloatMatchesHardware() {
        var rng = SystemRandomNumberGenerator()
        func randomDouble() -> Double {
            let e = Int.random(in: -1060...1060, using: &rng)
            return Double(sign: Bool.random(using: &rng) ? .minus : .plus, exponent: e, significand: Double.random(in: 1..<2, using: &rng))
        }
        for _ in 0..<3000 {
            let a = randomDouble(), b = randomDouble()
            let x = SoftFloat(a), y = SoftFloat(b)
            #expect((x + y).double.bitPattern == (a + b).bitPattern, "\(a) + \(b)")
            #expect((x - y).double.bitPattern == (a - b).bitPattern, "\(a) - \(b)")
            #expect((x * y).double.bitPattern == (a * b).bitPattern, "\(a) * \(b)")
            #expect((x / y).double.bitPattern == (a / b).bitPattern, "\(a) / \(b)")
            #expect(x.magnitude.squareRoot().double.bitPattern == abs(a).squareRoot().bitPattern, "sqrt \(a)")
            let fa = Float(bitPattern: UInt32.random(in: 0...0x7f7f_ffff, using: &rng)), fb = Float(bitPattern: UInt32.random(in: 0...0xff7f_ffff, using: &rng))
            let sa = SoftFloat(bits: UInt128(fa.bitPattern), format: .single), sb = SoftFloat(bits: UInt128(fb.bitPattern), format: .single)
            #expect((sa * sb).bits(.single) == UInt128((fa * fb).bitPattern) || (fa * fb).isNaN, "\(fa) * \(fb)")
            #expect((sa + sb).bits(.single) == UInt128((fa + fb).bitPattern) || (fa + fb).isNaN, "\(fa) + \(fb)")
            #if arch(arm64)
            let ha = Float16(bitPattern: UInt16.random(in: 0...0x7bff, using: &rng)), hb = Float16(bitPattern: UInt16.random(in: 0...0xfbff, using: &rng))
            let qa = SoftFloat(bits: UInt128(ha.bitPattern), format: .half), qb = SoftFloat(bits: UInt128(hb.bitPattern), format: .half)
            #expect((qa / qb).bits(.half) == UInt128((ha / hb).bitPattern) || (ha / hb).isNaN, "\(ha) / \(hb)")
            #endif
        }
    }

    // fld1; fild dword [rdi]; fdivp st(1), st; fstp tbyte [rsi]; ret  →  1/3 as x87 extended
    @Test func x87DivisionKeeps64Bits() throws {
        let p = try Self.program([(0, [0xD9, 0xE8, 0xDB, 0x07, 0xDE, 0xF9, 0xDB, 0x3E, 0xC3])])
        var o = EmulatorOptions()
        o.readMemory = [(0x20_0010, 10)]
        let r = try Emulator.run(program: p, start: Self.base, options: o) { emu throws(SeeError) in
            emu.writeMemory(0x20_0000, [3, 0, 0, 0] + [UInt8](repeating: 0, count: 28))
            emu.arguments = [0x20_0000, 0x20_0010]
        }
        #expect(r.stop == .returned)
        #expect(r.memoryReads.first?.bytes == [0xab, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xfd, 0x3f])

        // fild qword [rdi] (2^62 + 1); fld1; faddp; fistp qword [rsi]; ret
        let q = try Self.program([(0, [0x48, 0xDF, 0x2F, 0xD9, 0xE8, 0xDE, 0xC1, 0x48, 0xDF, 0x3E, 0xC3])])
        var o2 = EmulatorOptions()
        o2.readMemory = [(0x20_0010, 8)]
        let v: UInt64 = (1 << 62) + 1
        let r2 = try Emulator.run(program: q, start: Self.base, options: o2) { emu throws(SeeError) in
            emu.writeMemory(0x20_0000, (0..<8).map { UInt8(truncatingIfNeeded: v >> UInt64(8 * $0)) } + [UInt8](repeating: 0, count: 24))
            emu.arguments = [0x20_0000, 0x20_0010]
        }
        #expect(r2.stop == .returned)
        let out = r2.memoryReads.first?.bytes ?? []
        #expect(out.enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << UInt64(8 * $1.offset) } == v + 1)
    }
}
