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

    // MARK: OS model

    /// Little-endian rel32 from the end of an instruction at `next` to `target`.
    static func rel(_ next: Int, _ target: Int) -> [UInt8] {
        let v = UInt32(truncatingIfNeeded: target - next)
        return (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32(8 * $0)) }
    }

    static func modelled(_ p: Program, _ names: [Int: String]) -> EmulatorOptions {
        for (off, n) in names { p.apply(.rename(base + Address(off), n)) }
        var o = EmulatorOptions()
        o.callPolicy = .skipAll
        o.modelLibrary = true
        return o
    }

    // 0x00 reads the second byte of the first line of /etc/flag (0xff when fopen fails);
    // 0x60 writes "data" to /tmp/out.
    static let files: [(Int, [UInt8])] = [
        (0x00, [0x53, 0x48, 0x8D, 0x3D] + rel(0x08, 0x200)),        // push rbx; lea rdi, path
        (0x08, [0x48, 0x8D, 0x35] + rel(0x0F, 0x210)),              // lea rsi, "r"
        (0x0F, [0xE8] + rel(0x14, 0x100)),                          // call fopen
        (0x14, [0x48, 0x85, 0xC0, 0x74, 0x27]),                     // test rax, rax; jz 0x40
        (0x19, [0x48, 0x89, 0xC3, 0x48, 0x83, 0xEC, 0x40]),         // mov rbx, rax; sub rsp, 0x40
        (0x20, [0x48, 0x89, 0xE7, 0xBE, 0x40, 0, 0, 0]),            // mov rdi, rsp; mov esi, 0x40
        (0x28, [0x48, 0x89, 0xDA, 0xE8] + rel(0x30, 0x110)),        // mov rdx, rbx; call fgets
        (0x30, [0x0F, 0xB6, 0x44, 0x24, 0x01]),                     // movzx eax, byte [rsp+1]
        (0x35, [0x48, 0x83, 0xC4, 0x40, 0x5B, 0xC3]),               // add rsp, 0x40; pop rbx; ret
        (0x40, [0xB8, 0xFF, 0, 0, 0, 0x5B, 0xC3]),                  // mov eax, 0xff; pop rbx; ret
        (0x60, [0x48, 0x8D, 0x3D] + rel(0x67, 0x220)),              // lea rdi, "/tmp/out"
        (0x67, [0x48, 0x8D, 0x35] + rel(0x6E, 0x230)),              // lea rsi, "w"
        (0x6E, [0xE8] + rel(0x73, 0x100)),                          // call fopen
        (0x73, [0x48, 0x89, 0xC6, 0x48, 0x8D, 0x3D] + rel(0x7D, 0x240)), // mov rsi, rax; lea rdi, "data"
        (0x7D, [0xE8] + rel(0x82, 0x120) + [0xC3]),                  // call fputs; ret
        (0x100, [0xC3]), (0x110, [0xC3]), (0x120, [0xC3]),
        (0x200, Array("/etc/flag".utf8) + [0]), (0x210, [0x72, 0]),
        (0x220, Array("/tmp/out".utf8) + [0]), (0x230, [0x77, 0]), (0x240, Array("data".utf8) + [0]),
    ]

    @Test func virtualFileSystem() throws {
        let p = try Self.program(Self.files)
        var o = Self.modelled(p, [0x100: "fopen", 0x110: "fgets", 0x120: "fputs"])
        // No file and no opt-in: fopen fails, and the host's own /etc is never read.
        #expect(try Emulator.run(program: p, start: Self.base, options: o).returnValue?.uint64 == 0xFF)
        o.files = ["/etc/flag": Array("hello\n".utf8)]
        #expect(try Emulator.run(program: p, start: Self.base, options: o).returnValue?.uint64 == UInt64(UInt8(ascii: "e")))
        // Host files only by opt-in mapping.
        let host = FileManager.default.temporaryDirectory.appendingPathComponent("see-vfs-\(UUID().uuidString)")
        try Data("xyz\n".utf8).write(to: host)
        o.files = [:]
        o.hostFiles = ["/etc/flag": host.path]
        #expect(try Emulator.run(program: p, start: Self.base, options: o).returnValue?.uint64 == UInt64(UInt8(ascii: "y")))
        // Written files come back in the result.
        let w = try Emulator.run(program: p, start: Self.base + 0x60, options: o)
        #expect(w.stop == .returned)
        #expect(w.files["/tmp/out"] == Array("data".utf8))
    }

    // pthread_create(&tid, 0, worker, 21); pthread_join(tid, &ret); return ret   (worker doubles)
    static let threads: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x83, 0xEC, 0x18, 0x48, 0x89, 0xE7, 0x31, 0xF6]),
        (0x09, [0x48, 0x8D, 0x15] + rel(0x10, 0x80)),
        (0x10, [0xB9, 0x15, 0, 0, 0, 0xE8] + rel(0x1A, 0x100)),
        (0x1A, [0x48, 0x8B, 0x3C, 0x24, 0x48, 0x8D, 0x74, 0x24, 0x08, 0xE8] + rel(0x28, 0x110)),
        (0x28, [0x48, 0x8B, 0x44, 0x24, 0x08, 0x48, 0x83, 0xC4, 0x18, 0xC3]),
        (0x80, [0x48, 0x8D, 0x04, 0x3F, 0xC3]),                     // lea rax, [rdi+rdi]; ret
        (0x100, [0xC3]), (0x110, [0xC3]),
    ]

    @Test func cooperativeThreads() throws {
        let p = try Self.program(Self.threads)
        let o = Self.modelled(p, [0x100: "pthread_create", 0x110: "pthread_join"])
        let r = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 42)
        #expect(r.threads.count == 1)
        #expect(r.threads.first?.state == .finished)
        #expect(r.threads.first?.result == 42)
    }

    @Test func threadPointer() throws {
        // mov rax, fs:[0]; mov rdx, fs:[0x28]; ret  — the TCB points at itself, the canary is set.
        let p = try Self.program([(0, [0x64, 0x48, 0x8B, 0x04, 0x25, 0, 0, 0, 0, 0x64, 0x48, 0x8B, 0x14, 0x25, 0x28, 0, 0, 0, 0xC3])])
        var o = EmulatorOptions()
        o.modelLibrary = true
        let r = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(r.stop == .returned)
        #expect((r.returnValue?.uint64 ?? 0) != 0)
        #expect((r.register("rdx")?.uint64 ?? 0) != 0)
    }

    // signal(10, h); raise(10); return [0x300]      h: [0x300] = edi
    static let raise: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x83, 0xEC, 0x08, 0xBF, 0x0A, 0, 0, 0, 0x48, 0x8D, 0x35] + rel(0x10, 0x80)),
        (0x10, [0xE8] + rel(0x15, 0x100)),
        (0x15, [0xBF, 0x0A, 0, 0, 0, 0xE8] + rel(0x1F, 0x110)),
        (0x1F, [0x8B, 0x05] + rel(0x25, 0x300)),
        (0x25, [0x48, 0x83, 0xC4, 0x08, 0xC3]),
        (0x80, [0x89, 0x3D] + rel(0x86, 0x300) + [0xC3]),
        (0x100, [0xC3]), (0x110, [0xC3]), (0x300, [0, 0, 0, 0]),
    ]

    // signal(11, h); mov eax, [0]; mov eax, 7; ret     h: ucontext RIP += 7 (skips the load)
    static let segv: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x83, 0xEC, 0x08, 0xBF, 0x0B, 0, 0, 0, 0x48, 0x8D, 0x35] + rel(0x10, 0x80)),
        (0x10, [0xE8] + rel(0x15, 0x100)),
        (0x15, [0x8B, 0x04, 0x25, 0, 0, 0, 0, 0xB8, 0x07, 0, 0, 0, 0x48, 0x83, 0xC4, 0x08, 0xC3]),
        (0x80, [0x48, 0x83, 0x82, 0xA8, 0, 0, 0, 0x07, 0xC3]),
        (0x100, [0xC3]),
    ]

    @Test func signals() throws {
        let p = try Self.program(Self.raise)
        let r = try Emulator.run(program: p, start: Self.base, options: Self.modelled(p, [0x100: "signal", 0x110: "raise"]))
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 10)
        #expect(r.exceptions.first?.signal == true)

        let q = try Self.program(Self.segv)
        let s = try Emulator.run(program: q, start: Self.base, options: Self.modelled(q, [0x100: "signal"]))
        #expect(s.stop == .returned, "\(s.stop)")
        #expect(s.returnValue?.uint64 == 7)
        #expect(s.exceptions.first?.code == 11)
        #expect(s.exceptions.first?.handledBy == "signal")
        // With no handler the fault stops the run as a signal.
        var o = EmulatorOptions()
        o.modelLibrary = true
        let u = try Emulator.run(program: q, start: Self.base + 0x15, options: o)
        #expect(u.stop.description.contains("11") || u.stop.description.contains("memory"), "\(u.stop)")
    }

    // MARK: Windows environment

    /// A PE with one RWX section at RVA 0x1000 holding `pieces` (offsets from 0x1000).
    static func pe(_ pieces: [(Int, [UInt8])], is64: Bool = true) throws -> Program {
        var text = PETests.Bytes(0x400)
        for (o, b) in pieces { text.raw(o, b) }
        let bytes = PETests.makePE(machine: is64 ? 0x8664 : 0x14c, is64: is64, base: is64 ? PETests.base64 : PETests.base32,
                                   characteristics: is64 ? 0x22 : 0x102, subsystem: 3, entry: 0x1000,
                                   sections: [.init(name: ".text", rva: 0x1000, vsize: 0x400, chars: 0xE000_0020, data: text)], dirs: [:])
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-emu-\(UUID().uuidString).exe")
        try Data(bytes).write(to: url)
        return Program(id: "pe", image: try Loader.load(url: url), url: url)
    }

    static let win64: [(Int, [UInt8])] = [
        // 0x000: walk TEB → PEB → Ldr → InMemoryOrderModuleList (exe, ntdll, kernel32) → DllBase
        (0x000, [0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0, 0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20,
                 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x40, 0x20, 0x0F, 0xB7, 0x10, 0xC3]),
        // 0x040: VirtualAlloc(0, 0x1000, 0x3000, 4) through LoadLibraryA + GetProcAddress
        (0x040, [0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x0D] + rel(0x4B, 0x200)),
        (0x04B, [0xE8] + rel(0x50, 0x100)),
        (0x050, [0x48, 0x89, 0xC1, 0x48, 0x8D, 0x15] + rel(0x5A, 0x210)),
        (0x05A, [0xE8] + rel(0x5F, 0x110)),
        (0x05F, [0x31, 0xC9, 0xBA, 0x00, 0x10, 0, 0, 0x41, 0xB8, 0x00, 0x30, 0, 0, 0x41, 0xB9, 0x04, 0, 0, 0,
                 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3]),
        // 0x0A0: AddVectoredExceptionHandler(1, h); *(int*)0 faults; h skips the 2-byte load
        (0x0A0, [0x48, 0x83, 0xEC, 0x28, 0xB9, 0x01, 0, 0, 0, 0x48, 0x8D, 0x15] + rel(0xB0, 0xE0)),
        (0x0B0, [0xE8] + rel(0xB5, 0x120)),
        (0x0B5, [0x31, 0xC0, 0x8B, 0x00, 0xB8, 0x2A, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3]),
        // 0x0E0: h: ContextRecord->Rip += 2; return EXCEPTION_CONTINUE_EXECUTION
        (0x0E0, [0x48, 0x8B, 0x41, 0x08, 0x48, 0x83, 0x80, 0xF8, 0, 0, 0, 0x02, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3]),
        (0x100, [0xC3]), (0x110, [0xC3]), (0x120, [0xC3]),
        (0x200, Array("KERNEL32.dll".utf8) + [0]), (0x210, Array("VirtualAlloc".utf8) + [0]),
    ]

    @Test func windowsLoaderAndVEH() throws {
        let p = try Self.pe(Self.win64)
        let b = PETests.base64 + 0x1000
        p.apply(.rename(b + 0x100, "LoadLibraryA"))
        p.apply(.rename(b + 0x110, "GetProcAddress"))
        p.apply(.rename(b + 0x120, "AddVectoredExceptionHandler"))
        var o = EmulatorOptions()
        o.callPolicy = .skipAll
        o.modelLibrary = true

        let walk = try Emulator.run(program: p, start: b, options: o)
        #expect(walk.stop == .returned, "\(walk.stop)")
        #expect((walk.returnValue?.uint64 ?? 0) != 0)
        #expect(walk.register("rdx")?.uint64 == 0x5A4D)            // "MZ" at kernel32's base

        let proc = try Emulator.run(program: p, start: b + 0x40, options: o)
        #expect(proc.stop == .returned, "\(proc.stop)")
        // The environment itself (PEB, TEB, DLL images) is mapped first; VirtualAlloc's block is the last one.
        #expect(proc.returnValue?.uint64 == proc.allocations.last?.address)
        #expect(proc.allocations.last?.size == 0x1000)
        #expect(proc.loadedModules.isEmpty)                         // kernel32 was already in the loader lists

        let veh = try Emulator.run(program: p, start: b + 0xA0, options: o)
        #expect(veh.stop == .returned, "\(veh.stop)")
        #expect(veh.returnValue?.uint64 == 42)
        #expect(veh.exceptions.first?.code == 0xC000_0005)
        #expect(veh.exceptions.first?.handledBy == "veh")
    }

    // x86: install an fs:[0] SEH frame, fault, the handler skips the 5-byte load.
    static func win32SEH() -> [(Int, [UInt8])] {
        let h = UInt32(PETests.base32 + 0x1040)
        return [
            (0x00, [0x68] + (0..<4).map { UInt8(truncatingIfNeeded: h >> UInt32(8 * $0)) }),
            (0x05, [0x64, 0xFF, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0]),
            (0x13, [0xA1, 0, 0, 0, 0, 0xB8, 0x2A, 0, 0, 0, 0x64, 0x8F, 0x05, 0, 0, 0, 0, 0x83, 0xC4, 0x04, 0xC3]),
            (0x40, [0x8B, 0x44, 0x24, 0x0C, 0x83, 0x80, 0xB8, 0, 0, 0, 0x05, 0x31, 0xC0, 0xC3]),
        ]
    }

    @Test func windowsX86SEHChain() throws {
        let p = try Self.pe(Self.win32SEH(), is64: false)
        var o = EmulatorOptions()
        o.modelLibrary = true
        let r = try Emulator.run(program: p, start: PETests.base32 + 0x1000, options: o)
        #expect(r.stop == .returned, "\(r.stop)")
        #expect(r.returnValue?.uint64 == 42)
        #expect(r.exceptions.first?.handledBy == "seh")
        // Without dispatch the fault stops the run.
        o.dispatchExceptions = false
        let raw = try Emulator.run(program: p, start: PETests.base32 + 0x1000, options: o)
        #expect(raw.stop != .returned)
    }

    // open("/f", 0); read(fd, rsp, 8); write(1, rsp, 1); return first byte   (Linux syscalls)
    static let syscallFiles: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x8D, 0x3D] + rel(0x07, 0x100)),
        (0x07, [0x31, 0xF6, 0xB8, 0x02, 0, 0, 0, 0x0F, 0x05]),                     // xor esi, esi; mov eax, 2; syscall
        (0x10, [0x48, 0x89, 0xC7, 0x48, 0x83, 0xEC, 0x10, 0x48, 0x89, 0xE6]),     // mov rdi, rax; sub rsp, 16; mov rsi, rsp
        (0x1A, [0xBA, 0x08, 0, 0, 0, 0x31, 0xC0, 0x0F, 0x05]),                     // mov edx, 8; xor eax, eax; syscall
        (0x23, [0xBF, 0x01, 0, 0, 0, 0xBA, 0x01, 0, 0, 0, 0xB8, 0x01, 0, 0, 0, 0x0F, 0x05]), // write(1, rsp, 1)
        (0x34, [0x0F, 0xB6, 0x04, 0x24, 0x48, 0x83, 0xC4, 0x10, 0xC3]),
        (0x100, Array("/f".utf8) + [0]),
    ]

    @Test func toolFilesAndStdin() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-emu-vfs-\(UUID().uuidString).bin")
        try Data(EmulatorUnpackTests.image(Self.syscallFiles)).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "x86_64", "base": "0x400000"])
        let id = ws.sessions()[0].id
        let out = try await reg.call("emulate", arguments: [
            "binary_id": .string(id), "address": "0x400000", "syscalls": "linux",
            "files": [["path": "/f", "text": "Quux"]],
        ])
        #expect(out.structured["stop_reason"]?["code"]?.stringValue == "returned")
        #expect(out.structured["return_value"]?["value"]?.stringValue == "0x51")
        #expect(out.structured["output"]?.stringValue == "Q")
        let missing = try await reg.call("emulate", arguments: ["binary_id": .string(id), "address": "0x400000", "syscalls": "linux"])
        #expect(missing.structured["output"]?.stringValue != "Q")
    }

    /// Writes into BSS (no file bytes) cannot be patched; emulate_dump gives them a block of their own.
    @Test func dumpWrittenBSSGetsABlock() async throws {
        var text = PETests.Bytes(0x200)
        text.raw(0, [0xC7, 0x05] + Self.rel(0x100A, 0x1800) + Array("BSSD".utf8) + [0xC3])   // mov dword [0x...1800], "BSSD"; ret
        let bytes = PETests.makePE(machine: 0x8664, is64: true, base: PETests.base64, characteristics: 0x22, subsystem: 3, entry: 0x1000,
                                   sections: [.init(name: ".text", rva: 0x1000, vsize: 0x2000, chars: 0xE000_0020, data: text)], dirs: [:])
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-bss-\(UUID().uuidString).exe")
        try Data(bytes).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path)])
        let s = ws.sessions()[0]
        let out = try await reg.call("emulate_dump", arguments: [
            "binary_id": .string(s.id), "address": .string((PETests.base64 + 0x1000).hex), "add_blocks": true, "reanalyze": false,
        ])
        #expect(out.structured["stop_reason"]?["code"]?.stringValue == "returned")
        #expect(out.structured["replaced_blocks"]?.arrayValue?.count == 1, "\(out.structured)")
        #expect(out.structured["not_patched"] == nil)
        let s2 = ws.sessions()[0]
        #expect(s2.image.bytes(at: PETests.base64 + 0x1800, count: 4).map(Array.init) == Array("BSSD".utf8))
        #expect(s2.image.bytes(at: PETests.base64 + 0x1000, count: 2).map(Array.init) == [0xC7, 0x05])   // code untouched
    }

    // main: g("hello"^5a, 5); decrypt(getkey(), 3)      g(buf, n): decrypt(buf, n)      getkey: return "abc"^5a
    // Site A (in g) gets its arguments only from g's caller; site B's pointer comes from a helper call.
    static let forwardedStrings: [(Int, [UInt8])] = [
        (0x00, [0x48, 0x8D, 0x3D] + rel(0x07, 0x200)),
        (0x07, [0xBE, 0x05, 0, 0, 0, 0xE8] + rel(0x11, 0x40)),
        (0x11, [0xE8] + rel(0x16, 0x60)),
        (0x16, [0x48, 0x89, 0xC7, 0xBE, 0x03, 0, 0, 0, 0xE8] + rel(0x23, 0x100)),
        (0x23, [0xC3]),
        (0x40, [0xE8] + rel(0x45, 0x100) + [0xC3]),
        (0x60, [0x48, 0x8D, 0x05] + rel(0x67, 0x210) + [0xC3]),
        (0x100, [0x31, 0xC0, 0x39, 0xF0, 0x7D, 0x08, 0x80, 0x34, 0x07, 0x5A, 0xFF, 0xC0, 0xEB, 0xF4, 0x48, 0x89, 0xF8, 0xC3]),
        (0x200, Array("hello".utf8).map { $0 ^ 0x5A } + [0]),
        (0x210, Array("abc".utf8).map { $0 ^ 0x5A } + [0]),
    ]

    @Test func decryptStringsThroughCallersAndHelpers() throws {
        let p = try Self.program(Self.forwardedStrings)
        p.apply(.defineFunction(Self.base))
        Analyzer(program: p).run()
        let rs = try EmulatorWorkflows.decryptStrings(program: p, decryptor: Self.base + 0x100, sites: [Self.base + 0x40, Self.base + 0x1E])
        #expect(rs.map(\.text) == ["hello", "abc"], "\(rs.map(\.error))")
        #expect(rs[0].arguments.prefix(2) == [Self.base + 0x200, 5])
        #expect(rs[1].arguments.first == Self.base + 0x210)
    }
}
