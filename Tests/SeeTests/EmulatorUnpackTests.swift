import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeTools

/// Self-modifying code, the OS model, float formats and the unpacking / string-decryption
/// workflows, on small hand-assembled x86-64 samples loaded raw at 0x400000.
@Suite struct EmulatorUnpackTests {
    static let base: Address = 0x40_0000

    /// A 0x400-byte image (int3 filled) with `pieces` placed at their offsets.
    static func image(_ pieces: [(Int, [UInt8])]) -> [UInt8] {
        var b = [UInt8](repeating: 0xCC, count: 0x400)
        for (off, bytes) in pieces { b.replaceSubrange(off..<(off + bytes.count), with: bytes) }
        return b
    }

    static func program(_ bytes: [UInt8]) throws -> Program {
        try EmulatorTests.program(bytes, arch: .x86_64, base: base)
    }

    // Executes the routine at +0x20 (mov eax,1; ret), patches its immediate to 42, calls it again.
    static let selfModifying = image([
        (0x00, [0xE8, 0x1B, 0x00, 0x00, 0x00]),                 // call 0x400020
        (0x05, [0x89, 0xC3]),                                   // mov ebx, eax
        (0x07, [0xC6, 0x05, 0x13, 0x00, 0x00, 0x00, 0x2A]),     // mov byte [rip+0x13], 42  (→ 0x400021)
        (0x0E, [0xE8, 0x0D, 0x00, 0x00, 0x00]),                 // call 0x400020
        (0x13, [0x01, 0xD8]),                                   // add eax, ebx
        (0x15, [0xC3]),
        (0x20, [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]),           // mov eax, 1; ret
    ])

    @Test func selfModifyingCodeIsDecodedFresh() throws {
        let p = try Self.program(Self.selfModifying)
        let r = try Emulator.run(program: p, start: Self.base)
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 43)
        #expect(r.invalidatedInstructions >= 1)

        var o = EmulatorOptions()
        o.decodeFromMemory = false
        let old = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(old.returnValue?.uint64 == 2)
    }

    // mmap(0, 0x1000, 7, 0x22, -1, 0); copy 6 XOR-0x5A bytes from +0x100 into it; jmp there.
    // The payload is `mov eax, 42; ret`.
    static let unpacker = image([
        (0x00, [0x31, 0xFF]),                                   // xor edi, edi
        (0x02, [0xBE, 0x00, 0x10, 0x00, 0x00]),                 // mov esi, 0x1000
        (0x07, [0xBA, 0x07, 0x00, 0x00, 0x00]),                 // mov edx, 7
        (0x0C, [0x41, 0xBA, 0x22, 0x00, 0x00, 0x00]),           // mov r10d, 0x22
        (0x12, [0x49, 0x83, 0xC8, 0xFF]),                       // or r8, -1
        (0x16, [0x45, 0x31, 0xC9]),                             // xor r9d, r9d
        (0x19, [0xB8, 0x09, 0x00, 0x00, 0x00]),                 // mov eax, 9 (mmap)
        (0x1E, [0x0F, 0x05]),                                   // syscall
        (0x20, [0x48, 0x89, 0xC7]),                             // mov rdi, rax
        (0x23, [0x48, 0x89, 0xC3]),                             // mov rbx, rax
        (0x26, [0x48, 0x8D, 0x35, 0xD3, 0x00, 0x00, 0x00]),     // lea rsi, [0x400100]
        (0x2D, [0xB9, 0x06, 0x00, 0x00, 0x00]),                 // mov ecx, 6
        (0x32, [0x8A, 0x06, 0x34, 0x5A, 0x88, 0x07]),           // mov al,[rsi]; xor al,0x5a; mov [rdi],al
        (0x38, [0x48, 0xFF, 0xC6, 0x48, 0xFF, 0xC7]),           // inc rsi; inc rdi
        (0x3E, [0xFF, 0xC9, 0x75, 0xF0]),                       // dec ecx; jnz 0x400032
        (0x42, [0xFF, 0xE3]),                                   // jmp rbx
        (0x100, [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3].map { $0 ^ 0x5A }),
    ])

    @Test func unpackerRunsAndDumps() throws {
        let p = try Self.program(Self.unpacker)
        var o = EmulatorOptions()
        o.syscalls = .linux
        let r = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 42)
        #expect(r.syscalls["mmap"] == 1)
        #expect(r.allocations.first?.kind == .mmap)

        o.stopOnWrittenCode = true
        let d = try EmulatorWorkflows.dump(program: p, start: Self.base, options: o)
        guard case .executedWrittenMemory(let oep) = d.run.stop else { Issue.record("expected executed_written_memory, got \(d.run.stop)"); return }
        #expect(d.oep == oep)
        let region = try #require(d.regions.first { $0.containsFinalPC })
        #expect(region.kind == .heap)
        #expect(region.address == oep)                       // page-aligned mmap block
        #expect(Array(region.bytes.prefix(6)) == [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
        #expect(region.writtenBytes == 6)
        #expect(region.bytes.count == 0x1000)
    }

    @Test func toolDumpWritesFilesAndBlocks() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-unpack-\(UUID().uuidString).bin")
        try Data(Self.unpacker).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "x86_64", "base": "0x400000"])
        let id = ws.sessions()[0].id
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-dump-\(UUID().uuidString)")
        let out = try await reg.call("emulate_dump", arguments: [
            "binary_id": .string(id), "address": "0x400000", "syscalls": "linux",
            "output_dir": .string(dir.path), "add_blocks": true, "reanalyze": false,
        ])
        #expect(out.structured["stop_reason"]?["code"]?.stringValue == "executed_written_memory")
        let oep = try #require(out.structured["oep"]?.stringValue)
        #expect(out.structured["added_blocks"]?.arrayValue?.count == 1)
        let manifest = try Data(contentsOf: dir.appendingPathComponent("manifest.json"))
        #expect(String(decoding: manifest, as: UTF8.self).contains(oep))
        let s = ws.sessions()[0]
        let a = try #require(AddressParser.parse(oep))
        #expect(s.image.bytes(at: a, count: 6).map(Array.init) == [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3])
    }

    // decrypt(rdi = buf, esi = len): XOR 0x5A in place, returns buf. Two call sites.
    static let xorStrings = image([
        (0x00, [0x48, 0x8D, 0x3D, 0xF9, 0x01, 0x00, 0x00]),     // lea rdi, [0x400200]
        (0x07, [0xBE, 0x05, 0x00, 0x00, 0x00]),                 // mov esi, 5
        (0x0C, [0xE8, 0xEF, 0x00, 0x00, 0x00]),                 // call 0x400100
        (0x11, [0x48, 0x8D, 0x3D, 0xF8, 0x01, 0x00, 0x00]),     // lea rdi, [0x400210]
        (0x18, [0xBE, 0x03, 0x00, 0x00, 0x00]),                 // mov esi, 3
        (0x1D, [0xE8, 0xDE, 0x00, 0x00, 0x00]),                 // call 0x400100
        (0x22, [0xC3]),
        (0x100, [0x31, 0xC0,                                    // xor eax, eax
                 0x39, 0xF0,                                    // cmp eax, esi
                 0x7D, 0x08,                                    // jge done
                 0x80, 0x34, 0x07, 0x5A,                        // xor byte [rdi+rax], 0x5a
                 0xFF, 0xC0,                                    // inc eax
                 0xEB, 0xF4,                                    // jmp cmp
                 0x48, 0x89, 0xF8,                              // done: mov rax, rdi
                 0xC3]),
        (0x200, Array("hello".utf8).map { $0 ^ 0x5A } + [0]),
        (0x210, Array("abc".utf8).map { $0 ^ 0x5A } + [0]),
    ])

    @Test func decryptStringsAtCallSites() throws {
        let p = try Self.program(Self.xorStrings)
        p.apply(.defineFunction(Self.base))
        Analyzer(program: p).run()
        let rs = try EmulatorWorkflows.decryptStrings(program: p, decryptor: Self.base + 0x100,
                                                     sites: [Self.base + 0x0C, Self.base + 0x1D])
        #expect(rs.map(\.text) == ["hello", "abc"])
        #expect(rs.filter { !$0.inImage || $0.pointer == nil }.isEmpty)
        #expect(rs[0].arguments.prefix(2) == [Self.base + 0x200, 5])
    }

    @Test func toolDecryptStringsCommentsAndDefines() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-xor-\(UUID().uuidString).bin")
        try Data(Self.xorStrings).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "x86_64", "base": "0x400000"])
        let id = ws.sessions()[0].id
        _ = try await reg.call("define_function", arguments: ["binary_id": .string(id), "address": "0x400000"])
        _ = try await reg.call("define_function", arguments: ["binary_id": .string(id), "address": "0x400100"])
        let out = try await reg.call("emulate_decrypt_strings", arguments: [
            "binary_id": .string(id), "decryptor": "0x400100", "annotate": "both",
            "call_sites": ["0x40000c", "0x40001d"],
        ])
        #expect(out.structured["decrypted"]?.intValue == 2)
        #expect(out.structured["comments_written"]?.intValue == 2)
        #expect(out.structured["strings_defined"]?.intValue == 2)
        let s = ws.sessions()[0]
        #expect(s.program.comment(at: Self.base + 0x0C)?.contains("hello") == true)
        #expect(s.image.bytes(at: Self.base + 0x200, count: 5).map(Array.init) == Array("hello".utf8))
    }

    // malloc(16) → strcpy(buf, "secret") → strlen(buf), with the three callees named and skipped.
    static let libcCalls = image([
        (0x00, [0xBF, 0x10, 0x00, 0x00, 0x00]),                 // mov edi, 16
        (0x05, [0xE8, 0xF6, 0x00, 0x00, 0x00]),                 // call malloc (0x400100)
        (0x0A, [0x48, 0x89, 0xC3]),                             // mov rbx, rax
        (0x0D, [0x48, 0x89, 0xC7]),                             // mov rdi, rax
        (0x10, [0x48, 0x8D, 0x35, 0xE9, 0x01, 0x00, 0x00]),     // lea rsi, [0x400200]
        (0x17, [0xE8, 0xF4, 0x00, 0x00, 0x00]),                 // call strcpy (0x400110)
        (0x1C, [0x48, 0x89, 0xDF]),                             // mov rdi, rbx
        (0x1F, [0xE8, 0xFC, 0x00, 0x00, 0x00]),                 // call strlen (0x400120)
        (0x24, [0xC3]),
        (0x100, [0xC3]), (0x110, [0xC3]), (0x120, [0xC3]),
        (0x200, Array("secret".utf8) + [0]),
    ])

    @Test func libraryModelAndClobbering() throws {
        let p = try Self.program(Self.libcCalls)
        p.apply(.rename(Self.base + 0x100, "malloc"))
        p.apply(.rename(Self.base + 0x110, "strcpy"))
        p.apply(.rename(Self.base + 0x120, "_strlen"))
        var o = EmulatorOptions()
        o.callPolicy = .skipAll
        o.modelLibrary = true
        o.clobberValue = 0xDEAD
        let r = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 6)
        #expect(r.calls.filter { !$0.modeled }.isEmpty)
        #expect(r.allocations.count == 1)
        let buf = try #require(r.register("rbx")?.uint64)
        #expect(r.allocations.first?.address == buf)
        #expect(r.memoryWrites.contains { $0.region == .heap && $0.bytes == Array("secret".utf8) + [0] })
        #expect(r.register("rdi")?.uint64 == 0xDEAD)            // clobbered by the skipped strlen

        // Without the model: plain skips return 0, and caller-saved registers are still clobbered.
        o.modelLibrary = false
        let plain = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(plain.returnValue?.uint64 == 0)
        #expect(plain.register("rsi")?.uint64 == 0xDEAD)
        o.clobberCallerSaved = false
        let kept = try Emulator.run(program: p, start: Self.base, options: o)
        #expect(kept.register("rsi")?.uint64 == Self.base + 0x200)
    }

    // write(1, "hi\n", 3); exit(7)
    static let writeExit = image([
        (0x00, [0xB8, 0x01, 0x00, 0x00, 0x00]),                 // mov eax, 1
        (0x05, [0xBF, 0x01, 0x00, 0x00, 0x00]),                 // mov edi, 1
        (0x0A, [0x48, 0x8D, 0x35, 0xEF, 0x00, 0x00, 0x00]),     // lea rsi, [0x400100]
        (0x11, [0xBA, 0x03, 0x00, 0x00, 0x00]),                 // mov edx, 3
        (0x16, [0x0F, 0x05]),                                   // syscall
        (0x18, [0xB8, 0x3C, 0x00, 0x00, 0x00]),                 // mov eax, 60
        (0x1D, [0xBF, 0x07, 0x00, 0x00, 0x00]),                 // mov edi, 7
        (0x22, [0x0F, 0x05]),                                   // syscall
        (0x24, [0xC3]),
        (0x100, Array("hi\n".utf8)),
    ])

    @Test func linuxSyscalls() throws {
        let p = try Self.program(Self.writeExit)
        var o = EmulatorOptions()
        o.syscalls = .linux
        let r = try Emulator.run(program: p, start: Self.base, options: o)
        guard case .exited(let code, _) = r.stop else { Issue.record("expected exited, got \(r.stop)"); return }
        #expect(code == 7)
        #expect(r.output == Array("hi\n".utf8))
        #expect(r.syscalls["write"] == 1)

        // Without a syscall layer the syscall is a skipped CALLOTHER and execution returns.
        let none = try Emulator.run(program: p, start: Self.base)
        #expect(none.stop == .returned)
    }

    @Test func floatFormats() {
        #expect(FloatFormats.doubleToHalf(1.5) == 0x3E00)
        #expect(FloatFormats.doubleToHalf(-2) == 0xC000)
        #expect(FloatFormats.halfToDouble(0x3C00) == 1)
        #expect(FloatFormats.halfToDouble(0x0001) == 0x1p-24)
        #expect(FloatFormats.halfToDouble(FloatFormats.doubleToHalf(65504)) == 65504)
        #expect(FloatFormats.halfToDouble(0x7C00) == .infinity)
        #expect(FloatFormats.doubleToX87(1) == (UInt128(0x3FFF) << 64) | 0x8000_0000_0000_0000)
        #expect(FloatFormats.x87ToDouble(FloatFormats.doubleToX87(.pi)) == .pi)
        #expect(FloatFormats.x87ToDouble(FloatFormats.doubleToX87(-1e-300)) == -1e-300)
        #expect(FloatFormats.x87ToDouble(FloatFormats.int128ToX87(-12345)) == -12345)
        #expect(FloatFormats.int128ToX87(1) == FloatFormats.doubleToX87(1))
    }

    // fld1; fadd st0, st0; fld st0; faddp; fistp dword [rdi]; ret → *rdi = 4
    @Test func x87Arithmetic() throws {
        let p = try Self.program(Self.image([(0, [0xD9, 0xE8, 0xD8, 0xC0, 0xD9, 0xC0, 0xDE, 0xC1, 0xDB, 0x1F, 0xC3])]))
        var o = EmulatorOptions()
        o.readMemory = [(0x20_0000, 4)]
        o.callOther = .skip
        let r = try Emulator.run(program: p, start: Self.base, options: o) { emu throws(SeeError) in
            emu.writeMemory(0x20_0000, [0, 0, 0, 0])
            emu.arguments = [0x20_0000]
        }
        #expect(r.stop == .returned)
        #expect(r.memoryReads.first?.bytes == [4, 0, 0, 0])
    }
}
