import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeEmulator
@testable import SeeTools

@Suite struct EmulatorTests {
    /// Load raw machine code at `base` as a program.
    static func program(_ bytes: [UInt8], arch: CPUArchitecture, base: Address = 0x1000) throws -> Program {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-emu-\(UUID().uuidString).bin")
        try Data(bytes).write(to: url)
        let img = try Loader.load(url: url, options: .init(architecture: arch, rawBase: base))
        return Program(id: "emu", image: img, url: url)
    }

    static func words(_ w: [UInt32]) -> [UInt8] { w.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32(8 * $0)) } } }

    // sum = 1 + … + x0; *x1 = sum; x0 = *x1 - 5
    static let arm64Loop = words([0xd2800002, 0xd2800023, 0xeb00007f, 0x54000088, 0x8b030042, 0x91000463,
                                  0x17fffffc, 0xf9000022, 0xf9400024, 0xd1001480, 0xd65f03c0])

    // _h(a, b) = sq(a) + sq(b) at 0x0, _sq at 0x24, _fl at 0x2c, _cp at 0x44
    static let arm64Misc = words([0xa9bf7bfd, 0x910003fd, 0x94000007, 0xaa0003e9, 0xaa0103e0, 0x94000004, 0x8b090000,
                                  0xa8c17bfd, 0xd65f03c0, 0x9b007c00, 0xd65f03c0, 0x9e620000, 0x1e6c1001, 0x1e610800,
                                  0x1e61c000, 0x9e780000, 0xd65f03c0, 0x3dc00000, 0x3d800020, 0x9bc47c62, 0x9ac60865,
                                  0xf9400107, 0xd65f03c0])

    @Test func arm64LoopWithMemory() throws {
        let p = try Self.program(Self.arm64Loop, arch: .arm64)
        var o = EmulatorOptions()
        o.readMemory = [(0x20_0000, 8)]
        let r = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in
            emu.writeMemory(0x20_0000, [UInt8](repeating: 0, count: 8))
            emu.arguments = [10, 0x20_0000]
        }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 50)
        #expect(r.register("x2")?.uint64 == 55)
        #expect(r.memoryWrites.count == 1)
        #expect(r.memoryWrites.first?.address == 0x20_0000)
        #expect(r.memoryWrites.first?.bytes == [55, 0, 0, 0, 0, 0, 0, 0])
        #expect(r.memoryReads.first?.bytes?.first == 55)
        #expect(r.steps == 2 + 10 * 5 + 2 + 4)
    }

    @Test func maxStepsAndStopAddress() throws {
        let p = try Self.program(Self.arm64Loop, arch: .arm64)
        var o = EmulatorOptions()
        o.maxSteps = 7
        let r = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in emu.arguments = [1000, 0x20_0000] }
        #expect(r.stop == .maxSteps)
        #expect(r.steps == 7)

        var o2 = EmulatorOptions()
        o2.stopAddresses = [0x101c]  // str x2, [x1]
        let r2 = try Emulator.run(program: p, start: 0x1000, options: o2) { emu throws(SeeError) in emu.arguments = [3, 0x20_0000] }
        #expect(r2.stop == .stopAddress(0x101c))
        #expect(r2.register("x2")?.uint64 == 6)
        #expect(r2.memoryWrites.isEmpty)
    }

    @Test func invalidMemoryStops() throws {
        let p = try Self.program(Self.arm64Loop, arch: .arm64)
        let r = try Emulator.run(program: p, start: 0x1000) { emu throws(SeeError) in emu.arguments = [2, 0x10] }
        guard case .invalidMemory(let a, let pc, let w) = r.stop else { Issue.record("expected invalid_memory, got \(r.stop)"); return }
        #expect(a == 0x10 && pc == 0x101c && w)

        var o = EmulatorOptions()
        o.lenientMemory = true
        let r2 = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in emu.arguments = [2, 0x10] }
        #expect(r2.stop == .returned)
        #expect(r2.returnValue?.uint64 == UInt64(bitPattern: -2))
    }

    @Test func callsStepIntoAndSkip() throws {
        let p = try Self.program(Self.arm64Misc, arch: .arm64)
        let r = try Emulator.run(program: p, start: 0x1000) { emu throws(SeeError) in emu.arguments = [3, 4] }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 25)
        #expect(r.calls.count == 2 && r.calls.allSatisfy { !$0.skipped && $0.target == 0x1024 })
        // The stack frame was pushed and popped.
        #expect(r.memoryWrites.allSatisfy { $0.region == .stack })

        // _h keeps sq(a) in x9 (caller-saved) across the second call, which only works while
        // skipped calls leave caller-saved registers alone.
        var o = EmulatorOptions()
        o.callPolicy = .skipAll
        o.defaultReturnValue = 7
        o.clobberCallerSaved = false
        let r2 = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in emu.arguments = [3, 4] }
        #expect(r2.returnValue?.uint64 == 14)
        #expect(r2.calls.allSatisfy { $0.skipped })
        o.clobberCallerSaved = true
        o.clobberValue = 1000
        let clobbered = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in emu.arguments = [3, 4] }
        #expect(clobbered.returnValue?.uint64 == 1007)   // x9 was clobbered by the second call
        #expect(clobbered.register("x1")?.uint64 == 1000)

        var o3 = EmulatorOptions()
        o3.clobberCallerSaved = false
        o3.callHooks = [0x1024: .skip(returnValue: 100)]
        let r3 = try Emulator.run(program: p, start: 0x1000, options: o3) { emu throws(SeeError) in emu.arguments = [3, 4] }
        #expect(r3.returnValue?.uint64 == 200)
    }

    @Test func floatingPoint() throws {
        let p = try Self.program(Self.arm64Misc, arch: .arm64)
        let r = try Emulator.run(program: p, start: 0x102c) { emu throws(SeeError) in emu.arguments = [50] }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 5)
    }

    @Test func vectorAndWideArithmetic() throws {
        let p = try Self.program(Self.arm64Misc, arch: .arm64)
        var o = EmulatorOptions()
        o.readRegisters = ["x2", "x5", "x7"]
        let src = (0..<16).map { UInt8($0 + 1) }
        let r = try Emulator.run(program: p, start: 0x1044, options: o) { emu throws(SeeError) in
            emu.writeMemory(0x30_0000, src)
            emu.writeMemory(0x30_0100, [UInt8](repeating: 0, count: 16))
            try emu.setRegister("x0", 0x30_0000)
            try emu.setRegister("x1", 0x30_0100)
            try emu.setRegister("x3", UInt64.max)
            try emu.setRegister("x4", 16)
            try emu.setRegister("x6", 3)
            try emu.setRegister("x8", 0x1000)  // read our own code
        }
        #expect(r.stop == .returned)
        #expect(r.memoryWrites.first { $0.address == 0x30_0100 }?.bytes == src)
        #expect(r.register("x2")?.uint64 == 15)                // umulh(2^64-1, 16)
        #expect(r.register("x5")?.uint64 == UInt64.max / 3)
        #expect(r.register("x7")?.uint64 == 0x910003fd_a9bf7bfd)

        var o2 = EmulatorOptions()
        o2.traceRange = 0..<10
        let r2 = try Emulator.run(program: p, start: 0x1000, options: o2) { emu throws(SeeError) in emu.arguments = [3, 4] }
        #expect(r2.trace.count == 10)
        #expect(r2.trace[0].text.hasPrefix("stp"))
        #expect(r2.trace.contains { $0.writes.contains { $0.register == "x0" && $0.value == "0x9" } })
    }

    @Test func x86_64Loop() throws {
        let code: [UInt8] = [0x31, 0xc0, 0xb9, 0x01, 0x00, 0x00, 0x00, 0x48, 0x39, 0xf9, 0x77, 0x08, 0x48, 0x01, 0xc8, 0x48,
                             0xff, 0xc1, 0xeb, 0xf3, 0x48, 0x89, 0x06, 0x48, 0x6b, 0xc0, 0x03, 0xc3]
        let p = try Self.program(code, arch: .x86_64, base: 0x40_0000)
        let r = try Emulator.run(program: p, start: 0x40_0000) { emu throws(SeeError) in
            emu.writeMemory(0x50_0000, [UInt8](repeating: 0, count: 8))
            emu.arguments = [100, 0x50_0000]
        }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 5050 * 3)
        #expect(r.memoryWrites.first { $0.region != .stack }?.bytes == [0xba, 0x13, 0, 0, 0, 0, 0, 0])
        #expect(r.changedRegisters.contains { $0.name.lowercased() == "rcx" && $0.after.uint64 == 101 })
    }

    @Test func x86_64CallStepAndSkip() throws {
        // push rbx; mov rbx, rdi; call l; add rax, rbx; pop rbx; ret; l: mov eax, 1000; ret
        let code: [UInt8] = [0x53, 0x48, 0x89, 0xfb, 0xe8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x01, 0xd8, 0x5b, 0xc3,
                             0xb8, 0xe8, 0x03, 0x00, 0x00, 0xc3]
        let p = try Self.program(code, arch: .x86_64, base: 0x40_0000)
        let r = try Emulator.run(program: p, start: 0x40_0000) { emu throws(SeeError) in emu.arguments = [5] }
        #expect(r.stop == .returned)
        #expect(r.returnValue?.uint64 == 1005)
        var o = EmulatorOptions()
        o.callPolicy = .skipAll
        o.defaultReturnValue = 7
        o.readRegisters = ["rsp"]
        let r2 = try Emulator.run(program: p, start: 0x40_0000, options: o) { emu throws(SeeError) in emu.arguments = [5] }
        #expect(r2.stop == .returned)
        #expect(r2.returnValue?.uint64 == 12)
        // Stack balanced: the sentinel was popped by ret.
        #expect(r2.register("rsp")?.uint64 == 0x7FF0_0000_0000)
    }

    @Test func registersByName() throws {
        let p = try Self.program(Self.arm64Loop, arch: .arm64)
        try p.engines.withEngine { e in
            #expect(e.registerVarnode(named: "x0") != nil)
            #expect(e.registerVarnode(named: "nonexistent_reg") == nil)
            #expect(e.stackPointerVarnode.flatMap { e.registerName($0) } == "sp")
            // AArch64's cspec has no <returnaddress>; the emulator falls back to x30.
            #expect(e.returnAddressVarnode == nil || e.returnAddressVarnode.flatMap { e.registerName($0) } == "x30")
            let emu = try Emulator(program: p, engine: e)
            try emu.setRegister("X5", 0x1234)
            #expect(try emu.register("w5").uint64 == 0x1234)
            #expect(throws: SeeError.self) { try emu.setRegister("bogus", 1) }
        }
    }

    @Test func leafFunctionInBinLs() throws {
        let url = URL(fileURLWithPath: "/bin/ls")
        let img = try Loader.load(url: url, options: .init(architecture: .arm64e))
        let p = Program(id: "ls", image: img, url: url)
        Analyzer(program: p).run()
        let leaves = p.functions().filter { f in
            f.kind == .normal && !f.hasIndirectJumps && (3...80).contains(f.instructionCount)
                && f.callees.allSatisfy { p.function(at: $0)?.kind == .importStub }
        }
        print("emulator: /bin/ls functions \(p.functionCount), leaf candidates \(leaves.count)")
        try #require(!leaves.isEmpty)
        var o = EmulatorOptions()
        o.lenientMemory = true
        o.maxSteps = 10_000
        var returned = 0
        for f in leaves.prefix(20) {
            let r = try Emulator.run(program: p, start: f.address, options: o) { emu throws(SeeError) in emu.arguments = [1, 2, 3, 4] }
            if r.stop == .returned || r.stop.code == "noreturn_call" { returned += 1 } else { print("emulator: \(f.address.hex) \(r.stop)") }
        }
        #expect(returned >= 10)
    }

    @Test func importCallsAreSkippedInBinLs() throws {
        let url = URL(fileURLWithPath: "/bin/ls")
        let img = try Loader.load(url: url, options: .init(architecture: .arm64e))
        let p = Program(id: "ls", image: img, url: url)
        Analyzer(program: p).run()
        // Calling an import stub directly as the start: skip on first call is not applicable,
        // so start at a function that calls an import and stop after the first call event.
        guard let caller = p.functions().first(where: { f in f.kind == .normal && f.callees.contains { p.function(at: $0)?.kind == .importStub } }) else { return }
        var o = EmulatorOptions()
        o.lenientMemory = true
        o.maxSteps = 2000
        o.defaultReturnValue = 0
        let r = try Emulator.run(program: p, start: caller.address, options: o)
        #expect(r.steps > 0)
        if let c = r.calls.first(where: { $0.name != nil && p.function(at: $0.target)?.kind == .importStub }) { #expect(c.skipped) }
    }

    @Test func toolEmulate() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-emu-tool-\(UUID().uuidString).bin")
        try Data(Self.arm64Loop).write(to: url)
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        _ = try await reg.call("open_binary", arguments: ["path": .string(url.path), "arch": "arm64", "base": "0x1000"])
        let id = ws.sessions()[0].id
        let out = try await reg.call("emulate", arguments: [
            "binary_id": .string(id), "address": "0x1000", "arguments": ["4", "0x200000"],
            "memory": [["address": "0x200000", "hex": "0000000000000000"]],
            "include_trace": true, "limit": 5
        ])
        #expect(out.structured["stop_reason"]?["code"]?.stringValue == "returned")
        #expect(out.structured["return_value"]?["value"]?.stringValue == "0x5")
        #expect(out.structured["trace"]?["entries"]?.arrayValue?.count == 5)
        #expect(out.nextCursor == "5")
        let page2 = try await reg.call("emulate", arguments: [
            "binary_id": .string(id), "address": "0x1000", "arguments": ["4", "0x200000"],
            "memory": [["address": "0x200000", "hex": "0000000000000000"]],
            "include_trace": true, "limit": 5, "cursor": "5"
        ])
        #expect(page2.structured["trace"]?["entries"]?.arrayValue?.first?["step"]?.intValue == 5)
        await #expect(throws: SeeError.self) {
            _ = try await reg.call("emulate", arguments: ["binary_id": .string(id), "address": "0x1000", "registers": ["nope": "1"]])
        }
    }

    @Test func throughput() throws {
        let p = try Self.program(Self.arm64Loop, arch: .arm64)
        var o = EmulatorOptions()
        o.maxSteps = 2_000_000
        let r = try Emulator.run(program: p, start: 0x1000, options: o) { emu throws(SeeError) in
            emu.writeMemory(0x20_0000, [UInt8](repeating: 0, count: 8))
            emu.arguments = [1_000_000_000, 0x20_0000]
        }
        #expect(r.stop == .maxSteps)
        let rate = Double(r.pcodeOps) / max(r.elapsed, 1e-9)
        print("emulator: \(r.steps) insns, \(r.pcodeOps) p-code ops in \(String(format: "%.3f", r.elapsed))s = \(Int(rate)) ops/s")
        #expect(rate > 100_000)
    }
}
