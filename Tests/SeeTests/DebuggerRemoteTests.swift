import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDebugger
@testable import SeeTools

/// Core files and remote targets. Parsing tests always run. LLDB tests are cancelled (skipped)
/// when LLDB, debugging rights or local sockets are unavailable.
@Suite(.serialized) struct DebuggerRemoteTests {

    // MARK: Synthetic ELF core

    /// A minimal x86_64 Linux ELF core: one NT_PRSTATUS (SIGSEGV, pid 1234, rip 0x401000,
    /// rax 0x2a) and two PT_LOAD regions (code at 0x401000, stack at 0x7ffd0000).
    static func syntheticELFCore() -> [UInt8] {
        var out: [UInt8] = []
        func u16(_ v: UInt16) -> [UInt8] { withUnsafeBytes(of: v.littleEndian, Array.init) }
        func u32(_ v: UInt32) -> [UInt8] { withUnsafeBytes(of: v.littleEndian, Array.init) }
        func u64(_ v: UInt64) -> [UInt8] { withUnsafeBytes(of: v.littleEndian, Array.init) }
        func pad4(_ b: [UInt8]) -> [UInt8] { b + [UInt8](repeating: 0, count: (4 - b.count % 4) % 4) }

        var regs = [UInt64](repeating: 0, count: 27)
        regs[16] = 0x401000            // rip
        regs[19] = 0x7ffd_0800         // rsp
        regs[4] = 0x7ffd_0900          // rbp
        regs[10] = 0x2a                // rax
        var pr: [UInt8] = []
        pr += u32(11) + u32(0) + u32(0) + u16(11) + [0, 0]   // siginfo, cursig
        pr += u64(0) + u64(0)                                 // sigpend, sighold
        pr += u32(1234) + u32(1) + u32(1234) + u32(1234)      // pid, ppid, pgrp, sid
        pr += [UInt8](repeating: 0, count: 64)                // times
        for r in regs { pr += u64(r) }
        pr += u32(0) + [0, 0, 0, 0]                           // fpvalid, pad
        precondition(pr.count == 336)
        let name = Array("CORE".utf8) + [0]
        let notes = u32(UInt32(name.count)) + u32(UInt32(pr.count)) + u32(1) + pad4(name) + pad4(pr)

        let text: [UInt8] = [UInt8](repeating: 0x90, count: 16) + [0xcc] + [UInt8](repeating: 0x90, count: 15)
        let stack: [UInt8] = (0..<4096).map { UInt8($0 & 0xff) }
        let notesOff = 64 + 56 * 3
        let textOff = 0x1000, stackOff = 0x2000

        out += [0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 3] + [UInt8](repeating: 0, count: 8)
        out += u16(4) + u16(62) + u32(1) + u64(0) + u64(64) + u64(0) + u32(0)
        out += u16(64) + u16(56) + u16(3) + u16(0) + u16(0) + u16(0)
        func ph(_ type: UInt32, _ flags: UInt32, _ off: Int, _ vaddr: UInt64, _ size: Int, _ align: UInt64) -> [UInt8] {
            u32(type) + u32(flags) + u64(UInt64(off)) + u64(vaddr) + u64(0) + u64(UInt64(size)) + u64(UInt64(size)) + u64(align)
        }
        out += ph(4, 0, notesOff, 0, notes.count, 1)
        out += ph(1, 5, textOff, 0x401000, text.count, 0x1000)
        out += ph(1, 6, stackOff, 0x7ffd_0000, stack.count, 0x1000)
        out += notes
        out += [UInt8](repeating: 0, count: textOff - out.count) + text
        out += [UInt8](repeating: 0, count: stackOff - out.count) + stack
        return out
    }

    static func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-remote-test-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Turn environment blocks into a skip.
    static func call(_ reg: ToolRegistry, _ name: String, _ args: [String: JSONValue]) async throws -> ToolOutput {
        do { return try await reg.call(name, arguments: args) } catch {
            switch error {
            case .capabilityUnavailable(let m), .timeout(let m), .io(let m):
                try Test.cancel("LLDB is unavailable here: \(m)")
            default: throw error
            }
        }
    }

    @Test func coreInfoParsesSyntheticELFCore() throws {
        let info = try CoreFileInfo.parse(Self.syntheticELFCore())
        #expect(info.format == .elf)
        #expect(info.architecture == "x86_64")
        #expect(info.threads == 1)
        #expect(info.memoryRegions == 2)
        #expect(info.pid == 1234)
        #expect(info.signal == 11)
    }

    @Test func coreInfoRejectsNonCores() throws {
        var exe = Self.syntheticELFCore()
        exe[16] = 2  // ET_EXEC
        #expect(throws: SeeError.self) { try CoreFileInfo.parse(exe) }
        #expect(throws: SeeError.self) { try CoreFileInfo.parse([UInt8](repeating: 0x41, count: 64)) }
        // A Mach-O executable header (MH_EXECUTE) is not a core either.
        var macho = [UInt8](repeating: 0, count: 64)
        macho.replaceSubrange(0..<4, with: [0xcf, 0xfa, 0xed, 0xfe])
        macho[12] = 2
        #expect(throws: SeeError.self) { try CoreFileInfo.parse(macho) }
    }

    @Test func coreInfoParsesMinidumpHeader() throws {
        // Header + 1 directory entry (SystemInfoStream, x86_64) + ThreadListStream with 3 threads.
        var b = [UInt8](repeating: 0, count: 128)
        func put32(_ o: Int, _ v: UInt32) { for i in 0..<4 { b[o + i] = UInt8((v >> (8 * UInt32(i))) & 0xff) } }
        put32(0, 0x504d_444d); put32(4, 0xa793); put32(8, 2); put32(12, 32)
        put32(32, 7); put32(36, 56); put32(40, 64)   // SystemInfoStream at 64
        put32(44, 3); put32(48, 4); put32(52, 120)   // ThreadListStream at 120
        b[64] = 9                                    // PROCESSOR_ARCHITECTURE_AMD64
        put32(120, 3)
        let info = try CoreFileInfo.parse(b)
        #expect(info.format == .minidump)
        #expect(info.architecture == "x86_64")
        #expect(info.threads == 3)
    }

    @Test func remoteURLNormalisation() {
        #expect(RemoteOptions.normalizedURL("localhost:1234") == "connect://localhost:1234")
        #expect(RemoteOptions.normalizedURL(" connect://10.0.0.2:3333 ") == "connect://10.0.0.2:3333")
        #expect(RemoteOptions.normalizedURL("unix-connect:///tmp/sock") == "unix-connect:///tmp/sock")
    }

    @Test func loadSyntheticELFCoreThroughLLDB() async throws {
        let dir = try Self.tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("core.elf").path
        try Data(Self.syntheticELFCore()).write(to: URL(fileURLWithPath: path))
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))

        let out = try await Self.call(reg, "debug_load_core", ["path": .string(path)])
        let id = try #require(out.structured["debug_id"]?.stringValue)
        defer { Task { await DebuggerManager.shared.remove(id) } }
        #expect(out.structured["state"]?.stringValue == "stopped")
        #expect(out.structured["kind"]?.stringValue == "core")
        #expect(out.structured["core"]?["format"]?.stringValue == "elf core")
        #expect(out.structured["stop"]?["signal_name"]?.stringValue == "SIGSEGV")

        let threads = try await reg.call("debug_threads", arguments: ["debug_id": .string(id)])
        #expect(threads.structured["threads"]?.arrayValue?.count == 1)

        let regs = try await reg.call("debug_registers", arguments: ["debug_id": .string(id), "names": .array([.string("rip"), .string("rax")])])
        let values = regs.structured["registers"]?.arrayValue?.compactMap { $0["u64"]?.stringValue } ?? []
        #expect(values == ["0x401000", "0x2a"])

        let mem = try await reg.call("debug_read_memory", arguments: ["debug_id": .string(id), "address": .string("0x401010"), "size": .int(4)])
        #expect(mem.structured["hex"]?.stringValue == "cc909090")
        let stack = try await reg.call("debug_read_memory", arguments: ["debug_id": .string(id), "address": .string("0x7ffd0010"), "size": .int(2)])
        #expect(stack.structured["hex"]?.stringValue == "1011")

        await #expect(throws: SeeError.self) { try await reg.call("debug_continue", arguments: ["debug_id": .string(id)]) }
        await #expect(throws: SeeError.self) { try await reg.call("debug_write_memory", arguments: ["debug_id": .string(id), "address": .string("0x401010"), "hex": .string("90")]) }
    }

    // MARK: Live round trips (need debugging rights)

    /// Launch the C fixture, stop in add(), save a core, then load it and map it back onto
    /// the opened binary.
    @Test func machOCoreRoundTrip() async throws {
        let f = try await DebuggerTests.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let session = try #require(f.registry.workspace.session(f.binaryID))
        let addStatic = try #require(session.program.resolve("add"))

        let launched = try await DebuggerTests.launch(f, ["break": .array([.string("add")])])
        let live = try #require(launched.structured["debug_id"]?.stringValue)
        #expect(launched.structured["stop"]?["reason"]?.stringValue == "breakpoint")
        let corePath = f.dir.appendingPathComponent("t.core").path
        let saved: ToolOutput
        do {
            saved = try await f.registry.call("debug_save_core", arguments: ["debug_id": .string(live), "path": .string(corePath)])
        } catch {
            _ = try? await f.registry.call("debug_kill", arguments: ["debug_id": .string(live)])
            try Test.cancel("LLDB could not save a core here: \(error.message)")
        }
        #expect(FileManager.default.fileExists(atPath: corePath))
        #expect((saved.structured["size"]?.intValue ?? 0) > 0)
        _ = try await f.registry.call("debug_kill", arguments: ["debug_id": .string(live)])

        let info = try CoreFileInfo.read(path: corePath)
        #expect(info.format == .machO)
        #expect(info.threads >= 1)

        let out = try await f.registry.call("debug_load_core", arguments: ["path": .string(corePath), "binary_id": .string(f.binaryID)])
        let id = try #require(out.structured["debug_id"]?.stringValue)
        defer { Task { await DebuggerManager.shared.remove(id) } }
        #expect(out.structured["binary_id"]?.stringValue == f.binaryID)
        #expect(out.structured["slide"] != nil)
        let bt = try await f.registry.call("debug_backtrace", arguments: ["debug_id": .string(id)])
        let top = try #require(bt.structured["frames"]?.arrayValue?.first)
        #expect(DebuggerTests.hex(top["static_address"]).map { session.program.function(containing: $0)?.address == addStatic } == true)
        #expect(top["label"]?.stringValue?.hasPrefix("add") == true)
    }

    static func debugserverPath() -> String? {
        var candidates = ["/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Resources/debugserver"]
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcode-select")
        p.arguments = ["-p"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        if (try? p.run()) != nil {
            p.waitUntilExit()
            let dev = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            candidates.insert(URL(fileURLWithPath: dev).deletingLastPathComponent()
                .appendingPathComponent("SharedFrameworks/LLDB.framework/Resources/debugserver").path, at: 0)
        }
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// debugserver on localhost launches the fixture and waits; See connects with gdb-remote,
    /// breaks at a static address and maps the stop back through the slide.
    @Test func gdbRemoteAgainstLocalDebugserver() async throws {
        guard let ds = Self.debugserverPath() else { try Test.cancel("debugserver is not installed") }
        let f = try await DebuggerTests.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let session = try #require(f.registry.workspace.session(f.binaryID))
        let addStatic = try #require(session.program.resolve("add"))

        let port = Int.random(in: 30000..<60000)
        let server = Process()
        server.executableURL = URL(fileURLWithPath: ds)
        server.arguments = ["127.0.0.1:\(port)", f.binary]
        server.standardOutput = FileHandle.nullDevice
        server.standardError = FileHandle.nullDevice
        do { try server.run() } catch { try Test.cancel("cannot start debugserver: \(error)") }
        defer { if server.isRunning { server.terminate() } }

        var connected: ToolOutput?
        var lastError = ""
        for _ in 0..<20 {
            try await Task.sleep(for: .milliseconds(250))
            if !server.isRunning { break }
            do {
                connected = try await f.registry.call("debug_connect", arguments: ["url": .string("127.0.0.1:\(port)"), "binary_id": .string(f.binaryID), "timeout": .int(20), "kill_on_close": .bool(true)])
                break
            } catch { lastError = error.message }
        }
        guard let out = connected else { try Test.cancel("could not connect to debugserver (\(server.isRunning ? "running" : "exited \(server.terminationStatus)")): \(lastError)") }
        let id = try #require(out.structured["debug_id"]?.stringValue)
        defer { Task { await DebuggerManager.shared.remove(id) } }
        #expect(out.structured["kind"]?.stringValue == "remote")
        #expect(out.structured["state"]?.stringValue == "stopped")
        #expect(out.structured["binary_id"]?.stringValue == f.binaryID)

        _ = try await f.registry.call("debug_breakpoint", arguments: ["debug_id": .string(id), "action": .string("set"), "address": .string("add")])
        let hit = try await f.registry.call("debug_continue", arguments: ["debug_id": .string(id), "timeout": .int(20)])
        #expect(hit.structured["stop"]?["reason"]?.stringValue == "breakpoint")
        #expect(hit.structured["slide"] != nil)
        let frame = hit.structured["stop"]?["frame"]
        #expect(DebuggerTests.hex(frame?["static_address"]).map { session.program.function(containing: $0)?.address == addStatic } == true)
        _ = try await f.registry.call("debug_kill", arguments: ["debug_id": .string(id)])
    }

    @Test func remoteToolsAreRegisteredAndAnnotated() {
        let specs = Dictionary(uniqueKeysWithValues: DebuggerRemoteTools.specs.map { ($0.name, $0) })
        #expect(specs["debug_connect"]?.annotations.readOnly == false)
        #expect(specs["debug_connect"]?.description.contains("RUNS CODE ON THE REMOTE TARGET") == true)
        #expect(specs["debug_load_core"]?.returnsTargetContent == true)
        #expect(specs["debug_save_core"] != nil)
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        for n in ["debug_connect", "debug_load_core", "debug_save_core"] { #expect(reg.spec(n) != nil, "\(n) registered") }
    }
}
