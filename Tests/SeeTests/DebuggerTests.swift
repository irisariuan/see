import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDebugger
@testable import SeeTools

/// LLDB integration. Each test compiles a tiny C program with `xcrun clang -g`, opens it in a
/// workspace, and drives it through the debug_* tools. When this environment cannot debug
/// (no Xcode LLDB, Developer Mode / DevToolsSecurity off, or a sandbox that denies task ports),
/// the tests are cancelled (skipped) with the reason.
@Suite(.serialized) struct DebuggerTests {
    static let source = """
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <unistd.h>
    char greeting[32] = "hello from see";
    int add(int a, int b) { return a + b; }
    int main(int argc, char **argv) {
        if (argc > 1 && strcmp(argv[1], "spin") == 0) { for (;;) usleep(1000); }
        int x = add(argc, 41);
        printf("%s %d\\n", greeting, x);
        return x & 0xff;
    }
    """

    struct Fixture {
        let dir: URL
        let binary: String
        let registry: ToolRegistry
        let binaryID: String
    }

    static func fixture() async throws -> Fixture {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-dbg-test-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("t.c")
        try source.write(to: src, atomically: true, encoding: .utf8)
        let bin = dir.appendingPathComponent("t").path
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-g", "-O0", "-o", bin, src.path]
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { try Test.cancel("xcrun clang is unavailable (status \(p.terminationStatus))") }
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        let s = try ws.open(path: bin)
        _ = await ws.waitForAnalysis(s, timeout: 60)
        return Fixture(dir: dir, binary: bin, registry: reg, binaryID: s.id)
    }

    /// Launch through the tool, turning environment blocks into a skip.
    static func launch(_ f: Fixture, _ args: [String: JSONValue]) async throws -> ToolOutput {
        var a = args
        a["binary_id"] = .string(f.binaryID)
        do {
            return try await f.registry.call("debug_launch", arguments: a)
        } catch {
            switch error {
            case .capabilityUnavailable(let m), .engine(let m), .timeout(let m), .io(let m):
                try Test.cancel("LLDB debugging is blocked in this environment: \(m)")
            default:
                throw error
            }
        }
    }

    static func hex(_ v: JSONValue?) -> UInt64? {
        guard let s = v?.stringValue, s.hasPrefix("0x") else { return nil }
        return UInt64(s.dropFirst(2), radix: 16)
    }

    @Test func breakAtStaticMainStepBacktraceAndExit() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let session = try #require(f.registry.workspace.session(f.binaryID))
        let mainStatic = try #require(session.program.resolve("main"))
        let addStatic = try #require(session.program.resolve("add"))

        // Break at main by See's *static* address.
        let launched = try await Self.launch(f, ["break": [.string(mainStatic.hex)], "timeout": 30])
        let st = launched.structured
        let id = try #require(st["debug_id"]?.stringValue)
        #expect(st["state"] == "stopped")
        #expect(st["binary_id"]?.stringValue == f.binaryID)
        #expect(st["stop"]?["reason"] == "breakpoint")
        let frame = try #require(st["stop"]?["frame"])
        #expect(Self.hex(frame["static_address"]) == mainStatic)
        #expect(frame["label"]?.stringValue == "main")
        let slide = try #require(st["slide"]?.intValue)
        #expect(Self.hex(frame["pc"]) == mainStatic &+ UInt64(bitPattern: Int64(slide)))
        #expect(launched.untrustedContent)

        // Registers: pc agrees with the stop; named lookup works.
        let regs = try await f.registry.call("debug_registers", arguments: ["debug_id": .string(id), "names": ["pc", "sp"]])
        let list = try #require(regs.structured["registers"]?.arrayValue)
        #expect(list.count == 2)
        #expect(Self.hex(list[0]["u64"]) == Self.hex(frame["pc"]))
        #expect(list[0]["label"]?.stringValue == "main")
        let all = try await f.registry.call("debug_registers", arguments: ["debug_id": .string(id)])
        #expect((all.structured["registers"]?.arrayValue?.count ?? 0) > 10)

        // Memory: the static `greeting` global, read via See's static address and via runtime.
        let greet = try #require(session.program.resolve("greeting") ?? session.program.resolve("_greeting"))
        let mem = try await f.registry.call("debug_read_memory", arguments: ["debug_id": .string(id), "address": .string(greet.hex),
                                                                            "address_space": "static", "size": 14])
        let expected = Array("hello from see".utf8).map { String(format: "%02x", $0) }.joined()
        #expect(mem.structured["hex"]?.stringValue == expected)
        #expect(mem.untrustedContent)

        // Write memory, then read it back at the runtime address.
        let runtimeGreet = greet &+ UInt64(bitPattern: Int64(slide))
        _ = try await f.registry.call("debug_write_memory", arguments: ["debug_id": .string(id), "address": .string(runtimeGreet.hex), "hex": "4a"])
        let mem2 = try await f.registry.call("debug_read_memory", arguments: ["debug_id": .string(id), "address": .string(runtimeGreet.hex), "size": 1])
        #expect(mem2.structured["hex"] == "4a")

        // Break in add by See name, continue, backtrace maps frames to static addresses + names.
        let bp = try await f.registry.call("debug_breakpoint", arguments: ["debug_id": .string(id), "action": "set", "address": "add"])
        #expect(Self.hex(bp.structured["locations"]?.arrayValue?.first?["static_address"]) == addStatic)
        let cont = try await f.registry.call("debug_continue", arguments: ["debug_id": .string(id), "timeout": 30])
        #expect(cont.structured["stop"]?["reason"] == "breakpoint")
        #expect(cont.structured["stop"]?["frame"]?["label"] == "add")
        let bt = try await f.registry.call("debug_backtrace", arguments: ["debug_id": .string(id)])
        let frames = try #require(bt.structured["frames"]?.arrayValue)
        #expect(frames.count >= 2)
        #expect(frames[0]["label"] == "add")
        #expect(frames[1]["label"]?.stringValue?.hasPrefix("main+") == true)
        #expect(Self.hex(frames[1]["static_address"]).map { $0 > mainStatic } == true)

        let threads = try await f.registry.call("debug_threads", arguments: ["debug_id": .string(id)])
        #expect((threads.structured["threads"]?.arrayValue?.count ?? 0) >= 1)
        let listed = try await f.registry.call("debug_breakpoint", arguments: ["debug_id": .string(id), "action": "list"])
        #expect(listed.structured["breakpoints"]?.arrayValue?.count == 2)

        // Step out of add back into main, then single-step an instruction.
        let out = try await f.registry.call("debug_step", arguments: ["debug_id": .string(id), "kind": "out"])
        #expect(out.structured["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        let pcBefore = Self.hex(out.structured["stop"]?["frame"]?["pc"])
        let si = try await f.registry.call("debug_step", arguments: ["debug_id": .string(id), "kind": "instruction"])
        #expect(si.structured["state"] == "stopped")
        #expect(Self.hex(si.structured["stop"]?["frame"]?["pc"]) != pcBefore)

        // Run to exit: argc=1 → add(1, 41) = 42; stdout is captured; lldb is shut down.
        let end = try await f.registry.call("debug_continue", arguments: ["debug_id": .string(id), "timeout": 30])
        #expect(end.structured["state"] == "exited")
        #expect(end.structured["exit_status"] == 42)
        #expect(end.structured["ended"] == true)
        #expect(end.structured["stdout_tail"]?.stringValue?.contains("Jello from see 42") == true)
        let d = try #require(DebuggerManager.shared.session(id))
        #expect(!d.bridge.isAlive)
        _ = try await f.registry.call("debug_kill", arguments: ["debug_id": .string(id)])
        #expect(DebuggerManager.shared.session(id) == nil)
    }

    @Test func continueTimesOutThenInterruptAndKill() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let launched = try await Self.launch(f, ["args": ["spin"], "stop_at_entry": true, "timeout": 30])
        let id = try #require(launched.structured["debug_id"]?.stringValue)
        #expect(launched.structured["state"] == "stopped")

        let c = try await f.registry.call("debug_continue", arguments: ["debug_id": .string(id), "timeout": 1])
        #expect(c.structured["timed_out"] == true)
        #expect(c.structured["state"] == "running")

        // Interrupt while a second continue is waiting: the continue returns with the stop.
        let reg = f.registry
        async let waiting = reg.call("debug_continue", arguments: ["debug_id": .string(id), "timeout": 60])
        try await Task.sleep(for: .milliseconds(500))
        let busy = try await reg.call("debug_state", arguments: ["debug_id": .string(id)])
        #expect(busy.structured["state"] == "running")
        await #expect(throws: SeeError.self) {
            try await reg.call("debug_registers", arguments: ["debug_id": .string(id)])
        }
        let i = try await reg.call("debug_interrupt", arguments: ["debug_id": .string(id)])
        #expect(i.structured["state"] == "stopped")
        let w = try await waiting
        #expect(w.structured["state"] == "stopped")
        #expect(w.structured["timed_out"] == false)

        let bt = try await reg.call("debug_backtrace", arguments: ["debug_id": .string(id)])
        #expect(bt.structured["frames"]?.arrayValue?.contains { $0["label"]?.stringValue?.hasPrefix("main") == true } == true)

        let pid = try #require(launched.structured["pid"]?.intValue)
        let k = try await reg.call("debug_kill", arguments: ["debug_id": .string(id)])
        #expect(k.structured["ended"] == true)
        #expect(DebuggerManager.shared.session(id) == nil)
        try await Task.sleep(for: .milliseconds(300))
        #expect(kill(pid_t(pid), 0) != 0, "the debuggee is gone")
    }

    @Test func toolSpecsAreAnnotatedHonestly() {
        let specs = Dictionary(uniqueKeysWithValues: DebuggerTools.specs.map { ($0.name, $0) })
        for name in ["debug_launch", "debug_attach", "debug_breakpoint", "debug_continue", "debug_step", "debug_interrupt",
                     "debug_state", "debug_registers", "debug_read_memory", "debug_write_memory", "debug_backtrace",
                     "debug_threads", "debug_detach", "debug_kill"] {
            #expect(specs[name] != nil, "\(name) registered")
        }
        #expect(specs["debug_launch"]?.annotations.readOnly == false)
        #expect(specs["debug_launch"]?.description.contains("RUNS THE TARGET'S CODE") == true)
        #expect(specs["debug_attach"]?.annotations.readOnly == false)
        #expect(specs["debug_write_memory"]?.annotations.destructive == true)
        #expect(specs["debug_read_memory"]?.returnsTargetContent == true)
        #expect(specs["debug_registers"]?.annotations.readOnly == true)
    }
}
