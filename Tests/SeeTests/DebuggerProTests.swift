import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDebugger
@testable import SeeTools

/// Watchpoints, evaluate, breakpoint options/logpoints, tracing/coverage and record/step-back,
/// against a tiny C program compiled with `xcrun clang -g`. Skipped (cancelled) when this
/// environment cannot debug, like DebuggerTests.
@Suite(.serialized) struct DebuggerProTests {
    static let source = """
    #include <stdio.h>
    int counter = 0;
    char greeting[32] = "hello from see";
    int add(int a, int b) { return a + b; }
    void bump(int n) { counter += n; }
    int main(int argc, char **argv) {
        int x = add(argc, 41);
        for (int i = 0; i < 5; i++) bump(i);
        printf("%s %d %d\\n", greeting, x, counter);
        return x & 0xff;
    }
    """

    struct Fixture {
        let dir: URL
        let binary: String
        let registry: ToolRegistry
        let binaryID: String
        var session: Session { registry.workspace.session(binaryID)! }
    }

    static func fixture(arch: String? = nil, source: String = source, projects: Bool = false) async throws -> Fixture {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-dbgpro-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("t.c")
        try source.write(to: src, atomically: true, encoding: .utf8)
        let bin = dir.appendingPathComponent("t").path
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-g", "-O0"] + (arch.map { ["-arch", $0] } ?? []) + ["-o", bin, src.path]
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { try Test.cancel("xcrun clang is unavailable (status \(p.terminationStatus))") }
        let ws = Workspace(projectsDirectory: projects ? dir.appendingPathComponent("projects") : nil)
        let reg = ToolRegistry(workspace: ws)
        let s = try ws.open(path: bin)
        _ = await ws.waitForAnalysis(s, timeout: 60)
        return Fixture(dir: dir, binary: bin, registry: reg, binaryID: s.id)
    }

    static func launch(_ f: Fixture, _ args: [String: JSONValue]) async throws -> (String, JSONValue) {
        var a = args
        a["binary_id"] = .string(f.binaryID)
        let out: ToolOutput
        do {
            out = try await f.registry.call("debug_launch", arguments: a)
        } catch {
            switch error {
            case .capabilityUnavailable(let m), .engine(let m), .timeout(let m), .io(let m):
                try Test.cancel("LLDB debugging is blocked in this environment: \(m)")
            default:
                throw error
            }
        }
        return (try #require(out.structured["debug_id"]?.stringValue), out.structured)
    }

    static func hex(_ v: JSONValue?) -> UInt64? {
        guard let s = v?.stringValue, s.hasPrefix("0x") else { return nil }
        return UInt64(s.dropFirst(2), radix: 16)
    }

    func call(_ f: Fixture, _ tool: String, _ args: [String: JSONValue]) async throws -> JSONValue {
        try await f.registry.call(tool, arguments: args).structured
    }

    func eval(_ f: Fixture, _ id: String, _ expr: String) async throws -> String? {
        try await call(f, "debug_evaluate", ["debug_id": .string(id), "expression": .string(expr)])["value"]?.stringValue
    }

    @Test func hitCountsIgnoreCountsLogpointsAndCommands() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, st) = try await Self.launch(f, ["break": ["main"], "timeout": 30])
        #expect(st["stop"]?["reason"] == "breakpoint")
        let did: JSONValue = .string(id)

        // Logpoint on bump's entry: logs every call, never stops. (`n` is not stored yet at the
        // first instruction, so log the global.)
        let lp = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "set", "address": "bump", "log": "counter={counter} {{ok}}"])
        #expect(lp["log"]?.stringValue == "counter={counter} {{ok}}")
        // A stopping breakpoint on bump that skips its first two hits.
        let bp = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "set", "address": "bump", "ignore_count": 2])
        let bpID = try #require(bp["id"]?.intValue)
        #expect(bp["ignore_count"] == 2)

        let c1 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(c1["stop"]?["reason"] == "breakpoint")
        #expect(c1["stop"]?["frame"]?["label"] == "bump")
        #expect(try await eval(f, id, "counter") == "1", "third call: bump(0) and bump(1) ran")
        let msgs = (c1["log"]?.arrayValue ?? []).compactMap { $0["message"]?.stringValue }
        #expect(msgs == ["counter=0 {ok}", "counter=0 {ok}", "counter=1 {ok}"], "logpoint lines: \(msgs)")
        #expect(c1["log"]?.arrayValue?.first?["label"] == "bump")

        let listed = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "list"])
        let mine = try #require(listed["breakpoints"]?.arrayValue?.first { $0["id"]?.intValue == bpID })
        #expect(mine["hit_count"] == 3)
        #expect(mine["ignore_count"] == 0)

        // Turn the stopping breakpoint into an auto-continuing one that runs an LLDB command.
        let mod = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "modify", "id": .int(Int64(bpID)),
                                                         "commands": ["target variable counter"], "auto_continue": true])
        #expect(mod["auto_continue"] == true)
        #expect(mod["commands"]?.arrayValue?.count == 1)

        let end = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(end["state"] == "exited")
        #expect(end["exit_status"] == 42)
        #expect(end["stdout_tail"]?.stringValue?.contains("hello from see 42 10") == true)
        let rest = end["log"]?.arrayValue ?? []
        #expect(rest.filter { $0["kind"] == "log" }.compactMap { $0["message"]?.stringValue } == ["counter=3 {ok}", "counter=6 {ok}"])
        let cmd = rest.filter { $0["kind"] == "command" }.compactMap { $0["message"]?.stringValue }
        #expect(cmd.count == 2)
        #expect(cmd.first?.contains("counter = 3") == true, "command output: \(cmd)")

        let all = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "log"])
        #expect(all["log"]?.arrayValue?.count == 7)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func watchpointsAndEvaluate() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, _) = try await Self.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)

        #expect(try await eval(f, id, "argc") == "1")
        let g = try await call(f, "debug_evaluate", ["debug_id": did, "expression": "greeting"])
        #expect(g["summary"]?.stringValue?.contains("hello from see") == true)
        let sum = try await call(f, "debug_evaluate", ["debug_id": did, "expression": "add(2, 3)"])
        #expect(sum["value"] == "5")
        let noRun = try await call(f, "debug_evaluate", ["debug_id": did, "expression": "argc", "run_code": false])
        #expect(noRun["value"] == "1")
        let addr = try await call(f, "debug_evaluate", ["debug_id": did, "expression": "&counter"])
        let counterStatic = try #require(f.session.program.resolve("counter") ?? f.session.program.resolve("_counter"))
        #expect(Self.hex(addr["static_address"]) == counterStatic)
        await #expect(throws: SeeError.self) {
            try await f.registry.call("debug_evaluate", arguments: ["debug_id": did, "expression": "no_such_symbol + 1"])
        }

        // Write watchpoint on the global, by See name.
        let w = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "set", "address": "counter", "size": 4, "kind": "write"])
        let wid = try #require(w["id"]?.intValue)
        #expect(Self.hex(w["static_address"]) == counterStatic)
        #expect(w["kind"] == "write")
        let c1 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(c1["stop"]?["reason"] == "watchpoint")
        #expect(c1["stop"]?["watchpoint_ids"]?.arrayValue?.first?.intValue == wid)
        #expect(c1["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("bump") == true)

        // Modify-only watchpoint: bump(0) stores the same value, so the next stop is bump(1).
        _ = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "remove", "id": .int(Int64(wid))])
        let w2 = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "set", "address": "counter", "size": 4, "kind": "modify"])
        let c2 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(c2["stop"]?["reason"] == "watchpoint")
        #expect(try await eval(f, id, "counter") == "1")
        let list = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "list"])
        let entry = try #require(list["watchpoints"]?.arrayValue?.first)
        #expect(entry["id"] == w2["id"])
        #expect((entry["hit_count"]?.intValue ?? 0) >= 1)

        _ = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "modify", "id": w2["id"]!, "enabled": false])
        let end = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(end["state"] == "exited")
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func instructionAndFunctionTracingWithCoverageExport() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let p = f.session.program
        let bump = try #require(p.resolve("bump"))
        let bumpFn = try #require(p.function(at: bump))
        let (id, _) = try await Self.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)

        // Trace one call of bump: runs to its entry, then steps until it returns.
        let t1 = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "start": "bump"])
        #expect(t1["reason"] == "left_range")
        let steps = try #require(t1["steps"]?.intValue)
        #expect(steps >= 4)
        #expect(t1["unique_addresses"]?.intValue == steps, "a straight-line function covers each instruction once")
        #expect(t1["state"]?["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)

        let cov = try await call(f, "debug_trace", ["debug_id": did, "action": "coverage", "entries": true])
        let fns = try #require(cov["functions"]?.arrayValue)
        #expect(fns.count == 1)
        #expect(fns.first?["name"] == "bump")
        #expect(fns.first?["instructions_hit"]?.intValue == steps)
        #expect(fns.first?["instructions"]?.intValue == bumpFn.instructionCount)
        for e in cov["entries"]?.arrayValue ?? [] {
            let s = try #require(Self.hex(e["static_address"]))
            #expect(s >= bump && s < bumpFn.highAddress)
        }
        let d = try #require(DebuggerManager.shared.session(id))
        #expect(await d.coverageStaticAddresses().contains(bump))

        // Unbounded-range trace in main: records the call into bump.
        let t2 = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "max_steps": 60])
        #expect(t2["reason"] == "max_steps")
        #expect((t2["calls"]?.intValue ?? 0) >= 1)
        let calls = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "call"])
        #expect(calls["events"]?.arrayValue?.contains { $0["target_label"] == "bump" } == true)
        let events = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "limit": 5])
        #expect(events["events"]?.arrayValue?.first?["kind"] == "instruction")
        #expect(events["events"]?.arrayValue?.first?["label"] == "bump")

        // Export: Lighthouse module+offset and plain addresses.
        let out = f.dir.appendingPathComponent("cov.txt")
        let ex = try await call(f, "debug_trace", ["debug_id": did, "action": "export", "format": "modoff", "output_path": .string(out.path)])
        #expect((ex["lines"]?.intValue ?? 0) > steps)
        let text = try String(contentsOf: out, encoding: .utf8)
        let base = f.session.image.imageBase
        #expect(text.split(separator: "\n").contains(Substring("t+" + String(bump - base, radix: 16))))
        let plain = try await call(f, "debug_trace", ["debug_id": did, "action": "export", "format": "addresses"])
        #expect(plain["text"]?.stringValue?.contains(bump.hex) == true)

        // Function trace over the rest of the run: auto-continuing entry breakpoints.
        let t3 = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "mode": "functions", "timeout": 30])
        #expect(t3["reason"] == "exited")
        #expect((t3["functions"]?.intValue ?? 0) >= 3)
        let hits = try #require(t3["steps"]?.intValue)
        #expect(hits >= 1 && hits <= 4, "remaining bump calls: \(hits)")
        let fevents = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "function"])
        #expect(fevents["events"]?.arrayValue?.allSatisfy { $0["label"] == "bump" } == true)
        #expect(t3["state"]?["exit_status"] == 42)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    /// x86_64 runs under Rosetta; it exercises the x86-64 store decoder (push/call, [rbp-…] stores).
    @Test(arguments: ["native", "x86_64"]) func recordAndStepBack(arch: String) async throws {
        if arch == "x86_64" {
            guard FileManager.default.fileExists(atPath: "/Library/Apple/usr/libexec/oah/libRosettaRuntime") else {
                try Test.cancel("Rosetta is not installed")
            }
        }
        let f = try await Self.fixture(arch: arch == "native" ? nil : arch)
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let counterStatic = try #require(f.session.program.resolve("counter") ?? f.session.program.resolve("_counter"))
        let bump = try #require(f.session.program.resolve("bump"))
        // Stop in bump(1), the first call that changes counter.
        let (id, st) = try await Self.launch(f, ["break": ["bump"], "timeout": 30])
        let did: JSONValue = .string(id)
        #expect(st["stop"]?["frame"]?["label"] == "bump")
        _ = try await call(f, "debug_continue", ["debug_id": did])
        #expect(try await eval(f, id, "counter") == "0")
        let regs0 = try await call(f, "debug_registers", ["debug_id": did, "names": ["pc", "sp"]])
        let pc0 = Self.hex(regs0["registers"]?.arrayValue?[0]["u64"])
        let sp0 = Self.hex(regs0["registers"]?.arrayValue?[1]["u64"])
        #expect(Self.hex(regs0["registers"]?.arrayValue?[0]["static_address"]) == bump)

        let rec = try await call(f, "debug_record", ["debug_id": did, "action": "start"])
        #expect(rec["recording"] == true)

        // A few single instructions, then step out: all recorded.
        let s1 = try await call(f, "debug_step", ["debug_id": did, "kind": "instruction", "count": 2])
        #expect(s1["state"] == "stopped")
        let out = try await call(f, "debug_step", ["debug_id": did, "kind": "out"])
        #expect(out["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        #expect(try await eval(f, id, "counter") == "1")
        let status = try await call(f, "debug_record", ["debug_id": did, "action": "status"])
        let n = try #require(status["records"]?.intValue)
        #expect(n >= 5)
        #expect(status["incomplete"] == 0)
        let list = try await call(f, "debug_record", ["debug_id": did, "action": "list", "limit": 1000])
        let recs = try #require(list["records"]?.arrayValue)
        #expect(recs.count == n)
        #expect(recs.contains { r in r["memory"]?.arrayValue?.contains { Self.hex($0["static_address"]) == counterStatic } == true },
                "the store to counter is recorded")

        // Step back over everything: pc, sp and counter are as they were at bump's entry.
        let back = try await call(f, "debug_step", ["debug_id": did, "kind": "back", "count": .int(Int64(n))])
        #expect(back["state"] == "stopped")
        #expect(back["note"]?.stringValue?.contains("stepped back \(n) instructions") == true)
        #expect(Self.hex(back["stop"]?["frame"]?["static_address"]) == bump, "the stop report shows the restored pc")
        let regs1 = try await call(f, "debug_registers", ["debug_id": did, "names": ["pc", "sp"]])
        #expect(Self.hex(regs1["registers"]?.arrayValue?[0]["u64"]) == pc0)
        #expect(Self.hex(regs1["registers"]?.arrayValue?[1]["u64"]) == sp0)
        #expect(try await eval(f, id, "counter") == "0")
        await #expect(throws: SeeError.self) {
            try await f.registry.call("debug_step", arguments: ["debug_id": did, "kind": "back"])
        }

        // Replay forward natively and finish: the program's result is unchanged.
        _ = try await call(f, "debug_record", ["debug_id": did, "action": "stop", "clear": true])
        _ = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "remove", "id": 1])
        let end = try await call(f, "debug_continue", ["debug_id": did, "timeout": 30])
        #expect(end["state"] == "exited")
        #expect(end["exit_status"] == 42)
        #expect(end["stdout_tail"]?.stringValue?.contains("hello from see 42 10") == true)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func proToolSpecs() {
        let specs = Dictionary(uniqueKeysWithValues: DebuggerTools.specs.map { ($0.name, $0) })
        for name in ["debug_watchpoint", "debug_evaluate", "debug_trace", "debug_record"] {
            #expect(specs[name] != nil, "\(name) registered")
            #expect(specs[name]?.returnsTargetContent == true)
        }
        #expect(specs["debug_evaluate"]?.annotations.readOnly == false)
        #expect(specs["debug_evaluate"]?.description.contains("CAN CALL FUNCTIONS IN THE TARGET") == true)
    }
}
