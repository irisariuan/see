import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDebugger
@testable import SeeTools

/// Block tracing, function returns and call edges, symbolic trace breakpoints, logpoints with
/// conditions during single steps, software watchpoints, archives and all-thread step back.
/// Skipped (cancelled) when this environment cannot debug, like DebuggerProTests.
@Suite(.serialized) struct DebuggerTraceTests {
    typealias P = DebuggerProTests

    static let source = """
    #include <stdio.h>
    #include <pthread.h>
    #include <unistd.h>
    int counter = 0;
    long big[64];
    volatile int go = 0;
    int pick(int k) {
        switch (k) {
        case 0: return 10; case 1: return 11; case 2: return 12;
        case 3: return 13; case 4: return 14; case 5: return 15;
        default: return -1;
        }
    }
    void bump(int n) { counter += n; }
    int depth(int n) { return n <= 0 ? 0 : 1 + depth(n - 1); }
    void *worker(void *p) { while (!go) usleep(10000); return p; }
    volatile double dv = 3.0;
    double scale(double x) { return x * 2.5 + 1.0; }
    int main(int argc, char **argv) {
        pthread_t th;
        pthread_create(&th, 0, worker, 0);
        int s = 0;
        for (int i = 0; i < 6; i++) s += pick(i);
        for (int i = 0; i < 5; i++) bump(i);
        big[40] = s;
        s += depth(3);
        dv = scale(dv);
        puts("done");
        go = 1;
        pthread_join(th, 0);
        printf("%d %d\\n", s, counter);
        return 0;
    }
    """

    static func fixture(projects: Bool = false) async throws -> P.Fixture {
        try await P.fixture(source: source, projects: projects)
    }

    func call(_ f: P.Fixture, _ tool: String, _ args: [String: JSONValue]) async throws -> JSONValue {
        try await f.registry.call(tool, arguments: args).structured
    }

    func eval(_ f: P.Fixture, _ id: String, _ expr: String, thread: JSONValue? = nil) async throws -> String? {
        var a: [String: JSONValue] = ["debug_id": .string(id), "expression": .string(expr)]
        if let thread { a["thread_id"] = thread }
        return try await call(f, "debug_evaluate", a)["value"]?.stringValue
    }

    func function(_ cov: JSONValue, _ name: String) -> JSONValue? {
        cov["functions"]?.arrayValue?.first { $0["name"]?.stringValue == name }
    }

    @Test func blockTracing() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let p = f.session.program
        let pickAddr = try #require(p.resolve("pick"))
        let pickFn = try #require(p.function(at: pickAddr))
        let (id, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)

        // One function: runs natively to its first call, counts its blocks, ends when it returns.
        let t1 = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "mode": "blocks", "start": "pick"])
        #expect(t1["reason"] == "left_range", "\(t1)")
        #expect((t1["blocks"]?.intValue ?? 0) >= 3)
        #expect(t1["state"]?["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        let c1 = try await call(f, "debug_trace", ["debug_id": did, "action": "coverage"])
        let pick1 = try #require(function(c1, "pick"))
        let hit1 = try #require(pick1["instructions_hit"]?.intValue)
        #expect(hit1 > 0 && hit1 < pickFn.instructionCount, "pick(0) takes one case of the switch")
        #expect(c1["functions"]?.arrayValue?.count == 1)
        let bevents = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "block"])
        #expect(bevents["events"]?.arrayValue?.first?["label"] == "pick")

        // The whole binary to exit: every case of pick, every bump, the recursion.
        let t2 = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "mode": "blocks", "timeout": 60])
        #expect(t2["reason"] == "exited", "\(t2)")
        let c2 = try await call(f, "debug_trace", ["debug_id": did, "action": "coverage"])
        let pick2 = try #require(function(c2, "pick"))
        #expect((pick2["instructions_hit"]?.intValue ?? 0) > hit1)
        #expect((pick2["instructions_hit"]?.intValue ?? 0) < pickFn.instructionCount, "the default case never runs")
        let bump = try #require(function(c2, "bump"))
        #expect(bump["instructions_hit"] == bump["instructions"], "bump is one block")
        #expect(bump["hits"]?.intValue == 5 * (bump["instructions"]?.intValue ?? 0), "5 calls x every instruction")
        let depth = try #require(function(c2, "depth"))
        let ev = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "block", "limit": 1000])
        let dlist = (ev["events"]?.arrayValue ?? []).filter { $0["label"]?.stringValue?.hasPrefix("depth") == true }
            .map { "\($0["label"]?.stringValue ?? "")@\($0["thread_id"]?.intValue ?? 0)" }
        #expect((depth["instructions_hit"]?.intValue ?? 0) == depth["instructions"]?.intValue, "both arms of depth ran: \(dlist) \(depth)")
        #expect(function(c2, "worker") != nil)
        #expect(t2["state"]?["stdout_tail"]?.stringValue?.contains("78 10") == true)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func functionReturnsCallGraphAndSymbols() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)
        let functions: JSONValue = ["pick", "bump", "depth"]
        let t = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "mode": "functions", "functions": functions,
                                                  "symbols": ["libsystem_c.dylib`puts"], "timeout": 60])
        #expect(t["reason"] == "exited", "\(t)")
        #expect(t["steps"]?.intValue == 6 + 5 + 4 + 1, "entries: pick x6, bump x5, depth x4, puts x1")
        #expect(t["returns"]?.intValue == 6 + 5 + 4 + 1, "every call returned")

        let rets = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "return", "limit": 100])
        let depthRets = rets["events"]?.arrayValue?.filter { $0["label"] == "depth" } ?? []
        #expect(depthRets.count == 4)
        // The innermost recursion returns into depth, the outermost into main.
        #expect(depthRets.first?["target_label"]?.stringValue?.hasPrefix("depth") == true)
        #expect(depthRets.last?["target_label"]?.stringValue?.hasPrefix("main") == true)

        let g = try await call(f, "debug_trace", ["debug_id": did, "action": "call_graph"])
        let edges = try #require(g["edges"]?.arrayValue)
        func calls(_ caller: String, _ callee: String) -> Int? {
            edges.first { $0["caller"]?.stringValue == caller && ($0["callee"]?.stringValue?.contains(callee) ?? false) }?["calls"]?.intValue
        }
        #expect(calls("main", "pick") == 6)
        #expect(calls("main", "bump") == 5)
        #expect(calls("main", "depth") == 1)
        #expect(calls("depth", "depth") == 3)
        #expect(calls("main", "puts") == 1, "symbolic breakpoint in libsystem_c: \(edges)")
        let fevents = try await call(f, "debug_trace", ["debug_id": did, "action": "events", "kind": "function", "limit": 100])
        #expect(fevents["events"]?.arrayValue?.contains { $0["label"]?.stringValue?.contains("puts") == true } == true)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func logpointConditionsAndIgnoreCountsDuringSingleSteps() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)
        // counter before each bump call: 0, 0, 1, 3, 6. The condition passes twice; the first
        // passing hit is ignored, so one line is logged.
        let lp = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "set", "address": "bump",
                                                        "log": "counter={counter}", "condition": "counter >= 3", "ignore_count": 1])
        let lpID = try #require(lp["id"]?.intValue)
        let t = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "start": "main", "out_of_range": "follow",
                                                  "until": ["depth"], "max_steps": 20000, "timeout": 120])
        #expect(t["reason"] == "until", "\(t)")
        let log = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "log"])
        let msgs = (log["log"]?.arrayValue ?? []).compactMap { $0["message"]?.stringValue }
        #expect(msgs == ["counter=6"], "\(msgs)")
        let list = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "list"])
        let mine = try #require(list["breakpoints"]?.arrayValue?.first { $0["id"]?.intValue == lpID })
        #expect(mine["hit_count"] == 2, "hits whose condition passed")
        #expect(mine["ignore_count"] == 0)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func softwareWatchpoints() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let big = try #require(f.session.program.resolve("big") ?? f.session.program.resolve("_big"))
        let (id, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)

        // Single-step comparison: bump(0) keeps counter at 0, bump(1) changes it.
        let w1 = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "set", "address": "counter", "size": 4,
                                                        "kind": "modify", "method": "step"])
        let w1id = try #require(w1["id"]?.intValue)
        #expect(w1["software"] == true)
        #expect(w1["warning"]?.stringValue?.contains("instruction by instruction") == true)
        let c1 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 120])
        #expect(c1["stop"]?["reason"] == "watchpoint", "\(c1)")
        #expect(c1["stop"]?["watchpoint_ids"]?.arrayValue?.first?.intValue == w1id)
        #expect(c1["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("bump") == true)
        #expect(try await eval(f, id, "counter") == "1")
        _ = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "remove", "id": .int(Int64(w1id))])

        // Page protection, 512 bytes (beyond any hardware watchpoint): the store to big[40].
        // Other writes to the same page (counter, go) fault and are continued transparently.
        let w2 = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "set", "address": .string(big.hex),
                                                        "address_space": "static", "size": 512, "kind": "write", "method": "page"])
        let w2id = try #require(w2["id"]?.intValue)
        #expect(w2["warning"]?.stringValue?.contains("mprotect") == true)
        let c2 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 120])
        #expect(c2["stop"]?["reason"] == "watchpoint", "\(c2)")
        #expect(c2["stop"]?["watchpoint_ids"]?.arrayValue?.first?.intValue == w2id)
        #expect(c2["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        #expect(try await eval(f, id, "big[40]") == "75")
        #expect(try await eval(f, id, "counter") == "10", "bump's stores to the protected page went through")
        let listed = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "list"])
        #expect(listed["watchpoints"]?.arrayValue?.first { $0["id"]?.intValue == w2id }?["hit_count"] == 1)
        _ = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "remove", "id": .int(Int64(w2id))])

        // Page protection for reads: printf's load of counter.
        let w3 = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "set", "address": "counter", "size": 4,
                                                        "kind": "read", "method": "page"])
        let c3 = try await call(f, "debug_continue", ["debug_id": did, "timeout": 120])
        #expect(c3["stop"]?["reason"] == "watchpoint", "\(c3)")
        #expect(c3["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        _ = try await call(f, "debug_watchpoint", ["debug_id": did, "action": "remove", "id": w3["id"]!])
        let end = try await call(f, "debug_continue", ["debug_id": did, "timeout": 60])
        #expect(end["state"] == "exited")
        #expect(end["stdout_tail"]?.stringValue?.contains("78 10") == true)
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func archivesSurviveRelease() async throws {
        let f = try await Self.fixture(projects: true)
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let bid: JSONValue = .string(f.binaryID)
        let (id, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let did: JSONValue = .string(id)
        _ = try await call(f, "debug_breakpoint", ["debug_id": did, "action": "set", "address": "bump", "log": "n"])
        let t = try await call(f, "debug_trace", ["debug_id": did, "action": "run", "mode": "functions", "functions": ["pick", "bump"], "timeout": 60])
        #expect(t["reason"] == "exited")
        let cov = try await call(f, "debug_trace", ["debug_id": did, "action": "coverage"])
        let unique = try #require(cov["unique_addresses"]?.intValue)
        #expect(unique == 2)

        // Explicit file export.
        let file = f.dir.appendingPathComponent("run.seetrace.json")
        let saved = try await call(f, "debug_trace", ["debug_id": did, "action": "save", "output_path": .string(file.path)])
        #expect(saved["addresses"]?.intValue == unique)
        let a = try DebugArchive.read(from: file)
        #expect(a.events.filter { $0.kind == .function }.count == 11)
        #expect(a.log.count == 5)
        #expect(a.callGraph.contains { $0.caller == "main" && $0.callee == "bump" && $0.calls == 5 })

        // Released sessions are archived into the project automatically.
        let killed = try await call(f, "debug_kill", ["debug_id": did])
        let name = try #require(killed["archive"]?["name"]?.stringValue)
        #expect(DebuggerManager.shared.session(id) == nil)
        let list = try await call(f, "debug_trace", ["action": "archives", "binary_id": bid])
        #expect(list["archives"]?.arrayValue?.contains(.string(name)) == true)
        let loaded = try await call(f, "debug_trace", ["action": "load", "binary_id": bid, "name": .string(name)])
        #expect(loaded["unique_addresses"]?.intValue == unique)
        #expect(loaded["log_count"] == 5)
        #expect(loaded["functions"]?.arrayValue?.count == 2)

        // Merge into a new session: addresses are re-slid to the new process.
        let (id2, _) = try await P.launch(f, ["break": ["main"], "timeout": 30])
        let merged = try await call(f, "debug_trace", ["action": "load", "debug_id": .string(id2), "path": .string(file.path)])
        #expect(merged["imported"]?["new_addresses"]?.intValue == unique)
        let d2 = try #require(DebuggerManager.shared.session(id2))
        let bump = try #require(f.session.program.resolve("bump"))
        #expect(await d2.coverageStaticAddresses().contains(bump))
        _ = try await call(f, "debug_trace", ["action": "archives", "binary_id": bid, "name": .string(name), "delete": true])
        let after = try await call(f, "debug_trace", ["action": "archives", "binary_id": bid])
        #expect(after["archives"]?.arrayValue?.contains(.string(name)) != true)
        _ = try await call(f, "debug_kill", ["debug_id": .string(id2)])
    }

    @Test func stepBackRestoresVectorRegisters() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, _) = try await P.launch(f, ["break": ["scale"], "timeout": 30])
        let did: JSONValue = .string(id)
        let reg = "\(f.session.image.architecture)".contains("x86") ? "xmm0" : "v0"
        let readName = reg == "v0" ? "d0" : reg
        func readReg() async throws -> String? {
            let v = try await call(f, "debug_evaluate", ["debug_id": did, "expression": .string("$\(readName)"), "run_code": false])
            return v["value"]?.stringValue ?? v["summary"]?.stringValue
        }
        let before = try #require(try await readReg())
        _ = try await call(f, "debug_record", ["debug_id": did, "action": "start"])
        let out = try await call(f, "debug_step", ["debug_id": did, "kind": "out"])
        #expect(out["stop"]?["frame"]?["label"]?.stringValue?.hasPrefix("main") == true)
        #expect(try await readReg() != before, "scale returns its result in \(reg)")
        let list = try await call(f, "debug_record", ["debug_id": did, "action": "list", "limit": 1000])
        let recs = try #require(list["records"]?.arrayValue)
        #expect(recs.contains { $0["vector_registers"]?.arrayValue?.contains { $0["name"]?.stringValue == reg } == true })
        let back = try await call(f, "debug_step", ["debug_id": did, "kind": "back", "count": .int(Int64(recs.count))])
        #expect(back["restore_errors"] == nil, "\(back)")
        let after = try await readReg()
        #expect(after == before, "\(reg) after step back")
        _ = try await call(f, "debug_record", ["debug_id": did, "action": "stop", "clear": true])
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }

    @Test func stepBackRestoresOtherThreads() async throws {
        let f = try await Self.fixture()
        defer { try? FileManager.default.removeItem(at: f.dir) }
        let (id, _) = try await P.launch(f, ["break": ["bump"], "timeout": 30])
        let did: JSONValue = .string(id)
        let threads = try await call(f, "debug_threads", ["debug_id": did])
        let other = try #require(threads["threads"]?.arrayValue?.first { $0["selected"] == false }?["thread_id"])
        let reg = "\(f.session.image.architecture)".contains("x86") ? "rbx" : "x9"
        func readReg() async throws -> UInt64? {
            let r = try await call(f, "debug_registers", ["debug_id": did, "thread_id": other, "names": .array([.string(reg)])])
            return P.hex(r["registers"]?.arrayValue?.first?["u64"])
        }
        let before = try #require(try await readReg())

        _ = try await call(f, "debug_record", ["debug_id": did, "action": "start"])
        _ = try await call(f, "debug_step", ["debug_id": did, "kind": "instruction", "count": 2])
        let recs = try await call(f, "debug_record", ["debug_id": did, "action": "list"])
        #expect(recs["records"]?.arrayValue?.first?["threads"]?.arrayValue?.isEmpty == false, "the first record carries the other threads")
        // Change the other thread behind the recorder's back; step back puts it back.
        _ = try await eval(f, id, "$\(reg) = 0x1234", thread: other)
        #expect(try await readReg() == 0x1234)
        let back = try await call(f, "debug_step", ["debug_id": did, "kind": "back", "count": 2])
        #expect(back["restore_errors"] == nil, "\(back)")
        #expect(try await readReg() == before)
        _ = try await call(f, "debug_record", ["debug_id": did, "action": "stop", "clear": true])
        _ = try await call(f, "debug_kill", ["debug_id": did])
    }
}
