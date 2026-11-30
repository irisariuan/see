import Testing
import Foundation
@testable import SeeCore
@testable import SeeTools

/// JavaScriptCore scripting: the `see` API, error propagation, limits and the run_script tool.
@Suite(.serialized) struct ScriptTests {
    static func engine() -> ScriptEngine { ScriptEngine(workspace: Workspace(projectsDirectory: nil)) }

    @Test func openCountDecompileRenameUndo() async throws {
        let e = Self.engine()
        let r = await e.run("""
            const b = see.open('/bin/ls', { arch: 'arm64e', wait: 120 });
            const fns = b.functions();
            const main = b.resolve('main').address;
            const dec = b.decompile('main');
            const before = b.function(main).name;
            b.rename(main, 'script_main');
            const renamed = b.resolve('script_main').address;
            b.undo();
            const after = b.function(main).name;
            console.log('functions', fns.length);
            return { count: fns.length, main, renamed, before, after, lines: dec.total_lines, hasBody: dec.code.includes('{'), id: b.id };
            """, options: .init(timeout: 180))
        #expect(r.error == nil, "\(String(describing: r.error))")
        let v = r.value
        #expect((v["count"]?.intValue ?? 0) >= 40, "/bin/ls has ~50 non-stub functions")
        #expect(v["main"] == v["renamed"])
        #expect(v["before"] == v["after"])
        #expect(v["after"] != "script_main")
        #expect((v["lines"]?.intValue ?? 0) > 3)
        #expect(v["hasBody"] == true)
        #expect(r.toolCalls >= 7)
        #expect(r.untrustedContent)
        #expect(r.logs.first?.message.hasPrefix("functions ") == true)
    }

    @Test func toolWrappersAndCurrentBinary() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        let open = try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let r = await ScriptEngine(registry: reg).run("""
            const info = see.tools.binary_info({});          // binary_id defaults to see.binary
            const conv = see.tools.int_convert({ value: '0xffffffff', size: 4 });
            const cur = see.current();
            return { arch: info.architecture, signed: conv.signed, same: cur.id === see.binary, args: see.args,
                     selectedAddress: see.selectedAddress,
                     hex: [see.hex(255), see.hex(0x100000000n), see.hex('4096')], names: see.toolNames().includes('decompile') };
            """, options: .init(binaryID: id, selectedAddress: "0x1000", args: ["a", 2]))
        #expect(r.error == nil, "\(String(describing: r.error))")
        #expect(r.value["arch"] == "arm64e")
        #expect(r.value["signed"] == "-1")
        #expect(r.value["same"] == true)
        #expect(r.value["args"] == ["a", 2])
        #expect(r.value["selectedAddress"] == "0x1000")
        #expect(r.value["hex"] == ["0xff", "0x100000000", "0x1000"])
        #expect(r.value["names"] == true)
    }

    @Test func toolErrorsBecomeExceptions() async {
        let e = Self.engine()
        let caught = await e.run("""
            try { see.call('decompile', { binary_id: 'nope', address: 'main' }); 'no error' }
            catch (err) { ({ name: err.name, code: err.code, msg: err.message, rem: err.remediation, isErr: err instanceof see.SeeError }) }
            """)
        #expect(caught.error == nil)
        #expect(caught.value["name"] == "SeeError")
        #expect(caught.value["code"] == "invalid_argument")
        #expect(caught.value["msg"]?.stringValue?.contains("binary_id") == true)
        #expect(caught.value["rem"]?.stringValue?.isEmpty == false)
        #expect(caught.value["isErr"] == true)

        let uncaught = await e.run("console.log('before');\nsee.call('no_such_tool', {});")
        #expect(uncaught.error?.code == "invalid_argument")
        #expect(uncaught.error?.remediation != nil)
        #expect(uncaught.error?.line == 2)
        #expect(uncaught.logs.map(\.message) == ["before"])

        let thrown = await e.run("throw new TypeError('bad thing')")
        #expect(thrown.error?.code == "exception")
        #expect(thrown.error?.name == "TypeError")
        #expect(thrown.error?.message == "bad thing")

        let syntax = await e.run("let = = 1")
        #expect(syntax.error?.code == "syntax_error")

        let nested = await e.run("see.call('run_script', { code: '1' })")
        #expect(nested.error?.code == "invalid_argument")
    }

    @Test func timeoutStopsScript() async {
        let e = Self.engine()
        let start = Date()
        // Swallowing the exception does not help: the run still reports the timeout.
        let r = await e.run("let n = 0; for (;;) { try { see.checkCancelled(); n++; } catch (e) { if (n > 0) break; } } n",
                            options: .init(timeout: 0.5))
        #expect(r.error?.code == "timeout")
        #expect(Date().timeIntervalSince(start) < 3)
        // The engine is still usable afterwards.
        let ok = await e.run("1 + 1")
        #expect(ok.value == 2)
    }

    @Test func pureLoopIsAbandoned() async {
        let e = Self.engine()
        let start = Date()
        let r = await e.run("for (;;) {}", options: .init(timeout: 0.3))
        #expect(r.error?.code == "timeout")
        #expect(Date().timeIntervalSince(start) < 0.3 + ScriptEngine.grace + 1.5)
        let ok = await e.run("'still alive'")
        #expect(ok.value == "still alive")
    }

    @Test func cancellation() async {
        let e = Self.engine()
        let task = Task { await e.run("for (;;) { see.checkCancelled() }", options: .init(timeout: 60)) }
        try? await Task.sleep(for: .milliseconds(200))
        task.cancel()
        let r = await task.value
        #expect(r.error?.code == "cancelled")
    }

    @Test func consoleCaptureAndOutputCap() async {
        let e = Self.engine()
        let r = await e.run("""
            console.log('hello', 42, { a: 1 }, [1, 2], 5n, undefined);
            console.warn('careful');
            console.error(new Error('boom'));
            console.info('info'); console.debug('dbg');
            """)
        #expect(r.error == nil)
        #expect(r.logs.map(\.level) == [.log, .warn, .error, .info, .debug])
        #expect(r.logs.first?.message == #"hello 42 {"a":1} [1,2] 5n undefined"#)
        #expect(r.logs[2].message == "Error: boom")
        #expect(r.value == .null)

        let streamed = Locked<[String]>([])
        let capped = await e.run("for (let i = 0; i < 1000; i++) console.log('line ' + i); 'done'",
                                 options: .init(maxOutputBytes: 1024, onLog: { entry in streamed.withLock { $0.append(entry.message) } }))
        #expect(capped.truncated)
        #expect(capped.logs.count < 100)
        #expect(capped.logs.last?.message.contains("truncated") == true)
        #expect(capped.value == "done")
        #expect(streamed.withLock { $0.count } == 1000, "onLog sees every line")

        let big = await e.run("'x'.repeat(5000)", options: .init(maxOutputBytes: 1024))
        #expect(big.truncated)
        #expect(big.value.stringValue?.hasPrefix("<return value truncated") == true)
    }

    @Test func returnAwaitAndPromises() async {
        let e = Self.engine()
        #expect(await e.run("if (true) return 7; 8").value == 7)
        #expect(await e.run("const x = await Promise.resolve(3); return x * 2").value == 6)
        #expect(await e.run("Promise.resolve({ ok: true })").value == ["ok": true])
        let rejected = await e.run("Promise.reject(new RangeError('nope'))")
        #expect(rejected.error?.name == "RangeError")
        let never = await e.run("new Promise(() => {})")
        #expect(never.error?.message.contains("never settled") == true)
        // Fresh context per run: globals do not leak.
        _ = await e.run("var leaked = 1; const c = 2;")
        #expect(await e.run("typeof leaked").value == "undefined")
        #expect(await e.run("const c = 3; c").value == 3)
    }

    @Test func runScriptTool() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let reg = ToolRegistry(workspace: ws)
        let spec = try #require(reg.spec("run_script"))
        #expect(!spec.annotations.readOnly)
        #expect(spec.returnsTargetContent)
        let open = try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let out = try await reg.call("run_script", arguments: [
            "code": "console.log('n', see.args[0]); return see.current().functions({ max: 3 }).map(f => f.address)",
            "binary_id": .string(id), "args": ["x"],
        ])
        #expect(out.untrustedContent)
        #expect(out.structured["ok"] == true)
        #expect(out.structured["value"]?.arrayValue?.count == 3)
        #expect(out.structured["logs"]?.arrayValue?.first?["message"] == "n x")
        #expect(out.structured["error"] == .null)

        let failed = try await reg.call("run_script", arguments: ["code": "see.call('decompile', { binary_id: 'zz', address: 'main' })"])
        #expect(failed.structured["ok"] == false)
        #expect(failed.structured["error"]?["code"] == "invalid_argument")
        #expect(failed.structured["error"]?["remediation"] != nil)

        await #expect(throws: SeeError.self) { _ = try await reg.call("run_script", arguments: ["code": "1", "binary_id": "nope"]) }
    }
}
