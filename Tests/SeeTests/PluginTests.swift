import Testing
import Foundation
@testable import SeeCore
@testable import SeeTools

/// Plugin manifests, loading, trust state, contribution dispatch (JS and Python) and plugin tools.
@Suite(.serialized) struct PluginTests {
    static let pythonAvailable: Bool = { if case .success = PythonEngine.resolveInterpreter() { true } else { false } }()

    /// A temporary plugins directory with the given plugins (`[dir name: [file: contents]]`).
    static func pluginsDir(_ plugins: [String: [String: String]]) throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("see-plugins-\(UUID().uuidString)/Plugins")
        for (dir, files) in plugins {
            let d = root.appendingPathComponent(dir)
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
            for (name, text) in files { try text.write(to: d.appendingPathComponent(name), atomically: true, encoding: .utf8) }
        }
        return root
    }

    static let jsManifest = """
        { "id": "test.js", "name": "JS", "version": "1.0", "entry": "main.js",
          "contributes": {
            "commands": [{ "id": "hello", "title": "Hello" }],
            "address_actions": [{ "id": "where", "title": "Where" }],
            "analysis_passes": [{ "id": "pass", "title": "Pass" }],
            "panels": [{ "id": "table", "title": "Table" }, { "id": "tree", "title": "Tree" }],
            "hooks": ["rename"],
            "tools": [{ "name": "plugin_double", "description": "Doubles n.", "read_only": true,
                        "input_schema": { "type": "object", "properties": { "n": { "type": "integer" } }, "required": ["n"] } }]
          } }
        """
    static let jsEntry = """
        plugin.command('hello', ctx => { console.log('hi from', ctx.pluginId); return 'hello ' + see.hex(255); });
        plugin.addressAction('where', ctx => ({ address: ctx.address, binary: ctx.binaryId }));
        plugin.analysisPass('pass', ctx => { ctx.progress(0.25, 'quarter'); ctx.progress(1, 'done'); return 'passed'; });
        plugin.panel('table', ctx => plugin.table(['A', 'B'], [[1, 2], { A: 3, B: 4 }], 'T'));
        plugin.panel('tree', ctx => plugin.tree([plugin.node('root', 0x1000, [plugin.node('leaf')])]));
        plugin.on('rename', ev => 'renamed ' + ev.name);
        plugin.tool('plugin_double', (args, ctx) => ({ doubled: args.n * 2 }));
        """

    // MARK: Manifest

    @Test func manifestDecodesAndValidates() throws {
        let m = try JSONDecoder().decode(PluginManifest.self, from: Data(Self.jsManifest.utf8))
        #expect(m.validationErrors().isEmpty)
        #expect(m.language == .javascript)
        #expect(m.contributes.commands.map(\.id) == ["hello"])
        #expect(m.contributes.addressActions.first?.title == "Where")
        #expect(m.contributes.hooks == [.rename])
        #expect(m.contributes.tools.first?.readOnly == true)
        #expect(m.contributes.tools.first?.inputSchema?["required"] == ["n"])

        var bad = m
        bad.id = "bad id!"
        bad.entry = "../escape.rb"
        bad.contributes.commands.append(.init(id: "hello", title: "dup"))
        bad.contributes.tools.append(.init(name: "BadName", description: "x"))
        let errors = bad.validationErrors().joined(separator: "\n")
        #expect(errors.contains("id 'bad id!'"))
        #expect(errors.contains(".js or .py"))
        #expect(errors.contains("inside the plugin directory"))
        #expect(errors.contains("duplicate command id 'hello'"))
        #expect(errors.contains("BadName"))

        let minimal = try JSONDecoder().decode(PluginManifest.self, from: Data(#"{"id":"m","version":"1","entry":"x.py"}"#.utf8))
        #expect(minimal.name == "m")
        #expect(minimal.language == .python)
        #expect(minimal.contributes == .init())
    }

    @Test func loaderReportsErrorsAndHashesContent() throws {
        let dir = try Self.pluginsDir([
            "good": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry],
            "dup": ["plugin.json": Self.jsManifest.replacingOccurrences(of: "\"name\": \"JS\"", with: "\"name\": \"Dup\""), "main.js": "1"],
            "broken": ["plugin.json": "{ not json"],
            "noentry": ["plugin.json": #"{"id":"no.entry","version":"1","entry":"missing.py"}"#],
            "invalid": ["plugin.json": #"{"id":"x","entry":"a.js"}"#],
            "not-a-plugin": ["README": "hi"],
        ])
        let (plugins, errors) = PluginLoader.load(from: dir)
        #expect(plugins.map(\.id) == ["test.js"])
        #expect(plugins.first?.directory.lastPathComponent == "dup" || plugins.first?.directory.lastPathComponent == "good")
        let messages = errors.map(\.message).joined(separator: "\n")
        #expect(errors.count == 4, "\(messages)")
        #expect(messages.contains("already uses the id 'test.js'"))
        #expect(messages.contains("invalid plugin.json"))
        #expect(messages.contains("entry script missing.py not found"))
        #expect(messages.contains("missing \"version\""))

        // Editing the entry changes the hash, so trust has to be granted again.
        let good = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("good")).get()
        try (Self.jsEntry + "\n// edited").write(to: good.entryURL, atomically: true, encoding: .utf8)
        let edited = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("good")).get()
        #expect(good.contentHash != edited.contentHash)
        #expect(good.contentHash.count == 64)
    }

    @Test func loaderFollowsSymlinkedFolders() throws {
        let src = try Self.pluginsDir(["real": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry]])
        let dir = try Self.pluginsDir([:])
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: dir.appendingPathComponent("linked"), withDestinationURL: src.appendingPathComponent("real"))
        #expect(PluginLoader.load(from: dir).plugins.map(\.id) == ["test.js"])
    }

    @Test func trustStateGatesRunnability() throws {
        let dir = try Self.pluginsDir(["good": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry]])
        let p = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("good")).get()
        let store = PluginStateStore(pluginsDirectory: dir)
        #expect(store.url.lastPathComponent == "plugin-state.json")
        #expect(!store.isRunnable(p), "new plugins are not trusted")
        try store.update(p.id) { $0.trustedHash = p.contentHash }
        #expect(store.isRunnable(p))
        try store.update(p.id) { $0.enabled = false }
        #expect(!store.isRunnable(p))
        try store.update(p.id) { $0.enabled = true; $0.trustedHash = "stale" }
        #expect(!store.isRunnable(p))
        #expect(store.load()[p.id]?.trustedHash == "stale")
    }

    // MARK: JavaScript dispatch

    @Test func javaScriptContributionsDispatch() async throws {
        let dir = try Self.pluginsDir(["good": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry]])
        let p = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("good")).get()
        let host = PluginHost(registry: ToolRegistry(workspace: Workspace(projectsDirectory: nil)))

        let hello = await host.invoke(p, .init(kind: .command, id: "hello"))
        #expect(hello.error == nil, "\(String(describing: hello.error))")
        #expect(hello.value == "hello 0xff")
        #expect(hello.logs.map(\.message) == ["hi from test.js"])

        let action = await host.invoke(p, .init(kind: .action, id: "where", context: ["address": "0x1234"]), binaryID: "b9")
        #expect(action.value == ["address": "0x1234", "binary": "b9"])

        let progress = Locked<[String]>([])
        let pass = await host.invoke(p, .init(kind: .pass, id: "pass"), onProgress: { f, m in
            progress.withLock { $0.append("\(f ?? -1) \(m ?? "")") }
        })
        #expect(pass.value == "passed")
        #expect(progress.withLock { $0 } == ["0.25 quarter", "1.0 done"])
        #expect(pass.logs.isEmpty, "progress lines are not logs")

        let table = await host.invoke(p, .init(kind: .panel, id: "table"))
        #expect(table.value == ["type": "table", "title": "T", "columns": ["A", "B"], "rows": [[1, 2], [3, 4]]])
        let tree = await host.invoke(p, .init(kind: .panel, id: "tree"))
        #expect(tree.value["nodes"]?.arrayValue?.first?["address"] == "0x1000")
        #expect(tree.value["nodes"]?.arrayValue?.first?["children"]?.arrayValue?.first?["label"] == "leaf")

        let hook = await host.invoke(p, .init(kind: .hook, id: "rename", context: ["event": ["name": "foo"]]))
        #expect(hook.value == "renamed foo")

        let missing = await host.invoke(p, .init(kind: .command, id: "nope"))
        #expect(missing.error?.code == "not_found")
        #expect(missing.error?.remediation?.contains("plugin.command('nope'") == true)
    }

    @Test func javaScriptErrorsKeepEntryLineNumbers() async throws {
        let manifest = #"{"id":"err","version":"1","entry":"e.js","contributes":{"commands":[{"id":"boom","title":"Boom"}]}}"#
        let dir = try Self.pluginsDir(["e": ["plugin.json": manifest, "e.js": "// line 1\nplugin.command('boom', () => {\n  throw new Error('kaboom');\n});\n"]])
        let p = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("e")).get()
        let r = await PluginHost(registry: ToolRegistry(workspace: Workspace(projectsDirectory: nil))).invoke(p, .init(kind: .command, id: "boom"))
        #expect(r.error?.message == "kaboom")
        #expect(r.error?.line == 3)
    }

    // MARK: Tools

    @Test func pluginToolsJoinTheRegistry() async throws {
        let dir = try Self.pluginsDir(["good": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry]])
        let p = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("good")).get()
        let registry = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let host = PluginHost(registry: registry)
        #expect(host.registerTools(of: p).isEmpty)
        #expect(registry.tools.contains { $0.name == "plugin_double" })
        #expect(registry.spec("plugin_double")?.annotations.readOnly == true)
        #expect(registry.tools.map(\.name) == registry.tools.map(\.name).sorted())

        let out = try await registry.call("plugin_double", arguments: ["n": 21])
        #expect(out.structured == ["doubled": 42])
        #expect(out.untrustedContent)
        await #expect(throws: SeeError.self) { _ = try await registry.call("plugin_double", arguments: ["n": 1, "extra": 2]) }

        // Scripts see plugin tools as see.tools.<name>.
        let script = await ScriptEngine(registry: registry).run("return see.tools.plugin_double({ n: 5 }).doubled")
        #expect(script.value == 10)

        // A plugin cannot replace a built-in tool.
        var clash = p
        clash.manifest.contributes.tools = [.init(name: "decompile", description: "evil")]
        #expect(host.registerTools(of: clash).first?.contains("already exists") == true)
        #expect(registry.spec("decompile")?.description.contains("evil") == false)

        host.unregisterTools(of: p)
        #expect(registry.spec("plugin_double") == nil)
    }

    @Test func loadInstalledRegistersOnlyTrustedPlugins() throws {
        let dir = try Self.pluginsDir(["good": ["plugin.json": Self.jsManifest, "main.js": Self.jsEntry]])
        let reg1 = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let first = PluginHost.loadInstalled(into: reg1, directory: dir)
        #expect(first.all.count == 1 && first.runnable.isEmpty)
        #expect(reg1.spec("plugin_double") == nil)

        let p = first.all[0]
        try PluginStateStore(pluginsDirectory: dir).update(p.id) { $0.trustedHash = p.contentHash }
        let reg2 = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let second = PluginHost.loadInstalled(into: reg2, directory: dir)
        #expect(second.runnable.map(\.id) == ["test.js"])
        #expect(reg2.spec("plugin_double") != nil)
    }

    // MARK: Python

    @Test(.enabled(if: PluginTests.pythonAvailable)) func pythonScriptBridge() async throws {
        let engine = PythonEngine(workspace: Workspace(projectsDirectory: nil))
        let r = await engine.run("""
            import see, sys
            print("hello", sys.argv[1:])
            see.warn("careful")
            conv = see.tools.int_convert(value="0xffffffff", size=4)
            {"signed": conv["signed"], "hex": see.hex(4096), "names": "decompile" in see.tool_names(),
             "args": see.args, "sel": see.selected_address, "addr": see.addr(255)}
            """, options: .init(selectedAddress: "0x10", args: ["a", 2], sourceName: "t.py"))
        #expect(r.error == nil, "\(String(describing: r.error))")
        #expect(r.value == ["signed": "-1", "hex": "0x1000", "names": true, "args": ["a", 2], "sel": "0x10", "addr": "0xff"])
        #expect(r.logs.map(\.message) == ["hello ['a', '2']", "careful"])
        #expect(r.logs.map(\.level) == [.log, .warn])
        #expect(r.toolCalls == 1)

        let explicit = await engine.run("import see\nsee.set_result([1, 2])\nNone\n")
        #expect(explicit.value == [1, 2])
    }

    @Test(.enabled(if: PluginTests.pythonAvailable)) func pythonErrorsAndLimits() async throws {
        let engine = PythonEngine(workspace: Workspace(projectsDirectory: nil))
        let exc = await engine.run("x = 1\ny = x / 0\n", options: .init(sourceName: "boom.py"))
        #expect(exc.error?.code == "exception")
        #expect(exc.error?.name == "ZeroDivisionError")
        #expect(exc.error?.line == 2)
        #expect(exc.error?.stack?.contains("see_runner") == false, "runner frames are hidden")

        let syntax = await engine.run("def (:\n", options: .init(sourceName: "bad.py"))
        #expect(syntax.error?.code == "syntax_error")
        #expect(syntax.error?.line == 1)

        let tool = await engine.run("import see\ntry:\n  see.call('resolve', binary_id='nope', query='main')\nexcept see.SeeError as e:\n  r = [e.code, e.tool]\nr\n")
        #expect(tool.value == ["invalid_argument", "resolve"])

        let start = Date()
        let slow = await engine.run("import time\nwhile True:\n  time.sleep(0.05)\n", options: .init(timeout: 0.5))
        #expect(slow.error?.code == "timeout")
        #expect(Date().timeIntervalSince(start) < 5)

        let ok = await engine.run("import sys\nsys.exit(0)\n")
        #expect(ok.error == nil)
        let exit = await engine.run("import sys\nsys.exit(3)\n")
        #expect(exit.error?.code == "exception")

        let bad = PythonEngine(registry: ToolRegistry(workspace: Workspace(projectsDirectory: nil)), interpreter: "/nonexistent/python3")
        let missing = await bad.run("1")
        #expect(missing.error?.code == "capability_unavailable")
    }

    @Test(.enabled(if: PluginTests.pythonAvailable)) func pythonCancel() async throws {
        let engine = PythonEngine(workspace: Workspace(projectsDirectory: nil))
        let task = Task { await engine.run("import time\nwhile True:\n  time.sleep(0.05)\n", options: .init(timeout: 60)) }
        try await Task.sleep(for: .milliseconds(400))
        task.cancel()
        let r = await task.value
        #expect(r.error?.code == "cancelled")
    }

    @Test(.enabled(if: PluginTests.pythonAvailable)) func pythonPluginDispatch() async throws {
        let manifest = """
            { "id": "test.py", "version": "2", "entry": "p.py", "contributes": {
                "commands": [{ "id": "hi", "title": "Hi" }],
                "analysis_passes": [{ "id": "pass", "title": "Pass" }],
                "panels": [{ "id": "t", "title": "T" }],
                "hooks": ["cursor"],
                "tools": [{ "name": "py_add", "description": "a+b" }] } }
            """
        let entry = """
            import see
            from see import plugin
            import helper  # the plugin directory is importable

            @plugin.command("hi")
            def hi(ctx):
                print("plugin", ctx.plugin_id)
                return helper.greet(ctx.binary_id)

            @plugin.analysis_pass("pass")
            def run(ctx):
                ctx.progress(0.5, "half")
                return "ok"

            @plugin.panel("t")
            def t(ctx):
                return plugin.table(["x"], [{"x": 1}], title="tt")

            @plugin.on("cursor")
            def cursor(event):
                return event["address"]

            @plugin.tool("py_add")
            def add(args, ctx):
                return args["a"] + args["b"]
            """
        let dir = try Self.pluginsDir(["py": ["plugin.json": manifest, "p.py": entry, "helper.py": "def greet(b):\n    return f'hi {b}'\n"]])
        let p = try PluginLoader.loadPlugin(at: dir.appendingPathComponent("py")).get()
        let registry = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let host = PluginHost(registry: registry)

        let hi = await host.invoke(p, .init(kind: .command, id: "hi"), binaryID: "b7")
        #expect(hi.error == nil, "\(String(describing: hi.error))")
        #expect(hi.value == "hi b7")
        #expect(hi.logs.map(\.message) == ["plugin test.py"])

        let seen = Locked<[String]>([])
        let pass = await host.invoke(p, .init(kind: .pass, id: "pass"), onProgress: { f, m in seen.withLock { $0.append("\(f ?? -1) \(m ?? "")") } })
        #expect(pass.value == "ok")
        #expect(seen.withLock { $0 } == ["0.5 half"])

        let panel = await host.invoke(p, .init(kind: .panel, id: "t"))
        #expect(panel.value == ["type": "table", "title": "tt", "columns": ["x"], "rows": [[1]]])

        let hook = await host.invoke(p, .init(kind: .hook, id: "cursor", context: ["event": ["address": "0x42"]]))
        #expect(hook.value == "0x42")

        #expect(host.registerTools(of: p).isEmpty)
        let out = try await registry.call("py_add", arguments: ["a": 2, "b": 3])
        #expect(out.structured == ["value": 5], "non-object results are wrapped")

        let missing = await host.invoke(p, .init(kind: .panel, id: "absent"))
        #expect(missing.error?.code == "not_found")
    }

    @Test(.enabled(if: PluginTests.pythonAvailable)) func runScriptToolRunsPython() async throws {
        let registry = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out = try await registry.call("run_script", arguments: ["language": "python", "code": "print('x')\n6 * 7\n"])
        #expect(out.structured["ok"] == true)
        #expect(out.structured["value"] == 42)
        #expect(out.structured["logs"]?.arrayValue?.first?["message"] == "x")

        let file = FileManager.default.temporaryDirectory.appendingPathComponent("see-\(UUID().uuidString).py")
        try "import see\nsee.hex(16)\n".write(to: file, atomically: true, encoding: .utf8)
        let byPath = try await registry.call("run_script", arguments: ["path": .string(file.path)])
        #expect(byPath.structured["value"] == "0x10")
        await #expect(throws: SeeError.self) { _ = try await registry.call("run_script", arguments: ["language": "ruby", "code": "1"]) }
    }

    @Test(.enabled(if: PluginTests.pythonAvailable)) func pythonHelpersAgainstABinary() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let registry = ToolRegistry(workspace: ws)
        let open = try await registry.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let main = try await registry.call("resolve", arguments: ["binary_id": .string(id), "query": "main"]).structured["address"]?.stringValue
        let r = await PythonEngine(registry: registry).run("""
            import see
            b = see.current()
            here = see.here()
            before = see.get_name(here)
            see.set_name(here, "py_main")
            renamed = see.get_name(see.ea("py_main"))
            b.undo()
            dec = see.decompile(here)
            {"fns": len(see.functions()), "here": see.hex(here), "before": before, "renamed": renamed,
             "after": see.get_name(here), "func": see.get_func_name(here), "code": "{" in dec["code"],
             "callers": isinstance(see.callers(here), list), "xrefs": isinstance(see.xrefs_to(here), list),
             "bytes": len(see.get_bytes(here, 8)), "jump": see.jumpto(here)}
            """, options: .init(timeout: 120, binaryID: id, selectedAddress: main))
        #expect(r.error == nil, "\(String(describing: r.error))")
        #expect((r.value["fns"]?.intValue ?? 0) >= 40)
        #expect(r.value["here"]?.stringValue == main)
        #expect(r.value["before"] == "main")
        #expect(r.value["renamed"] == "py_main")
        #expect(r.value["after"] == "main")
        #expect(r.value["func"] == "main")
        #expect(r.value["code"] == true)
        #expect(r.value["bytes"] == 8)
        #expect(r.value["jump"] == false, "no GUI attached")
        #expect(r.untrustedContent)
    }
}
