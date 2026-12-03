import Testing
import Foundation
@testable import SeeCore
@testable import SeeTools

/// Notebook sessions: persistent JavaScript contexts and the Python kernel.
@Suite(.serialized) struct NotebookTests {
    @Test func javaScriptSessionKeepsGlobals() async throws {
        let e = ScriptEngine(workspace: Workspace(projectsDirectory: nil))
        let opts = ScriptOptions(timeout: 10, session: "nb1")
        let a = await e.run("var counter = 41; let label = 'x'; function bump() { return ++counter; }", options: opts)
        #expect(a.error == nil, "\(String(describing: a.error))")
        let b = await e.run("bump(); label + counter", options: opts)
        #expect(b.value == "x42", "\(b.value) \(String(describing: b.error))")
        // `see` still works on a reused context (its natives report to the current run).
        let c = await e.run("console.log('hi'); Object.keys(see.tools).length > 10", options: opts)
        #expect(c.value == true)
        #expect(c.logs.map(\.message) == ["hi"])
        // Another session and a session-less run don't see the globals.
        let d = await e.run("typeof counter", options: .init(timeout: 10, session: "nb2"))
        #expect(d.value == "undefined")
        let f = await e.run("typeof counter", options: .init(timeout: 10))
        #expect(f.value == "undefined")
        // Errors don't lose state; reset does.
        let g = await e.run("throw new Error('boom')", options: opts)
        #expect(g.error?.message.contains("boom") == true)
        #expect(await e.run("counter", options: opts).value == 42)
        e.resetSession("nb1")
        #expect(await e.run("typeof counter", options: opts).value == "undefined")
    }

    @Test func pythonKernelKeepsGlobals() async throws {
        guard case .success = PythonEngine.resolveInterpreter() else { return }
        let k = PythonKernel(registry: ToolRegistry(workspace: Workspace(projectsDirectory: nil)))
        defer { k.restart() }
        let a = await k.run("import math\nx = 20\ndef twice(v):\n    return v * 2\nprint('ready')", options: .init(timeout: 20, sourceName: "c1.py"))
        #expect(a.error == nil, "\(String(describing: a.error))")
        #expect(a.logs.map(\.message) == ["ready"])
        #expect(k.isAlive)
        let b = await k.run("twice(x) + int(math.sqrt(4))", options: .init(timeout: 20, sourceName: "c2.py"))
        #expect(b.value == 42, "\(b.value) \(String(describing: b.error))")
        let c = await k.run("raise ValueError('nope')", options: .init(timeout: 20, sourceName: "c3.py"))
        #expect(c.error?.message == "nope")
        #expect(c.error?.name == "ValueError")
        // Interrupted cell: the kernel survives.
        let d = await k.run("import time\nwhile True:\n    time.sleep(0.01)", options: .init(timeout: 0.5, sourceName: "c4.py"))
        #expect(d.error?.code == "timeout")
        let e = await k.run("x", options: .init(timeout: 20, sourceName: "c5.py"))
        #expect(e.value == 20, "\(e.value) \(String(describing: e.error))")
        k.restart()
        let f = await k.run("'x' in globals()", options: .init(timeout: 20, sourceName: "c6.py"))
        #expect(f.value == false)
    }
}
