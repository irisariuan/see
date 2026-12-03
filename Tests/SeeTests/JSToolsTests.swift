import Testing
import Foundation
@testable import SeeTools
@testable import SeeCore
@testable import SeeJS

/// The js_* MCP tools over a small Electron app on disk.
@Suite struct JSToolsTests {
    static func makeApp() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-js-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        for (name, text) in JSAnalysisTests.electronApp {
            try Data(text.utf8).write(to: dir.appendingPathComponent(name))
        }
        try Data(JSAnalysisTests.webpack5.utf8).write(to: dir.appendingPathComponent("bundle.js"))
        return dir
    }

    @Test func tools() async throws {
        let dir = try Self.makeApp()
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("js_open", arguments: ["path": .string(dir.path)])
        let id = try #require(open.structured["js_id"]?.stringValue)
        #expect(open.structured["files"]?.intValue == 4)
        #expect(open.structured["main_entry"]?.stringValue == "main.js")
        #expect(open.untrustedContent)

        let mods = try await r.call("js_modules", arguments: ["js_id": .string(id), "bundled_only": true])
        #expect(mods.structured["total"]?.intValue == 3)
        let one = try await r.call("js_modules", arguments: ["js_id": .string(id), "module": "bundle.js#123"])
        #expect(one.structured["exports"]?.arrayValue?.compactMap(\.stringValue) == ["default", "helper"])
        #expect(one.structured["dependencies"]?.arrayValue?.first?["resolved"]?.stringValue == "bundle.js#456")

        let syms = try await r.call("js_symbols", arguments: ["js_id": .string(id), "kind": "functions", "file": "main.js"])
        let names = syms.structured["symbols"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(names.contains("createWindow") && names.contains("ipc.handle callback"))

        let strings = try await r.call("js_symbols", arguments: ["js_id": .string(id), "kind": "strings", "query": "file:"])
        #expect((strings.structured["total"]?.intValue ?? 0) >= 2)

        let x = try await r.call("js_xrefs", arguments: ["js_id": .string(id), "file": "main.js", "line": 4, "column": 10])
        let res = try #require(x.structured["results"]?.arrayValue?.first)
        #expect(res["name"]?.stringValue == "createWindow" && res["kind"]?.stringValue == "function")

        let byName = try await r.call("js_xrefs", arguments: ["js_id": .string(id), "name": "ipc"])
        #expect(byName.structured["total_references"]?.intValue == 3)

        let ipc = try await r.call("js_ipc_map", arguments: ["js_id": .string(id)])
        #expect(ipc.structured["channels"]?.arrayValue?.contains { $0["channel"]?.stringValue == "file:open" && $0["linked"]?.boolValue == true } == true)
        #expect(ipc.structured["unlinked"]?.arrayValue?.compactMap(\.stringValue).contains("orphan") == true)
        #expect((ipc.structured["sinks"]?.arrayValue?.count ?? 0) >= 5)

        let src = try await r.call("js_source", arguments: ["js_id": .string(id), "module": "bundle.js#456"])
        #expect(src.structured["text"]?.stringValue?.contains("e.exports = {") == true)

        await #expect(throws: SeeError.self) { _ = try await r.call("js_modules", arguments: ["js_id": "nope"]) }
    }
}
