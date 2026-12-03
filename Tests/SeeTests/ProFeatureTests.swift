import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeTools
@testable import SeeDecompiler
@testable import SeeUI

/// Function tags, IL levels and the template tools.
@Suite(.serialized) struct ProFeatureTests {
    @Test func tagNormalisationAndQuery() {
        #expect(FunctionTags.normalize([" Needs Review ", "crypto", "CRYPTO", "", "a b  c"]) == ["a-b-c", "crypto", "needs-review"])
        let q = FunctionTagQuery.split("tag:Crypto send tag:todo")
        #expect(q.tags == ["crypto", "todo"])
        #expect(q.text == "send")
        #expect(FunctionTagQuery.split("tag: plain").tags.isEmpty)
    }

    @Test func tagStoreUndoAndJSON() throws {
        let store = FunctionTags.detached()
        let a = Address(0x1000), b = Address(0x2000)
        _ = store.set(["crypto", "todo"], on: a)
        store.add(["crypto"], to: [b])
        #expect(store.tagCounts().map(\.tag) == ["crypto", "todo"])
        #expect(store.functions(withAll: ["crypto"]) == [a, b])
        #expect(store.functions(withAll: ["crypto", "todo"]) == [a])
        #expect(store.functions(withAll: [], any: ["todo"]) == [a])
        #expect(store.functions(withAll: ["cry*"]) == [a, b])
        #expect(store.functions(withAll: ["t?do"]) == [a])
        #expect(store.functions(withAll: ["*o"]) == [a, b])
        #expect(store.functions(withAll: ["cry"]).isEmpty)
        #expect(FunctionTags.tag("crypto-aes", matches: "crypto*aes"))
        #expect(!FunctionTags.tag("crypto", matches: "crypto?"))
        _ = store.rename("todo", to: "reviewed")
        #expect(store.tags(of: a) == ["crypto", "reviewed"])
        let json = store.json()
        let copy = FunctionTags.detached()
        copy.restore(json: json)
        #expect(copy.tags(of: a) == ["crypto", "reviewed"])
        #expect(copy.tags(of: b) == ["crypto"])
    }

    @Test func tagToolsUndoAndPersistence() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-tags-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let reg = ToolRegistry(workspace: Workspace(projectsDirectory: dir))
            let id = JSONValue.string(try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
                .structured["binary_id"]?.stringValue))
            let session = try #require(reg.workspace.session(id.stringValue ?? ""))
            let fns = session.program.functions().filter { $0.kind == .normal }.prefix(3).map(\.address.hex)
            #expect(fns.count == 3)
            _ = try await reg.call("tag_function", arguments: ["binary_id": id, "functions": .array(fns.map { .string($0) }), "tags": ["Crypto", "todo"]])
            let listed = try await reg.call("list_functions_by_tag", arguments: ["binary_id": id, "tags": ["crypto"]])
            #expect(listed.structured["functions"]?.arrayValue?.count == 3)
            // One edit for all three functions.
            _ = try await reg.call("undo", arguments: ["binary_id": id])
            #expect(try await reg.call("list_function_tags", arguments: ["binary_id": id]).structured["tags"]?.arrayValue?.isEmpty == true)
            _ = try await reg.call("redo", arguments: ["binary_id": id])
            _ = try await reg.call("tag_function", arguments: ["binary_id": id, "address": .string(fns[0]), "tags": ["todo"], "mode": "remove"])
            let one = try await reg.call("list_function_tags", arguments: ["binary_id": id, "address": .string(fns[0])])
            #expect(one.structured["tags"] == ["crypto"])
            let renamed = try await reg.call("rename_function_tag", arguments: ["binary_id": id, "old": "todo", "new": "reviewed"])
            #expect(renamed.structured["changed"] == 2)
            await #expect(throws: SeeError.self) {
                try await reg.call("tag_function", arguments: ["binary_id": id, "address": "0x1", "tags": ["x"]])
            }
            _ = try await reg.call("close_binary", arguments: ["binary_id": id])
        }
        // Reopen from the same projects directory: the tags come back.
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: dir))
        let id = JSONValue.string(try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
            .structured["binary_id"]?.stringValue))
        let tags = try await reg.call("list_function_tags", arguments: ["binary_id": id])
        let counts = Dictionary(uniqueKeysWithValues: (tags.structured["tags"]?.arrayValue ?? []).compactMap { t in
            t["tag"]?.stringValue.map { ($0, t["count"]?.intValue ?? 0) }
        })
        #expect(counts == ["crypto": 3, "reviewed": 2])
    }

    @Test func intermediateLanguageStages() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let id = JSONValue.string(try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
            .structured["binary_id"]?.stringValue))
        var texts: [String: String] = [:]
        for stage in ["lifted", "ssa", "mlil"] {
            let out = try await reg.call("get_il", arguments: ["binary_id": id, "address": "main", "stage": .string(stage), "limit": 5000])
            let text = try #require(out.structured["text"]?.stringValue)
            #expect(text.contains("block_0 @ "), "\(stage)")
            #expect(text.contains("call "), "\(stage)")
            #expect(out.structured["lines"]?.arrayValue?.contains { $0["kind"] == "op" && $0["address"] != nil } == true)
            texts[stage] = text
        }
        #expect(texts["ssa"]?.contains("φ(") == true, "SSA has phi nodes at joins")
        #expect(texts["lifted"]?.contains("φ(") == false)
        #expect((texts["mlil"]?.count ?? 0) < (texts["lifted"]?.count ?? 0), "simplification shrinks the listing")
        await #expect(throws: SeeError.self) {
            try await reg.call("get_il", arguments: ["binary_id": id, "address": "main", "stage": "hlil"])
        }
    }

    @Test func templateToolsRunAndApplyWithUndo() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let list = try await reg.call("list_templates", arguments: [:])
        let names = list.structured["templates"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(Set(["png", "zip", "macho-header", "elf-header"]).isSubset(of: Set(names)))
        let id = JSONValue.string(try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
            .structured["binary_id"]?.stringValue))
        let run = try await reg.call("run_template", arguments: ["binary_id": id, "template": "macho-header", "depth": 2])
        #expect(run.structured["error"] == nil, "\(run.structured)")
        let top = run.structured["fields"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(top.contains("header"))
        let session = try #require(reg.workspace.session(id.stringValue ?? ""))
        func dataCount() async throws -> Int {
            try await reg.call("list_data_items", arguments: ["binary_id": id]).structured["total"]?.intValue ?? -1
        }
        let before = try await dataCount()
        let applied = try await reg.call("apply_template", arguments: ["binary_id": id, "template": "macho-header", "name_prefix": "mh"])
        #expect((applied.structured["defined"]?.intValue ?? 0) > 10)
        #expect(try await dataCount() > before)
        #expect(session.program.resolve("mh_header") != nil)
        _ = try await reg.call("undo", arguments: ["binary_id": id])
        #expect(try await dataCount() == before, "one undo reverts the whole apply")
        #expect(session.program.resolve("mh_header") == nil)
        // Inline source and a template error.
        let inline = try await reg.call("run_template", arguments: ["binary_id": id, "source": "uint magic <format=hex>; Assert(magic == 0, \"nope\");", "scope": "file"])
        #expect(inline.structured["fields"]?.arrayValue?.count == 1)
        #expect(inline.structured["error"]?.stringValue?.contains("nope") == true)
    }
}
