import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// Pseudocode editing (local renames, comments) and tagged bookmarks.
@Suite(.serialized) struct EditorTests {
    @Test func localRenamesOverlayPseudocodeAndUndo() throws {
        let p = try EngineTests.analysed()
        let d = Decompiler(program: p)
        let main = try #require(p.resolve("main"))
        let first = try d.decompile(main)
        let v = try #require(first.lines.flatMap(\.tokens).first { $0.kind == .variable || $0.kind == .parameter })
        p.apply(.renameLocal(function: main, original: v.text, name: "renamed_var"))
        let second = try d.decompile(main)
        let toks = second.lines.flatMap(\.tokens)
        #expect(!toks.contains { ($0.kind == .variable || $0.kind == .parameter) && $0.text == v.text })
        let r = try #require(toks.first { $0.text == "renamed_var" })
        #expect(r.originalText == v.text && r.baseName == v.text && r.isRenamable)
        p.undo()
        #expect(try d.decompile(main).lines.flatMap(\.tokens).contains { $0.text == v.text })
    }

    @Test func commentsAppearAndDisappear() throws {
        let p = try EngineTests.analysed()
        let d = Decompiler(program: p)
        let main = try #require(p.resolve("main"))
        let anchor = try #require(try d.decompile(main).lines.lazy.compactMap { $0.tokens.first { $0.address != nil }?.address }.dropFirst(3).first)
        p.apply(.comment(anchor, "see-test-comment"))
        #expect(try d.decompile(main).text.contains("see-test-comment"))
        p.apply(.comment(anchor, nil))
        #expect(!(try d.decompile(main).text.contains("see-test-comment")))
    }

    @Test func taggedBookmarks() throws {
        let p = try EngineTests.analysed()
        let main = try #require(p.resolve("main"))
        p.apply(.bookmark(main, BookmarkEntry(note: "entry", tags: ["Crypto", " todo ", "crypto", "needs review"])))
        #expect(p.bookmark(at: main)?.tags == ["crypto", "todo", "needs-review"])
        #expect(p.bookmarkTags().map(\.tag).sorted() == ["crypto", "needs-review", "todo"])
        p.undo()
        #expect(p.bookmark(at: main) == nil)
    }

    @Test func bookmarksAndLocalsPersist() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: "see-store-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: dir) }
        let p = try EngineTests.analysed()
        let main = try #require(p.resolve("main"))
        do {
            let store = try ProjectStore(url: dir)
            store.attach(to: p)
            p.apply(.bookmark(main, BookmarkEntry(note: "n", tags: ["a", "b"])))
            p.apply(.renameLocal(function: main, original: "uVar1", name: "count"))
            store.flush()
        }
        let q = try EngineTests.analysed()
        try ProjectStore(url: dir).load(into: q)
        #expect(q.bookmark(at: main) == BookmarkEntry(note: "n", tags: ["a", "b"]))
        #expect(q.localNames(function: main) == ["uVar1": "count"])
    }

    @Test func toolsExposeTagsAndVariableRenames() async throws {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": "/bin/ls", "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        _ = try await r.call("bookmark", arguments: ["binary_id": id, "address": "main", "note": "x", "tags": ["net", "todo"]])
        _ = try await r.call("bookmark", arguments: ["binary_id": id, "address": "0x100000000", "tags": ["todo"]])
        let todo = try await r.call("list_bookmarks", arguments: ["binary_id": id, "tags": ["todo"]])
        #expect(todo.structured["bookmarks"]?.arrayValue?.count == 2)
        let net = try await r.call("list_bookmarks", arguments: ["binary_id": id, "tags": ["todo", "net"]])
        #expect(net.structured["bookmarks"]?.arrayValue?.count == 1)
        let tags = try await r.call("list_bookmark_tags", arguments: ["binary_id": id])
        #expect(tags.structured["tags"]?.arrayValue?.first?.objectValue?["tag"] == "todo")
        // Updating the note keeps existing tags.
        _ = try await r.call("bookmark", arguments: ["binary_id": id, "address": "main", "note": "y"])
        let again = try await r.call("list_bookmarks", arguments: ["binary_id": id, "tags": ["net"]])
        #expect(again.structured["bookmarks"]?.arrayValue?.first?.objectValue?["note"] == "y")

        let dec = try await r.call("decompile", arguments: ["binary_id": id, "address": "main"])
        let text = dec.structured["code"]?.stringValue ?? ""
        let v = try #require(text.firstMatch(of: /\b([ui]Var\d+|param_\d+)\b/)).1
        _ = try await r.call("rename_variable", arguments: ["binary_id": id, "address": "main", "variable": .string(String(v)), "new_name": "agent_named"])
        let dec2 = try await r.call("decompile", arguments: ["binary_id": id, "address": "main"])
        #expect((dec2.structured["code"]?.stringValue ?? "").contains("agent_named"))
    }
}
