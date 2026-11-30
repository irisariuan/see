import Testing
import Foundation
import AppKit
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeUI
import SeeEmulator

/// Pseudocode editing (local renames, comments) and tagged bookmarks.
@Suite(.serialized) struct EditorTests {
    @MainActor
    @Test(arguments: [false, true])
    func pseudocodeGutterIsClippedToItsColumn(showLineNumbers: Bool) {
        let editor = PseudocodeEditorView(frame: NSRect(x: 0, y: 0, width: 640, height: 400))
        editor.showLineNumbers = showLineNumbers
        editor.layoutSubtreeIfNeeded()

        #expect(editor.gutter.clipsToBounds)
        #expect(editor.gutter.frame.width > 0)
        #expect(editor.gutter.frame.maxX == editor.scrollView.frame.minX)
        #expect(editor.scrollView.frame.maxX == editor.bounds.maxX)
    }

    @MainActor
    @Test func pseudocodeBreakpointsUseLinkedInstructionsAndStopEmulation() throws {
        let (program, symbols) = try TypeTests.symbols()
        let entry = try #require(symbols["get_global"])
        let function = try #require(program.function(at: entry))
        let stop = try #require(function.blocks.flatMap(\.instructionAddresses).sorted().dropFirst().first)
        let model = DocumentModel(session: Session(id: "editor-breakpoints", program: program, store: nil))
        let line = CodeLine(indent: 0, tokens: [
            CodeToken(kind: .comment, text: "// comment", address: entry),
            CodeToken(kind: .text, text: "load", address: stop)
        ])
        let comment = CodeLine(indent: 0, tokens: [CodeToken(kind: .comment, text: "// comment", address: entry)])
        #expect(model.breakpointAddress(in: comment) == nil)
        #expect(model.breakpointAddress(in: line) == stop)
        model.toggleCodeBreakpoint(at: stop)
        var options = EmulatorOptions()
        options.stopAddresses = model.codeBreakpoints
        #expect(try Emulator.run(program: program, start: entry, options: options).stop == .stopAddress(stop))
        model.toggleCodeBreakpoint(at: stop)
        #expect(model.codeBreakpoints.isEmpty)
    }

    @Test func integerRepresentationsRespectWidth() {
        #expect(IntegerLiteral("0x00")?.render(.unsigned32) == "0U")
        #expect(IntegerLiteral("0xffffffff")?.render(.signed32) == "-1")
        #expect(IntegerLiteral("-1")?.render(.unsigned32) == "4294967295U")
        #expect(IntegerLiteral("0x100000000")?.render(.unsigned32) == nil)
        #expect(IntegerLiteral("0xffffffffffffffff")?.render(.unsigned64) == "18446744073709551615ULL")
        #expect(IntegerLiteral("037U")?.render(.binary) == "0b11111U")
        #expect(IntegerLiteral("0b1001")?.render(.decimal) == "9")
        #expect(IntegerLiteral("0x1p+2") == nil)
        #expect(IntegerLiteral("1.0") == nil)
        #expect(IntegerLiteral("\"42\"") == nil)
    }

    @Test func constantRepresentationsApplyToOneOccurrenceAndPersist() throws {
        struct Stub: DecompilerBackend {
            let identifier = "constant_test"
            let displayName = "Constant Test"

            func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
                let tokens = [
                    CodeToken(kind: .constant, text: "0xffffffff", address: address),
                    CodeToken(kind: .text, text: " | "),
                    CodeToken(kind: .constant, text: "0xffffffff", address: address)
                ]
                return DecompiledFunction(address: address, name: "f", backend: identifier,
                                          lines: [CodeLine(indent: 0, tokens: tokens)], ir: nil,
                                          warnings: [], dependencies: [address], elapsed: 0)
            }
        }
        let url = FileManager.default.temporaryDirectory.appending(path: "see-constants-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: url) }
        let storeURL = url.appending(path: "project.sqlite")
        let program = try EngineTests.analysed()
        let function = try #require(program.resolve("main"))
        let decompiler = Decompiler(program: program, backends: [Stub()])
        let original = try decompiler.decompile(function)
        let site = try #require(original.lines.first?.tokens.last?.constantSite)
        #expect(site.occurrence == 1)

        do {
            let store = try ProjectStore(url: storeURL)
            store.attach(to: program)
            program.apply(.constantRepresentation(function: function, site: site, format: .unsigned32))
            #expect(decompiler.cached(function)?.text == "0xffffffff | 4294967295U")
            program.undo()
            #expect(try decompiler.decompile(function).text == original.text)
            program.redo()
            #expect(try decompiler.decompile(function).text == "0xffffffff | 4294967295U")
            store.flush()
        }

        let reopened = try EngineTests.analysed()
        let store = try ProjectStore(url: storeURL)
        store.load(into: reopened)
        let restored = Decompiler(program: reopened, backends: [Stub()])
        #expect(try restored.decompile(function).text == "0xffffffff | 4294967295U")
        store.attach(to: reopened)
        reopened.apply(.constantRepresentation(function: function, site: site, format: nil))
        #expect(try restored.decompile(function).text == original.text)
        let final = try EngineTests.analysed()
        store.load(into: final)
        #expect(final.constantRepresentations(function: function).isEmpty)
    }

    @Test func nativeIntegerTokensCanBeReformatted() throws {
        let (program, symbols) = try TypeTests.symbols()
        let function = try #require(symbols["sum_point"])
        let decompiler = Decompiler(program: program)
        let constant = try #require(try decompiler.decompile(function).lines.flatMap(\.tokens).first {
            $0.kind == .constant && $0.text == "3"
        })
        let site = try #require(constant.constantSite)
        program.apply(.constantRepresentation(function: function, site: site, format: .unsigned32))
        let changed = try decompiler.decompile(function).lines.flatMap(\.tokens).first { $0.constantSite == site }
        #expect(changed?.text == "3U")
        #expect(changed?.address == constant.address)
    }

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
