import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTypes
@testable import SeeTools
@testable import SeeUI

/// Manual code/data definition: the data-item model, analysis interplay, undo/redo,
/// persistence and the define_code / define_data / undefine / list_data_items tools.
@Suite(.serialized) struct DataDefinitionTests {
    static let source = """
    #include <stdio.h>
    struct pair { const char *name; int value; int pad; };
    const char g_msg[] = "hello data";
    struct pair g_pairs[2] = {{"one", 1, 0}, {"two", 2, 0}};
    unsigned int g_word = 0x11223344;
    __attribute__((noinline)) int add3(int a, int b) { return a * 3 + b; }
    int main(int c, char **v) {
        printf("%s %d %u %s\\n", g_pairs[c & 1].name, add3(c, 2), g_word, g_msg);
        return 0;
    }
    """

    static let binary: Result<URL, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-data-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("t.c"), out = dir.appendingPathComponent("t")
        try source.write(to: c, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-arch", "arm64", "-o", out.path, c.path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.io("clang failed") }
        return out
    }

    static func fixture() throws -> URL {
        switch binary {
        case .success(let u): return u
        case .failure(let e): try Test.cancel("cannot build fixture: \(e)")
        }
    }

    static func program() throws -> Program {
        let url = try fixture()
        let p = Program(id: "d", image: try Loader.load(url: url), url: url)
        Analyzer(program: p).run()
        return p
    }

    static func address(_ p: Program, _ name: String) throws -> Address { try #require(p.resolve(name), "\(name) not found") }

    // MARK: Model

    @Test func definesCyclesAndUndoesScalars() throws {
        let p = try Self.program()
        let d = DataItems.forProgram(p)
        let w = try Self.address(p, "g_word")
        try d.cycleSize(at: w)
        #expect(d.item(at: w)?.type == .byte)
        try d.cycleSize(at: w)
        try d.cycleSize(at: w)
        let item = try #require(d.item(at: w))
        #expect(item.type == .dword && item.size == 4)
        #expect(d.lines(for: item).first?.value == "0x11223344")
        #expect(d.lines(for: item).first?.directive == "dd")
        #expect(p.isDefinedData(w + 3) && !p.isDefinedData(w + 4))
        // The archive's global follows the item, so the decompiler sees the same type.
        #expect(d.archive.globalType(at: w)?.type == .int(size: 4, signed: false))
        // Each cycle is one undo step.
        p.undo()
        #expect(d.item(at: w)?.type == .word)
        p.undo(); p.undo()
        #expect(d.item(at: w) == nil && !p.isDefinedData(w))
        #expect(d.archive.globalType(at: w) == nil)
        p.redo()
        #expect(d.item(at: w)?.type == .byte)
        d.undefine(w..<(w + 1))
        #expect(d.item(containing: w) == nil)
    }

    @Test func stringsArraysAndStructs() throws {
        let p = try Self.program()
        let d = DataItems.forProgram(p)
        let msg = try Self.address(p, "g_msg")
        let s = try d.makeString(at: msg)
        #expect(s.type == .string(.c, length: 11))
        #expect(d.lines(for: s).first?.value == "\"hello data\"")

        let w = try Self.address(p, "g_word")
        try d.makeArray(at: w, count: 4)
        #expect(d.item(at: w)?.type == .value(.array(.int(size: 1, signed: false), count: 4)))
        // Re-arraying keeps the element type.
        try d.define(.dword, at: w)
        #expect(d.elementType(at: w) == .int(size: 4, signed: false))

        try d.archive.define(cSource: "struct pair { const char *name; int value; int pad; };")
        let pairs = try Self.address(p, "g_pairs")
        let item = try d.define(d.parse("struct pair", count: 2), at: pairs)
        #expect(item.size == 32)
        let lines = d.lines(for: item)
        #expect(lines.first?.isHeader == true && lines.first?.directive.hasPrefix("struct pair") == true, "\(lines.first!)")
        #expect(lines.contains { $0.label == "[1]" && $0.isHeader })
        let names = lines.filter { $0.label == "name" }
        #expect(names.count == 2 && names.allSatisfy { $0.target != nil && $0.depth == 2 })
        #expect(lines.filter { $0.label == "value" }.map(\.value) == ["0x1", "0x2"])
        // Pointer members are cross references to the strings.
        let target = try #require(names.first?.target)
        #expect(p.xrefs(to: target).contains { $0.from == pairs && $0.kind == .pointer })
        // Collapsing a header hides its members.
        #expect(d.lines(for: item, collapsed: [pairs]).count == 1)
        #expect(d.component(at: pairs + 24)?.label == "value")
        // Undefining removes the references again.
        d.undefine(item.range)
        #expect(!p.xrefs(to: target).contains { $0.from == pairs && $0.kind == .pointer })
    }

    @Test func rejectsBadDefinitions() throws {
        let p = try Self.program()
        let d = DataItems.forProgram(p)
        let w = try Self.address(p, "g_word")
        #expect(throws: SeeError.self) { try d.define(d.parse("struct nope"), at: w) }
        #expect(throws: SeeError.self) { try d.define(.byte, at: 0x10) }
        #expect(throws: SeeError.self) { try d.parse("string", count: 2, at: w) }
        let section = try #require(p.image.section(containing: w))
        #expect(throws: SeeError.self) { try d.define(.value(.array(.char, count: Int(section.size) + 8)), at: w) }
    }

    // MARK: Analysis interplay

    @Test func dataStopsDisassemblyAndCodeComesBack() throws {
        let p = try Self.program()
        let d = DataItems.forProgram(p)
        let f = try Self.address(p, "add3")
        let before = try #require(p.function(at: f))
        #expect(before.highAddress > f + 4)
        try d.define(.dword, at: f + 4)
        let cut = try #require(p.function(at: f))
        #expect(cut.highAddress == f + 4, "descent must stop at defined data")
        #expect(p.function(containing: f + 4) == nil)

        // C at the data: the dword goes, code is decoded as a flow outside any function, and
        // the function grows back (it is re-run once the data is gone).
        let n = try d.defineCode(at: f + 4, createFunction: false)
        #expect(n > 0)
        #expect(d.item(containing: f + 4) == nil)
        // The function grows back over it, so no separate flow is needed.
        #expect(p.userCodeFlow(at: f + 4) == nil)
        #expect(p.function(at: f)?.highAddress == before.highAddress)
        // One undo restores the dword and drops the flow.
        p.undo()
        #expect(d.item(at: f + 4)?.type == .dword)
        #expect(p.userCodeFlow(at: f + 4) == nil)
        #expect(p.function(at: f)?.highAddress == f + 4)

        // Defining data over a function entry removes the function with it (undoable).
        try d.define(.qword, at: f)
        #expect(p.function(at: f) == nil)
        p.undo()
        #expect(p.function(at: f) != nil)

        // Fresh analysis respects existing items: no function is seeded inside data.
        let q = Program(id: "q", image: p.image, url: p.url)
        DataItems.forProgram(q).restore(rows: d.rows())
        Analyzer(program: q).run()
        #expect(q.function(at: f)?.highAddress == f + 4)
    }

    // MARK: Persistence

    @Test func persistsThroughProjectStore() throws {
        let url = FileManager.default.temporaryDirectory.appending(path: "see-data-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: url) }
        let p = try Self.program()
        let w = try Self.address(p, "g_word"), msg = try Self.address(p, "g_msg"), f = try Self.address(p, "add3")
        do {
            let store = try ProjectStore(url: url)
            store.attach(to: p)
            let d = DataItems.forProgram(p)
            try d.archive.define(cSource: "struct pair { const char *name; int value; int pad; };")
            try d.define(.dword, at: w)
            try d.makeString(at: msg)
            try d.define(.value(.named("pair")), at: try Self.address(p, "g_pairs"))
            try d.define(.dword, at: f + 8)
            p.apply(.undefineFunction(f))
            #expect(try d.defineCode(at: f, createFunction: false) == 2, "the flow stops at the dword")
            store.flush()
        }
        let q = Program(id: "q", image: p.image, url: p.url)
        try ProjectStore(url: url).load(into: q)
        let e = DataItems.forProgram(q)
        #expect(e.items().count == 4)
        #expect(e.item(at: w)?.type == .dword)
        #expect(e.item(at: msg)?.type == .string(.c, length: 11))
        #expect(e.item(at: try Self.address(p, "g_pairs"))?.size == 16)
        #expect(q.userCodeFlow(at: f)?.highAddress == f + 8)
        #expect(q.isDefinedData(f + 8))
        // The undo history survives too: undoing the code definition drops the flow.
        q.undo()
        #expect(q.userCodeFlow(at: f) == nil)
    }

    // MARK: Tools

    @Test func toolsDefineListUndefine() async throws {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(try Self.fixture().path), "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let w = try await r.call("define_data", arguments: ["binary_id": id, "address": "g_word", "type": "dword"])
        #expect(w.structured["value"] == "0x11223344")
        #expect(w.structured["kind"] == "integer")
        _ = try await r.call("define_data", arguments: ["binary_id": id, "address": "g_msg", "type": "string", "name": "greeting"])
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "struct pair { const char *name; int value; int pad; };"])
        let arr = try await r.call("define_data", arguments: ["binary_id": id, "address": "g_pairs", "type": "struct pair", "count": 2])
        #expect(arr.structured["kind"] == "array" && arr.structured["count"] == 2)
        #expect(arr.structured["references"]?.arrayValue?.count == 2)
        let list = try await r.call("list_data_items", arguments: ["binary_id": id])
        #expect(list.structured["total"] == 3)
        let strings = try await r.call("list_data_items", arguments: ["binary_id": id, "kind": "string"])
        #expect(strings.structured["items"]?.arrayValue?.first?["name"] == "greeting")
        let one = try await r.call("list_data_items", arguments: ["binary_id": id, "address": "g_word"])
        #expect(one.structured["lines"]?.arrayValue?.count == 1)
        let u = try await r.call("undefine", arguments: ["binary_id": id, "address": "g_word"])
        #expect(u.structured["removed"] == 1)
        await #expect(throws: SeeError.self) { try await r.call("undefine", arguments: ["binary_id": id, "address": "g_word"]) }
        _ = try await r.call("undo", arguments: ["binary_id": id])
        let again = try await r.call("list_data_items", arguments: ["binary_id": id])
        #expect(again.structured["total"] == 3)
        await #expect(throws: SeeError.self) { try await r.call("define_code", arguments: ["binary_id": id, "address": "g_word"]) }
        let code = try await r.call("define_code", arguments: ["binary_id": id, "address": "add3", "create_function": false])
        #expect((code.structured["instructions"]?.intValue ?? 0) > 0)
    }
}

/// The listing shows data items in place of raw bytes and user code flows without a header.
@MainActor
@Suite struct DataItemListingTests {
    @Test func itemsAndFlowsInTheIndex() throws {
        let section = SeeLoaders.Section(segment: "__DATA", name: "__data", address: 0x2000, size: 64, fileOffset: 0, kind: .data)
        func line(_ a: Address, _ size: Int, _ depth: Int, header: Bool = false) -> DataLine {
            DataLine(address: a, size: size, depth: depth, label: nil, directive: "dd", value: "0", target: nil, isHeader: header, item: 0x2010)
        }
        let lines = [line(0x2010, 8, 0, header: true), line(0x2010, 4, 1), line(0x2014, 4, 1)]
        let flow = UserCodeFlow(entry: 0x2030, blocks: [BasicBlock(start: 0x2030, lengths: [4, 4], successors: [])], references: [])
        let index = ListingIndex(sections: [section], functions: [], fixedWidth: true, codeFlows: [flow],
                                 items: [(range: 0x2010..<0x2018, lines: lines)])
        // 16 raw bytes, 3 item lines, 8 raw bytes + 16 raw bytes, 2 instructions (no header), 8 raw bytes.
        #expect(index[0].kind == .data && index[0].length == 16)
        #expect(index[1].kind == .item && index[1].line?.isHeader == true)
        #expect(index.row(for: 0x2015) == 3)
        #expect(index[4].address == 0x2018 && index[4].kind == .data)
        let insn = try #require(index.row(for: 0x2034))
        #expect(index[insn].kind == .instruction && index[insn - 1].kind == .instruction)
        #expect(index[insn - 2].kind == .data)
        #expect(index[index.count - 1].address == 0x2038)
    }
}
