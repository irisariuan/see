import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools
@testable import SeeUI

/// Operand text parsing and rendering (equates, struct offsets, display formats).
@Suite struct OperandTextTests {
    @Test func splitsOperandsAndFindsNumbers() {
        let t = "w8, [x0, #0x10]"
        let ranges = OperandText.operandRanges(t)
        #expect(ranges.count == 2)
        let u = Array(t.utf16)
        #expect(String(decoding: u[ranges[1]], as: UTF16.self) == "[x0, #0x10]")
        // Registers are not numbers; `#` is not part of the literal.
        let nums = OperandText.numbers(in: t)
        #expect(nums.map(\.value) == [0x10])
        #expect(OperandText.numbers(in: "qword ptr [RBP + -0x8], r8").map(\.value) == [UInt64(bitPattern: -8)])
        #expect(OperandText.numbers(in: "x0, x1, lsl #2").map(\.value) == [2])
        #expect(OperandText.numbers(in: "v0.4s, 0x10h").isEmpty)
        #expect(OperandText.locate(value: 0x10, in: t)?.operand == 1)
        #expect(OperandText.sameValue(0xffff_fff0, UInt64(bitPattern: -16)))
        #expect(!OperandText.sameValue(0x1_0000_0010, 0x10))
    }

    @Test func rendersAnnotations() {
        let eq = OperandAnnotation(equate: Equate(name: "O_CREAT", value: 0x200))
        #expect(OperandText.render("w1, #0x200", annotations: [1: eq]) == "w1, #O_CREAT")
        // A negative literal of the equate's magnitude prints as -NAME.
        let size = OperandAnnotation(equate: Equate(name: "FRAME", value: 0x30))
        #expect(OperandText.render("sp, sp, #-0x30", annotations: [2: size]) == "sp, sp, #-FRAME")
        // The equate's value no longer in the operand: unchanged.
        #expect(OperandText.render("w1, #0x7", annotations: [1: eq]) == "w1, #0x7")
        let so = OperandAnnotation(structOffset: StructOffset(type: "stat", value: 0x60, path: "stat.st_size"))
        #expect(OperandText.render("x8, [x0, #0x60]", annotations: [1: so]) == "x8, [x0, #stat.st_size]")
        func fmt(_ f: OperandFormat, _ text: String, label: @escaping (UInt64) -> String? = { _ in nil }) -> String {
            OperandText.render(text, annotations: [1: OperandAnnotation(format: f)], label: label)
        }
        #expect(fmt(.char, "w0, #0x41") == "w0, #'A'")
        #expect(fmt(.char, "eax, 0x64636261") == "eax, 'dcba'")
        #expect(fmt(.decimal, "w0, #0x41") == "w0, #65")
        #expect(fmt(.binary, "w0, #0x5") == "w0, #0b101")
        #expect(fmt(.octal, "w0, #0x8") == "w0, #010")
        #expect(fmt(.signed, "eax, 0xfffffff0") == "eax, -16")
        #expect(fmt(.negate, "eax, 0xfffffff0") == "eax, -0x10")
        #expect(fmt(.invert, "eax, 0xfffffff0") == "eax, ~0xf")
        #expect(fmt(.offset, "x0, #0x1000", label: { $0 == 0x1000 ? "g_table" : nil }) == "x0, #g_table")
        // Unprintable characters and unknown symbols keep the literal.
        #expect(fmt(.char, "w0, #0x1") == "w0, #0x1")
        #expect(fmt(.offset, "x0, #0x1000") == "x0, #0x1000")
    }
}

/// The listing shows plate / pre / post comment rows around instructions.
@MainActor
@Suite struct ListingNotesTests {
    @Test func notesSplitBlocksAndKeepAddressLookup() throws {
        let section = SeeLoaders.Section(segment: "__TEXT", name: "__text", address: 0x1000, size: 16, fileOffset: 0, kind: .code)
        let f = FunctionInfo(address: 0x1000, kind: .normal, blocks: [BasicBlock(start: 0x1000, lengths: [4, 4, 4, 4], successors: [])], callees: [], isNoReturn: false, hasIndirectJumps: false, importName: nil)
        let store = ListingAnnotations.detached()
        store.perform([.comment(0x1000, .plate, "entry point"), .comment(0x1004, .pre, "before\nsecond"), .comment(0x1008, .post, "after")])
        let notes = ListingNotes(store)
        let index = ListingIndex(sections: [section], functions: [f], fixedWidth: true, notes: notes)
        let kinds = (0..<index.count).map { index[$0].kind }
        // blank, plate (rule, text, rule), header, insn, pre ×2, insn, insn, post, insn
        #expect(kinds == [.blank, .comment, .comment, .comment, .header, .instruction, .comment, .comment, .instruction, .instruction, .comment, .instruction])
        #expect(index[2].note?.text == "entry point" && index[2].note?.kind == .plate)
        #expect(index[6].note?.text == "before")
        #expect(index[10].note?.text == "after" && index[10].address == 0x1008)
        // Addresses map to their instruction rows, never to comment rows.
        #expect(index.row(for: 0x1004) == 8)
        #expect(index.row(for: 0x1008) == 9)
        #expect(index.row(for: 0x100c) == 11)
        #expect(index[11].address == 0x100c)
    }
}

/// Equates, struct offsets, formats, colours and comment kinds against a real binary: model,
/// undo, persistence, tools and decompiler output.
@Suite(.serialized) struct ListingAnnotationTests {
    static let source = """
    struct pt { int x; int y; struct { int a; int b; } in; int arr[4]; };
    __attribute__((noinline)) int classify(int c) {
        if (c == 0x41) return 3;
        if (c == 0x2a) return 9;
        return c * 0x77;
    }
    __attribute__((noinline)) int gety(struct pt *p) { return p->y + p->in.b; }
    int main(int c, char **v) { struct pt p = {1, 2, {3, 4}, {0}}; return classify(c) + gety(&p); }
    """

    static let binary: Result<URL, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-ann-\(UUID().uuidString)", isDirectory: true)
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
        let p = Program(id: "a", image: try Loader.load(url: url), url: url)
        Analyzer(program: p).run()
        return p
    }

    /// The first instruction of `function` with constant `value` in an operand.
    static func site(_ p: Program, _ function: String, _ value: UInt64) throws -> Address {
        let f = try #require(p.resolve(function).flatMap { p.function(at: $0) }, "\(function) not found")
        let insn = try #require(p.disassemble(function: f).first { OperandText.locate(value: value, in: $0.operands) != nil },
                                "no constant \(value) in \(function)")
        return insn.address
    }

    @Test func equatesUndoAndRender() throws {
        let p = try Self.program()
        let a = try Self.site(p, "classify", 0x41)
        try TypeArchive.forProgram(p).define(cSource: "enum letters { LETTER_A = 0x41, LETTER_STAR = 42 };")
        let c = TypeArchive.forProgram(p).equateCandidates(for: 0x41)
        #expect(c.first?.name == "LETTER_A" && c.first?.source == "enum letters")
        let r = try ListingAnnotationEditor.setEquate(p, at: a, value: 0x41, name: "LETTER_A")
        #expect(r.equate?.source == "enum letters")
        let insn = try #require(p.instruction(at: a))
        #expect(ListingAnnotationEditor.renderedOperands(p, insn).contains("LETTER_A"))
        #expect(!insn.operands.contains("LETTER_A"))
        p.undo()
        #expect(ListingAnnotations.forProgram(p).equates().isEmpty)
        p.redo()
        #expect(ListingAnnotations.forProgram(p).equates().count == 1)
        // Removing.
        try ListingAnnotationEditor.setEquate(p, at: a, value: 0x41, name: nil)
        #expect(ListingAnnotations.forProgram(p).equates().isEmpty)
        // Bad names and missing constants are rejected.
        #expect(throws: SeeError.self) { try ListingAnnotationEditor.setEquate(p, at: a, value: 0x41, name: "1bad") }
        #expect(throws: SeeError.self) { try ListingAnnotationEditor.setEquate(p, at: a, value: 0x9999, name: "NOPE") }
    }

    @Test func equatesShowInPseudocode() throws {
        let p = try Self.program()
        let a = try Self.site(p, "classify", 0x41)
        let f = try #require(p.function(containing: a))
        try ListingAnnotationEditor.setEquate(p, at: a, value: 0x41, name: "LETTER_A", allInFunction: true)
        let d = Decompiler(program: p)
        for backend in ["ghidra", "native"] where d.availableBackends.contains(backend) {
            let out = try d.decompile(f.address, backend: backend)
            let text = out.lines.map(\.text).joined(separator: "\n")
            #expect(text.contains("LETTER_A"), "\(backend):\n\(text)")
            if backend == "ghidra" {
                // Printed by the engine's EquateSymbol (see_arch_add_equate), not the overlay.
                let tok = out.lines.flatMap(\.tokens).first { $0.text.contains("LETTER_A") }
                #expect(tok != nil && tok?.originalText == nil)
            }
        }
        // Undo drops it from the (cached) output again.
        p.undo()
        let again = try d.decompile(f.address, backend: "ghidra")
        #expect(!again.lines.map(\.text).joined().contains("LETTER_A"))
    }

    @Test func structOffsetPaths() throws {
        let p = try Self.program()
        let archive = TypeArchive.forProgram(p)
        try archive.define(cSource: "struct pt { int x; int y; struct { int a; int b; } in; int arr[4]; };")
        #expect(archive.structOffsetPath(type: "pt", offset: 0) == "pt.x")
        #expect(archive.structOffsetPath(type: "pt", offset: 4) == "pt.y")
        #expect(archive.structOffsetPath(type: "pt", offset: 0xc) == "pt.in.b")
        #expect(archive.structOffsetPath(type: "pt", offset: 0x14) == "pt.arr[1]")
        #expect(archive.structOffsetPath(type: "pt", offset: 0x16) == "pt.arr[1]+0x2")
        #expect(archive.structOffsetPath(type: "pt", offset: -4) == "-pt.y")
        #expect(archive.structOffsetPath(type: "pt", offset: -6) == nil)
        #expect(archive.structOffsetPath(type: "pt", offset: 0x20) == nil)
        #expect(archive.structOffsetDisplay(type: "pt", value: 4, delta: 8) == "pt.in.b - pt.in.a")

        let a = try Self.site(p, "gety", 0xc)
        let (_, o) = try ListingAnnotationEditor.setStructOffset(p, at: a, value: 0xc, type: "struct pt")
        #expect(o?.path == "pt.in.b")
        let insn = try #require(p.instruction(at: a))
        #expect(ListingAnnotationEditor.renderedOperands(p, insn).contains("pt.in.b"))
        #expect(ListingAnnotationOverlay.offsetofText(try #require(o)) == "offsetof(pt, in.b)")
        #expect(throws: SeeError.self) { try ListingAnnotationEditor.setStructOffset(p, at: a, value: 0xc, type: "nosuchtype") }
    }

    @Test func colorsCommentsAndPersistence() throws {
        let url = FileManager.default.temporaryDirectory.appending(path: "see-ann-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: url) }
        let p = try Self.program()
        let a = try Self.site(p, "classify", 0x41)
        let fn = try #require(p.function(containing: a)).address
        let mainAddr = try #require(p.resolve("main"))
        let call = try #require(p.xrefs(to: fn).first).from
        do {
            let store = try ProjectStore(url: url)
            store.attach(to: p)
            try ListingAnnotationEditor.setEquate(p, at: a, value: 0x41, name: "LETTER_A")
            try ListingAnnotationEditor.setFormat(p, at: try Self.site(p, "classify", 0x2a), format: .char)
            try ListingAnnotationEditor.setColor(p, at: a, scope: .address, color: "yellow")
            try ListingAnnotationEditor.setColor(p, at: a, scope: .function, color: "green")
            #expect(throws: SeeError.self) { try ListingAnnotationEditor.setColor(p, at: a, scope: .address, color: "chartreuse") }
            ListingAnnotationEditor.setComment(p, at: fn, kind: .repeatable, text: "classifies a byte")
            ListingAnnotationEditor.setComment(p, at: fn, kind: .plate, text: "Classifier")
            ListingAnnotationEditor.setComment(p, at: a, kind: .pre, text: "letter A?")
            ListingAnnotationEditor.setComment(p, at: a, kind: .post, text: "done")
            ListingAnnotationEditor.setComment(p, at: a, kind: .regular, text: "eol")
            store.flush()
        }
        // Repeatable comments show at references; plate/pre feed the decompiler.
        #expect(p.repeatableComments(at: call) == ["classifies a byte"])
        #expect(p.decompilerComment(at: fn) == "Classifier")
        #expect(p.decompilerComment(at: a) == "letter A?\neol")
        _ = mainAddr

        let q = Program(id: "q", image: p.image, url: p.url)
        try ProjectStore(url: url).load(into: q)
        let s = ListingAnnotations.forProgram(q)
        #expect(s.equates().first?.1.name == "LETTER_A")
        #expect(s.color(at: a) == "yellow" && s.functionColor(fn) == "green")
        #expect(s.comment(at: fn, kind: .plate) == "Classifier")
        #expect(s.comment(at: a, kind: .post) == "done")
        #expect(s.snapshot.formats.count == 1)
        #expect(q.comment(at: a) == "eol")
        // The undo history came along: the last edit (regular comment) undoes first, then the
        // listing-annotation edits in order.
        q.undo()
        #expect(q.comment(at: a) == nil)
        q.undo()
        #expect(s.comment(at: a, kind: .post) == nil)
    }

    @Test func toolsRoundTrip() async throws {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(try Self.fixture().path), "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let s = try #require(r.workspace.session(id.stringValue ?? ""))
        let a = try Self.site(s.program, "classify", 0x41).hex
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "enum letters { LETTER_A = 0x41 };"])
        let sug = try await r.call("suggest_equates", arguments: ["binary_id": id, "address": .string(a)])
        #expect(sug.structured["candidates"]?.arrayValue?.first?["name"] == "LETTER_A")
        let set = try await r.call("set_equate", arguments: ["binary_id": id, "address": .string(a), "value": "0x41", "name": "LETTER_A", "all_in_function": true])
        #expect(set.structured["name"] == "LETTER_A")
        #expect((set.structured["applied"]?.arrayValue?.count ?? 0) >= 1)
        let list = try await r.call("list_equates", arguments: ["binary_id": id, "function": "classify"])
        #expect(list.structured["equates"]?.arrayValue?.first?["name"] == "LETTER_A")
        let dis = try await r.call("disassemble", arguments: ["binary_id": id, "address": "classify"])
        #expect("\(dis.structured)".contains("LETTER_A"))
        let fmt = try await r.call("set_operand_format", arguments: ["binary_id": id, "address": .string(try Self.site(s.program, "classify", 0x2a).hex), "format": "char"])
        #expect(fmt.structured["operands"]?.stringValue?.contains("'*'") == true)
        _ = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "struct pt { int x; int y; struct { int a; int b; } in; int arr[4]; };"])
        let so = try await r.call("set_struct_offset", arguments: ["binary_id": id, "address": .string(try Self.site(s.program, "gety", 0xc).hex), "value": "0xc", "type": "pt"])
        #expect(so.structured["path"] == "pt.in.b")
        let col = try await r.call("set_color", arguments: ["binary_id": id, "address": "classify", "color": "red", "scope": "function"])
        #expect(col.structured["color"] == "red")
        _ = try await r.call("set_color", arguments: ["binary_id": id, "address": .string(a), "color": "blue", "scope": "block"])
        let fn = try #require(s.program.resolve("classify"))
        #expect(GraphAnnotationStore.forProgram(s.program).annotations(function: fn).colors.values.contains(.blue))
        _ = try await r.call("set_comment", arguments: ["binary_id": id, "address": "classify", "text": "hot path", "kind": "repeatable"])
        _ = try await r.call("set_comment", arguments: ["binary_id": id, "address": .string(a), "text": "plain"])
        #expect(s.program.comment(at: try #require(UInt64(a.dropFirst(2), radix: 16))) == "plain")
        await #expect(throws: SeeError.self) { try await r.call("set_comment", arguments: ["binary_id": id, "address": .string(a), "text": "x", "kind": "sideways"]) }
        let ann = try await r.call("list_annotations", arguments: ["binary_id": id])
        #expect(ann.structured["function_colors"]?.arrayValue?.count == 1)
        #expect(ann.structured["comments"]?.arrayValue?.first?["kind"] == "repeatable")
        _ = try await r.call("undo", arguments: ["binary_id": id])   // plain comment
        _ = try await r.call("undo", arguments: ["binary_id": id])   // repeatable comment
        let after = try await r.call("list_annotations", arguments: ["binary_id": id])
        #expect(after.structured["comments"]?.arrayValue?.isEmpty == true)
    }
}
