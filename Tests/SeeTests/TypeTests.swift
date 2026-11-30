import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools

/// Type system: C parsing, layout, the archive (persistence, undo), decompiler integration
/// (struct/param/prototype/global types) and struct recovery, on compiled C fixtures.
@Suite(.serialized) struct TypeTests {
    // MARK: Fixtures

    static let source = """
    #include <stdio.h>
    #include <string.h>
    #include <stdlib.h>

    struct point { int x; int y; };
    struct rec { int a; char c[4]; float f; };
    struct point g_pt = { 1, 2 };

    __attribute__((noinline)) int sum_point(struct point *p) { return p->x * 3 + p->y; }
    __attribute__((noinline)) float use_rec(struct rec *p) { return p->a + p->c[2] + p->f; }
    __attribute__((noinline)) int get_global(void) { return g_pt.x * 5 + g_pt.y; }
    __attribute__((noinline)) size_t measure(const char *s) { size_t n = strlen(s); return n * 2 + 1; }
    __attribute__((noinline)) int fill_rec(struct rec *p, int v) { p->a = v; p->f = (float)v * 0.5f; return use_rec(p); }

    int main(int argc, char **argv) {
        struct point pt = { argc, argc * 2 };
        struct rec r = { argc, { 1, 2, 3, 4 }, 1.5f };
        printf("%d %f %d %zu %d\\n", sum_point(&pt), use_rec(&r), get_global(), measure(argv[0]), fill_rec(&r, argc));
        return 0;
    }
    """

    struct Fixture {
        let dir: URL
        let binary: URL
        let stripped: URL
    }

    static let fixtureResult: Result<Fixture, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-types-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let c = dir.appendingPathComponent("t.c"), bin = dir.appendingPathComponent("t"), stripped = dir.appendingPathComponent("t-stripped")
        try source.write(to: c, atomically: true, encoding: .utf8)
        func run(_ args: [String]) throws -> Int32 {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
            p.arguments = args
            p.standardError = FileHandle.nullDevice
            try p.run(); p.waitUntilExit()
            return p.terminationStatus
        }
        guard try run(["clang", "-O1", "-arch", "arm64", "-o", bin.path, c.path]) == 0 else { throw SeeError.engine("clang failed") }
        try FileManager.default.copyItem(at: bin, to: stripped)
        guard try run(["strip", stripped.path]) == 0 else { throw SeeError.engine("strip failed") }
        return Fixture(dir: dir, binary: bin, stripped: stripped)
    }

    static func fixture() throws -> Fixture {
        switch fixtureResult {
        case .success(let f): return f
        case .failure(let e): try Test.cancel("xcrun clang is unavailable: \(e)")
        }
    }

    static func program(_ url: URL) throws -> Program {
        let img = try Loader.load(url: url)
        let p = Program(id: "types", image: img, url: url)
        Analyzer(program: p).run()
        return p
    }

    /// Unstripped program plus addresses of the fixture's symbols (valid for the stripped copy).
    static func symbols() throws -> (Program, [String: Address]) {
        let p = try program(fixture().binary)
        var out: [String: Address] = [:]
        for n in ["sum_point", "use_rec", "get_global", "measure", "fill_rec", "main", "g_pt", "strlen"] {
            out[n] = try #require(p.resolve(n), "missing symbol \(n)")
        }
        return (p, out)
    }

    // MARK: C parsing and layout

    @Test func parsesStructsUnionsEnumsTypedefsAndPrototypes() throws {
        let a = TypeArchive(dataModel: .lp64)
        let d = try a.parser.parse("""
        #define NAME_LEN 16
        // comment
        struct foo { int a; char *b; };                 /* 0, 8 → 16 */
        typedef struct node { struct node *next; long value; } node_t, *node_p;
        union u { int i; float f; double d; };
        enum color { RED, GREEN = 5, BLUE };
        typedef int (*callback_t)(void *ctx, int code);
        struct flags { unsigned a : 3; unsigned b : 5; unsigned c : 30; char tail; };
        struct packed_s { char c; int i; } __attribute__((packed));
        struct arr { char name[NAME_LEN]; short v[2][3]; struct foo f; callback_t cb; };
        typedef struct { int w, h; } size2;
        size_t my_strlen(const char *s);
        int printf_like(const char *fmt, ...);
        int counter;
        """)
        let byName = Dictionary(uniqueKeysWithValues: d.types.map { ($0.name, $0) })
        let foo = try #require(byName["foo"]?.layout)
        #expect(foo.size == 16 && foo.members.map(\.offset) == [0, 8])
        #expect(foo.members[1].type == .pointer(.char))
        let node = try #require(byName["node"]?.layout)
        #expect(node.members[0].type == .pointer(.named("node")) && node.size == 16)
        #expect(byName["node_t"]?.body == .typedef(.named("node")))
        #expect(byName["node_p"]?.body == .typedef(.pointer(.named("node"))))
        #expect(byName["u"]?.layout?.size == 8 && byName["u"]?.kind == .union)
        guard case .enumeration(let e)? = byName["color"]?.body else { Issue.record("enum"); return }
        #expect(e.values.map(\.value) == [0, 5, 6] && e.size == 4)
        guard case .typedef(.pointer(.function(let cb)))? = byName["callback_t"]?.body else { Issue.record("callback"); return }
        #expect(cb.parameters.map(\.name) == ["ctx", "code"] && cb.returnType == .int(size: 4, signed: true))
        let flags = try #require(byName["flags"]?.layout)
        #expect(flags.members.map(\.bitSize) == [3, 5, 30, nil])
        #expect(flags.members[2].offset == 4 && flags.members[2].bitOffset == 0)  // 8 + 30 > 32: next unit
        #expect(flags.members[3].offset == 8 && flags.size == 12)
        let packed = try #require(byName["packed_s"]?.layout)
        #expect(packed.size == 5 && packed.members[1].offset == 1 && packed.packed)
        let arr = try #require(byName["arr"]?.layout)
        #expect(arr.members.map(\.offset) == [0, 16, 32, 48])
        #expect(arr.members[1].type == .array(.array(.int(size: 2, signed: true), count: 3), count: 2))
        #expect(byName["size2"]?.layout?.members.map(\.name) == ["w", "h"])
        #expect(d.functions.map(\.name) == ["my_strlen", "printf_like"])
        #expect(d.functions[0].returnType == .named("size_t") && d.functions[1].variadic)
        #expect(d.variables.map(\.name) == ["counter"])
    }

    @Test func parseErrorsCarryLineAndColumn() {
        let a = TypeArchive(dataModel: .lp64)
        #expect {
            try a.parser.parse("struct ok { int a; };\nstruct bad { int a; mystery_t b; };")
        } throws: { e in
            guard let e = e as? CParseError else { return false }
            return e.line == 2 && e.column == 21 && e.message.contains("mystery_t")
        }
        #expect {
            try a.parser.parse("struct s {\n  int a\n};")
        } throws: { e in (e as? CParseError).map { $0.line == 3 && $0.message.contains("';'") } ?? false }
    }

    @Test func typeNamesPrototypesAndRoundTrip() throws {
        let a = TypeArchive(dataModel: .lp64)
        try a.define(cSource: "struct point { int x; int y; }; struct gap { char c; long l; short s; };")
        #expect(try a.parseType("struct point *") == .pointer(.named("point")))
        #expect(try a.parseType("point[4]") == .array(.named("point"), count: 4))
        #expect(try a.parseType("int (*)(void *, size_t)") == .pointer(.function(.init(returnType: .int(size: 4, signed: true),
                                                                                         parameters: [.init(type: .pointer(.void)), .init(type: .named("size_t"))]))))
        let p = try a.parsePrototype("size_t strlen(const char *s)")
        #expect(p.name == "strlen" && p.parameters == [.init(name: "s", type: .pointer(.qualified(.char, .const)))])
        #expect(CRender.prototype(p, name: "strlen", resolver: a) == "size_t strlen(const char *s)")
        #expect(throws: SeeError.self) { try a.parseType("struct nothing_like_it") }  // by value: incomplete
        // C rendering parses back to the same layout, including recovered gaps.
        let recovered = TypeDefinition(name: "rec", body: .structure(StructLayout(size: 12, alignment: 4, members: [
            Member(name: "field_0x0", offset: 0, type: .int(size: 4, signed: true)),
            Member(name: "field_0x6", offset: 6, type: .char),
            Member(name: "field_0x8", offset: 8, type: .float(size: 4)),
        ])))
        for def in [recovered, a.definition(named: "gap")!, a.definition(named: "__sFILE")!, a.definition(named: "stat")!] {
            let text = CRender.definition(def, resolver: a)
            let back = try CParser(resolver: a).parse(text).types.first { $0.name == def.name }
            #expect(back?.layout?.members.map(\.offset) == def.layout?.members.map(\.offset), "\(text)")
            #expect(back?.layout?.size == def.layout?.size, "\(text)")
        }
    }

    @Test func builtinDarwinLayouts() throws {
        let a = TypeArchive(dataModel: .lp64)
        #expect(try a.size(of: .named("stat")) == 144)
        #expect(try a.size(of: .named("FILE")) == 152)
        #expect(try a.size(of: .named("timespec")) == 16)
        #expect(try a.size(of: .named("sockaddr_in")) == 16)
        #expect(try a.size(of: .named("size_t")) == 8)
        #expect(a.library.prototype(forImport: "_strlen")?.returnType == .named("size_t"))
        #expect(a.library.prototype(forImport: "_fopen$DARWIN_EXTSN") != nil)
        let stat = try #require(a.definition(named: "stat")?.layout)
        #expect(stat.members.first { $0.name == "st_size" }?.offset == 96)
        #expect(stat.members.first { $0.name == "st_atimespec" }?.offset == 32)
        let i386 = TypeArchive(dataModel: .ilp32)
        #expect(try i386.size(of: .named("size_t")) == 4)
    }

    // MARK: Archive persistence and undo

    @Test func archivePersistsThroughProjectStore() throws {
        let (p, sym) = try Self.symbols()
        let url = FileManager.default.temporaryDirectory.appending(path: "see-types-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: url) }
        do {
            let store = try ProjectStore(url: url)
            store.attach(to: p)
            let a = TypeArchive.forProgram(p)
            try a.define(cSource: "struct point { int x; int y; }; enum mode { OFF, ON = 4 };")
            try a.setSignature(a.parsePrototype("size_t strlen(const char *s)"), at: sym["strlen"]!)
            try a.setGlobalType(.named("point"), at: sym["g_pt"]!, name: "origin")
            try a.setLocalType(.pointer(.named("point")), function: sym["sum_point"]!, variable: "param_1")
            store.flush()
        }
        let q = try Self.program(Self.fixture().binary)
        try ProjectStore(url: url).load(into: q)
        let b = TypeArchive.forProgram(q)
        #expect(b.userTypes().map(\.name) == ["mode", "point"])
        #expect(b.signature(at: sym["strlen"]!)?.returnType == .named("size_t"))
        #expect(b.globalType(at: sym["g_pt"]!) == GlobalVariableType(type: .named("point"), name: "origin"))
        #expect(b.localTypes(function: sym["sum_point"]!) == ["param_1": .pointer(.named("point"))])
        #expect(b.cDeclaration(of: "mode")?.contains("ON = 4") == true)
    }

    @Test func typeEditsShareTheProgramUndoStack() throws {
        let (p, sym) = try Self.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        let f = sym["sum_point"]!
        let before = try d.decompile(f).text
        try a.define(cSource: "struct point { int x; int y; };")
        try a.setLocalType(.pointer(.named("point")), function: f, variable: "param_1")
        let typed = try d.decompile(f).text
        #expect(typed.contains("->x") && !before.contains("->x"), "\(typed)")
        p.undo()  // the variable type
        #expect(a.localTypes(function: f).isEmpty)
        #expect(try d.decompile(f).text == before)
        p.undo()  // the definition
        #expect(a.definition(named: "point") == nil)
        p.redo(); p.redo()
        #expect(try d.decompile(f).text == typed)
    }

    // MARK: Decompiler integration

    static func checkDecompilerTypes(_ url: URL, _ sym: [String: Address]) throws {
        let p = try program(url)
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        // Struct pointer parameter.
        let sumBefore = try d.decompile(sym["sum_point"]!).text
        #expect(!sumBefore.contains("->x"))
        try a.define(cSource: "struct point { int x; int y; };")
        try a.setLocalType(try a.parseType("struct point *"), function: sym["sum_point"]!, variable: "param_1")
        let sum = try d.decompile(sym["sum_point"]!).text
        #expect(sum.contains("->x") && sum.contains("->y") && sum.contains("point *"), "\(sum)")

        // Import prototype: callers show typed calls.
        let measureBefore = try d.decompile(sym["measure"]!).text
        try a.setSignature(a.parsePrototype("size_t strlen(const char *s)"), at: sym["strlen"]!)
        let measure = try d.decompile(sym["measure"]!).text
        #expect(measure.contains("size_t") && measure.contains("strlen("), "\(measure)")
        #expect(measure != measureBefore)

        // Function signature on a local function: the function and its callers change.
        try a.define(cSource: "struct rec { int a; char c[4]; float f; };")
        let mainBefore = try d.decompile(sym["main"]!).text
        try a.setSignature(a.parsePrototype("float use_rec(struct rec *r)"), at: sym["use_rec"]!)
        let useRec = try d.decompile(sym["use_rec"]!).text
        #expect(useRec.contains("(rec *r)") && useRec.contains("r->f"), "\(useRec)")
        let mainAfter = try d.decompile(sym["main"]!).text
        #expect(mainAfter != mainBefore, "callers must be re-decompiled")

        // Global variable type.
        try a.setGlobalType(.named("point"), at: sym["g_pt"]!, name: "g_pt")
        let global = try d.decompile(sym["get_global"]!).text
        #expect(global.contains("g_pt.x") && global.contains("g_pt.y"), "\(global)")
        #expect(a.lastSyncIssues.isEmpty, "\(a.lastSyncIssues)")
    }

    @Test func decompilerReflectsTypesUnstripped() throws {
        let (_, sym) = try Self.symbols()
        try Self.checkDecompilerTypes(Self.fixture().binary, sym)
    }

    @Test func decompilerReflectsTypesStripped() throws {
        let (_, sym) = try Self.symbols()
        try Self.checkDecompilerTypes(Self.fixture().stripped, sym)
    }

    @Test func redefinitionsAndComplexTypesReachTheEngine() throws {
        let (p, sym) = try Self.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        try a.define(cSource: "struct point { int x; int y; };")
        try a.setLocalType(.pointer(.named("point")), function: sym["sum_point"]!, variable: "param_1")
        #expect(try d.decompile(sym["sum_point"]!).text.contains("->x"))
        // Redefining a complete structure: engines rebuild it under a new id.
        try a.define(cSource: "struct point { int first; int second; };")
        let renamed = try d.decompile(sym["sum_point"]!).text
        #expect(renamed.contains("->first") && renamed.contains("->second") && !renamed.contains("->x"), "\(renamed)")
        // Recursive structs, unions, enums, bitfields and function pointers all build.
        try a.define(cSource: """
        enum kind { K_NONE, K_POINT = 7 };
        struct node { struct node *next; union { int i; float f; } v; enum kind k; unsigned flag : 1; unsigned rest : 31;
                      int (*visit)(struct node *, void *); };
        typedef struct node node_t;
        """)
        try a.setLocalType(try a.parseType("node_t *"), function: sym["use_rec"]!, variable: "param_1")
        let text = try d.decompile(sym["use_rec"]!).text
        #expect(text.contains("node_t *") || text.contains("node *"), "\(text)")
        #expect(a.lastSyncIssues.isEmpty, "\(a.lastSyncIssues)")
        // A stale variable name is reported, not fatal.
        try a.setLocalType(.int(size: 4, signed: true), function: sym["get_global"]!, variable: "no_such_var")
        _ = try d.decompile(sym["get_global"]!)
        #expect(a.lastSyncIssues.contains { $0.contains("no_such_var") })
    }

    @Test func renamesStillOverlayTypedVariables() throws {
        let (p, sym) = try Self.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        try a.define(cSource: "struct point { int x; int y; };")
        try a.setLocalType(.pointer(.named("point")), function: sym["sum_point"]!, variable: "param_1")
        p.apply(.renameLocal(function: sym["sum_point"]!, original: "param_1", name: "pt"))
        let text = try d.decompile(sym["sum_point"]!).text
        #expect(text.contains("pt->x") && !text.contains("param_1"), "\(text)")
    }

    // MARK: Struct recovery

    @Test func recoversStructFromFieldAccesses() throws {
        let (p, sym) = try Self.symbols()
        let d = Decompiler(program: p)
        let a = TypeArchive.forProgram(p)
        let r = try StructRecovery.recover(archive: a, decompiler: d, function: sym["use_rec"]!, variable: "param_1")
        let l = try #require(r.definition.layout)
        let byOffset = Dictionary(uniqueKeysWithValues: l.members.map { ($0.offset, $0) })
        #expect(byOffset[0].map { a.sizeIfKnown($0.type) } == 4)
        #expect(byOffset[6].map { a.sizeIfKnown($0.type) } == 1, "p->c[2] at offset 6: \(l.members)")
        #expect(byOffset[8]?.type == .float(size: 4), "p->f at offset 8: \(l.members)")
        #expect(l.size >= 12)
        #expect(!r.applied && a.definition(named: r.definition.name) == nil)

        // Apply: the archive gets the struct and the variable its pointer type.
        let applied = try StructRecovery.recover(archive: a, decompiler: d, function: sym["use_rec"]!, variable: "param_1", name: "rec_t", apply: true)
        #expect(applied.applied && a.definition(named: "rec_t") != nil)
        let text = try d.decompile(sym["use_rec"]!).text
        #expect(text.contains("->field_0x8"), "\(text)")
        p.undo()
        #expect(a.definition(named: "rec_t") == nil && a.localTypes(function: sym["use_rec"]!).isEmpty)
    }

    @Test func recoveryFollowsCallees() throws {
        let (p, sym) = try Self.symbols()
        let a = TypeArchive.forProgram(p)
        // fill_rec stores a (offset 0) and f (offset 8), then passes p to use_rec (reads c[2]).
        let r = try StructRecovery.recover(archive: a, decompiler: Decompiler(program: p), function: sym["fill_rec"]!, variable: "param_1")
        let offsets = Set(r.definition.layout?.members.map(\.offset) ?? [])
        #expect(offsets.isSuperset(of: [0, 8]), "\(offsets)")
        #expect(r.accesses.contains { $0.kind == .store })
        #expect(offsets.contains(6), "callee access through use_rec: \(r.accesses)")
        #expect(r.definition.layout?.members.first { $0.offset == 0 }?.type == .int(size: 4, signed: true))
        #expect(r.definition.layout?.members.first { $0.offset == 8 }?.type == .float(size: 4))
    }

    // MARK: Tools

    @Test func toolsDefineListSignRecover() async throws {
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await r.call("open_binary", arguments: ["path": .string(try Self.fixture().binary.path), "wait_seconds": 60])
        let id = JSONValue.string(try #require(open.structured["binary_id"]?.stringValue))
        let def = try await r.call("define_types", arguments: ["binary_id": id, "c_source": "struct point { int x; int y; };"])
        #expect(def.structured["defined"]?.arrayValue?.first == "point")
        let bad = await #expect(throws: SeeError.self) {
            try await r.call("define_types", arguments: ["binary_id": id, "c_source": "struct p {\n int x\n};"])
        }
        #expect(bad?.message.contains("3:") == true)
        // Preprocessor settings: include paths and -D style defines.
        let incDir = FileManager.default.temporaryDirectory.appendingPathComponent("see-inc-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: incDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: incDir) }
        try "#ifndef INC_H\n#define INC_H\nstruct from_header { const int v[COUNT]; };\n#endif\n"
            .write(to: incDir.appendingPathComponent("inc.h"), atomically: true, encoding: .utf8)
        let inc = try await r.call("define_types", arguments: [
            "binary_id": id, "c_source": "#include <inc.h>\n#include \"inc.h\"",
            "include_paths": .array([.string(incDir.path)]), "defines": .array(["COUNT=3"]),
        ])
        #expect(inc.structured["defined"]?.arrayValue?.contains("from_header") == true, "\(inc.structured)")
        let fromHeader = try await r.call("get_type", arguments: ["binary_id": id, "name": "from_header"])
        #expect(fromHeader.structured["size"] == 12)
        #expect(fromHeader.structured["c"]?.stringValue?.contains("const int v[3];") == true, "\(fromHeader.structured)")
        let list = try await r.call("list_types", arguments: ["binary_id": id])
        #expect(list.structured["types"]?.arrayValue?.contains { $0["name"] == "point" } == true)
        let get = try await r.call("get_type", arguments: ["binary_id": id, "name": "point"])
        #expect(get.structured["size"] == 8)
        #expect(get.structured["members"]?.arrayValue?.count == 2)
        _ = try await r.call("set_variable_type", arguments: ["binary_id": id, "function": "sum_point", "variable": "param_1", "type": "point *"])
        _ = try await r.call("set_function_signature", arguments: ["binary_id": id, "address": "strlen"])  // builtin prototype
        let dec = try await r.call("decompile", arguments: ["binary_id": id, "address": "sum_point"])
        #expect(dec.structured["code"]?.stringValue?.contains("->x") == true || "\(dec.structured)".contains("->x"))
        let rec = try await r.call("recover_struct", arguments: ["binary_id": id, "function": "use_rec", "variable": "param_1"])
        #expect(rec.structured["applied"] == false)
        #expect(rec.structured["c"]?.stringValue?.contains("float field_0x8") == true)
        _ = try await r.call("undo", arguments: ["binary_id": id])  // the signature
        await #expect(throws: SeeError.self) { try await r.call("delete_type", arguments: ["binary_id": id, "name": "point"]) }
        _ = try await r.call("delete_type", arguments: ["binary_id": id, "name": "point", "force": true])
    }
}
