import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDWARF
@testable import SeeTools

/// DWARF reader: unit parsing (v4/v5, object files, dSYMs), functions with params/locals,
/// struct layouts, the line table, applying names to a stripped binary through its dSYM, and
/// the MCP tools. Fixtures are compiled with `xcrun clang -g` at test time.
@Suite(.serialized) struct DWARFTests {
    static let typesSource = """
    #include <stddef.h>
    enum color { RED, GREEN = 5, BLUE = -2 };
    struct point { int x; int y; };
    typedef struct point point_t;
    struct record {
        char tag;
        int value;
        double d;
        short grid[3][2];
        unsigned flag : 3;
        unsigned mode : 5;
        union { int i; float f; } u;
        point_t pos;
        enum color c;
        const char *name;
        int (*callback)(int, char);
    };
    int counter = 7;
    static int hidden_total;
    struct record global_record;

    static inline __attribute__((always_inline)) int square(int v) { return v * v; }

    static int helper(int a) { return a * 3 + hidden_total; }

    int compute(struct record *r, int scale) {
        int sum = 0;
        for (int i = 0; i < 3; i++) {
            int cell = r->grid[i][0] * scale; /*MARK_CELL*/
            sum += cell;
        }
        {
            int inner = square(sum);
            sum += inner;
        }
        static int calls;
        calls++;
        hidden_total += sum;
        return sum + helper(r->value) + calls;
    }
    """
    static let otherSource = """
    struct point { int x; int y; };
    static int helper(int z) { return z - 1; }
    int other_function(struct point *p, long factor) {
        long acc = p->x * factor;
        return (int)acc + helper(p->y);
    }
    double global_scale = 2.5;
    """
    static let mainSource = """
    #include <stdio.h>
    struct record;
    int compute(struct record *r, int scale);
    struct point;
    int other_function(struct point *p, long factor);
    extern struct record global_record;
    int main(int argc, char **argv) {
        int r = compute(&global_record, argc);
        printf("%d\\n", r);
        return r > 1000 ? other_function(0, 1) : 0;
    }
    """
    static let offsetsSource = """
    #include <stdio.h>
    #include <stddef.h>
    """ + typesSource.components(separatedBy: "int counter")[0] + """
    int main(void) {
        printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu %zu\\n", offsetof(struct record, tag), offsetof(struct record, value),
               offsetof(struct record, d), offsetof(struct record, grid), offsetof(struct record, u), offsetof(struct record, pos),
               offsetof(struct record, c), offsetof(struct record, name), offsetof(struct record, callback), sizeof(struct record));
        return 0;
    }
    """
    static let cxxSource = """
    namespace ns {
    struct Widget {
        int a;
        int get(int bias) const;
        static int instances;
    };
    int Widget::get(int bias) const { return a + bias; }
    int Widget::instances = 3;
    }
    int use_widget(ns::Widget &w) { return w.get(2); }
    """

    static let fixtureDir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-dwarf-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    @discardableResult
    static func run(_ args: [String], output: Bool = false) throws -> (status: Int32, out: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = output ? pipe : FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        let data = output ? pipe.fileHandleForReading.readDataToEndOfFile() : Data()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    static func path(_ n: String) -> String { fixtureDir.appendingPathComponent(n).path }

    static let sourcesWritten: Bool = {
        for (n, src) in [("types.c", typesSource), ("other.c", otherSource), ("main.c", mainSource),
                         ("offsets.c", offsetsSource), ("widget.cpp", cxxSource)] {
            try? src.write(to: fixtureDir.appendingPathComponent(n), atomically: true, encoding: .utf8)
        }
        return true
    }()

    /// Linked arm64 executable with `-g<version>` plus its dSYM; returns the binary path.
    static func program(dwarf: Int = 5, opt: String = "-O0", name: String? = nil) throws -> String {
        _ = sourcesWritten
        let out = path(name ?? "prog_v\(dwarf)")
        if FileManager.default.fileExists(atPath: out + ".dSYM") { return out }
        // Compile to objects first: dsymutil reads DWARF from the objects named in the debug map.
        var objects: [String] = []
        for src in ["types.c", "other.c", "main.c"] {
            let o = out + "_" + src + ".o"
            try #require(try run(["clang", "-arch", "arm64", "-gdwarf-\(dwarf)", opt, "-c", path(src), "-o", o]).status == 0)
            objects.append(o)
        }
        try #require(try run(["clang", "-arch", "arm64"] + objects + ["-o", out]).status == 0)
        try #require(try run(["dsymutil", out, "-o", out + ".dSYM"]).status == 0)
        return out
    }

    /// Object file with embedded DWARF.
    static func object(_ source: String, dwarf: Int, cxx: Bool = false) throws -> String {
        _ = sourcesWritten
        let out = path("\(source)_v\(dwarf).o")
        if FileManager.default.fileExists(atPath: out) { return out }
        try #require(try run([cxx ? "clang++" : "clang", "-arch", "arm64", "-gdwarf-\(dwarf)", "-O0", "-c", path(source), "-o", out]).status == 0)
        return out
    }

    static func image(_ p: String) throws -> LoadedImage { try Loader.load(url: URL(fileURLWithPath: p)) }

    static func line(of marker: String, in source: String) -> Int {
        source.components(separatedBy: "\n").firstIndex { $0.contains(marker) }.map { $0 + 1 } ?? -1
    }

    // MARK: Units and sources

    @Test func embeddedDWARFUsesELFLoadAddresses() throws {
        let image = try Self.image(Self.program())
        let original = try DWARFDebugInfo.load(for: image)
        let debug = original.debugImage
        var fixture = ELFFixture.x86_64PIE()
        fixture.debugSections = debug.sections.filter { $0.segment == "__DWARF" && $0.size > 0 }.map { section in
            let offset = debug.sliceOffset + Int(section.fileOffset)
            let bytes = UnsafeRawBufferPointer(start: debug.file.base.advanced(by: offset), count: Int(section.size))
            return ("." + String(section.name.dropFirst(2)), Array(bytes))
        }
        let loaded = try fixture.load("pie-debug", options: .init(rawBase: 0x400000))
        let relocated = try DWARFDebugInfo.load(for: loaded)
        let entry = try #require(original.functions.first { $0.name == "compute" }?.entry)
        let moved = entry + 0x400000
        #expect(relocated.function(containing: moved)?.name == "compute")
        #expect(relocated.function(containing: entry) == nil)
        let source = try #require(original.sourceLocation(for: entry))
        #expect(relocated.sourceLocation(for: moved)?.line == source.line)
        #expect(relocated.addresses(file: source.file, line: source.line) ==
                original.addresses(file: source.file, line: source.line).map { $0 + 0x400000 })
        #expect(relocated.globals.map(\.address) == original.globals.map { $0.address + 0x400000 })
    }

    @Test func dsymIsFoundNextToTheBinaryAndUUIDMatches() throws {
        let p = try Self.program()
        let img = try Self.image(p)
        let info = try DWARFDebugInfo.load(for: img, binaryURL: URL(fileURLWithPath: p))
        #expect(info.origin.kind == .dsym)
        #expect(info.origin.uuidMatch == true)
        #expect(info.origin.path.hasSuffix(".dSYM/Contents/Resources/DWARF/prog_v5"))
        let cus = info.units.filter { $0.kind == "compile" }
        #expect(cus.count == 3)
        #expect(cus.allSatisfy { $0.version == 5 && $0.language?.hasPrefix("C") == true && $0.producer?.contains("clang") == true })
        #expect(Set(cus.compactMap { $0.name.map { ($0 as NSString).lastPathComponent } }) == ["types.c", "other.c", "main.c"])
        #expect(info.diagnostics.isEmpty, "\(info.diagnostics)")
    }

    @Test(arguments: [4, 5])
    func objectFilesCarryEmbeddedDWARF(_ version: Int) throws {
        let o = try Self.object("types.c", dwarf: version)
        let info = try #require(DWARFDebugInfo(image: try Self.image(o)))
        #expect(info.origin.kind == .embedded)
        #expect(info.units.count == 1)
        #expect(info.units[0].version == version)
        let names = Set(info.functions.compactMap(\.name))
        #expect(names.isSuperset(of: ["compute", "helper"]))
        let compute = try #require(info.functions.first { $0.name == "compute" })
        #expect(compute.parameters.map(\.name) == ["r", "scale"])
        #expect((compute.highPC ?? 0) > (compute.lowPC ?? 0))
        try Self.checkRecordLayout(info.typeGraph)
        #expect(info.diagnostics.isEmpty, "\(info.diagnostics)")
    }

    // MARK: Functions

    @Test(arguments: [4, 5])
    func functionRangesMatchTheSymbolTable(_ version: Int) throws {
        let p = try Self.program(dwarf: version)
        let img = try Self.image(p)
        let info = try DWARFDebugInfo.load(for: img)
        let syms = Dictionary(img.symbols.map { ($0.name, $0.address) }, uniquingKeysWith: { a, _ in a })
        for name in ["compute", "other_function", "main"] {
            let f = try #require(info.functions.first { $0.name == name }, "\(name) missing")
            #expect(f.entry == syms["_" + name], "\(name): DWARF \(f.entry?.hex ?? "-") vs symbol \(syms["_" + name]?.hex ?? "-")")
            #expect(f.ranges.count == 1)
            #expect((f.highPC ?? 0) > (f.lowPC ?? 0))
            #expect(img.isExecutable(f.lowPC ?? 0))
            #expect(info.function(containing: (f.lowPC ?? 0) + 4)?.name == name)
        }
        // The two static helpers (one per file) are both present.
        #expect(info.functions.filter { $0.name == "helper" }.count == 2)
        #expect(info.functions.first { $0.name == "compute" }?.isExternal == true)
        #expect(info.functions.first { $0.name == "helper" }?.isExternal == false)
    }

    @Test(arguments: [4, 5])
    func parametersAndLocalsHaveNamesTypesAndLocations(_ version: Int) throws {
        let p = try Self.program(dwarf: version)
        let info = try DWARFDebugInfo.load(for: try Self.image(p))
        let g = info.typeGraph
        let compute = try #require(info.functions.first { $0.name == "compute" })
        #expect(compute.parameters.map(\.name) == ["r", "scale"])
        #expect(compute.parameters.map { g.name(of: $0.type) } == ["struct record *", "int"])
        #expect(g.name(of: compute.returnType) == "int")
        #expect(compute.declFile?.hasSuffix("types.c") == true)
        #expect(compute.declLine == Self.line(of: "int compute(", in: Self.typesSource))
        let locals = Dictionary(compute.locals.map { ($0.name ?? "?", $0) }, uniquingKeysWith: { a, _ in a })
        #expect(Set(locals.keys).isSuperset(of: ["sum", "i", "cell", "inner"]))
        #expect(locals["sum"]?.scopeDepth == 0)
        #expect(locals["i"].map { $0.scopeDepth >= 1 } == true)
        #expect(locals["inner"]?.scopeDepth == 1)
        // -O0 locals live in the frame.
        for v in compute.parameters + compute.locals {
            switch v.location {
            case .frameOffset?, .registerOffset?: break
            default: Issue.record("\(v.name ?? "?"): unexpected location \(String(describing: v.location))")
            }
        }
        #expect(compute.frameBase != nil)
        // The always_inline helper shows up as an inlined call.
        #expect(compute.inlinedCalls.contains { $0.name == "square" && $0.depth == 1 && $0.callLine == Self.line(of: "square(sum)", in: Self.typesSource) })
        // The function-scope static is a global, not a local.
        #expect(!locals.keys.contains("calls"))
        let calls = try #require(info.globals.first { $0.name == "calls" })
        #expect(calls.enclosingFunction == "compute")

        let other = try #require(info.functions.first { $0.name == "other_function" })
        #expect(other.parameters.map { g.declaration(of: $0.type, named: $0.name ?? "") } == ["struct point *p", "long factor"])
        #expect(other.locals.map(\.name) == ["acc"])
    }

    @Test func globalsHaveAddressesAndTypes() throws {
        let p = try Self.program()
        let img = try Self.image(p)
        let info = try DWARFDebugInfo.load(for: img)
        let g = info.typeGraph
        let syms = Dictionary(img.symbols.map { ($0.name, $0.address) }, uniquingKeysWith: { a, _ in a })
        for (name, type) in [("counter", "int"), ("global_record", "struct record"), ("global_scale", "double"), ("hidden_total", "int")] {
            let v = try #require(info.globals.first { $0.name == name }, "\(name) missing")
            #expect(g.name(of: v.type) == type)
            #expect(img.isMapped(v.address))
            if let s = syms["_" + name] { #expect(s == v.address) }
        }
        #expect(info.globals.first { $0.name == "counter" }?.isExternal == true)
    }

    // MARK: Types

    static func checkRecordLayout(_ g: DWARFTypeGraph, expectedOffsets: [UInt64]? = nil) throws {
        let rec = try #require(g.definition(named: "record"))
        #expect(rec.kind == .structure)
        let m = Dictionary(rec.members.compactMap { m in m.name.map { ($0, m) } }, uniquingKeysWith: { a, _ in a })
        let exp = expectedOffsets ?? [0, 4, 8, 16, 32, 36, 44, 48, 56, 64]
        for (i, n) in ["tag", "value", "d", "grid", "u", "pos", "c", "name", "callback"].enumerated() {
            #expect(m[n]?.byteOffset == exp[i], "\(n): \(m[n]?.byteOffset.map(String.init) ?? "nil") != \(exp[i])")
        }
        #expect(rec.byteSize == exp[9])
        // Bitfields: storage unit at 28, three then five bits.
        #expect(m["flag"]?.bitSize == 3)
        #expect(m["flag"]?.bitOffset == 28 * 8)
        #expect(m["mode"]?.bitSize == 5)
        #expect(m["mode"]?.bitOffset == 28 * 8 + 3)
        // Member types.
        #expect(g.name(of: m["grid"]?.type) == "short [3][2]")
        #expect(g[m["grid"]!.type!]?.dimensions.map(\.count) == [3, 2])
        #expect(g.name(of: m["pos"]?.type) == "point_t")
        #expect(g.name(of: g.stripped(m["pos"]?.type)) == "struct point")
        #expect(g.name(of: m["name"]?.type) == "const char *")
        #expect(g.name(of: m["callback"]?.type) == "int (*)(int, char)")
        #expect(g.declaration(of: m["callback"]?.type, named: "callback") == "int (*callback)(int, char)")
        let u = try #require(m["u"]?.type.flatMap { g[$0] })
        #expect(u.kind == .union)
        #expect(u.members.map(\.byteOffset) == [0, 0])
        let color = try #require(g.definition(named: "color"))
        #expect(color.kind == .enumeration)
        #expect(color.enumerators.map(\.name) == ["RED", "GREEN", "BLUE"])
        #expect(color.enumerators.map(\.value) == [0, 5, -2])
        #expect(g.size(of: m["grid"]?.type) == 12)
        let layout = g.layout(of: rec.id)
        #expect(layout.contains("struct record {"))
        #expect(layout.contains("unsigned int flag : 3;"))
        #expect(layout.contains("0x1c:3"))
    }

    @Test(arguments: [4, 5])
    func structMemberOffsetsMatchTheCompiler(_ version: Int) throws {
        _ = Self.sourcesWritten
        let exe = Self.path("offsets")
        if !FileManager.default.fileExists(atPath: exe) {
            try #require(try Self.run(["clang", "-arch", "arm64", Self.path("offsets.c"), "-o", exe]).status == 0)
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        let pipe = Pipe()
        p.standardOutput = pipe
        try p.run()
        let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        p.waitUntilExit()
        let expected = text.split(whereSeparator: \.isWhitespace).compactMap { UInt64($0) }
        try #require(expected.count == 10)
        let info = try DWARFDebugInfo.load(for: try Self.image(try Self.program(dwarf: version)))
        try Self.checkRecordLayout(info.typeGraph, expectedOffsets: expected)
        // Per-unit duplicates of struct point collapse to one canonical node.
        let g = info.typeGraph
        let points = g.lookup(name: "point").filter { g[$0]?.kind == .structure }
        #expect(points.count >= 2)
        #expect(Set(points.map(g.canonical)).count == 1)
        // A forward declaration (main.c's `struct record;`) maps to the definition.
        if let decl = g.lookup(name: "record").first(where: { g[$0]?.isDeclaration == true }) {
            #expect(g[g.canonical(decl)]?.isDeclaration == false)
        }
    }

    @Test func cxxNamesAreQualified() throws {
        let o = try Self.object("widget.cpp", dwarf: 5, cxx: true)
        let info = try #require(DWARFDebugInfo(image: try Self.image(o)))
        let get = try #require(info.functions.first { $0.name == "get" })
        #expect(get.qualifiedName == "ns::Widget::get")
        #expect(get.linkageName?.hasPrefix("_ZNK2ns6Widget3get") == true)
        #expect(get.parameters.map(\.name) == ["this", "bias"])
        #expect(get.parameters.first?.isArtificial == true)
        #expect(DWARFImporter.importName(get) == "ns::Widget::get(int) const")
        let w = try #require(info.typeGraph.definition(named: "ns::Widget"))
        #expect(w.members.first { $0.name == "a" }?.byteOffset == 0)
        #expect(w.members.first { $0.name == "instances" }?.isStatic == true)
        #expect(info.globals.contains { $0.qualifiedName == "ns::Widget::instances" || $0.linkageName == "_ZN2ns6Widget9instancesE" })
    }

    // MARK: Line table

    @Test(arguments: [4, 5])
    func lineTableMapsAddressesBothWays(_ version: Int) throws {
        let p = try Self.program(dwarf: version)
        let info = try DWARFDebugInfo.load(for: try Self.image(p))
        let compute = try #require(info.functions.first { $0.name == "compute" })
        let entry = try #require(compute.entry)
        let loc = try #require(info.sourceLocation(for: entry))
        #expect(loc.file.hasSuffix("/types.c"))
        #expect(loc.line == compute.declLine)
        let cellLine = Self.line(of: "MARK_CELL", in: Self.typesSource)
        let addrs = info.addresses(file: "types.c", line: cellLine)
        #expect(!addrs.isEmpty)
        for a in addrs {
            #expect(compute.contains(a))
            #expect(info.sourceLocation(for: a)?.line == cellLine)
        }
        // A path suffix with a directory also matches; unknown files match nothing.
        #expect(info.addresses(file: Self.fixtureDir.lastPathComponent + "/types.c", line: cellLine) == addrs)
        #expect(info.addresses(file: "nope.c", line: cellLine).isEmpty)
        // Rows are sorted and every compile unit contributed.
        let t = info.lineTable
        #expect(zip(t.rows, t.rows.dropFirst()).allSatisfy { $0.address <= $1.address })
        #expect(Set(t.files.map { ($0 as NSString).lastPathComponent }).isSuperset(of: ["types.c", "other.c", "main.c"]))
        // Past the end of the text there is no line info.
        let last = try #require(info.functions.compactMap(\.highPC).max())
        #expect(info.sourceLocation(for: last + 0x10000) == nil)
    }

    // MARK: Applying to a stripped binary

    static func strippedCopy() throws -> (binary: String, unstripped: String) {
        let p = try program()
        let dir = fixtureDir.appendingPathComponent("stripped")
        let bin = dir.appendingPathComponent("prog_v5").path
        if FileManager.default.fileExists(atPath: bin) { return (bin, p) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try FileManager.default.copyItem(atPath: p, toPath: bin)
        try #require(try run(["strip", bin]).status == 0)
        try FileManager.default.copyItem(atPath: p + ".dSYM", toPath: bin + ".dSYM")
        return (bin, p)
    }

    @Test func applyNamesStrippedBinaryThroughItsDSYM() throws {
        let (bin, full) = try Self.strippedCopy()
        let fullImg = try Self.image(full)
        let fullSyms = Dictionary(fullImg.symbols.map { (Demangler.stripUnderscore($0.name), $0.address) }, uniquingKeysWith: { a, _ in a })
        let img = try Self.image(bin)
        #expect(img.uuid != nil && img.uuid == fullImg.uuid)
        #expect(!img.symbols.contains { $0.name.hasSuffix("helper") || $0.name.hasSuffix("hidden_total") }, "strip removes local symbols")

        let program = Program(id: "t", image: img, url: URL(fileURLWithPath: bin))
        Analyzer(program: program).run()
        let info = try DWARFDebugInfo.load(for: img, binaryURL: URL(fileURLWithPath: bin))
        #expect(info.origin.kind == .dsym && info.origin.uuidMatch == true)

        // Dry run changes nothing.
        let dry = DWARFImporter(info: info).apply(to: program, options: .init(dryRun: true))
        #expect(dry.functionsRenamed > 0)
        #expect(program.userNames().isEmpty)

        let r = DWARFImporter(info: info).apply(to: program, options: .init(lineComments: true))
        #expect(r.functionsRenamed == dry.functionsRenamed)
        #expect(r.functionsInDWARF == 5) // compute, two helpers, other_function, main (square is always inlined)
        #expect(r.functionsNameTaken == 1, "the second static helper is skipped")
        #expect(r.functionsAlreadyNamed >= 1, "main keeps its exported name")
        #expect(r.commentsAdded >= 5)
        for name in ["compute", "other_function"] {
            if let expected = fullSyms[name] {
                #expect(program.resolve(name) == expected, "\(name)")
            } else {
                // Exported symbols survive strip; then they are counted as already named.
                #expect(program.resolve(name) != nil)
            }
        }
        let helper = try #require(program.resolve("helper"))
        #expect(info.functions.contains { $0.name == "helper" && $0.entry == helper })
        // Globals: the file static has no symbol after strip and gets its DWARF name.
        let hidden = try #require(info.globals.first { $0.name == "hidden_total" })
        #expect(program.name(at: hidden.address) == "hidden_total")
        #expect(program.resolve("compute::calls") != nil)
        let compute = try #require(info.functions.first { $0.name == "compute" }?.entry)
        #expect(program.comment(at: compute) == "types.c:\(Self.line(of: "int compute(", in: Self.typesSource))")
        // Renames are undoable edits.
        #expect(program.canUndo)
        // Applying again is a no-op.
        let again = DWARFImporter(info: info).apply(to: program)
        #expect(again.functionsRenamed == 0 && again.globalsRenamed == 0)
    }

    @Test func mismatchedDSYMIsRejected() throws {
        let (bin, _) = try Self.strippedCopy()
        let otherBuild = try Self.program(dwarf: 5, opt: "-O1", name: "prog_o1")
        let img = try Self.image(bin)
        #expect(throws: SeeError.self) {
            _ = try DWARFDebugInfo.load(for: img, dsymPath: otherBuild + ".dSYM")
        }
        let forced = try DWARFDebugInfo.load(for: img, dsymPath: otherBuild + ".dSYM", requireUUIDMatch: false)
        #expect(forced.origin.uuidMatch == false)
        // No DWARF at all: a clear not-found error.
        let lonely = Self.fixtureDir.appendingPathComponent("lonely")
        try? FileManager.default.createDirectory(at: lonely, withIntermediateDirectories: true)
        let lb = lonely.appendingPathComponent("prog_v5").path
        if !FileManager.default.fileExists(atPath: lb) { try FileManager.default.copyItem(atPath: bin, toPath: lb) }
        do {
            _ = try DWARFDebugInfo.load(for: try Self.image(lb), binaryURL: URL(fileURLWithPath: lb))
            Issue.record("expected not found")
        } catch {
            #expect((error as? SeeError)?.code == "not_found")
        }
    }

    // MARK: Tools

    @Test func toolsExposeDWARF() async throws {
        let (bin, _) = try Self.strippedCopy()
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let opened = try await reg.call("open_binary", arguments: ["path": .string(bin), "wait_seconds": 120])
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        let b: [String: JSONValue] = ["binary_id": .string(id)]

        let info = try await reg.call("dwarf_info", arguments: b)
        #expect(info.untrustedContent)
        #expect(info.structured["source"] == "dsym")
        #expect(info.structured["uuid_match"] == true)
        #expect(info.structured["unit_count"]?.intValue == 3)
        #expect(info.structured["functions"]?.intValue == 5)

        let fns = try await reg.call("dwarf_functions", arguments: b.merging(["filter": "compute"]) { a, _ in a })
        let f = try #require(fns.structured["functions"]?.arrayValue?.first)
        #expect(f["name"] == "compute")
        #expect(f["parameters"]?.arrayValue?.compactMap { $0["name"]?.stringValue } == ["r", "scale"])
        #expect(f["signature"] == "int compute(struct record *r, int scale)")

        let ty = try await reg.call("dwarf_types", arguments: b.merging(["name": "record"]) { a, _ in a })
        #expect(ty.structured["type"]?["layout"]?.stringValue?.contains("unsigned int mode : 5;") == true)
        let typeID = try #require(ty.structured["type"]?["id"]?.stringValue)
        let imported = try await reg.call("dwarf_import_type", arguments: b.merging(["id": .string(typeID)]) { a, _ in a })
        #expect(imported.structured["types"]?.arrayValue?.contains("record") == true)
        let archived = try await reg.call("list_types", arguments: b)
        #expect(archived.structured["types"]?.arrayValue?.contains { $0["name"] == "record" } == true)
        let program = try #require(reg.workspace.session(id)).program
        _ = program.undo()
        let undone = try await reg.call("list_types", arguments: b)
        #expect(undone.structured["types"]?.arrayValue?.contains { $0["name"] == "record" } == false)
        let list = try await reg.call("dwarf_types", arguments: b.merging(["kind": "structure"]) { a, _ in a })
        let names = list.structured["types"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(names.filter { $0 == "point" }.count == 1, "duplicates collapse")

        let entry = try #require(f["entry"]?.stringValue)
        let line = try await reg.call("source_line", arguments: b.merging(["address": .string(entry)]) { a, _ in a })
        #expect(line.structured["function"] == "compute")
        #expect(line.structured["file"]?.stringValue?.hasSuffix("types.c") == true)
        let rev = try await reg.call("source_line", arguments: b.merging(["file": "types.c", "line": .int(Int64(Self.line(of: "MARK_CELL", in: Self.typesSource)))]) { a, _ in a })
        #expect(rev.structured["addresses"]?.arrayValue?.isEmpty == false)

        let dry = try await reg.call("dwarf_apply", arguments: b.merging(["dry_run": true]) { a, _ in a })
        #expect(dry.structured["functions_renamed"]?.intValue ?? 0 > 0)
        let applied = try await reg.call("dwarf_apply", arguments: b)
        #expect(applied.structured["functions_renamed"] == dry.structured["functions_renamed"])
        let s = try #require(reg.workspace.session(id))
        #expect(s.program.resolve("helper") != nil)
    }

    // MARK: ELF relocatable objects

    /// A synthesized x86-64 object with DWARF 4 whose .debug_info/.debug_line values all come
    /// from RELA relocations (in-place values are 0): addresses must follow the loader's
    /// synthetic section layout and string offsets must be resolved.
    @Test func elfObjectDebugSectionsAreRelocated() throws {
        func u16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8)] }
        func u32(_ v: UInt32) -> [UInt8] { Enc.le32(v) }
        let abbrev: [UInt8] = [1, 0x11, 1, 0x03, 0x0e, 0x11, 0x01, 0x12, 0x06, 0x10, 0x17, 0, 0,
                               2, 0x2e, 0, 0x03, 0x0e, 0x11, 0x01, 0x12, 0x06, 0, 0,
                               3, 0x34, 0, 0x03, 0x0e, 0x02, 0x18, 0, 0, 0]
        let str = Array("pad\0obj.c\0compute\0helper\0counter\0".utf8)
        let z4 = [UInt8](repeating: 0, count: 4), z8 = [UInt8](repeating: 0, count: 8)
        var info: [UInt8] = u32(78) + u16(4) + z4 + [8]
        info += [1] + z4 + z8 + u32(0x36) + z4          // compile unit: name, low_pc, high_pc, stmt_list
        info += [2] + z4 + z8 + u32(0x1f)               // compute
        info += [2] + z4 + z8 + u32(6)                  // helper
        info += [3] + z4 + [9, 0x03] + z8 + [0]          // counter: DW_OP_addr
        #expect(info.count == 82)
        typealias R = ELFObjectFixture.Reloc
        let infoRelocs = [R(offset: 6, type: 10, symbol: ".debug_abbrev"), R(offset: 12, type: 10, symbol: ".debug_str", addend: 4),
                          R(offset: 16, type: 1, symbol: ".text"), R(offset: 28, type: 10, symbol: ".debug_line"),
                          R(offset: 33, type: 10, symbol: ".debug_str", addend: 10), R(offset: 37, type: 1, symbol: ".text"),
                          R(offset: 50, type: 10, symbol: ".debug_str", addend: 18), R(offset: 54, type: 1, symbol: ".text", addend: 0x30),
                          R(offset: 67, type: 10, symbol: ".debug_str", addend: 25), R(offset: 73, type: 1, symbol: "counter")]
        var line: [UInt8] = u32(59) + u16(4) + u32(29) + [1, 1, 1, 0xfb, 14, 13] + [0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]
        line += [0] + Array("obj.c".utf8) + [0, 0, 0, 0] + [0]
        line += [0x00, 9, 0x02] + z8 + [0x03, 9, 0x01, 0x02, 0x30, 0x03, 5, 0x01, 0x02, 6, 0x00, 1, 0x01]
        #expect(line.count == 63)
        var o = ELFObjectFixture.x86_64()
        o.extra = [(".debug_abbrev", abbrev, []), (".debug_info", info, infoRelocs), (".debug_str", str, []),
                   (".debug_line", line, [R(offset: 42, type: 1, symbol: ".text")])]
        let img = try o.load("obj-dwarf-x64.o")
        let syms = Dictionary(img.symbols.map { ($0.name, $0.address) }, uniquingKeysWith: { a, _ in a })
        let info5 = try DWARFDebugInfo.load(for: img)
        #expect(info5.units.first?.name == "obj.c")
        #expect(info5.units.first?.lowPC == syms["compute"])
        let compute = try #require(info5.functions.first { $0.name == "compute" })
        let helper = try #require(info5.functions.first { $0.name == "helper" })
        #expect(compute.entry == syms["compute"] && compute.entry == 0x10000)
        #expect(helper.entry == syms["helper"] && helper.highPC == (syms["helper"] ?? 0) + 6)
        #expect(info5.globals.first { $0.name == "counter" }?.address == syms["counter"])
        #expect(info5.sourceLocation(for: syms["compute"] ?? 0)?.line == 10)
        #expect(info5.sourceLocation(for: (syms["helper"] ?? 0) + 2)?.line == 15)
        #expect(info5.sourceLocation(for: syms["helper"] ?? 0)?.file.hasSuffix("obj.c") == true)
        #expect(info5.addresses(file: "obj.c", line: 15) == [syms["helper"] ?? 0])
        // Names apply to the analysed object (entries are executable addresses of the image).
        let p = Program(id: "dwarf-obj", image: img, url: img.file.url)
        Analyzer(program: p).run()
        let report = DWARFImporter(info: info5).apply(to: p, options: .init(dryRun: true))
        #expect(report.functionsNotInImage == 0 && report.globalsNotInImage == 0)
    }

    static let elfSource = """
    int counter = 3;
    static int helper(int x) {
        return x * 2 + counter; // HELPER_BODY
    }
    int compute(int a) {
        int r = helper(a); // COMPUTE_CALL
        return r + 1;
    }
    """

    /// Real ELF objects from clang (cross-compiled, no linker): DWARF 4 and 5 for x86-64,
    /// AArch64 (RELA) and i386, ARM (REL, addends in place).
    @Test(.enabled(if: ELFTests.clangELF), arguments: [4, 5])
    func clangELFObjectDWARFMatchesTheLoadedImage(_ version: Int) throws {
        for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "i386-unknown-linux-gnu", "armv7a-unknown-linux-gnueabihf"] {
            let obj = try ELFTests.clangObject(Self.elfSource, name: "dwarf-\(triple)-v\(version)",
                                               args: ["-target", triple, "-gdwarf-\(version)", "-O0", "-fno-pic"] + (triple.hasPrefix("arm") ? ["-marm"] : []))
            let img = try Loader.load(url: obj)
            let info = try DWARFDebugInfo.load(for: img)
            let syms = Dictionary(img.symbols.map { ($0.name, $0.address) }, uniquingKeysWith: { a, _ in a })
            for name in ["compute", "helper"] {
                let f = try #require(info.functions.first { $0.name == name }, "\(triple) v\(version): \(name) missing")
                #expect(f.entry == syms[name] && (f.entry ?? 0) >= 0x10000, "\(triple) v\(version) \(name): \(f.entry?.hex ?? "-") vs \(syms[name]?.hex ?? "-")")
                #expect(img.isExecutable(f.lowPC ?? 0) && (f.highPC ?? 0) > (f.lowPC ?? 0), "\(triple) v\(version)")
                #expect(info.function(containing: (f.lowPC ?? 0) + 2)?.name == name, "\(triple) v\(version)")
            }
            #expect(info.globals.first { $0.name == "counter" }?.address == syms["counter"], "\(triple) v\(version)")
            let compute = try #require(info.functions.first { $0.name == "compute" })
            #expect(info.sourceLocation(for: compute.entry ?? 0)?.line == compute.declLine, "\(triple) v\(version)")
            let callLine = Self.line(of: "COMPUTE_CALL", in: Self.elfSource)
            let addrs = info.addresses(file: "dwarf-\(triple)-v\(version).c", line: callLine)
            #expect(!addrs.isEmpty && addrs.allSatisfy { compute.contains($0) }, "\(triple) v\(version): \(addrs)")
            #expect(info.diagnostics.isEmpty, "\(triple) v\(version): \(info.diagnostics)")
        }
    }

    // MARK: Low-level

    @Test func lebAndSectionNames() {
        let bytes: [UInt8] = [0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f]
        bytes.withUnsafeBytes { buf in
            var c = DWCursor(buf, bigEndian: false)
            #expect((try? c.uleb()) == 624_485)
            #expect((try? c.sleb()) == -1)
            #expect((try? c.sleb()) == -128)
        }
        #expect(DWARFSectionKind.from(sectionName: "__debug_str_offs") == .strOffsets)
        #expect(DWARFSectionKind.from(sectionName: ".debug_info") == .info)
        #expect(DWARFSectionKind.from(sectionName: "__debug_line_str") == .lineStr)
        #expect(DWARFSectionKind.from(sectionName: "__text") == nil)
        #expect(DWARFTypeID(string: DWARFTypeID(rawValue: 0x1234).description) == DWARFTypeID(rawValue: 0x1234))
    }
}
