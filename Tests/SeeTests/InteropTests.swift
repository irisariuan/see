import Testing
import Foundation
import SQLite3
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeTypes
@testable import SeeTools

/// Analysis interchange (docs/interop.md): every format with a small generated fixture.
@Suite(.serialized) struct InteropTests {
    // MARK: Helpers

    private func tempDir() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-interop-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    private func openLs(analyze: Bool = false) async throws -> (Workspace, Session) {
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: "/bin/ls", analyze: analyze)
        if analyze { _ = await ws.waitForAnalysis(s, timeout: 300) }
        return (ws, s)
    }

    /// Code and data addresses inside /bin/ls for fixtures.
    private func addresses(_ s: Session) throws -> (code: [Address], data: Address) {
        let img = s.program.image
        let text = try #require(img.sections.first { $0.kind == .code && $0.size > 0x400 })
        let data = try #require(img.sections.first { ($0.kind == .data || $0.kind == .constData) && $0.size >= 0x40 })
        return ([text.address + 0x40, text.address + 0x100, text.address + 0x200], data.address + 0x10)
    }

    private func hex(_ a: Address) -> String { String(a, radix: 16) }

    // MARK: Model helpers

    @Test func formatDetection() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let xml = dir.appendingPathComponent("a.dat"); try Data("<?xml version=\"1.0\"?><PROGRAM/>".utf8).write(to: xml)
        let idb = dir.appendingPathComponent("b.dat"); try Data("IDA2\0\0".utf8).write(to: idb)
        let idc = dir.appendingPathComponent("c.idc"); try Data("static main() {}".utf8).write(to: idc)
        #expect(InteropFormat.detect(xml) == .ghidraXML)
        #expect(InteropFormat.detect(idb) == .idaDatabase)
        #expect(InteropFormat.detect(idc) == .idc)
        #expect(InteropFormat.exportFormat(forExtension: "BinExport") == .binExport)
        #expect(InteropText.unquote(InteropText.quoted("a\"b\\c\nd\té")) == "a\"b\\c\nd\té")
        #expect(IDCScript.integer("0x1000 + 0x20") == 0x1020)
        #expect(IDCScript.integer("E_PREV + 2") == 1002)
        #expect(IDCScript.integer("SN_NOWARN | SN_NOCHECK") == 0x101)
    }

    // MARK: Ghidra XML

    private func ghidraFixture(code: [Address], data: Address, base: Address) -> String {
        """
        <?xml version="1.0" standalone="yes"?>
        <?program_dtd version="1"?>
        <PROGRAM NAME="ls" EXE_PATH="/bin/ls" EXE_FORMAT="Mac OS X Mach-O" IMAGE_BASE="\(hex(base))">
            <PROCESSOR NAME="AARCH64" ENDIAN="little" ADDRESS_MODEL="64-bit" />
            <DATATYPES>
                <STRUCTURE NAME="gpoint" NAMESPACE="/" SIZE="0xc">
                    <MEMBER OFFSET="0x0" DATATYPE="int" DATATYPE_NAMESPACE="/" NAME="x" SIZE="0x4" />
                    <MEMBER OFFSET="0x8" DATATYPE="undefined4" DATATYPE_NAMESPACE="/" NAME="y" SIZE="0x4" />
                </STRUCTURE>
                <ENUM NAME="gcolor" NAMESPACE="/" SIZE="0x4">
                    <ENUM_ENTRY NAME="G_RED" VALUE="0x0" />
                    <ENUM_ENTRY NAME="G_BLUE" VALUE="0x2" />
                </ENUM>
                <TYPE_DEF NAME="gpoint_t" NAMESPACE="/" DATATYPE="gpoint" DATATYPE_NAMESPACE="/" />
            </DATATYPES>
            <DATA>
                <DEFINED_DATA ADDRESS="ram:\(hex(data))" DATATYPE="dword" DATATYPE_NAMESPACE="/" SIZE="0x4" />
            </DATA>
            <COMMENTS>
                <COMMENT ADDRESS="\(hex(code[0]))" TYPE="end-of-line">eol &amp; more</COMMENT>
                <COMMENT ADDRESS="\(hex(code[0]))" TYPE="pre">line one
        line two</COMMENT>
                <COMMENT ADDRESS="\(hex(code[1]))" TYPE="repeatable">rpt</COMMENT>
            </COMMENTS>
            <BOOKMARKS>
                <BOOKMARK ADDRESS="\(hex(code[1]))" TYPE="Note" CATEGORY="crypto" DESCRIPTION="check this" />
            </BOOKMARKS>
            <SYMBOL_TABLE>
                <SYMBOL ADDRESS="\(hex(code[0]))" NAME="ghidra_main" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
                <SYMBOL ADDRESS="\(hex(data))" NAME="g_counter" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y" />
            </SYMBOL_TABLE>
            <FUNCTIONS>
                <FUNCTION ENTRY_POINT="\(hex(code[0]))" NAME="ghidra_main" LIBRARY_FUNCTION="n">
                    <ADDRESS_RANGE START="\(hex(code[0]))" END="\(hex(code[0] + 0x3f))" />
                    <TYPEINFO_CMT>int ghidra_main(int argc, char * * argv, undefined8 extra)</TYPEINFO_CMT>
                </FUNCTION>
            </FUNCTIONS>
        </PROGRAM>
        """
    }

    @Test func ghidraXMLImportAppliesAsOneUndoStep() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        let base = s.program.image.imageBase
        // The fixture claims a different base: addresses are rebased on import.
        let fakeBase: Address = 0x40_0000
        let fixture = ghidraFixture(code: code.map { $0 - base + fakeBase }, data: data - base + fakeBase, base: fakeBase)
        let a = try GhidraXML.read(Data(fixture.utf8))
        #expect(a.imageBase == fakeBase)
        #expect(a.functions.count == 1)
        #expect(a.functions[0].prototype == "int ghidra_main(int argc, char * * argv, uint64_t extra)")
        #expect(a.functions[0].end == code[0] - base + fakeBase + 0x40)
        #expect(a.symbols.map(\.name) == ["g_counter"])  // the function's symbol row is folded into FUNCTIONS
        #expect(a.types.count == 3)
        #expect(a.comments.first { $0.kind == .pre }?.text == "line one\nline two")

        let undoBefore = s.program.history().undo.count
        let r = InteropApplier.apply(a, to: s.program)
        #expect(r.warnings.filter { !$0.contains("TIL") }.isEmpty, "\(r.warnings)")
        #expect(r.delta == Int64(bitPattern: base &- fakeBase))
        #expect(s.program.name(at: code[0]) == "ghidra_main")
        #expect(s.program.name(at: data) == "g_counter")
        #expect(s.program.comment(at: code[0]) == "eol & more")
        #expect(ListingAnnotationEditor.comment(s.program, at: code[0], kind: .pre) == "line one\nline two")
        #expect(ListingAnnotationEditor.comment(s.program, at: code[1], kind: .repeatable) == "rpt")
        #expect(s.program.bookmark(at: code[1]) == BookmarkEntry(note: "check this", tags: ["crypto"]))
        let archive = TypeArchive.forProgram(s.program)
        #expect(archive.definition(named: "gpoint")?.layout?.size == 12)
        #expect(archive.definition(named: "gpoint")?.layout?.members.last?.offset == 8)
        #expect(archive.definition(named: "gcolor") != nil)
        #expect(archive.definition(named: "gpoint_t") != nil)
        #expect(DataItems.forProgram(s.program).item(containing: data)?.size == 4)
        #expect(s.program.function(at: code[0]) != nil)
        #expect(archive.signature(at: code[0])?.parameters.count == 3)
        #expect(r.names >= 2 && r.comments == 3 && r.bookmarks == 1 && r.types == 3 && r.data == 1 && r.prototypes == 1)

        // One undo step reverts all of it; redo re-applies it.
        #expect(s.program.history().undo.count == undoBefore + 1)
        s.program.undo()
        #expect(s.program.userNames()[code[0]] == nil)
        #expect(s.program.comment(at: code[0]) == nil)
        #expect(s.program.bookmark(at: code[1]) == nil)
        #expect(archive.definition(named: "gpoint") == nil)
        #expect(DataItems.forProgram(s.program).item(containing: data) == nil)
        s.program.redo()
        #expect(s.program.name(at: code[0]) == "ghidra_main")
        #expect(archive.definition(named: "gpoint") != nil)

        // Re-importing changes nothing; keep-existing skips user names.
        var keep = InteropApplyOptions(); keep.overwrite = false
        var renamed = a
        renamed.symbols[0].name = "other_name"
        let r2 = InteropApplier.apply(renamed, to: s.program, options: keep)
        #expect(s.program.name(at: data) == "g_counter")
        #expect(r2.skipped >= 1)
    }

    @Test func ghidraXMLRoundTrip() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        try annotate(s, code: code, data: data)
        let (xml, counts) = try Interop.render(s.program, format: .ghidraXML)
        #expect(counts["types"] == 1)
        let back = try GhidraXML.read(xml)
        #expect(back.imageBase == s.program.image.imageBase)
        #expect(back.symbols.contains { $0.address == data && $0.name == "exported_data" })
        #expect(back.comments.contains { $0.address == code[0] && $0.kind == .regular && $0.text == "hello <world>" })
        #expect(back.comments.contains { $0.address == code[1] && $0.kind == .post && $0.text == "after" })
        #expect(back.bookmarks.contains { $0.address == code[2] && $0.category == "todo" && $0.note == "look" })
        #expect(back.data.contains { $0.address == data && $0.type == "dword" && $0.count == 2 })
        #expect(back.types.count == 1 && back.types[0].contains("struct xpoint"))

        // Importing the export into a fresh session reproduces the annotations.
        let (ws2, s2) = try await openLs()
        defer { try? ws2.close(s2.id) }
        let r = InteropApplier.apply(back, to: s2.program)
        #expect(s2.program.name(at: data) == "exported_data")
        #expect(s2.program.comment(at: code[0]) == "hello <world>")
        #expect(TypeArchive.forProgram(s2.program).definition(named: "xpoint")?.layout?.size == 8)
        #expect(r.data == 1)
    }

    /// Annotations used by the export tests.
    private func annotate(_ s: Session, code: [Address], data: Address) throws {
        s.program.apply(.rename(data, "exported_data"))
        s.program.apply(.comment(code[0], "hello <world>"))
        ListingAnnotationEditor.setComment(s.program, at: code[1], kind: .post, text: "after")
        s.program.apply(.bookmark(code[2], BookmarkEntry(note: "look", tags: ["todo"])))
        try TypeArchive.forProgram(s.program).define(cSource: "struct xpoint { int x; int y; };")
        let items = DataItems.forProgram(s.program)
        _ = try items.define(try items.parse("dword", count: 2, at: data), at: data)
    }

    // MARK: IDC

    @Test func idcImportReadsOldAndNewAPI() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        let c = code.map { "0X" + String($0, radix: 16, uppercase: true) }
        let d = "0X" + String(data, radix: 16, uppercase: true)
        let script = """
        #include <idc.idc>
        static Structures_0(id) {
            auto mid;
            id = add_struc(-1, "ida_pair", 0);
            mid = add_struc_member(id, "first", 0X0, 0x20000400, -1, 4);
            mid = add_struc_member(id, "second", 0X8, 0x30000400, -1, 8);
            return id;
        }
        static Enums_0(id) {
            id = add_enum(-1, "ida_mode", 0x1100000);
            add_enum_member(id, "MODE_A", 0X1, -1);
            add_enum_member(id, "MODE_B", 0X4, -1);
            return id;
        }
        static main() {
            /* a comment with set_name(0x1, "ignored") inside */
            MakeName(\(c[0]), "ida_entry");
            add_func(\(c[0]), \(c[0]) + 0x40);
            SetType(\(c[0]), "int __cdecl ida_entry(int a, char *b);");
            set_name(\(c[1]), "ida_label", SN_NOWARN);   // trailing comment
            set_cmt(\(c[0]), "regular " "joined", 0);
            MakeRptCmt(\(c[1]), "repeat\\tme");
            update_extra_cmt(\(c[1]), E_PREV + 0, "pre 0");
            update_extra_cmt(\(c[1]), E_PREV + 1, "pre 1");
            ExtLinB(\(c[2]), 0, "post");
            create_dword(\(d));
            make_array(\(d), 4);
            set_name(\(d), "ida_table", SN_NOWARN | SN_NOCHECK);
            put_bookmark(\(c[2]), 0, 0, 0, 1, "ida mark");
            parse_decls("typedef unsigned int ida_u32;", PT_SILENT);
        }
        """
        let a = IDCScript.read(script)
        #expect(a.functions.count == 1)
        #expect(a.functions[0].name == "ida_entry")
        #expect(a.functions[0].end == code[0] + 0x40)
        #expect(a.functions[0].prototype == "int __cdecl ida_entry(int a, char *b)")
        #expect(Set(a.symbols.map(\.name)) == ["ida_label", "ida_table"])
        #expect(a.comments.contains { $0.kind == .regular && $0.text == "regular joined" })
        #expect(a.comments.contains { $0.kind == .repeatable && $0.text == "repeat\tme" })
        #expect(a.comments.contains { $0.kind == .pre && $0.text == "pre 0\npre 1" })
        #expect(a.comments.contains { $0.kind == .post && $0.text == "post" })
        #expect(a.data == [.init(address: data, type: "dword", count: 4)])
        #expect(a.bookmarks.map(\.note) == ["ida mark"])
        #expect(a.types.count == 3)

        let r = InteropApplier.apply(a, to: s.program)
        #expect(s.program.name(at: data) == "ida_table")
        #expect(s.program.name(at: code[1]) == "ida_label")
        let archive = TypeArchive.forProgram(s.program)
        #expect(archive.definition(named: "ida_pair")?.layout?.size == 16)
        #expect(archive.definition(named: "ida_pair")?.layout?.members.filter { !$0.name.hasPrefix("_pad") }.map(\.offset) == [0, 8])
        #expect(archive.definition(named: "ida_mode") != nil)
        #expect(archive.definition(named: "ida_u32") != nil)
        #expect(DataItems.forProgram(s.program).item(containing: data)?.size == 16)
        #expect(r.prototypes == 1)
    }

    @Test func idcAndIDAPythonExport() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        try annotate(s, code: code, data: data)
        s.program.apply(.defineFunction(code[0]))
        s.program.apply(.rename(code[0], "my_func"))
        try TypeArchive.forProgram(s.program).setSignature(try TypeArchive.forProgram(s.program).parsePrototype("int f(struct xpoint *p, char *s)"), at: code[0])

        let idc = String(decoding: try Interop.render(s.program, format: .idc).data, as: UTF8.self)
        #expect(idc.contains("parse_decls("))
        #expect(idc.contains("SetType(0x\(String(code[0], radix: 16, uppercase: true)), \"int my_func(struct xpoint *p, char *s);\")"))
        // The IDC reader reads See's own output back.
        let back = IDCScript.read(idc)
        #expect(back.functions.contains { $0.address == code[0] && $0.name == "my_func" && $0.prototype == "int my_func(struct xpoint *p, char *s)" })
        #expect(back.symbols.contains { $0.address == data && $0.name == "exported_data" })
        #expect(back.comments.contains { $0.address == code[0] && $0.text == "hello <world>" })
        #expect(back.comments.contains { $0.address == code[1] && $0.kind == .post && $0.text == "after" })
        #expect(back.bookmarks.contains { $0.address == code[2] && $0.note == "[todo] look" })
        #expect(back.data.contains { $0.address == data && $0.type == "dword" && $0.count == 2 })
        #expect(back.types.first?.contains("struct xpoint") == true)

        let py = String(decoding: try Interop.render(s.program, format: .idapython).data, as: UTF8.self)
        #expect(py.contains("(0x\(String(code[0], radix: 16, uppercase: true)), \"my_func\", \"int my_func(struct xpoint *p, char *s);\")"))
        #expect(py.contains("idc.create_dword(ea(0x\(String(data, radix: 16, uppercase: true))))"))
        #expect(py.contains("idc.make_array(ea(0x\(String(data, radix: 16, uppercase: true))), 2)"))
        // Syntax-check the script with the system Python when available.
        let python = URL(fileURLWithPath: "/usr/bin/python3")
        if FileManager.default.isExecutableFile(atPath: python.path) {
            let dir = tempDir()
            defer { try? FileManager.default.removeItem(at: dir) }
            let file = dir.appendingPathComponent("see.py")
            try Data(py.utf8).write(to: file)
            let p = Process()
            p.executableURL = python
            p.arguments = ["-c", "import ast,sys; ast.parse(open(sys.argv[1]).read())", file.path]
            p.standardOutput = FileHandle.nullDevice
            let err = Pipe(); p.standardError = err
            try p.run(); p.waitUntilExit()
            let message = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            // xcode-select stubs exit non-zero without a toolchain; only fail on a real SyntaxError.
            #expect(!message.contains("SyntaxError"), "\(message)")
        }
    }

    // MARK: IDA database

    /// A B-tree v2 ID0 with a branch root and two leaves (prefix-compressed keys).
    static func makeID0(_ records: [(key: [UInt8], value: [UInt8])], pageSize: Int = 0x400) -> [UInt8] {
        let sorted = records.sorted { $0.key.lexicographicallyPrecedes($1.key) }
        let mid = sorted.count / 2
        let left = Array(sorted[..<mid]), separator = sorted[mid], right = Array(sorted[(mid + 1)...])
        var file = [UInt8](repeating: 0, count: pageSize * 4)
        func put16(_ o: Int, _ v: Int) { file[o] = UInt8(v & 0xFF); file[o + 1] = UInt8(v >> 8) }
        func put32(_ o: Int, _ v: Int) { for i in 0..<4 { file[o + i] = UInt8((v >> (8 * i)) & 0xFF) } }
        // Header (page 0).
        put16(4, pageSize); put32(6, 1); put32(10, records.count); put32(14, 4)
        for (i, b) in "B-tree v2".utf8.enumerated() { file[0x13 + i] = b }
        func writeLeaf(_ page: Int, _ recs: [(key: [UInt8], value: [UInt8])]) {
            let p = page * pageSize
            put32(p, 0); put16(p + 4, recs.count)
            var dataEnd = pageSize
            var previous: [UInt8] = []
            for (i, r) in recs.enumerated() {
                var common = 0
                while common < min(previous.count, r.key.count), previous[common] == r.key[common] { common += 1 }
                let suffix = Array(r.key[common...])
                let size = 2 + suffix.count + 2 + r.value.count
                dataEnd -= size
                var o = p + dataEnd
                put16(o, suffix.count); o += 2
                for b in suffix { file[o] = b; o += 1 }
                put16(o, r.value.count); o += 2
                for b in r.value { file[o] = b; o += 1 }
                let e = p + 6 + i * 6
                put16(e, common); put16(e + 2, 0); put16(e + 4, dataEnd)
                previous = r.key
            }
        }
        writeLeaf(2, left)
        writeLeaf(3, right)
        // Root branch (page 1): leftmost child 2, one entry (separator → child 3).
        let p = pageSize
        put32(p, 2); put16(p + 4, 1)
        let size = 2 + separator.key.count + 2 + separator.value.count
        let off = pageSize - size
        var o = p + off
        put16(o, separator.key.count); o += 2
        for b in separator.key { file[o] = b; o += 1 }
        put16(o, separator.value.count); o += 2
        for b in separator.value { file[o] = b; o += 1 }
        put32(p + 6, 3); put16(p + 10, off)
        return file
    }

    /// A complete `.i64` file around an ID0 section (new header layout, version 6).
    static func makeIDB(id0: [UInt8], compressed: Bool) -> Data {
        var header = [UInt8](repeating: 0, count: 0x60)
        for (i, b) in "IDA2".utf8.enumerated() { header[i] = b }
        func put(_ o: Int, _ v: UInt64, _ n: Int) { for i in 0..<n { header[o + i] = UInt8((v >> (8 * UInt64(i))) & 0xFF) } }
        put(0x06, 0x60, 8)               // ID0 offset
        put(0x1A, 0xAABB_CCDD, 4)        // sig2
        put(0x1E, 6, 2)                  // version
        var payload = id0
        if compressed {
            let deflated = try! (Data(id0) as NSData).compressed(using: .zlib) as Data
            var adler: (UInt32, UInt32) = (1, 0)
            for b in id0 { adler.0 = (adler.0 + UInt32(b)) % 65521; adler.1 = (adler.1 + adler.0) % 65521 }
            let sum = adler.1 << 16 | adler.0
            payload = [0x78, 0x9C] + [UInt8](deflated) + [UInt8(sum >> 24), UInt8((sum >> 16) & 0xFF), UInt8((sum >> 8) & 0xFF), UInt8(sum & 0xFF)]
        }
        var section: [UInt8] = [compressed ? 2 : 0]
        for i in 0..<8 { section.append(UInt8((UInt64(payload.count) >> (8 * UInt64(i))) & 0xFF)) }
        return Data(header + section + payload)
    }

    static func netnodeKey(_ node: UInt64, _ tag: Character, _ index: UInt64? = nil) -> [UInt8] {
        func be(_ v: UInt64) -> [UInt8] { (0..<8).reversed().map { UInt8((v >> (8 * UInt64($0))) & 0xFF) } }
        return [UInt8(ascii: ".")] + be(node) + [UInt8(ascii: tag.unicodeScalars.first!)] + (index.map(be) ?? [])
    }

    static func cString(_ s: String) -> [UInt8] { Array(s.utf8) + [0] }

    static func idaRecords(code: [Address], data: Address) -> [(key: [UInt8], value: [UInt8])] {
        let funcs: UInt64 = 0xFF00_0000_0000_0010
        let root: UInt64 = 0xFF00_0000_0000_0001
        func le(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> (8 * UInt64($0))) & 0xFF) } }
        // func_t: start (packed dq: low dd, high dd), size (packed dq), flags (packed dw).
        func dq(_ v: UInt64) -> [UInt8] { IDADatabase.packDD(UInt32(v & 0xFFFF_FFFF)) + IDADatabase.packDD(UInt32(v >> 32)) }
        let funcT = dq(code[0]) + dq(0x40) + [0x00]
        return [
            (Array("N$ funcs".utf8), le(funcs)),
            (Array("NRoot Node".utf8), le(root)),
            (netnodeKey(root, "V"), cString("/Users/someone/samples/ls")),
            (netnodeKey(funcs, "S", code[0]), funcT),
            (netnodeKey(funcs, "C", code[0]), cString("function comment")),
            (netnodeKey(code[0], "N"), cString("idb_main")),
            (netnodeKey(code[1], "N"), cString("idb_label")),
            (netnodeKey(data, "N"), cString("idb_data")),
            (netnodeKey(code[0], "S", 0), cString("idb regular")),
            (netnodeKey(code[1], "S", 1), cString("idb repeatable")),
            (netnodeKey(code[1], "S", 1000), cString("anterior 0")),
            (netnodeKey(code[1], "S", 1001), cString("anterior 1")),
            (netnodeKey(code[2], "S", 2000), cString("posterior")),
            (netnodeKey(code[2], "X", code[0]), [1]),  // xref: ignored
        ]
    }

    @Test(arguments: [false, true]) func idaDatabaseImport(compressed: Bool) async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        let file = Self.makeIDB(id0: Self.makeID0(Self.idaRecords(code: code, data: data)), compressed: compressed)
        #expect(IDADatabase.unpackDD(IDADatabase.packDD(0x1234_5678), 0)?.0 == 0x1234_5678)
        #expect(IDADatabase.unpackDD(IDADatabase.packDD(0x1FFF_FFFF), 0)?.0 == 0x1FFF_FFFF)
        #expect(IDADatabase.unpackDD(IDADatabase.packDD(0x3FFF), 0)?.0 == 0x3FFF)

        let (id0, w) = try IDADatabase.id0(of: file)
        #expect(w == 8)
        let records = try IDADatabase.records(id0: id0)
        #expect(records.count == Self.idaRecords(code: code, data: data).count)
        #expect(zip(records, records.dropFirst()).allSatisfy { $0.key.lexicographicallyPrecedes($1.key) })

        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("ls.i64")
        try file.write(to: url)
        let a = try Interop.read(url)
        #expect(a.format == .idaDatabase)
        #expect(a.programName == "ls")
        #expect(a.functions == [.init(address: code[0], name: "idb_main", end: code[0] + 0x40)])
        #expect(Set(a.symbols.map(\.name)) == ["idb_label", "idb_data"])
        #expect(a.comments.contains { $0.address == code[0] && $0.kind == .plate && $0.text == "function comment" })
        #expect(a.comments.contains { $0.address == code[1] && $0.kind == .pre && $0.text == "anterior 0\nanterior 1" })
        #expect(a.comments.contains { $0.address == code[2] && $0.kind == .post && $0.text == "posterior" })

        let r = try Interop.importAnalysis(from: url, into: s.program)
        #expect(s.program.name(at: code[0]) == "idb_main")
        #expect(s.program.name(at: data) == "idb_data")
        #expect(s.program.comment(at: code[0]) == "idb regular")
        #expect(ListingAnnotationEditor.comment(s.program, at: code[1], kind: .repeatable) == "idb repeatable")
        #expect(r.functionsCreated == 1)
    }

    @Test func idaDatabaseRejectsGarbage() {
        #expect(throws: SeeError.self) { try IDADatabase.read(Data("not an idb at all, really not".utf8)) }
        var bad = [UInt8](Self.makeIDB(id0: Self.makeID0([([1], [2]), ([3], [4]), ([5], [6])]), compressed: false))
        bad[0x60 + 9 + 0x13] = UInt8(ascii: "X")  // corrupt the B-tree signature
        #expect(throws: SeeError.self) { try IDADatabase.read(Data(bad)) }
    }

    // MARK: Binary Ninja

    @Test func binaryNinjaImport() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("ls.bndb")
        var h: OpaquePointer?
        #expect(sqlite3_open(url.path, &h) == SQLITE_OK)
        let db = try #require(h)
        sqlite3_exec(db, "CREATE TABLE global(name TEXT UNIQUE, value TEXT); CREATE TABLE snapshot(id INTEGER PRIMARY KEY, name TEXT, parent INTEGER, data BLOB);", nil, nil, nil)
        sqlite3_exec(db, "INSERT INTO global VALUES('version', '6');", nil, nil, nil)
        let json = """
        {"symbols": [{"address": \(code[0]), "name": "bn_func", "type": "FunctionSymbol"},
                     {"address": "0x\(String(data, radix: 16))", "full_name": "bn_data", "type": "DataSymbol"}],
         "functions": [{"start": \(code[1])}],
         "comments": {"0x\(String(code[0], radix: 16))": "bn comment"}}
        """
        // KVS-like framing around a zlib stream: a few header bytes, then the stream.
        let deflated = try (Data(json.utf8) as NSData).compressed(using: .zlib) as Data
        let blob = Data([0x4B, 0x56, 0x53, 0x01, 0x78, 0x9C]) + deflated
        let older = Data(#"{"symbols":[{"address":1,"name":"stale"}]}"#.utf8)
        for (id, payload) in [(1, older), (2, blob)] {
            var stmt: OpaquePointer?
            sqlite3_prepare_v2(db, "INSERT INTO snapshot(id, name, parent, data) VALUES(?1, 'snap', 0, ?2)", -1, &stmt, nil)
            sqlite3_bind_int(stmt, 1, Int32(id))
            _ = payload.withUnsafeBytes { sqlite3_bind_blob(stmt, 2, $0.baseAddress, Int32(payload.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
            sqlite3_step(stmt); sqlite3_finalize(stmt)
        }
        sqlite3_close(db)

        #expect(InteropFormat.detect(url) == .binaryNinja)
        let a = try Interop.read(url)
        #expect(a.functions.contains { $0.address == code[0] && $0.name == "bn_func" })
        #expect(a.functions.contains { $0.address == code[1] && $0.name == nil })
        #expect(a.symbols == [.init(address: data, name: "bn_data")])
        #expect(a.comments == [.init(address: code[0], kind: .regular, text: "bn comment")])
        #expect(!a.symbols.contains { $0.name == "stale" })

        let r = InteropApplier.apply(a, to: s.program)
        #expect(s.program.name(at: code[0]) == "bn_func")
        #expect(s.program.comment(at: code[0]) == "bn comment")
        #expect(r.names == 2)

        // A non-Binary-Ninja SQLite file is rejected.
        let other = dir.appendingPathComponent("other.bndb")
        sqlite3_open(other.path, &h)
        sqlite3_exec(h, "CREATE TABLE t(x);", nil, nil, nil)
        sqlite3_close(h)
        #expect(throws: SeeError.self) { try BinaryNinjaDB.read(other) }
    }

    // MARK: BinExport

    /// Generic protobuf decode: field number → raw values (varints as UInt64, bytes as Data).
    static func decodeProto(_ d: Data) -> [Int: [Any]] {
        var out: [Int: [Any]] = [:]
        let b = [UInt8](d)
        var i = 0
        func varint() -> UInt64 {
            var v: UInt64 = 0, shift: UInt64 = 0
            while i < b.count { let c = b[i]; i += 1; v |= UInt64(c & 0x7F) << shift; if c & 0x80 == 0 { break }; shift += 7 }
            return v
        }
        while i < b.count {
            let key = varint()
            let field = Int(key >> 3)
            switch key & 7 {
            case 0: out[field, default: []].append(varint())
            case 2:
                let n = Int(varint())
                out[field, default: []].append(Data(b[i..<min(b.count, i + n)])); i += n
            default: return out
            }
        }
        return out
    }

    static func packedInts(_ d: Data) -> [Int] {
        var out: [Int] = [], v: UInt64 = 0, shift: UInt64 = 0
        for c in d { v |= UInt64(c & 0x7F) << shift; if c & 0x80 == 0 { out.append(Int(Int64(bitPattern: v))); v = 0; shift = 0 } else { shift += 7 } }
        return out
    }

    @Test func binExportOperandExpressions() {
        let regs: Set<String> = ["rax", "rbx", "rsp", "fs", "x0", "x1", "x2", "sp"]
        let sym: (UInt64) -> String? = { $0 == 0x10_0000 ? "g_table" : nil }
        // qword ptr [rax+rbx*8+0x10] → b8(deref(+(rax, *(rbx, 8), 0x10))).
        let e = BinExport.expression("qword ptr [rax+rbx*8+0x10]", registers: regs, symbol: sym)
        #expect(e.type == 6 && e.symbol == "b8")
        let deref = e.children[0]
        #expect(deref.type == 7 && deref.symbol == "[")
        let sum = deref.children[0]
        #expect(sum.type == 4 && sum.symbol == "+" && sum.children.count == 3)
        #expect(sum.children[0] == BinExport.Expr(type: 5, symbol: "rax"))
        #expect(sum.children[1].symbol == "*" && sum.children[1].children.map(\.type) == [5, 2])
        #expect(sum.children[2] == BinExport.Expr(type: 2, immediate: 0x10))
        // Subtracted immediates are negated; ARM writeback, shifts and #immediates parse.
        #expect(BinExport.expression("[rsp-0x8]", registers: regs, symbol: sym).children[0].children[1].immediate == 0 &- 8)
        let arm = BinExport.expression("[x0, x2, lsl #3]!", registers: regs, symbol: sym)
        #expect(arm.symbol == "!" && arm.children[0].children[0].children[1].symbol == "lsl")
        #expect(BinExport.expression("#0x2a", registers: regs, symbol: sym) == BinExport.Expr(type: 2, immediate: 0x2A))
        #expect(BinExport.expression("x1", registers: regs, symbol: sym).type == 5)
        #expect(BinExport.expression("0x100000", registers: regs, symbol: sym) == BinExport.Expr(type: 1, symbol: "g_table", immediate: 0x10_0000))
        #expect(BinExport.expression("fs:[0x28]", registers: regs, symbol: sym).symbol == ":")
        #expect(BinExport.expression("weird{text}", registers: regs, symbol: sym) == BinExport.Expr(type: 1, symbol: "weird{text}"))
    }

    @Test func binExportStructure() async throws {
        let (ws, s) = try await openLs(analyze: true)
        defer { try? ws.close(s.id) }
        let (data, stats) = BinExport.write(s.program)
        let top = Self.decodeProto(data)
        let meta = Self.decodeProto(try #require(top[1]?.first as? Data))
        #expect(String(decoding: try #require(meta[1]?.first as? Data), as: UTF8.self) == "ls")
        #expect((meta[2]?.first as? Data)?.count == 64)  // sha256 hex
        let instructions = top[5] ?? [], blocks = top[6] ?? [], graphs = top[7] ?? []
        #expect(instructions.count == stats.instructions && stats.instructions > 1000)
        #expect(blocks.count == stats.basicBlocks)
        #expect(graphs.count == stats.functions && stats.functions > 10)
        let mnemonics = top[4]?.count ?? 0
        #expect(mnemonics > 10)

        // Every flow graph's indices point into the block table; every block's ranges into the instruction table.
        for g in graphs.prefix(200) {
            let fg = Self.decodeProto(g as! Data)
            let bbs = Self.packedInts(try #require(fg[1]?.first as? Data))
            #expect(bbs.allSatisfy { $0 >= 0 && $0 < blocks.count })
            let entry = Int(fg[3]?.first as? UInt64 ?? 0)
            #expect(bbs.contains(entry))
        }
        for blk in blocks.prefix(500) {
            for range in Self.decodeProto(blk as! Data)[1] ?? [] {
                let r = Self.decodeProto(range as! Data)
                let begin = Int(r[1]?.first as? UInt64 ?? 0)
                let end = Int(r[2]?.first as? UInt64 ?? UInt64(begin + 1))
                #expect(begin >= 0 && end <= instructions.count && begin < end)
            }
        }
        let first = Self.decodeProto(try #require(instructions.first as? Data))
        #expect(first[1] != nil)  // the first instruction always carries its address
        #expect(Int(first[3]?.first as? UInt64 ?? 0) < mnemonics)

        let cg = Self.decodeProto(try #require(top[8]?.first as? Data))
        #expect((cg[1]?.count ?? 0) == s.program.functions().count)
        #expect((cg[2]?.count ?? 0) == stats.callEdges && stats.callEdges > 0)
        #expect((top[13]?.count ?? 0) > 0)

        // Structured expressions: registers, immediates and operators appear, parents point backwards.
        var types = Set<UInt64>()
        for (i, raw) in (top[2] ?? []).enumerated() {
            let ex = Self.decodeProto(raw as! Data)
            types.insert(ex[1]?.first as? UInt64 ?? 1)
            if let p = ex[4]?.first as? UInt64 { #expect(Int(p) < i) }
        }
        #expect(types.isSuperset(of: [2, 5]))
        #expect(stats.references > 0 && (top[15]?.count ?? 0) + (top[11]?.count ?? 0) == stats.references)

        // Comments land in the comment table with the string table entry.
        let insnAddress = try #require(s.program.functions().first { $0.kind == .normal }?.address)
        s.program.apply(.comment(insnAddress, "binexport comment"))
        ListingAnnotationEditor.setComment(s.program, at: insnAddress, kind: .pre, text: "anterior line")
        let (data2, stats2) = BinExport.write(s.program)
        let top2 = Self.decodeProto(data2)
        let strings = (top2[9] ?? []).map { String(decoding: $0 as! Data, as: UTF8.self) }
        #expect(strings.contains("binexport comment") && strings.contains("anterior line"))
        let comments = (top2[17] ?? []).map { Self.decodeProto($0 as! Data) }
        #expect(stats2.comments == comments.count && comments.count >= 2)
        #expect(comments.contains { ($0[6]?.first as? UInt64) == 1 && strings[Int($0[4]?.first as? UInt64 ?? 0)] == "anterior line" })
        #expect(comments.contains { ($0[6]?.first as? UInt64) == 3 && strings[Int($0[4]?.first as? UInt64 ?? 0)] == "binexport comment" })
    }

    // MARK: Frames, equates, formats, colours, tags

    /// An instruction with an immediate operand and a function with a frame, from analysed ls.
    private func annotateExtended(_ s: Session) throws -> (function: Address, insn: Address, operand: Int, value: UInt64) {
        let p = s.program
        var found: (Address, Address, Int, UInt64)?
        for f in p.functions() where f.kind == .normal && f.instructionCount > 20 {
            for insn in p.disassemble(function: f) {
                if let t = try? ListingAnnotationEditor.target(p, at: insn.address, operand: nil, value: nil), t.value > 1, t.value < 0x1000 {
                    found = (f.address, insn.address, t.ref.operand, t.value); break
                }
            }
            if found != nil { break }
        }
        let (f, insn, op, value) = try #require(found)
        try StackFrames.forProgram(p).setMember(function: f, offset: -0x20, name: "scratch", type: .int(size: 4, signed: true), comment: "temp")
        _ = try ListingAnnotationEditor.setEquate(p, at: insn, operand: op, value: value, name: "MY_CONST")
        _ = try ListingAnnotationEditor.setColor(p, at: insn, scope: .address, color: "green")
        FunctionTags.forProgram(p).set(["parser", "hot"], on: f)
        return (f, insn, op, value)
    }

    @Test func ghidraXMLCarriesFramesEquatesTreesAndProperties() async throws {
        let (ws, s) = try await openLs(analyze: true)
        defer { try? ws.close(s.id) }
        let (f, insn, op, value) = try annotateExtended(s)
        let xml = String(decoding: try Interop.render(s.program, format: .ghidraXML).data, as: UTF8.self)
        #expect(xml.contains("<EQUATES>") && xml.contains("<PROGRAM_TREES>") && xml.contains("<PROPERTIES>") && xml.contains("STACK_VAR"))
        let back = try GhidraXML.read(Data(xml.utf8))
        #expect(back.stackVariables.contains { $0.function == f && $0.offset == -0x20 && $0.name == "scratch" && $0.comment == "temp" })
        #expect(back.equates.contains { $0.address == insn && $0.name == "MY_CONST" && $0.value == value })
        #expect(back.functionTags.contains { $0.address == f && Set($0.tags) == ["parser", "hot"] })
        #expect(back.inputSHA256 == s.program.image.file.sha256())

        let (ws2, s2) = try await openLs(analyze: true)
        defer { try? ws2.close(s2.id) }
        let r = InteropApplier.apply(back, to: s2.program)
        #expect(r.stackVariables >= 1 && r.equates == 1 && r.tags == 1)
        #expect(StackFrames.forProgram(s2.program).overrides(function: f)[-0x20]?.name == "scratch")
        #expect(ListingAnnotations.forProgram(s2.program).equate(OperandRef(address: insn, operand: op))?.name == "MY_CONST")
        #expect(Set(FunctionTags.forProgram(s2.program).tags(of: f)) == ["parser", "hot"])
        #expect(!r.warnings.contains { $0.contains("different file") })
    }

    @Test func idcCarriesFramesEquatesFormatsColoursAndAllBookmarks() async throws {
        let (ws, s) = try await openLs(analyze: true)
        defer { try? ws.close(s.id) }
        let (f, insn, op, value) = try annotateExtended(s)
        try ListingAnnotationEditor.setEquate(s.program, at: insn, operand: op, value: value, name: nil)
        _ = try ListingAnnotationEditor.setFormat(s.program, at: insn, operand: op, format: .decimal)
        s.program.apply(.renameLocal(function: f, original: "uVar1", name: "counter"))
        // More bookmarks than IDA's 1024 slots: none are dropped.
        let text = try #require(s.program.image.sections.first { $0.kind == .code && $0.size > 0x2000 })
        for i in 0..<1100 { s.program.apply(.bookmark(text.address + UInt64(i) * 4, BookmarkEntry(note: "bm \(i)"))) }

        let idc = String(decoding: try Interop.render(s.program, format: .idc).data, as: UTF8.self)
        #expect(idc.contains("see_stkvar(") && idc.contains("set_color(") && idc.contains("op_dec("))
        let back = IDCScript.read(idc)
        #expect(back.bookmarks.count >= 1100)
        #expect(back.stackVariables.contains { $0.function == f && $0.offset == -0x20 && $0.name == "scratch" })
        #expect(back.locals.contains { $0.function == f && $0.original == "uVar1" && $0.name == "counter" })
        #expect(back.operandFormats.contains { $0.address == insn && $0.operand == op && $0.format == "decimal" })
        #expect(back.colors.contains { $0.address == insn && $0.color == "green" })

        let py = String(decoding: try Interop.render(s.program, format: .idapython).data, as: UTF8.self)
        #expect(py.contains("STACK_VARS") && py.contains("COLORS") && py.contains("FORMATS") && py.contains("LOCALS"))
        #expect(py.components(separatedBy: "bm 10").count > 1 && py.contains("bm 1099"))

        let (ws2, s2) = try await openLs(analyze: true)
        defer { try? ws2.close(s2.id) }
        let r = InteropApplier.apply(back, to: s2.program)
        #expect(r.formats == 1 && r.colors >= 1 && r.stackVariables >= 1)
        let store = ListingAnnotations.forProgram(s2.program)
        #expect(store.format(OperandRef(address: insn, operand: op)) == .decimal && store.color(at: insn) == "green")
        #expect(s2.program.bookmarks().count >= 1100)
    }

    @Test func idaDatabaseReadsTILPrototypesAndImageBase() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, data) = try addresses(s)
        let shift: UInt64 = 0x1000
        let base = s.program.image.imageBase
        // The IDB was made with the image 0x1000 lower: every address in it is shifted.
        let codeIDB = code.map { $0 - shift }, dataIDB = data - shift
        var records = Self.idaRecords(code: codeIDB, data: dataIDB)
        let root: UInt64 = 0xFF00_0000_0000_0001
        func le(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> (8 * UInt64($0))) & 0xFF) } }
        records.append((Self.netnodeKey(root, "A", UInt64.max - 5), le(base - shift)))
        records.append((Self.netnodeKey(root, "S", 1302), [UInt8](repeating: 0xAB, count: 16)))
        // int idb_main(char *buf, int n): BT_FUNC, cdecl, int, 2 args.
        let proto: [UInt8] = [0x0C, 0x30, 0x07] + IDATypes.encodeDT(2) + [0x0A, 0x32, 0x07]
        records.append((Self.netnodeKey(codeIDB[0], "S", 0x3000), proto))
        records.append((Self.netnodeKey(codeIDB[0], "S", 0x3001), IDATypes.encodePString("buf") + IDATypes.encodePString("n")))
        // The data item is a `point` (a TIL type referenced by ordinal 1).
        let ordRef = "#" + String(decoding: IDATypes.encodeDE(1), as: UTF8.self)
        records.append((Self.netnodeKey(dataIDB, "S", 0x3000), [0x3D] + IDATypes.encodePString(ordRef)))

        // TIL: one struct `point { int x; int y; }`, ordinal 1.
        func u32(_ v: Int) -> [UInt8] { (0..<4).map { UInt8((v >> (8 * $0)) & 0xFF) } }
        let structType: [UInt8] = [0x0D] + IDATypes.encodeDT(2 << 3) + [0x07, 0x07]
        let fields = IDATypes.encodePString("x") + IDATypes.encodePString("y")
        let entry = u32(0) + Array("point".utf8) + [0] + u32(1) + structType + [0] + fields + [0, 0, 0, 0]
        var til = Array("IDATIL".utf8) + u32(0x12) + u32(0x10)  // format, flags TIL_ORD
        til += [4] + Array("test".utf8) + [3] + Array("see".utf8) + [0, 0, 4, 1, 4, 0]
        til += u32(0) + u32(0)                       // symbol bucket: empty
        til += u32(2)                                // ordinal count
        til += u32(1) + u32(entry.count) + entry     // type bucket
        var file = Self.makeIDB(id0: Self.makeID0(records), compressed: false)
        file.append(Data(til))

        let entries = try IDATypes.readTIL(til)
        #expect(entries.map(\.name) == ["point"] && entries.first?.ordinal == 1)
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("ls.i64")
        try file.write(to: url)
        let a = try Interop.read(url)
        #expect(a.imageBase == base - shift)
        #expect(a.inputMD5 == String(repeating: "ab", count: 16))
        #expect(a.types.contains { $0.contains("struct point") && $0.contains("x;") })
        #expect(a.functions.first { $0.address == codeIDB[0] }?.prototype == "int idb_main(char *buf, int n)")
        #expect(a.data.contains { $0.address == dataIDB && $0.type.contains("point") })

        // Importing rebases from the recorded image base, and warns about the MD5.
        let r = try Interop.importAnalysis(from: url, into: s.program)
        #expect(r.delta == Int64(shift))
        #expect(s.program.name(at: code[0]) == "idb_main" && s.program.name(at: data) == "idb_data")
        #expect(TypeArchive.forProgram(s.program).definition(named: "point") != nil)
        #expect(TypeArchive.forProgram(s.program).signature(at: code[0]) != nil)
        #expect(r.warnings.contains { $0.contains("different file") })
    }

    @Test func idaTypeStringsDecode() {
        func dec(_ b: [UInt8]) -> String? {
            var c = IDATypes.Cursor(b)
            return IDATypes.decode(&c).flatMap { IDATypes.render($0, "v") }
        }
        #expect(dec([0x07]) == "int v")
        #expect(dec([0x0A, 0x32]) == "char *v")
        #expect(dec([0x1B] + IDATypes.encodeDT(4) + [0x24]) == "uint32_t v[4]")
        #expect(dec([0x0C, 0x30, 0x01] + IDATypes.encodeDT(0)) == "void v()" || dec([0x0C, 0x30, 0x01] + IDATypes.encodeDT(0)) == "void v(void)")
        #expect(dec([0x3D] + IDATypes.encodePString("size_t")) == "size_t v")
        #expect(dec([0x0C, 0xD0, 0x07]) == nil)  // __usercall: not decoded
        #expect(IDATypes.encodeDE(1000).count == 2)
        var c = IDATypes.Cursor(IDATypes.encodeDE(1000))
        #expect(c.de() == 1000)
    }

    @Test func binaryNinjaKeyValueBlobAndSchemaVariants() async throws {
        let (ws, s) = try await openLs()
        defer { try? ws.close(s.id) }
        let (code, _) = try addresses(s)
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("kv.bndb")
        var h: OpaquePointer?
        #expect(sqlite3_open(url.path, &h) == SQLITE_OK)
        let db = try #require(h)
        // Renamed tables (plural), the current snapshot named in `globals`, and a key/value blob.
        sqlite3_exec(db, "CREATE TABLE globals(name TEXT UNIQUE, value TEXT); CREATE TABLE snapshots(id INTEGER PRIMARY KEY, contents BLOB);", nil, nil, nil)
        sqlite3_exec(db, "INSERT INTO globals VALUES('currentSnapshot', '1');", nil, nil, nil)
        func kv(_ key: String, _ value: Data) -> Data {
            var d = Data()
            var kl = UInt32(key.utf8.count).littleEndian, vl = UInt32(value.count).littleEndian
            withUnsafeBytes(of: &kl) { d.append(contentsOf: $0) }; d.append(Data(key.utf8))
            withUnsafeBytes(of: &vl) { d.append(contentsOf: $0) }; d.append(value)
            return d
        }
        let symbols = try (Data(#"[{"address": \#(code[2]), "name": "kv_func", "type": "FunctionSymbol"}]"#.utf8) as NSData).compressed(using: .zlib) as Data
        let blob1 = Data([0, 1, 2, 3]) + kv("symbols", Data([0x78, 0x9C]) + symbols) + kv("view.imageBase", Data("\(s.program.image.imageBase)".utf8))
        let blob2 = Data(#"{"symbols":[{"address":1,"name":"newer_but_not_current"}]}"#.utf8) + Data(repeating: 0, count: 8)
        for (id, payload) in [(1, blob1), (2, blob2)] {
            var stmt: OpaquePointer?
            sqlite3_prepare_v2(db, "INSERT INTO snapshots(id, contents) VALUES(?1, ?2)", -1, &stmt, nil)
            sqlite3_bind_int(stmt, 1, Int32(id))
            _ = payload.withUnsafeBytes { sqlite3_bind_blob(stmt, 2, $0.baseAddress, Int32(payload.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
            sqlite3_step(stmt); sqlite3_finalize(stmt)
        }
        sqlite3_close(db)
        #expect(BinaryNinjaDB.keyValueEntries(in: blob1).map(\.0) == ["symbols", "view.imageBase"])
        let a = try Interop.read(url)
        #expect(a.functions.contains { $0.address == code[2] && $0.name == "kv_func" })
        #expect(!a.symbols.contains { $0.name == "newer_but_not_current" } && !a.functions.contains { $0.name == "newer_but_not_current" })
        // An unreadable database degrades to a warning naming its tables, not an error.
        let empty = dir.appendingPathComponent("empty.bndb")
        sqlite3_open(empty.path, &h)
        sqlite3_exec(h, "CREATE TABLE snapshot(id INTEGER PRIMARY KEY, data BLOB); INSERT INTO snapshot VALUES(1, x'00112233445566778899aabbccddeeff0011');", nil, nil, nil)
        sqlite3_close(h)
        let e = try Interop.read(empty)
        #expect(e.isEmpty && e.warnings.contains { $0.contains("snapshot") })
    }

    // MARK: Tools

    @Test func toolsImportAndExport() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let opened = try await reg.call("open_binary", arguments: ["path": "/bin/ls", "analyze": false])
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        let s = try #require(reg.workspace.session(id))
        let (code, data) = try addresses(s)
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let xml = dir.appendingPathComponent("in.xml")
        try Data(ghidraFixture(code: code, data: data, base: s.program.image.imageBase).utf8).write(to: xml)

        let dry = try await reg.call("import_analysis", arguments: ["binary_id": .string(id), "path": .string(xml.path), "dry_run": true])
        #expect(dry.structured["functions"]?.intValue == 1)
        #expect(s.program.userNames().isEmpty)

        let r = try await reg.call("import_analysis", arguments: ["binary_id": .string(id), "path": .string(xml.path),
                                                                  "include": ["names", "comments"]])
        #expect(r.structured["names"]?.intValue == 2)
        #expect(r.structured["bookmarks"]?.intValue == 0)
        #expect(s.program.bookmarks().isEmpty)
        _ = try await reg.call("undo", arguments: ["binary_id": .string(id)])
        #expect(s.program.userNames().isEmpty)

        for (file, format) in [("out.idc", "idc"), ("out.py", "idapython"), ("out.xml", "ghidra_xml"), ("out.BinExport", "binexport")] {
            let url = dir.appendingPathComponent(file)
            let out = try await reg.call("export_analysis", arguments: ["binary_id": .string(id), "path": .string(url.path)])
            #expect(out.structured["format"]?.stringValue == format)
            #expect(FileManager.default.fileExists(atPath: url.path))
        }
        await #expect(throws: SeeError.self) {
            _ = try await reg.call("export_analysis", arguments: ["binary_id": .string(id), "path": .string(dir.appendingPathComponent("x.bin").path)])
        }
        await #expect(throws: SeeError.self) {
            _ = try await reg.call("import_analysis", arguments: ["binary_id": .string(id), "path": .string(xml.path), "format": "binexport"])
        }
    }
}
