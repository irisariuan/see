import Testing
import Foundation
import zlib
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeLoaders
@testable import SeeTools

/// Binary templates: the `.bt` subset (language features) and the bundled templates.
@Suite struct BinaryTemplateTests {
    static func run(_ src: String, _ bytes: [UInt8]) -> TemplateResult {
        BinaryTemplate.run(src, input: TemplateInput(bytes: bytes))
    }

    static func field(_ r: TemplateResult, _ path: String) -> TemplateField? {
        r.allFields.first { r.path(to: $0.id) == path }
    }

    // MARK: Language

    @Test func scalarsEndiannessAndFormats() throws {
        let r = Self.run("""
        uint a <format=hex>;
        BigEndian();
        ushort b;
        char c;
        int d;
        float f;
        """, [0x78, 0x56, 0x34, 0x12, 0x01, 0x02, 0x41, 0xff, 0xff, 0xff, 0xfe, 0x3f, 0x80, 0, 0])
        #expect(r.error == nil)
        #expect(r.fields.map(\.name) == ["a", "b", "c", "d", "f"])
        #expect(r.fields[0].value == "0x12345678")
        #expect(r.fields[1].number == 0x0102)
        #expect(r.fields[2].value == "65 'A'")
        #expect(r.fields[3].number == -2 && r.fields[3].offset == 7)
        #expect(r.fields[4].value == "1.0")
        #expect(r.end == 15)
    }

    @Test func structsArraysLocalsAndControlFlow() throws {
        let src = """
        typedef struct {
            uchar  len;
            char   name[len];
            if (len > 2) ushort extra;
        } ITEM;
        struct HEADER { uint magic <format=hex>; uchar count; } hdr;
        local int i;
        for (i = 0; i < hdr.count; i++) {
            ITEM item;
        }
        local int total = 0;
        for (i = 0; i < hdr.count; i++) total += item[i].len;
        Printf("total=%d first=%s last=0x%04X", total, item[0].name, item[1].extra);
        """
        let bytes: [UInt8] = [0xEF, 0xBE, 0xAD, 0xDE, 2, 2, 0x68, 0x69, 3, 0x61, 0x62, 0x63, 0x34, 0x12]
        let r = Self.run(src, bytes)
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.fields.map(\.name) == ["hdr", "item[0]", "item[1]"])
        #expect(Self.field(r, "hdr.magic")?.value == "0xDEADBEEF")
        #expect(Self.field(r, "item[0].name")?.value == "\"hi\"")
        #expect(Self.field(r, "item[1].extra")?.number == 0x1234)
        #expect(Self.field(r, "item[0]")?.children.count == 2)
        #expect(r.messages == ["total=5 first=hi last=0x1234"])
        #expect(r.field(containing: 10)?.name == "name")
    }

    @Test func enumsSwitchWhileAndFunctions() throws {
        let src = """
        enum <uchar> KIND { NONE, BYTE = 1, WORD, END = 0xFF };
        uint twice(uint x) { return x * 2; }
        typedef struct {
            KIND kind;
            switch (kind) {
            case BYTE: uchar v; break;
            case WORD: ushort v; break;
            default: break;
            }
        } REC;
        while (!FEof()) {
            REC rec;
            if (rec.kind == END) break;
        }
        local uint n = twice(sizeof(rec[0]));
        Printf("%u %d", n, exists(nothing));
        """
        let r = Self.run(src, [1, 7, 2, 0x22, 0x11, 0xFF, 0x99])
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.fields.count == 3)
        #expect(Self.field(r, "rec[0].kind")?.value == "BYTE (1)")
        #expect(Self.field(r, "rec[1].v")?.number == 0x1122)
        #expect(Self.field(r, "rec[2].kind")?.value == "END (255)")
        #expect(r.messages == ["4 0"])
    }

    @Test func primitiveArraysAndStrings() throws {
        let r = Self.run("""
        ushort words[3];
        string s;
        uchar raw[4];
        local int w = words[2];
        Printf("%d %c", w, s[1]);
        """, [1, 0, 2, 0, 3, 0, 0x61, 0x62, 0, 0xde, 0xad, 0xbe, 0xef])
        #expect(r.error == nil)
        #expect(r.fields[0].children.map(\.number) == [1, 2, 3])
        #expect(r.fields[0].elementSize == 2)
        #expect(r.fields[1].value == "\"ab\"" && r.fields[1].size == 3)
        #expect(r.fields[2].value == "DE AD BE EF")
        #expect(r.messages == ["3 b"])
    }

    @Test func errorsKeepPartialResults() {
        let r = Self.run("uint a; uint b; uint c;", [1, 0, 0, 0, 2, 0, 0, 0, 3])
        #expect(r.fields.count == 2)
        #expect(r.error?.contains("past the end") == true)
        let syntax = Self.run("uint a", [0, 0, 0, 0])
        #expect(syntax.error?.hasPrefix("syntax error") == true)
        let loop = BinaryTemplate.run("local int i = 0; while (1) { i++; }", input: TemplateInput(bytes: []),
                                      options: TemplateOptions(maxSteps: 10_000))
        #expect(loop.error?.contains("steps") == true)
        #expect(BinaryTemplate.validate("struct { uint x; } y;") == nil)
        #expect(BinaryTemplate.validate("uint x[;") != nil)
        let assign = Self.run("uint a; a = 3;", [0, 0, 0, 0])
        #expect(assign.error?.contains("only local variables") == true)
    }

    @Test func bitfieldsPackLikeTheEditor() throws {
        let r = Self.run("""
        ushort a : 3;
        ushort b : 5;
        ushort c : 8;
        uchar d;
        uchar p : 4;
        uchar q : 4;
        uchar s : 4;
        char neg : 4 <format=hex>;
        BigEndian();
        ushort x : 4;
        ushort y : 12;
        """, [0xB5, 0x00, 0x12, 0x21, 0x03, 0x0F, 0xAB, 0xCD])
        #expect(r.error == nil, "\(r.error ?? "")")
        let n: [String: TemplateField] = Dictionary(uniqueKeysWithValues: r.fields.map { ($0.name, $0) })
        #expect(n["a"]?.number == 5 && n["b"]?.number == 22 && n["c"]?.number == 0)
        #expect(n["a"]?.offset == 0 && n["c"]?.offset == 0 && n["c"]?.size == 2 && n["b"]?.bits == 3..<8)
        #expect(n["d"]?.offset == 2 && n["d"]?.number == 0x12)
        #expect(n["p"]?.number == 1 && n["q"]?.number == 2 && n["s"]?.number == 3 && n["s"]?.offset == 4)
        #expect(n["neg"]?.number == -1 && n["neg"]?.offset == 5)
        #expect(n["x"]?.number == 0xA && n["y"]?.number == 0xBCD && n["y"]?.bits == 0..<12)
        #expect(n["a"]?.type == "ushort : 3")
        #expect(r.end == 8)
        #expect(Self.run("float f : 3;", [0, 0, 0, 0]).error?.contains("integer") == true)
        #expect(Self.run("uchar f : 9;", [0]).error?.contains("9 bits") == true)
    }

    @Test func localArraysAndInitialisers() throws {
        let r = Self.run("""
        local int a[4];
        a[1] = 5; a[2] += 3; a[3]++;
        local uchar k[] = { 1, 2, 3 };
        local int sum = 0;
        local int i;
        for (i = 0; i < 3; i++) sum += k[i];
        local int sized[3] = { 7 };
        Printf("%d %d %d %d %d %d", a[1], a[2], a[3], sum, sized[0], sized[2]);
        uchar data[k[2]];
        """, [9, 9, 9])
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.messages.first == "5 3 1 6 7 0")
        #expect(r.fields.first?.size == 3)
        #expect(Self.run("local int a[2]; a[2] = 1;", []).error?.contains("out of range") == true)
        #expect(Self.run("local int a[1] = { 1, 2 };", []).error?.contains("initialisers") == true)
        #expect(Self.run("local int x = { 1 };", []).error?.hasPrefix("syntax error") == true)
    }

    @Test func includeResolvesRelativeToTheTemplate() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-bt-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("lib"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try "#include \"types.bt\"\ntypedef struct { MAGIC m; ushort version; } HDR;".write(to: dir.appendingPathComponent("lib/common.bt"), atomically: true, encoding: .utf8)
        try "typedef uint MAGIC <format=hex>;".write(to: dir.appendingPathComponent("lib/types.bt"), atomically: true, encoding: .utf8)
        let main = dir.appendingPathComponent("main.bt")
        try "#include \"lib/common.bt\"\nHDR hdr;".write(to: main, atomically: true, encoding: .utf8)
        let info = try TemplateBinding.template(named: main.path, source: nil)
        #expect(info.directory?.standardizedFileURL == dir.standardizedFileURL)
        let r = BinaryTemplate.run(info.source, input: TemplateInput(bytes: [0x78, 0x56, 0x34, 0x12, 2, 0]), options: TemplateBinding.options(for: info))
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(Self.field(r, "hdr.version")?.number == 2)
        #expect(Self.field(r, "hdr.m")?.number == 0x12345678)
        let missing = BinaryTemplate.run("#include \"nope.bt\"\nuint x;", input: TemplateInput(bytes: [0, 0, 0, 0]), options: TemplateOptions(includeDirectory: dir))
        #expect(missing.error?.contains("cannot read #include") == true)
    }

    @Test func memoryScopeReadsZeroFillThroughTheMemoryMap() throws {
        let image = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"))
        guard let bss = image.sections.first(where: { $0.kind == .zeroFill && $0.size >= 8 }) else { return }
        let target = try TemplateBinding.target(image: image, scope: .memory, address: bss.address)
        #expect(target.input.size >= Int(bss.size))
        let r = BinaryTemplate.run("uint64 first;", input: target.input)
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.fields.first?.number == 0)
    }

    @Test func savedRunsRoundTripAndApplyBitfieldsOnce() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let id = JSONValue.string(try #require(try await reg.call("open_binary", arguments: ["path": "/bin/ls", "arch": "arm64e", "wait_seconds": 120])
            .structured["binary_id"]?.stringValue))
        let session = try #require(reg.workspace.session(id.stringValue ?? ""))
        _ = try await reg.call("run_template", arguments: ["binary_id": id, "template": "macho-header", "depth": 1])
        let saved = try await reg.call("run_template", arguments: ["binary_id": id, "template": "macho-header", "saved": true, "depth": 1])
        #expect(saved.structured["fields"]?.arrayValue?.contains { $0["name"] == "header" } == true)
        let store = TemplateRuns.forProgram(session.program)
        let copy = TemplateRuns()
        copy.restore(json: store.json())
        #expect(copy.run(named: "macho-header")?.result.allFields.count == store.run(named: "macho-header")?.result.allFields.count)
        // Bitfields: the shared unit is defined once, nothing reported as skipped.
        let applied = try await reg.call("apply_template", arguments: ["binary_id": id, "scope": "memory",
                                                                     "source": "uint lo : 16; uint hi : 16;"])
        #expect(applied.structured["defined"]?.intValue == 1)
        #expect(applied.structured["skipped_count"]?.intValue == 0)
    }

    // MARK: Bundled templates

    static func crc(_ bytes: [UInt8]) -> UInt32 { UInt32(bytes.withUnsafeBufferPointer { crc32(0, $0.baseAddress, uInt($0.count)) }) }

    static func be32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)] }
    static func le32(_ v: UInt32) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 24)] }
    static func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8)] }
    static func le64(_ v: UInt64) -> [UInt8] { le32(UInt32(v & 0xffff_ffff)) + le32(UInt32(v >> 32)) }

    static func pngChunk(_ type: String, _ data: [UInt8]) -> [UInt8] {
        be32(UInt32(data.count)) + Array(type.utf8) + data + be32(crc(Array(type.utf8) + data))
    }

    @Test func pngTemplate() throws {
        let ihdr = Self.be32(16) + Self.be32(9) + [8, 6, 0, 0, 0]
        let png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] + Self.pngChunk("IHDR", ihdr)
            + Self.pngChunk("tEXt", Array("Author\0me".utf8)) + Self.pngChunk("IDAT", [1, 2, 3]) + Self.pngChunk("IEND", [])
        let t = try #require(BundledTemplates.named("png"))
        #expect(BundledTemplates.detect(png)?.name == "png")
        let r = BinaryTemplate.run(t.source, input: TemplateInput(bytes: png))
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.fields.map(\.name) == ["signature", "chunk[0]", "chunk[1]", "chunk[2]", "chunk[3]"])
        #expect(Self.field(r, "chunk[0].ihdr.width")?.number == 16)
        #expect(Self.field(r, "chunk[0].ihdr.height")?.number == 9)
        #expect(Self.field(r, "chunk[1].keyword")?.value == "\"Author\"")
        #expect(Self.field(r, "chunk[1].text")?.value == "\"me\"")
        #expect(Self.field(r, "chunk[2].data")?.size == 3)
        #expect(Self.field(r, "chunk[0].crc")?.value == "0x" + String(Self.crc(Array("IHDR".utf8) + ihdr), radix: 16, uppercase: true))
        #expect(r.end == png.count)
    }

    @Test func zipTemplate() throws {
        let name = Array("a.txt".utf8), body = Array("hello".utf8)
        var zip: [UInt8] = Self.le32(0x04034b50) + Self.le16(20) + Self.le16(0) + Self.le16(0) + Self.le16(0) + Self.le16(0)
        zip += Self.le32(Self.crc(body)) + Self.le32(5) + Self.le32(5) + Self.le16(UInt16(name.count)) + Self.le16(0) + name + body
        let central = zip.count
        zip += Self.le32(0x02014b50) + Self.le16(20) + Self.le16(20) + Self.le16(0) + Self.le16(0) + Self.le16(0) + Self.le16(0)
        zip += Self.le32(Self.crc(body)) + Self.le32(5) + Self.le32(5) + Self.le16(UInt16(name.count)) + Self.le16(0) + Self.le16(0)
        zip += Self.le16(0) + Self.le16(0) + Self.le32(0) + Self.le32(0) + name
        let centralSize = zip.count - central
        zip += Self.le32(0x06054b50) + Self.le16(0) + Self.le16(0) + Self.le16(1) + Self.le16(1) + Self.le32(UInt32(centralSize)) + Self.le32(UInt32(central)) + Self.le16(0)
        let t = try #require(BundledTemplates.named("zip"))
        let r = BinaryTemplate.run(t.source, input: TemplateInput(bytes: zip))
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(r.fields.map(\.name) == ["file", "central", "end"])
        #expect(Self.field(r, "file.name")?.value == "\"a.txt\"")
        #expect(Self.field(r, "file.data")?.size == 5)
        #expect(Self.field(r, "end.central_offset")?.number == Int64(central))
    }

    @Test func elfTemplate() throws {
        var elf: [UInt8] = [0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0] + [UInt8](repeating: 0, count: 8)
        elf += Self.le16(3) + Self.le16(183) + Self.le32(1) + Self.le64(0x1040) + Self.le64(64) + Self.le64(0)
        elf += Self.le32(0) + Self.le16(64) + Self.le16(56) + Self.le16(1) + Self.le16(64) + Self.le16(0) + Self.le16(0)
        elf += Self.le32(1) + Self.le32(5) + Self.le64(0) + Self.le64(0) + Self.le64(0) + Self.le64(0x2000) + Self.le64(0x2000) + Self.le64(0x1000)
        let t = try #require(BundledTemplates.named("elf-header"))
        let r = BinaryTemplate.run(t.source, input: TemplateInput(bytes: elf))
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(Self.field(r, "ident.file_class")?.value == "ELFCLASS64 (2)")
        #expect(Self.field(r, "header.e_machine")?.value == "EM_AARCH64 (183)")
        #expect(Self.field(r, "header.e_entry")?.value == "0x1040")
        #expect(Self.field(r, "program_headers[0].p_type")?.value == "PT_LOAD (1)")
        #expect(Self.field(r, "program_headers[0].p_filesz")?.number == 0x2000)
    }

    @Test func machOTemplateOnRealBinary() throws {
        let image = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"))
        let text = try #require(image.segments.first { $0.name == "__TEXT" })
        let size = Int(min(text.vmsize, 0x8000))
        let bytes = Array(try #require(image.bytes(at: text.vmaddr, count: size)))
        let t = try #require(BundledTemplates.named("macho-header"))
        let r = BinaryTemplate.run(t.source, input: TemplateInput(bytes: bytes))
        #expect(r.error == nil, "\(r.error ?? "")")
        #expect(Self.field(r, "header.cputype")?.value?.hasPrefix("CPU_ARM64") == true)
        #expect(Self.field(r, "header.filetype")?.value?.hasPrefix("MH_EXECUTE") == true)
        let ncmds = try #require(Self.field(r, "header.ncmds")?.number)
        #expect(Self.field(r, "commands")?.children.count == Int(ncmds))
        #expect(r.allFields.contains { $0.name == "segname" && $0.value == "\"__TEXT\"" })
    }
}
