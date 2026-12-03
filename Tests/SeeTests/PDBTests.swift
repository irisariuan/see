import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeePDB
@testable import SeeTypes
@testable import SeeTools

/// PDB reader tests. There is no MSVC toolchain on macOS, so a minimal but complete MSF 7.0 PDB
/// (info, TPI, DBI, IPI, symbol record, module and section header streams) and a PE32+ image
/// whose RSDS record matches it are built byte by byte here.
@Suite(.serialized) struct PDBTests {
    // MARK: Byte writer

    struct W {
        var b: [UInt8] = []
        var count: Int { b.count }
        mutating func u8(_ v: UInt8) { b.append(v) }
        mutating func u16(_ v: UInt16) { for i in 0..<2 { b.append(UInt8(truncatingIfNeeded: v >> (8 * UInt16(i)))) } }
        mutating func u32(_ v: UInt32) { for i in 0..<4 { b.append(UInt8(truncatingIfNeeded: v >> (8 * UInt32(i)))) } }
        mutating func i32(_ v: Int32) { u32(UInt32(bitPattern: v)) }
        mutating func raw(_ v: [UInt8]) { b += v }
        mutating func str(_ s: String) { b += Array(s.utf8) + [0] }
        /// LF_PAD bytes (0xF3 0xF2 0xF1) up to 4-byte alignment.
        mutating func lfPad() { while b.count % 4 != 0 { b.append(0xf0 | UInt8(4 - b.count % 4)) } }
        mutating func zeroPad() { while b.count % 4 != 0 { b.append(0) } }
        mutating func set32(_ at: Int, _ v: UInt32) { for i in 0..<4 { b[at + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
    }

    /// One CodeView record: `u16 length, u16 kind, body`, padded so the next record is 4-aligned.
    static func record(_ kind: UInt16, lfPad: Bool = true, _ body: (inout W) -> Void) -> [UInt8] {
        var w = W()
        w.u16(kind)
        body(&w)
        while (w.count + 2) % 4 != 0 { w.u8(lfPad ? 0xf0 | UInt8(4 - (w.count + 2) % 4) : 0) }
        var out = W()
        out.u16(UInt16(w.count))
        return out.b + w.b
    }

    // MARK: MSF writer

    /// Lays out an MSF 7.0 file. With `scatter`, every stream block is followed by an unused
    /// block, so no stream is contiguous and records straddle non-adjacent blocks.
    static func msf(_ streams: [[UInt8]?], blockSize bs: Int = 512, scatter: Bool = false) -> [UInt8] {
        var blocks: [Int: [UInt8]] = [:]
        var next = 3
        var lists: [[UInt32]] = []
        for s in streams {
            var list: [UInt32] = []
            let data = s ?? []
            var o = 0
            while o < data.count {
                blocks[next] = Array(data[o..<min(data.count, o + bs)])
                list.append(UInt32(next))
                next += scatter ? 2 : 1
                o += bs
            }
            lists.append(list)
        }
        var dir = W()
        dir.u32(UInt32(streams.count))
        for s in streams { dir.u32(s.map { UInt32($0.count) } ?? 0xffff_ffff) }
        for l in lists { for b in l { dir.u32(b) } }
        var dirBlocks: [Int] = []
        var o = 0
        while o < dir.count {
            blocks[next] = Array(dir.b[o..<min(dir.count, o + bs)])
            dirBlocks.append(next)
            next += 1
            o += bs
        }
        let mapBlock = next
        var map = W()
        for d in dirBlocks { map.u32(UInt32(d)) }
        blocks[mapBlock] = map.b
        next += 1
        var f = [UInt8](repeating: 0, count: next * bs)
        let magic = Array("Microsoft C/C++ MSF 7.00\r\n".utf8) + [0x1a, 0x44, 0x53, 0, 0, 0]
        f.replaceSubrange(0..<32, with: magic)
        var sb = W()
        sb.u32(UInt32(bs)); sb.u32(1); sb.u32(UInt32(next)); sb.u32(UInt32(dir.count)); sb.u32(0); sb.u32(UInt32(mapBlock))
        f.replaceSubrange(32..<56, with: sb.b)
        for (i, data) in blocks { f.replaceSubrange(i * bs..<(i * bs + data.count), with: data) }
        return f
    }

    // MARK: PDB fixture

    static let guid: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]
    static let guidString = "44332211-6655-8877-99AA-BBCCDDEEFF00"

    /// TPI records starting at 0x1000.
    static func tpiRecords() -> [[UInt8]] {
        var r: [[UInt8]] = []
        r.append(record(0x1205) { $0.u32(0x75); $0.u8(3); $0.u8(2) })                     // 0x1000 bitfield uint:3 @2
        r.append(record(0x1203) { w in                                                     // 0x1001 point fields
            w.u16(0x150d); w.u16(3); w.u32(0x74); w.u16(0); w.str("x"); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x74); w.u16(4); w.str("y"); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x1000); w.u16(8); w.str("flags"); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x1006); w.u16(12); w.str("name"); w.lfPad()
            w.u16(0x150e); w.u16(3); w.u32(0x74); w.str("count"); w.lfPad()        // static member: ignored in layout
        })
        r.append(record(0x1505) { w in                                                     // 0x1002 struct point (forward ref)
            w.u16(0); w.u16(0x280); w.u32(0); w.u32(0); w.u32(0); w.u16(0); w.str("point"); w.str(".?AUpoint@@")
        })
        r.append(record(0x1505) { w in                                                     // 0x1003 struct point
            w.u16(5); w.u16(0x200); w.u32(0x1001); w.u32(0); w.u32(0); w.u16(20); w.str("point"); w.str(".?AUpoint@@")
        })
        r.append(record(0x1002) { $0.u32(0x1002); $0.u32(0x0c | (8 << 13)) })              // 0x1004 point * (via fwd ref)
        r.append(record(0x1001) { $0.u32(0x1003); $0.u16(1) })                             // 0x1005 const point
        r.append(record(0x1503) { $0.u32(0x70); $0.u32(0x23); $0.u16(8); $0.str("") })     // 0x1006 char[8]
        r.append(record(0x1203) { w in                                                     // 0x1007 color values
            w.u16(0x1502); w.u16(3); w.u16(0); w.str("RED"); w.lfPad()
            w.u16(0x1502); w.u16(3); w.u16(1); w.str("GREEN"); w.lfPad()
            w.u16(0x1502); w.u16(3); w.u16(0x8000); w.u8(0xff); w.str("NONE"); w.lfPad() // LF_CHAR -1
            w.u16(0x1502); w.u16(3); w.u16(0x8004); w.u32(0x10000); w.str("BIG"); w.lfPad() // LF_ULONG
        })
        r.append(record(0x1507) { w in                                                     // 0x1008 enum color : int
            w.u16(4); w.u16(0); w.u32(0x74); w.u32(0x1007); w.str("color")
        })
        r.append(record(0x1201) { $0.u32(2); $0.u32(0x1004); $0.u32(0x74) })              // 0x1009 (point *, int)
        r.append(record(0x1008) { $0.u32(0x74); $0.u8(0); $0.u8(0); $0.u16(2); $0.u32(0x1009) }) // 0x100a int (point *, int)
        r.append(record(0x1203) { w in                                                     // 0x100b value fields
            w.u16(0x150d); w.u16(3); w.u32(0x74); w.u16(0); w.str("i"); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x40); w.u16(0); w.str("f"); w.lfPad()
        })
        r.append(record(0x1506) { w in                                                     // 0x100c union value
            w.u16(2); w.u16(0); w.u32(0x100b); w.u16(4); w.str("value")
        })
        r.append(record(0x1201) { $0.u32(0) })                                             // 0x100d ()
        r.append(record(0x1008) { $0.u32(0x03); $0.u8(0); $0.u8(0); $0.u16(0); $0.u32(0x100d) }) // 0x100e void ()
        // Padding records so the TPI stream spans several 512-byte blocks.
        for i in 0..<60 { r.append(record(0x1001) { $0.u32(0x74); $0.u16(UInt16(i % 2 + 1)) }) }
        return r
    }

    static func typeStream(_ records: [[UInt8]], begin: UInt32 = 0x1000) -> [UInt8] {
        let body = records.flatMap { $0 }
        var w = W()
        w.u32(20040203); w.u32(56); w.u32(begin); w.u32(begin + UInt32(records.count)); w.u32(UInt32(body.count))
        w.u16(0xffff); w.u16(0xffff); w.u32(4); w.u32(0x3ffff)
        for _ in 0..<6 { w.u32(0) }
        return w.b + body
    }

    /// The PDB for `pePDB()`. `age` is written to both the info and the DBI stream.
    static func pdb(guid: [UInt8] = guid, age: UInt32 = 2, sectionHeaders: Bool = true, scatter: Bool = false) -> [UInt8] {
        // 1: PDB info stream
        var info = W()
        info.u32(20000404); info.u32(0x5f00_0001); info.u32(age); info.raw(guid)
        info.u32(0); info.u32(0); info.u32(1); info.u32(0); info.u32(0) // empty named-stream map
        info.u32(20140508) // feature: VC140

        // 2: TPI, 4: IPI (LF_FUNC_ID 0x1000 -> void ())
        let tpi = typeStream(tpiRecords())
        let ipi = typeStream([record(0x1601) { $0.u32(0); $0.u32(0x100e); $0.str("local_helper") }])

        // 5: global symbol record stream
        var syms: [UInt8] = []
        syms += record(0x110e, lfPad: false) { $0.u32(2); $0.u32(0x20); $0.u16(1); $0.str("?compute@@YAHPEAUpoint@@H@Z") }
        syms += record(0x110e, lfPad: false) { $0.u32(2); $0.u32(0x40); $0.u16(1); $0.str("?unlisted@ns@@YAXXZ") }
        syms += record(0x110e, lfPad: false) { $0.u32(0); $0.u32(0x20); $0.u16(3); $0.str("?g_table@@3PAHA") }
        syms += record(0x110e, lfPad: false) { $0.u32(0); $0.u32(0x10); $0.u16(9); $0.str("bad_section") }
        syms += record(0x110d, lfPad: false) { $0.u32(0x74); $0.u32(0); $0.u16(3); $0.str("g_counter") }
        syms += record(0x1125, lfPad: false) { $0.u32(0); $0.u32(4); $0.u16(1); $0.str("compute") } // S_PROCREF: ignored
        syms += record(0x1108, lfPad: false) { $0.u32(0x1003); $0.str("point") }                   // S_UDT: ignored

        // 6: module stream
        var mod = W()
        mod.u32(4)
        mod.raw(record(0x1110, lfPad: false) { w in // S_GPROC32 compute
            w.u32(0); w.u32(0); w.u32(0); w.u32(4); w.u32(0); w.u32(3); w.u32(0x100a); w.u32(0x20); w.u16(1); w.u8(0); w.str("compute")
        })
        mod.raw(record(0x0006, lfPad: false) { _ in })
        mod.raw(record(0x1146, lfPad: false) { w in // S_LPROC32_ID local_helper (func id 0x1000)
            w.u32(0); w.u32(0); w.u32(0); w.u32(7); w.u32(0); w.u32(6); w.u32(0x1000); w.u32(0x30); w.u16(1); w.u8(0); w.str("local_helper")
        })
        mod.raw(record(0x0006, lfPad: false) { _ in })
        mod.raw(record(0x110c, lfPad: false) { $0.u32(0x1003); $0.u32(8); $0.u16(3); $0.str("s_local") })
        mod.raw(record(0x9999, lfPad: false) { $0.u32(0xdeadbeef) }) // unknown kind: skipped

        // 7: section headers
        var sh = W()
        for (name, rva) in [(".text", 0x1000), (".rdata", 0x2000), (".data", 0x3000), (".pdata", 0x4000)] {
            var e = [UInt8](repeating: 0, count: 40)
            e.replaceSubrange(0..<name.utf8.count, with: Array(name.utf8))
            for i in 0..<4 { e[12 + i] = UInt8(truncatingIfNeeded: UInt32(rva) >> (8 * UInt32(i))) }
            sh.raw(e)
        }

        // 3: DBI
        var mi = W()
        func module(name: String, stream: UInt16, symBytes: UInt32, section: UInt16, size: Int32) {
            mi.u32(0)
            mi.u16(section); mi.u16(0); mi.i32(0); mi.i32(size); mi.u32(0x6000_0020); mi.u16(0); mi.u16(0); mi.u32(0); mi.u32(0)
            mi.u16(0); mi.u16(stream); mi.u32(symBytes); mi.u32(0); mi.u32(0); mi.u16(1); mi.u16(0); mi.u32(0); mi.u32(0); mi.u32(0)
            mi.str(name); mi.str(name)
            mi.zeroPad()
        }
        module(name: "C:\\work\\main.obj", stream: 6, symBytes: UInt32(mod.count), section: 1, size: 0x50)
        module(name: "* Linker *", stream: 0xffff, symBytes: 0, section: 0, size: 0)
        var sc = W()
        sc.u32(0xeffe_0000 &+ 19_970_605)
        for (sec, off, size, chars) in [(UInt16(1), Int32(0), Int32(0x50), UInt32(0x6000_0020)), (3, 0, 0x40, 0xc000_0040)] {
            sc.u16(sec); sc.u16(0); sc.i32(off); sc.i32(size); sc.u32(chars); sc.u16(0); sc.u16(0); sc.u32(0); sc.u32(0)
        }
        var opt = W()
        for i in 0..<11 { opt.u16(i == 5 && sectionHeaders ? 7 : 0xffff) }
        var dbi = W()
        dbi.i32(-1); dbi.u32(19_990_903); dbi.u32(age); dbi.u16(0xffff); dbi.u16(0x8e00); dbi.u16(0xffff); dbi.u16(0); dbi.u16(5); dbi.u16(0)
        dbi.i32(Int32(mi.count)); dbi.i32(Int32(sc.count)); dbi.i32(0); dbi.i32(0); dbi.i32(0); dbi.u32(0)
        dbi.i32(Int32(opt.count)); dbi.i32(0); dbi.u16(0); dbi.u16(0x8664); dbi.u32(0)
        dbi.raw(mi.b); dbi.raw(sc.b); dbi.raw(opt.b)

        return msf([[], info.b, tpi, dbi.b, ipi, syms, mod.b, sh.b, nil], scatter: scatter)
    }

    // MARK: PE fixture

    static let base: UInt64 = 0x1_8000_0000

    /// x86-64 EXE whose RSDS record names `C:\work\fixture.pdb` with `guid` and `age`:
    /// entry (0x1000) calls compute (0x1020); local_helper (0x1030) reads g_counter (0x3000);
    /// unlisted (0x1040) is only known from a public.
    static func pePDB(guid: [UInt8] = guid, age: UInt32 = 2) -> [UInt8] {
        var text = PETests.Bytes(0x50)
        text.raw(0x00, [0x48, 0x83, 0xec, 0x28, 0xe8]); text.u32(0x05, 0x1020 - 0x1009)
        text.raw(0x09, [0x48, 0x83, 0xc4, 0x28, 0xc3])
        text.raw(0x20, [0x8d, 0x41, 0x01, 0xc3])
        text.raw(0x30, [0x8b, 0x05]); text.u32(0x32, 0x3000 - 0x1036); text.u8(0x36, 0xc3)
        text.u8(0x40, 0xc3)
        var rd = PETests.Bytes(0x120)
        let path = "C:\\work\\fixture.pdb"
        rd.u32(12, 2); rd.u32(16, UInt32(24 + path.utf8.count + 1)); rd.u32(20, 0x2040); rd.u32(24, 0x640)
        rd.raw(0x40, Array("RSDS".utf8)); rd.raw(0x44, guid); rd.u32(0x54, age); rd.str(0x58, path)
        rd.raw(0x100, [0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00])
        var data = PETests.Bytes(0x40)
        data.u32(0, 41)
        var pdata = PETests.Bytes(0x30)
        for (i, e) in [(0x1000, 0x100e), (0x1020, 0x1024), (0x1030, 0x1037), (0x1040, 0x1041)].enumerated() {
            pdata.u32(i * 12, UInt32(e.0)); pdata.u32(i * 12 + 4, UInt32(e.1)); pdata.u32(i * 12 + 8, 0x2100)
        }
        return PETests.makePE(machine: 0x8664, is64: true, base: base, characteristics: 0x22, subsystem: 3, entry: 0x1000, sections: [
            PETests.Sec(name: ".text", rva: 0x1000, vsize: 0x50, chars: PETests.codeChars, data: text),
            PETests.Sec(name: ".rdata", rva: 0x2000, vsize: 0x120, chars: PETests.rdataChars, data: rd),
            PETests.Sec(name: ".data", rva: 0x3000, vsize: 0x100, chars: PETests.dataChars, data: data),
            PETests.Sec(name: ".pdata", rva: 0x4000, vsize: 0x30, chars: PETests.rdataChars, data: pdata),
        ], dirs: [3: (0x4000, 48), 6: (0x2000, 28)])
    }

    /// Writes `exe` (as app.exe) and optionally `pdb` (as fixture.pdb) into a fresh directory.
    static func dir(exe: [UInt8], pdb: [UInt8]?, pdbName: String = "fixture.pdb") throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-pdb-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try Data(exe).write(to: d.appendingPathComponent("app.exe"))
        if let pdb { try Data(pdb).write(to: d.appendingPathComponent(pdbName)) }
        return d
    }

    static func parse(_ bytes: [UInt8], imageBase: UInt64 = 0) throws -> PDBDebugInfo {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-pdb-\(UUID().uuidString).pdb")
        try Data(bytes).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        return try PDBDebugInfo(file: try MappedFile(url: url), imageBase: imageBase)
    }

    // MARK: Tests

    @Test(arguments: [false, true]) func streamsModulesAndSymbols(scatter: Bool) throws {
        let p = try Self.parse(Self.pdb(scatter: scatter))
        #expect(p.origin.guid == Self.guidString && p.origin.age == 2 && p.origin.dbiAge == 2)
        #expect(p.origin.matches == nil, "no binary to compare with")
        #expect(p.msf.blockSize == 512 && p.msf.streamCount == 9)
        #expect(p.msf.stream(8) == nil, "absent stream")
        #expect(p.machine == 0x8664)
        #expect(p.sectionRVAs == [0x1000, 0x2000, 0x3000, 0x4000])
        #expect(p.modules.map(\.name) == ["C:\\work\\main.obj", "* Linker *"])
        #expect(p.modules[0].symbolStream == 6 && p.modules[1].symbolStream == nil)
        #expect(p.contributions.count == 2 && p.contributions[1].rva == 0x3000)
        #expect(p.module(containingRVA: 0x1020)?.name == "C:\\work\\main.obj")

        #expect(p.functions.map(\.name) == ["compute", "local_helper"])
        let compute = p.functions[0], helper = p.functions[1]
        #expect(compute.rva == 0x1020 && compute.address == 0x1020 && compute.size == 4 && compute.isGlobal && compute.typeIndex == 0x100a)
        #expect(helper.rva == 0x1030 && !helper.isGlobal && helper.typeIndex == 0x100e, "S_LPROC32_ID type comes from the IPI func id")
        #expect(p.function(containing: 0x1022)?.name == "compute")
        #expect(p.function(containing: 0x1028) == nil)

        #expect(p.globals.map(\.name) == ["g_counter", "s_local"])
        #expect(p.globals[0].rva == 0x3000 && p.globals[0].isGlobal && p.globals[0].module == nil && p.globals[0].typeIndex == 0x74)
        #expect(p.globals[1].rva == 0x3008 && !p.globals[1].isGlobal && p.globals[1].module == 0)

        #expect(p.publics.map(\.name) == ["?compute@@YAHPEAUpoint@@H@Z", "?unlisted@ns@@YAXXZ", "?g_table@@3PAHA"])
        #expect(p.publics[0].isFunction && !p.publics[2].isFunction && p.publics[2].rva == 0x3020)
        #expect(p.diagnostics.contains { $0.contains("1 symbols name a section") }, "\(p.diagnostics)")
    }

    @Test(arguments: [false, true]) func types(scatter: Bool) throws {
        let g = try Self.parse(Self.pdb(scatter: scatter)).types
        #expect(g.firstIndex == 0x1000 && g.count == 15 + 60)
        let point = try #require(g[0x1003])
        #expect(point.kind == .structure && point.name == "point" && point.uniqueName == ".?AUpoint@@" && point.size == 20)
        #expect(point.members.map(\.name) == ["x", "y", "flags", "name", "count"])
        #expect(point.members[2].bitOffset == 2 && point.members[2].bitSize == 3 && point.members[2].offset == 8)
        #expect(point.members[4].kind == .staticMember)
        #expect(g[0x1002]?.isForwardReference == true && g.definition(of: 0x1002) == 0x1003)
        #expect(g.size(of: 0x1002) == 20, "forward reference resolves to the definition")
        #expect(g.lookup(name: "point") == 0x1003)

        #expect(g.name(of: 0x1004) == "point *" && g.size(of: 0x1004) == 8)
        #expect(g.name(of: 0x1005) == "const point")
        #expect(g.name(of: 0x1006) == "char[8]" && g.size(of: 0x1006) == 8)
        #expect(g.name(of: 0x100a) == "int (point *, int)")
        #expect(g.name(of: 0x100e) == "void ()")
        #expect(g.declaration(of: 0x1006, named: "buf") == "char buf[8]")
        // Simple types and simple-type pointers.
        #expect(g.name(of: 0x74) == "int" && g.size(of: 0x74) == 4)
        #expect(g.name(of: 0x0670) == "char *" && g.size(of: 0x0670) == 8)
        #expect(g.name(of: 0x41) == "double" && g.size(of: 0x23) == 8)

        let color = try #require(g[0x1008])
        #expect(color.kind == .enumeration && g.size(of: 0x1008) == 4)
        #expect(color.enumerators == [PDBEnumerator(name: "RED", value: 0), PDBEnumerator(name: "GREEN", value: 1),
                                      PDBEnumerator(name: "NONE", value: -1), PDBEnumerator(name: "BIG", value: 0x10000)])
        let value = try #require(g[0x100c])
        #expect(value.kind == .union && value.members.map(\.name) == ["i", "f"] && value.size == 4)

        let layout = g.layout(of: 0x1002)
        #expect(layout.hasPrefix("struct point { // size 0x14"), "\(layout)")
        #expect(layout.contains("+0x8.2   unsigned int flags : 3;") && layout.contains("+0xc     char name[8];"), "\(layout)")
        #expect(layout.contains("static   int count;"), "\(layout)")
    }

    @Test func undecoration() {
        #expect(PDBNames.undecorate("?compute@@YAHPEAUpoint@@H@Z") == "compute")
        #expect(PDBNames.undecorate("?unlisted@ns@@YAXXZ") == "ns::unlisted")
        #expect(PDBNames.undecorate("?Get@Widget@ui@@QEAAHXZ") == "ui::Widget::Get")
        #expect(PDBNames.undecorate("??0Widget@@QEAA@XZ") == "??0Widget@@QEAA@XZ", "special names stay decorated")
        #expect(PDBNames.undecorate("_Sleep@4") == "Sleep")
        #expect(PDBNames.undecorate("@fast@8") == "fast")
        #expect(PDBNames.undecorate("_main", stripUnderscore: true) == "main")
        #expect(PDBNames.undecorate("_main") == "_main")
        #expect(PDBNames.undecorate("__security_cookie", stripUnderscore: true) == "__security_cookie")
    }

    @Test func matchesPEByGUIDAndAge() throws {
        let d = try Self.dir(exe: Self.pePDB(), pdb: Self.pdb())
        defer { try? FileManager.default.removeItem(at: d) }
        let img = try Loader.load(url: d.appendingPathComponent("app.exe"))
        #expect(img.uuid == Self.guidString)
        let cv = try #require(PELoader.debugHeaders(file: img.file)?.codeView)
        #expect(cv.format == "RSDS" && cv.age == 2 && cv.path == "C:\\work\\fixture.pdb" && cv.guidBytes == Self.guid)
        #expect(PDBLocator.candidates(for: d.appendingPathComponent("app.exe"), codeView: cv).first?.lastPathComponent == "fixture.pdb")

        let p = try PDBDebugInfo.load(for: img)
        #expect(p.origin.matches == true && p.origin.binaryGUID == Self.guidString && p.origin.binaryAge == 2)
        #expect(p.functions.first { $0.name == "compute" }?.address == Self.base + 0x1020)
        #expect(p.globals.first { $0.name == "g_counter" }?.address == Self.base + 0x3000)

        // Without a section header stream the PE's section table maps segment:offset.
        try Data(Self.pdb(sectionHeaders: false)).write(to: d.appendingPathComponent("fixture.pdb"))
        let p2 = try PDBDebugInfo.load(for: Loader.load(url: d.appendingPathComponent("app.exe")))
        #expect(p2.functions.first { $0.name == "local_helper" }?.address == Self.base + 0x1030)

        // A rebased image moves every PDB address with it.
        let moved = try Loader.load(url: d.appendingPathComponent("app.exe"), options: LoadOptions(rawBase: 0x7_0000_0000))
        let p3 = try PDBDebugInfo.load(for: moved)
        #expect(p3.functions.first { $0.name == "compute" }?.address == 0x7_0000_1020)
    }

    @Test func rejectsMismatchedPDB() throws {
        var other = Self.guid
        other[15] = 0x42
        for (bytes, what) in [(Self.pdb(guid: other), "GUID"), (Self.pdb(age: 3), "age")] {
            let d = try Self.dir(exe: Self.pePDB(), pdb: bytes)
            defer { try? FileManager.default.removeItem(at: d) }
            let img = try Loader.load(url: d.appendingPathComponent("app.exe"))
            do {
                _ = try PDBDebugInfo.load(for: img)
                Issue.record("a PDB with a different \(what) was accepted")
            } catch let e as SeeError {
                guard case .invalidArgument(_, let msg) = e else { Issue.record("wrong error \(e)"); continue }
                #expect(msg.contains("mismatch"), "\(msg)")
            }
            let forced = try PDBDebugInfo.load(for: img, requireMatch: false)
            #expect(forced.origin.matches == false && forced.functions.count == 2)
        }
        // No PDB next to the binary: notFound naming the CodeView path.
        let d = try Self.dir(exe: Self.pePDB(), pdb: nil)
        defer { try? FileManager.default.removeItem(at: d) }
        do {
            _ = try PDBDebugInfo.load(for: try Loader.load(url: d.appendingPathComponent("app.exe")))
            Issue.record("expected notFound")
        } catch let e as SeeError {
            guard case .notFound(let msg) = e else { Issue.record("wrong error \(e)"); return }
            #expect(msg.contains("fixture.pdb") && msg.contains(Self.guidString))
        }
        // Not a PE binary.
        let macho = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"))
        #expect(throws: SeeError.self) { try PDBDebugInfo.load(for: macho) }
    }

    @Test func corruptInputNeverCrashes() throws {
        // Not an MSF file at all.
        #expect(throws: SeeError.self) { try Self.parse(Array("Microsoft C/C++ program database 2.00\r\n\u{1a}JG".utf8) + [UInt8](repeating: 0, count: 64)) }
        #expect(throws: SeeError.self) { try Self.parse([UInt8](repeating: 0x41, count: 4096)) }
        let good = Self.pdb(scatter: true)
        // Bad block size and a directory outside the file.
        var bad = good
        bad[32] = 0x33
        #expect(throws: SeeError.self) { try Self.parse(bad) }
        bad = good
        bad[52] = 0xff; bad[53] = 0xff
        #expect(throws: SeeError.self) { try Self.parse(bad) }
        // Truncations at every block boundary and a little past: parse or throw, never trap.
        for cut in stride(from: 64, to: good.count, by: 256) {
            _ = try? Self.parse(Array(good[0..<cut]))
        }
        // Deterministic byte flips anywhere past the superblock.
        var seed: UInt64 = 0x9e37_79b9_7f4a_7c15
        func next() -> UInt64 { seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407; return seed >> 33 }
        for _ in 0..<400 {
            var f = good
            for _ in 0..<8 { f[56 + Int(next() % UInt64(f.count - 56))] = UInt8(truncatingIfNeeded: next()) }
            if let p = try? Self.parse(f) {
                _ = p.types.indices.map { p.types.name(of: $0) + p.types.layout(of: $0) }
                _ = p.functions.map { p.types.declaration(of: $0.typeIndex, named: $0.name) }
            }
        }
        // A missing or garbage TPI stream yields an empty table and a diagnostic.
        let u = FileManager.default.temporaryDirectory.appendingPathComponent("see-pdb-\(UUID().uuidString).pdb")
        try Data(good).write(to: u)
        defer { try? FileManager.default.removeItem(at: u) }
        let msf = try MSFFile(file: try MappedFile(url: u))
        var diags: [String] = []
        #expect(PDBTypeTable.parse(nil, pointerSize: 8, diagnostics: &diags).count == 0 && diags == ["no TPI stream"])
        #expect(PDBTypeTable.parse(msf.stream(1), pointerSize: 8, diagnostics: &diags).count == 0 && diags.last == "TPI header is damaged")
        #expect(PDBTypeTable.parse(msf.stream(2), pointerSize: 8, diagnostics: &diags).count == 75)
        #expect(try Self.parse(Self.pdb()).diagnostics.allSatisfy { !$0.contains("TPI") })
    }

    @Test func toolsApplyNamesAndImportTypes() async throws {
        let d = try Self.dir(exe: Self.pePDB(), pdb: Self.pdb())
        defer { try? FileManager.default.removeItem(at: d) }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil, applyPDB: false))
        let open = try await reg.call("open_binary", arguments: ["path": .string(d.appendingPathComponent("app.exe").path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let b: [String: JSONValue] = ["binary_id": .string(id)]

        let info = try await reg.call("pdb_info", arguments: b)
        #expect(info.structured["matches"]?.boolValue == true)
        #expect(info.structured["functions"]?.intValue == 2 && info.structured["publics"]?.intValue == 3)
        #expect(info.structured["modules"]?.arrayValue?.first?["name"]?.stringValue == "C:\\work\\main.obj")

        let fns = try await reg.call("pdb_symbols", arguments: b.merging(["kind": "function"]) { a, _ in a })
        let sigs = fns.structured["symbols"]?.arrayValue?.compactMap { $0["signature"]?.stringValue } ?? []
        #expect(sigs == ["int compute(point *, int)", "void local_helper()"], "\(sigs)")
        let pubs = try await reg.call("pdb_symbols", arguments: b.merging(["kind": "public", "filter": "unlisted"]) { a, _ in a })
        #expect(pubs.structured["symbols"]?.arrayValue?.first?["undecorated"]?.stringValue == "ns::unlisted")

        let t = try await reg.call("pdb_types", arguments: b.merging(["name": "point"]) { a, _ in a })
        #expect(t.structured["type"]?["layout"]?.stringValue?.contains("int x;") == true)
        let list = try await reg.call("pdb_types", arguments: b.merging(["kind": "structure"]) { a, _ in a })
        #expect(list.structured["total"]?.intValue == 1, "forward references are hidden")

        let dry = try await reg.call("pdb_apply", arguments: b.merging(["dry_run": true]) { a, _ in a })
        #expect(dry.structured["functions_renamed"]?.intValue == 3, "\(dry.structured)")
        let s = try #require(reg.workspace.session(id))
        #expect(s.program.resolve("compute") == nil, "dry run changes nothing")

        let applied = try await reg.call("pdb_apply", arguments: b)
        #expect(applied.structured["functions_renamed"]?.intValue == 3 && applied.structured["globals_renamed"]?.intValue == 3, "\(applied.structured)")
        #expect(applied.structured["functions_already_named"]?.intValue == 0)
        #expect(s.program.resolve("compute") == Self.base + 0x1020)
        #expect(s.program.resolve("local_helper") == Self.base + 0x1030)
        #expect(s.program.resolve("ns::unlisted") == Self.base + 0x1040)
        #expect(s.program.resolve("g_counter") == Self.base + 0x3000)
        #expect(s.program.resolve("s_local") == Self.base + 0x3008)
        #expect(s.program.resolve("g_table") == Self.base + 0x3020)
        let again = try await reg.call("pdb_apply", arguments: b)
        #expect(again.structured["functions_renamed"]?.intValue == 0 && again.structured["functions_already_named"]?.intValue == 3)

        let imp = try await reg.call("pdb_import_type", arguments: b.merging(["name": "point"]) { a, _ in a })
        #expect(imp.structured["types"]?.arrayValue?.compactMap(\.stringValue) == ["point"])
        let def = try #require(TypeArchive.forProgram(s.program).definition(named: "point"))
        guard case .structure(let layout) = def.body else { Issue.record("not a struct: \(def.body)"); return }
        #expect(layout.size == 20 && layout.members.map(\.name) == ["x", "y", "flags", "name"])
        #expect(layout.members[2].bitOffset == 2 && layout.members[2].bitSize == 3)
        #expect(layout.members[3].type == .array(.char, count: 8))
        let fn = try await reg.call("pdb_import_type", arguments: b.merging(["id": "0x100a"]) { a, _ in a })
        #expect(fn.structured["types"]?.arrayValue?.compactMap(\.stringValue).contains("pdb_100a") == true)
        let color = try await reg.call("pdb_import_type", arguments: b.merging(["name": "color"]) { a, _ in a })
        #expect(color.structured["types"]?.arrayValue?.compactMap(\.stringValue) == ["color"])
    }
}
