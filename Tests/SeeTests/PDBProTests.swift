import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeePDB
@testable import SeeTools

/// PDB reader gaps closed after the first version: locals and parameters, blocks, inline sites,
/// thunks, TLS data, constants, UDTs, C13 and C11 line tables, the GSI hash tables, virtual bases,
/// methods and nested types, PDB 2.0 and VC 5–6 type records, the VC 6.0 module layout, and
/// /DEBUG:FASTLINK module types. Fixtures are built byte by byte with `PDBTests`' writers.
@Suite(.serialized) struct PDBProTests {
    typealias W = PDBTests.W
    static func rec(_ kind: UInt16, _ body: (inout W) -> Void) -> [UInt8] { PDBTests.record(kind, lfPad: false, body) }
    static func leaf(_ kind: UInt16, _ body: (inout W) -> Void) -> [UInt8] { PDBTests.record(kind, body) }

    static func sectionHeaders(_ list: [(String, UInt32)]) -> [UInt8] {
        var sh = W()
        for (name, rva) in list {
            var e = [UInt8](repeating: 0, count: 40)
            e.replaceSubrange(0..<name.utf8.count, with: Array(name.utf8))
            for i in 0..<4 { e[12 + i] = UInt8(truncatingIfNeeded: rva >> (8 * UInt32(i))) }
            sh.raw(e)
        }
        return sh.b
    }

    /// A VC 7.0+ GSI hash over (name, record offset) pairs.
    static func gsi(_ entries: [(String, Int)]) -> [UInt8] {
        var buckets = [[Int]](repeating: [], count: 4096)
        for (n, o) in entries { buckets[Int(PDBSymbolHash.hashV1(n) % 4096)].append(o) }
        var hr = W(), offs: [UInt32] = []
        var bitmap = [UInt32](repeating: 0, count: 129)
        var idx = 0
        for b in 0..<4096 where !buckets[b].isEmpty {
            bitmap[b / 32] |= 1 << UInt32(b % 32)
            offs.append(UInt32(idx * 12))
            for o in buckets[b] { hr.u32(UInt32(o + 1)); hr.u32(1); idx += 1 }
        }
        var w = W()
        w.u32(0xffff_ffff); w.u32(0xeffe_0000 &+ 19_990_810); w.u32(UInt32(hr.count)); w.u32(UInt32(129 * 4 + offs.count * 4))
        w.raw(hr.b)
        for v in bitmap { w.u32(v) }
        for v in offs { w.u32(v) }
        return w.b
    }

    /// The main fixture: x64, sections .text 0x1000, .rdata 0x2000, .data 0x3000, .tls 0x4000.
    static func pdb() -> [UInt8] {
        // 1: info with a named-stream map holding /names (stream 9).
        var info = W()
        info.u32(20000404); info.u32(1); info.u32(1); info.raw(PDBTests.guid)
        info.u32(7); info.raw(Array("/names".utf8) + [0])
        info.u32(1); info.u32(1); info.u32(1); info.u32(1); info.u32(0); info.u32(0); info.u32(9)
        info.u32(20140508)

        // 2: TPI.
        var t: [[UInt8]] = []
        t.append(leaf(0x1201) { $0.u32(1); $0.u32(0x74) })                                         // 0x1000 (int)
        t.append(leaf(0x1008) { $0.u32(0x74); $0.u8(0); $0.u8(0); $0.u16(1); $0.u32(0x1000) })      // 0x1001 int (int)
        t.append(leaf(0x1203) { w in                                                                // 0x1002 Base fields
            w.u16(0x1409); w.u16(0); w.u32(0x0674); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x74); w.u16(8); w.str("b"); w.lfPad()
        })
        t.append(leaf(0x1504) { w in                                                                // 0x1003 class Base
            w.u16(2); w.u16(0); w.u32(0x1002); w.u32(0); w.u32(0); w.u16(16); w.str("Base")
        })
        t.append(leaf(0x1201) { $0.u32(0) })                                                        // 0x1004 ()
        t.append(leaf(0x1009) { w in                                                                // 0x1005 int Derived::()
            w.u32(0x74); w.u32(0x1008); w.u32(0); w.u8(0); w.u8(0); w.u16(0); w.u32(0x1004); w.i32(0)
        })
        t.append(leaf(0x1206) { w in                                                                // 0x1006 method list
            w.u16(0x13); w.u16(0); w.u32(0x1005); w.u32(0x10)   // public introducing virtual, vtable +0x10
            w.u16(0x03); w.u16(0); w.u32(0x1005)               // public vanilla
        })
        t.append(leaf(0x1203) { w in                                                                // 0x1007 Derived fields
            w.u16(0x1401); w.u16(3); w.u32(0x1003); w.u32(0x0674); w.u16(0); w.u16(1); w.lfPad()
            w.u16(0x1511); w.u16(3); w.u32(0x1005); w.str("get"); w.lfPad()
            w.u16(0x150f); w.u16(2); w.u32(0x1006); w.str("over"); w.lfPad()
            w.u16(0x1510); w.u16(0); w.u32(0x1003); w.str("BaseAlias"); w.lfPad()
            w.u16(0x150d); w.u16(3); w.u32(0x74); w.u16(8); w.str("d"); w.lfPad()
        })
        t.append(leaf(0x1504) { w in                                                                // 0x1008 class Derived
            w.u16(5); w.u16(0); w.u32(0x1007); w.u32(0); w.u32(0); w.u16(24); w.str("Derived")
        })
        let tpi = PDBTests.typeStream(t)
        let ipi = PDBTests.typeStream([leaf(0x1601) { $0.u32(0); $0.u32(0x1001); $0.str("sq") }])  // 0x1000 sq

        // 5: symbol records, 10: global hash, 11: publics stream.
        var syms: [UInt8] = []
        var offsets: [String: Int] = [:]
        func sym(_ name: String, _ r: [UInt8]) { offsets[name] = syms.count; syms += r }
        sym("?f@@YAHH@Z", rec(0x110e) { $0.u32(2); $0.u32(0x20); $0.u16(1); $0.str("?f@@YAHH@Z") })
        sym("?g_v@@3HA", rec(0x110e) { $0.u32(0); $0.u32(0x10); $0.u16(3); $0.str("?g_v@@3HA") })
        sym("g_v", rec(0x110d) { $0.u32(0x74); $0.u32(0x10); $0.u16(3); $0.str("g_v") })
        sym("t_count", rec(0x1113) { $0.u32(0x74); $0.u32(4); $0.u16(4); $0.str("t_count") })
        sym("kAnswer", rec(0x1107) { $0.u32(0x74); $0.u16(42); $0.str("kAnswer") })
        sym("Derived", rec(0x1108) { $0.u32(0x1008); $0.str("Derived") })
        sym("f", rec(0x1125) { $0.u32(0); $0.u32(4); $0.u16(1); $0.str("f") })
        let globalHash = gsi(["g_v", "t_count", "kAnswer", "Derived", "f"].map { ($0, offsets[$0]!) })
        let pubHash = gsi(["?f@@YAHH@Z", "?g_v@@3HA"].map { ($0, offsets[$0]!) })
        var pubs = W()
        pubs.u32(UInt32(pubHash.count)); pubs.u32(8); pubs.u32(0); pubs.u32(0); pubs.u16(0); pubs.u16(0); pubs.u32(0); pubs.u32(0)
        pubs.raw(pubHash)
        pubs.u32(UInt32(offsets["?f@@YAHH@Z"]!)); pubs.u32(UInt32(offsets["?g_v@@3HA"]!))

        // 6: module stream: symbols, then C13 subsections.
        var mod = W()
        mod.u32(4)
        mod.raw(rec(0x1110) { w in // S_GPROC32 f
            w.u32(0); w.u32(0); w.u32(0); w.u32(0x20); w.u32(0); w.u32(0x1f); w.u32(0x1001); w.u32(0x20); w.u16(1); w.u8(0); w.str("f")
        })
        mod.raw(rec(0x1012) { w in w.u32(0x28); w.u32(0); w.u32(0); w.u32(0); w.u32(0); w.u16(0); w.u32(2 << 14 | 2 << 16) })
        mod.raw(rec(0x1111) { $0.i32(0x10); $0.u32(0x74); $0.u16(334); $0.str("a") })
        mod.raw(rec(0x1111) { $0.i32(-4); $0.u32(0x74); $0.u16(334); $0.str("b") })
        mod.raw(rec(0x1103) { w in w.u32(0); w.u32(0); w.u32(8); w.u32(0x28); w.u16(1); w.str("") })
        mod.raw(rec(0x110b) { $0.i32(-8); $0.u32(0x74); $0.str("c") })
        mod.raw(rec(0x0006) { _ in })
        mod.raw(rec(0x114d) { w in // S_INLINESITE sq: code +3 / line +1, then length 5
            w.u32(0); w.u32(0); w.u32(0x1000); w.raw([0x0b, 0x23, 0x04, 0x05, 0x00])
        })
        mod.raw(rec(0x113e) { $0.u32(0x74); $0.u16(1); $0.str("x") })
        mod.raw(rec(0x1141) { w in w.u16(330); w.u16(0); w.u32(0x23); w.u16(1); w.u16(5); w.u16(1); w.u16(1) })
        mod.raw(rec(0x113e) { $0.u32(0x74); $0.u16(0); $0.str("y") })
        mod.raw(rec(0x1144) { $0.i32(-12) })
        mod.raw(rec(0x114e) { _ in })
        mod.raw(rec(0x0006) { _ in })
        mod.raw(rec(0x1102) { w in // S_THUNK32 adjustor
            w.u32(0); w.u32(0); w.u32(0); w.u32(0x40); w.u16(1); w.u16(5); w.u8(1); w.str("thunk_adj"); w.u16(UInt16(bitPattern: -8)); w.str("Derived::get")
        })
        mod.raw(rec(0x0006) { _ in })
        mod.raw(rec(0x1112) { $0.u32(0x74); $0.u32(8); $0.u16(4); $0.str("t_local") })
        mod.raw(rec(0x1107) { $0.u32(0x74); $0.u16(7); $0.str("kLocal") })
        mod.raw(rec(0x1108) { $0.u32(0x1008); $0.str("DerivedT") })
        let symBytes = mod.count
        var c13 = W()
        c13.u32(0xf4); c13.u32(16)
        c13.u32(1); c13.u8(0); c13.u8(0); c13.u16(0)
        c13.u32(14); c13.u8(0); c13.u8(0); c13.u16(0)
        c13.u32(0xf2); c13.u32(12 + 48)
        c13.u32(0x20); c13.u16(1); c13.u16(1); c13.u32(0x20)
        c13.u32(0); c13.u32(3); c13.u32(48)
        for (o, l) in [(0, 10), (8, 12), (0x10, 13)] { c13.u32(UInt32(o)); c13.u32(UInt32(l) | 0x8000_0000) }
        for col in [5, 7, 9] { c13.u16(UInt16(col)); c13.u16(0) }
        c13.u32(0xf6); c13.u32(16)
        c13.u32(0); c13.u32(0x1000); c13.u32(8); c13.u32(3)
        mod.raw(c13.b)

        // 9: /names.
        var names = W()
        let buf = [0] + Array("c:\\src\\f.cpp".utf8) + [0] + Array("c:\\src\\sq.h".utf8) + [0]
        names.u32(0xeffe_effe); names.u32(1); names.u32(UInt32(buf.count)); names.raw(buf); names.u32(0); names.u32(0)

        // 3: DBI.
        var mi = W()
        mi.u32(0)
        mi.u16(1); mi.u16(0); mi.i32(0); mi.i32(0x50); mi.u32(0x6000_0020); mi.u16(0); mi.u16(0); mi.u32(0); mi.u32(0)
        mi.u16(0); mi.u16(6); mi.u32(UInt32(symBytes)); mi.u32(0); mi.u32(UInt32(c13.count)); mi.u16(2); mi.u16(0); mi.u32(0); mi.u32(0); mi.u32(0)
        mi.str("C:\\src\\f.obj"); mi.str("C:\\src\\f.obj"); mi.zeroPad()
        var sc = W()
        sc.u32(0xeffe_0000 &+ 19_970_605)
        var opt = W()
        for i in 0..<11 { opt.u16(i == 5 ? 7 : 0xffff) }
        var dbi = W()
        dbi.i32(-1); dbi.u32(19_990_903); dbi.u32(1); dbi.u16(10); dbi.u16(0x8e00); dbi.u16(11); dbi.u16(0); dbi.u16(5); dbi.u16(0)
        dbi.i32(Int32(mi.count)); dbi.i32(Int32(sc.count)); dbi.i32(0); dbi.i32(0); dbi.i32(0); dbi.u32(0)
        dbi.i32(Int32(opt.count)); dbi.i32(0); dbi.u16(0); dbi.u16(0x8664); dbi.u32(0)
        dbi.raw(mi.b); dbi.raw(sc.b); dbi.raw(opt.b)

        let sh = sectionHeaders([(".text", 0x1000), (".rdata", 0x2000), (".data", 0x3000), (".tls", 0x4000)])
        return PDBTests.msf([[], info.b, tpi, dbi.b, ipi, syms, mod.b, sh, nil, names.b, globalHash, pubs.b])
    }

    @Test func hashFunctionMatchesCodeView() {
        // Values from an independent implementation of LLVM's hashStringV1.
        #expect(PDBSymbolHash.hashV1("main") == 0x6e64_c225)
        #expect(PDBSymbolHash.hashV1("g_counter") == 0x2a32_5db4)
        #expect(PDBSymbolHash.hashV1("?compute@@YAHPEAUpoint@@H@Z") == 0x212c_664e)
        #expect(PDBSymbolHash.hashV1("abc") == 0x2024_460a)
        #expect(PDBSymbolHash.hashV1("") == 0x2024_0400)
    }

    @Test func localsBlocksInlineSitesAndThunks() throws {
        let p = try PDBTests.parse(Self.pdb())
        let f = try #require(p.functions.first { $0.name == "f" })
        #expect(f.parameters.map(\.name) == ["a"], "the first variable is the procedure's one parameter")
        #expect(f.parameters.first?.location == .registerRelative(register: 334, name: "rbp", offset: 0x10))
        #expect(f.locals.map(\.name) == ["b"])
        #expect(f.locals.first?.location.description == "[rbp-0x4]")
        #expect(f.frameSize == 0x28 && f.localBase == "rbp" && f.parameterBase == "rbp")
        #expect(f.blocks.count == 1 && f.blocks[0].address == 0x1028 && f.blocks[0].size == 8 && f.blocks[0].depth == 1)
        #expect(f.blocks[0].locals.map(\.name) == ["c"] && f.blocks[0].locals[0].location == .framePointerRelative(offset: -8))
        let site = try #require(f.inlineSites.first)
        #expect(site.name == "sq" && site.typeIndex == 0x1001 && site.depth == 1)
        #expect(site.file == "c:\\src\\sq.h" && site.line == 3)
        #expect(site.ranges == [PDBAddressRange(address: 0x1023, size: 5)])
        #expect(site.parameters.map(\.name) == ["x"] && site.locals.map(\.name) == ["y"])
        guard case .ranges(let rs) = site.parameters[0].location else { Issue.record("x has no ranges"); return }
        #expect(rs.count == 1 && rs[0].start == 0x1023 && rs[0].length == 5 && rs[0].gaps == [PDBRangeGap(offset: 1, length: 1)])
        #expect(rs[0].location == .register(330, name: "rcx"))
        #expect(site.locals[0].location == .framePointerRelative(offset: -12))
        #expect(p.thunks.count == 1)
        let th = p.thunks[0]
        #expect(th.name == "thunk_adj" && th.address == 0x1040 && th.kind == .adjustor && th.adjustment == -8 && th.target == "Derived::get")
    }

    @Test func tlsConstantsAndUDTs() throws {
        let p = try PDBTests.parse(Self.pdb())
        #expect(p.globals.first { $0.name == "t_count" }.map { $0.isThreadLocal && $0.rva == 0x4004 && $0.module == nil } == true)
        #expect(p.globals.first { $0.name == "t_local" }.map { $0.isThreadLocal && $0.rva == 0x4008 && $0.module == 0 } == true)
        #expect(p.globals.first { $0.name == "g_v" }?.isThreadLocal == false)
        #expect(p.constants.map(\.name) == ["kAnswer", "kLocal"] && p.constants.map(\.value) == [42, 7])
        #expect(p.constants[1].module == 0)
        #expect(p.userTypes.map(\.name) == ["Derived", "DerivedT"] && p.userTypes.allSatisfy { $0.typeIndex == 0x1008 })
    }

    @Test func c13LineTables() throws {
        let p = try PDBTests.parse(Self.pdb())
        #expect(p.lines.files == ["c:\\src\\f.cpp"])
        let r = try #require(p.sourceLocation(for: 0x1020))
        #expect(r.file == "c:\\src\\f.cpp" && r.line == 10 && r.column == 5 && r.function?.name == "f")
        #expect(p.sourceLocation(for: 0x1029)?.line == 12)
        #expect(p.sourceLocation(for: 0x1035)?.line == 13)
        #expect(p.sourceLocation(for: 0x1040) == nil, "past the contribution")
        #expect(p.lines.addresses(file: "F.CPP", line: 13) == [0x1030])
    }

    @Test func hashTablesFindSymbolsByName() throws {
        let p = try PDBTests.parse(Self.pdb())
        #expect(p.globalHash?.count == 5 && p.publicHash?.count == 2 && p.publicAddressMap.count == 2)
        guard case .global(let g)? = p.symbols(named: "g_v").first else { Issue.record("g_v not found"); return }
        #expect(g.rva == 0x3010 && g.typeIndex == 0x74)
        guard case .global(let tls)? = p.symbols(named: "t_count").first else { Issue.record("t_count not found"); return }
        #expect(tls.isThreadLocal)
        guard case .constant(let c)? = p.symbols(named: "kAnswer").first else { Issue.record("kAnswer not found"); return }
        #expect(c.value == 42)
        guard case .userType(let u)? = p.symbols(named: "Derived").first else { Issue.record("Derived not found"); return }
        #expect(u.typeIndex == 0x1008)
        guard case .function(let f)? = p.symbols(named: "f").first else { Issue.record("f not found"); return }
        #expect(f.rva == 0x1020, "S_PROCREF resolves to the module's procedure")
        guard case .public(let pub)? = p.symbols(named: "?f@@YAHH@Z").first else { Issue.record("public not found"); return }
        #expect(pub.isFunction && pub.rva == 0x1020)
        #expect(p.symbols(named: "missing").isEmpty)
        #expect(p.publicSymbol(at: 0x3010)?.name == "?g_v@@3HA")
        #expect(p.publicSymbol(at: 0x1020)?.name == "?f@@YAHH@Z")
        #expect(p.publicSymbol(at: 0x1021) == nil)
    }

    @Test func toolsLookUpLinesAndNames() async throws {
        let d = try PDBTests.dir(exe: PDBTests.pePDB(age: 1), pdb: Self.pdb())
        defer { try? FileManager.default.removeItem(at: d) }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(d.appendingPathComponent("app.exe").path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let b: [String: JSONValue] = ["binary_id": .string(id)]
        let base = PDBTests.base
        let at = try await reg.call("pdb_line", arguments: b.merging(["address": .string((base + 0x1029).hex)]) { a, _ in a })
        #expect(at.structured["file"]?.stringValue == "c:\\src\\f.cpp" && at.structured["line"]?.intValue == 12)
        #expect(at.structured["function"]?.stringValue == "f")
        let byLine = try await reg.call("pdb_line", arguments: b.merging(["file": "f.cpp", "line": 13]) { a, _ in a })
        #expect(byLine.structured["addresses"]?.arrayValue?.compactMap(\.stringValue) == [(base + 0x1030).hex])
        let named = try await reg.call("pdb_symbols", arguments: b.merging(["name": "kAnswer"]) { a, _ in a })
        #expect(named.structured["symbols"]?.arrayValue?.first?["value"]?.intValue == 42)
        let locals = try await reg.call("pdb_symbols", arguments: b.merging(["kind": "function", "filter": "f", "details": true]) { a, _ in a })
        #expect("\(locals.structured)".contains("rbp-0x4"), "locals carry their locations")
        let consts = try await reg.call("pdb_symbols", arguments: b.merging(["kind": "constant"]) { a, _ in a })
        #expect(consts.structured["total"]?.intValue == 2)
        let lineAnnotation = try #require(reg.workspace.session(id))
        #expect(DebugInfoQueries.sourceLine(lineAnnotation, at: base + 0x1020)?.line == 10, "the inspector reads PDB lines for PE binaries")
    }

    @Test func virtualBasesMethodsAndNestedTypes() throws {
        let p = try PDBTests.parse(Self.pdb())
        let g = p.types
        let baseIndex = try #require(g.lookup(name: "Base"))
        let base = try #require(g[baseIndex])
        #expect(base.vfptrType == 0x0674 && base.members.map(\.name) == ["b"])
        let derivedIndex = try #require(g.lookup(name: "Derived"))
        let d = try #require(g[derivedIndex])
        #expect(d.virtualBases.count == 1)
        let vb = d.virtualBases[0]
        #expect(vb.type == 0x1003 && !vb.isIndirect && vb.vbptrOffset == 0 && vb.vbtableIndex == 1 && vb.access == .public)
        #expect(d.methods.map(\.name) == ["get", "over", "over"])
        #expect(d.methods[1].kind == .introducingVirtual && d.methods[1].vtableOffset == 0x10)
        #expect(d.methods[2].kind == .vanilla && d.methods[2].vtableOffset == nil)
        #expect(d.nestedTypes == [PDBNestedType(name: "BaseAlias", type: 0x1003)])
        #expect(d.members.map(\.name) == ["d"])
        let layout = g.layout(of: d.index)
        #expect(layout.contains("virtual  base Base;") && layout.contains("typedef  Base BaseAlias;"))
        #expect(layout.contains("method   virtual int over();"), Comment(rawValue: layout))
    }

    // MARK: Older formats

    static func pascal(_ w: inout W, _ s: String) { w.u8(UInt8(s.utf8.count)); w.raw(Array(s.utf8)) }

    /// A 64-byte DBI header (VC 6.0 and later) followed by its substreams.
    static func dbi(version: UInt32, machine: UInt16 = 0x014c, gsi: UInt16 = 0xffff, psgsi: UInt16 = 0xffff, symrec: UInt16 = 0xffff,
                    modules: [UInt8], contributions: [UInt8], sectionHeaders: UInt16) -> [UInt8] {
        var opt = W()
        for i in 0..<11 { opt.u16(i == 5 ? sectionHeaders : 0xffff) }
        var d = W()
        d.i32(-1); d.u32(version); d.u32(1); d.u16(gsi); d.u16(0); d.u16(psgsi); d.u16(0); d.u16(symrec); d.u16(0)
        d.i32(Int32(modules.count)); d.i32(Int32(contributions.count)); d.i32(0); d.i32(0); d.i32(0); d.u32(0)
        d.i32(Int32(opt.count)); d.i32(0); d.u16(0); d.u16(machine); d.u32(0)
        d.raw(modules); d.raw(contributions); d.raw(opt.b)
        return d.b
    }

    /// A DBI module record: 64 bytes (VC 7.0+) or 56 (VC 6.0, without the source and PDB name
    /// indices).
    static func module(_ name: String, object: String, stream: UInt16, symbolBytes: Int, c11: Int = 0, c13: Int = 0, size: Int = 64) -> [UInt8] {
        var m = W()
        m.u32(0)
        m.u16(1); m.u16(0); m.i32(0x10); m.i32(0x10); m.u32(0x6000_0020); m.u16(0); m.u16(0); m.u32(0); m.u32(0)
        m.u16(0); m.u16(stream); m.u32(UInt32(symbolBytes)); m.u32(UInt32(c11)); m.u32(UInt32(c13)); m.u16(1); m.u16(0); m.u32(0)
        if size == 64 { m.u32(0); m.u32(0) }
        m.str(name); m.str(object); m.zeroPad()
        return m.b
    }

    /// PDB 2.0 ("JG") small MSF: 1 KB pages, 16-bit page numbers. Page 0 header, 1 free page
    /// map, 2 directory, then the streams.
    static func smallMSF(_ streams: [[UInt8]]) -> [UInt8] {
        let ps = 1024
        var pages: [[UInt16]] = [], next = 3
        for s in streams {
            let n = (s.count + ps - 1) / ps
            pages.append((0..<n).map { UInt16(next + $0) })
            next += n
        }
        var dir = W(); dir.u16(UInt16(streams.count)); dir.u16(0)
        for s in streams { dir.u32(UInt32(s.count)); dir.u32(0) }
        for p in pages { for x in p { dir.u16(x) } }
        var f = W()
        f.raw(Array("Microsoft C/C++ program database 2.00\r\n".utf8)); f.raw([0x1a, 0x4a, 0x47, 0, 0])
        f.u32(UInt32(ps)); f.u16(1); f.u16(UInt16(next)); f.u32(UInt32(dir.count)); f.u32(0); f.u16(2)
        func pad(_ to: Int) { f.raw([UInt8](repeating: 0, count: max(0, to - f.count))) }
        pad(2 * ps); f.raw(dir.b)
        for (k, s) in streams.enumerated() {
            for (i, p) in pages[k].enumerated() { pad(Int(p) * ps); f.raw(Array(s[(i * ps)..<min(s.count, (i + 1) * ps)])) }
        }
        pad(next * ps)
        return f.b
    }

    /// PDB 2.0 TPI with `_16t` leaves: `struct Pt { int x; Pt *p; }`.
    static func jgPDB() -> [UInt8] {
        var info = W(); info.u32(19_941_610); info.u32(0x1234_5678); info.u32(1)
        let records = [
            leaf(0x0204) { w in // 0x1000 LF_FIELDLIST_16t
                w.u16(0x0406); w.u16(0x74); w.u16(3); w.u16(0); pascal(&w, "x"); w.lfPad()
                w.u16(0x0406); w.u16(0x1001); w.u16(3); w.u16(4); pascal(&w, "p"); w.lfPad()
            },
            leaf(0x0002) { w in w.u16(0x0a); w.u16(0x1002) },                   // 0x1001 near32 Pt *
            leaf(0x0005) { w in                                                 // 0x1002 struct Pt
                w.u16(2); w.u16(0x1000); w.u16(0); w.u16(0); w.u16(0); w.u16(8); pascal(&w, "Pt")
            },
        ]
        let body = records.flatMap { $0 }
        var tpi = W(); tpi.u32(920_924); tpi.u16(0x1000); tpi.u16(0x1003); tpi.u32(UInt32(body.count)); tpi.u16(0xffff); tpi.u16(0)
        tpi.raw(body)
        var d = W(); d.u16(0xffff); d.u16(0xffff); d.u16(4); d.u16(0); d.u32(0); d.u32(0); d.u32(0); d.u32(0)
        return smallMSF([[], info.b, tpi.b, d.b])
    }

    @Test func pdb20SixteenBitTypes() throws {
        let p = try PDBTests.parse(Self.jgPDB())
        #expect(p.msf.isPDB20)
        #expect(!p.diagnostics.contains { $0.contains("TPI") }, Comment(rawValue: p.diagnostics.joined(separator: "; ")))
        let g = p.types
        #expect(g.count == 3)
        let index = try #require(g.lookup(name: "Pt"))
        let pt = try #require(g[index])
        #expect(pt.kind == .structure && pt.size == 8)
        #expect(pt.members.map(\.name) == ["x", "p"] && pt.members.map(\.offset) == [0, 4] && pt.members.map(\.type) == [0x74, 0x1001])
        let ptr = try #require(g[0x1001])
        #expect(ptr.kind == .pointer && ptr.target == 0x1002 && ptr.size == 4)
    }

    /// VC 6.0: DBI version 19970606 with 56-byte module records, SC40 contributions without a
    /// version word, `_ST` type and symbol records, and C11 line tables.
    static func vc6PDB() -> [UInt8] {
        var info = W()
        info.u32(20000404); info.u32(1); info.u32(1); info.raw(PDBTests.guid)
        info.u32(0); info.u32(0); info.u32(1); info.u32(0); info.u32(0)
        let tpi = PDBTests.typeStream([
            leaf(0x1203) { w in // 0x1000 fields, LF_MEMBER_ST
                w.u16(0x1405); w.u16(3); w.u32(0x74); w.u16(0); pascal(&w, "a"); w.lfPad()
                w.u16(0x1405); w.u16(3); w.u32(0x74); w.u16(4); pascal(&w, "b"); w.lfPad()
            },
            leaf(0x1005) { w in w.u16(2); w.u16(0); w.u32(0x1000); w.u32(0); w.u32(0); w.u16(8); pascal(&w, "S6") }, // 0x1001
        ])
        var mod = W()
        mod.u32(1)
        mod.raw(rec(0x100b) { w in // S_GPROC32_ST
            w.u32(0); w.u32(0); w.u32(0); w.u32(0x10); w.u32(0); w.u32(0xf); w.u32(0); w.u32(0x10); w.u16(1); w.u8(0); pascal(&w, "old")
        })
        mod.raw(rec(0x0006) { _ in })
        mod.raw(rec(0x1003) { w in w.u32(0x1001); pascal(&w, "S6") }) // S_UDT_ST
        let symBytes = mod.count
        // C11: module header, one file block, one segment block (offsets relative to its start).
        var c11 = W()
        c11.u16(1); c11.u16(1); c11.u32(20); c11.u32(0x10); c11.u32(0x1f); c11.u16(1); c11.zeroPad()
        c11.u16(1); c11.u16(0); c11.u32(40); c11.u32(0x10); c11.u32(0x1f); pascal(&c11, "x.c"); c11.zeroPad()
        c11.u16(1); c11.u16(2); c11.u32(0x10); c11.u32(0x16); c11.u16(7); c11.u16(9); c11.zeroPad()
        mod.raw(c11.b)
        var sc = W()
        sc.u16(1); sc.u16(0); sc.i32(0x10); sc.i32(0x10); sc.u32(0x6000_0020); sc.u16(0); sc.u16(0)
        let d = dbi(version: 19_970_606, modules: module("old.obj", object: "old.obj", stream: 5, symbolBytes: symBytes, c11: c11.count, size: 56),
                    contributions: sc.b, sectionHeaders: 4)
        return PDBTests.msf([[], info.b, tpi, d, sectionHeaders([(".text", 0x1000)]), mod.b])
    }

    @Test func vc6ModuleLayoutAndC11Lines() throws {
        let p = try PDBTests.parse(Self.vc6PDB())
        #expect(p.modules.map(\.name) == ["old.obj"] && p.modules.first?.c11LineBytes == 56)
        #expect(p.contributions.count == 1 && p.contributions.first?.module == 0 && p.contributions.first?.size == 0x10)
        let f = try #require(p.functions.first)
        #expect(f.name == "old" && f.rva == 0x1010 && f.size == 0x10 && f.module == 0)
        #expect(p.userTypes.map(\.name) == ["S6"])
        let r = try #require(p.sourceLocation(for: 0x1012))
        #expect(r.file == "x.c" && r.line == 7 && r.function?.name == "old")
        #expect(p.sourceLocation(for: 0x1018)?.line == 9)
        let index = try #require(p.types.lookup(name: "S6"))
        #expect(p.types[index]?.members.map(\.name) == ["a", "b"] && p.types[index]?.size == 8)
    }

    // MARK: /DEBUG:FASTLINK

    /// A COFF object with one `.debug$T` section holding `body` after the CodeView signature.
    static func coffObject(debugT body: [UInt8]) -> [UInt8] {
        var w = W()
        w.u16(0x8664); w.u16(1); w.u32(0); w.u32(0); w.u32(0); w.u16(0); w.u16(0)
        var h = [UInt8](repeating: 0, count: 40)
        h.replaceSubrange(0..<8, with: Array(".debug$T".utf8))
        let size = UInt32(4 + body.count), ptr = UInt32(60)
        for i in 0..<4 { h[16 + i] = UInt8(truncatingIfNeeded: size >> (8 * UInt32(i))); h[20 + i] = UInt8(truncatingIfNeeded: ptr >> (8 * UInt32(i))) }
        w.raw(h)
        w.u32(4); w.raw(body)
        return w.b
    }

    static let typeServerGUID: [UInt8] = (0..<16).map { UInt8(0xa0 + $0) }

    /// A FASTLINK PDB in a new directory with `a.obj` (/Z7 types), `b.obj` (LF_TYPESERVER2 naming
    /// `ts.pdb`) and `ts.pdb`; module 2 (`c.obj`) has no object file. Returns the PDB path.
    static func fastLinkDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-fastlink-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // a.obj: () , int (), LF_FUNC_ID fa.
        let a = [leaf(0x1201) { $0.u32(0) }, leaf(0x1008) { $0.u32(0x74); $0.u8(0); $0.u8(0); $0.u16(0); $0.u32(0x1000) },
                 leaf(0x1601) { $0.u32(0); $0.u32(0x1001); $0.str("fa") }].flatMap { $0 }
        try Data(coffObject(debugT: a)).write(to: dir.appendingPathComponent("a.obj"))
        let ts = leaf(0x1515) { w in w.raw(typeServerGUID); w.u32(1); w.str("C:\\build\\ts.pdb") }
        try Data(coffObject(debugT: ts)).write(to: dir.appendingPathComponent("b.obj"))
        var tsInfo = W(); tsInfo.u32(20000404); tsInfo.u32(1); tsInfo.u32(1); tsInfo.raw(typeServerGUID)
        tsInfo.u32(0); tsInfo.u32(0); tsInfo.u32(1); tsInfo.u32(0); tsInfo.u32(0)
        let tsTPI = PDBTests.typeStream([leaf(0x1201) { $0.u32(0) }, leaf(0x1008) { $0.u32(0x03); $0.u8(0); $0.u8(0); $0.u16(0); $0.u32(0x1000) }])
        let tsIPI = PDBTests.typeStream([leaf(0x1601) { $0.u32(0); $0.u32(0x1001); $0.str("fb") }])
        try Data(PDBTests.msf([[], tsInfo.b, tsTPI, [], tsIPI])).write(to: dir.appendingPathComponent("ts.pdb"))

        var info = W()
        info.u32(20000404); info.u32(1); info.u32(1); info.raw(PDBTests.guid)
        info.u32(0); info.u32(0); info.u32(1); info.u32(0); info.u32(0)
        info.u32(20140508); info.u32(0x494e_494d) // VC140, MINI
        func procStream(_ name: String, id: UInt32) -> [UInt8] {
            var m = W(); m.u32(4)
            m.raw(rec(0x1147) { w in // S_GPROC32_ID
                w.u32(0); w.u32(0); w.u32(0); w.u32(0x10); w.u32(0); w.u32(0xf); w.u32(id); w.u32(0x10); w.u16(1); w.u8(0); w.str(name)
            })
            m.raw(rec(0x114f) { _ in })
            return m.b
        }
        let ma = procStream("fa", id: 0x1002), mb = procStream("fb", id: 0x1000), mc = procStream("fc", id: 0x1000)
        let mods = module("C:\\src\\a.obj", object: "C:\\src\\a.obj", stream: 6, symbolBytes: ma.count)
            + module("C:\\src\\b.obj", object: "C:\\src\\b.obj", stream: 7, symbolBytes: mb.count)
            + module("C:\\src\\c.obj", object: "C:\\src\\c.obj", stream: 8, symbolBytes: mc.count)
        var sc = W(); sc.u32(0xeffe_0000 &+ 19_970_605)
        let d = dbi(version: 19_990_903, machine: 0x8664, modules: mods, contributions: sc.b, sectionHeaders: 5)
        let empty = PDBTests.typeStream([])
        let pdb = PDBTests.msf([[], info.b, empty, d, empty, sectionHeaders([(".text", 0x1000)]), ma, mb, mc])
        let url = dir.appendingPathComponent("app.pdb")
        try Data(pdb).write(to: url)
        return url
    }

    @Test func fastLinkModuleTypesComeFromObjectsAndTypeServers() throws {
        let url = try Self.fastLinkDirectory()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let p = try PDBDebugInfo(file: try MappedFile(url: url), imageBase: 0)
        #expect(p.isFastLink)
        let fa = try #require(p.functions.first { $0.name == "fa" })
        #expect(fa.typeIndex == 0 && fa.functionID == 0x1002, "the PDB has no IPI record for the id")
        let ta = try #require(p.moduleTypes(0))
        #expect(ta.source.hasSuffix("a.obj") && ta.types.count == 3)
        #expect(ta.functionType(fa) == 0x1001 && ta.types[0x1001]?.kind == .procedure && ta.types[0x1001]?.target == 0x74)
        let fb = try #require(p.functions.first { $0.name == "fb" })
        let tb = try #require(p.moduleTypes(1))
        #expect(tb.source.hasSuffix("ts.pdb"))
        #expect(tb.functionType(fb) == 0x1001 && tb.types[0x1001]?.target == 0x03)
        #expect(p.moduleTypes(2) == nil)
        #expect(p.externalTypeDiagnostics.contains { $0.contains("c.obj") && $0.contains("object file not found") },
                Comment(rawValue: p.externalTypeDiagnostics.joined(separator: "; ")))
    }

    @Test func typeServerWithAnotherGUIDIsRejected() throws {
        let url = try Self.fastLinkDirectory()
        let dir = url.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: dir) }
        let ts = Self.leaf(0x1515) { w in w.raw([UInt8](repeating: 0x55, count: 16)); w.u32(1); w.str("ts.pdb") }
        try Data(Self.coffObject(debugT: ts)).write(to: dir.appendingPathComponent("b.obj"))
        let p = try PDBDebugInfo(file: try MappedFile(url: url), imageBase: 0)
        #expect(p.moduleTypes(1) == nil)
        #expect(p.externalTypeDiagnostics.contains { $0.contains("has GUID") }, Comment(rawValue: p.externalTypeDiagnostics.joined(separator: "; ")))
    }
}
