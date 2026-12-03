import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeePDB
@testable import SeeTools

// Fixtures for base detection, ELF (APS2, TLS, versions, COMDAT), PE/COFF ARMNT, MZ, NE,
// OMF-51 and PDB 2.0 / big MSF, all built byte by byte.

// MARK: - Byte helpers

struct Bytes {
    var b: [UInt8] = []
    var count: Int { b.count }
    mutating func u8(_ v: UInt8) { b.append(v) }
    mutating func u16(_ v: UInt16, be: Bool = false) { le(UInt64(v), 2, be) }
    mutating func u32(_ v: UInt32, be: Bool = false) { le(UInt64(v), 4, be) }
    mutating func u64(_ v: UInt64) { le(v, 8, false) }
    mutating func le(_ v: UInt64, _ n: Int, _ be: Bool) {
        for i in 0..<n { b.append(UInt8(truncatingIfNeeded: v >> (8 * UInt64(be ? n - 1 - i : i)))) }
    }
    mutating func bytes(_ x: [UInt8]) { b += x }
    mutating func str(_ s: String) { b += Array(s.utf8) }
    mutating func pad(to n: Int, _ fill: UInt8 = 0) { if b.count < n { b += [UInt8](repeating: fill, count: n - b.count) } }
    mutating func align(_ a: Int) { pad(to: (b.count + a - 1) / a * a) }
    mutating func put16(_ v: UInt16, at o: Int) { b[o] = UInt8(v & 0xff); b[o + 1] = UInt8(v >> 8) }
    mutating func put32(_ v: UInt32, at o: Int) { for i in 0..<4 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
}

enum GapFx {
    static func write(_ name: String, _ bytes: [UInt8]) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-loader-gaps-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try Data(bytes).write(to: url)
        return url
    }

    static func sleb(_ v: Int64) -> [UInt8] {
        var out: [UInt8] = []
        var x = v
        while true {
            let byte = UInt8(x & 0x7f)
            x >>= 7
            if (x == 0 && byte & 0x40 == 0) || (x == -1 && byte & 0x40 != 0) { out.append(byte); return out }
            out.append(byte | 0x80)
        }
    }
}

// MARK: - Minimal ELF writer

/// Places section `i` at file offset 0x400 × (i + 1) (address `base` + offset for allocated
/// sections), so tests know every address before writing contents.
struct MiniELF {
    struct Sec {
        var name: String
        var type: UInt32
        var flags: UInt64 = 0
        var link: Int = 0
        var info: UInt32 = 0
        var entsize: UInt64 = 0
        var align: UInt64 = 8
        var data: [UInt8] = []
        var size: UInt64? = nil // NOBITS size
    }
    var type: UInt16 = 2
    var machine: UInt16 = 62
    var base: UInt64 = 0x400000
    var entry: UInt64 = 0
    var sections: [Sec] = []   // index 0 (null) is implicit; sections[k] is section k + 1
    static let slot = 0x400

    func offset(_ k: Int) -> Int { Self.slot * k }        // k: 1-based section index
    func addr(_ k: Int) -> UInt64 { type == 1 ? 0 : base + UInt64(offset(k)) }
    func index(_ name: String) -> Int { sections.firstIndex { $0.name == name }! + 1 }
    func addr(_ name: String) -> UInt64 { addr(index(name)) }

    func build() -> [UInt8] {
        var out = Bytes()
        var shstr = Bytes(); shstr.u8(0)
        var nameOff: [Int] = []
        for s in sections { nameOff.append(shstr.count); shstr.str(s.name); shstr.u8(0) }
        let shstrOff = shstr.count; shstr.str(".shstrtab"); shstr.u8(0)
        let n = sections.count
        let dataEnd = Self.slot * (n + 1)
        let shstrFile = dataEnd
        let shoff = (shstrFile + shstr.count + 7) / 8 * 8
        let hasDynamic = sections.contains { $0.type == 6 }
        let phnum = type == 1 ? 0 : (hasDynamic ? 2 : 1)
        // ELF header
        out.bytes([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]); out.pad(to: 16)
        out.u16(type); out.u16(machine); out.u32(1); out.u64(entry)
        out.u64(phnum > 0 ? 64 : 0); out.u64(UInt64(shoff)); out.u32(0)
        out.u16(64); out.u16(56); out.u16(UInt16(phnum)); out.u16(64); out.u16(UInt16(n + 2)); out.u16(UInt16(n + 1))
        if phnum > 0 {
            out.u32(1); out.u32(7); out.u64(0); out.u64(base); out.u64(base); out.u64(UInt64(dataEnd)); out.u64(UInt64(dataEnd) + 0x1000); out.u64(0x1000)
            if hasDynamic, let k = sections.firstIndex(where: { $0.type == 6 }) {
                let d = sections[k]
                out.u32(2); out.u32(6); out.u64(UInt64(offset(k + 1))); out.u64(addr(k + 1)); out.u64(addr(k + 1))
                out.u64(UInt64(d.data.count)); out.u64(UInt64(d.data.count)); out.u64(8)
            }
        }
        for (k, s) in sections.enumerated() {
            out.pad(to: offset(k + 1))
            precondition(s.data.count <= Self.slot)
            out.bytes(s.data)
        }
        out.pad(to: shstrFile); out.bytes(shstr.b); out.pad(to: shoff)
        out.bytes([UInt8](repeating: 0, count: 64))
        for (k, s) in sections.enumerated() {
            out.u32(UInt32(nameOff[k])); out.u32(s.type); out.u64(s.flags); out.u64(s.flags & 2 != 0 ? addr(k + 1) : 0)
            out.u64(UInt64(offset(k + 1))); out.u64(s.size ?? UInt64(s.data.count)); out.u32(UInt32(s.link)); out.u32(s.info)
            out.u64(s.align); out.u64(s.entsize)
        }
        out.u32(UInt32(shstrOff)); out.u32(3); out.u64(0); out.u64(0); out.u64(UInt64(shstrFile)); out.u64(UInt64(shstr.count))
        out.u32(0); out.u32(0); out.u64(1); out.u64(0)
        return out.b
    }
}

struct StrTab {
    var b = Bytes()
    var offsets: [String: UInt32] = [:]
    init() { b.u8(0) }
    mutating func add(_ s: String) -> UInt32 {
        if let o = offsets[s] { return o }
        let o = UInt32(b.count); b.str(s); b.u8(0); offsets[s] = o; return o
    }
}

func sym64(_ name: UInt32, info: UInt8, shndx: UInt16, value: UInt64, size: UInt64 = 0) -> [UInt8] {
    var b = Bytes(); b.u32(name); b.u8(info); b.u8(0); b.u16(shndx); b.u64(value); b.u64(size); return b.b
}

// MARK: - Tests

@Suite(.serialized) struct LoaderGapTests {

    // MARK: Base detection

    /// Thumb firmware linked at 0x08000000: a Cortex-M vector table, Thumb functions, strings and
    /// a literal pool of string pointers.
    static func cortexMFirmware(base: UInt64 = 0x0800_0000) -> [UInt8] {
        var b = Bytes()
        b.u32(0x2000_5000)                            // initial SP
        b.u32(UInt32(base + 0x101))                   // reset (Thumb)
        for i in 2..<16 { b.u32(i == 7 || i == 8 || i == 9 || i == 10 || i == 13 ? 0 : UInt32(base + 0x121)) }
        b.pad(to: 0x100)
        // Functions: push {r4, lr}; ...; pop {r4, pc}
        for k in 0..<4 { b.pad(to: 0x100 + k * 0x20); b.bytes([0x10, 0xb5, 0x00, 0xbf, 0x10, 0xbd]) }
        b.pad(to: 0x200)
        var strings: [Int] = []
        for s in ["Hello, firmware", "Error: bad state", "Booting kernel", "Assertion failed", "UART ready", "Version 1.2.3"] {
            strings.append(b.count); b.str(s); b.u8(0)
        }
        b.align(4)
        for s in strings { b.u32(UInt32(base) + UInt32(s)) }         // literal pool
        for k in 0..<4 { b.u32(UInt32(base) + UInt32(0x100 + k * 0x20) | 1) } // function table
        b.pad(to: 0x400, 0xff)
        return b.b
    }

    @Test func detectsCortexMBase() throws {
        let fw = Self.cortexMFirmware()
        let r = fw.withUnsafeBytes { BaseDetector.detect($0, architecture: CPUArchitecture(rawValue: "thumb")!) }
        let best = try #require(r.candidates.first)
        #expect(best.base == 0x0800_0000, "\(r.candidates)")
        #expect(best.vectorTable)
        #expect(best.stringHits == 6)
        #expect(best.functionHits >= 4)
        #expect(r.confidence ?? 0 > 1)
    }

    @Test func detectsMIPSBaseWithoutVectorTable() throws {
        // Big-endian MIPS blob at 0x80010000: addiu sp,sp,-32 prologues, strings, pointer table.
        let base: UInt32 = 0x8001_0000
        var b = Bytes()
        for k in 0..<4 { b.pad(to: k * 0x40); b.u32(0x27bd_ffe0, be: true); b.u32(0x03e0_0008, be: true); b.u32(0x27bd_0020, be: true) }
        b.pad(to: 0x200)
        var strs: [Int] = []
        for s in ["mips firmware", "panic: %s", "init done", "network up", "flash erase"] { strs.append(b.count); b.str(s); b.u8(0) }
        b.align(4)
        for s in strs { b.u32(base + UInt32(s), be: true) }
        for k in 0..<4 { b.u32(base + UInt32(k * 0x40), be: true) }
        b.pad(to: 0x800)
        let url = try GapFx.write("fw-mips.bin", b.b)
        let r = try BaseDetector.detect(url: url, architecture: CPUArchitecture(rawValue: "mips")!)
        #expect(r.candidates.first?.base == UInt64(base), "\(r.candidates.prefix(3))")
        #expect(r.candidates.first?.functionHits == 4)
        #expect(r.candidates.first?.vectorTable == false)
    }

    @Test func detectBaseToolAndOpen() async throws {
        let url = try GapFx.write("fw-cm.bin", Self.cortexMFirmware(base: 0x1000_0000))
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out = try await reg.call("detect_base", arguments: ["path": .string(url.path), "arch": .string("thumb")])
        let first = try #require(out.structured["candidates"]?.arrayValue?.first)
        #expect(first["base"]?.stringValue == "0x10000000")
        #expect(first["vector_table"]?.boolValue == true)
        await #expect(throws: SeeError.self) { _ = try await reg.call("detect_base", arguments: ["path": .string(url.path)]) }
        // The detected base loads the blob where its pointers make sense.
        let img = try Loader.load(url: url, options: LoadOptions(architecture: CPUArchitecture(rawValue: "thumb")!, rawBase: 0x1000_0000))
        #expect(img.cString(at: 0x1000_0200) == "Hello, firmware")
    }

    // MARK: ELF dynamic: versions, APS2, TLS

    struct DynFixture { var bytes: [UInt8]; var got: UInt64; var text: UInt64; var oldText: UInt64 }

    static func elfDynamic() -> DynFixture {
        var e = MiniELF()
        let names = [".text", ".dynstr", ".dynsym", ".gnu.version", ".gnu.version_r", ".gnu.version_d", ".got", ".rela.android", ".dynamic"]
        for n in names { e.sections.append(MiniELF.Sec(name: n, type: 1)) }
        let text = e.addr(".text"), got = e.addr(".got")
        var str = StrTab()
        let libc = str.add("libc.so.6"), memcpyN = str.add("memcpy"), errnoN = str.add("errno"), g214 = str.add("GLIBC_2.14")
        let g225 = str.add("GLIBC_2.2.5"), myf = str.add("myfunc"), v1 = str.add("VERS_1"), v2 = str.add("VERS_2"), soname = str.add("libtest.so")
        let iText = UInt16(e.index(".text"))
        var dynsym = Bytes()
        dynsym.bytes(sym64(0, info: 0, shndx: 0, value: 0))
        dynsym.bytes(sym64(memcpyN, info: 0x12, shndx: 0, value: 0))          // memcpy@GLIBC_2.14 (undefined)
        dynsym.bytes(sym64(errnoN, info: 0x16, shndx: 0, value: 0))           // errno (TLS, undefined)
        dynsym.bytes(sym64(myf, info: 0x12, shndx: iText, value: text, size: 4))       // myfunc (default VERS_2)
        dynsym.bytes(sym64(myf, info: 0x12, shndx: iText, value: text + 0x10, size: 4)) // myfunc@VERS_1 (hidden)
        var versym = Bytes()
        for v: UInt16 in [0, 2, 3, 4, 0x8005] { versym.u16(v) }
        var verneed = Bytes()
        verneed.u16(1); verneed.u16(2); verneed.u32(libc); verneed.u32(16); verneed.u32(0)
        verneed.u32(0x0d696914); verneed.u16(0); verneed.u16(2); verneed.u32(g214); verneed.u32(16)
        verneed.u32(0x09691a75); verneed.u16(0); verneed.u16(3); verneed.u32(g225); verneed.u32(0)
        var verdef = Bytes()
        for (k, (flags, ndx, name)) in [(UInt16(1), UInt16(1), soname), (0, 4, v2), (0, 5, v1)].enumerated() {
            verdef.u16(1); verdef.u16(flags); verdef.u16(ndx); verdef.u16(1); verdef.u32(0); verdef.u32(20); verdef.u32(k == 2 ? 0 : 28)
            verdef.u32(name); verdef.u32(0)
        }
        // APS2: group 1 (3 relocs, grouped by offset delta 8, with addends): GLOB_DAT memcpy,
        // TPOFF64 errno, DTPMOD64 (module); group 2 (1 reloc, grouped by info and addend): RELATIVE.
        var aps = Bytes(); aps.str("APS2")
        aps.bytes(GapFx.sleb(4)); aps.bytes(GapFx.sleb(Int64(got) - 8))
        aps.bytes(GapFx.sleb(3)); aps.bytes(GapFx.sleb(2 | 8)); aps.bytes(GapFx.sleb(8))
        for (sym, type) in [(UInt64(1), UInt64(6)), (2, 18), (0, 16)] { aps.bytes(GapFx.sleb(Int64(sym << 32 | type))); aps.bytes(GapFx.sleb(0)) }
        aps.bytes(GapFx.sleb(1)); aps.bytes(GapFx.sleb(1 | 4 | 8)); aps.bytes(GapFx.sleb(8)); aps.bytes(GapFx.sleb(Int64(text + 0x10)))
        aps.bytes(GapFx.sleb(8))
        var dyn = Bytes()
        func d(_ t: Int64, _ v: UInt64) { dyn.u64(UInt64(bitPattern: t)); dyn.u64(v) }
        d(1, UInt64(libc)); d(5, e.addr(".dynstr")); d(10, UInt64(str.b.count)); d(6, e.addr(".dynsym")); d(11, 24)
        d(0x6fff_fff0, e.addr(".gnu.version")); d(0x6fff_fffe, e.addr(".gnu.version_r")); d(0x6fff_ffff, 1)
        d(0x6fff_fffc, e.addr(".gnu.version_d")); d(0x6fff_fffd, 3)
        d(0x6000_0011, e.addr(".rela.android")); d(0x6000_0012, UInt64(aps.count)); d(0, 0)
        func set(_ n: String, _ s: MiniELF.Sec) { e.sections[e.index(n) - 1] = s }
        set(".text", .init(name: ".text", type: 1, flags: 6, align: 16, data: [0xc3] + [UInt8](repeating: 0x90, count: 15) + [0xc3]))
        set(".dynstr", .init(name: ".dynstr", type: 3, flags: 2, align: 1, data: str.b.b))
        set(".dynsym", .init(name: ".dynsym", type: 11, flags: 2, link: e.index(".dynstr"), info: 1, entsize: 24, data: dynsym.b))
        set(".gnu.version", .init(name: ".gnu.version", type: 0x6fff_ffff, flags: 2, link: e.index(".dynsym"), entsize: 2, align: 2, data: versym.b))
        set(".gnu.version_r", .init(name: ".gnu.version_r", type: 0x6fff_fffe, flags: 2, link: e.index(".dynstr"), info: 1, data: verneed.b))
        set(".gnu.version_d", .init(name: ".gnu.version_d", type: 0x6fff_fffd, flags: 2, link: e.index(".dynstr"), info: 3, data: verdef.b))
        set(".got", .init(name: ".got", type: 1, flags: 3, data: [UInt8](repeating: 0, count: 32)))
        set(".rela.android", .init(name: ".rela.android", type: 0x6000_0002, flags: 2, link: e.index(".dynsym"), align: 1, data: aps.b))
        set(".dynamic", .init(name: ".dynamic", type: 6, flags: 3, link: e.index(".dynstr"), entsize: 16, data: dyn.b))
        e.entry = text
        return DynFixture(bytes: e.build(), got: got, text: text, oldText: text + 0x10)
    }

    @Test func elfVersionsPackedAndTLSRelocations() throws {
        let fx = Self.elfDynamic()
        let img = try Loader.load(url: try GapFx.write("dyn.elf", fx.bytes))
        #expect(img.format == .elf)
        // Versioned names.
        let memcpy = try #require(img.importNames.firstIndex(of: "memcpy@GLIBC_2.14"), "\(img.importNames)")
        #expect(img.symbols.contains { $0.name == "myfunc" && $0.address == fx.text })
        #expect(img.symbols.contains { $0.name == "myfunc@VERS_1" && $0.address == fx.oldText })
        // APS2 relocations.
        #expect(img.fixups[fx.got] == .bind(importIndex: memcpy, addend: 0))
        #expect(img.fixups[fx.got + 24] == .rebase(target: fx.oldText))
        #expect(img.imports.contains { $0.name == "memcpy@GLIBC_2.14" && $0.address == fx.got && $0.library == "libc.so.6" })
        // TLS slots are named, not rebased.
        #expect(img.symbols.contains { $0.name == "errno@GLIBC_2.2.5@tpoff" && $0.address == fx.got + 8 }, "\(img.symbols.map(\.name))")
        #expect(img.symbols.contains { $0.name == "__tls_module" && $0.address == fx.got + 16 })
        #expect(img.fixups[fx.got + 8] == nil && img.fixups[fx.got + 16] == nil)
        // Names are matched without versions where known APIs are looked up.
        #expect(ELFSymbolVersion.baseName("memcpy@GLIBC_2.14") == "memcpy")
        #expect(ELFSymbolVersion.baseName("foo@@VERS_2") == "foo")
        #expect(ELFSymbolVersion.baseName("_f@12") == "_f@12")
        #expect(Analyzer.isNoReturn(importName: "exit@GLIBC_2.2.5"))
    }

    @Test func androidPackedRelocationDecoder() throws {
        // count 3, start 0x1000; one group by info (RELATIVE = 8): per reloc an offset delta, then an addend delta.
        var s = Bytes(); s.str("APS2")
        for v: Int64 in [3, 0x1000, 3, 1 | 8, 8, 0x10, 0x8, 8, 0x10, 0x10, -0x8] { s.bytes(GapFx.sleb(v)) }
        var e = MiniELF(); e.sections = [.init(name: ".x", type: 1, data: s.b)]
        let bytes = e.build()
        let out = try bytes.withUnsafeBytes { buf in
            let f = try ELFFile(buf)
            return ELFParser.unpackAndroidRelocations(f, offset: e.offset(1), size: s.count, rela: true)
        }
        #expect(out.map { $0.0 } == [0x1010, 0x1018, 0x1028])
        #expect(out.map { $0.1 } == [8, 8, 8])
        #expect(out.map { $0.2 } == [0x8, 0x18, 0x10])
    }

    // MARK: ELF ET_REL: COMDAT groups and TLS

    @Test func elfObjectComdatAndTLS() throws {
        var e = MiniELF(); e.type = 1; e.base = 0
        let order = [".group", ".text.inl", ".group", ".text.inl", ".text", ".rela.text", ".tdata", ".tbss", ".symtab", ".strtab"]
        for n in order { e.sections.append(.init(name: n, type: 1)) }
        // Indices (1-based): 1 group A, 2 inl A, 3 group B, 4 inl B, 5 .text, 6 .rela.text, 7 .tdata, 8 .tbss, 9 .symtab, 10 .strtab
        var str = StrTab()
        let inlN = str.add("inl"), mainN = str.add("main"), tvarN = str.add("tvar")
        var syms = Bytes()
        syms.bytes(sym64(0, info: 0, shndx: 0, value: 0))
        syms.bytes(sym64(inlN, info: 0x22, shndx: 2, value: 0, size: 6))   // 1: inl (weak) in group A
        syms.bytes(sym64(inlN, info: 0x22, shndx: 4, value: 0, size: 6))   // 2: inl (weak) in group B (discarded)
        syms.bytes(sym64(mainN, info: 0x12, shndx: 5, value: 0, size: 32)) // 3: main
        syms.bytes(sym64(tvarN, info: 0x16, shndx: 8, value: 4, size: 4))  // 4: tvar (TLS, .tbss + 4)
        // .text: call inl (PLT32 against the discarded copy); mov rax, imm32 (TPOFF32 tvar);
        // mov rax, [rip+0] (GOTTPOFF tvar, relaxed).
        let text: [UInt8] = [0xe8, 0, 0, 0, 0, 0x48, 0xc7, 0xc0, 0, 0, 0, 0, 0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xc3]
        var rela = Bytes()
        func r(_ off: UInt64, _ sym: UInt64, _ type: UInt64, _ addend: Int64) { rela.u64(off); rela.u64(sym << 32 | type); rela.u64(UInt64(bitPattern: addend)) }
        r(1, 2, 4, -4); r(8, 4, 23, 0); r(15, 4, 22, -4)
        func grp(_ member: UInt32) -> [UInt8] { var g = Bytes(); g.u32(1); g.u32(member); return g.b }
        e.sections[0] = .init(name: ".group", type: 17, link: 9, info: 1, entsize: 4, align: 4, data: grp(2))
        e.sections[1] = .init(name: ".text.inl", type: 1, flags: 0x206, align: 16, data: [0xb8, 1, 0, 0, 0, 0xc3])
        e.sections[2] = .init(name: ".group", type: 17, link: 9, info: 2, entsize: 4, align: 4, data: grp(4))
        e.sections[3] = .init(name: ".text.inl", type: 1, flags: 0x206, align: 16, data: [0xb8, 2, 0, 0, 0, 0xc3])
        e.sections[4] = .init(name: ".text", type: 1, flags: 6, align: 16, data: text)
        e.sections[5] = .init(name: ".rela.text", type: 4, flags: 0x40, link: 9, info: 5, entsize: 24, data: rela.b)
        e.sections[6] = .init(name: ".tdata", type: 1, flags: 0x403, align: 8, data: [1, 2, 3, 4, 5, 6, 7, 8])
        e.sections[7] = .init(name: ".tbss", type: 8, flags: 0x403, align: 8, data: [], size: 8)
        e.sections[8] = .init(name: ".symtab", type: 2, link: 10, info: 1, entsize: 24, data: syms.b)
        e.sections[9] = .init(name: ".strtab", type: 3, align: 1, data: str.b.b)
        let img = try Loader.load(url: try GapFx.write("comdat.o", e.build()))
        let layout = try #require(img.objectLayout)
        #expect(layout.groups.map(\.kept) == [true, false])
        #expect(layout.groups.first?.signature == "inl")
        #expect(layout.discardedSections == [4])
        #expect(layout.sectionAddress[4] == nil)
        let inlA = try #require(layout.sectionAddress[2]), textAddr = try #require(layout.sectionAddress[5])
        // call rel32 → the kept copy.
        let rel = try #require(img.readInteger(Int32.self, at: textAddr + 1))
        #expect(UInt64(Int64(textAddr) + 5 + Int64(rel)) == inlA)
        #expect(img.symbols.filter { $0.name == "inl" }.map(\.address) == [inlA])
        // TLS block: .tdata at 0 (8 bytes), .tbss at 8 → tvar at 12; variant II: 12 − 16 = −4.
        #expect(layout.tlsSize == 16 && layout.tlsOffset[8] == 8)
        #expect(img.readInteger(Int32.self, at: textAddr + 8) == -4)
        // GOTTPOFF relaxed to mov rax, imm32.
        let relaxed = try #require(img.bytes(at: textAddr + 12, count: 7))
        #expect(Array(relaxed) == [0x48, 0xc7, 0xc0, 0xfc, 0xff, 0xff, 0xff])
    }

    @Test func bigEndianELFIsLoaded() throws {
        let bytes = MachineFixture.elf(machine: 8, is64: false, bigEndian: true, code: [0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00])
        let img = try Loader.load(url: try GapFx.write("be-mips.elf", bytes))
        #expect(img.architecture.isBigEndian)
        #expect(img.architecture.processor == "MIPS")
    }

    // MARK: PE ARMNT

    /// PE32 ARMNT image: .text at RVA 0x1000 holds movw/movt r0 → ImageBase + 0x2000 (with a
    /// THUMB_MOV32 base relocation), .reloc at 0x3000; entry RVA 0x1001 (Thumb bit).
    static func armntPE(imageBase: UInt32 = 0x0040_0000) -> [UInt8] {
        var b = Bytes()
        b.u16(0x5a4d); b.pad(to: 0x3c); b.u32(0x80); b.pad(to: 0x80)
        b.str("PE"); b.u16(0)
        b.u16(0x01c4); b.u16(2); b.u32(0); b.u32(0); b.u32(0); b.u16(0xe0); b.u16(0x0102)
        let opt = b.count
        b.u16(0x10b); b.u16(0); b.u32(0x200); b.u32(0x200); b.u32(0); b.u32(0x1001); b.u32(0x1000); b.u32(0)
        b.u32(imageBase); b.u32(0x1000); b.u32(0x200); b.u16(6); b.u16(0); b.u16(0); b.u16(0); b.u16(6); b.u16(2); b.u32(0)
        b.u32(0x4000); b.u32(0x200); b.u32(0); b.u16(2); b.u16(0x8140)
        b.u32(0x100000); b.u32(0x1000); b.u32(0x100000); b.u32(0x1000); b.u32(0); b.u32(16)
        for i in 0..<16 { if i == 5 { b.u32(0x3000); b.u32(12) } else { b.u32(0); b.u32(0) } }
        precondition(b.count == opt + 0xe0)
        func section(_ name: String, rva: UInt32, raw: UInt32, chars: UInt32) {
            var n = Array(name.utf8); n += [UInt8](repeating: 0, count: 8 - n.count); b.bytes(n)
            b.u32(0x200); b.u32(rva); b.u32(0x200); b.u32(raw); b.u32(0); b.u32(0); b.u16(0); b.u16(0); b.u32(chars)
        }
        section(".text", rva: 0x1000, raw: 0x200, chars: 0x6000_0020)
        section(".reloc", rva: 0x3000, raw: 0x400, chars: 0x4200_0040)
        b.pad(to: 0x200)
        let target = imageBase + 0x2000
        // movw r0, #lo; movt r0, #hi; bx lr
        let (h0, l0) = ThumbEncoding.setMovImm(hi: 0xf240, lo: 0x0000, target & 0xffff)
        let (h1, l1) = ThumbEncoding.setMovImm(hi: 0xf2c0, lo: 0x0000, target >> 16)
        for h in [h0, l0, h1, l1] { b.u16(UInt16(h)) }
        b.u16(0x4770)
        b.pad(to: 0x400)
        b.u32(0x1000); b.u32(12); b.u16(0x7000); b.u16(0)  // THUMB_MOV32 at .text+0, padding
        b.pad(to: 0x600)
        return b.b
    }

    @Test func armntImageAndRebase() throws {
        let url = try GapFx.write("armnt.dll", Self.armntPE())
        let img = try Loader.load(url: url)
        #expect(img.languageID == "ARM:LE:32:v8T:windows")
        #expect(img.entryPoints.first?.address == 0x40_1000)
        let movAt = 0x40_1000 as UInt64
        func mov32(_ i: LoadedImage) -> UInt32? { i.bytes(at: i.imageBase + 0x1000, count: 8).map { ThumbEncoding.mov32(Array($0), 0) } }
        #expect(mov32(img) == 0x40_2000)
        let p = Program(id: "armnt", image: img, url: url)
        let insn = try p.engines.withEngine { $0.decode(at: movAt) }
        #expect(insn?.mnemonic.lowercased().hasPrefix("mov") == true, "\(insn?.text ?? "nil")")
        #expect(insn?.length == 4)
        let moved = try Loader.load(url: url, options: LoadOptions(rawBase: 0x1000_0000))
        #expect(moved.imageBase == 0x1000_0000)
        #expect(mov32(moved) == 0x1000_2000)
    }

    @Test func armntThunkScanner() {
        var b = Bytes()
        let slot: UInt32 = 0x0040_3010
        let (h0, l0) = ThumbEncoding.setMovImm(hi: 0xf240, lo: 0x0c00, slot & 0xffff)
        let (h1, l1) = ThumbEncoding.setMovImm(hi: 0xf2c0, lo: 0x0c00, slot >> 16)
        b.u16(0xbf00)
        for h in [h0, l0, h1, l1] { b.u16(UInt16(h)) }
        b.u16(0xf8dc); b.u16(0xf000)
        let found = b.b.withUnsafeBytes { PELoader.findThunks(buf: $0, fileOffset: 0, size: b.count, base: 0x40_1000, arch: .arm, slots: [Address(slot): 3]) }
        #expect(found.count == 1 && found[0].0 == 0x40_1002 && found[0].1 == 3)
    }

    @Test func thumbEncodingRoundTrips() {
        var b: [UInt8] = [0x40, 0xf2, 0x00, 0x00, 0xc0, 0xf2, 0x00, 0x00]
        ThumbEncoding.setMov32(&b, 0, 0xdead_beef)
        #expect(ThumbEncoding.mov32(b, 0) == 0xdead_beef)
        for v: Int64 in [-0x100000, -4, 0, 2, 0x12344, 0xfffffe] {
            let (h, l) = ThumbEncoding.setBranchOffset(hi: 0xf000, lo: 0xd000, v, conditional: false)
            #expect(ThumbEncoding.branchOffset(hi: h, lo: l, conditional: false) == v)
        }
        for v: Int64 in [-0x1000, 6, 0x7fffe] {
            let (h, l) = ThumbEncoding.setBranchOffset(hi: 0xf000, lo: 0x8000, v, conditional: true)
            #expect(ThumbEncoding.branchOffset(hi: h, lo: l, conditional: true) == v)
        }
    }

    /// ARMNT COFF object: f at 0 does `bl g` (BRANCH24T) and `movw/movt r0, g` (MOV32T), plus
    /// `bl ext` to an undefined function; g at 0x20.
    @Test func armntObjectRelocations() throws {
        var b = Bytes()
        let textSize = 0x30
        b.u16(0x01c4); b.u16(1); b.u32(0); b.u32(UInt32(20 + 40 + textSize + 3 * 10)); b.u32(4); b.u16(0); b.u16(0)
        var name = Array(".text".utf8); name += [UInt8](repeating: 0, count: 3); b.bytes(name)
        b.u32(0); b.u32(0); b.u32(UInt32(textSize)); b.u32(60); b.u32(UInt32(60 + textSize)); b.u32(0); b.u16(3); b.u16(0); b.u32(0x6050_0020)
        var text = [UInt8](repeating: 0, count: textSize)
        let bl: [UInt8] = [0x00, 0xf0, 0x00, 0xf8]   // bl #0 (offset in place = 0)
        text.replaceSubrange(0..<4, with: bl)
        text.replaceSubrange(4..<12, with: [0x40, 0xf2, 0x00, 0x00, 0xc0, 0xf2, 0x00, 0x00])
        text.replaceSubrange(12..<16, with: bl)
        text.replaceSubrange(0x20..<0x22, with: [0x70, 0x47])
        b.bytes(text)
        func reloc(_ va: UInt32, _ sym: UInt32, _ type: UInt16) { b.u32(va); b.u32(sym); b.u16(type) }
        reloc(0, 2, 0x14); reloc(4, 2, 0x11); reloc(12, 3, 0x14)
        func sym(_ n: String, _ value: UInt32, _ sec: Int16, _ type: UInt16, _ cls: UInt8) {
            var nb = Array(n.utf8); nb += [UInt8](repeating: 0, count: 8 - nb.count); b.bytes(nb)
            b.u32(value); b.u16(UInt16(bitPattern: sec)); b.u16(type); b.u8(cls); b.u8(0)
        }
        sym(".text", 0, 1, 0, 3); sym("f", 0, 1, 0x20, 2); sym("g", 0x20, 1, 0x20, 2); sym("ext", 0, 0, 0x20, 2)
        b.u32(4)
        let img = try Loader.load(url: try GapFx.write("armnt.obj", b.b))
        #expect(img.languageID == "ARM:LE:32:v8T:windows")
        let f = try #require(img.symbols.first { $0.name == "f" }?.address)
        let g = try #require(img.symbols.first { $0.name == "g" }?.address)
        let raw = Array(try #require(img.bytes(at: f, count: 16)))
        let off = ThumbEncoding.branchOffset(hi: ThumbEncoding.r16(raw, 0), lo: ThumbEncoding.r16(raw, 2), conditional: false)
        #expect(UInt64(Int64(f) + 4 + off) == g)
        #expect(UInt64(ThumbEncoding.mov32(raw, 4)) == g | 1)
        let ext = try #require(img.imports.first { $0.name == "ext" }?.address)
        let off2 = ThumbEncoding.branchOffset(hi: ThumbEncoding.r16(raw, 12), lo: ThumbEncoding.r16(raw, 14), conditional: false)
        #expect(UInt64(Int64(f) + 16 + off2) == ext)
    }

    // MARK: MZ

    static func dosExe() -> [UInt8] {
        var b = Bytes()
        // Header: 2 paragraphs, 1 relocation at 0x1c; CS:IP 0000:0000, SS:SP 0002:0100.
        let code: [UInt8] = [0xb8, 0x01, 0x00, 0x8e, 0xd8, 0xb4, 0x4c, 0xcd, 0x21, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90] + Array("Hello$".utf8)
        let total = 32 + code.count
        b.u16(0x5a4d); b.u16(UInt16(total % 512)); b.u16(UInt16((total + 511) / 512)); b.u16(1); b.u16(2)
        b.u16(0x10); b.u16(0xffff); b.u16(2); b.u16(0x100); b.u16(0); b.u16(0); b.u16(0); b.u16(0x1c); b.u16(0)
        b.u16(1); b.u16(0)   // relocation: offset 1, segment 0 (the operand of mov ax, seg)
        b.pad(to: 32)
        b.bytes(code)
        return b.b
    }

    @Test func dosMZExecutable() throws {
        let url = try GapFx.write("hello.exe", Self.dosExe())
        #expect(!Loader.needsLanguage(url))
        let img = try Loader.load(url: url)
        #expect(img.format == .mz)
        #expect(img.architecture.rawValue == "x86_16")
        #expect(img.entryPoints.first?.address == 0x10000)
        #expect(img.readInteger(UInt16.self, at: 0x10001) == 0x1001)  // relocated segment
        #expect(img.segments.map(\.name).contains("seg_1001"))
        #expect(img.fileType.hasPrefix("DOS MZ executable"))
        let p = Program(id: "mz", image: img, url: url)
        let text = try p.engines.withEngine { e in [0x10000, 0x10003, 0x10007].compactMap { e.decode(at: $0)?.mnemonic.lowercased() } }
        #expect(text == ["mov", "mov", "int"], "\(text)")
        let exe = Self.dosExe()
        #expect(exe.withUnsafeBytes { Loader.detectFormat($0) } == "mz")
    }

    // MARK: NE

    static func neExe() -> [UInt8] {
        var b = Bytes()
        b.u16(0x5a4d); b.pad(to: 0x18); b.u16(0x40); b.pad(to: 0x3c); b.u32(0x40); b.pad(to: 0x40)
        let ne = 0x40
        // Tables (offsets relative to the NE header).
        let segTab = 0x40, resNames = 0x50, modTab = 0x70, impNames = 0x72, entryTab = 0x90
        b.str("NE"); b.u8(5); b.u8(10)
        b.u16(UInt16(entryTab)); b.u16(6); b.u32(0); b.u16(0x0302); b.u16(2); b.u16(0x400); b.u16(0x1000)
        b.u16(0); b.u16(1)          // IP 0, CS segment 1
        b.u16(0); b.u16(2)          // SP, SS
        b.u16(2); b.u16(1); b.u16(0)
        b.u16(UInt16(segTab)); b.u16(UInt16(resNames)); b.u16(UInt16(resNames)); b.u16(UInt16(modTab)); b.u16(UInt16(impNames))
        b.u32(0); b.u16(0); b.u16(4); b.u16(0); b.u8(2)
        b.pad(to: ne + segTab)
        // Segment 1: code at sector 0x20 (offset 0x200), 16 bytes, RELOCINFO. Segment 2: data at 0x300, 4 bytes.
        b.u16(0x20); b.u16(16); b.u16(0x0100); b.u16(16)
        b.u16(0x30); b.u16(4); b.u16(0x0001); b.u16(0x100)
        b.pad(to: ne + resNames)
        b.u8(4); b.str("DEMO"); b.u16(0); b.u8(7); b.str("WINMAIN"); b.u16(1); b.u8(0)
        b.pad(to: ne + modTab)
        b.u16(1)                    // module 1 name at imported-names offset 1
        b.u8(0); b.u8(6); b.str("KERNEL"); b.u8(8); b.str("INITTASK")   // impNames: 0, KERNEL (1), INITTASK (8)
        b.pad(to: ne + entryTab)
        b.u8(1); b.u8(1); b.u8(1); b.u16(0)   // 1 fixed entry in segment 1 at offset 0
        b.u8(0)
        b.pad(to: 0x200)
        // CODE1: call far INITTASK; call far KERNEL.5; mov ax, seg DATA2; retf; pad
        b.bytes([0x9a, 0xff, 0xff, 0, 0, 0x9a, 0xff, 0xff, 0, 0, 0xb8, 0xff, 0xff, 0xcb, 0x90, 0x90]) // 0xffff ends each fixup chain
        // Relocations: 3 records.
        b.u16(3)
        b.u8(3); b.u8(2); b.u16(1); b.u16(1); b.u16(8)        // FAR_ADDR, import by name (module 1, name @8)
        b.u8(3); b.u8(1); b.u16(6); b.u16(1); b.u16(5)        // FAR_ADDR, import by ordinal 5
        b.u8(2); b.u8(0); b.u16(11); b.u8(2); b.u8(0); b.u16(0) // SEGMENT, internal segment 2
        b.pad(to: 0x300)
        b.bytes([1, 2, 3, 4])
        b.pad(to: 0x310)
        return b.b
    }

    @Test func win16NEExecutable() throws {
        let url = try GapFx.write("demo16.exe", Self.neExe())
        let img = try Loader.load(url: url)
        #expect(img.format == .ne)
        #expect(img.languageID == "x86:LE:16:Protected Mode:default")
        #expect(img.fileType.contains("module DEMO"))
        #expect(img.libraries == ["KERNEL"])
        #expect(img.importNames == ["KERNEL!INITTASK", "KERNEL!#5"])
        #expect(img.entryPoints.first?.address == 0x10000)
        #expect(img.symbols.contains { $0.name == "WINMAIN" && $0.address == 0x10000 && $0.kind == .function })
        // Far calls point at the import stubs (selector 3), mov ax gets selector 2.
        #expect(img.readInteger(UInt16.self, at: 0x10001) == 0, "\(Array(img.bytes(at: 0x10000, count: 16)!))")
        #expect(img.readInteger(UInt16.self, at: 0x10003) == 3)
        #expect(img.readInteger(UInt16.self, at: 0x10006) == 4 && img.readInteger(UInt16.self, at: 0x10008) == 3)
        #expect(img.readInteger(UInt16.self, at: 0x1000b) == 2)
        #expect(img.imports.map(\.address) == [0x30000, 0x30004])
        #expect(img.segments.map(\.name) == ["CODE1", "DATA2", "IMPORTS"])
        let p = Program(id: "ne", image: img, url: url)
        let m = try p.engines.withEngine { $0.decode(at: 0x10000)?.mnemonic.lowercased() }
        let t = try p.engines.withEngine { $0.decode(at: 0x10000)?.text }
        #expect(m == "call" || m == "callf", "\(m ?? "nil") \(t ?? "")")
    }

    // MARK: OMF-51

    static func omfRecord(_ type: UInt8, _ body: [UInt8]) -> [UInt8] {
        var r: [UInt8] = [type, UInt8((body.count + 1) & 0xff), UInt8((body.count + 1) >> 8)] + body
        let sum = r.reduce(UInt8(0), &+)
        r.append(0 &- sum)
        return r
    }

    static func omf51Object() -> [UInt8] {
        func ps(_ s: String) -> [UInt8] { [UInt8(s.utf8.count)] + Array(s.utf8) }
        var out: [UInt8] = []
        out += omfRecord(0x02, ps("TEST") + [0xfd, 0x00])
        out += omfRecord(0x0e, [1, 0x00, 1, 0, 0, 0, 7, 0] + ps("MAIN_CODE") + [2, 0x02, 1, 0, 0, 0, 2, 0] + ps("VARS"))
        out += omfRecord(0x18, [2, 0, 0x40, 0] + ps("EXTFN"))
        out += omfRecord(0x16, [1, 0x40, 0, 0, 0] + ps("main"))
        // Absolute code: ljmp main (WORD fixup → segment 1 + 0).
        out += omfRecord(0x06, [0, 0, 0, 0x02, 0x00, 0x00])
        out += omfRecord(0x08, [1, 0, 4, 0, 1, 0, 0])
        // MAIN_CODE: lcall EXTFN; mov VARS, #5; ret
        out += omfRecord(0x06, [1, 0, 0, 0x12, 0x00, 0x00, 0x75, 0x00, 0x05, 0x22])
        out += omfRecord(0x08, [1, 0, 4, 2, 0, 0, 0, 4, 0, 1, 0, 2, 0, 0])
        out += omfRecord(0x04, ps("TEST") + [0, 0, 0, 0])
        return out
    }

    @Test func omf51Module() throws {
        let bytes = Self.omf51Object()
        #expect(bytes.withUnsafeBytes { OMF51Loader.isOMF51($0) })
        let url = try GapFx.write("test.obj51", bytes)
        #expect(!Loader.needsLanguage(url))
        let img = try Loader.load(url: url)
        #expect(img.format == .omf)
        #expect(img.architecture.rawValue == "8051")
        // ljmp 0x0003 at 0; main at 3: lcall 0x000a; mov 0x08, #5; ret; EXTFN stub at 10.
        let code = Array(try #require(img.bytes(at: 0, count: 10)))
        #expect(code == [0x02, 0x00, 0x03, 0x12, 0x00, 0x0a, 0x75, 0x08, 0x05, 0x22], "\(code)")
        #expect(img.symbols.contains { $0.name == "main" && $0.address == 3 })
        #expect(img.imports.contains { $0.name == "EXTFN" && $0.address == 10 && $0.site == .stub })
        #expect(img.entryPoints.first?.address == 0)
        #expect(img.fileType.hasPrefix("OMF-51 object module TEST"))
        let p = Program(id: "omf", image: img, url: url)
        let m = try p.engines.withEngine { e in [0, 3].compactMap { e.decode(at: $0)?.mnemonic.lowercased() } }
        #expect(m == ["ljmp", "lcall"], "\(m)")
    }

    // MARK: PDB 2.0 and big MSF

    /// PDB 2.0 small MSF (1 KiB pages): info (NB10 signature), old TPI, pre-VC 7.0 DBI with one
    /// MODI50 module, symbol records with S_PUB32_16t / S_GDATA32_16t, module stream (C11) with
    /// S_GPROC32_16t.
    static func pdb20() -> [UInt8] {
        let ps = 1024
        func pstr(_ s: String) -> [UInt8] { [UInt8(s.utf8.count)] + Array(s.utf8) }
        func rec(_ kind: UInt16, _ body: [UInt8]) -> [UInt8] {
            var r = Bytes(); r.u16(UInt16(body.count + 2)); r.u16(kind); r.bytes(body); return r.b
        }
        var info = Bytes(); info.u32(19_941_610); info.u32(0x1234_5678); info.u32(3)
        var tpi = Bytes(); tpi.u32(920_924); tpi.u16(0x1000); tpi.u16(0x1000); tpi.u32(0)
        var symrec = Bytes()
        var pub = Bytes(); pub.u32(0x10); pub.u16(1); pub.u16(0); pub.bytes(pstr("_main"))
        symrec.bytes(rec(0x0203, pub.b))
        var gd = Bytes(); gd.u32(4); gd.u16(2); gd.u16(0x74); gd.bytes(pstr("_g"))
        symrec.bytes(rec(0x0202, gd.b))
        var modsym = Bytes(); modsym.u32(2)
        var proc = Bytes(); proc.u32(0); proc.u32(0); proc.u32(0); proc.u32(0x20); proc.u32(0); proc.u32(0x1f)
        proc.u32(0x10); proc.u16(1); proc.u16(0); proc.u8(0); proc.bytes(pstr("main"))
        modsym.bytes(rec(0x0205, proc.b))
        var modi = Bytes()
        modi.u32(0); modi.u16(1); modi.u16(0); modi.u32(0x10); modi.u32(0x20); modi.u32(0x6000_0020); modi.u16(0); modi.u16(0)
        modi.u16(0); modi.u16(5); modi.u32(UInt32(modsym.count)); modi.u32(0); modi.u32(0); modi.u16(1); modi.u16(0); modi.u32(0)
        modi.str("main.obj"); modi.u8(0); modi.str("main.obj"); modi.u8(0); modi.align(4)
        var dbi = Bytes(); dbi.u16(0xffff); dbi.u16(0xffff); dbi.u16(4); dbi.u16(0); dbi.u32(UInt32(modi.count)); dbi.u32(0); dbi.u32(0); dbi.u32(0)
        dbi.bytes(modi.b)
        let streams: [[UInt8]] = [[], info.b, tpi.b, dbi.b, symrec.b, modsym.b]
        // Pages: 0 header, 1 free page map, 2 directory, then each stream.
        var pages: [[UInt16]] = []
        var next = 3
        for s in streams {
            let n = (s.count + ps - 1) / ps
            pages.append((0..<n).map { UInt16(next + $0) })
            next += n
        }
        var dir = Bytes(); dir.u16(UInt16(streams.count)); dir.u16(0)
        for s in streams { dir.u32(UInt32(s.count)); dir.u32(0) }
        for p in pages { for x in p { dir.u16(x) } }
        var f = Bytes()
        f.str("Microsoft C/C++ program database 2.00\r\n"); f.bytes([0x1a, 0x4a, 0x47, 0, 0])
        f.u32(UInt32(ps)); f.u16(1); f.u16(UInt16(next)); f.u32(UInt32(dir.count)); f.u32(0); f.u16(2)
        f.pad(to: 2 * ps); f.bytes(dir.b)
        for (k, s) in streams.enumerated() {
            for (i, p) in pages[k].enumerated() {
                f.pad(to: Int(p) * ps)
                f.bytes(Array(s[(i * ps)..<min(s.count, (i + 1) * ps)]))
            }
        }
        f.pad(to: next * ps)
        return f.b
    }

    @Test func pdb20SmallMSF() throws {
        let url = try GapFx.write("old.pdb", Self.pdb20())
        let file = try MappedFile(url: url)
        let msf = try MSFFile(file: file)
        #expect(msf.isPDB20)
        #expect(msf.streamCount == 6)
        let pdb = try PDBDebugInfo(file: file, imageBase: 0x40_0000, sectionRVAs: [0x1000, 0x2000])
        #expect(pdb.origin.guid == "12345678")
        #expect(pdb.origin.age == 3)
        #expect(pdb.modules.map(\.name) == ["main.obj"])
        #expect(pdb.publics.contains { $0.name == "_main" && $0.address == 0x40_1010 })
        #expect(pdb.globals.contains { $0.name == "_g" && $0.address == 0x40_2004 && $0.typeIndex == 0x74 })
        #expect(pdb.functions.contains { $0.name == "main" && $0.address == 0x40_1010 && $0.size == 0x20 })
        // The (empty) PDB 2.0 TPI is read, not reported as damaged.
        #expect(!pdb.diagnostics.contains { $0.contains("TPI") })
    }

    /// MSF 7.0 with 512-byte blocks and 17,000 streams: the directory needs 133 blocks, whose
    /// numbers fill two blocks, listed in the superblock at offsets 52 and 56 (big MSF).
    static func bigMSF() -> [UInt8] {
        let bs = 512
        let streamCount = 17_000
        var info = Bytes(); info.u32(20_000_404); info.u32(0x5eed); info.u32(7)
        let guid: [UInt8] = (0..<16).map { UInt8($0 * 17) }
        info.bytes(guid)
        // Blocks: 0 superblock, 1–2 FPM, 3 info stream, then the directory, then 2 map blocks.
        let infoBlock = 3
        var dir = Bytes(); dir.u32(UInt32(streamCount))
        for i in 0..<streamCount { dir.u32(i == 1 ? UInt32(info.count) : 0) }
        dir.u32(UInt32(infoBlock))
        let dirBlocks = (dir.count + bs - 1) / bs
        let firstDir = 4
        let mapFirst = firstDir + dirBlocks
        let mapBlocks = (dirBlocks * 4 + bs - 1) / bs
        var mapBytes = Bytes()
        for i in 0..<dirBlocks { mapBytes.u32(UInt32(firstDir + i)) }
        // Put the second map block far from the first so contiguity cannot be assumed.
        let secondMap = mapFirst + 5
        let total = secondMap + 1
        var f = Bytes()
        f.str("Microsoft C/C++ MSF 7.00\r\n"); f.bytes([0x1a, 0x44, 0x53, 0, 0, 0])
        f.u32(UInt32(bs)); f.u32(1); f.u32(UInt32(total)); f.u32(UInt32(dir.count)); f.u32(0)
        f.u32(UInt32(mapFirst)); f.u32(UInt32(secondMap))
        f.pad(to: infoBlock * bs); f.bytes(info.b)
        f.pad(to: firstDir * bs); f.bytes(dir.b)
        precondition(mapBlocks == 2)
        f.pad(to: mapFirst * bs); f.bytes(Array(mapBytes.b[0..<bs]))
        f.pad(to: secondMap * bs); f.bytes(Array(mapBytes.b[bs...]))
        f.pad(to: total * bs)
        return f.b
    }

    @Test func bigMSFDirectory() throws {
        let file = try MappedFile(url: try GapFx.write("big.pdb", Self.bigMSF()))
        let msf = try MSFFile(file: file)
        #expect(!msf.isPDB20)
        #expect(msf.streamCount == 17_000)
        #expect(msf.stream(1)?.u32(at: 8) == 7)
        let pdb = try PDBDebugInfo(file: file)
        #expect(pdb.origin.age == 7)
        #expect(pdb.origin.guid == "33221100-5544-7766-8899-AABBCCDDEEFF")
    }
}
