import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// PE/COFF loader tests. No PE files ship with macOS and no lld-link is available, so the
/// fixtures are minimal PE32+ (x86-64), PE32 (i386) and ARM64 images built byte by byte here.
@Suite(.serialized) struct PETests {
    // MARK: Byte builder

    struct Bytes {
        var b: [UInt8]
        init(_ n: Int) { b = [UInt8](repeating: 0, count: n) }
        mutating func u8(_ o: Int, _ v: UInt8) { b[o] = v }
        mutating func u16(_ o: Int, _ v: UInt16) { for i in 0..<2 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt16(i))) } }
        mutating func u32(_ o: Int, _ v: UInt32) { for i in 0..<4 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
        mutating func u64(_ o: Int, _ v: UInt64) { for i in 0..<8 { b[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt64(i))) } }
        mutating func raw(_ o: Int, _ v: [UInt8]) { b.replaceSubrange(o..<(o + v.count), with: v) }
        mutating func str(_ o: Int, _ s: String) { raw(o, Array(s.utf8) + [0]) }
    }

    struct Sec {
        var name: String
        var rva: UInt32
        var vsize: UInt32
        var chars: UInt32
        var data: Bytes
    }

    static let codeChars: UInt32 = 0x6000_0020, rdataChars: UInt32 = 0x4000_0040, dataChars: UInt32 = 0xc000_0040

    /// Lays out headers (0x400 bytes) then each section's raw data at 0x200 file alignment.
    static func makePE(machine: UInt16, is64: Bool, base: UInt64, characteristics: UInt16, subsystem: UInt16,
                       entry: UInt32, sections: [Sec], dirs: [Int: (UInt32, UInt32)]) -> [UInt8] {
        var rawOffsets: [Int] = []
        var off = 0x400
        for s in sections {
            rawOffsets.append(off)
            off += (s.data.b.count + 0x1ff) & ~0x1ff
        }
        var f = Bytes(off)
        f.raw(0, [0x4d, 0x5a])
        f.u32(0x3c, 0x80)
        f.u32(0x80, 0x0000_4550)
        let coff = 0x84
        let optSize = is64 ? 240 : 224
        f.u16(coff, machine)
        f.u16(coff + 2, UInt16(sections.count))
        f.u16(coff + 16, UInt16(optSize))
        f.u16(coff + 18, characteristics)
        let opt = coff + 20
        f.u16(opt, is64 ? 0x20b : 0x10b)
        f.u32(opt + 16, entry)
        f.u32(opt + 20, 0x1000)
        if is64 { f.u64(opt + 24, base) } else { f.u32(opt + 28, UInt32(base)) }
        f.u32(opt + 32, 0x1000)
        f.u32(opt + 36, 0x200)
        f.u16(opt + 40, 6)
        f.u16(opt + 48, 6)
        let end = sections.map { $0.rva + (($0.vsize + 0xfff) & ~0xfff) }.max() ?? 0x1000
        f.u32(opt + 56, end)
        f.u32(opt + 60, 0x400)
        f.u16(opt + 68, subsystem)
        let ndir = opt + (is64 ? 108 : 92)
        f.u32(ndir, 16)
        for (i, d) in dirs {
            f.u32(ndir + 4 + i * 8, d.0)
            f.u32(ndir + 8 + i * 8, d.1)
        }
        var st = opt + optSize
        for (i, s) in sections.enumerated() {
            f.raw(st, Array(s.name.utf8.prefix(8)))
            f.u32(st + 8, s.vsize)
            f.u32(st + 12, s.rva)
            f.u32(st + 16, UInt32((s.data.b.count + 0x1ff) & ~0x1ff))
            f.u32(st + 20, UInt32(rawOffsets[i]))
            f.u32(st + 36, s.chars)
            f.raw(rawOffsets[i], s.data.b)
            st += 40
        }
        return f.b
    }

    // MARK: Fixtures

    static let base64: UInt64 = 0x1_4000_0000

    /// x86-64 console EXE: main calls GetTickCount through the IAT, an ordinal import reached
    /// through a `jmp [IAT]` thunk, a delay-load import, exports (named, ordinal-only and a
    /// forwarder), a DIR64-relocated pointer, .pdata (with one chained entry), TLS and CodeView.
    static func pe64() -> [UInt8] {
        var text = Bytes(0x100)
        // 0x1000 main: sub rsp,0x28; call [rip+GetTickCount]; add eax,7; add rsp,0x28; ret
        text.raw(0x00, [0x48, 0x83, 0xec, 0x28, 0xff, 0x15])
        text.u32(0x06, UInt32(bitPattern: Int32(0x2060 - 0x100a)))
        text.raw(0x0a, [0x83, 0xc0, 0x07, 0x48, 0x83, 0xc4, 0x28, 0xc3])
        // 0x1020 helper: mov rax,[rip+0x3000]; ret
        text.raw(0x20, [0x48, 0x8b, 0x05])
        text.u32(0x23, UInt32(0x3000 - 0x1027))
        text.u8(0x27, 0xc3)
        // 0x1030 thunk: jmp [rip+IAT(WS2_32 #115)]
        text.raw(0x30, [0xff, 0x25])
        text.u32(0x32, UInt32(0x2070 - 0x1036))
        // 0x1040 caller: sub rsp,0x28; call thunk; add rsp,0x28; ret
        text.raw(0x40, [0x48, 0x83, 0xec, 0x28, 0xe8])
        text.u32(0x45, UInt32(bitPattern: Int32(0x1030 - 0x1049)))
        text.raw(0x49, [0x48, 0x83, 0xc4, 0x28, 0xc3])
        text.u8(0x50, 0xc3) // 0x1050 TLS callback
        text.u8(0x60, 0xc3) // 0x1060 chained fragment

        var rd = Bytes(0x300) // .rdata at RVA 0x2000
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        // import descriptors: KERNEL32, WS2_32, terminator
        rd.u32(at(0x2000), 0x2040); rd.u32(at(0x200c), 0x2090); rd.u32(at(0x2010), 0x2060)
        rd.u32(at(0x2014), 0x2050); rd.u32(at(0x2020), 0x20a0); rd.u32(at(0x2024), 0x2070)
        rd.u64(at(0x2040), 0x2080)                 // ILT K32
        rd.u64(at(0x2050), 0x8000_0000_0000_0073)  // ILT WS2 (#115)
        rd.u64(at(0x2060), 0x2080)                 // IAT K32
        rd.u64(at(0x2070), 0x8000_0000_0000_0073)  // IAT WS2
        rd.str(at(0x2082), "GetTickCount")
        rd.str(at(0x2090), "KERNEL32.dll")
        rd.str(at(0x20a0), "WS2_32.dll")
        rd.str(at(0x20b0), "USER32.dll")
        rd.str(at(0x20c2), "MessageBeep")
        rd.u64(at(0x20d0), 0x20c0)                 // delay INT
        // delay descriptor (RVA-based) + terminator
        rd.u32(at(0x2100), 1); rd.u32(at(0x2104), 0x20b0); rd.u32(at(0x2108), 0x3100)
        rd.u32(at(0x210c), 0x3020); rd.u32(at(0x2110), 0x20d0)
        // export directory
        rd.u32(at(0x214c), 0x2190); rd.u32(at(0x2150), 1); rd.u32(at(0x2154), 3); rd.u32(at(0x2158), 2)
        rd.u32(at(0x215c), 0x2170); rd.u32(at(0x2160), 0x217c); rd.u32(at(0x2164), 0x2184)
        rd.u32(at(0x2170), 0x1020); rd.u32(at(0x2174), 0x1040); rd.u32(at(0x2178), 0x21a0)
        rd.u32(at(0x217c), 0x21c0); rd.u32(at(0x2180), 0x21b8)
        rd.u16(at(0x2184), 2); rd.u16(at(0x2186), 0)
        rd.str(at(0x2190), "fixture.exe")
        rd.str(at(0x21a0), "NTDLL.RtlFoo")
        rd.str(at(0x21b8), "helper")
        rd.str(at(0x21c0), "Forwarded")
        // debug directory -> RSDS at RVA 0x2200 (file offset 0x600 + 0x200)
        let pdb = "C:\\build\\fixture.pdb"
        rd.u32(at(0x21d0 + 12), 2); rd.u32(at(0x21d0 + 16), UInt32(24 + pdb.utf8.count + 1))
        rd.u32(at(0x21d0 + 20), 0x2200); rd.u32(at(0x21d0 + 24), 0x800)
        rd.raw(at(0x2200), Array("RSDS".utf8))
        rd.raw(at(0x2204), [0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0x78, 0x56, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        rd.u32(at(0x2214), 3)
        rd.str(at(0x2218), pdb)
        rd.str(at(0x2240), "hello world")
        rd.raw(at(0x2250), [0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00]) // unwind: sub rsp,0x28
        rd.raw(at(0x2258), [0x21, 0x00, 0x00, 0x00])                         // UNW_FLAG_CHAININFO
        rd.u32(at(0x225c), 0x1040); rd.u32(at(0x2260), 0x104e); rd.u32(at(0x2264), 0x2250)
        // TLS directory, callbacks array
        rd.u64(at(0x2270 + 16), base64 + 0x3010); rd.u64(at(0x2270 + 24), base64 + 0x22a0)
        rd.u64(at(0x22a0), base64 + 0x1050)

        var data = Bytes(0x40) // .data at 0x3000 (virtual size 0x2000: zero fill past the raw bytes)
        data.u64(0x00, base64 + 0x2240)
        data.u64(0x20, base64 + 0x1060)

        var pdata = Bytes(0x30)
        for (i, e) in [(0x1000, 0x1012, 0x2250), (0x1020, 0x1028, 0x2250), (0x1040, 0x104e, 0x2250), (0x1060, 0x1061, 0x2258)].enumerated() {
            pdata.u32(i * 12, UInt32(e.0)); pdata.u32(i * 12 + 4, UInt32(e.1)); pdata.u32(i * 12 + 8, UInt32(e.2))
        }
        var reloc = Bytes(0x0c)
        reloc.u32(0, 0x3000); reloc.u32(4, 12); reloc.u16(8, 0xa000); reloc.u16(10, 0xa020)

        return makePE(machine: 0x8664, is64: true, base: base64, characteristics: 0x22, subsystem: 3, entry: 0x1000, sections: [
            Sec(name: ".text", rva: 0x1000, vsize: 0x100, chars: codeChars, data: text),
            Sec(name: ".rdata", rva: 0x2000, vsize: 0x300, chars: rdataChars, data: rd),
            Sec(name: ".data", rva: 0x3000, vsize: 0x2000, chars: dataChars, data: data),
            Sec(name: ".pdata", rva: 0x5000, vsize: 0x30, chars: rdataChars, data: pdata),
            Sec(name: ".reloc", rva: 0x6000, vsize: 0x0c, chars: 0x4200_0040, data: reloc),
        ], dirs: [0: (0x2140, 0x90), 1: (0x2000, 60), 3: (0x5000, 48), 5: (0x6000, 12), 6: (0x21d0, 28),
                  9: (0x2270, 40), 12: (0x2060, 32), 13: (0x2100, 64)])
    }

    static let base32: UInt64 = 0x1000_0000

    /// i386 DLL: `call [__imp_GetTickCount]; ret`, a `jmp [IAT]` thunk, HIGHLOW relocations, an export.
    static func pe32() -> [UInt8] {
        let iat = UInt32(base32) + 0x2040
        var text = Bytes(0x20)
        text.raw(0, [0xff, 0x15]); text.u32(2, iat); text.u8(6, 0xc3)
        text.raw(0x10, [0xff, 0x25]); text.u32(0x12, iat)
        var rd = Bytes(0x160)
        rd.u32(0x00, 0x2030); rd.u32(0x0c, 0x2070); rd.u32(0x10, 0x2040)
        rd.u32(0x30, 0x2050); rd.u32(0x40, 0x2050)
        rd.str(0x52, "GetTickCount")
        rd.str(0x70, "KERNEL32.dll")
        rd.u32(0x10c, 0x2140); rd.u32(0x110, 1); rd.u32(0x114, 1); rd.u32(0x118, 1)
        rd.u32(0x11c, 0x2130); rd.u32(0x120, 0x2134); rd.u32(0x124, 0x2138)
        rd.u32(0x130, 0x1000); rd.u32(0x134, 0x2150); rd.u16(0x138, 0)
        rd.str(0x140, "x86.dll"); rd.str(0x150, "f")
        var reloc = Bytes(0x0c)
        reloc.u32(0, 0x1000); reloc.u32(4, 12); reloc.u16(8, 0x3002); reloc.u16(10, 0x3012)
        return makePE(machine: 0x14c, is64: false, base: base32, characteristics: 0x2102, subsystem: 2, entry: 0, sections: [
            Sec(name: ".text", rva: 0x1000, vsize: 0x20, chars: codeChars, data: text),
            Sec(name: ".rdata", rva: 0x2000, vsize: 0x160, chars: rdataChars, data: rd),
            Sec(name: ".reloc", rva: 0x3000, vsize: 0x0c, chars: 0x4200_0040, data: reloc),
        ], dirs: [0: (0x2100, 0x60), 1: (0x2000, 40), 5: (0x3000, 12)])
    }

    /// ARM64 EXE with an `adrp x16; ldr x16,[x16,#0x40]; br x16` import thunk.
    static func peARM64(machine: UInt16 = 0xaa64) -> [UInt8] {
        var text = Bytes(0x10)
        text.u32(0, 0xb000_0010); text.u32(4, 0xf940_2210); text.u32(8, 0xd61f_0200)
        var rd = Bytes(0x80)
        rd.u32(0x00, 0x2030); rd.u32(0x0c, 0x2070); rd.u32(0x10, 0x2040)
        rd.u64(0x30, 0x2050); rd.u64(0x40, 0x2050)
        rd.str(0x52, "Sleep"); rd.str(0x70, "KERNEL32.dll")
        return makePE(machine: machine, is64: true, base: base64, characteristics: 0x22, subsystem: 3, entry: 0x1000, sections: [
            Sec(name: ".text", rva: 0x1000, vsize: 0x10, chars: codeChars, data: text),
            Sec(name: ".rdata", rva: 0x2000, vsize: 0x80, chars: rdataChars, data: rd),
        ], dirs: [1: (0x2000, 40)])
    }

    static func write(_ bytes: [UInt8], _ name: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-pe-\(name)-\(UUID().uuidString).exe")
        try Data(bytes).write(to: url)
        return url
    }

    static func load(_ bytes: [UInt8], _ name: String = "x64") throws -> LoadedImage {
        let url = try write(bytes, name)
        defer { try? FileManager.default.removeItem(at: url) }
        return try Loader.load(url: url)
    }

    static func analysed() throws -> Program {
        let url = try write(pe64(), "x64a")
        defer { try? FileManager.default.removeItem(at: url) }
        let img = try Loader.load(url: url)
        let p = Program(id: "pe", image: img, url: url)
        Analyzer(program: p).run()
        return p
    }

    // MARK: Tests

    @Test func headersSectionsAndLanguage() throws {
        let img = try Self.load(Self.pe64())
        #expect(img.format == .pe)
        #expect(img.architecture == .x86_64)
        #expect(img.imageBase == Self.base64)
        #expect(img.fileType.hasPrefix("PE32+ executable (console)"))
        #expect(img.fileType.contains("C:\\build\\fixture.pdb (age 3)"))
        #expect(img.uuid == "12345678-1234-5678-0102-030405060708")
        #expect(img.platform == "Windows")
        #expect(img.languageID == "x86:LE:64:default:windows")
        #expect(img.sections.map(\.name) == [".text", ".rdata", ".data", ".pdata", ".reloc"])
        let text = try #require(img.sections.first { $0.name == ".text" })
        #expect(text.kind == .code && text.address == Self.base64 + 0x1000)
        #expect(img.segment(containing: text.address)?.protection == [.read, .execute])
        let data = try #require(img.segments.first { $0.name == ".data" })
        #expect(data.vmsize == 0x2000 && data.fileSize == 0x200 && data.protection == [.read, .write])
        #expect(img.isMapped(Self.base64 + 0x4000), "zero-fill tail of .data is mapped")
        #expect(img.bytes(at: Self.base64 + 0x4000, count: 1) == nil)
        #expect(img.readInteger(UInt16.self, at: Self.base64) == 0x5a4d, "headers are mapped at the image base")
        #expect(img.entryPoints.contains(EntryPoint(name: "entry", address: Self.base64 + 0x1000)))
        #expect(img.entryPoints.contains(EntryPoint(name: "tls_callback_0", address: Self.base64 + 0x1050)))
        // The Windows compiler spec loads in the native engine and decodes the entry.
        let e = try SleighEngine(languageID: img.languageID, regions: img.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }, owner: img)
        #expect(e.decode(at: Self.base64 + 0x1000)?.mnemonic.uppercased() == "SUB")
    }

    @Test func importsDelayImportsAndThunks() throws {
        let img = try Self.load(Self.pe64())
        let gtc = try #require(img.imports.first { $0.name == "KERNEL32.dll!GetTickCount" })
        #expect(gtc.site == .pointer && gtc.address == Self.base64 + 0x2060 && gtc.library == "KERNEL32.dll")
        #expect(img.imports.contains(ImportRef(name: "WS2_32.dll!#115", library: "WS2_32.dll", address: Self.base64 + 0x2070, site: .pointer)))
        #expect(img.imports.contains(ImportRef(name: "WS2_32.dll!#115", library: "WS2_32.dll", address: Self.base64 + 0x1030, site: .stub)))
        #expect(img.imports.contains(ImportRef(name: "USER32.dll!MessageBeep", library: "USER32.dll", address: Self.base64 + 0x3020, site: .pointer)))
        #expect(img.libraries == ["KERNEL32.dll", "WS2_32.dll", "USER32.dll"])
        #expect(img.boundImport(at: Self.base64 + 0x2060) == "KERNEL32.dll!GetTickCount")
        #expect(img.boundImport(at: Self.base64 + 0x3020) == "USER32.dll!MessageBeep", "bind wins over the delay slot's rebase")
        #expect(img.sections.first { $0.name == ".text" }?.reserved2 == 6, "thunk size for stub functions")
    }

    @Test func exportsIncludingForwarders() throws {
        let img = try Self.load(Self.pe64())
        #expect(img.symbols.contains(ImageSymbol(name: "helper", address: Self.base64 + 0x1020, kind: .function, isExported: true, size: nil)))
        #expect(img.symbols.contains(ImageSymbol(name: "Ordinal_2", address: Self.base64 + 0x1040, kind: .function, isExported: true, size: nil)))
        let fwd = try #require(img.symbols.first { $0.name == "Forwarded" })
        #expect(fwd.kind == .data && img.cString(at: fwd.address) == "NTDLL.RtlFoo")
    }

    @Test func relocationsAndPdata() throws {
        let img = try Self.load(Self.pe64())
        #expect(img.fixups[Self.base64 + 0x3000] == .rebase(target: Self.base64 + 0x2240))
        let p = try #require(img.pointer(at: Self.base64 + 0x3000))
        #expect(img.cString(at: p) == "hello world")
        #expect(img.functionStarts == [0x1000, 0x1020, 0x1040].map { Self.base64 + $0 }, "chained .pdata entry skipped")
    }

    @Test func rebasing() async throws {
        let nb: UInt64 = 0x2_0000_0000
        let url = try Self.write(Self.pe64(), "rebase")
        defer { try? FileManager.default.removeItem(at: url) }
        let img = try Loader.load(url: url, options: LoadOptions(rawBase: nb))
        #expect(img.imageBase == nb && img.addressSlide == nb - Self.base64)
        #expect(img.uuid == "12345678-1234-5678-0102-030405060708")
        // DIR64 slots: the fixup and the bytes in the (private) mapping both hold the new pointer.
        #expect(img.fixups[nb + 0x3000] == .rebase(target: nb + 0x2240))
        #expect(img.pointer(at: nb + 0x3000) == nb + 0x2240)
        #expect(img.readInteger(UInt64.self, at: nb + 0x3000) == nb + 0x2240, "slot rewritten in the private mapping")
        #expect(img.cString(at: try #require(img.pointer(at: nb + 0x3000))) == "hello world")
        #expect(img.boundImport(at: nb + 0x3020) == "USER32.dll!MessageBeep", "delay IAT slot stays a bind")
        #expect(!img.isPatched, "relocations are not patches")
        // Everything else moves with the image.
        #expect(img.sections.first { $0.name == ".text" }?.address == nb + 0x1000)
        #expect(img.readInteger(UInt16.self, at: nb) == 0x5a4d)
        #expect(img.entryPoints.contains(EntryPoint(name: "entry", address: nb + 0x1000)))
        #expect(img.entryPoints.contains(EntryPoint(name: "tls_callback_0", address: nb + 0x1050)))
        #expect(img.boundImport(at: nb + 0x2060) == "KERNEL32.dll!GetTickCount")
        #expect(img.imports.contains(ImportRef(name: "WS2_32.dll!#115", library: "WS2_32.dll", address: nb + 0x1030, site: .stub)))
        #expect(img.symbols.contains { $0.name == "helper" && $0.address == nb + 0x1020 })
        #expect(img.functionStarts == [0x1000, 0x1020, 0x1040].map { nb + $0 })
        // The file on disk is untouched: a fresh load at the preferred base sees the original pointer.
        let again = try Loader.load(url: url)
        #expect(again.imageBase == Self.base64 && again.addressSlide == 0)
        #expect(again.readInteger(UInt64.self, at: Self.base64 + 0x3000) == Self.base64 + 0x2240)
        #expect(try Loader.load(url: url, options: LoadOptions(rawBase: Self.base64)).addressSlide == 0, "preferred base: no rebase")

        // open_binary's `base` argument; a different base opens a separate session.
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let a = try await reg.call("open_binary", arguments: ["path": .string(url.path), "base": "0x300000000", "wait_seconds": 60])
        #expect(a.structured["image_base"]?.stringValue == "0x300000000")
        let same = try await reg.call("open_binary", arguments: ["path": .string(url.path)])
        #expect(same.structured["binary_id"] == a.structured["binary_id"], "no base: the open session is reused")
        let b = try await reg.call("open_binary", arguments: ["path": .string(url.path), "base": .string(Self.base64.hex)])
        #expect(b.structured["image_base"]?.stringValue == Self.base64.hex)
        #expect(a.structured["binary_id"] != b.structured["binary_id"])
        let id = try #require(a.structured["binary_id"]?.stringValue)
        let s = try #require(reg.workspace.session(id))
        #expect(s.program.function(at: 0x3_0000_1000) != nil && s.program.resolve("helper") == 0x3_0000_1020)
    }

    @Test func rebasingPE32() throws {
        let nb: UInt64 = 0x2000_0000
        let url = try Self.write(Self.pe32(), "rebase32")
        defer { try? FileManager.default.removeItem(at: url) }
        let img = try Loader.load(url: url, options: LoadOptions(rawBase: nb))
        #expect(img.imageBase == nb)
        // HIGHLOW: the absolute operand of `call [__imp_GetTickCount]` now names the moved IAT slot.
        #expect(img.pointer(at: nb + 0x1002) == nb + 0x2040)
        #expect(img.readInteger(UInt32.self, at: nb + 0x1002) == UInt32(nb + 0x2040))
        #expect(img.readInteger(UInt32.self, at: nb + 0x1012) == UInt32(nb + 0x2040))
        #expect(img.boundImport(at: nb + 0x2040) == "KERNEL32.dll!GetTickCount")
        #expect(img.imports.contains { $0.site == .stub && $0.address == nb + 0x1010 }, "thunks found before rebasing still move")
        let p = Program(id: "pe32r", image: img, url: url)
        Analyzer(program: p).run()
        #expect(p.function(at: nb + 0x1000) != nil && p.resolve("f") == nb + 0x1000)
        #expect(p.function(at: nb + 0x1010)?.kind == .importStub)
    }

    @Test func rebaseRejections() throws {
        func error(_ bytes: [UInt8], _ base: UInt64) throws -> String? {
            let url = try Self.write(bytes, "reject")
            defer { try? FileManager.default.removeItem(at: url) }
            do {
                _ = try Loader.load(url: url, options: LoadOptions(rawBase: base))
                return nil
            } catch let e as SeeError {
                guard case .invalidArgument(_, let msg) = e else { return "wrong error \(e)" }
                return msg
            }
        }
        #expect(try error(Self.pe32(), 0x2000_0800)?.contains("not page aligned") == true)
        #expect(try error(Self.pe32(), 0xffff_f000)?.contains("leaves no room") == true, "PE32 must stay below 4 GiB")
        var stripped = Self.pe32()
        stripped[0x84 + 18] |= 0x01 // IMAGE_FILE_RELOCS_STRIPPED
        #expect(try error(stripped, 0x2000_0000)?.contains("relocations stripped") == true)
    }

    @Test func pe32DLL() throws {
        let img = try Self.load(Self.pe32(), "x86")
        #expect(img.architecture == .x86 && img.fileType == "PE32 DLL")
        #expect(img.languageID == "x86:LE:32:default:windows")
        #expect(img.entryPoints.isEmpty)
        #expect(img.pointer(at: Self.base32 + 0x1002) == Self.base32 + 0x2040, "HIGHLOW relocation")
        #expect(img.fixups.count == 3)
        #expect(img.imports.contains(ImportRef(name: "KERNEL32.dll!GetTickCount", library: "KERNEL32.dll", address: Self.base32 + 0x2040, site: .pointer)))
        #expect(img.imports.contains { $0.site == .stub && $0.address == Self.base32 + 0x1010 })
        #expect(img.symbols.map(\.name) == ["f"])
    }

    @Test func machines() throws {
        let arm = try Self.load(Self.peARM64(), "arm64")
        #expect(arm.architecture == .arm64)
        #expect(arm.languageID == "AARCH64:LE:64:v8A:windows")
        #expect(arm.imports.contains(ImportRef(name: "KERNEL32.dll!Sleep", library: "KERNEL32.dll", address: Self.base64 + 0x1000, site: .stub)))
        // ARMNT is mapped by ARM.opinion now (LoadByMachineTests); a machine no spec covers is refused.
        do {
            _ = try Self.load(Self.peARM64(machine: 0x9041), "m32r")
            Issue.record("expected unsupported")
        } catch let e as SeeError {
            guard case .unsupported(let msg) = e else { Issue.record("wrong error \(e)"); return }
            #expect(msg.contains("0x9041"))
        }
    }

    @Test func analysisAndDecompiler() throws {
        let p = try Self.analysed()
        #expect(p.status.phase == .complete)
        let main = Self.base64 + 0x1000, caller = Self.base64 + 0x1040, thunk = Self.base64 + 0x1030
        #expect(p.function(at: main) != nil)
        #expect(p.function(at: Self.base64 + 0x1020) != nil)
        #expect(p.function(at: thunk)?.kind == .importStub)
        #expect(p.callers(of: thunk).contains(caller))
        #expect(p.resolve("helper") == Self.base64 + 0x1020)
        let d = Decompiler(program: p)
        let out = try d.decompile(main)
        #expect(out.text.contains("GetTickCount"), "\(out.text)")
        #expect(out.text.contains("+ 7"), "\(out.text)")
    }

    @Test func openBinaryTool() async throws {
        let url = try Self.write(Self.pe64(), "tool")
        defer { try? FileManager.default.removeItem(at: url) }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let imps = try await reg.call("list_imports", arguments: ["binary_id": .string(id), "query": "GetTickCount"])
        let imports = try #require(imps.structured["imports"]?.arrayValue)
        #expect(imports.contains { $0["name"]?.stringValue == "KERNEL32.dll!GetTickCount" })
        let dec = try await reg.call("decompile", arguments: ["binary_id": .string(id), "address": "helper"])
        #expect(!dec.summary.isEmpty)
    }
}
