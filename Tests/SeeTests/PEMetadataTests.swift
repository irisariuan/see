import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools

/// Resources, load config (CFG, cookie), bound imports, the Rich header, incremental-linking
/// thunks, ARM64EC hybrid metadata, decorated no-return names and PDB names applied on open.
@Suite(.serialized) struct PEMetadataTests {
    typealias B = PETests.Bytes
    static let base: UInt64 = 0x1_4000_0000

    // MARK: Resource builder

    static func utf16z(_ s: String) -> [UInt8] { (Array(s.utf16) + [0]).flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] } }
    static func pad4(_ b: inout [UInt8]) { while b.count % 4 != 0 { b.append(0) } }

    /// One VS_VERSIONINFO-style block: (wLength, wValueLength, wType, key, padding, value, children).
    static func vblock(_ key: String, value: [UInt8], text: Bool, children: [[UInt8]] = []) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 6) + utf16z(key)
        pad4(&b)
        b += value
        for c in children { pad4(&b); b += c }
        let len = b.count, vlen = text ? value.count / 2 : value.count
        b[0] = UInt8(len & 0xff); b[1] = UInt8(len >> 8); b[2] = UInt8(vlen & 0xff); b[3] = UInt8(vlen >> 8); b[4] = text ? 1 : 0
        return b
    }

    static func versionResource() -> [UInt8] {
        var fixed = B(52)
        fixed.u32(0, 0xfeef_04bd); fixed.u32(4, 0x10000)
        fixed.u32(8, 0x0001_0002); fixed.u32(12, 0x0003_0004)   // 1.2.3.4
        fixed.u32(16, 0x0005_0000); fixed.u32(20, 0)            // 5.0.0.0
        fixed.u32(32, 0x40004); fixed.u32(36, 1)
        let strings = [("CompanyName", "Example Corp"), ("FileDescription", "Fixture app"), ("OriginalFilename", "app.exe")]
        let table = vblock("040904B0", value: [], text: true, children: strings.map { vblock($0.0, value: utf16z($0.1), text: true) })
        let sfi = vblock("StringFileInfo", value: [], text: true, children: [table])
        var tr = B(4); tr.u16(0, 0x0409); tr.u16(2, 0x04b0)
        let vfi = vblock("VarFileInfo", value: [], text: true, children: [vblock("Translation", value: tr.b, text: false)])
        return vblock("VS_VERSION_INFO", value: fixed.b, text: false, children: [sfi, vfi])
    }

    /// A .rsrc section at `rva` with one language (1033) per (type, id, data).
    static func rsrc(rva: UInt32, _ items: [(type: UInt32, id: UInt32, data: [UInt8])]) -> [UInt8] {
        let n = items.count
        let rootSize = 16 + n * 8
        let perType = (16 + 8) + (16 + 8) + 16 // name dir, lang dir, data entry
        let dataStart = rootSize + n * perType
        var out = [UInt8](repeating: 0, count: dataStart)
        func put32(_ o: Int, _ v: UInt32) { for i in 0..<4 { out[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
        func put16(_ o: Int, _ v: UInt16) { out[o] = UInt8(v & 0xff); out[o + 1] = UInt8(v >> 8) }
        put16(14, UInt16(n))
        var blobs: [Int] = []
        for (k, it) in items.enumerated() {
            pad4(&out)
            blobs.append(out.count)
            out += it.data
        }
        for (k, it) in items.enumerated() {
            let t = rootSize + k * perType
            put32(16 + k * 8, it.type); put32(20 + k * 8, 0x8000_0000 | UInt32(t))
            put16(t + 14, 1); put32(t + 16, it.id); put32(t + 20, 0x8000_0000 | UInt32(t + 24))
            put16(t + 24 + 14, 1); put32(t + 24 + 16, 1033); put32(t + 24 + 20, UInt32(t + 48))
            put32(t + 48, rva + UInt32(blobs[k])); put32(t + 52, UInt32(it.data.count)); put32(t + 56, 1200)
        }
        return out
    }

    // MARK: Rich header

    static func rich(_ entries: [(UInt16, UInt16, UInt32)], dos: [UInt8]) -> [UInt8] {
        func rol(_ v: UInt32, _ n: UInt32) -> UInt32 { let s = n & 31; return s == 0 ? v : (v << s) | (v >> (32 - s)) }
        let start = 0x40
        var key = UInt32(start)
        for i in 0..<start where !(0x3c...0x3f).contains(i) { key = key &+ rol(UInt32(dos[i]), UInt32(i)) }
        for e in entries { key = key &+ rol(UInt32(e.0) << 16 | UInt32(e.1), e.2) }
        var w: [UInt32] = [0x536e_6144 ^ key, key, key, key]
        for e in entries { w += [(UInt32(e.0) << 16 | UInt32(e.1)) ^ key, e.2 ^ key] }
        w += [0x6863_6952, key]
        return w.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> (8 * UInt32($0))) } }
    }

    // MARK: Fixture

    /// x86-64 EXE: an incremental-linking table at 0x1000 (three `jmp rel32` to 0x1020, 0x1030,
    /// 0x1040), entry and the export `DoWork` pointing into it; 0x1020 calls ExitProcess through
    /// the IAT; 0x1050 is known only from the CFG function table. Load config with a security
    /// cookie, CFG check slot and a 5-byte-stride CFG table; bound imports; .rsrc with version
    /// info, a manifest, a string table and an icon group; a Rich header.
    static func image() -> [UInt8] {
        var text = B(0x60)
        for (k, target) in [0x1020, 0x1030, 0x1040].enumerated() {
            text.u8(k * 5, 0xe9); text.u32(k * 5 + 1, UInt32(target - (0x1000 + k * 5 + 5)))
        }
        text.raw(0x20, [0x48, 0x83, 0xec, 0x28, 0x31, 0xc9, 0xe8])           // sub rsp,28; xor ecx,ecx; call thunk
        text.u32(0x27, UInt32(0x1058 - 0x102b))
        text.raw(0x2b, [0x48, 0x83, 0xc4, 0x28, 0xc3])                        // (unreachable) add rsp,28; ret
        text.raw(0x58, [0xff, 0x25]); text.u32(0x5a, UInt32(0x2060 - 0x105e)) // thunk: jmp [rip+IAT ExitProcess]
        text.u8(0x30, 0xc3); text.u8(0x40, 0xc3); text.u8(0x50, 0xc3)
        var rd = B(0x400) // .rdata at 0x2000
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        rd.u32(at(0x2000), 0x2040); rd.u32(at(0x200c), 0x2090); rd.u32(at(0x2010), 0x2060)
        rd.u64(at(0x2040), 0x2080); rd.u64(at(0x2060), 0x2080)
        rd.str(at(0x2082), "ExitProcess"); rd.str(at(0x2090), "KERNEL32.dll")
        // Export directory: DoWork → 0x1005 (the second thunk).
        rd.u32(at(0x20b0 + 16), 1); rd.u32(at(0x20b0 + 20), 1); rd.u32(at(0x20b0 + 24), 1)
        rd.u32(at(0x20b0 + 28), 0x20f0); rd.u32(at(0x20b0 + 32), 0x20f4); rd.u32(at(0x20b0 + 36), 0x20f8)
        rd.u32(at(0x20f0), 0x1005); rd.u32(at(0x20f4), 0x20e0); rd.u16(at(0x20f8), 0); rd.str(at(0x20e0), "DoWork")
        // Load config (64-bit, Size 0x140).
        let lc = 0x2100
        rd.u32(at(lc), 0x140)
        rd.u64(at(lc + 0x58), base + 0x2300)                    // SecurityCookie
        rd.u64(at(lc + 0x70), base + 0x2308)                    // GuardCFCheckFunctionPointer
        rd.u64(at(lc + 0x80), base + 0x2320); rd.u64(at(lc + 0x88), 2) // GuardCFFunctionTable, count
        rd.u32(at(lc + 0x90), 0x10500 | (1 << 28))              // CF_INSTRUMENTED | FUNCTION_TABLE_PRESENT | LONGJUMP, stride 5
        rd.u32(at(0x2320), 0x1050); rd.u8(at(0x2324), 0)
        rd.u32(at(0x2325), 0x1020); rd.u8(at(0x2329), 1)
        // Bound imports at 0x2340.
        rd.u32(at(0x2340), 0x1234_5678); rd.u16(at(0x2344), 0x20); rd.u16(at(0x2346), 1)
        rd.u32(at(0x2348), 0x0abc_def0); rd.u16(at(0x234c), 0x30)
        rd.str(at(0x2360), "KERNEL32.dll"); rd.str(at(0x2370), "NTDLL.dll")

        var strings = [UInt8]()
        for i in 0..<16 {
            let s = i == 1 ? "Hello" : ""
            strings += [UInt8(s.utf16.count), 0] + Array(s.utf16).flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] }
        }
        var group = B(20)
        group.u16(2, 1); group.u16(4, 1)
        group.u8(6, 32); group.u8(7, 32); group.u16(10, 1); group.u16(12, 32); group.u32(14, 1234); group.u16(18, 1)
        let manifest = Array("<assembly manifestVersion=\"1.0\"/>".utf8)
        let res = rsrc(rva: 0x4000, [(16, 1, versionResource()), (24, 1, manifest), (6, 1, strings), (14, 101, group.b)])
        var rs = B(res.count); rs.raw(0, res)

        var out = PETests.makePE(machine: 0x8664, is64: true, base: base, characteristics: 0x22, subsystem: 2, entry: 0x1000, sections: [
            PETests.Sec(name: ".text", rva: 0x1000, vsize: 0x60, chars: PETests.codeChars, data: text),
            PETests.Sec(name: ".rdata", rva: 0x2000, vsize: 0x400, chars: PETests.rdataChars, data: rd),
            PETests.Sec(name: ".rsrc", rva: 0x4000, vsize: UInt32(res.count), chars: PETests.rdataChars, data: rs),
        ], dirs: [0: (0x20b0, 0x60), 1: (0x2000, 40), 2: (0x4000, UInt32(res.count)), 10: (0x2100, 0x140), 11: (0x2340, 0x40), 12: (0x2060, 16)])
        out.replaceSubrange(0x40..<0x68, with: rich([(0x0105, 30795, 12), (0x0102, 30795, 1)], dos: out))
        return out
    }

    @Test func metadataDecoded() throws {
        let url = try PETests.write(Self.image(), "meta")
        defer { try? FileManager.default.removeItem(at: url) }
        let m = try #require(PELoader.metadata(file: try MappedFile(url: url)))
        // Rich header
        let r = try #require(m.rich)
        #expect(r.checksumValid)
        #expect(r.entries.map(\.product) == ["Utc1900_CPP", "Linker1400"] && r.entries.map(\.count) == [12, 1])
        // Load config
        let lc = try #require(m.loadConfig)
        #expect(lc.securityCookie == Self.base + 0x2300 && lc.guardCFCheckFunctionPointer == Self.base + 0x2308)
        #expect(lc.guardCFFunctions == [Self.base + 0x1050, Self.base + 0x1020] && lc.guardCFFunctionFlags == [0, 1])
        #expect(lc.guardFlagNames.contains("CF_FUNCTION_TABLE_PRESENT") && lc.guardFlagNames.contains("CF_LONGJUMP_TABLE_PRESENT"))
        // Bound imports
        #expect(m.boundImports == [.init(dll: "KERNEL32.dll", timeDateStamp: 0x1234_5678, forwarders: ["NTDLL.dll"])])
        // Resources
        #expect(m.resources.map(\.type) == ["VERSION", "MANIFEST", "STRING", "GROUP_ICON"])
        #expect(m.resources.allSatisfy { $0.language == 1033 })
        let v = try #require(m.version)
        #expect(v.fileVersion == "1.2.3.4" && v.productVersion == "5.0.0.0")
        #expect(v.strings == ["CompanyName": "Example Corp", "FileDescription": "Fixture app", "OriginalFilename": "app.exe"])
        #expect(v.stringTable == "040904B0" && v.translations == [0x0409_04b0])
        #expect(m.manifest == "<assembly manifestVersion=\"1.0\"/>")
        #expect(m.strings == [1: "Hello"])
        #expect(m.icons == [.init(group: "#101", id: 1, width: 32, height: 32, bitCount: 32, size: 1234)])
    }

    @Test func loaderUsesLoadConfigAndIncrementalThunks() throws {
        let img = try PETests.load(Self.image(), "meta-load")
        let b = Self.base
        // CFG-only function and the thunk table entries/targets are function starts.
        for a in [0x1000, 0x1005, 0x100a, 0x1020, 0x1030, 0x1040, 0x1050] { #expect(img.functionStarts.contains(b + UInt64(a)), "\(a)") }
        #expect(img.symbols.contains { $0.name == "__security_cookie" && $0.address == b + 0x2300 })
        #expect(img.symbols.contains { $0.name == "__guard_check_icall_fptr" && $0.address == b + 0x2308 })
        #expect(img.symbols.contains { $0.name == "_load_config_used" && $0.address == b + 0x2100 })
        // The export at the thunk names its target too.
        #expect(img.symbols.contains { $0.name == "DoWork" && $0.address == b + 0x1030 && !$0.isExported }, "\(img.symbols)")

        let p = Program(id: "pe-meta", image: img, url: img.file.url)
        Analyzer(program: p).run()
        let stub = try #require(p.functions().first { $0.kind == .importStub && $0.importName == "KERNEL32.dll!ExitProcess" })
        #expect(stub.isNoReturn, "ExitProcess is matched through the DLL!name import")
        let f = try #require(p.function(at: b + 0x1020))
        #expect(f.blocks.reduce(0) { $0 + $1.lengths.count } == 3, "decoding stops after the no-return call")
    }

    @Test func decoratedNoReturnNames() {
        for n in ["KERNEL32.dll!ExitProcess", "__imp_ExitProcess", "_ExitProcess@4", "__imp__ExitProcess@4", "?terminate@@YAXXZ",
                  "api-ms-win-crt-runtime-l1-1-0.dll!_invalid_parameter_noinfo_noreturn", "ntdll.dll!RtlExitUserProcess",
                  "@__fastfail@4"] {
            #expect(Analyzer.isNoReturn(importName: n), "\(n)")
        }
        #expect(!Analyzer.isNoReturn(importName: "KERNEL32.dll!GetTickCount"))
        #expect(!Analyzer.isNoReturn(importName: "?foo@bar@@YAXXZ"))
        #expect(Analyzer.windowsBaseName("?terminate@std@@YAXXZ") == "std::terminate")
    }

    // MARK: ARM64EC

    /// AMD64-machine image with CHPE metadata: 0x1000–0x1010 ARM64EC code (`ret`), 0x1010–0x1020
    /// x64 code (`ret`); the CFG table lists both.
    static func arm64ec() -> [UInt8] {
        var text = B(0x20)
        text.u32(0, 0xd65f_03c0); text.u8(0x10, 0xc3)
        var rd = B(0x300)
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        let lc = 0x2000
        rd.u32(at(lc), 0x140)
        rd.u64(at(lc + 0x80), base + 0x2200); rd.u64(at(lc + 0x88), 2)
        rd.u32(at(lc + 0x90), 0x500)
        rd.u64(at(lc + 0xc8), base + 0x2240)                 // CHPEMetadataPointer
        rd.u32(at(0x2200), 0x1000); rd.u32(at(0x2204), 0x1010)
        // IMAGE_ARM64EC_METADATA: version 1, code map at 0x2280 (2 entries), dispatch_call slot.
        rd.u32(at(0x2240), 1); rd.u32(at(0x2244), 0x2280); rd.u32(at(0x2248), 2)
        rd.u32(at(0x2240 + 12 + 4 * 4), 0x22c0)              // __os_arm64x_dispatch_call
        rd.u32(at(0x2280), 0x1000 | 1); rd.u32(at(0x2284), 0x10)
        rd.u32(at(0x2288), 0x1010 | 2); rd.u32(at(0x228c), 0x10)
        return PETests.makePE(machine: 0x8664, is64: true, base: base, characteristics: 0x22, subsystem: 3, entry: 0, sections: [
            PETests.Sec(name: ".text", rva: 0x1000, vsize: 0x20, chars: PETests.codeChars, data: text),
            PETests.Sec(name: ".rdata", rva: 0x2000, vsize: 0x300, chars: PETests.rdataChars, data: rd),
        ], dirs: [10: (0x2000, 0x140)])
    }

    @Test func arm64ecHybridViews() throws {
        let bytes = Self.arm64ec()
        let x64 = try PETests.load(bytes, "ec")
        #expect(x64.architecture == .x86_64 && x64.fileType.contains("(ARM64EC)"))
        #expect(x64.functionStarts == [Self.base + 0x1010])
        #expect(x64.symbols.contains { $0.name == "__os_arm64x_dispatch_call" && $0.address == Self.base + 0x22c0 })
        let m = try #require(PELoader.metadata(buf: bytes.withUnsafeBytes { UnsafeRawBufferPointer(start: $0.baseAddress, count: $0.count) }))
        #expect(m.hybrid?.codeRanges.map(\.kind) == [.arm64ec, .x64])

        let url = try PETests.write(bytes, "ec-arm")
        defer { try? FileManager.default.removeItem(at: url) }
        let arm = try Loader.load(url: url, options: LoadOptions(architecture: .arm64))
        #expect(arm.architecture == .arm64 && arm.languageID.hasPrefix("AARCH64") && arm.fileType.contains("ARM64 view"))
        #expect(arm.functionStarts == [Self.base + 0x1000])
    }

    // MARK: PDB on open

    @Test func pdbNamesAppliedOnOpen() async throws {
        let d = try PDBTests.dir(exe: PDBTests.pePDB(), pdb: PDBTests.pdb())
        defer { try? FileManager.default.removeItem(at: d) }
        let ws = Workspace(projectsDirectory: nil, applyPDB: true)
        let s = try ws.open(path: d.appendingPathComponent("app.exe").path, analyze: false)
        Analyzer(program: s.program).run()
        #expect(s.program.resolve("compute") == PDBTests.base + 0x1020)
        #expect(s.program.resolve("g_counter") == PDBTests.base + 0x3000)

        let off = Workspace(projectsDirectory: nil, applyPDB: false)
        let s2 = try off.open(path: d.appendingPathComponent("app.exe").path, analyze: false)
        Analyzer(program: s2.program).run()
        #expect(s2.program.resolve("compute") == nil)
    }
}
