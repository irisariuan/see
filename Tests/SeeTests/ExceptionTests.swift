import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// Native exception handling: Itanium LSDAs from binaries clang builds at test time (a linked
/// Mach-O with compact unwind, x86-64 and AArch64 ELF objects), Windows x64 SEH scope tables and
/// `__CxxFrameHandler3` FuncInfo and ARM64 `.xdata` from PEs built byte by byte.
@Suite(.serialized) struct ExceptionTests {
    static let source = """
    struct E { virtual ~E(); int v = 3; };
    E::~E() {}
    struct F : E { };
    struct Guard { ~Guard(); };
    Guard::~Guard() { asm volatile(""); }
    extern "C" int thrower(int x);
    extern "C" int work(int x) {
        try { return thrower(x); }
        catch (F &f) { return 1; }
        catch (E &e) { return e.v; }
        catch (...) { return -1; }
    }
    extern "C" int cleanup(int x) { Guard g; return thrower(x) + 1; }
    extern "C" int thrower(int x) { if (x) throw F(); return 0; }
    int main(int argc, char **) { return work(argc) + cleanup(0); }
    """

    static func compile(_ args: [String], output: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-eh-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("eh.cpp")
        try source.write(to: src, atomically: true, encoding: .utf8)
        let out = dir.appendingPathComponent(output)
        if FileManager.default.fileExists(atPath: out.path) { return out }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang++", "-std=c++17", "-O1", "-fno-inline"] + args + [src.path, "-o", out.path]
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang++ failed: \(args)") }
        return out
    }

    static let clangAvailable: Bool = (try? compile(["-c"], output: "probe.o")) != nil

    static func symbol(_ image: LoadedImage, _ name: String) -> Address? {
        image.symbols.first { $0.name == name || $0.name == "_" + name }?.address
    }

    /// The shared shape of `work` and `cleanup` on every Itanium target.
    static func checkItanium(_ image: LoadedImage, file: String) throws {
        let t = image.exceptionTables
        let work = try #require(symbol(image, "work"), "\(file): no work symbol")
        let info = try #require(t.function(at: work), "\(file): no EH info for work; have \(t.functions.map(\.start.hex))")
        #expect(info.scheme == .itanium)
        #expect(info.lsda != nil, "\(file)")
        #expect(info.personalityName?.contains("gxx_personality_v0") == true, "\(file): personality \(info.personalityName ?? "nil")")
        let region = try #require(info.regions.first { $0.handlers.contains { $0.kind == .catch } }, "\(file): regions \(info.regions)")
        let kinds = region.handlers.map(\.kind)
        #expect(kinds == [.catch, .catch, .catchAll], "\(file): \(kinds)")
        let types = region.handlers.compactMap { ExceptionText.typeName($0.typeName) }
        #expect(types == ["F", "E"], "\(file): \(region.handlers.map { $0.typeName ?? "nil" })")
        let pad = try #require(region.landingPad)
        #expect(info.range.contains(pad))
        #expect(region.start >= work && region.end <= info.end)
        // cleanup(): a cleanup-only landing pad (Guard's destructor).
        let cl = try #require(symbol(image, "cleanup"))
        let ci = try #require(t.function(at: cl), "\(file): no EH info for cleanup")
        #expect(ci.regions.contains { $0.handlers.map(\.kind) == [.cleanup] }, "\(file): \(ci.regions)")
        #expect(t.descentRoots[work]?.contains(pad) == true)
    }

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func machOCompactUnwindAndLSDA() throws {
        let url = try Self.compile([], output: "eh-macho")
        let image = try Loader.load(url: url)
        try Self.checkItanium(image, file: "mach-o")
        let t = image.exceptionTables
        let work = try #require(Self.symbol(image, "work"))
        #expect(t.function(at: work)?.source == "unwind_info")
        // Compact unwind doubles as a function-start table.
        #expect(t.functionStarts.contains(work))
        #expect(t.functionStarts.contains(try #require(Self.symbol(image, "main"))))
    }

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func elfObjects() throws {
        for (target, name) in [("x86_64-linux-gnu", "eh-x86_64.o"), ("aarch64-linux-gnu", "eh-aarch64.o")] {
            let url = try Self.compile(["--target=\(target)", "-c", "-fPIC"], output: name)
            let image = try Loader.load(url: url)
            try Self.checkItanium(image, file: target)
            #expect(image.exceptionTables.function(at: try #require(Self.symbol(image, "work")))?.source == "eh_frame")
        }
    }

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func analysisListingCFGAndPseudocode() throws {
        let url = try Self.compile([], output: "eh-macho-analysis")
        let image = try Loader.load(url: url)
        let p = Program(id: "eh", image: image, url: url)
        Analyzer(program: p).run()
        let work = try #require(Self.symbol(image, "work"))
        let info = try #require(p.exceptionInfo(for: work))
        let region = try #require(info.regions.first { $0.landingPad != nil && $0.handlers.contains { $0.kind == .catch } })
        let pad = try #require(region.landingPad)
        // The landing pad is a block of `work`, not dead code and not its own function.
        let f = try #require(p.function(at: work))
        #expect(f.blocks.contains { $0.start == pad }, "landing pad \(pad.hex) not in \(f.blocks.map(\.start.hex))")
        #expect(p.function(at: pad) == nil)
        // Listing notes and CFG exception edges.
        #expect(p.exceptionNotes(at: region.start).contains { $0.hasPrefix("try {") })
        #expect(p.exceptionNotes(at: pad).contains { $0.contains("landing pad") && $0.contains("catch (F)") })
        #expect(p.exceptionEdges(of: f).contains { $0.to == pad })
        let ann = FunctionGraphAnnotations()
        let g = GraphExporter.cfg(f, program: p, annotations: ann, includeCode: false)
        #expect(g.edges.contains { $0.kind == "exception" && $0.to == pad.hex })
        // Pseudocode: both backends get a try/catch wrapper (or the structured comment).
        let d = Decompiler(program: p)
        for backend in d.availableBackends where backend == "ghidra" || backend == "native" {
            let out = try d.decompile(work, backend: backend)
            #expect(out.text.contains("try") && out.text.contains("catch (F)") && out.text.contains("catch (...)"),
                    "\(backend):\n\(out.text)")
        }
    }

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func toolAndCLI() async throws {
        let url = try Self.compile([], output: "eh-macho-tool")
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let opened = try await reg.call("open_binary", arguments: ["path": .string(url.path), "wait_seconds": 60])
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        let r = try await reg.call("exception_info", arguments: ["binary_id": .string(id), "address": "work"])
        #expect(r.structured["scheme"]?.stringValue == "itanium", "\(r.structured)")
        let regions = try #require(r.structured["regions"]?.arrayValue)
        #expect(regions.contains { $0["handlers"]?.arrayValue?.contains { $0["text"]?.stringValue == "catch (F)" } == true }, "\(r.structured)")
        let all = try await reg.call("exception_info", arguments: ["binary_id": .string(id)])
        #expect((all.structured["functions"]?.arrayValue?.count ?? 0) >= 2, "\(all.structured)")
    }

    // MARK: Windows (byte-built PEs)

    /// x64 PE: `seh` uses `__C_specific_handler` (a `__try/__except` with a filter function and a
    /// `__try/__finally`), `cxx` uses `__CxxFrameHandler3` (one try block, `catch (Widget&)` and
    /// `catch (...)` funclets), reached through `jmp [IAT]` thunks.
    static func pe64() -> [UInt8] {
        typealias B = PETests.Bytes
        var text = B(0x200) // .text at 0x1000
        // 0x1000 seh: 0x1000-0x1040, body full of nops, ret at 0x103f
        for i in 0..<0x40 { text.u8(i, 0x90) }
        text.u8(0x3f, 0xc3)
        // 0x1080 cxx: 0x1080-0x10c0
        for i in 0x80..<0xc0 { text.u8(i, 0x90) }
        text.u8(0xbf, 0xc3)
        text.u8(0xd0, 0xc3) // 0x10d0 catch funclet 1
        text.u8(0xe0, 0xc3) // 0x10e0 catch funclet 2
        text.u8(0xf0, 0xc3) // 0x10f0 SEH filter
        text.u8(0x100, 0xc3) // 0x1100 __finally funclet
        // 0x1180 thunk → __C_specific_handler, 0x1190 thunk → __CxxFrameHandler3
        text.raw(0x180, [0xff, 0x25]); text.u32(0x182, UInt32(0x2060 - 0x1186))
        text.raw(0x190, [0xff, 0x25]); text.u32(0x192, UInt32(0x2068 - 0x1196))

        var rd = B(0x400) // .rdata at 0x2000
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        // Imports: VCRUNTIME140.dll { __C_specific_handler, __CxxFrameHandler3 }
        rd.u32(at(0x2000), 0x2040); rd.u32(at(0x200c), 0x20a0); rd.u32(at(0x2010), 0x2060)
        rd.u64(at(0x2040), 0x2080); rd.u64(at(0x2048), 0x20c0)
        rd.u64(at(0x2060), 0x2080); rd.u64(at(0x2068), 0x20c0)
        rd.str(at(0x2082), "__C_specific_handler")
        rd.str(at(0x20a0), "VCRUNTIME140.dll")
        rd.str(at(0x20c2), "__CxxFrameHandler3")
        // UNWIND_INFO for seh at 0x2100: version 1, UNW_FLAG_EHANDLER|UHANDLER, 0 codes.
        rd.u8(at(0x2100), 0x01 | (0x3 << 3)); rd.u32(at(0x2104), 0x1180)
        rd.u32(at(0x2108), 2) // scope table
        rd.u32(at(0x210c), 0x1004); rd.u32(at(0x2110), 0x1010); rd.u32(at(0x2114), 0x10f0); rd.u32(at(0x2118), 0x1020)
        rd.u32(at(0x211c), 0x1024); rd.u32(at(0x2120), 0x1030); rd.u32(at(0x2124), 0x1100); rd.u32(at(0x2128), 0)
        // UNWIND_INFO for cxx at 0x2140 → FuncInfo at 0x2180.
        rd.u8(at(0x2140), 0x01 | (0x3 << 3)); rd.u32(at(0x2144), 0x1190); rd.u32(at(0x2148), 0x2180)
        // FuncInfo: magic, maxState 1, unwind map, 1 try block @0x21c0, 3 IP map entries @0x21e0.
        rd.u32(at(0x2180), 0x1993_0522); rd.u32(at(0x2184), 1)
        rd.u32(at(0x218c), 1); rd.u32(at(0x2190), 0x21c0); rd.u32(at(0x2194), 3); rd.u32(at(0x2198), 0x21e0)
        // TryBlockMapEntry: tryLow 0, tryHigh 0, catchHigh 1, 2 catches @0x2200.
        rd.u32(at(0x21c0), 0); rd.u32(at(0x21c4), 0); rd.u32(at(0x21c8), 1); rd.u32(at(0x21cc), 2); rd.u32(at(0x21d0), 0x2200)
        // IP map: 0x1080 → -1, 0x1088 → 0, 0x10a0 → -1.
        rd.u32(at(0x21e0), 0x1080); rd.u32(at(0x21e4), UInt32(bitPattern: -1))
        rd.u32(at(0x21e8), 0x1088); rd.u32(at(0x21ec), 0)
        rd.u32(at(0x21f0), 0x10a0); rd.u32(at(0x21f4), UInt32(bitPattern: -1))
        // HandlerType[2]: catch (Widget&) → 0x10d0, catch (...) → 0x10e0.
        rd.u32(at(0x2200), 8); rd.u32(at(0x2204), 0x2240); rd.u32(at(0x2208), 0x28); rd.u32(at(0x220c), 0x10d0)
        rd.u32(at(0x2214), 0x40); rd.u32(at(0x2218), 0); rd.u32(at(0x221c), 0); rd.u32(at(0x2220), 0x10e0)
        // TypeDescriptor: vftable, spare, ".?AVWidget@@".
        rd.str(at(0x2250), ".?AVWidget@@")
        // UNWIND_INFO for the funclets at 0x2280 (no handler).
        rd.u8(at(0x2280), 0x01)

        var pdata = B(0x60) // .pdata at 0x3000
        let entries: [(UInt32, UInt32, UInt32)] = [(0x1000, 0x1040, 0x2100), (0x1080, 0x10c0, 0x2140),
                                                    (0x10d0, 0x10d1, 0x2280), (0x10e0, 0x10e1, 0x2280),
                                                    (0x10f0, 0x10f1, 0x2280), (0x1100, 0x1101, 0x2280)]
        for (i, e) in entries.enumerated() { pdata.u32(i * 12, e.0); pdata.u32(i * 12 + 4, e.1); pdata.u32(i * 12 + 8, e.2) }
        return PETests.makePE(machine: 0x8664, is64: true, base: PETests.base64, characteristics: 0x22, subsystem: 3, entry: 0x1000,
                              sections: [.init(name: ".text", rva: 0x1000, vsize: 0x200, chars: PETests.codeChars, data: text),
                                         .init(name: ".rdata", rva: 0x2000, vsize: 0x400, chars: PETests.rdataChars, data: rd),
                                         .init(name: ".pdata", rva: 0x3000, vsize: 0x60, chars: PETests.rdataChars, data: pdata)],
                              dirs: [1: (0x2000, 0x28), 3: (0x3000, 0x48), 12: (0x2060, 0x18)])
    }

    @Test func windowsX64SEHAndCxx() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-eh-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("eh64.exe")
        try Data(Self.pe64()).write(to: url)
        let image = try Loader.load(url: url)
        let base = PETests.base64
        let t = image.exceptionTables
        let seh = try #require(t.function(at: base + 0x1000), "functions: \(t.functions.map(\.start.hex)) warnings: \(t.warnings)")
        #expect(seh.scheme == .seh)
        #expect(seh.personalityName?.contains("C_specific_handler") == true, "\(seh.personalityName ?? "nil")")
        #expect(seh.regions.count == 2)
        let ex = try #require(seh.regions.first)
        #expect(ex.start == base + 0x1004 && ex.end == base + 0x1010)
        #expect(ex.handlers.first?.kind == .except && ex.handlers.first?.filter == base + 0x10f0 && ex.handlers.first?.address == base + 0x1020)
        #expect(seh.regions[1].handlers.first?.kind == .finally && seh.regions[1].handlers.first?.address == base + 0x1100)
        // The __except body is a descent root of `seh`; the filter and __finally are funclets.
        #expect(t.descentRoots[base + 0x1000] == [base + 0x1020])
        #expect(t.functionStarts.contains(base + 0x10f0) && t.functionStarts.contains(base + 0x1100))
        #expect(t.function(at: base + 0x1100)?.parent == base + 0x1000)

        let cxx = try #require(t.function(at: base + 0x1080))
        #expect(cxx.scheme == .msvcCXX)
        #expect(cxx.lsda == base + 0x2180)
        let r = try #require(cxx.regions.first)
        #expect(r.start == base + 0x1088 && r.end == base + 0x10a0 && r.states == 0...0)
        #expect(r.handlers.map(\.kind) == [.catch, .catchAll])
        #expect(ExceptionText.describe(r.handlers[0]) == "catch (Widget&)")
        #expect(r.handlers[0].address == base + 0x10d0)
        #expect(t.function(at: base + 0x10d0)?.parent == base + 0x1080)

        // Analysis: the __except body joins `seh`; the listing shows the try ranges.
        let p = Program(id: "eh64", image: image, url: url)
        Analyzer(program: p).run()
        #expect(p.function(at: base + 0x1000)?.blocks.contains { $0.start == base + 0x1020 } == true)
        #expect(p.function(at: base + 0x10d0) != nil)
        #expect(p.exceptionNotes(at: base + 0x1088).contains { $0.contains("catch (Widget&)") })
        #expect(p.exceptionNotes(at: base + 0x10d0).contains { $0.contains("funclet") })
    }

    /// ARM64 PE: an `.xdata` record with the X bit and a scope table for `__C_specific_handler`.
    @Test func windowsARM64Xdata() throws {
        typealias B = PETests.Bytes
        var text = B(0x100)
        for i in stride(from: 0, to: 0x40, by: 4) { text.u32(i, 0xd503_201f) } // nop
        text.u32(0x3c, 0xd65f_03c0) // ret
        text.u32(0x80, 0xd65f_03c0) // 0x1080 filter
        var rd = B(0x200)
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        // xdata at 0x2100: FunctionLength 0x10 words, X=1, E=1 (no epilog scopes), 1 code word.
        rd.u32(at(0x2100), 0x10 | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 27))
        rd.u32(at(0x2104), 0xe4e4_e4e4)
        rd.u32(at(0x2108), 0x1080 + 0) // handler RVA: a local routine (no name) → scheme guessed
        rd.u32(at(0x210c), 1)
        rd.u32(at(0x2110), 0x1008); rd.u32(at(0x2114), 0x1020); rd.u32(at(0x2118), 1); rd.u32(at(0x211c), 0x1030)
        var pdata = B(0x10)
        pdata.u32(0, 0x1000); pdata.u32(4, 0x2100)
        let bytes = PETests.makePE(machine: 0xaa64, is64: true, base: PETests.base64, characteristics: 0x22, subsystem: 3, entry: 0x1000,
                                   sections: [.init(name: ".text", rva: 0x1000, vsize: 0x100, chars: PETests.codeChars, data: text),
                                              .init(name: ".rdata", rva: 0x2000, vsize: 0x200, chars: PETests.rdataChars, data: rd),
                                              .init(name: ".pdata", rva: 0x3000, vsize: 0x10, chars: PETests.rdataChars, data: pdata)],
                                   dirs: [3: (0x3000, 0x8)])
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-eh-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("eharm64.exe")
        try Data(bytes).write(to: url)
        let image = try Loader.load(url: url)
        let f = try #require(image.exceptionTables.function(at: PETests.base64 + 0x1000), "\(image.exceptionTables.warnings)")
        #expect(f.end == PETests.base64 + 0x1040)
        #expect(f.scheme == .seh)
        let h = try #require(f.regions.first?.handlers.first)
        #expect(h.kind == .except && h.filterConstant == 1 && h.address == PETests.base64 + 0x1030)
        #expect(ExceptionText.describe(h) == "__except (EXCEPTION_EXECUTE_HANDLER)")
    }

    // MARK: Pseudocode wrapper (unit)

    @Test func pseudocodeWrapperNestsAndFallsBack() {
        func line(_ indent: Int, _ text: String, _ a: Address?) -> CodeLine {
            CodeLine(indent: indent, tokens: [CodeToken(kind: .text, text: text, address: a)])
        }
        let region = EHTryRegion(start: 0x10, end: 0x20, landingPad: 0x40,
                                 handlers: [EHHandler(kind: .catch, address: 0x40, typeName: "_ZTI1E"), EHHandler(kind: .cleanup, address: 0x40)])
        let info = FunctionEHInfo(start: 0, end: 0x50, scheme: .itanium, source: "eh_frame", regions: [region])
        var fn = DecompiledFunction(address: 0, name: "f", backend: "test",
                                    lines: [line(0, "int f(void) {", nil), line(4, "a = 1;", 0x8), line(4, "b = g();", 0x14),
                                            line(4, "c = h();", 0x18), line(4, "return c;", 0x28), line(0, "}", nil)],
                                    ir: nil, warnings: [], dependencies: [], elapsed: 0)
        ExceptionPseudocode.apply(&fn, info: info)
        let text = fn.text
        #expect(text.contains("    try {\n        b = g();\n        c = h();\n    }\n    catch (E) {"), "\(text)")
        #expect(text.contains("landing pad 0x40"), "\(text)")
        // A region whose lines do not nest (crosses a brace) becomes a comment.
        var bad = DecompiledFunction(address: 0, name: "f", backend: "test",
                                     lines: [line(0, "int f(void) {", nil), line(4, "if (x) {", 0x14), line(8, "y();", 0x30), line(4, "}", nil), line(0, "}", nil)],
                                     ir: nil, warnings: [], dependencies: [], elapsed: 0)
        ExceptionPseudocode.apply(&bad, info: info)
        #expect(bad.text.contains("// try 0x10–0x20"), "\(bad.text)")
        #expect(!bad.text.contains("try {"))
    }

    // MARK: FH4, exception directory, x86 SEH

    static func write(_ bytes: [UInt8], _ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-eh-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try Data(bytes).write(to: url)
        return url
    }

    /// FH4 compressed unsigned integer (the encoder side of `fh4Unsigned`).
    static func fh4(_ v: UInt32) -> [UInt8] {
        func le(_ x: UInt32, _ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: x >> (8 * UInt32($0))) } }
        if v < 1 << 7 { return le(v << 1, 1) }
        if v < 1 << 14 { return le(v << 2 | 1, 2) }
        if v < 1 << 21 { return le(v << 3 | 3, 3) }
        if v < 1 << 28 { return le(v << 4 | 7, 4) }
        return [0x0f] + le(v, 4)
    }

    static func le32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: v >> (8 * UInt32($0))) } }

    /// x64 PE whose function uses `__CxxFrameHandler4`; the RUNTIME_FUNCTION table lives in
    /// `.rdata` (exception directory only, no `.pdata` section).
    static func peFH4() -> [UInt8] {
        typealias B = PETests.Bytes
        var text = B(0x200)
        for i in 0..<0x40 { text.u8(i, 0x90) }
        text.u8(0x3f, 0xc3)
        text.u8(0xd0, 0xc3); text.u8(0xe0, 0xc3); text.u8(0x100, 0xc3)
        text.raw(0x190, [0xff, 0x25]); text.u32(0x192, UInt32(0x2060 - 0x1196))
        var rd = B(0x400)
        func at(_ rva: Int) -> Int { rva - 0x2000 }
        rd.u32(at(0x2000), 0x2040); rd.u32(at(0x200c), 0x20a0); rd.u32(at(0x2010), 0x2060)
        rd.u64(at(0x2040), 0x2080); rd.u64(at(0x2060), 0x2080)
        rd.str(at(0x2082), "__CxxFrameHandler4")
        rd.str(at(0x20a0), "VCRUNTIME140.dll")
        rd.u8(at(0x2100), 0x01 | (0x3 << 3)); rd.u32(at(0x2104), 0x1190); rd.u32(at(0x2108), 0x2180)
        rd.u8(at(0x2280), 0x01)
        // FuncInfo4: header UnwindMap|TryBlockMap, then the three displacements.
        rd.raw(at(0x2180), [0x18] + le32(0x21c0) + le32(0x21d0) + le32(0x21e0))
        // Unwind map: 1 entry, type 3 (RVA) → cleanup funclet 0x1100.
        rd.raw(at(0x21c0), fh4(1) + fh4(3) + le32(0x1100))
        // Try map: 1 block, states 0...0, catchHigh 1, handlers at 0x2200.
        rd.raw(at(0x21d0), fh4(1) + fh4(0) + fh4(0) + fh4(1) + le32(0x2200))
        // IP-to-state: +0 → -1, +8 → 0, +0x18 → -1 (states stored + 1).
        rd.raw(at(0x21e0), fh4(3) + fh4(0) + fh4(0) + fh4(8) + fh4(1) + fh4(0x18) + fh4(0))
        // Handlers: catch (Widget&) (adjectives, type, catch object) → 0x10d0; catch (...) → 0x10e0.
        rd.raw(at(0x2200), fh4(2) + [0x07] + fh4(8) + le32(0x2240) + fh4(0x28) + le32(0x10d0)
               + [0x01] + fh4(0x40) + le32(0x10e0))
        rd.str(at(0x2250), ".?AVWidget@@")
        // Compressed integers of every length, for fh4Unsigned.
        rd.raw(at(0x2380), fh4(5) + fh4(300) + fh4(0x12345) + fh4(0x123_4567) + fh4(0xdead_beef))
        // RUNTIME_FUNCTIONs inside .rdata.
        let entries: [(UInt32, UInt32, UInt32)] = [(0x1000, 0x1040, 0x2100), (0x10d0, 0x10d1, 0x2280),
                                                    (0x10e0, 0x10e1, 0x2280), (0x1100, 0x1101, 0x2280)]
        for (i, e) in entries.enumerated() {
            rd.u32(at(0x2300) + i * 12, e.0); rd.u32(at(0x2304) + i * 12, e.1); rd.u32(at(0x2308) + i * 12, e.2)
        }
        return PETests.makePE(machine: 0x8664, is64: true, base: PETests.base64, characteristics: 0x22, subsystem: 3, entry: 0x1000,
                              sections: [.init(name: ".text", rva: 0x1000, vsize: 0x200, chars: PETests.codeChars, data: text),
                                         .init(name: ".rdata", rva: 0x2000, vsize: 0x400, chars: PETests.rdataChars, data: rd)],
                              dirs: [1: (0x2000, 0x28), 3: (0x2300, 48), 12: (0x2060, 0x10)])
    }

    @Test func windowsFH4AndExceptionDirectory() throws {
        let image = try Loader.load(url: try Self.write(Self.peFH4(), "ehfh4.exe"))
        let base = PETests.base64
        var parser = ExceptionTableParser(image)
        var p = base + 0x2380
        let values = (0..<5).compactMap { _ in parser.fh4Unsigned(&p) }
        #expect(values == [5, 300, 0x12345, 0x123_4567, 0xdead_beef])
        _ = parser.parse()
        let t = image.exceptionTables
        let f = try #require(t.function(at: base + 0x1000), "functions \(t.functions.map(\.start.hex)) warnings \(t.warnings)")
        #expect(f.scheme == .msvcFH4)
        #expect(f.lsda == base + 0x2180)
        let tr = try #require(f.regions.first { $0.handlers.contains { $0.kind == .catch } }, "\(f.regions)")
        #expect(tr.start == base + 0x1008 && tr.end == base + 0x1020 && tr.states == 0...0)
        #expect(tr.handlers.map(\.kind) == [.catch, .catchAll])
        #expect(ExceptionText.describe(tr.handlers[0]) == "catch (Widget&)")
        #expect(tr.handlers[0].address == base + 0x10d0 && tr.handlers[0].catchObjectOffset == 0x28)
        #expect(tr.handlers[1].address == base + 0x10e0)
        let cl = try #require(f.regions.first { $0.handlers.map(\.kind) == [.cleanup] }, "\(f.regions)")
        #expect(cl.start == base + 0x1008 && cl.end == base + 0x1020 && cl.handlers[0].address == base + 0x1100)
        #expect(t.function(at: base + 0x10d0)?.parent == base + 0x1000)
        #expect(t.function(at: base + 0x1100)?.parent == base + 0x1000)
        #expect(t.unwindRanges.contains(base + 0x1000..<base + 0x1040))
    }

    /// PE32 with two frame-based SEH functions: an inline `_except_handler4` prologue (one
    /// `__except` with a filter) and a `__SEH_prolog4` call (a `__finally` nested in an
    /// `__except`), plus a load config SafeSEH table.
    static func peX86SEH() -> [UInt8] {
        typealias B = PETests.Bytes
        let b32 = UInt32(PETests.base32)
        var text = B(0x200)
        for i in 0..<0x200 { text.u8(i, 0x90) }
        // 0x1000 inline frame.
        text.raw(0x00, [0x55, 0x8b, 0xec, 0x6a, 0xfe, 0x68] + le32(b32 + 0x2000) + [0x68] + le32(b32 + 0x1180)
                 + [0x64, 0xa1, 0, 0, 0, 0, 0x50])
        text.raw(0x20, [0xc7, 0x45, 0xfc] + le32(0))
        text.raw(0x30, [0xc7, 0x45, 0xfc] + le32(0xffff_fffe))
        text.u8(0x37, 0xc3)
        text.u8(0x4f, 0xc3)                                  // __except body 0x1040..0x104f
        text.raw(0x50, [0xb8, 1, 0, 0, 0, 0xc3])             // filter 0x1050
        // 0x1080 push 0x10; push tableB; call __SEH_prolog4 (0x1150).
        text.raw(0x80, [0x6a, 0x10, 0x68] + le32(b32 + 0x2040) + [0xe8] + le32(UInt32(0x1150 - 0x108c)))
        text.raw(0x8c, [0xc7, 0x45, 0xfc] + le32(0))
        text.raw(0xa0, [0xc7, 0x45, 0xfc] + le32(1))
        text.raw(0xb0, [0xc7, 0x45, 0xfc] + le32(0xffff_fffe))
        text.u8(0xb7, 0xc3)
        text.u8(0xc0, 0xc3)                                  // __finally 0x10c0
        text.u8(0xdf, 0xc3)                                  // __except body 0x10d0
        text.raw(0xe0, [0xb8, 1, 0, 0, 0, 0xc3])             // filter 0x10e0
        text.raw(0x150, [0x68] + le32(b32 + 0x1180) + [0x64, 0xff, 0x35, 0, 0, 0, 0, 0xc3])
        text.u8(0x180, 0xc3)                                 // _except_handler4 stand-in
        var rd = B(0x300)
        // Scope table A (handler4: cookie header, then {enclosing, filter, handler}).
        rd.u32(0x00, 0xffff_fffe); rd.u32(0x08, 0xffff_ffcc)
        rd.u32(0x10, 0xffff_fffe); rd.u32(0x14, b32 + 0x1050); rd.u32(0x18, b32 + 0x1040)
        // Scope table B: level 0 __except (filter 0x10e0, body 0x10d0), level 1 __finally inside level 0.
        rd.u32(0x40, 0xffff_fffe); rd.u32(0x48, 0xffff_ffcc)
        rd.u32(0x50, 0xffff_fffe); rd.u32(0x54, b32 + 0x10e0); rd.u32(0x58, b32 + 0x10d0)
        rd.u32(0x5c, 0); rd.u32(0x60, 0); rd.u32(0x64, b32 + 0x10c0)
        // Load config: Size, SEHandlerTable, SEHandlerCount.
        rd.u32(0x100, 0x48); rd.u32(0x140, b32 + 0x2200); rd.u32(0x144, 1)
        rd.u32(0x200, 0x1180)
        return PETests.makePE(machine: 0x14c, is64: false, base: PETests.base32, characteristics: 0x102, subsystem: 3, entry: 0x1000,
                              sections: [.init(name: ".text", rva: 0x1000, vsize: 0x200, chars: PETests.codeChars, data: text),
                                         .init(name: ".rdata", rva: 0x2000, vsize: 0x300, chars: PETests.rdataChars, data: rd)],
                              dirs: [10: (0x2100, 0x48)])
    }

    @Test func windowsX86SEHAndSafeSEH() throws {
        let image = try Loader.load(url: try Self.write(Self.peX86SEH(), "ehx86.exe"))
        let base = PETests.base32
        let t = image.exceptionTables
        #expect(t.safeSEHHandlers == [base + 0x1180])
        #expect(t.functionStarts.contains(base + 0x1180))
        let a = try #require(t.function(at: base + 0x1000), "functions \(t.functions.map(\.start.hex)) warnings \(t.warnings)")
        #expect(a.scheme == .seh && a.source == "x86_seh" && a.lsda == base + 0x2000)
        #expect(a.regions.count == 1)
        let ra = try #require(a.regions.first)
        #expect(ra.start == base + 0x1027 && ra.end == base + 0x1030)
        #expect(ra.handlers.first?.kind == .except && ra.handlers.first?.address == base + 0x1040 && ra.handlers.first?.filter == base + 0x1050)
        #expect(t.descentRoots[base + 0x1000]?.contains(base + 0x1040) == true)
        #expect(t.function(at: base + 0x1050)?.parent == base + 0x1000)

        let b = try #require(t.function(at: base + 0x1080))
        #expect(b.regions.count == 2, "\(b.regions)")
        let outer = try #require(b.regions.first { $0.states == 0...0 })
        #expect(outer.start == base + 0x1093 && outer.end == base + 0x10a0)
        #expect(outer.handlers.map(\.kind) == [.except] && outer.handlers[0].address == base + 0x10d0)
        let inner = try #require(b.regions.first { $0.states == 1...1 })
        #expect(inner.start == base + 0x10a7 && inner.end == base + 0x10b0)
        #expect(inner.handlers.map(\.kind) == [.finally, .except] && inner.handlers[0].address == base + 0x10c0)
        #expect(t.functionStarts.contains(base + 0x10e0))
    }

    // MARK: ARM EHABI, other personalities

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func armEHABI() throws {
        let url = try Self.compile(["--target=armv7-linux-gnueabihf", "-c", "-fPIC"], output: "eh-armv7.o")
        let image = try Loader.load(url: url)
        let t = image.exceptionTables
        let work = try #require(Self.symbol(image, "work"))
        let info = try #require(t.function(containing: work), "functions \(t.functions.map(\.start.hex)) warnings \(t.warnings)")
        #expect(info.source == "arm_exidx" && info.language == "c++")
        let region = try #require(info.regions.first { $0.handlers.contains { $0.kind == .catch } }, "\(info.regions)")
        #expect(region.handlers.compactMap { ExceptionText.typeName($0.typeName) } == ["F", "E"], "\(region.handlers)")
        #expect(region.handlers.last?.kind == .catchAll)
        let cl = try #require(Self.symbol(image, "cleanup"))
        #expect(t.function(containing: cl)?.regions.contains { $0.handlers.map(\.kind) == [.cleanup] } == true)
    }

    static func compileOther(_ source: String, ext: String, args: [String], output: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-eh-tests-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent(output + "." + ext)
        try source.write(to: src, atomically: true, encoding: .utf8)
        let out = dir.appendingPathComponent(output)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-fno-inline"] + args + [src.path, "-o", out.path]
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed: \(args)") }
        return out
    }

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func objectiveCAndCPersonalities() throws {
        let objc = """
        #import <Foundation/Foundation.h>
        __attribute__((noinline)) void boom(int x) { if (x) @throw [NSException exceptionWithName:@"n" reason:nil userInfo:nil]; }
        int guarded(int x) {
            @try { boom(x); }
            @catch (NSException *e) { return 1; }
            @catch (id e) { return 2; }
            return 0;
        }
        int main(int argc, char **argv) { return guarded(argc); }
        """
        let url = try Self.compileOther(objc, ext: "m", args: ["-fobjc-exceptions", "-framework", "Foundation"], output: "eh-objc")
        let image = try Loader.load(url: url)
        let g = try #require(Self.symbol(image, "guarded"))
        let info = try #require(image.exceptionTables.function(at: g), "\(image.exceptionTables.functions.map(\.start.hex))")
        #expect(info.language == "objc", "\(info.personalityName ?? "nil")")
        #expect(info.scheme == .itanium)
        let hs = info.regions.flatMap(\.handlers)
        #expect(hs.contains { ExceptionText.typeName($0.typeName) == "NSException *" }, "\(hs)")
        #expect(hs.contains { ExceptionText.typeName($0.typeName) == "id" }, "\(hs)")
        let p = Program(id: "objc", image: image, url: url)
        Analyzer(program: p).run()
        let out = try Decompiler(program: p).decompile(g, backend: "native")
        #expect(out.text.contains("@try") || out.text.contains("// try"), "\(out.text)")

        let c = """
        extern void use(int *);
        static void release(int *p) { use(p); }
        int scoped(int x) { __attribute__((cleanup(release))) int v = x; use(&v); return v; }
        __attribute__((weak)) void use(int *p) { (void)p; }
        int main(int argc, char **argv) { return scoped(argc); }
        """
        let curl = try Self.compileOther(c, ext: "c", args: ["-fexceptions"], output: "eh-c")
        let cimage = try Loader.load(url: curl)
        let s = try #require(Self.symbol(cimage, "scoped"))
        let ci = try #require(cimage.exceptionTables.function(at: s), "\(cimage.exceptionTables.functions.map(\.start.hex))")
        #expect(ci.language == "c", "\(ci.personalityName ?? "nil")")
        #expect(ci.regions.contains { $0.handlers.map(\.kind) == [.cleanup] }, "\(ci.regions)")
    }

    @Test func personalityLanguages() {
        let cases: [(String, String?)] = [
            ("___gxx_personality_v0", "c++"), ("__objc_personality_v0", "objc"), ("rust_eh_personality", "rust"),
            ("__gcc_personality_v0", "c"), ("__gnat_personality_v0", "ada"), ("swift_exceptionPersonality", "swift"),
            ("my_custom_personality", nil),
        ]
        for (name, lang) in cases { #expect(ExceptionTableParser.personalityLanguage(name) == lang, "\(name)") }
        #expect(ExceptionText.typeName("_OBJC_EHTYPE_$_NSException") == "NSException *")
        #expect(ExceptionText.typeName("_OBJC_EHTYPE_id") == "id")
    }

    // MARK: Clauses, decompiler edges, renames

    @Test(.enabled(if: ExceptionTests.clangAvailable)) func clausesEdgesAndRenames() throws {
        let url = try Self.compile([], output: "eh-macho-edges")
        let image = try Loader.load(url: url)
        let p = Program(id: "eh-edges", image: image, url: url)
        Analyzer(program: p).run()
        let work = try #require(Self.symbol(image, "work"))
        let f = try #require(p.function(at: work))
        let info = try #require(p.exceptionInfo(for: work))
        let region = try #require(info.regions.first { $0.landingPad != nil && $0.handlers.contains { $0.kind == .catch } })
        let pad = try #require(region.landingPad)
        // Each catch clause has its own handler block, all distinct and in the function.
        let clauses = region.handlers.compactMap(\.clause)
        #expect(clauses.count == 3 && Set(clauses).count == 3, "\(region.handlers)")
        let starts = Set(f.blocks.map(\.start))
        #expect(clauses.allSatisfy { starts.contains($0) })
        #expect(p.exceptionNotes(at: clauses[0]).contains { $0.contains("catch (F) clause") })
        // Decompilers: the try call has an edge to the landing pad; both backends print the pad's code.
        #expect(p.exceptionEdgeSites(of: f).contains { $0.handler == pad })
        let d = Decompiler(program: p)
        for backend in d.availableBackends where backend == "ghidra" || backend == "native" {
            let out = try d.decompile(work, backend: backend)
            #expect(out.text.contains("__exception_thrown") && out.text.contains("__cxa_begin_catch"), "\(backend):\n\(out.text)")
            #expect(out.text.contains("try {") && out.text.contains("// clause "), "\(backend):\n\(out.text)")
        }
        // Notes use names and follow renames.
        _ = p.apply(.rename(pad, "my_landing_pad"))
        #expect(p.exceptionNotes(at: region.start).contains { $0.contains("my_landing_pad") }, "\(p.exceptionNotes(at: region.start))")
    }
}
