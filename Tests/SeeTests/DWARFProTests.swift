import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeDWARF

/// DWARF reader gaps closed after the first version: big-endian targets, relocations of every
/// architecture, compressed sections (zlib and zstd), split DWARF (`.dwo` and `.dwp`), Mach-O
/// debug maps, the location-expression evaluator, inlined-call variables and VLIW `op_index`.
@Suite(.serialized) struct DWARFProTests {
    static let source = """
    int g = 3;
    struct bf { unsigned a : 3, b : 5; short c; };
    struct bf gb;
    static inline int sq(int x) { int y = x * x; return y + g; }
    int f(int a) { int b = a + 1; return sq(b) * 2; }
    """

    static let dir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-dwarf-pro-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    static func path(_ n: String) -> String { dir.appendingPathComponent(n).path }

    /// Compiles `source` (default: `Self.source`) to an object with `args`; returns its path.
    static func compile(_ name: String, _ args: [String], source: String = source, file: String = "t.c") throws -> String {
        let src = path(file)
        try source.write(toFile: src, atomically: true, encoding: .utf8)
        let out = path(name)
        let r = try DWARFTests.run(["clang"] + args + ["-c", src, "-o", out])
        try #require(r.status == 0)
        return out
    }

    static func info(_ p: String) throws -> DWARFDebugInfo {
        let img = try Loader.load(url: URL(fileURLWithPath: p))
        return try DWARFDebugInfo.load(for: img)
    }

    /// The parts of the model a file format change must not alter.
    static func summary(_ d: DWARFDebugInfo) -> [String] {
        d.functions.map { f in
            var s = "\(f.name ?? "?") \(f.entry.map { String($0, radix: 16) } ?? "-") \(f.declLine ?? 0)"
            s += " p:" + f.parameters.map { "\($0.name ?? "?")=\($0.location?.description ?? "nil")" }.joined(separator: ",")
            s += " l:" + f.locals.map { "\($0.name ?? "?")=\($0.location?.description ?? "nil")" }.joined(separator: ",")
            s += " i:" + f.inlinedCalls.map { "\($0.name ?? "?")(\($0.parameters.compactMap(\.name).joined(separator: ",")))" }.joined(separator: ",")
            return s
        } + d.globals.map { "\($0.name ?? "?")@\(String($0.address, radix: 16))" }
    }

    // MARK: Byte order and relocations

    @Test(.enabled(if: ELFTests.clangELF), arguments: ["aarch64_be-linux-gnu", "armebv7-linux-gnueabi"])
    func bigEndianObjects(_ triple: String) throws {
        let le = try Self.info(Self.compile("le-\(triple).o", ["--target=" + (triple.hasPrefix("aarch64") ? "aarch64-linux-gnu" : "armv7-linux-gnueabi"), "-g", "-O1"]))
        let be = try Self.info(Self.compile("be-\(triple).o", ["--target=\(triple)", "-g", "-O1"]))
        #expect(be.ctx.sections.bigEndian)
        let f = try #require(be.functions.first { $0.name == "f" })
        #expect(f.entry == 0x10000)
        #expect(f.parameters.map(\.name) == ["a"])
        #expect(be.globals.compactMap(\.name).sorted() == le.globals.compactMap(\.name).sorted())
        #expect(be.lineTable.rows.count == le.lineTable.rows.count)
        // DWARF 2 bit_offset and DWARF 5 data_bit_offset agree on a big-endian target.
        for v in [2, 5] {
            let d = try Self.info(Self.compile("be-\(triple)-v\(v).o", ["--target=\(triple)", "-gdwarf-\(v)", "-O1"]))
            let t = try #require(d.typeGraph.definition(named: "bf"))
            #expect(t.members.prefix(2).map(\.bitOffset) == [0, 3])
            #expect(t.members.prefix(2).map(\.bitSize) == [3, 5])
        }
    }

    @Test func relocationArithmetic() {
        // RISC-V linker-relaxation pairs: ADD32 / SUB32, SET6 / SUB6, SUB_ULEB128 keeps the field length.
        var b: [UInt8] = [10, 0, 0, 0, 0xc5, 0x80, 0x01]
        #expect(DebugRelocation.apply(machine: 243, is64: true, type: 35, at: 0, in: &b, bigEndian: false, s: 0x20, tls: 0, addend: 5, place: 0))
        #expect(b[0] == 47)
        #expect(DebugRelocation.apply(machine: 243, is64: true, type: 39, at: 0, in: &b, bigEndian: false, s: 0x10, tls: 0, addend: 0, place: 0))
        #expect(b[0] == 31)
        #expect(DebugRelocation.apply(machine: 243, is64: true, type: 53, at: 4, in: &b, bigEndian: false, s: 0x13, tls: 0, addend: 0, place: 0))
        #expect(b[4] == 0xd3)
        #expect(DebugRelocation.apply(machine: 243, is64: true, type: 61, at: 5, in: &b, bigEndian: false, s: 3, tls: 0, addend: 0, place: 0))
        #expect(Array(b[5...]) == [0xfd, 0x00])
        // MIPS (big-endian) R_MIPS_32 and the DTP-relative bias.
        var m: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0]
        #expect(DebugRelocation.apply(machine: 8, is64: false, type: 2, at: 0, in: &m, bigEndian: true, s: 0x1234_5678, tls: 0, addend: nil, place: 0))
        #expect(Array(m[0..<4]) == [0x12, 0x34, 0x56, 0x78])
        #expect(DebugRelocation.apply(machine: 8, is64: false, type: 47, at: 4, in: &m, bigEndian: true, s: 0, tls: 0x9000, addend: nil, place: 0))
        #expect(Array(m[4..<8]) == [0x00, 0x00, 0x10, 0x00])
        // x86-64 DTPOFF32, PowerPC64 ADDR64; unknown types are refused.
        var x: [UInt8] = Array(repeating: 0, count: 8)
        #expect(DebugRelocation.apply(machine: 62, is64: true, type: 21, at: 0, in: &x, bigEndian: false, s: 0, tls: 0x40, addend: 4, place: 0))
        #expect(x[0] == 0x44)
        #expect(DebugRelocation.apply(machine: 21, is64: true, type: 38, at: 0, in: &x, bigEndian: true, s: 0x1000, tls: 0, addend: 0, place: 0))
        #expect(x == [0, 0, 0, 0, 0, 0, 0x10, 0])
        #expect(!DebugRelocation.apply(machine: 62, is64: true, type: 999, at: 0, in: &x, bigEndian: false, s: 0, tls: 0, addend: 0, place: 0))
    }

    // MARK: Compression

    static let zstdText: String = (0..<400).map { i in
        "line \(i): the quick brown fox \(i * i % 97) jumps over \(i % 3 != 0 ? "lazy dog" : "sleepy cat")\n"
    }.joined()

    /// `zstd -19` and `zstd -1` of `zstdText` (compressed literals, FSE tables, repeat offsets).
    static let zstd19 = "KLUv/WQtUnUkAGpR4AkZcDksB1D6Q+kPpY///9UmKZNMSZKOT+8eDrIAjQCNADf3N+6vilRTp6jCSYk3j+KDSkYc+9PuZKUfxQTVx0VU7oxIX5zFw3kL1+2qktC1cXlOyXxDMTyphujkqeFr1kS4VqP2XbXR0PO8wo6wRpLg+FUxdLOzt6UvMpOFBJ2sOdnjSIVIlcrG2Op1vWR6ZNyzggBCgYOGDQIabAAqCCBw0BDBgIEGFA4TDFyAcKAQwYGFBYc4ZIBw4PAAA4QJAw4MCCiwIOFgIEGFQ4A4GHigoEGuU/1NdHzl3734yM16qezVsFVW0UqidnHRnIgOGpKVQ19oHe1B7N1XDNkeD7XojlhkfoXnD2ujcdmeakfImow3fMzUX0STpkM9cUrKz9HaKawq2aZrtg7JWfhRgp1LFQnJ2DUxPVmRfdKG+N/UZBRkzuadOcpkE4pRL0VaOeqJNsjYYhHrV0Fz5/U4IgH137r5b/6Wk8cW7+vl0YjLnLdl1kqKq0ZRT1RCNItnXiKDhGQjTpB/t7wT634cU3MsprnCHRGpF82e4Wx1cWypboQxtbt46pQ/pZYkSYfWU3TqfNFUs3BYLW26hNs4DM6Xl1DHUkPSMaVEYiYPYb9XS/O9GVkXRMrmm2PjpUKIqA6ZYFesJeRdmBEy8gdnrei13zn7Ed6Tf298j6pR/SmvIzSl3pWjVidWiWqikY4ksdB8xKCgy4pD9u3OXrPsxTFzhcenmqKORWZenTmU2TauGPutlpBqrofvFHsprYySPlQn4hQ/LmsUCqujHXR9KxnS7I9IO5QSIZmMQ+qLqZ1Yb5+2Pjcy2RYU4+cVphgtI9SgMkSCC64iGIMcqCK48W3s3wGybnGiLAcSSCAInCCQINjaIQQMkaalxnSQtFbuvCFS5i/qC+YjRsF0K0OQ6KHGvC/Z+itxUVMSmWZdHmGjN6MKNQdWSvVVYYpF/WfrTRgdmq7E20jfVwAIwdiErX9aWSUIhEw6UVxHksQJynQoFtFk3gIATC0xlJKYZxjlVekHSonT5Ve/j1qJizPu5y5rSLdVSCgcqvrqTTgWCkSutWxN1UaKCFr0UtxnNg1xLeSG1IIYKfueAVLpQhGpgPNqk5eUnWilU7KCyCrPl7CoBigmngWOJA7RKJ9x7LwnguRIRiNnUKguhiFFlSIJgiKOTQ+8VfF+2a1QfmS1cOJJroVBa/irLIrcG8Yy5DWXmm3BUtSgqsVaIOcVZZhw0Av4PDtjMcFBgHnwgKKwv98ZEo2GgqxkOomCprcsqlKFfWn4QR3QT7ZVGIid0BKNNXWHgBuv3bgxRb0BElwMYCdrfffuik4g2L7TZE9WeqSxbrEk0qJlH8sLpnu0awMjMhkcUAF19BzBZU+MY98E2GxjRh12Sowi6FeGkl/FkV8bFDahl58FJRv8pIt/yVl0xARXRrGrxXtoPYJi5P2lDTgMFOnkFPqGQHfRctX4QEh16xzDGlXeSaGVflBdhBXENY2Qw2WzgyYgrTOBPOYViSduTseNcK6H1WatrVUthg0OWK4hdSobc0MXIGwF7Ri0SQ=="
    static let zstd1 = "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"

    @Test func zstdDecoder() throws {
        let expected = Array(Self.zstdText.utf8)
        for b64 in [Self.zstd19, Self.zstd1] {
            let frame = [UInt8](try #require(Data(base64Encoded: b64)))
            #expect(try Zstd.decompress(frame, expectedSize: expected.count) == expected)
        }
        // Raw and RLE blocks, a skippable frame, then truncated and corrupt input.
        let raw: [UInt8] = [0x28, 0xb5, 0x2f, 0xfd, 0x20, 5, 0x28, 0, 0, 0x61, 0x62, 0x63, 0x64, 0x65, 0x13, 0, 0, 0x7a]
        let skip: [UInt8] = [0x50, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 9, 9]
        #expect(try Zstd.decompress(skip + raw) == Array("abcdezz".utf8))
        let frame = [UInt8](Data(base64Encoded: Self.zstd19)!)
        for cut in stride(from: 1, to: frame.count, by: 37) { _ = try? Zstd.decompress(Array(frame.prefix(cut))) }
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<200 {
            var f = frame
            f[Int.random(in: 4..<f.count, using: &rng)] ^= UInt8.random(in: 1...255, using: &rng)
            _ = try? Zstd.decompress(f, expectedSize: expected.count)
        }
    }

    @Test func zstdAndZdebugSectionsInELF() throws {
        let text = Array(Self.zstdText.utf8)
        let frame = [UInt8](Data(base64Encoded: Self.zstd19)!)
        var chdr = Enc.le32(2) + Enc.le32(0) + Enc.le64(UInt64(text.count)) + Enc.le64(1)
        chdr += frame
        // GNU .zdebug: "ZLIB", big-endian size, zlib stream.
        let zlib = try Self.zlib(text)
        var zdebug = Array("ZLIB".utf8)
        for i in (0..<8).reversed() { zdebug.append(UInt8(truncatingIfNeeded: UInt64(text.count) >> UInt64(8 * i))) }
        zdebug += zlib
        let elf = ELFWriter.build([.init(name: ".debug_str", flags: 0x800, bytes: chdr), .init(name: ".zdebug_line", bytes: zdebug)])
        try elf.withUnsafeBytes { b in
            let f = try #require(ELFDebugFile(b))
            #expect(try f.contents(try #require(f.section(named: ".debug_str"))) == text)
            #expect(try f.contents(try #require(f.section(named: ".zdebug_line"))) == text)
        }
    }

    static func zlib(_ data: [UInt8]) throws -> [UInt8] {
        let p = path("z.bin")
        try Data(data).write(to: URL(fileURLWithPath: p))
        let py = "import zlib,sys;sys.stdout.buffer.write(zlib.compress(open(sys.argv[1],'rb').read()))"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-c", py, p]
        let pipe = Pipe()
        proc.standardOutput = pipe
        try proc.run()
        let out = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return [UInt8](out)
    }

    @Test(.enabled(if: ELFTests.clangELF)) func zlibCompressedObjectMatchesPlain() throws {
        let plain = try Self.info(Self.compile("plain.o", ["--target=x86_64-linux-gnu", "-g", "-O1"]))
        let z = try Self.info(Self.compile("gz.o", ["--target=x86_64-linux-gnu", "-g", "-O1", "-gz=zlib"]))
        #expect(z.compressedSections.contains("debug_info"))
        #expect(Self.summary(z) == Self.summary(plain))
        #expect(z.lineTable.rows == plain.lineTable.rows)
    }

    // MARK: Split DWARF

    @Test(.enabled(if: ELFTests.clangELF), arguments: [4, 5])
    func splitDWARFMatchesUnsplit(_ v: Int) throws {
        let plain = try Self.info(Self.compile("nosplit-v\(v).o", ["--target=x86_64-linux-gnu", "-gdwarf-\(v)", "-O1"]))
        let split = try Self.info(Self.compile("split-v\(v).o", ["--target=x86_64-linux-gnu", "-gdwarf-\(v)", "-O1", "-gsplit-dwarf"]))
        #expect(split.origin.additionalFiles?.first?.hasSuffix(".dwo") == true)
        #expect(split.units.contains { $0.section == "debug_info.dwo" })
        #expect(Self.summary(split) == Self.summary(plain))
        let f = try #require(split.functions.first { $0.name == "f" })
        #expect(f.declFile?.hasSuffix("t.c") == true)
        #expect(split.typeGraph.definition(named: "bf")?.byteSize == 4)
    }

    @Test(.enabled(if: ELFTests.clangELF)) func missingDWOIsADiagnostic() throws {
        let o = try Self.compile("lost.o", ["--target=x86_64-linux-gnu", "-g", "-O1", "-gsplit-dwarf"])
        try FileManager.default.removeItem(atPath: Self.path("lost.dwo"))
        let d = try Self.info(o)
        #expect(d.functions.isEmpty)
        #expect(d.diagnostics.contains { $0.message.contains("lost.dwo") && $0.message.contains("not found") })
    }

    /// A `.dwp` package built from a `.dwo` file plus a DWARF 5 `.debug_cu_index`.
    @Test(.enabled(if: ELFTests.clangELF)) func dwpPackage() throws {
        let plain = try Self.info(Self.compile("pk-plain.o", ["--target=x86_64-linux-gnu", "-g", "-O1"]))
        let o = try Self.compile("pk.o", ["--target=x86_64-linux-gnu", "-g", "-O1", "-gsplit-dwarf"])
        let dwoPath = Self.path("pk.dwo")
        let dwo = try Data(contentsOf: URL(fileURLWithPath: dwoPath))
        var sections: [ELFWriter.Section] = []
        var ids: [(UInt32, Int)] = []
        var dwoID: UInt64 = 0
        try dwo.withUnsafeBytes { b in
            let f = try #require(ELFDebugFile(b))
            for s in f.sections where s.name.hasSuffix(".dwo") {
                let bytes = try f.contents(s)
                sections.append(.init(name: s.name, bytes: bytes))
                let id: UInt32? = switch s.name {
                case ".debug_info.dwo": 1
                case ".debug_abbrev.dwo": 3
                case ".debug_line.dwo": 4
                case ".debug_loclists.dwo": 5
                case ".debug_str_offsets.dwo": 6
                case ".debug_rnglists.dwo": 8
                default: nil
                }
                if let id { ids.append((id, bytes.count)) }
                if s.name == ".debug_info.dwo" { dwoID = DebugRelocation.read(bytes, 12, 8, false) }
            }
        }
        var index = Enc.le32(5) + Enc.le32(UInt32(ids.count)) + Enc.le32(1) + Enc.le32(2)
        index += Enc.le64(dwoID) + Enc.le64(0) + Enc.le32(1) + Enc.le32(0)
        for (id, _) in ids { index += Enc.le32(id) }
        for _ in ids { index += Enc.le32(0) }
        for (_, n) in ids { index += Enc.le32(UInt32(n)) }
        sections.append(.init(name: ".debug_cu_index", bytes: index))
        try FileManager.default.removeItem(atPath: dwoPath)
        try Data(ELFWriter.build(sections)).write(to: URL(fileURLWithPath: o + ".dwp"))
        let d = try Self.info(o)
        #expect(d.origin.additionalFiles == [o + ".dwp"])
        #expect(Self.summary(d) == Self.summary(plain))
    }

    // MARK: Supplementary (dwz) files

    /// A main file whose global's name and type live in a `dwz` supplementary file
    /// (`GNU_strp_alt`, `GNU_ref_alt`, `.gnu_debugaltlink`).
    @Test func dwzSupplementaryFileIsFollowed() throws {
        // Supplementary: partial unit with `int` (at 12) and `struct pair { int a, b; }` (at 19).
        let supAbbrev: [UInt8] = [1, 0x3c, 1, 0, 0,
                                  2, 0x24, 0, 0x03, 0x0e, 0x3e, 0x0b, 0x0b, 0x0b, 0, 0,
                                  3, 0x13, 1, 0x03, 0x0e, 0x0b, 0x0b, 0, 0,
                                  4, 0x0d, 0, 0x03, 0x0e, 0x49, 0x13, 0x38, 0x0b, 0, 0, 0]
        var supDIEs: [UInt8] = [1, 2] + Enc.le32(0) + [5, 4]
        supDIEs += [3] + Enc.le32(4) + [8]
        supDIEs += [4] + Enc.le32(9) + Enc.le32(12) + [0]
        supDIEs += [4] + Enc.le32(11) + Enc.le32(12) + [4, 0, 0]
        let supInfo = Enc.le32(UInt32(7 + supDIEs.count)) + Enc.le16(4) + Enc.le32(0) + [8] + supDIEs
        let supStr = Array("int\0pair\0a\0b\0gvar\0".utf8)
        let sup = ELFWriter.build([.init(name: ".debug_info", bytes: supInfo), .init(name: ".debug_abbrev", bytes: supAbbrev),
                                   .init(name: ".debug_str", bytes: supStr)])
        // Main: a compile unit with `gvar` (name and type in the supplementary file) at 0x1000.
        let abbrev: [UInt8] = [1, 0x11, 1, 0x03, 0x0e, 0, 0,
                               2, 0x34, 0, 0x03, 0xa1, 0x3e, 0x49, 0xa0, 0x3e, 0x02, 0x18, 0, 0, 0]
        let dies: [UInt8] = [1] + Enc.le32(0) + [2] + Enc.le32(13) + Enc.le32(19) + [9, 0x03] + Enc.le64(0x1000) + [0]
        let info = Enc.le32(UInt32(7 + dies.count)) + Enc.le16(4) + Enc.le32(0) + [8] + dies
        let link = Array("sup.debug\0".utf8) + [UInt8](repeating: 0xab, count: 20)
        let main = ELFWriter.build([.init(name: ".debug_info", bytes: info), .init(name: ".debug_abbrev", bytes: abbrev),
                                    .init(name: ".debug_str", bytes: Array("m.c\0".utf8)),
                                    .init(name: ".gnu_debugaltlink", type: 1, bytes: link)])
        let mainPath = Self.path("dwzmain.debug")
        try Data(main).write(to: URL(fileURLWithPath: mainPath))
        try? FileManager.default.removeItem(atPath: Self.path("sup.debug"))
        let lost = try Self.info(mainPath)
        #expect(lost.diagnostics.contains { $0.message.contains("supplementary DWARF file sup.debug not found") })
        try Data(sup).write(to: URL(fileURLWithPath: Self.path("sup.debug")))
        let d = try Self.info(mainPath)
        #expect(d.origin.additionalFiles == [Self.path("sup.debug")])
        let g = try #require(d.globals.first)
        #expect(g.name == "gvar" && g.address == 0x1000)
        #expect(d.typeGraph.name(of: g.type) == "struct pair")
        let pair = try #require(d.typeGraph.definition(named: "pair"))
        #expect(pair.members.map(\.name) == ["a", "b"])
        #expect(pair.members.map { d.typeGraph.name(of: $0.type) } == ["int", "int"])
    }

    // MARK: Mach-O debug maps

    @Test func machODebugMapIsFollowed() throws {
        let m1 = "int helper(int);\nint counter = 5;\nint main(int c, char **v) { return helper(c) + counter; }\n"
        let m2 = "static int s_tab[4] = {1, 2, 3, 4};\nint helper(int x) {\n  int y = x + s_tab[x & 3];\n  return y * 2;\n}\n"
        let o1 = try Self.compile("m1.o", ["-arch", "arm64", "-g", "-O0"], source: m1, file: "m1.c")
        let o2 = try Self.compile("m2.o", ["-arch", "arm64", "-g", "-O0"], source: m2, file: "m2.c")
        // One object linked directly, one from a static archive (`lib.a(member.o)`).
        let lib = Self.path("libm2.a")
        try? FileManager.default.removeItem(atPath: lib)
        try #require(try DWARFTests.run(["ar", "rcs", lib, o2]).status == 0)
        let exe = Self.path("mapexe")
        try #require(try DWARFTests.run(["clang", "-arch", "arm64", o1, lib, "-o", exe]).status == 0)
        let img = try Loader.load(url: URL(fileURLWithPath: exe))
        let d = try DWARFDebugInfo.load(for: img)
        #expect(d.origin.kind == .debugMap)
        #expect(d.origin.additionalFiles?.contains { $0.hasSuffix("libm2.a(m2.o)") } == true)
        func sym(_ n: String) -> UInt64? { img.symbols.first { $0.name == n }?.address }
        let main = try #require(d.functions.first { $0.name == "main" })
        let helper = try #require(d.functions.first { $0.name == "helper" })
        #expect(main.entry == sym("_main"))
        #expect(helper.entry == sym("_helper"))
        #expect(helper.parameters.map(\.name) == ["x"])
        #expect(d.globals.first { $0.name == "counter" }?.address == sym("_counter"))
        #expect(d.globals.contains { $0.name == "s_tab" })
        let loc = try #require(d.sourceLocation(for: helper.entry!))
        #expect(loc.file.hasSuffix("m2.c") && loc.line == 2)
        #expect(d.addresses(file: "m2.c", line: 3).allSatisfy { helper.contains($0) })
        #expect(!d.addresses(file: "m2.c", line: 3).isEmpty)
    }

    // MARK: Expressions

    static func loc(_ bytes: [UInt8]) -> DWARFLocation {
        bytes.withUnsafeBytes { b in
            var c = DWCursor(b, bigEndian: false)
            let x = DWARFExpression.Context(addressSize: 8, offsetSize: 4, version: 5,
                                            register: { DWARFRegisters.name($0, architecture: CPUArchitecture.x86_64.rawValue) },
                                            addressIndex: { $0 == 1 ? 0x5000 : nil })
            guard let ops = DWARFExpression.decode(&c, x) else { return .expression(bytes) }
            return DWARFExpression.location(ops)
        }
    }

    @Test func locationExpressionsAreEvaluated() {
        #expect(Self.loc([0x76, 0x78, 0x06, 0x23, 0x10]).description == "[[rbp-8]+0x10]")
        #expect(Self.loc([0x75, 0x00, 0x31, 0x22, 0x9f]).description == "value(rdi+1)")
        #expect(Self.loc([0x03, 0, 0x10, 0, 0, 0, 0, 0, 0, 0x23, 0x08]) == .address(0x1008))
        #expect(Self.loc([0xa1, 0x01]) == .address(0x5000))
        #expect(Self.loc([0x77, 0x00, 0x23, 0x18]) == .registerOffset(number: 7, name: "rsp", offset: 0x18))
        #expect(Self.loc([0x10, 0x2a, 0x9f]) == .constant(42))
        #expect(Self.loc([]) == .optimizedOut)
        #expect(Self.loc([0xa3, 0x01, 0x55, 0x9f]).description == "value(entry(rdi))")
        #expect(Self.loc([0x0e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0xe0]).description == "[tls(0x10)]")
        #expect(Self.loc([0x9e, 0x02, 0x34, 0x12]) == .implicitValue([0x34, 0x12]))
        guard case .pieces(let p) = Self.loc([0x50, 0x93, 0x04, 0x93, 0x02, 0x51, 0x93, 0x04]) else { Issue.record("no pieces"); return }
        #expect(p.map(\.sizeInBits) == [32, 16, 32])
        #expect(p[0].location == .register(number: 0, name: "rax") && p[1].location == nil)
        #expect(p[2].location == .register(number: 1, name: "rdx"))
        // Control flow cannot be folded: shown as DWARF assembly.
        guard case .computed(let c) = Self.loc([0x30, 0x28, 0x01, 0x00, 0x31, 0x9f]) else { Issue.record("not computed"); return }
        #expect(c.assembly == "DW_OP_lit0, DW_OP_bra +1, DW_OP_lit1, DW_OP_stack_value")
        #expect(Self.loc([0xff]) == .expression([0xff]))
    }

    @Test(.enabled(if: ELFTests.clangELF)) func inlinedCallsHaveVariables() throws {
        let d = try Self.info(Self.compile("inl.o", ["--target=x86_64-linux-gnu", "-g", "-O1"]))
        let f = try #require(d.functions.first { $0.name == "f" })
        let call = try #require(f.inlinedCalls.first { $0.name == "sq" })
        #expect(call.parameters.map(\.name) == ["x"])
        #expect(call.locals.map(\.name) == ["y"])
        #expect(call.parameters.first.flatMap { d.typeGraph.name(of: $0.type) } == "int")
        #expect(call.entry != nil && call.callLine == 5)
    }

    // MARK: VLIW op_index

    @Test func lineProgramTracksOpIndex() throws {
        var hdr: [UInt8] = [4, 3, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0]
        hdr += Array("a.c".utf8) + [0, 0, 0, 0, 0]
        var prog: [UInt8] = [0, 9, 2] + Enc.le64(0x1000) + [1, 33, 33, 33, 2, 2, 1, 0, 1, 1]
        var body = Enc.le16(4) + Enc.le32(UInt32(hdr.count)) + hdr
        body += prog
        let line = Enc.le32(UInt32(body.count)) + body
        prog = []
        let elf = ELFWriter.build([.init(name: ".debug_line", bytes: line)])
        let file = try MappedFile(url: URL(fileURLWithPath: Self.path("vliw.o")), contents: elf)
        let secs = try #require(DWARFSections(elfBytes: UnsafeRawBufferPointer(start: file.base, count: file.size), path: "vliw.o",
                                              architecture: "x86_64", owner: file))
        let unit = Unit(index: 0, section: .info, offset: 0, end: 0, version: 4, unitType: 1, addressSize: 8, is64: false, abbrevOffset: 0,
                        firstDIE: 0, typeSignature: nil, typeOffset: nil, strOffsetsBase: 0, addrBase: 0, rnglistsBase: 0, loclistsBase: 0)
        let h = try LineProgram.header(secs, offset: 0, unit: unit)
        #expect(h.maxOps == 3)
        let rows = try LineProgram.rows(secs, header: h)
        #expect(rows.map { "\(String($0.address, radix: 16)).\($0.opIndex)" } == ["1000.0", "1000.1", "1000.2", "1004.0", "1004.2", "1004.2"])
        #expect(rows.map(\.line) == [1, 2, 3, 4, 4, 4])
    }
}

extension Enc {
    static func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8)] }
    static func le64(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8(truncatingIfNeeded: v >> (8 * $0)) } }
}

/// Builds minimal little-endian ELF64 relocatable files from named sections.
enum ELFWriter {
    struct Section {
        var name: String
        var type: UInt32 = 1
        var flags: UInt64 = 0
        var bytes: [UInt8]
    }

    static func build(_ sections: [Section], machine: UInt16 = 62) -> [UInt8] {
        var shstr: [UInt8] = [0]
        var nameOffsets: [UInt32] = []
        for s in sections + [Section(name: ".shstrtab", type: 3, bytes: [])] {
            nameOffsets.append(UInt32(shstr.count))
            shstr += Array(s.name.utf8) + [0]
        }
        let all = sections + [Section(name: ".shstrtab", type: 3, bytes: shstr)]
        var out = [UInt8](repeating: 0, count: 64)
        var offsets: [Int] = []
        for s in all {
            while out.count % 8 != 0 { out.append(0) }
            offsets.append(out.count)
            out += s.bytes
        }
        while out.count % 8 != 0 { out.append(0) }
        let shoff = out.count
        out += [UInt8](repeating: 0, count: 64) // null section
        for (i, s) in all.enumerated() {
            var h = Enc.le32(nameOffsets[i]) + Enc.le32(s.type) + Enc.le64(s.flags) + Enc.le64(0)
            h += Enc.le64(UInt64(offsets[i])) + Enc.le64(UInt64(s.bytes.count)) + Enc.le32(0) + Enc.le32(0) + Enc.le64(1) + Enc.le64(0)
            out += h
        }
        let ident: [UInt8] = [0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]
        out.replaceSubrange(0..<7, with: ident)
        func put16(_ o: Int, _ v: UInt16) { out[o] = UInt8(v & 0xff); out[o + 1] = UInt8(v >> 8) }
        put16(16, 1); put16(18, machine)
        out.replaceSubrange(20..<24, with: Enc.le32(1))
        out.replaceSubrange(0x28..<0x30, with: Enc.le64(UInt64(shoff)))
        put16(0x34, 64); put16(0x3a, 64); put16(0x3c, UInt16(all.count + 1)); put16(0x3e, UInt16(all.count))
        return out
    }
}
