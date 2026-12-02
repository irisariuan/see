import Testing
import Foundation
import Compression
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeTools

// Container and object formats: COFF objects (regular and bigobj), Mach-O MH_OBJECT, ar
// archives (GNU, BSD, universal, MSVC import members), Intel HEX / S-record, IMG4/IM4P
// (raw, LZSS, LZFSE), MH_FILESET kernel collections and WebAssembly. Fixtures are compiled
// with clang at test time or written by the helpers below; tests skip when a tool is missing.

private enum Fx {
    static let source = """
    extern int puts(const char*);
    extern int g_counter;
    int helper(int x) { return x * 7 + g_counter; }
    int entry(void) { puts("hello"); return helper(3); }
    int *ptr = &g_counter;
    """

    static let dir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-formats-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try? source.write(to: d.appendingPathComponent("a.c"), atomically: true, encoding: .utf8)
        return d
    }()

    static func run(_ tool: String, _ args: [String]) -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return false }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    /// Compiles a.c for `target` (clang `--target` or `-arch`), cached per name.
    static func compile(_ name: String, _ flags: [String]) throws -> URL {
        let out = dir.appendingPathComponent(name)
        if FileManager.default.fileExists(atPath: out.path) { return out }
        guard run("/usr/bin/xcrun", ["clang", "-O1", "-c"] + flags + [dir.appendingPathComponent("a.c").path, "-o", out.path]) else {
            try Test.cancel("clang cannot build \(name) (\(flags.joined(separator: " ")))")
        }
        return out
    }

    static func bytes(_ url: URL) throws -> [UInt8] { [UInt8](try Data(contentsOf: url)) }

    static func write(_ name: String, _ bytes: [UInt8]) throws -> URL {
        let u = dir.appendingPathComponent(name)
        try Data(bytes).write(to: u)
        return u
    }

    // MARK: ar (GNU/COFF style, with a `/` symbol table and a `//` long-name table)

    static func gnuArchive(_ members: [(String, [UInt8])]) -> [UInt8] {
        var out = Array("!<arch>\n".utf8)
        func header(_ name: String, _ size: Int) -> [UInt8] {
            func f(_ s: String, _ n: Int) -> [UInt8] { Array((s + String(repeating: " ", count: max(0, n - s.count))).utf8.prefix(n)) }
            return f(name, 16) + f("0", 12) + f("0", 6) + f("0", 6) + f("644", 8) + f("\(size)", 10) + [0x60, 0x0a]
        }
        func add(_ name: String, _ data: [UInt8]) {
            out += header(name, data.count) + data
            if out.count & 1 != 0 { out.append(0x0a) }
        }
        add("/", [0, 0, 0, 0])
        var longNames: [UInt8] = []
        var names: [String] = []
        for (n, _) in members {
            if n.count > 15 {
                names.append("/\(longNames.count)")
                longNames += Array("\(n)/\n".utf8)
            } else { names.append(n + "/") }
        }
        if !longNames.isEmpty { add("//", longNames) }
        for (i, (_, d)) in members.enumerated() { add(names[i], d) }
        return out
    }

    /// An MSVC short import object for `symbol` from `dll`.
    static func importObject(_ symbol: String, _ dll: String, machine: UInt16 = 0x8664) -> [UInt8] {
        let strings = Array(symbol.utf8) + [0] + Array(dll.utf8) + [0]
        func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xff), UInt8(v >> 8)] }
        func le32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8((v >> (8 * $0)) & 0xff) } }
        return le16(0) + le16(0xffff) + le16(0) + le16(machine) + le32(0) + le32(UInt32(strings.count)) + le16(7) + le16(1 << 2) + strings
    }

    /// Rewrites a regular COFF object as `/bigobj` (56-byte header, 20-byte symbols).
    static func bigobj(_ b: [UInt8]) -> [UInt8] {
        func u16(_ o: Int) -> Int { Int(b[o]) | Int(b[o + 1]) << 8 }
        func u32(_ o: Int) -> Int { u16(o) | u16(o + 2) << 16 }
        func le32(_ v: Int) -> [UInt8] { (0..<4).map { UInt8((v >> (8 * $0)) & 0xff) } }
        let machine = u16(0), nsects = u16(2), symOff = u32(8), nsyms = u32(12)
        let delta = 56 - 20
        var out: [UInt8] = [0, 0, 0xff, 0xff, 2, 0, UInt8(machine & 0xff), UInt8(machine >> 8)] + le32(0) + COFFLoader.bigobjClassID
        out += le32(0) + le32(0) + le32(0) + le32(0) + le32(nsects)
        let newSymOff = symOff + delta
        out += le32(newSymOff) + le32(nsyms)
        // Section headers: shift file pointers by delta.
        var sections = Array(b[20..<(20 + nsects * 40)])
        for i in 0..<nsects {
            for field in [20, 24, 28] {
                let o = i * 40 + field
                let v = Int(sections[o]) | Int(sections[o + 1]) << 8 | Int(sections[o + 2]) << 16 | Int(sections[o + 3]) << 24
                if v != 0 { sections.replaceSubrange(o..<(o + 4), with: le32(v + delta)) }
            }
        }
        out += sections
        out += b[(20 + nsects * 40)..<symOff]
        // Symbols: widen the section number to 32 bits; aux records get two pad bytes.
        var i = 0
        while i < nsyms {
            let o = symOff + i * 18
            let aux = Int(b[o + 17])
            let sec = Int16(bitPattern: UInt16(u16(o + 12)))
            out += b[o..<(o + 12)] + le32(Int(sec)) + b[(o + 14)..<(o + 18)]
            for k in 0..<aux {
                let ao = o + 18 * (k + 1)
                out += b[ao..<(ao + 18)] + [0, 0]
            }
            i += 1 + aux
        }
        out += b[(symOff + nsyms * 18)...]
        return out
    }

    // MARK: Firmware text

    static func intelHex(_ regions: [(UInt32, [UInt8])], entry: UInt32?) -> String {
        var lines: [String] = []
        func rec(_ type: UInt8, _ addr: UInt16, _ data: [UInt8]) {
            var b: [UInt8] = [UInt8(data.count), UInt8(addr >> 8), UInt8(addr & 0xff), type] + data
            b.append(UInt8(truncatingIfNeeded: 0x100 - Int(b.reduce(0, &+))))
            lines.append(":" + b.map { String(format: "%02X", $0) }.joined())
        }
        for (a, d) in regions {
            rec(4, 0, [UInt8(a >> 24), UInt8((a >> 16) & 0xff)])
            for chunk in stride(from: 0, to: d.count, by: 16) {
                rec(0, UInt16((a + UInt32(chunk)) & 0xffff), Array(d[chunk..<min(d.count, chunk + 16)]))
            }
        }
        if let e = entry { rec(5, 0, [UInt8(e >> 24), UInt8((e >> 16) & 0xff), UInt8((e >> 8) & 0xff), UInt8(e & 0xff)]) }
        rec(1, 0, [])
        return lines.joined(separator: "\n") + "\n"
    }

    static func srec(_ regions: [(UInt32, [UInt8])], entry: UInt32) -> String {
        var lines: [String] = []
        func rec(_ t: Int, _ addr: [UInt8], _ data: [UInt8]) {
            var b = [UInt8(addr.count + data.count + 1)] + addr + data
            b.append(~b.reduce(0, &+))
            lines.append("S\(t)" + b.map { String(format: "%02X", $0) }.joined())
        }
        rec(0, [0, 0], Array("see".utf8))
        for (a, d) in regions {
            for chunk in stride(from: 0, to: d.count, by: 16) {
                let x = a + UInt32(chunk)
                rec(3, [UInt8(x >> 24), UInt8((x >> 16) & 0xff), UInt8((x >> 8) & 0xff), UInt8(x & 0xff)], Array(d[chunk..<min(d.count, chunk + 16)]))
            }
        }
        rec(7, [UInt8(entry >> 24), UInt8((entry >> 16) & 0xff), UInt8((entry >> 8) & 0xff), UInt8(entry & 0xff)], [])
        return lines.joined(separator: "\r\n")
    }

    // MARK: IMG4

    static func der(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let n = content.count
        let len: [UInt8] = n < 0x80 ? [UInt8(n)] : n < 0x100 ? [0x81, UInt8(n)] : n < 0x10000 ? [0x82, UInt8(n >> 8), UInt8(n & 0xff)]
            : [0x84, UInt8(n >> 24), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)]
        return [tag] + len + content
    }

    static func im4p(_ payload: [UInt8], type: String = "krnl", wrapInIMG4: Bool = false) -> [UInt8] {
        let p = der(0x30, der(0x16, Array("IM4P".utf8)) + der(0x16, Array(type.utf8)) + der(0x16, Array("test".utf8)) + der(0x04, payload))
        return wrapInIMG4 ? der(0x30, der(0x16, Array("IMG4".utf8)) + p) : p
    }

    /// `complzss` with literal-only encoding (every flag bit set).
    static func lzss(_ data: [UInt8]) -> [UInt8] {
        var body: [UInt8] = []
        for chunk in stride(from: 0, to: data.count, by: 8) {
            body.append(0xff)
            body += data[chunk..<min(data.count, chunk + 8)]
        }
        func be32(_ v: Int) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
        var head = Array("complzss".utf8) + be32(0) + be32(data.count) + be32(body.count)
        head += [UInt8](repeating: 0, count: 0x180 - head.count)
        return head + body
    }

    static func lzfse(_ data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count + 4096)
        let n = compression_encode_buffer(&out, out.count, data, data.count, nil, COMPRESSION_LZFSE)
        return Array(out[0..<n])
    }

    static func kernelcache() throws -> URL {
        let root = URL(fileURLWithPath: "/System/Volumes/Preboot")
        let fm = FileManager.default
        for vol in (try? fm.contentsOfDirectory(atPath: root.path)) ?? [] {
            let boot = root.appendingPathComponent(vol).appendingPathComponent("boot")
            for b in (try? fm.contentsOfDirectory(atPath: boot.path)) ?? [] {
                let k = boot.appendingPathComponent(b).appendingPathComponent("System/Library/Caches/com.apple.kernelcaches/kernelcache")
                if fm.isReadableFile(atPath: k.path) { return k }
            }
        }
        try Test.cancel("no readable kernelcache on this machine")
    }
}

/// Bytes of function `fn` up to `max` or the end of its section.
private func code(_ image: LoadedImage, _ fn: String, max: Int) -> (UInt64, UnsafeRawBufferPointer)? {
    guard let f = image.symbols.first(where: { $0.name == fn }), let sec = image.section(containing: f.address) else { return nil }
    let n = min(max, Int(sec.address + sec.size - f.address))
    return image.bytes(at: f.address, count: n).map { (f.address, $0) }
}

private func rel32Target(_ image: LoadedImage, _ fn: String, opcode: UInt8 = 0xe8) -> UInt64? {
    guard let (a, b) = code(image, fn, max: 32) else { return nil }
    let f = (address: a, 0)
    for i in 0..<(b.count - 4) where b[i] == opcode {
        let rel = Int32(bitPattern: UInt32(b[i + 1]) | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3]) << 16 | UInt32(b[i + 4]) << 24)
        return UInt64(Int64(f.address) + Int64(i) + 5 + Int64(rel))
    }
    return nil
}

private func blTarget(_ image: LoadedImage, _ fn: String) -> UInt64? {
    guard let (a, b) = code(image, fn, max: 64) else { return nil }
    let f = (address: a, 0)
    for i in stride(from: 0, to: b.count - 3, by: 4) {
        let insn = UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
        if insn & 0xfc00_0000 == 0x9400_0000 {
            let off = Int64(Int32(bitPattern: insn << 6) >> 4)
            return UInt64(Int64(f.address) + Int64(i) + off)
        }
    }
    return nil
}

private func detect(_ url: URL) throws -> String? {
    let f = try MappedFile(url: url)
    return withExtendedLifetime(f) { Loader.detectFormat(f.bytes) }
}

private func slot(_ image: LoadedImage, _ name: String) -> UInt64? { image.imports.first { $0.name == name }?.address }

@Suite("Container and object formats")
struct FormatTests {
    // MARK: COFF

    @Test func coffX86_64ObjectIsLaidOutAndRelocated() throws {
        let obj = try Fx.compile("a.obj", ["--target=x86_64-pc-windows-msvc"])
        #expect(try detect(obj) == "coff")
        let image = try Loader.load(url: obj)
        #expect(image.format == .coff)
        #expect(image.architecture == .x86_64)
        #expect(image.fileType.hasPrefix("COFF object (x86-64)"))
        #expect(image.languageID == "x86:LE:64:default:windows")
        #expect(image.symbols.contains { $0.name == "entry" && $0.kind == .function })
        #expect(image.symbols.contains { $0.name == "helper" })
        let puts = try #require(slot(image, "puts"))
        #expect(image.segment(containing: puts)?.name == "EXTERNAL")
        #expect(rel32Target(image, "entry") == puts)
        // `int *ptr = &g_counter` became a bound pointer fixup.
        let ptr = try #require(image.symbols.first { $0.name == "ptr" })
        #expect(image.boundImport(at: ptr.address) == "g_counter")
    }

    @Test func coffARM64ObjectBranchesReachExternalSlots() throws {
        let obj = try Fx.compile("a64.obj", ["--target=aarch64-pc-windows-msvc"])
        let image = try Loader.load(url: obj)
        #expect(image.architecture == .arm64)
        #expect(image.languageID.hasSuffix(":windows"))
        #expect(blTarget(image, "entry") == slot(image, "puts"))
    }

    @Test func coffBigobjMatchesRegularObject() throws {
        let obj = try Fx.compile("a.obj", ["--target=x86_64-pc-windows-msvc"])
        let big = try Fx.write("big.obj", Fx.bigobj(try Fx.bytes(obj)))
        let a = try Loader.load(url: obj), b = try Loader.load(url: big)
        #expect(b.fileType.contains("bigobj"))
        #expect(Set(a.symbols.map(\.name)) == Set(b.symbols.map(\.name)))
        #expect(Set(a.imports.map(\.name)) == Set(b.imports.map(\.name)))
        #expect(rel32Target(b, "entry") == slot(b, "puts"))
    }

    // MARK: Mach-O MH_OBJECT

    @Test func machOObjectGetsExternalSlotsAndRelocations() throws {
        let o = try Fx.compile("m.o", ["-arch", "arm64"])
        let image = try Loader.load(url: o)
        #expect(image.fileType == "object")
        let puts = try #require(slot(image, "_puts"))
        #expect(image.segment(containing: puts)?.name == "EXTERNAL")
        #expect(blTarget(image, "_entry") == puts)
        let ptr = try #require(image.symbols.first { $0.name == "_ptr" })
        #expect(image.boundImport(at: ptr.address) == "_g_counter")

        let x = try Loader.load(url: try Fx.compile("m64.o", ["-arch", "x86_64"]))
        #expect(rel32Target(x, "_entry") == slot(x, "_puts"))
    }

    // MARK: ar archives

    @Test func gnuArchiveListsAndLoadsMembers() throws {
        let coff = try Fx.bytes(try Fx.compile("a.obj", ["--target=x86_64-pc-windows-msvc"]))
        let macho = try Fx.bytes(try Fx.compile("m.o", ["-arch", "arm64"]))
        let ar = Fx.gnuArchive([("a.obj", coff), ("a_very_long_member_name.o", macho), ("kernel32.dll", Fx.importObject("CreateFileW", "KERNEL32.dll")),
                                ("a.obj", coff)])
        let url = try Fx.write("lib.lib", ar)
        let listing = try Containers.members(of: url)
        #expect(listing.kind == .archive)
        #expect(listing.members.map(\.name) == ["a.obj", "a_very_long_member_name.o", "kernel32.dll", "a.obj#2"])
        #expect(listing.members[2].kind == "import")
        #expect(listing.members[2].detail == "CreateFileW from KERNEL32.dll (code)")
        #expect(listing.members[0].format == "coff" && listing.members[1].format == "mach-o")

        #expect(try Loader.load(url: url, options: LoadOptions(member: "a.obj")).format == .coff)
        #expect(try Loader.load(url: url, options: LoadOptions(member: "long_member_name.o")).format == .machO)
        #expect(try Loader.load(url: url, options: LoadOptions(member: "#4")).format == .coff)
        #expect(throws: SeeError.self) { try Loader.load(url: url) }
        do { _ = try Loader.load(url: url); Issue.record("expected an error") } catch {
            #expect(error.code == "invalid_argument" && error.message.contains("3 loadable members"))
        }
        do { _ = try Loader.load(url: url, options: LoadOptions(member: "kernel32.dll")); Issue.record("expected an error") } catch {
            #expect(error.code == "unsupported" && error.message.contains("CreateFileW"))
        }
    }

    @Test func bsdAndUniversalStaticLibraries() throws {
        let arm = try Fx.compile("m.o", ["-arch", "arm64"])
        let x86 = try Fx.compile("m64.o", ["-arch", "x86_64"])
        let a1 = Fx.dir.appendingPathComponent("libarm.a"), a2 = Fx.dir.appendingPathComponent("libx86.a")
        let fat = Fx.dir.appendingPathComponent("libfat.a")
        try? FileManager.default.removeItem(at: a1); try? FileManager.default.removeItem(at: a2); try? FileManager.default.removeItem(at: fat)
        guard Fx.run("/usr/bin/ar", ["rcs", a1.path, arm.path]), Fx.run("/usr/bin/ar", ["rcs", a2.path, x86.path]) else {
            try Test.cancel("ar is unavailable")
        }
        let bsd = try Containers.members(of: a1)
        #expect(bsd.members.map(\.name) == ["m.o"]) // __.SYMDEF is hidden
        #expect(try Loader.load(url: a1, options: LoadOptions(member: "m.o")).architecture == .arm64)

        guard Fx.run("/usr/bin/xcrun", ["lipo", "-create", a1.path, a2.path, "-output", fat.path]) else { try Test.cancel("lipo is unavailable") }
        let u = try Containers.members(of: fat, architecture: .x86_64)
        #expect(u.kind == .universalArchive)
        #expect(Set(u.architectures ?? []) == ["arm64", "x86_64"])
        #expect(try Loader.load(url: fat, options: LoadOptions(architecture: .x86_64, member: "m64.o")).architecture == .x86_64)
        #expect(try Loader.load(url: fat, options: LoadOptions(member: "m.o")).architecture == .arm64)
    }

    // MARK: Firmware

    @Test func intelHexAndSRecordLoadToTheirAddresses() throws {
        let code: [UInt8] = [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6] // nop; ret
        let table = [UInt8](0..<40)
        let regions: [(UInt32, [UInt8])] = [(0x0800_0000, code), (0x0801_0000, table)]
        let hexURL = try Fx.write("fw.hex", Array(Fx.intelHex(regions, entry: 0x0800_0000).utf8))
        let srecURL = try Fx.write("fw.s19", Array(Fx.srec(regions, entry: 0x0800_0004).utf8))
        for (url, kind, entry) in [(hexURL, "ihex", UInt64(0x0800_0000)), (srecURL, "srec", 0x0800_0004)] {
            #expect(try detect(url) == kind)
            do { _ = try Loader.load(url: url); Issue.record("expected an error") } catch {
                #expect(error.code == "invalid_argument" && error.message.hasPrefix("arch:"))
            }
            let image = try Loader.load(url: url, options: LoadOptions(architecture: .arm64))
            #expect(image.segments.count == 2)
            #expect(image.bytes(at: 0x0800_0000, count: 8).map(Array.init) == code)
            #expect(image.bytes(at: 0x0801_0000, count: 40).map(Array.init) == table)
            #expect(!image.isMapped(0x0800_8000)) // the gap stays unmapped
            #expect(image.entryPoints.first?.address == entry)
        }
        #expect(try Loader.load(url: srecURL, options: LoadOptions(architecture: .arm64)).fileType == "Motorola S-record (see)")
        var bad = Array(Fx.intelHex(regions, entry: nil).utf8)
        bad[12] = bad[12] == UInt8(ascii: "0") ? UInt8(ascii: "1") : UInt8(ascii: "0")
        let badURL = try Fx.write("bad.hex", bad)
        #expect(throws: SeeError.self) { try Loader.load(url: badURL, options: LoadOptions(architecture: .arm64)) }
    }

    // MARK: IMG4

    @Test func im4pPayloadsDecompress() throws {
        let macho = try Fx.bytes(try Fx.compile("m.o", ["-arch", "arm64"]))
        for (name, payload, compression, img4) in [("raw.im4p", macho, "none", false), ("lzss.im4p", Fx.lzss(macho), "lzss", true),
                                                   ("lzfse.img4", Fx.lzfse(macho), "lzfse", true)] {
            let url = try Fx.write(name, Fx.im4p(payload, wrapInIMG4: img4))
            let file = try MappedFile(url: url)
            #expect(Loader.detectFormat(file.bytes) == "img4")
            let p = try IM4P.parse(file.bytes)
            #expect(p.type == "krnl" && p.compression == compression)
            #expect(try p.payload(of: file.bytes) == macho)
            let image = try Loader.load(url: url)
            #expect(image.fileType == "object")
            #expect(image.symbols.contains { $0.name == "_entry" })
        }
    }

    @Test func realKernelcacheListsAndOpensEntries() throws {
        let kc = try Fx.kernelcache()
        let listing = try Containers.members(of: kc)
        #expect(listing.kind == .img4)
        #expect(listing.payload?.hasPrefix("fileset") == true)
        #expect(listing.members.first { $0.name == "com.apple.kernel" }?.kind == "kernel")
        #expect(listing.members.count > 50)

        let kernel = try Loader.load(url: kc, options: LoadOptions(member: "com.apple.kernel"))
        #expect(kernel.architecture == .arm64e)
        #expect(kernel.fixups.count > 1000)
        // Initialiser pointers resolve, through the collection's chained fixups, into kernel code.
        let inits = try #require(kernel.sections.first { $0.name == "__mod_init_func" })
        let p = try #require(kernel.pointer(at: inits.address))
        #expect(kernel.isExecutable(p))

        let kextName = try #require(listing.members.first { $0.kind == "kext" && $0.size > 4096 }?.name)
        let kext = try Loader.load(url: kc, options: LoadOptions(member: kextName))
        #expect(!kext.symbols.isEmpty || !kext.functionStarts.isEmpty)
        #expect(kext.imageBase == listing.members.first { $0.name == kextName }?.address)

        do { _ = try Loader.load(url: kc); Issue.record("expected an error") } catch {
            #expect(error.code == "invalid_argument" && error.message.contains("com.apple.kernel"))
        }
    }

    // MARK: WebAssembly

    /// (module (import "env" "log" (func (param i32))) (memory 1) (data (i32.const 16) "hi")
    ///  (func $add (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)
    ///  (func $main (call $add (i32.const 1) (i32.const 2)) call $log))  + a names section
    static let handWasm: [UInt8] = {
        func sec(_ id: UInt8, _ b: [UInt8]) -> [UInt8] { [id, UInt8(b.count)] + b }
        func name(_ s: String) -> [UInt8] { [UInt8(s.utf8.count)] + Array(s.utf8) }
        var m: [UInt8] = [0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]
        m += sec(1, [3, 0x60, 1, 0x7f, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0])
        m += sec(2, [1] + name("env") + name("log") + [0, 0])
        m += sec(3, [2, 1, 2])
        m += sec(5, [1, 0, 1])
        m += sec(7, [1] + name("add") + [0, 1])
        let add: [UInt8] = [0, 0x20, 0, 0x20, 1, 0x6a, 0x0b]
        let main: [UInt8] = [0, 0x41, 1, 0x41, 2, 0x10, 1, 0x10, 0, 0x0b]
        m += sec(10, [2, UInt8(add.count)] + add + [UInt8(main.count)] + main)
        m += sec(11, [1, 0, 0x41, 16, 0x0b, 2] + Array("hi".utf8))
        let fnames: [UInt8] = [3, 0] + name("log") + [1] + name("add") + [2] + name("main")
        m += sec(0, name("name") + [1, UInt8(fnames.count)] + fnames)
        return m
    }()

    @Test func wasmModuleParsesAndDisassembles() throws {
        let url = try Fx.write("hand.wasm", Self.handWasm)
        let file = try MappedFile(url: url)
        #expect(Loader.detectFormat(file.bytes) == "wasm")
        let m = try WasmModule.parse(file.bytes)
        #expect(m.types.count == 3)
        #expect(m.imports.first?.name == "log" && m.importedFunctionCount == 1)
        #expect(m.exports == [WasmModule.Export(name: "add", kind: "func", index: 1)])
        #expect(m.functions.map { m.functionName($0.index) } == ["add", "main"])
        #expect(m.type(ofFunction: 1)?.description == "(i32, i32) -> (i32)")
        #expect(m.data.first?.address == 16 && m.data.first?.size == 2)
        let main = try #require(m.function(named: "main"))
        let insns = WasmDisassembler.disassemble(main, in: m, bytes: file.bytes)
        #expect(insns.map(\.text) == ["i32.const 1", "i32.const 2", "call add", "call log", "end"])
        #expect(insns[2].callee == 1)
        do { _ = try Loader.load(url: url); Issue.record("expected an error") } catch {
            #expect(error.code == "unsupported" && error.message.contains("wasm_disassemble"))
        }
    }

    @Test func clangWasmObjectNamesComeFromLinkingSection() throws {
        let url = try Fx.compile("a.wasm", ["--target=wasm32"])
        let file = try MappedFile(url: url)
        let m = try WasmModule.parse(file.bytes)
        let entry = try #require(m.function(named: "entry"))
        let text = WasmDisassembler.disassemble(entry, in: m, bytes: file.bytes).map(\.text)
        #expect(text.contains("call puts"))
        #expect(text.contains("call helper") || text.contains { $0.hasPrefix("i32.const") }) // helper may be inlined
        #expect(!WasmDisassembler.listing(entry, in: m, bytes: file.bytes).contains(".byte"))
    }

    // MARK: Tools

    @Test func toolsListMembersOpenOneAndInspectWasm() async throws {
        let coff = try Fx.bytes(try Fx.compile("a.obj", ["--target=x86_64-pc-windows-msvc"]))
        let url = try Fx.write("tools.lib", Fx.gnuArchive([("a.obj", coff), ("imp", Fx.importObject("Sleep", "KERNEL32.dll"))]))
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let list = try await reg.call("list_members", arguments: ["path": .string(url.path)])
        #expect(list.structured["total"]?.intValue == 2)
        let opened = try await reg.call("open_binary", arguments: ["path": .string(url.path), "member": .string("a.obj")])
        #expect(opened.structured["member"]?.stringValue == "a.obj")
        #expect(opened.structured["format"]?.stringValue == "coff")
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        let info = try await reg.call("binary_info", arguments: ["binary_id": .string(id)])
        #expect(info.structured["file_type"]?.stringValue?.hasPrefix("COFF object") == true)
        // Re-opening the same member returns the same session; another member is a new one.
        let again = try await reg.call("open_binary", arguments: ["path": .string(url.path), "member": .string("a.obj")])
        #expect(again.structured["binary_id"]?.stringValue == id)

        let wasm = try Fx.write("tools.wasm", Self.handWasm)
        let wi = try await reg.call("wasm_info", arguments: ["path": .string(wasm.path)])
        #expect(wi.structured["function_count"]?.intValue == 2)
        let wd = try await reg.call("wasm_disassemble", arguments: ["path": .string(wasm.path), "function": .string("add")])
        #expect(wd.structured["instructions"]?.arrayValue?.map { $0["text"]?.stringValue ?? "" } == ["local.get 0", "local.get 1", "i32.add", "end"])
    }
}

extension LoadOptions {
    init(architecture: CPUArchitecture? = nil, member: String?) {
        self.init(architecture: architecture)
        self.member = member
    }
}
