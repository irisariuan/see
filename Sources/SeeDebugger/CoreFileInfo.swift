import Foundation
public import SeeCore

/// Quick look at a post-mortem file before handing it to LLDB: which format it is, the CPU,
/// and how many threads and memory regions it records. Lets See reject non-core files with a
/// clear message and describe a core without starting a debugger.
public struct CoreFileInfo: Codable, Sendable, Equatable {
    public enum Format: String, Codable, Sendable {
        case machO = "mach-o core"
        case elf = "elf core"
        case minidump = "windows minidump"
    }

    public var format: Format
    /// Best-effort CPU name: x86_64, arm64, i386, arm, aarch64, riscv64, …
    public var architecture: String?
    /// Mach-O LC_THREAD/LC_UNIXTHREAD commands, ELF NT_PRSTATUS notes, or minidump threads.
    public var threads: Int
    /// Mach-O LC_SEGMENT(_64), ELF PT_LOAD, or minidump memory ranges.
    public var memoryRegions: Int
    /// ELF NT_PRSTATUS pid of the first thread, when present.
    public var pid: Int?
    /// ELF NT_PRSTATUS current signal of the first thread.
    public var signal: Int?

    public static func read(path: String) throws(SeeError) -> CoreFileInfo {
        guard let h = FileHandle(forReadingAtPath: path) else { throw .notFound("cannot open \(path)") }
        defer { try? h.close() }
        // Headers, load commands, program headers and notes sit at the start; 4 MiB is plenty.
        let data: Data
        do { data = try h.read(upToCount: 4 << 20) ?? Data() } catch { throw .io("cannot read \(path): \(error.localizedDescription)") }
        return try parse([UInt8](data), name: (path as NSString).lastPathComponent)
    }

    public static func parse(_ b: [UInt8], name: String = "file") throws(SeeError) -> CoreFileInfo {
        let r = Reader(b)
        guard b.count >= 32 else { throw .unsupported("\(name) is too small to be a core file") }
        if b[0] == 0x7f, b[1] == 0x45, b[2] == 0x4c, b[3] == 0x46 { return try elf(r, name) }
        let m32 = r.u32(0, little: true)
        if m32 == 0xfeedfacf || m32 == 0xfeedface { return try macho(r, name) }
        if m32 == 0x504d444d { return try minidump(r, name) }  // "MDMP"
        throw .unsupported("\(name) is not a Mach-O core, ELF core or Windows minidump")
    }

    // MARK: Formats

    private static func elf(_ r: Reader, _ name: String) throws(SeeError) -> CoreFileInfo {
        let is64 = r.b[4] == 2
        let le = r.b[5] != 2
        let type = r.u16(16, little: le)
        guard type == 4 else { throw .unsupported("\(name) is an ELF file of type \(type), not a core (ET_CORE)") }
        let machine = r.u16(18, little: le)
        let phoff = Int(is64 ? r.u64(32, little: le) : UInt64(r.u32(28, little: le)))
        let phentsize = Int(r.u16(is64 ? 54 : 42, little: le))
        let phnum = Int(r.u16(is64 ? 56 : 44, little: le))
        var loads = 0, threads = 0
        var pid: Int?, signal: Int?
        for i in 0..<phnum {
            let p = phoff + i * phentsize
            guard p + phentsize <= r.b.count, phentsize > 0 else { break }
            let ptype = r.u32(p, little: le)
            if ptype == 1 { loads += 1 }
            guard ptype == 4 else { continue }
            let off = Int(is64 ? r.u64(p + 8, little: le) : UInt64(r.u32(p + 4, little: le)))
            let size = Int(is64 ? r.u64(p + 32, little: le) : UInt64(r.u32(p + 16, little: le)))
            var n = off
            let end = min(off + size, r.b.count)
            while n + 12 <= end {
                let namesz = Int(r.u32(n, little: le)), descsz = Int(r.u32(n + 4, little: le)), ntype = r.u32(n + 8, little: le)
                let desc = n + 12 + align4(namesz)
                if ntype == 1 {  // NT_PRSTATUS
                    threads += 1
                    if pid == nil, desc + 36 <= end {
                        signal = Int(r.u16(desc + 12, little: le))
                        // pr_pid follows si_*(12) cursig(2+2) sigpend/sighold (2 longs).
                        pid = Int(r.u32(desc + 16 + (is64 ? 16 : 8), little: le))
                    }
                }
                n = desc + align4(descsz)
            }
        }
        let arch: String? = switch machine {
        case 3: "i386"
        case 40: "arm"
        case 62: "x86_64"
        case 183: "aarch64"
        case 243: is64 ? "riscv64" : "riscv32"
        case 8: "mips"
        case 20: "ppc"
        case 21: "ppc64"
        default: "elf-machine-\(machine)"
        }
        return CoreFileInfo(format: .elf, architecture: arch, threads: threads, memoryRegions: loads, pid: pid, signal: signal)
    }

    private static func macho(_ r: Reader, _ name: String) throws(SeeError) -> CoreFileInfo {
        let is64 = r.u32(0, little: true) == 0xfeedfacf
        let cpu = r.u32(4, little: true)
        let filetype = r.u32(12, little: true)
        guard filetype == 4 else { throw .unsupported("\(name) is a Mach-O file of type \(filetype), not a core (MH_CORE)") }
        let ncmds = Int(r.u32(16, little: true))
        var off = is64 ? 32 : 28
        var threads = 0, segs = 0
        for _ in 0..<ncmds {
            guard off + 8 <= r.b.count else { break }
            let cmd = r.u32(off, little: true), size = Int(r.u32(off + 4, little: true))
            if cmd == 0x4 || cmd == 0x5 { threads += 1 }
            if cmd == 0x1 || cmd == 0x19 { segs += 1 }
            guard size >= 8 else { break }
            off += size
        }
        let arch: String? = switch cpu {
        case 0x0100_0007: "x86_64"
        case 7: "i386"
        case 0x0100_000c: "arm64"
        case 0x0200_000c: "arm64_32"
        case 12: "arm"
        default: "mach-cpu-0x\(String(cpu, radix: 16))"
        }
        return CoreFileInfo(format: .machO, architecture: arch, threads: threads, memoryRegions: segs)
    }

    private static func minidump(_ r: Reader, _ name: String) throws(SeeError) -> CoreFileInfo {
        let nstreams = Int(r.u32(8, little: true)), dir = Int(r.u32(12, little: true))
        var threads = 0, regions = 0
        var arch: String?
        for i in 0..<nstreams {
            let e = dir + i * 12
            guard e + 12 <= r.b.count else { break }
            let type = r.u32(e, little: true), rva = Int(r.u32(e + 8, little: true))
            guard rva + 4 <= r.b.count else { continue }
            switch type {
            case 3: threads = Int(r.u32(rva, little: true))                   // ThreadListStream
            case 5: regions += Int(r.u32(rva, little: true))                  // MemoryListStream
            case 9: regions += Int(truncatingIfNeeded: r.u64(rva, little: true)) // Memory64ListStream
            case 7:                                                           // SystemInfoStream
                arch = switch r.u16(rva, little: true) {
                case 0: "i386"
                case 5: "arm"
                case 9: "x86_64"
                case 12, 0x8003: "aarch64"
                default: "minidump-cpu-\(r.u16(rva, little: true))"
                }
            default: break
            }
        }
        return CoreFileInfo(format: .minidump, architecture: arch, threads: threads, memoryRegions: regions)
    }

    private static func align4(_ n: Int) -> Int { (n + 3) & ~3 }

    private struct Reader {
        let b: [UInt8]
        init(_ b: [UInt8]) { self.b = b }
        func u16(_ o: Int, little: Bool) -> UInt16 {
            guard o + 2 <= b.count else { return 0 }
            return little ? UInt16(b[o]) | UInt16(b[o + 1]) << 8 : UInt16(b[o]) << 8 | UInt16(b[o + 1])
        }
        func u32(_ o: Int, little: Bool) -> UInt32 {
            guard o + 4 <= b.count else { return 0 }
            var v: UInt32 = 0
            for i in 0..<4 { v |= UInt32(b[o + (little ? i : 3 - i)]) << (8 * UInt32(i)) }
            return v
        }
        func u64(_ o: Int, little: Bool) -> UInt64 {
            guard o + 8 <= b.count else { return 0 }
            var v: UInt64 = 0
            for i in 0..<8 { v |= UInt64(b[o + (little ? i : 7 - i)]) << (8 * UInt64(i)) }
            return v
        }
    }
}
