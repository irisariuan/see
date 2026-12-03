public import SeeCore
import Foundation
import SeeSleigh

/// Native ELF loader: ELF32/ELF64, little- and big-endian headers, for the architectures See has
/// SLEIGH specs for (x86-64, i386, AArch64, 32-bit ARM). Produces the same `LoadedImage` the
/// Mach-O loader does: PT_LOAD segments (zero-fill tails), typed sections, .symtab/.dynsym symbols,
/// DT_NEEDED libraries, PLT stubs and GOT slots named by symbol, RELA/REL/RELR relocations as
/// rebase/bind fixups, entry/init/fini entry points and .eh_frame/.ARM.exidx function starts.
/// Zero-copy: every table is read in place from the mapped file.
public enum ELFLoader {
    public static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage {
        var parser = try ELFParser(file: file, options: options)
        return parser.load()
    }

    /// One section header as stored in the file, including non-allocated sections (.debug_*,
    /// .symtab, .comment) that `LoadedImage.sections` leaves out because they have no address.
    public struct FileSection: Sendable, Hashable {
        public var name: String
        public var type: UInt32
        public var flags: UInt64
        public var address: Address
        public var fileOffset: UInt64
        public var size: UInt64
        public var isAllocated: Bool { flags & 0x2 != 0 }
        public var isNoBits: Bool { type == 8 }
    }

    /// All section headers of an ELF image (for DWARF and other consumers of non-allocated
    /// sections). Addresses are as stored in the file (not slid). Empty when the file has none.
    public static func fileSections(of image: LoadedImage) -> [FileSection] {
        guard image.format == .elf,
              let f = try? ELFFile(UnsafeRawBufferPointer(rebasing: image.file.bytes[image.sliceOffset..<(image.sliceOffset + image.sliceSize)])),
              let shdrs = try? f.sectionHeaders() else { return [] }
        return shdrs.map { FileSection(name: $0.name, type: $0.type, flags: $0.flags, address: $0.addr, fileOffset: $0.offset, size: $0.size) }
    }
}

// MARK: - Raw file access

/// Endian- and class-aware accessors over the mapped ELF bytes. Reads out of range return 0;
/// callers bounds-check whole tables first (`contains`).
struct ELFFile {
    let buf: UnsafeRawBufferPointer
    let reader: ByteReader
    let is64: Bool
    let bigEndian: Bool
    // Header
    let type: UInt16
    let machine: UInt16
    let entry: UInt64
    let phoff: UInt64
    let shoff: UInt64
    let flags: UInt32
    let phentsize: Int
    let phnum: Int
    let shentsize: Int
    let shnum: Int
    let shstrndx: Int
    let osabi: UInt8

    init(_ buf: UnsafeRawBufferPointer) throws(SeeError) {
        self.buf = buf
        guard buf.count >= 16, buf[0] == 0x7f, buf[1] == 0x45, buf[2] == 0x4c, buf[3] == 0x46 else {
            throw .malformed("not an ELF file (bad magic)")
        }
        guard buf[4] == 1 || buf[4] == 2 else { throw .malformed("ELF class \(buf[4]) is invalid (expected 1 = ELF32 or 2 = ELF64)") }
        guard buf[5] == 1 || buf[5] == 2 else { throw .malformed("ELF data encoding \(buf[5]) is invalid (expected 1 = little or 2 = big endian)") }
        is64 = buf[4] == 2
        bigEndian = buf[5] == 2
        osabi = buf[7]
        let r = ByteReader(buf, bigEndian: bigEndian)
        reader = r
        guard buf.count >= (is64 ? 64 : 52) else { throw .malformed("ELF header truncated (\(buf.count) bytes)") }
        type = try r.peek(UInt16.self, at: 16)
        machine = try r.peek(UInt16.self, at: 18)
        if is64 {
            entry = try r.peek(UInt64.self, at: 24)
            phoff = try r.peek(UInt64.self, at: 32)
            shoff = try r.peek(UInt64.self, at: 40)
            flags = try r.peek(UInt32.self, at: 48)
            phentsize = Int(try r.peek(UInt16.self, at: 54))
            var pn = Int(try r.peek(UInt16.self, at: 56))
            shentsize = Int(try r.peek(UInt16.self, at: 58))
            var sn = Int(try r.peek(UInt16.self, at: 60))
            var si = Int(try r.peek(UInt16.self, at: 62))
            Self.extended(r, is64: true, shoff: shoff, phnum: &pn, shnum: &sn, shstrndx: &si)
            phnum = pn; shnum = sn; shstrndx = si
        } else {
            entry = UInt64(try r.peek(UInt32.self, at: 24))
            phoff = UInt64(try r.peek(UInt32.self, at: 28))
            shoff = UInt64(try r.peek(UInt32.self, at: 32))
            flags = try r.peek(UInt32.self, at: 36)
            phentsize = Int(try r.peek(UInt16.self, at: 42))
            var pn = Int(try r.peek(UInt16.self, at: 44))
            shentsize = Int(try r.peek(UInt16.self, at: 46))
            var sn = Int(try r.peek(UInt16.self, at: 48))
            var si = Int(try r.peek(UInt16.self, at: 50))
            Self.extended(r, is64: false, shoff: shoff, phnum: &pn, shnum: &sn, shstrndx: &si)
            phnum = pn; shnum = sn; shstrndx = si
        }
    }

    /// Extended numbering: counts that overflow 16 bits live in section header 0.
    private static func extended(_ r: ByteReader, is64: Bool, shoff: UInt64, phnum: inout Int, shnum: inout Int, shstrndx: inout Int) {
        guard shoff > 0, shoff < UInt64(r.buffer.count) else { return }
        let o = Int(shoff)
        if shnum == 0 {
            let size = is64 ? (try? r.peek(UInt64.self, at: o + 32)) : (try? r.peek(UInt32.self, at: o + 20)).map(UInt64.init)
            shnum = Int(min(size ?? 0, 1 << 24))
        }
        if shstrndx == 0xffff, let link: UInt32 = try? r.peek(UInt32.self, at: o + (is64 ? 40 : 24)) { shstrndx = Int(link) }
        if phnum == 0xffff, let info: UInt32 = try? r.peek(UInt32.self, at: o + (is64 ? 44 : 28)) { phnum = Int(info) }
    }

    var wordSize: Int { is64 ? 8 : 4 }

    @inline(__always) func u8(_ o: Int) -> UInt8 { (try? reader.peek(UInt8.self, at: o)) ?? 0 }
    @inline(__always) func u16(_ o: Int) -> UInt16 { (try? reader.peek(UInt16.self, at: o)) ?? 0 }
    @inline(__always) func u32(_ o: Int) -> UInt32 { (try? reader.peek(UInt32.self, at: o)) ?? 0 }
    @inline(__always) func u64(_ o: Int) -> UInt64 { (try? reader.peek(UInt64.self, at: o)) ?? 0 }
    /// Address / offset / xword sized field.
    @inline(__always) func word(_ o: Int) -> UInt64 { is64 ? u64(o) : UInt64(u32(o)) }
    /// Signed word (RELA addends).
    @inline(__always) func sword(_ o: Int) -> Int64 { is64 ? Int64(bitPattern: u64(o)) : Int64(Int32(bitPattern: u32(o))) }

    func contains(_ off: UInt64, _ size: UInt64) -> Bool {
        off <= UInt64(buf.count) && size <= UInt64(buf.count) - off
    }

    /// NUL-terminated string at `o`, bounded by `limit` bytes (fast path through memchr).
    func cString(_ o: Int, limit: Int = 4096) -> String? {
        guard o >= 0, o < buf.count, let base = buf.baseAddress else { return nil }
        let n = min(limit, buf.count - o)
        let start = base + o
        let len = memchr(start, 0, n).map { $0 - UnsafeMutableRawPointer(mutating: start) } ?? n
        return String(decoding: UnsafeRawBufferPointer(start: start, count: len), as: UTF8.self)
    }

    // MARK: Tables

    struct ProgramHeader {
        var type: UInt32, flags: UInt32, offset: UInt64, vaddr: UInt64, filesz: UInt64, memsz: UInt64, align: UInt64
    }

    struct SectionHeader {
        var index: Int
        var name: String
        var type: UInt32
        var flags: UInt64
        var addr: UInt64
        var offset: UInt64
        var size: UInt64
        var link: UInt32
        var info: UInt32
        var align: UInt64
        var entsize: UInt64
        var isAlloc: Bool { flags & 0x2 != 0 }
        var isExec: Bool { flags & 0x4 != 0 }
        var isWrite: Bool { flags & 0x1 != 0 }
        var isNoBits: Bool { type == 8 }
        var isTLS: Bool { flags & 0x400 != 0 }
    }

    func programHeaders() -> [ProgramHeader] {
        let esz = is64 ? 56 : 32
        guard phnum > 0, phoff > 0, phentsize >= esz, contains(phoff, UInt64(phnum) * UInt64(phentsize)) else { return [] }
        var out: [ProgramHeader] = []
        out.reserveCapacity(phnum)
        for i in 0..<phnum {
            let o = Int(phoff) + i * phentsize
            if is64 {
                out.append(ProgramHeader(type: u32(o), flags: u32(o + 4), offset: u64(o + 8), vaddr: u64(o + 16),
                                         filesz: u64(o + 32), memsz: u64(o + 40), align: u64(o + 48)))
            } else {
                out.append(ProgramHeader(type: u32(o), flags: u32(o + 24), offset: UInt64(u32(o + 4)), vaddr: UInt64(u32(o + 8)),
                                         filesz: UInt64(u32(o + 16)), memsz: UInt64(u32(o + 20)), align: UInt64(u32(o + 28))))
            }
        }
        return out
    }

    /// Section headers with names. Returns [] (not an error) when the table is absent or
    /// points outside the file: stripped/sstrip'ed binaries still load from segments.
    func sectionHeaders() throws(SeeError) -> [SectionHeader] {
        let esz = is64 ? 64 : 40
        guard shnum > 0, shoff > 0, shentsize >= esz, contains(shoff, UInt64(shnum) * UInt64(shentsize)) else { return [] }
        var out: [SectionHeader] = []
        out.reserveCapacity(shnum)
        for i in 0..<shnum {
            let o = Int(shoff) + i * shentsize
            if is64 {
                out.append(SectionHeader(index: i, name: "", type: u32(o + 4), flags: u64(o + 8), addr: u64(o + 16), offset: u64(o + 24),
                                         size: u64(o + 32), link: u32(o + 40), info: u32(o + 44), align: u64(o + 48), entsize: u64(o + 56)))
            } else {
                out.append(SectionHeader(index: i, name: "", type: u32(o + 4), flags: UInt64(u32(o + 8)), addr: UInt64(u32(o + 12)),
                                         offset: UInt64(u32(o + 16)), size: UInt64(u32(o + 20)), link: u32(o + 24), info: u32(o + 28),
                                         align: UInt64(u32(o + 32)), entsize: UInt64(u32(o + 36))))
            }
        }
        if shstrndx > 0, shstrndx < out.count {
            let strtab = out[shstrndx]
            if contains(strtab.offset, strtab.size) {
                for i in out.indices {
                    let n = UInt64(u32(Int(shoff) + i * shentsize))
                    if n < strtab.size { out[i].name = cString(Int(strtab.offset + n), limit: Int(strtab.size - n)) ?? "" }
                }
            }
        }
        return out
    }
}

// MARK: - Parser

struct ELFParser {
    // ELF constants
    static let ET_REL: UInt16 = 1, ET_EXEC: UInt16 = 2, ET_DYN: UInt16 = 3, ET_CORE: UInt16 = 4
    static let PT_LOAD: UInt32 = 1, PT_DYNAMIC: UInt32 = 2, PT_INTERP: UInt32 = 3, PT_NOTE: UInt32 = 4
    static let PT_GNU_EH_FRAME: UInt32 = 0x6474_e550, PT_ARM_EXIDX: UInt32 = 0x7000_0001
    static let SHT_SYMTAB: UInt32 = 2, SHT_RELA: UInt32 = 4, SHT_HASH: UInt32 = 5, SHT_DYNAMIC: UInt32 = 6, SHT_NOTE: UInt32 = 7
    static let SHT_NOBITS: UInt32 = 8, SHT_REL: UInt32 = 9, SHT_DYNSYM: UInt32 = 11, SHT_RELR: UInt32 = 19
    static let SHT_ARM_EXIDX: UInt32 = 0x7000_0001
    static let SHT_ANDROID_REL: UInt32 = 0x6000_0001, SHT_ANDROID_RELA: UInt32 = 0x6000_0002, SHT_GROUP: UInt32 = 17
    static let SHT_ANDROID_RELR: UInt32 = 0x6fff_ff00

    let file: MappedFile
    let options: LoadOptions
    let f: ELFFile
    let arch: CPUArchitecture
    var phdrs: [ELFFile.ProgramHeader] = []
    var shdrs: [ELFFile.SectionHeader] = []
    /// Address ranges backed by the file, in link-time (unslid) addresses: PT_LOAD segments, or
    /// the synthetic layout of an ET_REL object.
    var loads: [(vaddr: UInt64, memsz: UInt64, offset: UInt64, filesz: UInt64, flags: UInt32, name: String)] = []
    /// ET_REL: assigned address per section index.
    var relocatableAddress: [Int: UInt64] = [:]
    /// Added to every link-time address (PIE/shared objects loaded at a chosen base).
    var slide: UInt64 = 0
    /// ARM: defined function symbols with / without the Thumb bit.
    var thumbVotes = 0, armVotes = 0
    /// ET_REL: synthetic COMMON / .got / EXTERNAL blocks and the resulting layout.
    var objectAreas: [ObjectArea] = []
    var objectLayout: ELFObjectLayout?

    init(file: MappedFile, options: LoadOptions) throws(SeeError) {
        self.file = file
        self.options = options
        f = try ELFFile(file.bytes)
        arch = try Self.architecture(f, options: options)
    }

    static func machineName(_ m: UInt16) -> String {
        switch m {
        case 2: "SPARC"; case 3: "x86 (i386)"; case 4: "Motorola 68000"; case 5: "Motorola 88000"; case 7: "Intel 80860"
        case 8: "MIPS"; case 10: "MIPS RS3000 LE"; case 15: "PA-RISC"; case 18: "SPARC32PLUS"; case 20: "PowerPC"
        case 21: "PowerPC64"; case 22: "IBM S/390"; case 40: "ARM"; case 42: "SuperH"; case 43: "SPARC V9"
        case 50: "IA-64"; case 62: "x86-64"; case 83: "AVR"; case 92: "OpenRISC"; case 94: "Xtensa"; case 105: "MSP430"
        case 164: "Hexagon"; case 183: "AArch64"; case 190: "NVIDIA CUDA"; case 220: "Z80"; case 224: "AMD GPU"
        case 243: "RISC-V"; case 247: "eBPF"; case 258: "LoongArch"
        default: "unknown"
        }
    }

    static func architecture(_ f: ELFFile, options: LoadOptions = .init()) throws(SeeError) -> CPUArchitecture {
        let name = machineName(f.machine)
        // An explicit language (`--language`, open_binary `language`) wins over the header.
        if let want = options.architecture, want.isLanguageID || !CPUArchitecture.originalFamilies.contains(want) {
            return want
        }
        if !f.bigEndian {
            switch f.machine {
            case 62:
                guard f.is64 else { throw .unsupported("ELF32 x86-64 (x32 ABI) is not supported: See models x86-64 with 64-bit pointers.") }
                return .x86_64
            case 3:
                guard !f.is64 else { throw .unsupported("ELF64 file with machine x86 (i386) is not supported.") }
                return .x86
            case 183 where f.is64: return .arm64
            case 40:
                guard !f.is64 else { throw .unsupported("ELF64 file with machine ARM is not supported.") }
                return .arm
            default: break
            }
        }
        // Everything else: the bundled .opinion files map e_machine / e_flags to a language.
        let pairs = LanguageRegistry.shared.query(loader: .elf, primary: [String(f.machine)], secondary: UInt64(f.flags),
                                                  bigEndian: f.bigEndian, is64: f.is64)
        guard let best = pairs.first else {
            let e = f.bigEndian ? "big-endian" : "little-endian"
            throw .unsupported("\(f.is64 ? "ELF64" : "ELF32") \(e) machine \(name) (e_machine \(f.machine)) has no bundled SLEIGH language. Pick one with --language (list_languages).")
        }
        return CPUArchitecture(language: best.fullID)
    }

    // MARK: Address helpers (link-time addresses)

    /// File offset of `len` bytes at link-time address `va`, if file-backed.
    func offset(of va: UInt64, _ len: UInt64 = 1) -> Int? {
        for l in loads where va >= l.vaddr && va &- l.vaddr < l.filesz && l.filesz - (va - l.vaddr) >= len {
            let o = l.offset + (va - l.vaddr)
            return f.contains(o, len) ? Int(o) : nil
        }
        return nil
    }

    func isExecutable(_ va: UInt64) -> Bool {
        loads.contains { va >= $0.vaddr && va &- $0.vaddr < $0.memsz && $0.flags & 1 != 0 }
    }

    func readWord(at va: UInt64) -> UInt64? { offset(of: va, UInt64(f.wordSize)).map { f.word($0) } }

    // MARK: Load

    mutating func load() -> LoadedImage {
        phdrs = f.programHeaders()
        shdrs = (try? f.sectionHeaders()) ?? []
        let isRel = f.type == Self.ET_REL

        // Segments
        var segments: [Segment] = []
        if isRel {
            layoutRelocatable()
        } else {
            var i = 0
            for p in phdrs where p.type == Self.PT_LOAD && max(p.memsz, p.filesz) > 0 {
                let fsz = f.contains(p.offset, 0) ? min(p.filesz, UInt64(f.buf.count) - p.offset) : 0
                let memsz = max(p.memsz, fsz)
                guard !p.vaddr.addingReportingOverflow(memsz).overflow else { continue } // malformed
                loads.append((p.vaddr, memsz, fsz > 0 ? p.offset : 0, fsz, p.flags, "LOAD\(i)"))
                i += 1
            }
            // PIE / shared objects linked at 0 load at 0x100000 by default (as Ghidra does), so
            // constants in the first pages still read as addresses (string literals, globals).
            if f.type == Self.ET_DYN, let low = loads.map(\.vaddr).min(), options.rawBase != 0 || low < 0x10000 {
                slide = (options.rawBase != 0 ? options.rawBase : 0x100000) &- (low & ~0xfff)
            }
        }
        // A slide must not wrap any segment (ranges are Swift `Range`s).
        if slide != 0, loads.contains(where: { ($0.vaddr &+ slide).addingReportingOverflow($0.memsz).overflow }) {
            slide = 0
        }
        for l in loads {
            var prot: Protection = []
            if l.flags & 4 != 0 { prot.insert(.read) }
            if l.flags & 2 != 0 { prot.insert(.write) }
            if l.flags & 1 != 0 { prot.insert(.execute) }
            segments.append(Segment(name: l.name, vmaddr: l.vaddr &+ slide, vmsize: l.memsz, fileOffset: l.offset,
                                    fileSize: l.filesz, protection: prot))
        }

        let sections = buildSections(segments: segments)
        let dyn = parseDynamic()
        var ctx = SymbolContext()
        let symbols = buildSymbols(dyn: dyn, ctx: &ctx)
        var imports = ImportBuilder()
        let fixups = isRel ? applyObjectRelocations(imports: &imports) : applyRelocations(dyn: dyn, ctx: ctx, imports: &imports)
        let libraries = dyn.needed

        // PLT stubs → import stubs.
        resolvePLT(sections: sections, dyn: dyn, imports: &imports)

        // Copy relocations name the data they copy into the executable.
        var allSymbols = symbols
        // TLS GOT slots: `name@tpoff`, `name@dtpmod`, … (`__tls_module` for the image's own module id).
        if !imports.tls.isEmpty {
            var have = Set(symbols.map(\.address))
            for (addr, name, kind) in imports.tls {
                let suffix: String
                switch kind {
                case .tlsModule: suffix = "dtpmod"
                case .tlsOffset: suffix = "dtpoff"
                case .tlsTPOffset: suffix = "tpoff"
                default: suffix = "tlsdesc"
                }
                let base = name.isEmpty ? "__tls" : name
                guard have.insert(addr &+ slide).inserted else { continue }
                allSymbols.append(ImageSymbol(name: name.isEmpty && kind == .tlsModule ? "__tls_module" : "\(base)@\(suffix)",
                                              address: addr &+ slide, kind: .data, isExported: false,
                                              size: UInt64(kind == .tlsDesc ? 2 * f.wordSize : f.wordSize)))
            }
        }
        if !imports.copied.isEmpty {
            let have = Set(symbols.map(\.address))
            for (addr, name, size) in imports.copied where !have.contains(addr &+ slide) {
                allSymbols.append(ImageSymbol(name: name, address: addr &+ slide, kind: .data, isExported: true, size: size > 0 ? size : nil))
            }
        }

        let image0 = LoadedImage(
            file: file, format: .elf, architecture: arch, sliceOffset: 0, sliceSize: file.size, fileType: "", segments: segments,
            sections: sections, symbols: [], imports: [], importNames: imports.names, libraries: libraries, entryPoints: [],
            functionStarts: [], fixups: fixups, uuid: nil, platform: nil, minOS: nil, imageBase: 0, objc: ObjCMetadata())
        let entries = entryPoints(dyn: dyn, symbols: allSymbols, image: image0)
        let starts = functionStarts(sections: sections)
        let notes = parseNotes()
        let lowest = loads.map(\.vaddr).min() ?? 0
        let imageBase = (lowest &+ slide)

        let refs = imports.refs.map { r -> ImportRef in
            var r = r
            r.address = r.address &+ slide
            r.library = imports.library(for: r.name, dyn: dyn)
            return r
        }
        return LoadedImage(
            file: file, format: .elf, architecture: arch, sliceOffset: 0, sliceSize: file.size,
            fileType: fileType(dyn: dyn), segments: segments, sections: sections, symbols: allSymbols, imports: refs,
            importNames: imports.names, libraries: libraries, entryPoints: entries, functionStarts: starts, fixups: fixups,
            uuid: notes.buildID, platform: platform(notes: notes, dyn: dyn), minOS: notes.minOS, imageBase: imageBase,
            objc: ObjCMetadata(), languageOverride: languageOverride, addressSlide: slide,
            contextRanges: armContextRanges(sections: sections, defaultThumb: languageOverride == "ARM:LE:32:v8T:default"),
            objectLayout: objectLayout)
    }

    /// ELF AArch64 uses the generic AAPCS64 compiler spec, not Apple's (variadic arguments are
    /// passed in registers on Linux/Android, on the stack on Apple platforms).
    /// 32-bit ARM images whose entry point (or most function symbols) carry the Thumb bit select
    /// the Thumb-default ARM language, so functions decode as Thumb (Debian armhf, Android).
    var languageOverride: String? {
        switch arch {
        case .arm64: return "AARCH64:LE:64:v8A:default"
        case .arm:
            let thumb = f.entry != 0 ? f.entry & 1 != 0 : thumbVotes > armVotes
            return thumb ? "ARM:LE:32:v8T:default" : nil
        default: return nil
        }
    }

    // MARK: Sections

    func sectionAddress(_ s: ELFFile.SectionHeader) -> UInt64 {
        if f.type == Self.ET_REL { return relocatableAddress[s.index] ?? 0 }
        return s.addr &+ slide
    }

    func buildSections(segments: [Segment]) -> [Section] {
        var out: [Section] = []
        for s in shdrs where s.isAlloc && s.size > 0 && !(s.isNoBits && s.isTLS) {
            if f.type == Self.ET_REL && relocatableAddress[s.index] == nil { continue }
            let addr = sectionAddress(s)
            guard !addr.addingReportingOverflow(s.size).overflow else { continue }
            let seg = segments.first { addr >= $0.vmaddr && addr < $0.vmaddr &+ $0.vmsize }
            guard seg != nil else { continue } // not mapped by any PT_LOAD
            let kind = sectionKind(s)
            var sec = Section(segment: seg?.name ?? "", name: s.name, address: addr, size: s.size,
                              fileOffset: s.isNoBits ? 0 : s.offset, kind: kind)
            if kind == .symbolStubs { sec.reserved2 = UInt32(pltEntrySize(s)) }
            out.append(sec)
        }
        for a in objectAreas {
            var sec = Section(segment: a.name, name: a.name, address: a.address, size: a.size, fileOffset: 0, kind: a.kind)
            if a.kind == .symbolStubs { sec.reserved2 = UInt32(objectLayout?.externalSlotSize ?? 8) }
            out.append(sec)
        }
        out.sort { $0.address < $1.address }
        // Keep sections disjoint (lookups binary-search them).
        var disjoint: [Section] = []
        disjoint.reserveCapacity(out.count)
        for var s in out {
            if let last = disjoint.last, last.address &+ last.size > s.address {
                let end = s.address &+ s.size
                guard end > last.address &+ last.size else { continue }
                s.size = end - (last.address &+ last.size)
                s.address = last.address &+ last.size
            }
            disjoint.append(s)
        }
        if !disjoint.isEmpty {
            // Non-allocated DWARF sections have no address; list them past the end of the image
            // (never mapped by a segment) so consumers find them by name and file offset.
            var next = ((disjoint.map { $0.address &+ $0.size } + segments.map { $0.vmaddr &+ $0.vmsize }).max() ?? 0)
            for s in shdrs where !s.isAlloc && !s.isNoBits && s.size > 0 && (s.name.hasPrefix(".debug_") || s.name.hasPrefix(".zdebug_"))
                && f.contains(s.offset, s.size) {
                guard next < 1 << 62, s.size < 1 << 40 else { break }
                next = (next + 0xfff) & ~0xfff
                disjoint.append(Section(segment: "", name: s.name, address: next, size: s.size, fileOffset: s.offset, kind: .other))
                next &+= s.size
            }
            return disjoint
        }
        // No section headers: one synthetic section per segment so code/data lookups work.
        return segments.filter { $0.vmsize > 0 }.map { seg in
            let kind: Section.Kind = seg.protection.contains(.execute) ? .code
                : seg.fileSize == 0 ? .zeroFill : seg.protection.contains(.write) ? .data : .constData
            let name = kind == .code ? "code" : kind == .zeroFill ? "bss" : kind == .data ? "data" : "rodata"
            return Section(segment: seg.name, name: name, address: seg.vmaddr, size: seg.vmsize, fileOffset: seg.fileOffset, kind: kind)
        }
    }

    func sectionKind(_ s: ELFFile.SectionHeader) -> Section.Kind {
        let n = s.name
        if s.isExec {
            if n == ".plt" || n.hasPrefix(".plt.") || n == ".iplt" || n == ".plt.sec" { return .symbolStubs }
            return .code
        }
        if s.isNoBits { return .zeroFill }
        switch n {
        case ".got": return .nonLazyPointers
        case ".got.plt": return .lazyPointers
        case ".interp", ".dynamic", ".dynsym", ".dynstr", ".hash", ".gnu.hash", ".gnu.version", ".gnu.version_r", ".gnu.version_d",
             ".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".ARM.exidx", ".ARM.extab", ".relr.dyn", ".gnu.property":
            return .other
        default: break
        }
        if n.hasPrefix(".rel") && (s.type == Self.SHT_RELA || s.type == Self.SHT_REL || s.type == Self.SHT_RELR || s.type == Self.SHT_ANDROID_RELR
                                   || s.type == Self.SHT_ANDROID_REL || s.type == Self.SHT_ANDROID_RELA) { return .other }
        if n.hasPrefix(".note") || s.type == Self.SHT_NOTE { return .other }
        if s.flags & 0x20 != 0 { return .cstrings } // SHF_STRINGS
        if s.isWrite { return .data }
        return .constData
    }

    func pltEntrySize(_ s: ELFFile.SectionHeader) -> Int {
        switch arch {
        case .arm: return 12
        case .arm64, .arm64e: return 16
        case .x86, .x86_64:
            if s.entsize == 8 || s.entsize == 16 { return Int(s.entsize) }
            return s.name == ".plt.got" ? 8 : 16
        default:
            return s.entsize > 0 && s.entsize <= 64 ? Int(s.entsize) : 16
        }
    }

    // MARK: File type / platform

    func fileType(dyn: DynamicInfo) -> String {
        let hasInterp = phdrs.contains { $0.type == Self.PT_INTERP }
        switch f.type {
        case Self.ET_EXEC: return hasInterp ? "ELF executable" : "ELF executable (static)"
        case Self.ET_DYN:
            let pie = dyn.flags1 & 0x0800_0000 != 0
            if pie { return hasInterp ? "ELF executable (PIE)" : "ELF executable (static PIE)" }
            if hasInterp && dyn.soname == nil { return "ELF executable (PIE)" }
            return "ELF shared object"
        case Self.ET_REL: return "ELF relocatable object"
        case Self.ET_CORE: return "ELF core dump"
        default: return String(format: "ELF type 0x%x", f.type)
        }
    }

    var interpreter: String? {
        guard let p = phdrs.first(where: { $0.type == Self.PT_INTERP }), f.contains(p.offset, p.filesz) else { return nil }
        return f.cString(Int(p.offset), limit: Int(min(p.filesz, 4096)))
    }

    func platform(notes: NoteInfo, dyn: DynamicInfo) -> String? {
        if let p = notes.platform { return p }
        switch f.osabi {
        case 2: return "NetBSD"
        case 3: return "Linux"
        case 6: return "Solaris"
        case 9: return "FreeBSD"
        case 12: return "OpenBSD"
        default: break
        }
        if let i = interpreter {
            if i.contains("/system/bin/linker") { return "Android" }
            if i.contains("ld-linux") || i.contains("ld64.so") || i.contains("ld-musl") || i.hasPrefix("/lib") { return "Linux" }
        }
        return nil
    }
}
