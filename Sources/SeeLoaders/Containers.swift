public import SeeCore
public import Foundation
import Synchronization

/// Formats beyond the core Mach-O/ELF/PE loaders, and container files that hold several
/// loadable images: `ar` archives (also inside universal files), MH_FILESET kernel collections
/// and IMG4/IM4P-wrapped kernel caches. A container is opened one member at a time
/// (`LoadOptions.member`, `open_binary {member}`); `members(of:)` lists them.
public enum Containers {
    public enum Kind: String, Sendable, Codable {
        case archive, universalArchive = "universal-archive", fileset, img4, asar
    }

    /// What a container is, its members, and (for IMG4) what the payload turned out to be.
    public struct Listing: Sendable, Codable {
        public var kind: Kind
        public var architecture: String?
        /// Architectures of a universal archive.
        public var architectures: [String]?
        public var payload: String?
        public var members: [ContainerMember]
    }

    // MARK: Detection

    public static func kind(of buf: UnsafeRawBufferPointer) -> Kind? {
        if ArArchive.isArchive(buf) { return .archive }
        if universalArchiveSlices(buf) != nil { return .universalArchive }
        if Fileset.isFileset(buf) { return .fileset }
        if buf.count > 8, buf[0] == 0x30, IM4P.isContainer(buf) { return .img4 }
        if buf.count > 16, buf[0] == 4, ASARArchive.isASAR(buf) { return .asar }
        return nil
    }

    // MARK: Universal archives

    struct ArchSlice { var arch: CPUArchitecture; var offset: Int; var size: Int }

    /// Slices of a universal file whose slices are all `ar` archives.
    static func universalArchiveSlices(_ buf: UnsafeRawBufferPointer) -> [ArchSlice]? {
        var r = ByteReader(buf, bigEndian: true)
        guard let magic = try? r.read(UInt32.self), magic == 0xcafebabe || magic == 0xcafebabf,
              let n = try? r.read(UInt32.self), n > 0, n < 64 else { return nil }
        let is64 = magic == 0xcafebabf
        var out: [ArchSlice] = []
        for _ in 0..<n {
            guard let cpu = try? r.read(UInt32.self), let sub = try? r.read(UInt32.self) else { return nil }
            let off: UInt64, size: UInt64
            if is64 {
                guard let o = try? r.read(UInt64.self), let s = try? r.read(UInt64.self), (try? r.skip(8)) != nil else { return nil }
                off = o; size = s
            } else {
                guard let o = try? r.read(UInt32.self), let s = try? r.read(UInt32.self), (try? r.skip(4)) != nil else { return nil }
                off = UInt64(o); size = UInt64(s)
            }
            guard off + size <= UInt64(buf.count), size >= 8 else { return nil }
            guard ArArchive.isArchive(UnsafeRawBufferPointer(rebasing: buf[Int(off)..<Int(off + size)])) else { return nil }
            if let a = MachOLoader.arch(cputype: cpu, subtype: sub) { out.append(ArchSlice(arch: a, offset: Int(off), size: Int(size))) }
        }
        return out.isEmpty ? nil : out
    }

    static func pickSlice(_ slices: [ArchSlice], _ want: CPUArchitecture?) throws(SeeError) -> ArchSlice {
        if let want {
            if let s = slices.first(where: { $0.arch == want }) { return s }
            throw .notFound("architecture \(want.rawValue) not in this universal library (available: \(slices.map(\.arch.rawValue).joined(separator: ", ")))")
        }
        for a in [CPUArchitecture.arm64e, .arm64, .x86_64, .x86, .arm] {
            if let s = slices.first(where: { $0.arch == a }) { return s }
        }
        return slices[0]
    }

    // MARK: IMG4 payload cache

    private static let payloadCache = Mutex<(key: String, file: MappedFile)?>(nil)

    /// The decompressed IM4P payload as an anonymous mapping (the last one is cached, so
    /// listing entries and then opening one decompresses once).
    static func payload(of file: MappedFile) throws(SeeError) -> (IM4P, MappedFile) {
        let im4p = try IM4P.parse(file.bytes)
        let key = "\(file.url.path)#\(file.size)#\(im4p.payloadOffset)"
        if let hit = payloadCache.withLock({ $0?.key == key ? $0?.file : nil }) { return (im4p, hit) }
        let bytes = try im4p.payload(of: file.bytes)
        let mapped = try MappedFile(url: file.url, contents: bytes)
        payloadCache.withLock { $0 = (key, mapped) }
        return (im4p, mapped)
    }

    // MARK: Listing

    public static func members(of url: URL, architecture: CPUArchitecture? = nil) throws(SeeError) -> Listing {
        try members(of: try MappedFile(url: url), architecture: architecture)
    }

    public static func members(of file: MappedFile, architecture: CPUArchitecture? = nil) throws(SeeError) -> Listing {
        let buf = file.bytes
        switch kind(of: buf) {
        case .archive:
            return Listing(kind: .archive, members: try ArArchive(buf).members().map(\.member))
        case .universalArchive:
            let slices = universalArchiveSlices(buf)!
            let s = try pickSlice(slices, architecture)
            let ar = try ArArchive(UnsafeRawBufferPointer(rebasing: buf[s.offset..<(s.offset + s.size)]))
            return Listing(kind: .universalArchive, architecture: s.arch.rawValue, architectures: slices.map(\.arch.rawValue),
                           members: ar.members().map(\.member))
        case .fileset:
            return Listing(kind: .fileset, members: try Fileset.members(buf))
        case .img4:
            let (im4p, payload) = try payload(of: file)
            let desc = "\(im4p.type) (\(im4p.description)), \(im4p.compression), \(payload.size) bytes"
            if Fileset.isFileset(payload.bytes) {
                return Listing(kind: .img4, payload: "fileset: " + desc, members: try Fileset.members(payload.bytes))
            }
            return Listing(kind: .img4, payload: (Loader.detectFormat(payload.bytes) ?? "data") + ": " + desc, members: [])
        case .asar:
            return Listing(kind: .asar, members: try ASARArchive(file: file).members())
        case nil:
            throw .invalidArgument(field: "path", message: "\(file.url.lastPathComponent) is not a container (archive, universal library, kernel collection, IMG4 or Electron ASAR)")
        }
    }

    // MARK: Loading

    /// Loads formats and containers the core loaders do not handle; nil means "not one of
    /// these" (the caller continues with Mach-O/ELF/PE/raw detection).
    static func load(file: MappedFile, options: LoadOptions) throws(SeeError) -> LoadedImage? {
        let buf = file.bytes
        let name = file.url.lastPathComponent
        switch kind(of: buf) {
        case .archive:
            return try loadArchiveMember(try ArArchive(buf), file: file, options: options, what: "an ar archive")
        case .universalArchive:
            let s = try pickSlice(universalArchiveSlices(buf)!, options.architecture)
            let ar = try ArArchive(UnsafeRawBufferPointer(rebasing: buf[s.offset..<(s.offset + s.size)]))
            var o = options
            o.architecture = s.arch
            return try loadArchiveMember(ar, file: file, options: o, what: "a universal static library (\(s.arch.rawValue) slice)")
        case .fileset:
            return try loadFilesetEntry(file: file, options: options, what: "a kernel collection (MH_FILESET)")
        case .img4:
            let (im4p, payload) = try payload(of: file)
            if Fileset.isFileset(payload.bytes) {
                return try loadFilesetEntry(file: payload, options: options, what: "an IMG4 kernel cache (\(im4p.type), \(im4p.compression))")
            }
            var o = options
            o.member = nil
            return try Loader.load(file: payload, options: o)
        case .asar:
            return try loadASARMember(try ASARArchive(file: file), options: options)
        case nil: break
        }
        if options.member != nil {
            throw .invalidArgument(field: "member", message: "\(name) is not a container (archive, universal library, kernel collection or IMG4); omit member")
        }
        if COFFLoader.header(buf) != nil { return try COFFLoader.load(file: file, options: options) }
        if WasmModule.isWasm(buf) {
            throw .unsupported("\(name) is a WebAssembly module. See has no SLEIGH processor for Wasm, so it is not analysed as a binary; use wasm_info and wasm_disassemble (MCP) or `see wasm info|disasm` (CLI)")
        }
        if HexImage.detect(buf) != nil { return try HexImage.load(file: file, options: options) }
        return nil
    }

    static func listHint(_ members: [ContainerMember]) -> String {
        let loadable = members.filter(\.loadable)
        let shown = loadable.prefix(6).map(\.name).joined(separator: ", ")
        return "\(loadable.count) loadable member\(loadable.count == 1 ? "" : "s")\(shown.isEmpty ? "" : ": \(shown)\(loadable.count > 6 ? ", …" : "")")"
    }

    static func loadArchiveMember(_ ar: ArArchive, file: MappedFile, options: LoadOptions, what: String) throws(SeeError) -> LoadedImage {
        let list = ar.members()
        guard let want = options.member else {
            throw .invalidArgument(field: "member", message: "\(file.url.lastPathComponent) is \(what) with \(listHint(list.map(\.member))); pick one with member (open_binary) and list them with list_members")
        }
        let hit = try findMember(want, in: list.map(\.member))
        let (entry, member) = list.first { $0.member.name == hit.name }!
        if member.kind == "import" {
            throw .unsupported("\(member.name) is an import descriptor (\(member.detail ?? "")) and holds no code; open an object member instead")
        }
        guard member.loadable else {
            throw .unsupported("archive member \(member.name) is not an object file See can load")
        }
        let mapped = try MappedFile(url: file.url, contents: Array(ar.bytes(of: entry)))
        var o = options
        o.member = nil
        return try Loader.load(file: mapped, options: o)
    }

    /// A native addon (.node) or other Mach-O/ELF/PE file inside an Electron ASAR.
    static func loadASARMember(_ asar: ASARArchive, options: LoadOptions) throws(SeeError) -> LoadedImage {
        let list = asar.members()
        guard let want = options.member else {
            throw .invalidArgument(field: "member", message: "\(asar.url.lastPathComponent) is an Electron ASAR archive with \(list.count) files and \(listHint(list)); pick a native addon with member (open_binary), list files with asar_list, read JS with asar_extract")
        }
        let hit = try findMember(want, in: list)
        guard hit.loadable else {
            throw .unsupported("\(hit.name) is \(hit.format ?? hit.kind) data, not a Mach-O/ELF/PE binary; read it with asar_extract (JavaScript is not opened as a binary)")
        }
        let mapped = try MappedFile(url: asar.url, contents: try asar.contents(of: hit.name))
        var o = options
        o.member = nil
        return try Loader.load(file: mapped, options: o)
    }

    static func loadFilesetEntry(file: MappedFile, options: LoadOptions, what: String) throws(SeeError) -> LoadedImage {
        let entries = try Fileset.entries(file.bytes)
        guard let want = options.member else {
            let kernel = entries.contains { $0.id == "com.apple.kernel" } ? " (the kernel is com.apple.kernel)" : ""
            throw .invalidArgument(field: "member", message: "\(file.url.lastPathComponent) is \(what) with \(entries.count) entries\(kernel); pick one with member (open_binary) and list them with list_members")
        }
        return try Fileset.load(file: file, entry: try Fileset.find(want, in: entries))
    }

    /// Exact name, `#N` (1-based position), or a unique suffix.
    public static func findMember(_ want: String, in members: [ContainerMember]) throws(SeeError) -> ContainerMember {
        if let m = members.first(where: { $0.name == want }) { return m }
        if want.hasPrefix("#"), let i = Int(want.dropFirst()), i >= 1, i <= members.count { return members[i - 1] }
        let hits = members.filter { $0.name.hasSuffix(want) || $0.name.lowercased() == want.lowercased() }
        if hits.count == 1 { return hits[0] }
        if hits.isEmpty { throw .notFound("no member named '\(want)' (\(members.count) members; list them with list_members)") }
        throw .invalidArgument(field: "member", message: "'\(want)' matches \(hits.count) members: \(hits.prefix(8).map(\.name).joined(separator: ", "))")
    }
}

extension Loader {
    /// A short name for the format of `buf` ("mach-o", "elf", "pe", "coff", "archive", …), or nil.
    public static func detectFormat(_ buf: UnsafeRawBufferPointer) -> String? {
        if let managed = ManagedLoader.detect(buf) { return managed }
        let r = ByteReader(buf)
        let magic: UInt32 = (try? r.peek(UInt32.self, at: 0)) ?? 0
        switch magic {
        case 0xfeedfacf, 0xfeedface: return Fileset.isFileset(buf) ? "fileset" : "mach-o"
        case 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca:
            return Containers.universalArchiveSlices(buf) != nil ? "universal-archive" : "mach-o"
        case 0x464c457f: return "elf"
        default: break
        }
        if magic & 0xffff == 0x5a4d {
            switch DOSExecutable.kind(of: buf) {
            case .mz: return "mz"
            case .ne: return "ne"
            case .le: return "le"
            default: return "pe"
            }
        }
        if OMF51Loader.isOMF51(buf) { return "omf51" }
        if ArArchive.isArchive(buf) { return "archive" }
        if COFFImportObject(buf) != nil { return "coff-import" }
        if COFFLoader.header(buf) != nil { return "coff" }
        if WasmModule.isWasm(buf) { return "wasm" }
        if buf.count > 8, buf[0] == 0x30, IM4P.isContainer(buf) { return "img4" }
        if let h = HexImage.detect(buf) { return h == .intelHex ? "ihex" : "srec" }
        if ASARArchive.isASAR(buf) { return "asar" }
        return nil
    }
}
