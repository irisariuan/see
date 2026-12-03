public import SeeCore
public import Foundation

public struct LoadOptions: Sendable {
    /// Preferred architecture for universal binaries (default: host-compatible, arm64e > arm64 > x86_64).
    public var architecture: CPUArchitecture?
    /// For raw binaries: architecture and base address are required.
    public var rawBase: Address = 0
    /// Member of a container file to open: archive member, fileset entry (kext bundle id), … (Containers.swift).
    public var member: String?
    public init(architecture: CPUArchitecture? = nil, rawBase: Address = 0) {
        self.architecture = architecture
        self.rawBase = rawBase
    }
}

public enum Loader {
    /// Identify and load a binary. Never throws a bare "unsupported": the error names the
    /// detected format and what is supported.
    public static func load(url: URL, options: LoadOptions = .init()) throws(SeeError) -> LoadedImage {
        let file = try MappedFile(url: url)
        return try Trace.interval("load") { () throws(SeeError) -> LoadedImage in
            try load(file: file, options: options)
        }
    }

    /// Load one dylib out of a dyld shared cache. `image` is an install name or a unique suffix
    /// ("libsystem_c.dylib"); `cacheURL` nil means this machine's system cache.
    public static func loadCacheImage(cacheURL: URL? = nil, image: String) throws(SeeError) -> LoadedImage {
        let cache = try DyldSharedCache.open(url: cacheURL)
        return try cache.loadImage(named: image)
    }

    /// True when `url` is not a Mach-O, ELF, PE or dyld shared cache, so it can only be opened
    /// as raw code with an explicit language (UI: the language picker).
    public static func needsLanguage(_ url: URL) -> Bool {
        guard let h = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? h.close() }
        let b = [UInt8]((try? h.read(upToCount: 8)) ?? Data())
        guard b.count >= 4 else { return true }
        let magic = UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
        if [0xfeedfacf, 0xfeedface, 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca, 0x464c457f].contains(magic) { return false }
        if magic & 0xffff == 0x5a4d { return false }
        if b[0] == 0x02, let h = try? FileHandle(forReadingFrom: url), let head = try? h.read(upToCount: 512) {
            try? h.close()
            if head.withUnsafeBytes({ OMF51Loader.isOMF51($0) }) { return false }
        }
        if b.count >= 8, b.starts(with: Array("dyld_v1 ".utf8)) { return false }
        // DEX ("dex\n") and ZIP-based JAR/APK files.
        if b.starts(with: Array("dex\n".utf8)) || b.starts(with: [0x50, 0x4b, 0x03, 0x04]) { return false }
        // SQLite project files and other See documents are not raw code either.
        if b.starts(with: Array("SQLite f".utf8)) { return false }
        // Electron ASAR archives (Pickle header; members open with `member`).
        if b.starts(with: [4, 0, 0, 0]), url.pathExtension.lowercased() == "asar" { return false }
        return true
    }

    public static func load(file: MappedFile, options: LoadOptions = .init()) throws(SeeError) -> LoadedImage {
        if DyldSharedCache.isCache(file) {
            throw .invalidArgument(field: "cache_image", message: "\(file.url.lastPathComponent) is a dyld shared cache; pick one image with cache_image (open_binary) or `see cache analyze <image>`; list them with list_cache_images")
        }
        // JVM class files / JARs and Android DEX / APKs (before Mach-O: class files share 0xCAFEBABE).
        if let image = try ManagedLoader.load(file: file) { return image }
        // Containers (ar, universal archives, filesets, IMG4), COFF objects, Wasm, Intel HEX / S-record.
        if let image = try Containers.load(file: file, options: options) { return image }
        let r = ByteReader(file.bytes)
        let magic: UInt32 = (try? r.peek(UInt32.self, at: 0)) ?? 0
        switch magic {
        case 0xfeedfacf, 0xfeedface, 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca:
            return try MachOLoader.load(file: file, options: options)
        case 0x464c457f:
            return try ELFLoader.load(file: file, options: options)
        default:
            if magic & 0xffff == 0x5a4d {
                switch DOSExecutable.kind(of: file.bytes) {
                case .mz: return try MZLoader.load(file: file, options: options)
                case .ne: return try NELoader.load(file: file, options: options)
                case .le: throw .unsupported("\(file.url.lastPathComponent) is an LE/LX executable (VxD, OS/2 2.x, DOS extender); See loads PE, NE and DOS MZ executables")
                default: return try PELoader.load(file: file, options: options)
                }
            }
            if OMF51Loader.isOMF51(file.bytes) {
                return try OMF51Loader.load(file: file, options: options)
            }
            if let arch = options.architecture {
                return RawLoader.load(file: file, architecture: arch, base: options.rawBase)
            }
            throw .unsupported(String(format: "Unrecognised format (magic 0x%08x, %d bytes). Supported: Mach-O, ELF, PE, NE, DOS MZ, COFF objects, OMF-51, Java class/JAR, Android DEX/APK, ar archives, kernel collections/IMG4, Intel HEX, S-record. For raw code pass a language (list_languages) and base address.", magic, file.size))
        }
    }
}

enum RawLoader {
    static func load(file: MappedFile, architecture: CPUArchitecture, base: Address) -> LoadedImage {
        let seg = Segment(name: "RAW", vmaddr: base, vmsize: UInt64(file.size), fileOffset: 0, fileSize: UInt64(file.size),
                          protection: [.read, .execute])
        let sec = Section(segment: "RAW", name: "raw", address: base, size: UInt64(file.size), fileOffset: 0, kind: .code)
        return LoadedImage(file: file, format: .raw, architecture: architecture, sliceOffset: 0, sliceSize: file.size,
                           fileType: "raw", segments: [seg], sections: [sec], symbols: [], imports: [], importNames: [],
                           libraries: [], entryPoints: [EntryPoint(name: "start", address: base)], functionStarts: [],
                           fixups: [:], uuid: nil, platform: nil, minOS: nil, imageBase: base, objc: ObjCMetadata())
    }
}
