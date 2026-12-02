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

    public static func load(file: MappedFile, options: LoadOptions = .init()) throws(SeeError) -> LoadedImage {
        if DyldSharedCache.isCache(file) {
            throw .invalidArgument(field: "cache_image", message: "\(file.url.lastPathComponent) is a dyld shared cache; pick one image with cache_image (open_binary) or `see cache analyze <image>`; list them with list_cache_images")
        }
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
                return try PELoader.load(file: file, options: options)
            }
            if let arch = options.architecture {
                return RawLoader.load(file: file, architecture: arch, base: options.rawBase)
            }
            throw .unsupported(String(format: "Unrecognised format (magic 0x%08x, %d bytes). Supported: Mach-O, ELF, PE, COFF objects, ar archives, kernel collections/IMG4, Intel HEX, S-record. For raw code pass an architecture and base address.", magic, file.size))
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
