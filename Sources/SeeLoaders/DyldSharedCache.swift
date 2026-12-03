public import SeeCore
public import Foundation
import Synchronization

/// Native reader for the dyld shared cache (`dyld_shared_cache_<arch>` plus its `.01`, `.02`, …,
/// `.dylddata`, `.dyldreadonly`, `.dyldlinkedit` subcaches and the optional `.symbols` file).
///
/// Every file is mmap'd read-only; nothing is copied. Addresses are the cache's unslid virtual
/// addresses (e.g. `0x180000000…`). Pointers stored in slid mappings are decoded through the
/// mapping's slide info (v1 to v5). Expensive per-image indexes (export maps,
/// the address→image index) are built lazily and cached for the lifetime of the object, so one
/// `DyldSharedCache` should be shared: use `DyldSharedCache.open(url:)`.
public final class DyldSharedCache: Sendable {
    // MARK: Public model

    public struct Mapping: Sendable, Hashable {
        public var address: Address
        public var size: UInt64
        public var fileOffset: UInt64
        public var maxProtection: UInt32
        public var initProtection: UInt32
        /// DYLD_CACHE_MAPPING_* flags (0x1 auth data, 0x2 dirty, 0x4 const, 0x8 text stubs, 0x20 read-only data, …).
        public var flags: UInt64
        /// Index into `files` (0 = main cache file).
        public var fileIndex: Int
        public var slideInfoVersion: Int?
        var slide: SlideInfo?

        public var range: Range<Address> { address..<(address + size) }
        public var isExecutable: Bool { initProtection & 4 != 0 }
        public var isWritable: Bool { initProtection & 2 != 0 }
        public var isTextStubs: Bool { flags & 0x8 != 0 }

        public var kindDescription: String {
            var parts: [String] = []
            if flags & 0x1 != 0 { parts.append("auth") }
            if flags & 0x2 != 0 { parts.append("dirty") }
            if flags & 0x4 != 0 { parts.append("const") }
            if flags & 0x8 != 0 { parts.append("stubs") }
            if flags & 0x10 != 0 { parts.append("config") }
            if flags & 0x20 != 0 { parts.append("readonly") }
            if flags & 0x40 != 0 { parts.append("tpro") }
            if parts.isEmpty { parts.append(isExecutable ? "text" : initProtection == 1 ? "linkedit" : "data") }
            return parts.joined(separator: ",")
        }
    }

    public struct SubCache: Sendable, Hashable {
        public var suffix: String
        public var uuid: String
        public var vmOffset: UInt64
        public var fileIndex: Int
    }

    public struct ImageEntry: Sendable, Hashable {
        /// Index in the cache's image list (aliases share an address but have their own index).
        public var index: Int
        public var path: String
        public var address: Address
        public var uuid: String?
        public var textSize: UInt64?
        /// True when another entry with a lower index has the same mach header (symlink alias).
        public var isAlias: Bool
    }

    public let url: URL
    public let magic: String
    public let architecture: CPUArchitecture
    public let uuid: String
    public let platform: String?
    public let osVersion: String?
    public let formatVersion: Int
    /// Unslid address of the first mapping (cache base for slide-info and ObjC offsets).
    public let baseAddress: Address
    public let sharedRegionSize: UInt64
    public let mappings: [Mapping]
    public let subCaches: [SubCache]
    public let images: [ImageEntry]
    /// URL of the `.symbols` file, when the cache has one and it exists.
    public let symbolsFileURL: URL?
    /// Files in `fileIndex` order (main cache first).
    public let files: [MappedFile]
    /// Address of the ObjC optimisation header (nil for caches without one).
    public let objcOptsAddress: Address?

    let localSymbols: LocalSymbolsInfo?
    /// Whether unexported local symbols are available (from `.symbols` or an embedded table).
    public var hasLocalSymbols: Bool { localSymbols != nil }
    private let primaryIndexByAddress: [Address: Int]
    private let pathIndex: [String: Int]

    private struct State {
        var headers: [Int: CacheImageHeader] = [:]
        var exportMaps: [Int: [Address: [String]]] = [:]
        var segmentIndex: [(start: Address, end: Address, image: Int)]?
        var textIndex: [(start: Address, end: Address, image: Int)]?
        var objcIndexes: [Int: [String: [Address]]] = [:]
    }
    private let state = Mutex(State())

    /// Name index built once from one of the ObjC preoptimised hash tables (see DyldSharedCacheObjC.swift).
    func cachedObjCIndex(_ key: Int, build: () -> [String: [Address]]) -> [String: [Address]] {
        if let m = state.withLock({ $0.objcIndexes[key] }) { return m }
        let m = build()
        state.withLock { $0.objcIndexes[key] = m }
        return m
    }

    // MARK: Shared instances

    private static let openCaches = Mutex<[String: DyldSharedCache]>([:])

    /// Default system cache for this machine's architecture (Cryptex location first, then the legacy path).
    public static var systemCacheURL: URL? {
        #if arch(arm64)
        let names = ["dyld_shared_cache_arm64e", "dyld_shared_cache_arm64"]
        #else
        let names = ["dyld_shared_cache_x86_64h", "dyld_shared_cache_x86_64"]
        #endif
        let dirs = ["/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld", "/System/Cryptexes/OS/System/Library/dyld",
                    "/System/Library/dyld", "/System/Library/Caches/com.apple.dyld"]
        for d in dirs {
            for n in names where FileManager.default.fileExists(atPath: d + "/" + n) {
                return URL(fileURLWithPath: d + "/" + n)
            }
        }
        return nil
    }

    /// Open (or return the already-open) cache at `url`; nil means the system cache.
    public static func open(url: URL? = nil) throws(SeeError) -> DyldSharedCache {
        guard let u = url ?? systemCacheURL else {
            throw .notFound("no dyld shared cache found on this system; pass a cache path")
        }
        let key = u.standardizedFileURL.path
        if let c = openCaches.withLock({ $0[key] }) { return c }
        let c = try DyldSharedCache(url: u.standardizedFileURL)
        return openCaches.withLock { m in
            if let existing = m[key] { return existing }
            m[key] = c
            return c
        }
    }

    /// Whether `file` starts with a dyld shared cache header.
    public static func isCache(_ file: MappedFile) -> Bool {
        guard file.size >= 16 else { return false }
        return memcmp(file.base, "dyld_v1 ", 8) == 0
    }

    // MARK: Init

    public init(url: URL) throws(SeeError) {
        self.url = url
        let main = try MappedFile(url: url)
        guard DyldSharedCache.isCache(main) else {
            throw .malformed("\(url.path) is not a dyld shared cache (magic does not start with 'dyld_v1')")
        }
        let r = ByteReader(main.bytes)
        magic = r.fixedString(at: 0, length: 16)
        let archName = magic.split(separator: " ").last.map(String.init) ?? ""
        switch archName {
        case "arm64e": architecture = .arm64e
        case "arm64": architecture = .arm64
        case "x86_64", "x86_64h": architecture = .x86_64
        default: throw .unsupported("dyld shared cache architecture '\(archName)' is not supported (arm64e, arm64, x86_64 are)")
        }
        let mappingOffset = Int(try r.peek(UInt32.self, at: 16))
        func has(_ off: Int) -> Bool { mappingOffset > off }
        uuid = MachOLoader.formatUUID((0..<16).map { (try? r.peek(UInt8.self, at: 88 + $0)) ?? 0 }) ?? "?"
        if has(216) {
            let p = try r.peek(UInt32.self, at: 216)
            platform = p == 0 ? nil : MachOLoader.platformName(p)
            formatVersion = Int(try r.peek(UInt32.self, at: 220) & 0xff)
        } else {
            platform = nil
            formatVersion = 0
        }
        sharedRegionSize = has(232) ? try r.peek(UInt64.self, at: 232) : 0
        osVersion = has(364) ? (try? r.peek(UInt32.self, at: 364)).flatMap { $0 == 0 ? nil : MachOLoader.versionString($0) } : nil

        // Subcaches
        var files = [main]
        var subs: [SubCache] = []
        if has(396) {
            let off = Int(try r.peek(UInt32.self, at: 392)), count = Int(try r.peek(UInt32.self, at: 396))
            let v2 = has(456)
            let entSize = v2 ? 56 : 24
            for i in 0..<count {
                let e = off + i * entSize
                let sub = MachOLoader.formatUUID((0..<16).map { (try? r.peek(UInt8.self, at: e + $0)) ?? 0 }) ?? "?"
                let vmOff = try r.peek(UInt64.self, at: e + 16)
                let suffix = v2 ? r.fixedString(at: e + 24, length: 32) : ".\(i + 1)"
                let su = URL(fileURLWithPath: url.path + suffix)
                let f: MappedFile
                do { f = try MappedFile(url: su) } catch {
                    throw .notFound("subcache \(su.lastPathComponent) listed by \(url.lastPathComponent) is missing: \(error.message)")
                }
                let fr = ByteReader(f.bytes)
                let fileUUID = MachOLoader.formatUUID((0..<16).map { (try? fr.peek(UInt8.self, at: 88 + $0)) ?? 0 }) ?? "?"
                if fileUUID != sub {
                    throw .malformed("subcache \(su.lastPathComponent) UUID \(fileUUID) does not match the main cache's entry \(sub)")
                }
                files.append(f)
                subs.append(SubCache(suffix: suffix, uuid: sub, vmOffset: vmOff, fileIndex: files.count - 1))
            }
        }
        subCaches = subs

        // Mappings (all files)
        var maps: [Mapping] = []
        for (fi, f) in files.enumerated() {
            maps += try DyldSharedCache.parseMappings(file: f, fileIndex: fi)
        }
        maps.sort { $0.address < $1.address }
        mappings = maps
        baseAddress = try DyldSharedCache.parseMappings(file: main, fileIndex: 0).first?.address ?? maps.first?.address ?? 0

        // Images
        var textInfo: [Address: (String, UInt64)] = [:]
        if try r.peek(UInt64.self, at: 144) > 0 {
            let off = Int(try r.peek(UInt64.self, at: 136)), count = Int(try r.peek(UInt64.self, at: 144))
            for i in 0..<min(count, 200_000) {
                let e = off + i * 32
                guard let addr = try? r.peek(UInt64.self, at: e + 16), let size = try? r.peek(UInt32.self, at: e + 24) else { break }
                let u = MachOLoader.formatUUID((0..<16).map { (try? r.peek(UInt8.self, at: e + $0)) ?? 0 }) ?? "?"
                textInfo[addr] = (u, UInt64(size))
            }
        }
        let newCount = has(452) ? Int(try r.peek(UInt32.self, at: 452)) : 0
        let (imgOff, imgCount): (Int, Int) = newCount > 0
            ? (Int(try r.peek(UInt32.self, at: 448)), newCount)
            : (Int(try r.peek(UInt32.self, at: 24)), Int(try r.peek(UInt32.self, at: 28)))
        var imgs: [ImageEntry] = []
        var primary: [Address: Int] = [:]
        var paths: [String: Int] = [:]
        imgs.reserveCapacity(imgCount)
        for i in 0..<min(imgCount, 200_000) {
            let e = imgOff + i * 32
            guard let addr = try? r.peek(UInt64.self, at: e), let pathOff = try? r.peek(UInt32.self, at: e + 24) else { break }
            let path = r.cString(at: Int(pathOff), limit: 1024) ?? "?"
            let alias = primary[addr] != nil
            if !alias { primary[addr] = i }
            paths[path] = paths[path] ?? i
            let t = textInfo[addr]
            imgs.append(ImageEntry(index: i, path: path, address: addr, uuid: t?.0, textSize: t?.1, isAlias: alias))
        }
        images = imgs
        primaryIndexByAddress = primary
        pathIndex = paths

        // Local symbols (.symbols file, or embedded in the main cache on older layouts)
        var symURL: URL?
        var locals: LocalSymbolsInfo?
        let symUUIDZero = !has(400) || (0..<16).allSatisfy { ((try? r.peek(UInt8.self, at: 400 + $0)) ?? 0) == 0 }
        if !symUUIDZero {
            let su = URL(fileURLWithPath: url.path + ".symbols")
            if FileManager.default.fileExists(atPath: su.path), let sf = try? MappedFile(url: su) {
                symURL = su
                locals = LocalSymbolsInfo(file: sf, use64BitEntries: true)
            }
        } else if let lo = try? r.peek(UInt64.self, at: 72), lo > 0 {
            locals = LocalSymbolsInfo(file: main, use64BitEntries: has(400), embeddedOffset: Int(lo))
        }
        symbolsFileURL = symURL
        localSymbols = locals

        self.files = files
        if has(472), let o = try? r.peek(UInt64.self, at: 464), let s = try? r.peek(UInt64.self, at: 472), o > 0, s > 0 {
            objcOptsAddress = baseAddress + o
        } else {
            objcOptsAddress = nil
        }
    }

    static func parseMappings(file f: MappedFile, fileIndex fi: Int) throws(SeeError) -> [Mapping] {
        let r = ByteReader(f.bytes)
        let mo = Int(try r.peek(UInt32.self, at: 16)), mc = Int(try r.peek(UInt32.self, at: 20))
        var out: [Mapping] = []
        if mo > 316, let so = try? r.peek(UInt32.self, at: 312), let sc = try? r.peek(UInt32.self, at: 316), sc > 0 {
            for i in 0..<Int(sc) {
                let e = Int(so) + i * 56
                var m = Mapping(address: try r.peek(UInt64.self, at: e), size: try r.peek(UInt64.self, at: e + 8),
                                fileOffset: try r.peek(UInt64.self, at: e + 16), maxProtection: try r.peek(UInt32.self, at: e + 48),
                                initProtection: try r.peek(UInt32.self, at: e + 52), flags: try r.peek(UInt64.self, at: e + 40),
                                fileIndex: fi)
                let sio = try r.peek(UInt64.self, at: e + 24), sis = try r.peek(UInt64.self, at: e + 32)
                if sis > 0 { m.slide = SlideInfo.parse(file: f, offset: Int(sio), size: Int(sis)) }
                m.slideInfoVersion = m.slide?.version
                out.append(m)
            }
        } else {
            for i in 0..<mc {
                let e = mo + i * 32
                out.append(Mapping(address: try r.peek(UInt64.self, at: e), size: try r.peek(UInt64.self, at: e + 8),
                                   fileOffset: try r.peek(UInt64.self, at: e + 16), maxProtection: try r.peek(UInt32.self, at: e + 24),
                                   initProtection: try r.peek(UInt32.self, at: e + 28), flags: 0, fileIndex: fi))
            }
            // Legacy single-file layout: one slide info blob for the data mapping.
            if out.count > 1, let sio = try? r.peek(UInt64.self, at: 56), let sis = try? r.peek(UInt64.self, at: 64), sis > 0 {
                out[1].slide = SlideInfo.parse(file: f, offset: Int(sio), size: Int(sis))
                out[1].slideInfoVersion = out[1].slide?.version
            }
        }
        return out
    }

    // MARK: Address translation

    public func mappingIndex(containing addr: Address) -> Int? {
        var lo = 0, hi = mappings.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if mappings[mid].address + mappings[mid].size <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo < mappings.count, mappings[lo].range.contains(addr) else { return nil }
        return lo
    }

    public func mapping(containing addr: Address) -> Mapping? { mappingIndex(containing: addr).map { mappings[$0] } }

    /// (file index, byte offset in that file) of a cache address.
    public func fileLocation(of addr: Address) -> (fileIndex: Int, offset: Int)? {
        guard let m = mapping(containing: addr) else { return nil }
        return (m.fileIndex, Int(m.fileOffset + (addr - m.address)))
    }

    /// Bytes at a cache address; nil unless all `count` bytes lie inside one mapping.
    public func bytes(at addr: Address, count: Int) -> UnsafeRawBufferPointer? {
        guard count >= 0, let m = mapping(containing: addr), addr + UInt64(count) <= m.address + m.size else { return nil }
        let f = files[m.fileIndex]
        let off = Int(m.fileOffset + (addr - m.address))
        guard off + count <= f.size else { return nil }
        return UnsafeRawBufferPointer(start: f.base.advanced(by: off), count: count)
    }

    public func read<T: FixedWidthInteger>(_: T.Type, at addr: Address) -> T? {
        guard let b = bytes(at: addr, count: MemoryLayout<T>.size) else { return nil }
        return T(littleEndian: b.loadUnaligned(as: T.self))
    }

    public func cString(at addr: Address, limit: Int = 4096) -> String? {
        guard let m = mapping(containing: addr) else { return nil }
        let n = Int(min(UInt64(limit), m.address + m.size - addr))
        guard let b = bytes(at: addr, count: n) else { return nil }
        return ByteReader(b).cString(at: 0, limit: n)
    }

    /// Decoded pointer stored at `addr` (slide info applied; arm64e PAC and high8 removed for auth pointers).
    public func pointer(at addr: Address) -> Address? {
        guard let i = mappingIndex(containing: addr) else { return nil }
        if architecture.pointerSize == 4 {
            guard let raw = read(UInt32.self, at: addr) else { return nil }
            guard let s = mappings[i].slide, !s.isV4Integer(UInt64(raw)) else { return UInt64(raw) }
            return s.decode(UInt64(raw))
        }
        guard let raw = read(UInt64.self, at: addr) else { return nil }
        guard let s = mappings[i].slide else { return raw }
        return s.decode(raw)
    }

    /// Visit every rebased pointer slot inside `range` with its decoded target, walking slide-info chains.
    public func forEachSlidPointer(in range: Range<Address>, _ body: (Address, Address) -> Void) {
        guard !range.isEmpty else { return }
        for m in mappings where m.slide != nil && m.address < range.upperBound && m.address + m.size > range.lowerBound {
            guard let s = m.slide else { continue }
            let f = files[m.fileIndex]
            let ps = UInt64(s.pageSize)
            let lo = max(range.lowerBound, m.address), hi = min(range.upperBound, m.address + m.size)
            let firstPage = Int((lo - m.address) / ps), lastPage = Int((hi - 1 - m.address) / ps)
            for p in firstPage...lastPage {
                let pageAddr = m.address + UInt64(p) * ps
                let pageFileOff = Int(m.fileOffset) + p * Int(ps)
                s.walkPage(file: f, page: p, pageFileOffset: pageFileOff, pointerSize: architecture.pointerSize) { off, target in
                    let a = pageAddr + UInt64(off)
                    if a >= lo && a < hi { body(a, target) }
                }
            }
        }
    }

    // MARK: Images

    /// Primary (non-alias) image entry whose mach header is at `addr`.
    public func image(atHeader addr: Address) -> ImageEntry? { primaryIndexByAddress[addr].map { images[$0] } }

    /// Find an image by install name, or by a unique path suffix ("libsystem_c.dylib", "AppKit").
    public func findImage(_ query: String) throws(SeeError) -> ImageEntry {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { throw .invalidArgument(field: "cache_image", message: "empty image name") }
        if let i = pathIndex[q] { return primary(images[i]) }
        let needle = q.hasPrefix("/") ? q : "/" + q
        var matches = images.filter { $0.path.hasSuffix(needle) }
        if matches.isEmpty { matches = images.filter { $0.path.lowercased().hasSuffix(needle.lowercased()) } }
        let unique = Dictionary(grouping: matches, by: \.address)
        if unique.count == 1, let m = matches.first { return primary(m) }
        if unique.isEmpty {
            let base = (q as NSString).lastPathComponent.lowercased()
            let near = images.filter { $0.path.lowercased().contains(base) }.prefix(8).map(\.path)
            throw .notFound("no image matching '\(q)' in \(url.lastPathComponent)"
                            + (near.isEmpty ? "; use list_cache_images to browse" : ". Similar: " + near.joined(separator: ", ")))
        }
        let names = unique.values.compactMap { $0.first?.path }.sorted().prefix(10)
        throw .invalidArgument(field: "cache_image", message: "'\(q)' is ambiguous (\(unique.count) images): \(names.joined(separator: ", ")); pass the full install name")
    }

    private func primary(_ e: ImageEntry) -> ImageEntry {
        primaryIndexByAddress[e.address].map { var p = images[$0]; p.path = e.path; return p } ?? e
    }

    /// Parsed load commands of the image whose primary entry index is `index` (cached).
    func header(_ index: Int) -> CacheImageHeader? {
        let idx = primaryIndexByAddress[images[index].address] ?? index
        if let h = state.withLock({ $0.headers[idx] }) { return h }
        guard let h = try? CacheImageHeader.parse(cache: self, address: images[idx].address) else { return nil }
        state.withLock { $0.headers[idx] = h }
        return h
    }

    /// Primary image index whose segments contain `addr` (__TEXT fast path, then a full segment index).
    public func imageIndex(containing addr: Address) -> Int? {
        let text = state.withLock { s -> [(start: Address, end: Address, image: Int)] in
            if let t = s.textIndex { return t }
            var t: [(start: Address, end: Address, image: Int)] = []
            for (a, i) in primaryIndexByAddress {
                if let size = images[i].textSize { t.append((a, a + size, i)) }
            }
            t.sort { $0.start < $1.start }
            s.textIndex = t
            return t
        }
        if let i = DyldSharedCache.search(text, addr) { return i }
        if let m = mapping(containing: addr), m.isExecutable { return nil } // text outside every image: stub islands
        let segs = state.withLock { $0.segmentIndex }
        if let segs { return DyldSharedCache.search(segs, addr) }
        // Segment-only scan of every header (no sections or strings kept): ~40k ranges.
        var built: [(start: Address, end: Address, image: Int)] = []
        built.reserveCapacity(primaryIndexByAddress.count * 8)
        for (a, i) in primaryIndexByAddress {
            guard let hdr = bytes(at: a, count: 32), hdr.loadUnaligned(as: UInt32.self) == 0xfeedfacf else { continue }
            let ncmds = Int(hdr.loadUnaligned(fromByteOffset: 16, as: UInt32.self))
            let size = Int(hdr.loadUnaligned(fromByteOffset: 20, as: UInt32.self))
            guard let cmds = bytes(at: a, count: 32 + size) else { continue }
            var off = 32
            for _ in 0..<ncmds {
                guard off + 8 <= cmds.count else { break }
                let cmd = cmds.loadUnaligned(fromByteOffset: off, as: UInt32.self)
                let cs = Int(cmds.loadUnaligned(fromByteOffset: off + 4, as: UInt32.self))
                guard cs >= 8, off + cs <= cmds.count else { break }
                if cmd == MachOLoader.LC_SEGMENT_64, cs >= 56 {
                    let name = ByteReader(cmds).fixedString(at: off + 8, length: 16)
                    let vm = cmds.loadUnaligned(fromByteOffset: off + 24, as: UInt64.self)
                    let vs = cmds.loadUnaligned(fromByteOffset: off + 32, as: UInt64.self)
                    if name != "__LINKEDIT", vs > 0 { built.append((vm, vm + vs, i)) }
                }
                off += cs
            }
        }
        built.sort { $0.start < $1.start }
        state.withLock { $0.segmentIndex = built }
        return DyldSharedCache.search(built, addr)
    }

    private static func search(_ a: [(start: Address, end: Address, image: Int)], _ addr: Address) -> Int? {
        var lo = 0, hi = a.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if a[mid].end <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo < a.count, a[lo].start <= addr, addr < a[lo].end else { return nil }
        return a[lo].image
    }

    /// Exported names by address for one image (exports trie plus external nlist), cached.
    func exportMap(_ index: Int) -> [Address: [String]] {
        if let m = state.withLock({ $0.exportMaps[index] }) { return m }
        var m: [Address: [String]] = [:]
        if let h = header(index) {
            for (n, a) in h.exports(cache: self) { m[a, default: []].append(n) }
            for s in h.nlist(cache: self, externalOnly: true) where s.isDefined {
                if m[s.value]?.contains(s.name) != true { m[s.value, default: []].append(s.name) }
            }
        }
        state.withLock { $0.exportMaps[index] = m }
        return m
    }

    /// Name of the symbol at `addr` in whichever image contains it. `preferred` breaks ties between
    /// aliases (e.g. the importing image's undefined symbol names).
    public func symbolName(at addr: Address, preferring preferred: Set<String> = []) -> (name: String, image: Int)? {
        guard let i = imageIndex(containing: addr) else { return nil }
        guard let names = exportMap(i)[addr], !names.isEmpty else { return nil }
        let pick = names.first(where: { preferred.contains($0) }) ?? names.min { a, b in
            (a.hasPrefix("__") ? 1 : 0, a.count) < (b.hasPrefix("__") ? 1 : 0, b.count)
        }!
        return (pick, i)
    }

    /// Local (non-exported) symbols for one image from the `.symbols` file or the embedded table.
    func localSymbols(forImageAt header: Address) -> [(name: String, value: Address)] {
        localSymbols?.symbols(forDylibOffset: header - baseAddress, fileOffsetFallback: fileLocation(of: header)?.offset) ?? []
    }

    /// ObjC optimisation header fields (version ≥ 1 layout).
    var relativeMethodSelectorBase: Address? {
        guard let o = objcOptsAddress, let v = read(UInt32.self, at: o), v >= 1,
              let off = read(UInt64.self, at: o + 48), off > 0 else { return nil }
        return baseAddress + off
    }
}

// MARK: - Slide info

struct SlideInfo: Sendable, Hashable {
    enum Kind: Sendable, Hashable {
        case v2(deltaMask: UInt64, valueAdd: UInt64, extrasOffset: Int, extrasCount: Int)
        case v3(authValueAdd: UInt64)
        case v5(valueAdd: UInt64)
        /// Pre-2015: per-page bitmaps of 4-byte words that hold unslid pointers.
        case v1(tocOffset: Int, tocCount: Int, entriesOffset: Int, entriesCount: Int, entrySize: Int)
        /// arm64_32 (watchOS): 32-bit delta chains, like v2 with small-integer escapes.
        case v4(deltaMask: UInt64, valueAdd: UInt64, extrasOffset: Int, extrasCount: Int)
    }
    var kind: Kind
    var pageSize: UInt32
    var pageStartsOffset: Int
    var pageStartsCount: Int

    var version: Int {
        switch kind {
        case .v2: 2
        case .v3: 3
        case .v5: 5
        case .v1: 1
        case .v4: 4
        }
    }

    static func parse(file: MappedFile, offset: Int, size: Int) -> SlideInfo? {
        let r = ByteReader(file.bytes)
        if (try? r.peek(UInt32.self, at: offset)) == 1 {
            guard let to = try? r.peek(UInt32.self, at: offset + 4), let tc = try? r.peek(UInt32.self, at: offset + 8),
                  let eo = try? r.peek(UInt32.self, at: offset + 12), let ec = try? r.peek(UInt32.self, at: offset + 16),
                  let es = try? r.peek(UInt32.self, at: offset + 20), es > 0 else { return nil }
            return SlideInfo(kind: .v1(tocOffset: offset + Int(to), tocCount: Int(tc), entriesOffset: offset + Int(eo),
                                       entriesCount: Int(ec), entrySize: Int(es)),
                             pageSize: 4096, pageStartsOffset: offset + Int(to), pageStartsCount: Int(tc))
        }
        guard let version = try? r.peek(UInt32.self, at: offset), let pageSize = try? r.peek(UInt32.self, at: offset + 4), pageSize > 0 else { return nil }
        switch version {
        case 2, 4:
            guard let pso = try? r.peek(UInt32.self, at: offset + 8), let psc = try? r.peek(UInt32.self, at: offset + 12),
                  let peo = try? r.peek(UInt32.self, at: offset + 16), let pec = try? r.peek(UInt32.self, at: offset + 20),
                  let dm = try? r.peek(UInt64.self, at: offset + 24), let va = try? r.peek(UInt64.self, at: offset + 32), dm != 0 else { return nil }
            let kind: Kind = version == 2 ? .v2(deltaMask: dm, valueAdd: va, extrasOffset: offset + Int(peo), extrasCount: Int(pec))
                : .v4(deltaMask: dm, valueAdd: va, extrasOffset: offset + Int(peo), extrasCount: Int(pec))
            return SlideInfo(kind: kind,
                             pageSize: pageSize, pageStartsOffset: offset + Int(pso), pageStartsCount: Int(psc))
        case 3, 5:
            guard let psc = try? r.peek(UInt32.self, at: offset + 8), let va = try? r.peek(UInt64.self, at: offset + 16) else { return nil }
            return SlideInfo(kind: version == 3 ? .v3(authValueAdd: va) : .v5(valueAdd: va), pageSize: pageSize,
                             pageStartsOffset: offset + 24, pageStartsCount: Int(psc))
        default:
            return nil
        }
    }

    /// Decode one stored pointer to its unslid target.
    @inline(__always)
    func decode(_ raw: UInt64) -> UInt64 {
        if raw == 0 { return 0 }
        switch kind {
        case .v5(let valueAdd):
            let off = raw & 0x3_ffff_ffff
            if raw >> 63 != 0 { return valueAdd &+ off }
            return (valueAdd &+ off) | (((raw >> 34) & 0xff) << 56)
        case .v3(let authValueAdd):
            if raw >> 63 != 0 { return authValueAdd &+ (raw & 0xffff_ffff) }
            let value51 = raw & 0x7_ffff_ffff_ffff
            let top8 = value51 & 0x0007_f800_0000_0000
            let bottom43 = value51 & 0x0000_07ff_ffff_ffff
            return (top8 << 13) | bottom43
        case .v2(let deltaMask, let valueAdd, _, _):
            let v = raw & ~deltaMask
            return v == 0 ? 0 : v &+ valueAdd
        case .v1:
            return raw
        case .v4(let deltaMask, let valueAdd, _, _):
            let v = UInt32(truncatingIfNeeded: raw & ~deltaMask)
            if v & 0xffff_8000 == 0 { return UInt64(v) } // small positive integer, not a pointer
            if v & 0x3fff_8000 == 0x3fff_8000 { return UInt64(v | 0xc000_0000) } // small negative integer
            return (UInt64(v) &+ valueAdd) & 0xffff_ffff
        }
    }

    /// v4 escapes: values that were small integers rather than pointers.
    func isV4Integer(_ raw: UInt64) -> Bool {
        guard case .v4(let deltaMask, _, _, _) = kind else { return false }
        let v = UInt32(truncatingIfNeeded: raw & ~deltaMask)
        return v & 0xffff_8000 == 0 || v & 0x3fff_8000 == 0x3fff_8000
    }

    /// Walk the rebase chain(s) of page `page`; `body(offsetInPage, decodedTarget)`.
    func walkPage(file: MappedFile, page: Int, pageFileOffset: Int, pointerSize: Int = 8, _ body: (Int, UInt64) -> Void) {
        guard page < pageStartsCount else { return }
        let r = ByteReader(file.bytes)
        guard let start = try? r.peek(UInt16.self, at: pageStartsOffset + page * 2) else { return }
        let ps = Int(pageSize)
        switch kind {
        case .v1(_, _, let entriesOffset, let entriesCount, let entrySize):
            // toc[page] selects a bitmap; bit n marks the 4-byte word at n*4 as a pointer.
            let bo = entriesOffset + Int(start) * entrySize
            guard Int(start) < entriesCount, bo >= 0, bo + entrySize <= file.size else { return }
            for byteIndex in 0..<entrySize {
                let byte = file.bytes[bo + byteIndex]
                if byte == 0 { continue }
                for bit in 0..<8 where byte & (1 << bit) != 0 {
                    let off = (byteIndex * 8 + bit) * 4
                    guard off + pointerSize <= ps else { continue }
                    let raw: UInt64? = pointerSize == 4 ? (try? r.peek(UInt32.self, at: pageFileOffset + off)).map(UInt64.init)
                        : try? r.peek(UInt64.self, at: pageFileOffset + off)
                    if let raw { body(off, raw) }
                }
            }
        case .v4(let deltaMask, _, let extrasOffset, let extrasCount):
            if start == 0xffff { return } // DYLD_CACHE_SLIDE4_PAGE_NO_REBASE
            let shift = UInt64(deltaMask.trailingZeroBitCount - 2)
            func chain(_ first: Int) {
                var off = first
                var guardCount = 0
                while off + 4 <= ps, guardCount < ps {
                    guardCount += 1
                    guard let raw32 = try? r.peek(UInt32.self, at: pageFileOffset + off) else { return }
                    let raw = UInt64(raw32)
                    let delta = Int((raw & deltaMask) >> shift)
                    if !isV4Integer(raw) { body(off, decode(raw)) }
                    if delta == 0 { return }
                    off += delta
                }
            }
            if start & 0x8000 != 0 { // DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA
                var j = Int(start & 0x7fff)
                while j < extrasCount, let e = try? r.peek(UInt16.self, at: extrasOffset + j * 2) {
                    chain(Int(e & 0x7fff) * 4)
                    if e & 0x8000 != 0 { break } // DYLD_CACHE_SLIDE4_PAGE_EXTRA_END
                    j += 1
                }
            } else {
                chain(Int(start) * 4)
            }
        case .v3, .v5:
            if start == 0xffff { return }
            var off = Int(start)
            var guardCount = 0
            while off + 8 <= ps, guardCount < ps {
                guardCount += 1
                guard let raw = try? r.peek(UInt64.self, at: pageFileOffset + off) else { return }
                body(off, decode(raw))
                let next: UInt64
                if case .v5 = kind { next = (raw >> 52) & 0x7ff } else { next = (raw >> 51) & 0x7ff }
                if next == 0 { return }
                off += Int(next) * 8
            }
        case .v2(let deltaMask, _, let extrasOffset, let extrasCount):
            if start & 0x4000 != 0 { return } // DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE
            let shift = UInt64(deltaMask.trailingZeroBitCount - 2)
            func chain(_ first: Int) {
                var off = first
                var guardCount = 0
                while off + 8 <= ps, guardCount < ps {
                    guardCount += 1
                    guard let raw = try? r.peek(UInt64.self, at: pageFileOffset + off) else { return }
                    let delta = Int((raw & deltaMask) >> shift)
                    let v = decode(raw)
                    if v != 0 { body(off, v) }
                    if delta == 0 { return }
                    off += delta
                }
            }
            if start & 0x8000 != 0 { // DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA: index into the extras array
                var j = Int(start & 0x3fff)
                while j < extrasCount, let e = try? r.peek(UInt16.self, at: extrasOffset + j * 2) {
                    chain(Int(e & 0x3fff) * 4)
                    if e & 0x8000 != 0 { break }
                    j += 1
                }
            } else {
                chain(Int(start) * 4)
            }
        }
    }
}

// MARK: - Local symbols (.symbols)

struct LocalSymbolsInfo: Sendable {
    let file: MappedFile
    let base: Int
    let nlistOffset: Int, nlistCount: Int, stringsOffset: Int, stringsSize: Int, entriesOffset: Int, entriesCount: Int
    let entries64: Bool

    init?(file: MappedFile, use64BitEntries: Bool, embeddedOffset: Int? = nil) {
        let r = ByteReader(file.bytes)
        let base: Int
        if let e = embeddedOffset { base = e } else {
            guard let lo = try? r.peek(UInt64.self, at: 72), lo > 0 else { return nil }
            base = Int(lo)
        }
        guard let a = try? r.peek(UInt32.self, at: base), let b = try? r.peek(UInt32.self, at: base + 4),
              let c = try? r.peek(UInt32.self, at: base + 8), let d = try? r.peek(UInt32.self, at: base + 12),
              let e = try? r.peek(UInt32.self, at: base + 16), let f = try? r.peek(UInt32.self, at: base + 20) else { return nil }
        self.file = file
        self.base = base
        nlistOffset = Int(a); nlistCount = Int(b); stringsOffset = Int(c); stringsSize = Int(d); entriesOffset = Int(e); entriesCount = Int(f)
        entries64 = use64BitEntries
    }

    func symbols(forDylibOffset dylibOffset: UInt64, fileOffsetFallback: Int?) -> [(name: String, value: Address)] {
        let r = ByteReader(file.bytes)
        let entSize = entries64 ? 16 : 12
        for i in 0..<entriesCount {
            let e = base + entriesOffset + i * entSize
            let key: UInt64
            let start: UInt32, count: UInt32
            if entries64 {
                guard let k = try? r.peek(UInt64.self, at: e), let s = try? r.peek(UInt32.self, at: e + 8), let c = try? r.peek(UInt32.self, at: e + 12) else { break }
                key = k; start = s; count = c
            } else {
                guard let k = try? r.peek(UInt32.self, at: e), let s = try? r.peek(UInt32.self, at: e + 4), let c = try? r.peek(UInt32.self, at: e + 8) else { break }
                key = UInt64(k); start = s; count = c
            }
            guard key == dylibOffset || (!entries64 && fileOffsetFallback.map { UInt64($0) == key } == true) else { continue }
            var out: [(name: String, value: Address)] = []
            out.reserveCapacity(Int(count))
            for j in Int(start)..<min(nlistCount, Int(start) + Int(count)) {
                let o = base + nlistOffset + j * 16
                guard let strx = try? r.peek(UInt32.self, at: o), let type = try? r.peek(UInt8.self, at: o + 4),
                      let value = try? r.peek(UInt64.self, at: o + 8) else { break }
                guard type & 0xe0 == 0, type & 0x0e == 0x0e, Int(strx) < stringsSize,
                      let n = r.cString(at: base + stringsOffset + Int(strx), limit: 4096), !n.isEmpty else { continue }
                out.append((n, value))
            }
            return out
        }
        return []
    }
}

// MARK: - Mach header of a cached image

/// Load commands of one image inside the cache. Linkedit offsets are translated to cache
/// addresses through the image's `__LINKEDIT` segment (the shared linkedit on split caches).
struct CacheImageHeader: Sendable {
    struct Seg: Sendable { var name: String; var vmaddr: Address; var vmsize: UInt64; var fileSize: UInt64; var prot: Protection }
    var address: Address
    var cputype: UInt32
    var cpusubtype: UInt32
    var fileType: UInt32
    var segments: [Seg] = []
    var sections: [Section] = []
    var libraries: [String] = []
    var installName: String?
    var uuid: String?
    var platform: String?
    var minOS: String?
    var symtab: (symoff: UInt32, nsyms: UInt32, stroff: UInt32, strsize: UInt32)?
    var dysymtab: (ilocal: UInt32, nlocal: UInt32, iext: UInt32, next: UInt32, iundef: UInt32, nundef: UInt32, indirectOff: UInt32, nindirect: UInt32)?
    var functionStarts: (off: UInt32, size: UInt32)?
    var exportsTrie: (off: UInt32, size: UInt32)?
    var linkedit: (vmaddr: Address, fileoff: UInt64)?

    var textBase: Address { segments.first { $0.name == "__TEXT" }?.vmaddr ?? address }

    func linkeditAddress(_ off: UInt32) -> Address? {
        guard let le = linkedit, UInt64(off) >= le.fileoff else { return nil }
        return le.vmaddr + UInt64(off) - le.fileoff
    }

    static func parse(cache: DyldSharedCache, address: Address) throws(SeeError) -> CacheImageHeader {
        guard let hdr = cache.bytes(at: address, count: 32) else { throw .malformed("image header at \(address.hex) is not mapped") }
        let hr = ByteReader(hdr)
        let magic = try hr.peek(UInt32.self, at: 0)
        guard magic == 0xfeedfacf else { throw .malformed(String(format: "bad Mach-O magic 0x%08x at %@", magic, address.hex)) }
        let sizeofcmds = Int(try hr.peek(UInt32.self, at: 20))
        let ncmds = Int(try hr.peek(UInt32.self, at: 16))
        var h = CacheImageHeader(address: address, cputype: try hr.peek(UInt32.self, at: 4), cpusubtype: try hr.peek(UInt32.self, at: 8),
                                 fileType: try hr.peek(UInt32.self, at: 12))
        guard let buf = cache.bytes(at: address, count: 32 + sizeofcmds) else { throw .malformed("load commands at \(address.hex) are not mapped") }
        let r = ByteReader(buf)
        var cmdOff = 32
        for _ in 0..<ncmds {
            let cmd = try r.peek(UInt32.self, at: cmdOff), cmdsize = Int(try r.peek(UInt32.self, at: cmdOff + 4))
            guard cmdsize >= 8, cmdOff + cmdsize <= buf.count else { throw .malformed("bad load command size in image at \(address.hex)") }
            var c = ByteReader(buf, offset: cmdOff + 8)
            switch cmd {
            case MachOLoader.LC_SEGMENT_64:
                let segname = c.fixedString(at: c.offset, length: 16); try c.skip(16)
                let vmaddr = try c.read(UInt64.self), vmsize = try c.read(UInt64.self)
                let fileoff = try c.read(UInt64.self), filesize = try c.read(UInt64.self)
                _ = try c.read(UInt32.self)
                let initprot = try c.read(UInt32.self), nsects = try c.read(UInt32.self)
                _ = try c.read(UInt32.self)
                var prot: Protection = []
                if initprot & 1 != 0 { prot.insert(.read) }
                if initprot & 2 != 0 { prot.insert(.write) }
                if initprot & 4 != 0 { prot.insert(.execute) }
                h.segments.append(Seg(name: segname, vmaddr: vmaddr, vmsize: vmsize, fileSize: filesize, prot: prot))
                if segname == "__LINKEDIT" { h.linkedit = (vmaddr, fileoff) }
                for _ in 0..<nsects {
                    let sectname = c.fixedString(at: c.offset, length: 16), sseg = c.fixedString(at: c.offset + 16, length: 16)
                    try c.skip(32)
                    let addr = try c.read(UInt64.self), size = try c.read(UInt64.self)
                    _ = try c.read(UInt32.self) // offset (subcache-relative; unused)
                    try c.skip(12)
                    let flags = try c.read(UInt32.self), r1 = try c.read(UInt32.self), r2 = try c.read(UInt32.self)
                    try c.skip(4)
                    h.sections.append(Section(segment: sseg, name: sectname, address: addr, size: size, fileOffset: 0,
                                              kind: MachOLoader.sectionKind(segment: sseg, name: sectname, flags: flags),
                                              reserved1: r1, reserved2: r2))
                }
            case MachOLoader.LC_SYMTAB:
                h.symtab = (try c.read(UInt32.self), try c.read(UInt32.self), try c.read(UInt32.self), try c.read(UInt32.self))
            case MachOLoader.LC_DYSYMTAB:
                let v = try (0..<14).map { _ throws(SeeError) in try c.read(UInt32.self) }
                h.dysymtab = (v[0], v[1], v[2], v[3], v[4], v[5], v[12], v[13])
            case MachOLoader.LC_LOAD_DYLIB, MachOLoader.LC_LOAD_WEAK_DYLIB, MachOLoader.LC_REEXPORT_DYLIB,
                 MachOLoader.LC_LAZY_LOAD_DYLIB, MachOLoader.LC_LOAD_UPWARD_DYLIB:
                let nameOff = Int(try c.read(UInt32.self))
                h.libraries.append(r.cString(at: cmdOff + nameOff, limit: cmdsize) ?? "?")
            case 0xd: // LC_ID_DYLIB
                let nameOff = Int(try c.read(UInt32.self))
                h.installName = r.cString(at: cmdOff + nameOff, limit: cmdsize)
            case MachOLoader.LC_UUID:
                h.uuid = MachOLoader.formatUUID((0..<16).compactMap { try? c.peek(UInt8.self, at: c.offset + $0) })
            case MachOLoader.LC_BUILD_VERSION:
                let p = try c.read(UInt32.self), minos = try c.read(UInt32.self)
                if h.platform == nil || p == 1 { h.platform = MachOLoader.platformName(p); h.minOS = MachOLoader.versionString(minos) }
            case MachOLoader.LC_FUNCTION_STARTS:
                h.functionStarts = (try c.read(UInt32.self), try c.read(UInt32.self))
            case MachOLoader.LC_DYLD_EXPORTS_TRIE:
                h.exportsTrie = (try c.read(UInt32.self), try c.read(UInt32.self))
            case MachOLoader.LC_DYLD_INFO, MachOLoader.LC_DYLD_INFO_ONLY:
                try c.skip(32)
                let eo = try c.read(UInt32.self), es = try c.read(UInt32.self)
                if es > 0, h.exportsTrie == nil { h.exportsTrie = (eo, es) }
            default:
                break
            }
            cmdOff += cmdsize
        }
        return h
    }

    struct NList: Sendable {
        var name: String
        var type: UInt8
        var sect: UInt8
        var desc: UInt16
        var value: UInt64
        var isDefined: Bool { type & 0xe0 == 0 && type & 0x0e == 0x0e && sect != 0 }
        var isUndefined: Bool { type & 0xe0 == 0 && type & 0x0e == 0 }
        var isExternal: Bool { type & 0x01 != 0 }
    }

    /// The image's nlist entries from the shared linkedit (all, or just extdef/undef when `externalOnly`).
    func nlist(cache: DyldSharedCache, externalOnly: Bool = false) -> [NList] {
        guard let st = symtab, st.nsyms > 0, let symBase = linkeditAddress(st.symoff), let strBase = linkeditAddress(st.stroff) else { return [] }
        var lo = 0, hi = Int(st.nsyms)
        if externalOnly, let d = dysymtab, d.next + d.nundef > 0 { lo = Int(d.iext); hi = min(hi, Int(d.iundef + d.nundef)) }
        guard lo < hi, let buf = cache.bytes(at: symBase + UInt64(lo * 16), count: (hi - lo) * 16) else { return [] }
        let r = ByteReader(buf)
        var out: [NList] = []
        out.reserveCapacity(hi - lo)
        for i in 0..<(hi - lo) {
            let o = i * 16
            guard let strx = try? r.peek(UInt32.self, at: o), let type = try? r.peek(UInt8.self, at: o + 4),
                  let sect = try? r.peek(UInt8.self, at: o + 5), let desc = try? r.peek(UInt16.self, at: o + 6),
                  let value = try? r.peek(UInt64.self, at: o + 8) else { break }
            let name = strx < st.strsize ? (cache.cString(at: strBase + UInt64(strx), limit: 4096) ?? "") : ""
            out.append(NList(name: name, type: type, sect: sect, desc: desc, value: value))
        }
        return out
    }

    /// Exported (name, address) pairs from the exports trie; re-exports are skipped.
    func exports(cache: DyldSharedCache) -> [(String, Address)] {
        guard let t = exportsTrie, t.size > 0, let a = linkeditAddress(t.off), let buf = cache.bytes(at: a, count: Int(t.size)) else { return [] }
        return MachOLoader.parseExportTrie(buf: buf, off: 0, size: buf.count, imageBase: textBase)
    }
}
