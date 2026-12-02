public import SeeCore
public import Foundation
import Synchronization
import Darwin

// Go runtime metadata recovery: build info, the pc-line table (pclntab), moduledata, type
// descriptors and itabs. Everything here reads the binary only; it works on Mach-O, ELF and PE,
// stripped or not, because the runtime itself needs these tables at run time.

/// Version of the pclntab layout (the magic number in its header).
public enum GoPclnVersion: String, Sendable, Codable, CaseIterable {
    case v12 = "1.2"     // 0xFFFFFFFB, Go 1.2–1.15
    case v116 = "1.16"   // 0xFFFFFFFA, Go 1.16–1.17
    case v118 = "1.18"   // 0xFFFFFFF0, Go 1.18–1.19
    case v120 = "1.20"   // 0xFFFFFFF1, Go 1.20 and later

    init?(magic: UInt32) {
        switch magic {
        case 0xFFFF_FFFB: self = .v12
        case 0xFFFF_FFFA: self = .v116
        case 0xFFFF_FFF0: self = .v118
        case 0xFFFF_FFF1: self = .v120
        default: return nil
        }
    }
}

/// A function from the pclntab.
public struct GoFunction: Sendable, Hashable, Codable {
    public var name: String
    public var entry: Address
    /// First address after the function (the next table entry).
    public var end: Address
    /// Offsets of the pc-value tables (relative to the pctab base).
    var pcfile: UInt32
    var pcln: UInt32
    var cuOffset: UInt32
}

/// One row of a function's line table: `[address, end)` maps to `file:line`.
public struct GoLineRow: Sendable, Hashable {
    public var address: Address
    public var end: Address
    public var file: String
    public var line: Int
}

/// Go kinds (`internal/abi.Kind`).
public enum GoKind: UInt8, Sendable, Codable {
    case invalid = 0, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr
    case float32, float64, complex64, complex128, array, chan, `func`, interface, map, pointer, slice, string
    case `struct`, unsafePointer

    public var name: String {
        switch self {
        case .unsafePointer: "unsafe.Pointer"
        case .func: "func"
        case .struct: "struct"
        default: String(describing: self)
        }
    }
}

/// A recovered `runtime._type` (`internal/abi.Type`) and its kind-specific part.
public struct GoType: Sendable, Hashable, Codable {
    public struct Field: Sendable, Hashable, Codable {
        public var name: String
        public var type: Address
        public var offset: UInt64
        public var embedded: Bool
    }
    public struct Method: Sendable, Hashable, Codable {
        public var name: String
        public var type: Address?
    }
    public var address: Address
    public var name: String
    public var kind: GoKind
    public var size: UInt64
    public var align: UInt8
    public var named: Bool
    public var pkgPath: String?
    /// Element type: pointer, slice, array, chan and map values.
    public var elem: Address?
    /// Map key type.
    public var key: Address?
    /// Array length.
    public var length: UInt64?
    /// Struct fields.
    public var fields: [Field] = []
    /// Interface methods.
    public var methods: [Method] = []
    /// Function parameters and results.
    public var params: [Address] = []
    public var results: [Address] = []
    public var variadic = false
}

/// An interface table: the dispatch table of a concrete type for an interface.
public struct GoItab: Sendable, Hashable, Codable {
    public var address: Address
    public var interface: String
    public var type: String
    /// Method implementations, in interface method order (`fun[0…]`).
    public var methods: [Address]
    public var methodNames: [String]
}

/// A Go string literal recovered from a `{ptr, len}` header in data.
public struct SliceStringHeader: Sendable, Hashable, Codable {
    public var header: Address
    public var data: Address
    public var length: Int
}

/// Everything recovered from a Go binary.
public final class GoBinaryInfo: @unchecked Sendable {
    public let goVersion: String?
    public let modulePath: String?
    /// `mod`/`dep` lines of the module info: path, version, checksum.
    public let modules: [(path: String, version: String, sum: String)]
    /// `build` settings (`-compiler`, `CGO_ENABLED`, `GOARCH`, `vcs.revision`, …).
    public let buildSettings: [(key: String, value: String)]
    public let buildInfoAddress: Address?

    public let pclntabAddress: Address?
    public let pclnVersion: GoPclnVersion?
    public let pointerSize: Int
    /// Instruction size quantum (1 on x86, 4 on ARM).
    public let quantum: Int
    public let textStart: Address
    public let functions: [GoFunction]
    public let fileCount: Int
    public let moduledataAddress: Address?
    public let typesStart: Address?
    public let typesEnd: Address?
    public let types: [GoType]
    public let itabs: [GoItab]
    /// Strings found in `{ptr, len}` headers (global string variables, composite literals).
    public let stringHeaders: [SliceStringHeader]

    // Table locations for lazy line decoding.
    let tables: Tables?
    struct Tables: Sendable {
        var funcnametab: Address
        var cutab: Address
        var filetab: Address
        var pctab: Address
    }
    private let lineCache = Mutex<[Address: [GoLineRow]]>([:])
    weak var image: LoadedImage?

    init(goVersion: String?, modulePath: String?, modules: [(String, String, String)], buildSettings: [(String, String)],
         buildInfoAddress: Address?, pclntabAddress: Address?, pclnVersion: GoPclnVersion?, pointerSize: Int, quantum: Int,
         textStart: Address, functions: [GoFunction], fileCount: Int, moduledataAddress: Address?, typesStart: Address?,
         typesEnd: Address?, types: [GoType], itabs: [GoItab], stringHeaders: [SliceStringHeader], tables: Tables?, image: LoadedImage) {
        self.goVersion = goVersion
        self.modulePath = modulePath
        self.modules = modules.map { (path: $0.0, version: $0.1, sum: $0.2) }
        self.buildSettings = buildSettings.map { (key: $0.0, value: $0.1) }
        self.buildInfoAddress = buildInfoAddress
        self.pclntabAddress = pclntabAddress
        self.pclnVersion = pclnVersion
        self.pointerSize = pointerSize
        self.quantum = quantum
        self.textStart = textStart
        self.functions = functions
        self.fileCount = fileCount
        self.moduledataAddress = moduledataAddress
        self.typesStart = typesStart
        self.typesEnd = typesEnd
        self.types = types
        self.itabs = itabs
        self.stringHeaders = stringHeaders
        self.tables = tables
        self.image = image
    }

    /// The function whose `[entry, end)` contains `addr`.
    public func function(containing addr: Address) -> GoFunction? {
        var lo = 0, hi = functions.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if functions[mid].end <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo < functions.count, functions[lo].entry <= addr, addr < functions[lo].end else { return nil }
        return functions[lo]
    }

    /// Line-table rows of a function (decoded once, then cached).
    public func lineRows(for f: GoFunction) -> [GoLineRow] {
        if let r = lineCache.withLock({ $0[f.entry] }) { return r }
        let rows = decodeLines(f)
        lineCache.withLock { $0[f.entry] = rows }
        return rows
    }

    /// Source position of `addr` from the pclntab.
    public func sourceLine(at addr: Address) -> GoLineRow? {
        guard let f = function(containing: addr) else { return nil }
        return lineRows(for: f).first { $0.address <= addr && addr < $0.end }
    }

    /// Every type by address.
    public lazy var typesByAddress: [Address: GoType] = Dictionary(types.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })

    private func decodeLines(_ f: GoFunction) -> [GoLineRow] {
        guard let image, let tables, let ver = pclnVersion else { return [] }
        let r = GoReader(image: image, pointerSize: pointerSize)
        let files = r.pcValues(at: tables.pctab + UInt64(f.pcfile), entry: f.entry, quantum: quantum)
        let lines = r.pcValues(at: tables.pctab + UInt64(f.pcln), entry: f.entry, quantum: quantum)
        guard !lines.isEmpty else { return [] }
        var fileNames: [Int32: String] = [:]
        func fileName(_ v: Int32) -> String {
            if let n = fileNames[v] { return n }
            var name = "?"
            if v >= 0 {
                switch ver {
                case .v12:
                    if let off = image.readInteger(UInt32.self, at: tables.filetab + UInt64(v) * 4) {
                        name = image.cString(at: pclntabAddress! + UInt64(off)) ?? "?"
                    }
                default:
                    if let off = image.readInteger(UInt32.self, at: tables.cutab + (UInt64(f.cuOffset) + UInt64(v)) * 4),
                       off != UInt32.max {
                        name = image.cString(at: tables.filetab + UInt64(off)) ?? "?"
                    }
                }
            }
            fileNames[v] = name
            return name
        }
        // Merge the two pc-value streams into rows.
        var rows: [GoLineRow] = []
        var fi = 0
        for l in lines {
            var start = l.start
            while start < l.end {
                while fi < files.count, files[fi].end <= start { fi += 1 }
                let fileVal = fi < files.count ? files[fi].value : -1
                let end = fi < files.count ? min(l.end, files[fi].end) : l.end
                let name = fileName(fileVal)
                if let last = rows.last, last.end == start, last.file == name, last.line == Int(l.value) {
                    rows[rows.count - 1].end = end
                } else {
                    rows.append(GoLineRow(address: start, end: end, file: name, line: Int(l.value)))
                }
                start = end
            }
        }
        return rows
    }
}

/// Lazily parsed Go metadata of an image (nil when the image is not a Go binary).
public final class GoMetadataBox: Sendable {
    private let state = Mutex<GoBinaryInfo??>(nil)
    public init() {}

    func value(for image: LoadedImage) -> GoBinaryInfo? {
        if let v = state.withLock({ $0 }) { return v }
        let parsed = GoMetadataParser.parse(image)
        return state.withLock { s in
            if let v = s { return v }
            s = .some(parsed)
            return parsed
        }
    }
}

// MARK: - Reader helpers

struct GoReader {
    let image: LoadedImage
    let pointerSize: Int

    func word(_ a: Address) -> UInt64? {
        pointerSize == 8 ? image.readInteger(UInt64.self, at: a) : image.readInteger(UInt32.self, at: a).map(UInt64.init)
    }

    /// Pointer with loader fixups applied (PIE rebases).
    func pointer(_ a: Address) -> Address? {
        if let p = image.pointer(at: a), p != 0 { return p }
        return word(a).flatMap { $0 == 0 ? nil : $0 }
    }

    func u32(_ a: Address) -> UInt32? { image.readInteger(UInt32.self, at: a) }
    func i32(_ a: Address) -> Int32? { image.readInteger(Int32.self, at: a) }
    func u16(_ a: Address) -> UInt16? { image.readInteger(UInt16.self, at: a) }
    func u8(_ a: Address) -> UInt8? { image.readInteger(UInt8.self, at: a) }

    /// Slice header `{ptr, len, cap}`.
    func slice(_ a: Address) -> (ptr: Address, len: Int)? {
        guard let len = word(a + UInt64(pointerSize)), let cap = word(a + UInt64(2 * pointerSize)),
              len <= cap, len < 1 << 28 else { return nil }
        if len == 0 { return (0, 0) }
        guard let p = pointer(a) else { return nil }
        return (p, Int(len))
    }

    /// Unsigned LEB128 varint.
    func uvarint(_ a: inout Address) -> UInt32? {
        var v: UInt32 = 0
        var shift: UInt32 = 0
        while shift < 35 {
            guard let b = u8(a) else { return nil }
            a += 1
            v |= UInt32(b & 0x7f) << shift
            if b & 0x80 == 0 { return v }
            shift += 7
        }
        return nil
    }

    /// Decodes a pc-value table into `[start, end) → value` runs.
    func pcValues(at table: Address, entry: Address, quantum: Int) -> [(start: Address, end: Address, value: Int32)] {
        var out: [(Address, Address, Int32)] = []
        var a = table
        var pc = entry
        var val: Int32 = -1
        var first = true
        while out.count < 1 << 16 {
            guard let uv = uvarint(&a) else { break }
            if uv == 0 && !first { break }
            first = false
            let delta = Int32(bitPattern: (uv & 1) != 0 ? ~(uv >> 1) : uv >> 1)
            val = val &+ delta
            guard let pcd = uvarint(&a) else { break }
            let next = pc + UInt64(pcd) * UInt64(quantum)
            out.append((pc, next, val))
            pc = next
        }
        return out
    }

    /// A Go `string` header `{ptr, len}` read as UTF-8.
    func goString(_ a: Address, limit: Int = 1 << 16) -> String? {
        guard let len = word(a + UInt64(pointerSize)), len <= UInt64(limit) else { return nil }
        if len == 0 { return "" }
        guard let p = pointer(a), let b = image.bytes(at: p, count: Int(len)) else { return nil }
        return String(decoding: b, as: UTF8.self)
    }
}

// MARK: - Parser

enum GoMetadataParser {
    /// The file-backed part of a section (PE `.data` also covers its zero-filled tail).
    static func sectionBytes(_ image: LoadedImage, _ sec: Section) -> UnsafeRawBufferPointer? {
        if let b = image.bytes(at: sec.address, count: Int(sec.size)) { return b }
        guard let seg = image.segment(containing: sec.address) else { return nil }
        let avail = Int64(seg.vmaddr + seg.fileSize) - Int64(sec.address)
        guard avail > 0 else { return nil }
        return image.bytes(at: sec.address, count: Int(min(Int64(sec.size), avail)))
    }

    static let buildInfoMagic: [UInt8] = [0xff] + Array(" Go buildinf:".utf8)

    static func parse(_ image: LoadedImage) -> GoBinaryInfo? {
        let ptr = image.architecture.pointerSize
        let r = GoReader(image: image, pointerSize: ptr)
        let build = parseBuildInfo(image)
        let pcln = findPclntab(image, scan: build != nil)
        guard build != nil || pcln != nil else { return nil }

        var functions: [GoFunction] = []
        var fileCount = 0
        var tables: GoBinaryInfo.Tables?
        var textStart: Address = image.sections.first { $0.kind == .code }?.address ?? 0
        var quantum = image.architecture == .x86_64 || image.architecture == .x86 ? 1 : 4
        var ptrSize = ptr
        var moduledata: Address?
        var types: (Address, Address)?
        var typelinks: (Address, Int)?
        var itablinks: (Address, Int)?
        if let (tab, version) = pcln {
            quantum = Int(r.u8(tab + 6) ?? UInt8(quantum))
            ptrSize = Int(r.u8(tab + 7) ?? UInt8(ptr))
            let rr = GoReader(image: image, pointerSize: ptrSize)
            let md = findModuledata(image, pclntab: tab, version: version, reader: rr)
            moduledata = md?.address
            types = md?.types
            typelinks = md?.typelinks
            itablinks = md?.itablinks
            if let t = md?.text { textStart = t }
            if version == .v118 || version == .v120, let hdrText = rr.word(tab + 8 + UInt64(2 * ptrSize)), hdrText != 0, md == nil {
                textStart = hdrText
            }
            let parsed = parseFunctions(image, tab: tab, version: version, reader: rr, textStart: textStart)
            functions = parsed.functions
            fileCount = parsed.fileCount
            tables = parsed.tables
        }

        var goTypes: [GoType] = []
        var itabs: [GoItab] = []
        if let (start, end) = types {
            let walker = GoTypeWalker(reader: GoReader(image: image, pointerSize: ptrSize), typesStart: start, typesEnd: end,
                                      version: build?.version)
            var roots: [Address] = []
            if let (tl, n) = typelinks {
                for i in 0..<n {
                    if let off = r.i32(tl + UInt64(i) * 4) { roots.append(start &+ UInt64(Int64(off))) }
                }
            }
            var itabTypes: [(Address, Address, Address)] = []  // itab, interface, type
            if let (il, n) = itablinks {
                for i in 0..<n {
                    let rr = GoReader(image: image, pointerSize: ptrSize)
                    guard let it = rr.pointer(il + UInt64(i * ptrSize)), let inter = rr.pointer(it),
                          let typ = rr.pointer(it + UInt64(ptrSize)) else { continue }
                    itabTypes.append((it, inter, typ))
                    roots.append(inter)
                    roots.append(typ)
                }
            }
            goTypes = walker.walk(roots: roots)
            let byAddr = Dictionary(goTypes.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
            let rr = GoReader(image: image, pointerSize: ptrSize)
            for (it, inter, typ) in itabTypes {
                let iface = byAddr[inter]
                let methods = iface?.methods ?? []
                // runtime.itab {inter, _type, hash uint32, _ [4]byte, fun}; Go 1.22's abi.ITab drops the
                // explicit padding, which only matters on 32-bit targets.
                let padded = (build?.version).flatMap(GoVersion.minor).map { $0 < 22 } ?? false
                let funBase = it + UInt64(2 * ptrSize) + (ptrSize == 8 || padded ? 8 : 4)
                var impls: [Address] = []
                for k in 0..<max(1, methods.count) {
                    if let f = rr.pointer(funBase + UInt64(k * ptrSize)) { impls.append(f) } else { break }
                }
                itabs.append(GoItab(address: it, interface: iface?.name ?? String(format: "iface_%llx", inter),
                                    type: byAddr[typ]?.name ?? String(format: "type_%llx", typ),
                                    methods: impls, methodNames: methods.map(\.name)))
            }
        }

        let headers = findStringHeaders(image, reader: GoReader(image: image, pointerSize: ptrSize))
        return GoBinaryInfo(goVersion: build?.version, modulePath: build?.path, modules: build?.modules ?? [],
                            buildSettings: build?.settings ?? [], buildInfoAddress: build?.address,
                            pclntabAddress: pcln?.0, pclnVersion: pcln?.1, pointerSize: ptrSize, quantum: quantum,
                            textStart: textStart, functions: functions, fileCount: fileCount, moduledataAddress: moduledata,
                            typesStart: types?.0, typesEnd: types?.1, types: goTypes, itabs: itabs, stringHeaders: headers,
                            tables: tables, image: image)
    }

    // MARK: Build info

    struct BuildInfo {
        var address: Address
        var version: String?
        var path: String?
        var modules: [(String, String, String)] = []
        var settings: [(String, String)] = []
    }

    static func parseBuildInfo(_ image: LoadedImage) -> BuildInfo? {
        var candidates: [Address] = []
        if let s = image.sections.first(where: { $0.name.hasSuffix("go.buildinfo") || $0.name == "__go_buildinfo" }) {
            candidates.append(s.address)
        }
        if candidates.isEmpty {
            // Scan data sections for the 16-byte aligned magic.
            let magic = buildInfoMagic
            outer: for sec in image.sections where sec.kind != .code && sec.kind != .zeroFill && sec.size >= 32 && sec.size < 1 << 31 {
                guard let b = sectionBytes(image, sec), let base = b.baseAddress else { continue }
                var from = 0
                while from + 32 <= b.count {
                    guard let hit = magic.withUnsafeBytes({ memmem(base + from, b.count - from, $0.baseAddress, magic.count) }) else { break }
                    let off = base.distance(to: UnsafeRawPointer(hit))
                    if (sec.address + UInt64(off)) % 16 == 0 {
                        candidates.append(sec.address + UInt64(off))
                        break outer
                    }
                    from = off + 1
                }
            }
        }
        for addr in candidates {
            guard let hdr = image.bytes(at: addr, count: 32), Array(hdr[0..<14]) == buildInfoMagic else { continue }
            let ptrSize = Int(hdr[14])
            let flags = hdr[15]
            var version: String?
            var modinfoBytes: [UInt8]?
            if flags & 2 != 0 {
                // Inline varint-prefixed strings (Go 1.18+).
                let r = GoReader(image: image, pointerSize: ptrSize)
                var a = addr + 32
                func str() -> [UInt8]? {
                    guard let n = r.uvarint(&a), n < 1 << 20, let b = image.bytes(at: a, count: Int(n)) else { return nil }
                    a += UInt64(n)
                    return Array(b)
                }
                version = str().map { String(decoding: $0, as: UTF8.self) }
                modinfoBytes = str()
            } else if ptrSize == 4 || ptrSize == 8 {
                let r = GoReader(image: image, pointerSize: ptrSize)
                if let vp = r.pointer(addr + 16) { version = r.goString(vp) }
                if let mp = r.pointer(addr + 16 + UInt64(ptrSize)), let len = r.word(mp + UInt64(ptrSize)), len < 1 << 20,
                   let p = r.pointer(mp), let b = image.bytes(at: p, count: Int(len)) {
                    modinfoBytes = Array(b)
                }
            }
            var modinfo: String?
            if var u = modinfoBytes {
                // Strip the 16-byte sentinels around the module info.
                if u.count >= 33, u[u.count - 17] == UInt8(ascii: "\n") { u = Array(u[16..<(u.count - 16)]) }
                modinfo = String(decoding: u, as: UTF8.self)
            }
            var info = BuildInfo(address: addr, version: version)
            if let m = modinfo {
                for line in m.split(separator: "\n") {
                    let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
                    guard let k = f.first else { continue }
                    switch k {
                    case "path": info.path = f.count > 1 ? f[1] : nil
                    case "mod", "dep":
                        info.modules.append((f.count > 1 ? f[1] : "", f.count > 2 ? f[2] : "", f.count > 3 ? f[3] : ""))
                    case "build":
                        let kv = f.dropFirst().joined(separator: "\t")
                        if let eq = kv.firstIndex(of: "=") {
                            info.settings.append((String(kv[..<eq]), String(kv[kv.index(after: eq)...])))
                        }
                    default: break
                    }
                }
            }
            if info.version != nil || info.path != nil { return info }
        }
        return nil
    }

    // MARK: pclntab

    static func validHeader(_ image: LoadedImage, _ a: Address) -> GoPclnVersion? {
        guard let h = image.bytes(at: a, count: 8) else { return nil }
        let magic = h.loadUnaligned(as: UInt32.self)
        guard let v = GoPclnVersion(magic: UInt32(littleEndian: magic)), h[4] == 0, h[5] == 0,
              [1, 2, 4].contains(h[6]), h[7] == 4 || h[7] == 8 else { return nil }
        return v
    }

    /// `scan` allows the byte scan for an unnamed table (only worth it once build info marked the binary as Go).
    static func findPclntab(_ image: LoadedImage, scan: Bool) -> (Address, GoPclnVersion)? {
        if let s = image.sections.first(where: { $0.name.hasSuffix("gopclntab") }), let v = validHeader(image, s.address) {
            return (s.address, v)
        }
        // Symbol (PE COFF symbols, unstripped ELF/Mach-O).
        for s in image.symbols where s.name == "runtime.pclntab" || s.name == "_runtime.pclntab" {
            if let v = validHeader(image, s.address) { return (s.address, v) }
        }
        guard scan else { return nil }
        // Scan read-only data for the header, checking that the function table parses.
        for sec in image.sections where sec.kind != .code && sec.kind != .zeroFill && sec.size >= 64 && sec.size < 1 << 31 {
            guard let b = sectionBytes(image, sec) else { continue }
            var off = Int((8 - sec.address % 8) % 8)
            while off + 64 <= b.count {
                let m = b.loadUnaligned(fromByteOffset: off, as: UInt32.self)
                if m & 0xFFFF_FFF0 == 0xFFFF_FFF0, b[off + 4] == 0, b[off + 5] == 0 {
                    let a = sec.address + UInt64(off)
                    if let v = validHeader(image, a), plausibleFunctionCount(image, a, v) { return (a, v) }
                }
                off += 4
            }
        }
        return nil
    }

    static func plausibleFunctionCount(_ image: LoadedImage, _ tab: Address, _ v: GoPclnVersion) -> Bool {
        guard let ps = image.readInteger(UInt8.self, at: tab + 7) else { return false }
        let r = GoReader(image: image, pointerSize: Int(ps))
        guard let n = r.word(tab + 8), n > 0, n < 1 << 24 else { return false }
        return true
    }

    struct ParsedFunctions {
        var functions: [GoFunction]
        var fileCount: Int
        var tables: GoBinaryInfo.Tables?
    }

    static func parseFunctions(_ image: LoadedImage, tab: Address, version: GoPclnVersion, reader r: GoReader,
                               textStart: Address) -> ParsedFunctions {
        let P = UInt64(r.pointerSize)
        var out: [GoFunction] = []
        switch version {
        case .v12:
            guard let n = r.word(tab + 8), n < 1 << 24 else { return ParsedFunctions(functions: [], fileCount: 0) }
            let ftab = tab + 8 + P
            let fileOffAddr = ftab + UInt64(n) * 2 * P + P
            let filetab = r.u32(fileOffAddr).map { tab + UInt64($0) } ?? tab
            let files = Int(r.u32(filetab) ?? 0)
            out.reserveCapacity(Int(n))
            for i in 0..<Int(n) {
                let e = ftab + UInt64(i) * 2 * P
                guard let entry = r.word(e), let foff = r.word(e + P), let next = r.word(e + 2 * P) else { break }
                let f = tab + foff
                guard let nameoff = r.i32(f + P), let pcfile = r.u32(f + P + 16), let pcln = r.u32(f + P + 20) else { continue }
                let name = image.cString(at: tab + UInt64(Int64(nameoff)), limit: 1024) ?? String(format: "sub_%llx", entry)
                out.append(GoFunction(name: name, entry: entry, end: next, pcfile: pcfile, pcln: pcln, cuOffset: 0))
            }
            // In 1.2 tables, pc-value offsets are relative to the pclntab itself.
            return ParsedFunctions(functions: out, fileCount: max(0, files - 1),
                                   tables: .init(funcnametab: tab, cutab: tab, filetab: filetab, pctab: tab))
        case .v116, .v118, .v120:
            let base = version == .v116 ? tab + 8 : tab + 8
            guard let n = r.word(base), n < 1 << 24, let nfiles = r.word(base + P) else {
                return ParsedFunctions(functions: [], fileCount: 0)
            }
            let fieldBase = version == .v116 ? base + 2 * P : base + 3 * P  // skip textStart in 1.18+
            guard let funcname = r.word(fieldBase), let cu = r.word(fieldBase + P), let file = r.word(fieldBase + 2 * P),
                  let pc = r.word(fieldBase + 3 * P), let pcln = r.word(fieldBase + 4 * P) else {
                return ParsedFunctions(functions: [], fileCount: 0)
            }
            let tables = GoBinaryInfo.Tables(funcnametab: tab + funcname, cutab: tab + cu, filetab: tab + file, pctab: tab + pc)
            let pclntable = tab + pcln
            out.reserveCapacity(Int(n))
            let wide = version == .v116
            let entrySize: UInt64 = wide ? 2 * P : 8
            for i in 0..<Int(n) {
                let e = pclntable + UInt64(i) * entrySize
                let entry: Address, next: Address, foff: UInt64
                if wide {
                    guard let a = r.word(e), let o = r.word(e + P), let b = r.word(e + 2 * P) else { break }
                    (entry, foff, next) = (a, o, b)
                } else {
                    guard let a = r.u32(e), let o = r.u32(e + 4), let b = r.u32(e + 8) else { break }
                    (entry, foff, next) = (textStart + UInt64(a), UInt64(o), textStart + UInt64(b))
                }
                let f = pclntable + foff
                let fieldsAt = wide ? f + P : f + 4
                guard let nameoff = r.i32(fieldsAt), let pcfile = r.u32(fieldsAt + 16), let pclnOff = r.u32(fieldsAt + 20),
                      let cuOffset = r.u32(fieldsAt + 28) else { continue }
                let name = image.cString(at: tables.funcnametab + UInt64(Int64(nameoff)), limit: 1024) ?? String(format: "sub_%llx", entry)
                out.append(GoFunction(name: name, entry: entry, end: next, pcfile: pcfile, pcln: pclnOff, cuOffset: cuOffset))
            }
            return ParsedFunctions(functions: out, fileCount: Int(nfiles), tables: tables)
        }
    }

    // MARK: moduledata

    struct Moduledata {
        var address: Address
        var text: Address?
        var types: (Address, Address)?
        var typelinks: (Address, Int)?
        var itablinks: (Address, Int)?
    }

    static func findModuledata(_ image: LoadedImage, pclntab: Address, version: GoPclnVersion, reader r: GoReader) -> Moduledata? {
        let P = UInt64(r.pointerSize)
        // Prefer the dedicated section (Go 1.26+ `.go.module`), then data sections.
        var sections = image.sections.filter { $0.kind != .code && $0.kind != .zeroFill && $0.size >= 64 * P }
        sections.sort { a, b in
            func rank(_ s: Section) -> Int {
                if s.name.hasSuffix("go.module") || s.name == "__go_module" { return 0 }
                if s.name.hasSuffix("noptrdata") { return 1 }
                if s.name.hasSuffix("data") { return 2 }
                return 3
            }
            return rank(a) < rank(b)
        }
        for sec in sections {
            guard let b = sectionBytes(image, sec) else { continue }
            var off = 0
            while off + Int(P) <= b.count {
                let v = P == 8 ? b.loadUnaligned(fromByteOffset: off, as: UInt64.self) : UInt64(b.loadUnaligned(fromByteOffset: off, as: UInt32.self))
                let a = sec.address + UInt64(off)
                let ptr = v == pclntab ? v : (image.fixups.isEmpty ? v : (image.pointer(at: a) ?? v))
                if ptr == pclntab, let md = moduledata(at: a, version: version, reader: r, image: image) { return md }
                off += Int(P)
            }
        }
        return nil
    }

    static func moduledata(at a: Address, version: GoPclnVersion, reader r: GoReader, image: LoadedImage) -> Moduledata? {
        let P = UInt64(r.pointerSize)
        func w(_ i: Int) -> UInt64? { r.pointer(a + UInt64(i) * P) ?? r.word(a + UInt64(i) * P) }
        // Index of minpc (and text two words later) per layout.
        let minpcIndex = version == .v12 ? 10 : 20
        guard let minpc = w(minpcIndex), image.isExecutable(minpc), let text = w(minpcIndex + 2), image.isExecutable(text) else { return nil }
        var md = Moduledata(address: a, text: text)
        // types/etypes: candidate indices across versions, validated below.
        let typeIndices = version == .v12 ? [25] : [37, 35]
        // textsectmap, typelinks, itablinks: three consecutive slices after the types fields.
        for ti in typeIndices {
            guard let t0 = w(ti), let t1 = w(ti + 1), t0 < t1, t1 - t0 < 1 << 30, image.isMapped(t0) else { continue }
            for start in (ti + 2)..<(ti + 12) {
                guard let tsm = r.slice(a + UInt64(start) * P), tsm.len >= 1, tsm.len <= 64,
                      let tl = r.slice(a + UInt64(start + 3) * P), let il = r.slice(a + UInt64(start + 6) * P),
                      tl.len == 0 || image.isMapped(tl.ptr), il.len == 0 || image.isMapped(il.ptr) else { continue }
                // The first typelink must land on a plausible type.
                if tl.len > 0, let off = r.i32(tl.ptr) {
                    let t = t0 &+ UInt64(Int64(off))
                    guard t >= t0, t < t1, let k = r.u8(t + 2 * P + 7), k & 0x1f != 0, k & 0x1f <= 26 else { continue }
                }
                md.types = (t0, t1)
                md.typelinks = tl.len > 0 ? (tl.ptr, tl.len) : nil
                md.itablinks = il.len > 0 ? (il.ptr, il.len) : nil
                return md
            }
        }
        return md
    }

    // MARK: String headers

    /// `{ptr, len}` pairs in data whose pointer lands in read-only non-code data and whose bytes are
    /// printable UTF-8: global string variables, string fields of composite literals, slices of strings.
    static func findStringHeaders(_ image: LoadedImage, reader r: GoReader) -> [SliceStringHeader] {
        let P = r.pointerSize
        let roSections = image.sections.filter { s in
            s.kind != .code && s.kind != .zeroFill && (s.name.hasSuffix("rodata") || s.name == ".rdata" || s.kind == .cstrings || s.kind == .constData)
        }
        guard !roSections.isEmpty else { return [] }
        func inRO(_ a: Address) -> Bool { roSections.contains { $0.range.contains(a) } }
        var out: [SliceStringHeader] = []
        let dataSections = image.sections.filter { s in
            s.kind != .code && s.kind != .zeroFill && !s.name.hasSuffix("gopclntab") && !s.name.hasSuffix("typelink")
                && !s.name.hasSuffix("itablink") && !s.name.contains("debug") && !s.name.contains("symtab") && s.segment != "__DWARF"
                && s.size < 1 << 28
        }
        for sec in dataSections {
            guard let b = sectionBytes(image, sec) else { continue }
            var off = Int((UInt64(P) - sec.address % UInt64(P)) % UInt64(P))
            while off + 2 * P <= b.count {
                let a = sec.address + UInt64(off)
                let len = P == 8 ? b.loadUnaligned(fromByteOffset: off + P, as: UInt64.self) : UInt64(b.loadUnaligned(fromByteOffset: off + P, as: UInt32.self))
                if len >= 2, len <= 4096, let p = r.pointer(a), inRO(p), let s = image.bytes(at: p, count: Int(len)),
                   isPrintable(s) {
                    // Not when the bytes are NUL-terminated C strings with a size field (C structs).
                    out.append(SliceStringHeader(header: a, data: p, length: Int(len)))
                    off += 2 * P
                    continue
                }
                off += P
            }
        }
        return out
    }

    static func isPrintable(_ b: UnsafeRawBufferPointer) -> Bool {
        var high = 0
        for c in b {
            if c >= 0x20 && c < 0x7f || c == 0x09 || c == 0x0a || c == 0x0d { continue }
            if c >= 0x80 { high += 1; continue }
            return false
        }
        guard high > 0 else { return true }
        return String(validating: b, as: UTF8.self) != nil
    }
}

// MARK: - Type walker

struct GoTypeWalker {
    let reader: GoReader
    let typesStart: Address
    let typesEnd: Address
    let version: String?

    var P: UInt64 { UInt64(reader.pointerSize) }
    /// Size of the common `abi.Type` header.
    var header: UInt64 { 4 * P + 16 }

    /// Go 1.9–1.18 struct field offsets are `offset << 1 | embedded`.
    var shiftedFieldOffsets: Bool {
        guard let v = version, let minor = GoVersion.minor(v) else { return false }
        return minor < 19
    }
    /// Go 1.17+ names use a varint length; older ones a 2-byte big-endian length.
    var varintNames: Bool {
        guard let v = version, let minor = GoVersion.minor(v) else { return true }
        return minor >= 17
    }

    func walk(roots: [Address]) -> [GoType] {
        var seen = Set<Address>()
        var queue = roots
        var out: [GoType] = []
        while let a = queue.popLast() {
            guard !seen.contains(a), seen.count < 200_000 else { continue }
            seen.insert(a)
            guard let t = parse(a) else { continue }
            out.append(t)
            for n in [t.elem, t.key].compactMap({ $0 }) where !seen.contains(n) { queue.append(n) }
            for f in t.fields where !seen.contains(f.type) { queue.append(f.type) }
            for p in t.params + t.results where !seen.contains(p) { queue.append(p) }
            for m in t.methods { if let mt = m.type, !seen.contains(mt) { queue.append(mt) } }
        }
        return out.sorted { $0.address < $1.address }
    }

    func name(at a: Address) -> (String, exported: Bool, embedded: Bool)? {
        guard let flags = reader.u8(a) else { return nil }
        var p = a + 1
        let len: Int
        if varintNames {
            guard let n = reader.uvarint(&p) else { return nil }
            len = Int(n)
        } else {
            guard let hi = reader.u8(p), let lo = reader.u8(p + 1) else { return nil }
            len = Int(hi) << 8 | Int(lo)
            p += 2
        }
        guard len < 1 << 16 else { return nil }
        guard let b = reader.image.bytes(at: p, count: len) else { return nil }
        return (String(decoding: b, as: UTF8.self), flags & 1 != 0, flags & 4 != 0)
    }

    func nameOff(_ off: Int32) -> String? {
        guard off > 0 else { return nil }
        return name(at: typesStart + UInt64(off))?.0
    }

    func typeOff(_ off: Int32) -> Address? {
        guard off > 0 else { return nil }
        return typesStart + UInt64(off)
    }

    func parse(_ a: Address) -> GoType? {
        let r = reader
        guard a >= typesStart, a < typesEnd, let size = r.word(a), let tflag = r.u8(a + 2 * P + 4),
              let align = r.u8(a + 2 * P + 5), let kindByte = r.u8(a + 2 * P + 7),
              let kind = GoKind(rawValue: kindByte & 0x1f), kind != .invalid, let str = r.i32(a + 4 * P + 8) else { return nil }
        var name = nameOff(str) ?? String(format: "type_%llx", a)
        if tflag & 2 != 0, name.hasPrefix("*") { name.removeFirst() }  // tflagExtraStar
        var t = GoType(address: a, name: name, kind: kind, size: size, align: align, named: tflag & 4 != 0)
        let h = a + header
        switch kind {
        case .pointer, .slice:
            t.elem = r.pointer(h)
        case .array:
            t.elem = r.pointer(h)
            t.length = r.word(h + 2 * P)
        case .chan:
            t.elem = r.pointer(h)
        case .map:
            t.key = r.pointer(h)
            t.elem = r.pointer(h + P)
        case .struct:
            if let pp = r.pointer(h) { t.pkgPath = self.name(at: pp)?.0 }
            if let fs = r.slice(h + P), fs.len < 4096 {
                let fsz = 3 * P
                for i in 0..<fs.len {
                    let f = fs.ptr + UInt64(i) * fsz
                    guard let np = r.pointer(f), let n = self.name(at: np), let ft = r.pointer(f + P), let off = r.word(f + 2 * P) else { continue }
                    let offset = shiftedFieldOffsets ? off >> 1 : off
                    t.fields.append(.init(name: n.0, type: ft, offset: offset, embedded: shiftedFieldOffsets ? off & 1 != 0 : n.embedded))
                }
            }
        case .interface:
            if let pp = r.pointer(h) { t.pkgPath = self.name(at: pp)?.0 }
            if let ms = r.slice(h + P), ms.len < 4096 {
                for i in 0..<ms.len {
                    let m = ms.ptr + UInt64(i) * 8
                    guard let no = r.i32(m), let to = r.i32(m + 4) else { continue }
                    t.methods.append(.init(name: nameOff(no) ?? "m\(i)", type: typeOff(to)))
                }
            }
        case .func:
            guard let inCount = r.u16(h), let outRaw = r.u16(h + 2) else { break }
            t.variadic = outRaw & 0x8000 != 0
            let outCount = Int(outRaw & 0x7fff)
            var params = h + (P == 8 ? 8 : 4)
            if tflag & 1 != 0 { params += 16 }  // uncommon type follows
            for i in 0..<(Int(inCount) + outCount) where i < 256 {
                guard let p = r.pointer(params + UInt64(i) * P) else { break }
                if i < Int(inCount) { t.params.append(p) } else { t.results.append(p) }
            }
        default:
            break
        }
        return t
    }
}

/// `{ptr, len}` string slices in data (Go `string`, Rust `&str`).
public enum SliceStringScanner {
    public static func headers(_ image: LoadedImage) -> [SliceStringHeader] {
        GoMetadataParser.findStringHeaders(image, reader: GoReader(image: image, pointerSize: image.architecture.pointerSize))
    }
}

/// Go version strings ("go1.22.3", "devel go1.23-abc").
public enum GoVersion {
    public static func minor(_ v: String) -> Int? {
        guard let r = v.range(of: "go1.") else { return nil }
        let digits = v[r.upperBound...].prefix { $0.isNumber }
        return Int(digits)
    }
}

extension LoadedImage {
    /// Recovered Go metadata, or nil when this is not a Go binary. Parsed once on first use.
    public var go: GoBinaryInfo? { goBox.value(for: self) }

    /// True for Go binaries (build info or a pclntab was found).
    public var isGo: Bool { go != nil }

    /// Language id for the decompiler: Go binaries use Ghidra's `golang` compiler spec (register ABI).
    public var decompilerLanguageID: String {
        guard isGo, languageOverride == nil else { return languageID }
        switch architecture {
        case .arm64, .arm64e: return "AARCH64:LE:64:AppleSilicon:golang"
        case .x86_64: return "x86:LE:64:default:golang"
        case .x86: return "x86:LE:32:default:golang"
        case .arm: return languageID
        }
    }
}
