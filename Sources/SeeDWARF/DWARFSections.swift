import SeeLoaders
import SeeCore

/// The DWARF debug sections See reads.
public enum DWARFSectionKind: String, CaseIterable, Sendable, Codable {
    case info = "debug_info", abbrev = "debug_abbrev", str = "debug_str", line = "debug_line"
    case lineStr = "debug_line_str", strOffsets = "debug_str_offsets", addr = "debug_addr"
    case rnglists = "debug_rnglists", loclists = "debug_loclists", ranges = "debug_ranges", loc = "debug_loc"
    case types = "debug_types"
    /// Split-DWARF package indexes (`.dwp`).
    case cuIndex = "debug_cu_index", tuIndex = "debug_tu_index"

    @inline(__always) var index: Int {
        switch self {
        case .info: 0; case .abbrev: 1; case .str: 2; case .line: 3; case .lineStr: 4; case .strOffsets: 5
        case .addr: 6; case .rnglists: 7; case .loclists: 8; case .ranges: 9; case .loc: 10; case .types: 11
        case .cuIndex: 12; case .tuIndex: 13
        }
    }

    /// Maps a section name from any object format to a kind: Mach-O `__debug_str_offs`
    /// (16-character limit), ELF `.debug_info`, GNU compressed `.zdebug_info`, split-DWARF
    /// `.debug_info.dwo`, or a bare name.
    static func from(sectionName raw: String) -> DWARFSectionKind? { parse(sectionName: raw)?.kind }

    /// The kind and whether the name is a split-DWARF (`.dwo`) section.
    static func parse(sectionName raw: String) -> (kind: DWARFSectionKind, dwo: Bool)? {
        var n = Substring(raw)
        if n.hasPrefix("__") { n = n.dropFirst(2) } else if n.hasPrefix(".") { n = n.dropFirst() }
        if n.hasPrefix("zdebug_") { n = n.dropFirst() }
        var dwo = false
        if n.hasSuffix(".dwo") { n = n.dropLast(4); dwo = true }
        switch n {
        case "debug_str_offs", "debug_str_offsets": return (.strOffsets, dwo)
        default: return DWARFSectionKind(rawValue: String(n)).map { ($0, dwo) }
        }
    }
}

/// Zero-copy views of an image's DWARF sections. Holds the image so the mapping stays alive.
/// Format-agnostic: sections are found by name only (`LoadedImage.sections`), so Mach-O
/// (`__DWARF,__debug_info`), dSYM companions and ELF (`.debug_info`) work the same way.
///
/// ELF relocatable objects (`.o`) are the exception: their debug sections hold section-relative
/// values with the real ones in `.rel[a].debug_*`. Those sections are copied once with the
/// relocations applied against the loader's synthetic layout (`ELFLoader.relocatedSection`), so
/// addresses agree with the loaded image and string/line/address offsets are resolved.
final class DWARFSections: @unchecked Sendable {
    /// The loaded image, when the sections come from one (not for `.dwo`/`.dwp` files).
    let image: LoadedImage?
    /// `CPUArchitecture.rawValue` of the target, for register names.
    let architecture: String
    let bigEndian: Bool
    /// File the sections were read from.
    let path: String
    private var buffers: [UnsafeRawBufferPointer]
    private var present: [Bool]
    /// Relocated or decompressed copies, owned here; `buffers` point into them.
    private var owned: [UnsafeMutableRawBufferPointer] = []
    /// Keeps the memory `buffers` point into alive (a mapped file, or the parent of a slice).
    private let keepAlive: AnyObject?
    /// Problems met while reading sections (corrupt compression, unknown relocation types).
    private(set) var notes: [String] = []
    /// Whether any section was decompressed, and whether this is a split-DWARF file.
    private(set) var compressed: [DWARFSectionKind] = []
    private(set) var isSplit = false

    private static func emptyBuffers() -> [UnsafeRawBufferPointer] {
        Array(repeating: UnsafeRawBufferPointer(start: nil, count: 0), count: DWARFSectionKind.allCases.count)
    }

    init(image: LoadedImage) {
        self.image = image
        architecture = image.architecture.rawValue
        path = image.file.url.path
        keepAlive = image
        buffers = Self.emptyBuffers()
        present = Array(repeating: false, count: DWARFSectionKind.allCases.count)
        if image.format == .elf, image.sliceOffset >= 0, image.sliceOffset + image.sliceSize <= image.file.size,
           let elf = ELFDebugFile(UnsafeRawBufferPointer(start: image.file.base.advanced(by: image.sliceOffset), count: image.sliceSize)) {
            bigEndian = elf.bigEndian
            let layout = image.objectLayout
            loadELF(elf, sectionAddress: { layout?.sectionAddress[$0] }, tlsOffset: { layout?.tlsOffset[$0] })
            return
        }
        bigEndian = image.architecture.isBigEndian
        for sec in image.sections {
            guard let kind = DWARFSectionKind.from(sectionName: sec.name),
                  case let idx = kind.index, !present[idx] else { continue }
            // Zero-fill sections and empty sections carry no data.
            guard sec.size > 0, sec.fileOffset > 0 || image.format == .raw else { continue }
            let start = image.sliceOffset + Int(sec.fileOffset)
            let count = Int(sec.size)
            guard start >= 0, start + count <= image.file.size else { continue }
            buffers[idx] = UnsafeRawBufferPointer(start: image.file.base.advanced(by: start), count: count)
            present[idx] = true
        }
    }

    /// Sections of a raw ELF file that the image loader does not open: a split-DWARF `.dwo` or
    /// `.dwp` file. `owner` keeps `bytes` alive.
    init?(elfBytes bytes: UnsafeRawBufferPointer, path: String, architecture: String, owner: AnyObject) {
        guard let elf = ELFDebugFile(bytes) else { return nil }
        image = nil
        self.architecture = architecture
        self.path = path
        keepAlive = owner
        bigEndian = elf.bigEndian
        buffers = Self.emptyBuffers()
        present = Array(repeating: false, count: DWARFSectionKind.allCases.count)
        loadELF(elf, sectionAddress: { _ in nil }, tlsOffset: { _ in nil })
    }

    /// A view of `parent` where some sections are replaced by sub-ranges (one unit's
    /// contributions in a `.dwp` package) and others come from `fallback` (the main file's
    /// `.debug_addr` for a split unit).
    init(slicing parent: DWARFSections, ranges: [DWARFSectionKind: Range<Int>]) {
        image = nil
        architecture = parent.architecture
        bigEndian = parent.bigEndian
        path = parent.path
        keepAlive = parent
        isSplit = parent.isSplit
        buffers = parent.buffers
        present = parent.present
        // Only the unit sections the row names: the rest of the package's units are other rows'.
        for kind in [DWARFSectionKind.info, .types, .cuIndex, .tuIndex] where ranges[kind] == nil {
            present[kind.index] = false
            buffers[kind.index] = UnsafeRawBufferPointer(start: nil, count: 0)
        }
        for (kind, r) in ranges {
            let b = parent.buffers[kind.index]
            guard r.lowerBound >= 0, r.upperBound <= b.count, let base = b.baseAddress else { continue }
            buffers[kind.index] = UnsafeRawBufferPointer(start: base.advanced(by: r.lowerBound), count: r.count)
        }
    }

    /// Replaces one section with another file's (the skeleton's `.debug_addr` for a split unit).
    /// `ifMissing`: only when this file has no such section.
    func borrow(_ kind: DWARFSectionKind, from other: DWARFSections, ifMissing: Bool = false) {
        guard other.present[kind.index], !(ifMissing && present[kind.index]) else { return }
        buffers[kind.index] = other.buffers[kind.index]
        present[kind.index] = true
        lenders.append(other)
        borrowedKinds.insert(kind)
    }
    private var lenders: [DWARFSections] = []
    private var borrowedKinds: Set<DWARFSectionKind> = []
    func borrowed(_ kind: DWARFSectionKind) -> Bool { borrowedKinds.contains(kind) }

    private func loadELF(_ elf: ELFDebugFile, sectionAddress: (Int) -> UInt64?, tlsOffset: (Int) -> UInt64?) {
        // Plain names first, so a file with both prefers them over `.dwo` copies.
        let named = elf.sections.compactMap { s in DWARFSectionKind.parse(sectionName: s.name).map { (s, $0.kind, $0.dwo) } }
        let ordered = named.filter { !$0.2 } + named.filter { $0.2 }
        let relocatable = elf.type == 1
        let relocTargets = Set(elf.sections.filter { $0.type == ELFDebugFile.SHT_RELA || $0.type == ELFDebugFile.SHT_REL }.map(\.info))
        for (s, kind, dwo) in ordered where !present[kind.index] && s.type != 8 && s.size > 0 {
            let isCompressed = s.flags & ELFDebugFile.SHF_COMPRESSED != 0 || s.name.hasPrefix(".zdebug")
            let needsRelocation = relocatable && relocTargets.contains(s.index)
            if dwo { isSplit = true }
            if !isCompressed && !needsRelocation {
                guard s.offset >= 0, s.offset + s.size <= elf.data.count, let base = elf.data.baseAddress else { continue }
                buffers[kind.index] = UnsafeRawBufferPointer(start: base.advanced(by: s.offset), count: s.size)
                present[kind.index] = true
                continue
            }
            var bytes: [UInt8]
            do { bytes = try elf.contents(s) } catch {
                notes.append(error.message)
                continue
            }
            if isCompressed { compressed.append(kind) }
            if needsRelocation {
                let unknown = elf.relocate(&bytes, target: s.index, sectionAddress: sectionAddress, tlsOffset: tlsOffset)
                if !unknown.isEmpty {
                    notes.append("\(s.name): relocation types \(unknown.sorted().map(String.init).joined(separator: ", ")) of e_machine \(elf.machine) not applied")
                }
            }
            let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: max(1, bytes.count), alignment: 16)
            bytes.withUnsafeBytes { if let b = $0.baseAddress { copy.baseAddress!.copyMemory(from: b, byteCount: bytes.count) } }
            owned.append(copy)
            buffers[kind.index] = UnsafeRawBufferPointer(start: copy.baseAddress, count: bytes.count)
            present[kind.index] = true
        }
        supplementaryLink = Self.supplementaryLink(elf)
    }

    /// The supplementary (`dwz`) file this file's `GNU_ref_alt`/`ref_sup` forms point into:
    /// `.gnu_debugaltlink` (file name, build id) or DWARF 5 `.debug_sup` (version, flag, file name, checksum).
    private(set) var supplementaryLink: (path: String, buildID: [UInt8])?

    private static func supplementaryLink(_ elf: ELFDebugFile) -> (path: String, buildID: [UInt8])? {
        if let s = elf.section(named: ".gnu_debugaltlink"), let b = try? elf.contents(s), let nul = b.firstIndex(of: 0) {
            return (String(decoding: b[..<nul], as: UTF8.self), Array(b[(nul + 1)...]))
        }
        guard let s = elf.section(named: ".debug_sup"), let b = try? elf.contents(s), b.count > 3, b[2] == 0,
              let nul = b[3...].firstIndex(of: 0) else { return nil }
        var c = 0, shift = 0, i = nul + 1
        while i < b.count { c |= Int(b[i] & 0x7f) << shift; shift += 7; i += 1; if b[i - 1] & 0x80 == 0 { break } }
        return (String(decoding: b[3..<nul], as: UTF8.self), Array(b[min(i, b.count)..<min(i + c, b.count)]))
    }

    deinit { owned.forEach { $0.deallocate() } }

    subscript(_ kind: DWARFSectionKind) -> DWBuf {
        DWBuf(raw: buffers[kind.index], bigEndian: bigEndian)
    }

    func has(_ kind: DWARFSectionKind) -> Bool { present[kind.index] }

    var kinds: [DWARFSectionKind] { DWARFSectionKind.allCases.filter(has) }

    func size(_ kind: DWARFSectionKind) -> Int { self[kind].count }

    /// NUL-terminated string at `offset` in a string section.
    func cString(_ kind: DWARFSectionKind, at offset: UInt64) -> String? {
        let b = self[kind]
        guard offset < UInt64(b.count), let base = b.baseAddress else { return nil }
        let p = base.advanced(by: Int(offset)).assumingMemoryBound(to: UInt8.self)
        let limit = b.count - Int(offset)
        var n = 0
        while n < limit, p[n] != 0 { n += 1 }
        return String(decoding: UnsafeBufferPointer(start: p, count: n), as: UTF8.self)
    }
}

/// Errors from the byte-level reader. Converted to `SeeError.malformed` at API boundaries.
struct DWARFError: Error, Sendable {
    var message: String
    init(_ m: String) { message = m }
    static let truncated = DWARFError("truncated DWARF data")
}

/// A section's bytes and their byte order.
struct DWBuf {
    let raw: UnsafeRawBufferPointer
    let bigEndian: Bool
    var baseAddress: UnsafeRawPointer? { raw.baseAddress }
    var count: Int { raw.count }
}

/// Cursor over a section, in the target's byte order. All reads are bounds-checked.
struct DWCursor {
    let base: UnsafeRawPointer?
    let end: Int
    var pos: Int
    let bigEndian: Bool

    init(_ buf: DWBuf, offset: Int = 0) {
        base = buf.baseAddress
        end = buf.count
        pos = offset
        bigEndian = buf.bigEndian
    }

    init(_ buf: UnsafeRawBufferPointer, offset: Int = 0, bigEndian: Bool) {
        base = buf.baseAddress
        end = buf.count
        pos = offset
        self.bigEndian = bigEndian
    }

    /// A cursor limited to `[from, to)` of a section.
    init(_ buf: DWBuf, from: Int, to: Int) {
        base = buf.baseAddress
        end = min(to, buf.count)
        pos = from
        bigEndian = buf.bigEndian
    }

    /// A cursor limited to `[from, to)` of the same buffer.
    init(base: UnsafeRawPointer?, from: Int, to: Int, bigEndian: Bool) {
        self.base = base
        end = to
        pos = from
        self.bigEndian = bigEndian
    }

    var atEnd: Bool { pos >= end }
    var remaining: Int { end - pos }

    @inline(__always) mutating func u8() throws(DWARFError) -> UInt8 {
        guard pos < end, let base else { throw .truncated }
        let v = base.load(fromByteOffset: pos, as: UInt8.self)
        pos += 1
        return v
    }
    @inline(__always) mutating func u16() throws(DWARFError) -> UInt16 {
        guard pos + 2 <= end, let base else { throw .truncated }
        let raw = base.loadUnaligned(fromByteOffset: pos, as: UInt16.self)
        let v = bigEndian ? UInt16(bigEndian: raw) : UInt16(littleEndian: raw)
        pos += 2
        return v
    }
    @inline(__always) mutating func u24() throws(DWARFError) -> UInt32 {
        guard pos + 3 <= end, let base else { throw .truncated }
        let p = base.advanced(by: pos).assumingMemoryBound(to: UInt8.self)
        pos += 3
        return bigEndian ? UInt32(p[2]) | UInt32(p[1]) << 8 | UInt32(p[0]) << 16 : UInt32(p[0]) | UInt32(p[1]) << 8 | UInt32(p[2]) << 16
    }
    @inline(__always) mutating func u32() throws(DWARFError) -> UInt32 {
        guard pos + 4 <= end, let base else { throw .truncated }
        let raw = base.loadUnaligned(fromByteOffset: pos, as: UInt32.self)
        let v = bigEndian ? UInt32(bigEndian: raw) : UInt32(littleEndian: raw)
        pos += 4
        return v
    }
    @inline(__always) mutating func u64() throws(DWARFError) -> UInt64 {
        guard pos + 8 <= end, let base else { throw .truncated }
        let raw = base.loadUnaligned(fromByteOffset: pos, as: UInt64.self)
        let v = bigEndian ? UInt64(bigEndian: raw) : UInt64(littleEndian: raw)
        pos += 8
        return v
    }
    @inline(__always) mutating func i8() throws(DWARFError) -> Int8 { Int8(bitPattern: try u8()) }
    @inline(__always) mutating func i16() throws(DWARFError) -> Int16 { Int16(bitPattern: try u16()) }

    @inline(__always) mutating func uleb() throws(DWARFError) -> UInt64 {
        guard let base else { throw .truncated }
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while true {
            guard pos < end else { throw .truncated }
            let b = base.load(fromByteOffset: pos, as: UInt8.self)
            pos += 1
            if shift < 64 { result |= UInt64(b & 0x7f) << shift }
            if b & 0x80 == 0 { return result }
            shift += 7
        }
    }

    @inline(__always) mutating func sleb() throws(DWARFError) -> Int64 {
        guard let base else { throw .truncated }
        var result: Int64 = 0
        var shift: Int64 = 0
        var b: UInt8 = 0
        repeat {
            guard pos < end else { throw .truncated }
            b = base.load(fromByteOffset: pos, as: UInt8.self)
            pos += 1
            if shift < 64 { result |= Int64(b & 0x7f) << shift }
            shift += 7
        } while b & 0x80 != 0
        if shift < 64, b & 0x40 != 0 { result |= -(Int64(1) << shift) }
        return result
    }

    /// Unsigned value of `size` bytes (1, 2, 4 or 8).
    @inline(__always) mutating func uint(size: Int) throws(DWARFError) -> UInt64 {
        switch size {
        case 1: UInt64(try u8())
        case 2: UInt64(try u16())
        case 3: UInt64(try u24())
        case 4: UInt64(try u32())
        case 8: try u64()
        default: throw DWARFError("unsupported integer size \(size)")
        }
    }

    @inline(__always) mutating func skip(_ n: Int) throws(DWARFError) {
        guard n >= 0, pos + n <= end else { throw .truncated }
        pos += n
    }

    /// Skips a NUL-terminated string and returns its start offset.
    @inline(__always) mutating func skipCString() throws(DWARFError) -> Int {
        guard let base else { throw .truncated }
        let start = pos
        while true {
            guard pos < end else { throw .truncated }
            let b = base.load(fromByteOffset: pos, as: UInt8.self)
            pos += 1
            if b == 0 { return start }
        }
    }

    func string(at offset: Int) -> String {
        guard let base, offset < end else { return "" }
        let p = base.advanced(by: offset).assumingMemoryBound(to: UInt8.self)
        var n = 0
        while offset + n < end, p[n] != 0 { n += 1 }
        return String(decoding: UnsafeBufferPointer(start: p, count: n), as: UTF8.self)
    }

    mutating func cString() throws(DWARFError) -> String {
        let s = try skipCString()
        return string(at: s)
    }

    func bytes(at offset: Int, count: Int) -> [UInt8] {
        guard let base, offset >= 0, count >= 0, offset + count <= end else { return [] }
        return Array(UnsafeRawBufferPointer(start: base.advanced(by: offset), count: count))
    }

    /// Reads an initial length: returns (length, is64Bit).
    mutating func initialLength() throws(DWARFError) -> (UInt64, Bool) {
        let l = try u32()
        if l == 0xffff_ffff { return (try u64(), true) }
        if l >= 0xffff_fff0 { throw DWARFError("reserved initial length 0x\(String(l, radix: 16))") }
        return (UInt64(l), false)
    }
}
