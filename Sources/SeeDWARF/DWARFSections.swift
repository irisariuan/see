import SeeLoaders
import SeeCore

/// The DWARF debug sections See reads.
public enum DWARFSectionKind: String, CaseIterable, Sendable, Codable {
    case info = "debug_info", abbrev = "debug_abbrev", str = "debug_str", line = "debug_line"
    case lineStr = "debug_line_str", strOffsets = "debug_str_offsets", addr = "debug_addr"
    case rnglists = "debug_rnglists", loclists = "debug_loclists", ranges = "debug_ranges", loc = "debug_loc"
    case types = "debug_types"

    @inline(__always) var index: Int {
        switch self {
        case .info: 0; case .abbrev: 1; case .str: 2; case .line: 3; case .lineStr: 4; case .strOffsets: 5
        case .addr: 6; case .rnglists: 7; case .loclists: 8; case .ranges: 9; case .loc: 10; case .types: 11
        }
    }

    /// Maps a section name from any object format to a kind: Mach-O `__debug_str_offs`
    /// (16-character limit), ELF `.debug_info`, or a bare name.
    static func from(sectionName raw: String) -> DWARFSectionKind? {
        var n = Substring(raw)
        if n.hasPrefix("__") { n = n.dropFirst(2) } else if n.hasPrefix(".") { n = n.dropFirst() }
        switch n {
        case "debug_str_offs", "debug_str_offsets": return .strOffsets
        default: return DWARFSectionKind(rawValue: String(n))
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
    let image: LoadedImage
    private var buffers: [UnsafeRawBufferPointer]
    private var present: [Bool]
    /// Relocated copies (ELF objects), owned here; `buffers` point into them.
    private var owned: [UnsafeMutableRawBufferPointer] = []

    init(image: LoadedImage) {
        self.image = image
        let empty = UnsafeRawBufferPointer(start: nil, count: 0)
        buffers = Array(repeating: empty, count: DWARFSectionKind.allCases.count)
        present = Array(repeating: false, count: DWARFSectionKind.allCases.count)
        let relocatable = image.format == .elf && image.objectLayout != nil
        for sec in image.sections {
            guard let kind = DWARFSectionKind.from(sectionName: sec.name),
                  case let idx = kind.index, !present[idx] else { continue }
            // ELF zero-fill / NOBITS-style sections and empty sections carry no data.
            guard sec.size > 0, sec.fileOffset > 0 || image.format == .raw else { continue }
            let start = image.sliceOffset + Int(sec.fileOffset)
            let count = Int(sec.size)
            guard start >= 0, start + count <= image.file.size else { continue }
            if relocatable, let bytes = ELFLoader.relocatedSection(named: sec.name, of: image), bytes.count == count {
                let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: count, alignment: 16)
                bytes.withUnsafeBytes { copy.copyMemory(from: $0) }
                owned.append(copy)
                buffers[idx] = UnsafeRawBufferPointer(copy)
            } else {
                buffers[idx] = UnsafeRawBufferPointer(start: image.file.base.advanced(by: start), count: count)
            }
            present[idx] = true
        }
    }

    deinit { owned.forEach { $0.deallocate() } }

    subscript(_ kind: DWARFSectionKind) -> UnsafeRawBufferPointer {
        buffers[kind.index]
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

/// Little-endian cursor over a section. All reads are bounds-checked.
struct DWCursor {
    let base: UnsafeRawPointer?
    let end: Int
    var pos: Int

    init(_ buf: UnsafeRawBufferPointer, offset: Int = 0) {
        base = buf.baseAddress
        end = buf.count
        pos = offset
    }

    /// A cursor limited to `[from, to)` of the same buffer.
    init(base: UnsafeRawPointer?, from: Int, to: Int) {
        self.base = base
        end = to
        pos = from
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
        let v = UInt16(littleEndian: base.loadUnaligned(fromByteOffset: pos, as: UInt16.self))
        pos += 2
        return v
    }
    @inline(__always) mutating func u24() throws(DWARFError) -> UInt32 {
        guard pos + 3 <= end, let base else { throw .truncated }
        let p = base.advanced(by: pos).assumingMemoryBound(to: UInt8.self)
        pos += 3
        return UInt32(p[0]) | UInt32(p[1]) << 8 | UInt32(p[2]) << 16
    }
    @inline(__always) mutating func u32() throws(DWARFError) -> UInt32 {
        guard pos + 4 <= end, let base else { throw .truncated }
        let v = UInt32(littleEndian: base.loadUnaligned(fromByteOffset: pos, as: UInt32.self))
        pos += 4
        return v
    }
    @inline(__always) mutating func u64() throws(DWARFError) -> UInt64 {
        guard pos + 8 <= end, let base else { throw .truncated }
        let v = UInt64(littleEndian: base.loadUnaligned(fromByteOffset: pos, as: UInt64.self))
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
