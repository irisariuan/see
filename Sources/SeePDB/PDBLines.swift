import SeeCore
import Foundation

/// Source lines of every module: C13 `DEBUG_S_LINES` (VC 7.0+) and C11 line blocks (VC 6 and
/// PDB 2.0), sorted by address.
public struct PDBLineTable: Sendable {
    public struct Row: Sendable, Hashable, Codable {
        public var address: UInt64
        public var rva: UInt32
        /// Bytes until the next row of the same sequence (or the end of the contribution).
        public var size: UInt32
        /// Index into `files`.
        public var file: Int
        public var line: Int
        public var column: Int?
        public var isStatement: Bool
        public var module: Int
    }

    public let files: [String]
    public let rows: [Row]

    public static let empty = PDBLineTable(files: [], rows: [])

    public init(files: [String], rows: [Row]) {
        self.files = files
        self.rows = rows.sorted { ($0.address, $0.line) < ($1.address, $1.line) }
    }

    /// The row covering `address`.
    public func lookup(_ address: UInt64) -> Row? {
        var lo = 0, hi = rows.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if rows[mid].address <= address { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0 else { return nil }
        let r = rows[lo - 1]
        return address < r.address &+ UInt64(max(r.size, 1)) ? r : nil
    }

    /// Statement addresses of `line` in files whose path ends with `file` (case-insensitive,
    /// either slash).
    public func addresses(file: String, line: Int) -> [UInt64] {
        let want = Self.normalized(file)
        let ids = Set(files.indices.filter { Self.normalized(files[$0]).hasSuffix(want) })
        return rows.filter { $0.line == line && ids.contains($0.file) && $0.isStatement }.map(\.address)
    }

    static func normalized(_ p: String) -> String { p.replacingOccurrences(of: "\\", with: "/").lowercased() }
}

/// The `/names` stream: the string table that C13 file checksums name files by.
struct PDBStringTable: Sendable {
    let bytes: [UInt8]

    init?(_ s: MSFStream?) {
        guard let s, s.u32(at: 0) == 0xeffe_effe, let size = s.u32(at: 8).map(Int.init), size <= s.size - 12,
              let b = s.withBytes(at: 12, count: size, { Array($0) }) else { return nil }
        bytes = b
    }

    func string(at off: UInt32) -> String? {
        let o = Int(off)
        guard o < bytes.count else { return nil }
        let end = bytes[o...].firstIndex(of: 0) ?? bytes.count
        return String(decoding: bytes[o..<end], as: UTF8.self)
    }

    /// The named-stream map of the PDB info stream (after the GUID): stream name → stream index,
    /// and the feature codes that follow it (`VC140`, `MINI` for /DEBUG:FASTLINK, `NOTM`).
    static func namedStreams(_ info: MSFStream, from start: Int) -> (streams: [String: Int], features: [UInt32]) {
        var out: [String: Int] = [:]
        guard let bufSize = info.u32(at: start).map(Int.init), bufSize < info.size else { return ([:], []) }
        let buf = start + 4
        var off = buf + bufSize
        guard let count = info.u32(at: off), info.u32(at: off + 4) != nil, let presentWords = info.u32(at: off + 8).map(Int.init),
              presentWords < 1 << 16 else { return ([:], []) }
        off += 12
        var present: [UInt32] = []
        for i in 0..<presentWords { present.append(info.u32(at: off + 4 * i) ?? 0) }
        off += 4 * presentWords
        guard let deletedWords = info.u32(at: off).map(Int.init), deletedWords < 1 << 16 else { return ([:], []) }
        off += 4 + 4 * deletedWords
        var found = 0
        for (w, word) in present.enumerated() {
            for bit in 0..<32 where word & (1 << UInt32(bit)) != 0 {
                _ = w
                guard let key = info.u32(at: off), let value = info.u32(at: off + 4) else { return (out, []) }
                if Int(key) < bufSize, let name = info.cString(at: buf + Int(key), limit: bufSize - Int(key)) { out[name] = Int(value) }
                off += 8
                found += 1
            }
        }
        _ = count
        var features: [UInt32] = []
        while off + 4 <= info.size, features.count < 64, let f = info.u32(at: off) { features.append(f); off += 4 }
        return (out, features)
    }
}

/// What a module's C13 debug subsections (or C11 line block) hold.
struct ModuleLineInfo {
    struct RawRow { var segment: UInt16; var offset: UInt32; var size: UInt32; var file: String; var line: Int; var column: Int?; var isStatement: Bool }
    var rows: [RawRow] = []
    /// `DEBUG_S_FILECHKSMS`: subsection offset → file name.
    var checksumFiles: [UInt32: String] = [:]
    /// `DEBUG_S_INLINEELINES`: inlinee id → file and first line.
    var inlinees: [UInt32: (file: String?, line: Int)] = [:]

    /// Lines `0xfeefee` and `0xf00f00` mark compiler-generated code with no source line.
    static func isHidden(_ line: Int) -> Bool { line == 0xfeefee || line == 0xf00f00 }

    /// Parses the C13 subsections at `start..<end` of a module stream.
    mutating func parseC13(_ s: MSFStream, from start: Int, to end: Int, names: PDBStringTable?) {
        // File checksums first: line blocks and inlinee lines refer to them.
        var subsections: [(kind: UInt32, off: Int, len: Int)] = []
        var off = start
        while off + 8 <= end, subsections.count < 100_000 {
            guard let kind = s.u32(at: off), let len = s.u32(at: off + 4).map(Int.init), off + 8 + len <= end else { break }
            if kind & 0x8000_0000 == 0 { subsections.append((kind, off + 8, len)) }
            off = (off + 8 + len + 3) & ~3
        }
        for sub in subsections where sub.kind == 0xf4 {
            var o = 0
            while o + 6 <= sub.len, let nameOff = s.u32(at: sub.off + o), let n = s.u8(at: sub.off + o + 4) {
                checksumFiles[UInt32(o)] = names?.string(at: nameOff) ?? "<file 0x\(String(nameOff, radix: 16))>"
                o = (o + 6 + Int(n) + 3) & ~3
            }
        }
        for sub in subsections {
            switch sub.kind {
            case 0xf2: parseLines(s, sub.off, sub.len)
            case 0xf6: parseInlineeLines(s, sub.off, sub.len)
            default: break
            }
        }
    }

    private mutating func parseLines(_ s: MSFStream, _ start: Int, _ len: Int) {
        guard len >= 12, let offCon = s.u32(at: start), let seg = s.u16(at: start + 4), let flags = s.u16(at: start + 6),
              let cbCon = s.u32(at: start + 8) else { return }
        let hasColumns = flags & 1 != 0
        var off = start + 12
        let end = start + len
        while off + 12 <= end {
            guard let fileID = s.u32(at: off), let n = s.u32(at: off + 4).map(Int.init), let cb = s.u32(at: off + 8).map(Int.init),
                  cb >= 12, off + cb <= end, n <= (cb - 12) / 8 else { return }
            let file = checksumFiles[fileID] ?? "<file 0x\(String(fileID, radix: 16))>"
            var block: [RawRow] = []
            for i in 0..<n {
                guard let o = s.u32(at: off + 12 + 8 * i), let lf = s.u32(at: off + 16 + 8 * i) else { break }
                let column = hasColumns ? s.u16(at: off + 12 + 8 * n + 4 * i).map(Int.init) : nil
                block.append(RawRow(segment: seg, offset: offCon &+ o, size: 0, file: file, line: Int(lf & 0xff_ffff),
                                    column: column == 0 ? nil : column, isStatement: lf & 0x8000_0000 != 0))
            }
            append(block, end: offCon &+ cbCon)
            off += cb
        }
    }

    /// Sets each row's size (up to the next row, or `end`), then keeps the rows with a real line.
    private mutating func append(_ block: [RawRow], end: UInt32) {
        let sorted = block.sorted { $0.offset < $1.offset }
        for (i, var r) in sorted.enumerated() {
            let next = i + 1 < sorted.count ? sorted[i + 1].offset : end
            r.size = next > r.offset ? next - r.offset : 0
            if !Self.isHidden(r.line) { rows.append(r) }
        }
    }

    private mutating func parseInlineeLines(_ s: MSFStream, _ start: Int, _ len: Int) {
        guard let sig = s.u32(at: start) else { return }
        var off = start + 4
        let end = start + len
        while off + 12 <= end {
            guard let id = s.u32(at: off), let fileID = s.u32(at: off + 4), let line = s.u32(at: off + 8) else { return }
            inlinees[id] = (checksumFiles[fileID], Int(line))
            off += 12
            if sig == 1 { off += 4 + 4 * Int(s.u32(at: off) ?? 0) }
        }
    }

    /// Parses a C11 line block (VC 6 and earlier) at `start..<end`: per source file, per
    /// segment, (offset, line) pairs.
    mutating func parseC11(_ s: MSFStream, from start: Int, to end: Int) {
        guard let cFile = s.u16(at: start).map(Int.init), cFile < 10_000 else { return }
        for f in 0..<cFile {
            guard let fileOff = s.u32(at: start + 4 + 4 * f).map(Int.init), start + fileOff + 4 <= end,
                  let cSeg = s.u16(at: start + fileOff).map(Int.init), cSeg < 10_000 else { continue }
            let fb = start + fileOff
            let nameAt = fb + 4 + 4 * cSeg + 8 * cSeg
            guard let nameLen = s.u8(at: nameAt),
                  let name = s.withBytes(at: nameAt + 1, count: Int(nameLen), { String(decoding: $0, as: UTF8.self) }) else { continue }
            for g in 0..<cSeg {
                guard let segOff = s.u32(at: fb + 4 + 4 * g).map(Int.init), let segEnd = s.u32(at: fb + 4 + 4 * cSeg + 8 * g + 4) else { continue }
                let sb = start + segOff
                guard sb + 4 <= end, let seg = s.u16(at: sb), let pairs = s.u16(at: sb + 2).map(Int.init), sb + 4 + 6 * pairs <= end else { continue }
                var block: [RawRow] = []
                for p in 0..<pairs {
                    guard let o = s.u32(at: sb + 4 + 4 * p), let line = s.u16(at: sb + 4 + 4 * pairs + 2 * p) else { break }
                    block.append(RawRow(segment: seg, offset: o, size: 0, file: name, line: Int(line), column: nil, isStatement: true))
                }
                append(block, end: segEnd &+ 1)
            }
        }
    }
}
