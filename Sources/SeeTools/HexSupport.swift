public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import Foundation

// Pure logic behind the GUI hex view: row mapping across segments, sections and unmapped
// gaps; byte patterns and search; data-inspector decoding; copy formats; byte classes.

// MARK: - Range set

/// Sorted, merged, non-overlapping address ranges with O(log n) membership.
public struct HexRangeSet: Sendable, Equatable {
    public private(set) var ranges: [Range<Address>]

    public init(_ input: [Range<Address>] = []) {
        let sorted = input.filter { !$0.isEmpty }.sorted { $0.lowerBound < $1.lowerBound }
        var out: [Range<Address>] = []
        out.reserveCapacity(sorted.count)
        for r in sorted {
            if let last = out.last, r.lowerBound <= last.upperBound {
                if r.upperBound > last.upperBound { out[out.count - 1] = last.lowerBound..<r.upperBound }
            } else {
                out.append(r)
            }
        }
        ranges = out
    }

    public var isEmpty: Bool { ranges.isEmpty }

    /// Index of the first range whose upper bound is above `a`.
    private func lowerIndex(_ a: Address) -> Int {
        var lo = 0, hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if ranges[mid].upperBound <= a { lo = mid + 1 } else { hi = mid }
        }
        return lo
    }

    public func contains(_ a: Address) -> Bool {
        let i = lowerIndex(a)
        return i < ranges.count && ranges[i].contains(a)
    }

    public func overlaps(_ r: Range<Address>) -> Bool {
        let i = lowerIndex(r.lowerBound)
        return i < ranges.count && ranges[i].lowerBound < r.upperBound
    }
}

// MARK: - Row layout

/// One row of the hex view.
public struct HexRowInfo: Sendable, Equatable {
    public enum Kind: Sendable, Equatable {
        /// Separator naming a segment (index into `HexLayout.segments`).
        case segment(Int)
        /// Separator naming a section (index into `HexLayout.sections`).
        case section(Int)
        /// Collapsed unmapped range between two segments.
        case gap(Range<Address>)
        /// 16 bytes (or fewer at run edges).
        case bytes
    }
    public var kind: Kind
    /// 16-byte aligned row base (bytes rows), or the start of the named range.
    public var address: Address
    /// Bytes shown on this row (empty for separators).
    public var visible: Range<Address>
}

/// Maps row indices to addresses for a whole image without materialising one entry per row:
/// the image is cut into blocks (separators and byte runs) and rows are found by binary search
/// over the blocks' first-row indices, so images of hundreds of MB cost O(segments + sections).
public struct HexLayout: Sendable {
    struct Block: Sendable {
        var firstRow: Int
        var rowCount: Int
        var kind: HexRowInfo.Kind
        /// Byte run (bytes blocks) or named range (separators).
        var range: Range<Address>
    }

    public let segments: [Segment]
    public let sections: [Section]
    private(set) var blocks: [Block] = []
    /// Indices into `blocks` of byte runs, in address order.
    private var byteBlocks: [Int] = []
    public private(set) var rowCount = 0

    public init(image: LoadedImage) {
        self.init(segments: image.segments, sections: image.sections)
    }

    /// `segments` may include unmapped ones (e.g. `__PAGEZERO`, empty segments); they are skipped.
    public init(segments: [Segment], sections: [Section]) {
        let segs = segments.filter { $0.vmsize > 0 && $0.name != "__PAGEZERO" }.sorted { $0.vmaddr < $1.vmaddr }
        self.segments = segs
        self.sections = sections.filter { $0.size > 0 }.sorted { $0.address < $1.address }
        var prevEnd: Address?
        for (si, seg) in segs.enumerated() {
            let segEnd = seg.vmaddr &+ seg.vmsize
            if let p = prevEnd, seg.vmaddr > p { add(.gap(p..<seg.vmaddr), p..<seg.vmaddr, rows: 1) }
            add(.segment(si), seg.range, rows: 1)
            var cursor = seg.vmaddr
            for (ki, sec) in self.sections.enumerated() where sec.address < segEnd && sec.range.upperBound > seg.vmaddr {
                let lo = max(sec.address, seg.vmaddr), hi = min(sec.range.upperBound, segEnd)
                guard hi > cursor else { continue }
                let start = max(lo, cursor)
                if start > cursor { addBytes(cursor..<start) }
                add(.section(ki), start..<hi, rows: 1)
                addBytes(start..<hi)
                cursor = hi
            }
            if cursor < segEnd { addBytes(cursor..<segEnd) }
            prevEnd = max(prevEnd ?? 0, segEnd)
        }
    }

    private mutating func add(_ kind: HexRowInfo.Kind, _ range: Range<Address>, rows: Int) {
        blocks.append(Block(firstRow: rowCount, rowCount: rows, kind: kind, range: range))
        rowCount += rows
    }

    private mutating func addBytes(_ r: Range<Address>) {
        guard !r.isEmpty else { return }
        let base = r.lowerBound & ~0xf
        let top = (r.upperBound &+ 0xf) & ~0xf
        let rows = Int((top &- base) / 16)
        byteBlocks.append(blocks.count)
        add(.bytes, r, rows: max(1, rows))
    }

    private func blockIndex(forRow i: Int) -> Int {
        var lo = 0, hi = blocks.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if blocks[mid].firstRow <= i { lo = mid + 1 } else { hi = mid }
        }
        return lo - 1
    }

    public func row(_ i: Int) -> HexRowInfo? {
        guard i >= 0, i < rowCount else { return nil }
        let b = blocks[blockIndex(forRow: i)]
        switch b.kind {
        case .bytes:
            let base = (b.range.lowerBound & ~0xf) &+ UInt64(i - b.firstRow) * 16
            let vis = max(base, b.range.lowerBound)..<min(base &+ 16, b.range.upperBound)
            return HexRowInfo(kind: .bytes, address: base, visible: vis)
        default:
            return HexRowInfo(kind: b.kind, address: b.range.lowerBound, visible: b.range.lowerBound..<b.range.lowerBound)
        }
    }

    /// Byte run containing `a`, as an index into `byteBlocks`.
    private func byteBlockPosition(containing a: Address) -> Int? {
        var lo = 0, hi = byteBlocks.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if blocks[byteBlocks[mid]].range.upperBound <= a { lo = mid + 1 } else { hi = mid }
        }
        guard lo < byteBlocks.count, blocks[byteBlocks[lo]].range.contains(a) else { return nil }
        return lo
    }

    /// Row showing byte `a`, or nil when `a` is unmapped.
    public func rowIndex(for a: Address) -> Int? {
        guard let pos = byteBlockPosition(containing: a) else { return nil }
        let b = blocks[byteBlocks[pos]]
        return b.firstRow + Int(((a & ~0xf) &- (b.range.lowerBound & ~0xf)) / 16)
    }

    public func isMapped(_ a: Address) -> Bool { byteBlockPosition(containing: a) != nil }

    /// `a` itself when mapped, else the nearest mapped byte after (or before) it.
    public func nearestMapped(_ a: Address, forward: Bool) -> Address? {
        if isMapped(a) { return a }
        var lo = 0, hi = byteBlocks.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if blocks[byteBlocks[mid]].range.upperBound <= a { lo = mid + 1 } else { hi = mid }
        }
        if forward { return lo < byteBlocks.count ? blocks[byteBlocks[lo]].range.lowerBound : nil }
        return lo > 0 ? blocks[byteBlocks[lo - 1]].range.upperBound - 1 : nil
    }

    public var firstAddress: Address? { byteBlocks.first.map { blocks[$0].range.lowerBound } }
    public var lastAddress: Address? { byteBlocks.last.map { blocks[$0].range.upperBound - 1 } }

    /// Nearest bytes row at or after (`step` > 0) / before (`step` < 0) row `i`.
    public func bytesRow(from i: Int, step: Int) -> Int? {
        var j = max(0, min(rowCount - 1, i))
        while j >= 0, j < rowCount {
            if row(j)?.kind == .bytes { return j }
            j += step >= 0 ? 1 : -1
        }
        return nil
    }

    /// Mapped address `count` bytes from `a` (count may be negative), skipping unmapped gaps.
    public func address(_ a: Address, offsetBy count: Int) -> Address? {
        guard var pos = byteBlockPosition(containing: a) else { return nil }
        var cur = a
        var remaining = count.magnitude
        if count >= 0 {
            while true {
                let r = blocks[byteBlocks[pos]].range
                let room = r.upperBound - 1 - cur
                if UInt64(remaining) <= room { return cur + UInt64(remaining) }
                remaining -= UInt(room + 1)
                pos += 1
                guard pos < byteBlocks.count else { return r.upperBound - 1 }
                cur = blocks[byteBlocks[pos]].range.lowerBound
            }
        } else {
            while true {
                let r = blocks[byteBlocks[pos]].range
                let room = cur - r.lowerBound
                if UInt64(remaining) <= room { return cur - UInt64(remaining) }
                remaining -= UInt(room + 1)
                guard pos > 0 else { return r.lowerBound }
                pos -= 1
                cur = blocks[byteBlocks[pos]].range.upperBound - 1
            }
        }
    }
}

// MARK: - Patterns and search

/// A byte pattern with per-byte wildcards.
public struct HexPattern: Sendable, Equatable {
    public enum Mode: String, Sendable, CaseIterable { case auto, hex, text }
    public var bytes: [UInt8]
    /// false = wildcard.
    public var mask: [Bool]

    public init(bytes: [UInt8], mask: [Bool]? = nil) {
        self.bytes = bytes
        self.mask = mask ?? Array(repeating: true, count: bytes.count)
    }

    public var count: Int { bytes.count }
    public var isEmpty: Bool { bytes.isEmpty }

    /// "48 8b ?? 05", "488B??05", "0x48,0x8b,?,05". `?`/`??` match any byte. Nil when not hex.
    public static func hex(_ text: String) -> HexPattern? {
        var tokens: [Substring] = []
        for raw in text.split(whereSeparator: { $0 == " " || $0 == "," || $0 == "\t" || $0 == "\n" }) {
            var t = raw
            if t.hasPrefix("0x") || t.hasPrefix("0X") { t = t.dropFirst(2) }
            if t == "?" || t == "??" { tokens.append("??"); continue }
            guard !t.isEmpty, t.count % 2 == 0 || t.count == 1 else { return nil }
            if t.count == 1 { tokens.append(t); continue }
            var i = t.startIndex
            while i < t.endIndex {
                let j = t.index(i, offsetBy: 2)
                tokens.append(t[i..<j])
                i = j
            }
        }
        guard !tokens.isEmpty else { return nil }
        var p = HexPattern(bytes: [], mask: [])
        for t in tokens {
            if t == "??" { p.bytes.append(0); p.mask.append(false) }
            else if let b = UInt8(t, radix: 16) { p.bytes.append(b); p.mask.append(true) }
            else { return nil }
        }
        return p.mask.contains(true) ? p : nil
    }

    public static func text(_ s: String, utf16: Bool = false) -> HexPattern {
        HexPattern(bytes: utf16 ? s.utf16.flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] } : Array(s.utf8))
    }

    /// `.auto` treats the query as hex when it parses as hex (and has no other letters), else text.
    public static func parse(_ query: String, mode: Mode) -> HexPattern? {
        switch mode {
        case .hex: return hex(query)
        case .text: return query.isEmpty ? nil : text(query)
        case .auto:
            if let h = hex(query) { return h }
            return query.isEmpty ? nil : text(query)
        }
    }
}

public enum HexSearch {
    /// Offsets of matches in `buf`, in order, up to `limit`. Skips with memchr on the first
    /// fixed byte of the pattern.
    public static func find(_ p: HexPattern, in buf: UnsafeRawBufferPointer, limit: Int = .max) -> [Int] {
        var out: [Int] = []
        guard !p.isEmpty, buf.count >= p.count, let base = buf.baseAddress else { return out }
        let last = buf.count - p.count
        let anchor = p.mask.firstIndex(of: true)
        var i = 0
        while i <= last {
            if let k = anchor {
                guard let hit = memchr(base + i + k, Int32(p.bytes[k]), last - i + 1) else { break }
                i = base.distance(to: UnsafeRawPointer(hit)) - k
            }
            var ok = true
            for j in 0..<p.count where p.mask[j] && buf[i + j] != p.bytes[j] { ok = false; break }
            if ok {
                out.append(i)
                if out.count >= limit { break }
            }
            i += 1
        }
        return out
    }

    /// Matches across the file-backed bytes of every mapped segment, in address order.
    public static func findAll(_ p: HexPattern, image: LoadedImage, limit: Int = 50_000) -> [Address] {
        var out: [Address] = []
        for seg in image.segments where seg.fileSize > 0 && seg.vmsize > 0 && seg.name != "__PAGEZERO" {
            let n = Int(min(seg.fileSize, seg.vmsize))
            guard let b = image.bytes(at: seg.vmaddr, count: n) else { continue }
            for off in find(p, in: b, limit: limit - out.count) { out.append(seg.vmaddr + UInt64(off)) }
            if out.count >= limit { break }
        }
        return out
    }

    /// Index of the first match after (`forward`) or before `cursor`, wrapping around.
    public static func next(in matches: [Address], from cursor: Address, forward: Bool) -> Int? {
        guard !matches.isEmpty else { return nil }
        var lo = 0, hi = matches.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if matches[mid] <= cursor { lo = mid + 1 } else { hi = mid }
        }
        // lo: first match > cursor.
        if forward { return lo < matches.count ? lo : 0 }
        var i = lo - 1
        if i >= 0, matches[i] == cursor { i -= 1 }
        return i >= 0 ? i : matches.count - 1
    }

    /// Whether `a` lies inside one of `matches` (sorted starts, each `length` bytes).
    public static func isInMatch(_ a: Address, matches: [Address], length: Int) -> Bool {
        guard length > 0 else { return false }
        var lo = 0, hi = matches.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if matches[mid] <= a { lo = mid + 1 } else { hi = mid }
        }
        return lo > 0 && a < matches[lo - 1] + UInt64(length)
    }
}

// MARK: - Data inspector

public enum HexDecode {
    public static func integer<T: FixedWidthInteger>(_ bytes: [UInt8], as _: T.Type, bigEndian: Bool) -> T? {
        let n = MemoryLayout<T>.size
        guard bytes.count >= n else { return nil }
        var v: T = 0
        for i in 0..<n {
            let b = T(truncatingIfNeeded: bytes[bigEndian ? i : n - 1 - i])
            v = (v << 8) | b
        }
        return v
    }

    public static func float32(_ bytes: [UInt8], bigEndian: Bool) -> Float? {
        integer(bytes, as: UInt32.self, bigEndian: bigEndian).map { Float(bitPattern: $0) }
    }

    public static func float64(_ bytes: [UInt8], bigEndian: Bool) -> Double? {
        integer(bytes, as: UInt64.self, bigEndian: bigEndian).map { Double(bitPattern: $0) }
    }

    /// Text up to the first NUL (lossy UTF-8, control characters escaped). Nil when the first
    /// byte is NUL or nothing is available.
    public static func cString(_ bytes: [UInt8], limit: Int = 128) -> String? {
        let end = bytes.firstIndex(of: 0) ?? bytes.count
        guard end > 0 else { return nil }
        let slice = bytes[..<min(end, limit)]
        let body: String
        if let valid = String(validating: slice, as: UTF8.self) { body = escape(valid) }
        else { body = slice.map { (0x20..<0x7f).contains($0) ? String(UnicodeScalar($0)) : String(format: "\\x%02x", $0) }.joined() }
        return body + (end > limit ? "…" : "")
    }

    /// Little- or big-endian UTF-16 up to the first NUL code unit.
    public static func utf16String(_ bytes: [UInt8], bigEndian: Bool = false, limit: Int = 128) -> String? {
        var units: [UInt16] = []
        var i = 0
        while i + 1 < bytes.count, units.count < limit {
            let u = bigEndian ? UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1]) : UInt16(bytes[i + 1]) << 8 | UInt16(bytes[i])
            if u == 0 { break }
            units.append(u)
            i += 2
        }
        guard !units.isEmpty else { return nil }
        // Only plausible text: mostly printable ASCII and no lone surrogates.
        let printable = units.filter { (0x20..<0x7f).contains($0) || $0 == 0x0a || $0 == 0x09 }.count
        guard printable * 2 >= units.count, let s = String(validating: units, as: UTF16.self) else { return nil }
        return escape(s)
    }

    static func escape(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars {
            switch u {
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case _ where u.value < 0x20 || u.value == 0x7f: out += String(format: "\\x%02x", u.value)
            default: out.unicodeScalars.append(u)
            }
        }
        return out
    }

    /// One integer width as shown in the inspector.
    public struct IntegerRow: Sendable, Equatable {
        public var bits: Int
        public var signed: Bool
        public var little: String?
        public var big: String?
        public var title: String { (signed ? "int" : "uint") + "\(bits)" }
    }

    public static func integerRows(_ bytes: [UInt8]) -> [IntegerRow] {
        func row<T: FixedWidthInteger>(_ t: T.Type) -> IntegerRow {
            IntegerRow(bits: T.bitWidth, signed: T.isSigned,
                       little: integer(bytes, as: t, bigEndian: false).map { "\($0)" },
                       big: integer(bytes, as: t, bigEndian: true).map { "\($0)" })
        }
        return [row(Int8.self), row(UInt8.self), row(Int16.self), row(UInt16.self),
                row(Int32.self), row(UInt32.self), row(Int64.self), row(UInt64.self)]
    }

    /// Short float formatting that keeps full precision (`description`), "—" for missing.
    public static func format(_ f: Float?) -> String { f.map { "\($0)" } ?? "—" }
    public static func format(_ d: Double?) -> String { d.map { "\($0)" } ?? "—" }
}

// MARK: - Copy formats

public enum HexCopyFormat: String, Sendable, CaseIterable {
    case hex, ascii, cArray

    public var title: String {
        switch self {
        case .hex: "Hex"
        case .ascii: "ASCII"
        case .cArray: "C Array"
        }
    }

    public func format(_ bytes: [UInt8], name: String = "bytes") -> String {
        switch self {
        case .hex:
            return bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
        case .ascii:
            return String(bytes.map { (0x20..<0x7f).contains($0) ? Character(UnicodeScalar($0)) : "." })
        case .cArray:
            var lines: [String] = []
            var i = 0
            while i < bytes.count {
                let chunk = bytes[i..<min(i + 12, bytes.count)].map { String(format: "0x%02x", $0) }.joined(separator: ", ")
                lines.append("    " + chunk + (i + 12 < bytes.count ? "," : ""))
                i += 12
            }
            return "unsigned char \(name)[\(bytes.count)] = {\n" + lines.joined(separator: "\n") + (lines.isEmpty ? "" : "\n") + "};"
        }
    }
}

// MARK: - Byte classes

/// What the analysis knows about each byte, for tinting.
public struct HexClassIndex: Sendable {
    public var code = HexRangeSet()
    public var strings = HexRangeSet()
    public var pointers = HexRangeSet()

    public init(code: HexRangeSet = HexRangeSet(), strings: HexRangeSet = HexRangeSet(), pointers: HexRangeSet = HexRangeSet()) {
        self.code = code
        self.strings = strings
        self.pointers = pointers
    }

    /// Function bodies, known strings (with terminator), and loader fixups / pointer sections.
    public static func build(program p: Program) -> HexClassIndex {
        let img = p.image
        let ps = UInt64(img.architecture.pointerSize)
        var code: [Range<Address>] = []
        for f in p.functions() { for b in f.blocks where b.size > 0 { code.append(b.start..<b.end) } }
        var strs: [Range<Address>] = []
        for s in p.strings() {
            switch s.encoding {
            case .utf8: strs.append(s.address..<(s.address + UInt64(max(1, s.length)) + 1))
            case .utf16: strs.append(s.address..<(s.address + UInt64(max(2, s.length)) + 2))
            case .cfstring: strs.append(s.address..<(s.address + ps * 4))
            }
        }
        var ptrs: [Range<Address>] = img.fixups.keys.map { $0..<($0 + ps) }
        let pointerKinds: Set<Section.Kind> = [.nonLazyPointers, .lazyPointers, .objcClassList, .objcSelRefs, .objcClassRefs, .objcCategoryList]
        for s in img.sections where pointerKinds.contains(s.kind) { ptrs.append(s.range) }
        return HexClassIndex(code: HexRangeSet(code), strings: HexRangeSet(strs), pointers: HexRangeSet(ptrs))
    }
}

extension LoadedImage {
    /// File-backed bytes in `addr..<addr+count`, stopping at the end of the segment's file data
    /// (zero-fill and unmapped memory are not returned).
    public func availableBytes(at addr: Address, count: Int) -> [UInt8] {
        guard count > 0, let seg = segment(containing: addr) else { return [] }
        let fileEnd = seg.vmaddr + min(seg.fileSize, seg.vmsize)
        guard addr < fileEnd else { return [] }
        let n = Int(min(UInt64(count), fileEnd - addr))
        return bytes(at: addr, count: n).map(Array.init) ?? []
    }
}
