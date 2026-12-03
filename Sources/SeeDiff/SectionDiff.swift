public import SeeCore
public import SeeAnalysis
import SeeLoaders
import Foundation

/// One changed range inside a diffed section.
public struct SectionChange: Sendable, Codable, Hashable {
    public var kind: DiffOpKind
    public var addressA: Address?
    public var sizeA: Int
    public var addressB: Address?
    public var sizeB: Int
}

/// Byte-level diff of one section present in both binaries: a data section, or the code of an
/// executable section that no function owns (padding, unreferenced code, inline data).
public struct SectionDiff: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case data, unownedCode = "unowned_code" }
    public var name: String
    public var kind: Kind
    public var addressA: Address
    public var sizeA: Int
    public var addressB: Address
    public var sizeB: Int
    /// 2·equal bytes / (sizeA + sizeB); 1 when identical.
    public var similarity: Double
    public var identical: Bool
    public var changes: [SectionChange]
}

/// Diffs data sections and unowned code. Bytes are split into content-defined chunks (a
/// rolling hash picks the boundaries, so an insertion only disturbs the chunks around it) and
/// the chunk sequences are diffed by LCS. Pointer-sized words that hold a mapped address of
/// their own image are masked first, so relocated pointers do not count as changes.
public enum SectionDiffer {
    /// Sections only in one binary are left out (the function diff reports their code).
    public static func diff(_ a: Program, _ b: Program, maxChanges: Int = 256) -> [SectionDiff] {
        let sa = sections(a), sb = sections(b)
        let byName = Dictionary(sb.map { ($0.key, $0) }, uniquingKeysWith: { x, _ in x })
        var out: [SectionDiff] = []
        for x in sa {
            guard let y = byName[x.key], x.kind == y.kind else { continue }
            if x.bytes.isEmpty && y.bytes.isEmpty { continue }
            out.append(compare(x, y, a.image, b.image, maxChanges: maxChanges))
        }
        return out
    }

    struct Content {
        var key: String
        var kind: SectionDiff.Kind
        var start: Address
        var bytes: [UInt8]
        /// (offset into `bytes`, address) for each contiguous run (unowned code has gaps).
        var runs: [(Int, Address)]

        func address(_ offset: Int) -> Address {
            var lo = 0, hi = runs.count
            while lo < hi { let m = (lo + hi) / 2; if runs[m].0 <= offset { lo = m + 1 } else { hi = m } }
            let r = runs[max(0, lo - 1)]
            return r.1 + UInt64(offset - r.0)
        }
    }

    static func sections(_ p: Program) -> [Content] {
        let image = p.image
        var owned: [Range<Address>] = []
        for f in p.functions() { for blk in f.blocks where blk.end > blk.start { owned.append(blk.start..<blk.end) } }
        owned.sort { $0.lowerBound < $1.lowerBound }
        var out: [Content] = []
        for s in image.sections where s.size > 0 && s.kind != .zeroFill && s.size <= 256 << 20 {
            let exec = s.kind == .code || image.isExecutable(s.address)
            guard let raw = image.bytes(at: s.address, count: Int(s.size)) else { continue }
            if !exec {
                out.append(Content(key: s.fullName, kind: .data, start: s.address, bytes: Array(raw), runs: [(0, s.address)]))
                continue
            }
            // Gaps between owned blocks.
            var bytes: [UInt8] = [], runs: [(Int, Address)] = []
            var cursor = s.address
            var i: Int = {
                var lo = 0, hi = owned.count
                while lo < hi { let m = (lo + hi) / 2; if owned[m].upperBound <= s.address { lo = m + 1 } else { hi = m } }
                return lo
            }()
            func take(_ lo: Address, _ hi: Address) {
                guard hi > lo else { return }
                runs.append((bytes.count, lo))
                bytes.append(contentsOf: raw[Int(lo - s.address)..<Int(hi - s.address)])
            }
            while cursor < s.range.upperBound {
                guard i < owned.count, owned[i].lowerBound < s.range.upperBound else { take(cursor, s.range.upperBound); break }
                take(cursor, max(cursor, owned[i].lowerBound))
                cursor = max(cursor, owned[i].upperBound)
                i += 1
            }
            if bytes.allSatisfy({ $0 == 0 || $0 == 0xCC || $0 == 0x90 }) { bytes = [] }   // padding only
            out.append(Content(key: s.fullName, kind: .unownedCode, start: s.address, bytes: bytes, runs: runs))
        }
        return out
    }

    /// Bytes with pointer-sized mapped addresses zeroed (aligned words only).
    static func masked(_ c: Content, _ image: LoadedImage) -> [UInt8] {
        var m = c.bytes
        let w = image.architecture.pointerSize
        guard c.kind == .data, w == 4 || w == 8, m.count >= w else { return m }
        let misalign = Int(c.start % UInt64(w))
        var k = misalign == 0 ? 0 : w - misalign
        while k + w <= m.count {
            var v: UInt64 = 0
            for j in 0..<w { v |= UInt64(m[k + j]) << (8 * j) }
            if v >= 0x1000, image.isMapped(v) { for j in 0..<w { m[k + j] = 0 } }
            k += w
        }
        return m
    }

    struct Chunk: Hashable { var hash: UInt64; var length: Int }

    /// Content-defined chunks (gear rolling hash). `bits` sets the average size (2^bits bytes).
    static func chunks(_ bytes: [UInt8], bits: Int) -> [(offset: Int, chunk: Chunk)] {
        let mask = (UInt64(1) << UInt64(bits)) - 1
        let minLen = 1 << max(2, bits - 2), maxLen = 1 << (bits + 2)
        var out: [(Int, Chunk)] = []
        var start = 0, g: UInt64 = 0, h: UInt64 = 0xC4C4
        for i in bytes.indices {
            g = (g << 1) &+ gear[Int(bytes[i])]
            h = combine(h, UInt64(bytes[i]))
            let len = i - start + 1
            if (len >= minLen && g & mask == 0) || len >= maxLen || i == bytes.count - 1 {
                out.append((start, Chunk(hash: h, length: len)))
                start = i + 1; h = 0xC4C4
            }
        }
        return out
    }

    static let gear: [UInt64] = (0..<256).map { mix64(UInt64($0) &* 0x9E37_79B9 &+ 0x6C) }

    static func compare(_ x: Content, _ y: Content, _ ia: LoadedImage, _ ib: LoadedImage, maxChanges: Int) -> SectionDiff {
        let ma = masked(x, ia), mb = masked(y, ib)
        var result = SectionDiff(name: x.key, kind: x.kind, addressA: x.start, sizeA: x.bytes.count, addressB: y.start,
                                 sizeB: y.bytes.count, similarity: 1, identical: ma == mb, changes: [])
        if result.identical { return result }
        // Coarser chunks for big sections keep the LCS within bounds.
        var bits = 6
        var ca = chunks(ma, bits: bits), cb = chunks(mb, bits: bits)
        while ca.count * cb.count > 4_000_000, bits < 16 {
            bits += 2
            ca = chunks(ma, bits: bits); cb = chunks(mb, bits: bits)
        }
        let script = SequenceDiff.diff(ca.map(\.chunk), cb.map(\.chunk))
        var equalBytes = 0
        var dA: [Int] = [], dB: [Int] = []
        func flush() {
            guard !dA.isEmpty || !dB.isEmpty else { return }
            let lenA = dA.reduce(0) { $0 + ca[$1].chunk.length }, lenB = dB.reduce(0) { $0 + cb[$1].chunk.length }
            let kind: DiffOpKind = dA.isEmpty ? .insert : dB.isEmpty ? .delete : .change
            if result.changes.count < maxChanges {
                result.changes.append(SectionChange(kind: kind, addressA: dA.first.map { x.address(ca[$0].offset) }, sizeA: lenA,
                                                    addressB: dB.first.map { y.address(cb[$0].offset) }, sizeB: lenB))
            }
            dA.removeAll(); dB.removeAll()
        }
        for op in script {
            switch op {
            case .equal(let p, _): flush(); equalBytes += ca[p].chunk.length
            case .delete(let p): dA.append(p)
            case .insert(let q): dB.append(q)
            }
        }
        flush()
        let total = x.bytes.count + y.bytes.count
        result.similarity = total == 0 ? 1 : 2 * Double(equalBytes) / Double(total)
        return result
    }
}
