import SeeCore
import Foundation

/// A GSI name hash (the global symbol stream, or the hash part of the publics stream): 4096
/// buckets of symbol record offsets, keyed by `hashStringV1(name) % 4096`.
public struct PDBSymbolHash: Sendable {
    /// Symbol record stream offsets, grouped by bucket.
    let records: [UInt32]
    /// `starts[b]..<starts[b + 1]` are bucket `b`'s entries in `records`.
    let starts: [Int]

    static let buckets = 4096

    public var count: Int { records.count }

    /// Parses the VC 7.0+ layout (`verSignature` −1, `verHdr` 0xeffe0000 + 19990810): hash records,
    /// a bucket bitmap, and one offset (in 12-byte in-memory units) per non-empty bucket.
    static func parse(_ s: MSFStream, at start: Int, size: Int) -> PDBSymbolHash? {
        guard size >= 16, s.u32(at: start) == 0xffff_ffff, s.u32(at: start + 4) == 0xeffe_0000 &+ 19_990_810,
              let cbHr = s.u32(at: start + 8).map(Int.init), let cbBuckets = s.u32(at: start + 12).map(Int.init),
              16 + cbHr + cbBuckets <= size else { return nil }
        let n = cbHr / 8
        var records: [UInt32] = []
        records.reserveCapacity(n)
        for i in 0..<n {
            guard let off = s.u32(at: start + 16 + 8 * i), off > 0 else { return nil }
            records.append(off - 1)
        }
        let bitmapWords = (buckets + 1 + 31) / 32
        let bm = start + 16 + cbHr
        guard cbBuckets >= bitmapWords * 4 else { return nil }
        var starts = [Int?](repeating: nil, count: buckets + 1)
        var next = bm + bitmapWords * 4
        for b in 0..<buckets {
            guard let word = s.u32(at: bm + 4 * (b / 32)) else { return nil }
            guard word & (1 << UInt32(b % 32)) != 0 else { continue }
            guard next + 4 <= bm + cbBuckets, let off = s.u32(at: next) else { return nil }
            starts[b] = min(Int(off) / 12, n)
            next += 4
        }
        starts[buckets] = n
        for b in stride(from: buckets - 1, through: 0, by: -1) where starts[b] == nil { starts[b] = starts[b + 1] }
        var fixed = starts.map { $0 ?? n }
        for b in 1...buckets where fixed[b] < fixed[b - 1] { fixed[b] = fixed[b - 1] }
        return PDBSymbolHash(records: records, starts: fixed)
    }

    /// Record offsets in the bucket of `name`.
    func candidates(_ name: String) -> ArraySlice<UInt32> {
        let b = Int(Self.hashV1(name) % UInt32(Self.buckets))
        return records[starts[b]..<starts[b + 1]]
    }

    /// CodeView `hashStringV1` (`LHashPbCb`): XOR of the little-endian 32-bit words, then of a
    /// trailing 16-bit and 8-bit piece, folded case-insensitively.
    public static func hashV1(_ s: String) -> UInt32 {
        let b = Array(s.utf8)
        var h: UInt32 = 0
        var i = 0
        while i + 4 <= b.count {
            h ^= UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
            i += 4
        }
        if i + 2 <= b.count { h ^= UInt32(b[i]) | UInt32(b[i + 1]) << 8; i += 2 }
        if i < b.count { h ^= UInt32(b[i]) }
        h |= 0x2020_2020
        h ^= h >> 11
        return h ^ (h >> 16)
    }
}

/// A symbol found through a hash table or the publics address map.
public enum PDBSymbolRef: Sendable, Hashable {
    case `public`(PDBPublic)
    case global(PDBGlobal)
    case constant(PDBConstant)
    case userType(PDBUserType)
    /// `S_PROCREF` / `S_LPROCREF`: a procedure, resolved to its module record.
    case function(PDBFunction)

    public var name: String {
        switch self {
        case .public(let p): p.name
        case .global(let g): g.name
        case .constant(let c): c.name
        case .userType(let u): u.name
        case .function(let f): f.name
        }
    }
}

extension PDBDebugInfo {
    /// Symbols named exactly `name`, found through the global symbol hash and the publics hash
    /// (no scan of the parsed arrays). Empty when the PDB has no VC 7.0+ hash tables.
    public func symbols(named name: String) -> [PDBSymbolRef] {
        guard let idx = symbolRecordStream, let s = msf.stream(idx) else { return [] }
        var out: [PDBSymbolRef] = []
        for hash in [globalHash, publicHash].compactMap({ $0 }) {
            for off in hash.candidates(name) {
                if let sym = symbol(atRecord: Int(off), in: s), sym.name == name, !out.contains(sym) { out.append(sym) }
            }
        }
        return out
    }

    /// The public symbol at `address`, by binary search of the publics stream's address map.
    public func publicSymbol(at address: UInt64) -> PDBPublic? {
        guard let idx = symbolRecordStream, let s = msf.stream(idx), !publicAddressMap.isEmpty else { return nil }
        var lo = 0, hi = publicAddressMap.count
        while lo < hi {
            let mid = (lo + hi) / 2
            guard case .public(let p)? = symbol(atRecord: Int(publicAddressMap[mid]), in: s) else { return nil }
            if p.address < address { lo = mid + 1 } else { hi = mid }
        }
        guard lo < publicAddressMap.count, case .public(let p)? = symbol(atRecord: Int(publicAddressMap[lo]), in: s), p.address == address else { return nil }
        return p
    }

    /// Decodes the global symbol record at stream offset `off`.
    func symbol(atRecord off: Int, in s: MSFStream) -> PDBSymbolRef? {
        guard let len = s.u16(at: off).map(Int.init), len >= 2, let kind = s.u16(at: off + 2) else { return nil }
        func rva(_ seg: UInt16, _ o: UInt32) -> UInt32? {
            guard seg >= 1, Int(seg) <= sectionRVAs.count else { return nil }
            return sectionRVAs[Int(seg) - 1] &+ o
        }
        return s.withBytes(at: off + 4, count: len - 2) { b -> PDBSymbolRef? in
            var r = RecordReader(b)
            switch kind {
            case S.pub32:
                let flags = r.u32(), o = r.u32(), seg = r.u16()
                let name = r.cString()
                guard let v = rva(seg, o) else { return nil }
                return .public(PDBPublic(name: name, address: imageBase &+ UInt64(v), rva: v, isCode: flags & 1 != 0,
                                         isFunction: flags & 2 != 0, isManaged: flags & 4 != 0, segment: seg, offset: o))
            case S.gdata32, S.ldata32, S.gtls32, S.ltls32:
                let type = r.u32(), o = r.u32(), seg = r.u16()
                let name = r.cString()
                guard let v = rva(seg, o) else { return nil }
                return .global(PDBGlobal(name: name, address: imageBase &+ UInt64(v), rva: v, typeIndex: type,
                                         isGlobal: kind == S.gdata32 || kind == S.gtls32, module: nil, segment: seg, offset: o,
                                         isThreadLocal: kind == S.gtls32 || kind == S.ltls32))
            case S.constant, S.udt:
                switch PDBModuleReader.constantOrUDT(kind, &r, module: nil) {
                case .constant(let c): return .constant(c)
                case .udt(let u): return .userType(u)
                case nil: return nil
                }
            case S.procref, S.lprocref:
                _ = r.u32() // checksum
                _ = r.u32() // offset in the module stream
                let module = Int(r.u16()) - 1
                let name = r.cString()
                return functions.first { $0.module == module && $0.name == name }.map { .function($0) }
            default:
                return nil
            }
        } ?? nil
    }
}
