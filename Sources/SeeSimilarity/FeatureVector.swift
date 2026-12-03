public import Foundation

/// Module constants.
public enum SeeSimilarityModule {
    /// Corpus schema version (`meta.format`).
    public static let formatVersion = 1
    /// Feature extractor version. Vectors from another extractor version are not comparable; the
    /// corpus records it per binary and queries skip mismatches.
    public static let featureVersion = 1
    public static let fileExtension = "seecorpus"
}

// MARK: - Hashing primitives (deterministic across runs and machines; never `Hasher`)

@inline(__always) func mix64(_ x: UInt64) -> UInt64 {
    var z = x &+ 0x9E37_79B9_7F4A_7C15
    z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
    z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
    return z ^ (z >> 31)
}

@inline(__always) func combine(_ h: UInt64, _ v: UInt64) -> UInt64 { mix64(h ^ (v &* 0x100_0000_01B3)) }

func fnv1a(_ s: String) -> UInt64 {
    var h: UInt64 = 0xCBF2_9CE4_8422_2325
    for b in s.utf8 { h = (h ^ UInt64(b)) &* 0x100_0000_01B3 }
    return h
}

/// Feature categories. The category is folded into the feature id, and each has its own weight.
public enum FeatureCategory: UInt8, Sendable, CaseIterable, Codable {
    /// Register-independent data-flow triples over p-code (op, how each input was defined).
    case dataflow = 1
    /// p-code opcode trigrams within a basic block (flag and register-copy ops removed).
    case opcodes = 2
    /// CFG shape: per-block degree/size graphlets, loop count, block and edge counts.
    case cfg = 3
    /// Names of imported functions called.
    case imports = 4
    /// Referenced string literals.
    case strings = 5
    /// Distinctive constants (not addresses, not tiny).
    case constants = 6
    /// Coarse size and call count buckets.
    case size = 7
    /// Optional decompiler high-IL features (data-flow triples over Ghidra's high p-code after
    /// simplification). Kept out of LSH buckets and the base cosine; when both sides have them
    /// they are blended into the similarity.
    case highLevel = 8

    /// Categories that mean the same thing in every instruction set (cross-architecture scores).
    public static let architectureNeutral: [FeatureCategory] = [.cfg, .imports, .strings, .constants, .size, .highLevel]

    public var weight: Float {
        switch self {
        case .highLevel: 1.0
        case .dataflow: 1.0
        case .opcodes: 0.4
        case .cfg: 0.8
        case .imports: 2.5
        case .strings: 3.0
        case .constants: 1.8
        case .size: 1.2
        }
    }

    /// Feature id: category in the top byte, 24 hash bits below.
    @inline(__always) func id(_ h: UInt64) -> UInt32 {
        UInt32(rawValue) << 24 | UInt32(truncatingIfNeeded: mix64(h ^ UInt64(rawValue) << 56)) & 0x00FF_FFFF
    }
}

/// An L2-normalised sparse feature vector: ids sorted ascending, one weight each.
public struct SparseVector: Sendable, Hashable {
    public var ids: [UInt32]
    public var weights: [Float]

    public init(ids: [UInt32] = [], weights: [Float] = []) {
        self.ids = ids
        self.weights = weights
    }

    public var isEmpty: Bool { ids.isEmpty }
    public var count: Int { ids.count }

    /// Build from feature counts: weight = category weight × (1 + ln count), then normalised.
    /// Keeps at most `limit` features (the heaviest) so very large functions stay bounded.
    public init(counts: [UInt32: Int], limit: Int = 512) {
        var pairs = counts.map { (id, n) -> (UInt32, Float) in
            let cat = FeatureCategory(rawValue: UInt8(id >> 24)) ?? .dataflow
            return (id, cat.weight * (1 + log(Float(n))))
        }
        if pairs.count > limit {
            pairs.sort { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0 < $1.0 }
            pairs.removeLast(pairs.count - limit)
        }
        pairs.sort { $0.0 < $1.0 }
        let norm = sqrt(pairs.reduce(Float(0)) { $0 + $1.1 * $1.1 })
        ids = pairs.map(\.0)
        weights = norm > 0 ? pairs.map { $0.1 / norm } : pairs.map(\.1)
    }

    /// Cosine similarity of two normalised vectors (0…1 for non-negative weights).
    public func cosine(_ o: SparseVector) -> Double {
        var i = 0, j = 0
        var dot: Float = 0
        while i < ids.count, j < o.ids.count {
            let a = ids[i], b = o.ids[j]
            if a == b { dot += weights[i] * o.weights[j]; i += 1; j += 1 } else if a < b { i += 1 } else { j += 1 }
        }
        return Double(min(1, max(0, dot)))
    }

    /// Whether any feature of `category` is present.
    public func has(_ category: FeatureCategory) -> Bool {
        let lo = UInt32(category.rawValue) << 24
        return ids.contains { $0 >= lo && $0 <= lo | 0x00FF_FFFF }
    }

    /// Cosine over every category except `excluded` (renormalised).
    public func cosine(_ o: SparseVector, excluding excluded: FeatureCategory) -> Double {
        let lo = UInt32(excluded.rawValue) << 24, hi = lo | 0x00FF_FFFF
        var i = 0, j = 0
        var dot: Float = 0, na: Float = 0, nb: Float = 0
        for k in 0..<ids.count where ids[k] < lo || ids[k] > hi { na += weights[k] * weights[k] }
        for k in 0..<o.ids.count where o.ids[k] < lo || o.ids[k] > hi { nb += o.weights[k] * o.weights[k] }
        guard na > 0, nb > 0 else { return 0 }
        while i < ids.count, j < o.ids.count {
            let a = ids[i], b = o.ids[j]
            if a == b { if a < lo || a > hi { dot += weights[i] * o.weights[j] }; i += 1; j += 1 } else if a < b { i += 1 } else { j += 1 }
        }
        return Double(min(1, max(0, dot / (na.squareRoot() * nb.squareRoot()))))
    }

    /// Cosine over one category only (renormalised); nil when neither side has the category.
    public func cosine(_ o: SparseVector, category: FeatureCategory) -> Double? {
        let lo = UInt32(category.rawValue) << 24, hi = lo | 0x00FF_FFFF
        var i = ids.firstIndex { $0 >= lo } ?? ids.count
        var j = o.ids.firstIndex { $0 >= lo } ?? o.ids.count
        var dot: Float = 0, na: Float = 0, nb: Float = 0
        var ii = i; while ii < ids.count, ids[ii] <= hi { na += weights[ii] * weights[ii]; ii += 1 }
        var jj = j; while jj < o.ids.count, o.ids[jj] <= hi { nb += o.weights[jj] * o.weights[jj]; jj += 1 }
        guard na > 0 || nb > 0 else { return nil }
        guard na > 0, nb > 0 else { return 0 }
        while i < ii, j < jj {
            if ids[i] == o.ids[j] { dot += weights[i] * o.weights[j]; i += 1; j += 1 } else if ids[i] < o.ids[j] { i += 1 } else { j += 1 }
        }
        return Double(min(1, dot / (na.squareRoot() * nb.squareRoot())))
    }

    // MARK: Serialisation (little-endian id/weight pairs)

    public var blob: Data {
        var d = Data(capacity: ids.count * 8)
        for k in 0..<ids.count {
            var id = ids[k].littleEndian, w = weights[k].bitPattern.littleEndian
            withUnsafeBytes(of: &id) { d.append(contentsOf: $0) }
            withUnsafeBytes(of: &w) { d.append(contentsOf: $0) }
        }
        return d
    }

    public init(blob: UnsafeRawBufferPointer) {
        let n = blob.count / 8
        var ids = [UInt32](), ws = [Float]()
        ids.reserveCapacity(n); ws.reserveCapacity(n)
        for k in 0..<n {
            ids.append(UInt32(littleEndian: blob.loadUnaligned(fromByteOffset: k * 8, as: UInt32.self)))
            ws.append(Float(bitPattern: UInt32(littleEndian: blob.loadUnaligned(fromByteOffset: k * 8 + 4, as: UInt32.self))))
        }
        self.ids = ids
        self.weights = ws
    }
}

/// Which hashing scheme each feature category used in each extractor version. Feature ids are
/// one-way hashes, so a vector cannot be recomputed for another version, but the categories
/// whose scheme did not change between two versions stay comparable. When a version changes how
/// one category is hashed, give that category a new scheme number in the new version's row.
public enum FeatureSchemes {
    /// Set only at startup (tests add rows); read during queries.
    nonisolated(unsafe) public static var table: [Int: [FeatureCategory: Int]] = [
        1: Dictionary(uniqueKeysWithValues: FeatureCategory.allCases.map { ($0, 1) }),
    ]

    /// Categories hashed the same way by both versions (empty when either version is unknown).
    public static func shared(_ a: Int, _ b: Int) -> Set<FeatureCategory> {
        guard let ta = table[a], let tb = table[b] else { return [] }
        return Set(FeatureCategory.allCases.filter { ta[$0] != nil && ta[$0] == tb[$0] })
    }
}

extension SparseVector {
    /// Only the features of `categories`, renormalised.
    public func restricted(to categories: Set<FeatureCategory>) -> SparseVector {
        var ids: [UInt32] = [], ws: [Float] = []
        for k in 0..<self.ids.count {
            guard let c = FeatureCategory(rawValue: UInt8(self.ids[k] >> 24)), categories.contains(c) else { continue }
            ids.append(self.ids[k]); ws.append(weights[k])
        }
        let norm = ws.reduce(Float(0)) { $0 + $1 * $1 }.squareRoot()
        return SparseVector(ids: ids, weights: norm > 0 ? ws.map { $0 / norm } : ws)
    }

    /// Share of the vector's squared weight that lies in `categories` (0…1).
    public func coverage(of categories: Set<FeatureCategory>) -> Double {
        var inside: Float = 0, total: Float = 0
        for k in 0..<ids.count {
            let w2 = weights[k] * weights[k]
            total += w2
            if let c = FeatureCategory(rawValue: UInt8(ids[k] >> 24)), categories.contains(c) { inside += w2 }
        }
        return total > 0 ? Double(inside / total) : 0
    }
}

/// Locality-sensitive hashing for cosine similarity (random hyperplanes, "SimHash"). Each of
/// `bands` tables keys a function by `bitsPerBand` sign bits. Two vectors at cosine c collide in
/// one band with probability (1 − acos(c)/π)^bitsPerBand; a candidate needs one band in common.
/// The hyperplanes are implicit: feature f contributes ±w to bit b by a hash of (f, b), so
/// nothing is stored and every build agrees.
public struct LSHParameters: Sendable, Hashable, Codable {
    public var bands: Int
    public var bitsPerBand: Int

    public init(bands: Int = 20, bitsPerBand: Int = 10) {
        precondition(bands >= 1 && bands <= 64 && bitsPerBand >= 1 && bitsPerBand <= 24)
        self.bands = bands
        self.bitsPerBand = bitsPerBand
    }

    public static let `default` = LSHParameters()

    /// Probability that two vectors at cosine `c` share at least one bucket.
    public func collisionProbability(cosine c: Double) -> Double {
        let p = 1 - acos(max(-1, min(1, c))) / .pi
        return 1 - pow(1 - pow(p, Double(bitsPerBand)), Double(bands))
    }

    /// Bucket keys, one per band. The band number is in the top bits so all bands share one
    /// table and one index.
    public func buckets(_ v: SparseVector) -> [Int64] {
        var sums = [Float](repeating: 0, count: bands * bitsPerBand)
        for k in 0..<v.ids.count where v.ids[k] >> 24 != UInt32(FeatureCategory.highLevel.rawValue) {
            let w = v.weights[k]
            let base = UInt64(v.ids[k]) &* 0x9E37_79B9_7F4A_7C15
            var bit = 0
            var band = 0
            while band < bands {
                // One mix gives 64 random signs; enough for up to 24 bits of two bands at a time.
                let r = mix64(base ^ UInt64(band) &* 0xD6E8_FEB8_6659_FD93)
                for j in 0..<bitsPerBand { sums[bit + j] += (r >> UInt64(j)) & 1 == 0 ? w : -w }
                bit += bitsPerBand
                band += 1
            }
        }
        var out = [Int64]()
        out.reserveCapacity(bands)
        for band in 0..<bands {
            var key: Int64 = 0
            for j in 0..<bitsPerBand where sums[band * bitsPerBand + j] >= 0 { key |= 1 << Int64(j) }
            out.append(Int64(band) << 32 | key)
        }
        return out
    }
}
