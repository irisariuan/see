public import SeeCore
public import SeeAnalysis
import Foundation

// MARK: - Result model

/// Which matching pass paired two functions (most reliable first).
public enum MatchPass: String, Sendable, Codable, CaseIterable {
    /// Same non-automatic symbol name (or the same import for stubs).
    case name
    /// Identical code after masking relocatable operands (branch/call targets, PC-relative, address immediates).
    case exactHash = "exact_hash"
    /// Same CFG shape (blocks, edges, instruction count, opcode histogram).
    case structural
    /// Neighbour of an already matched pair in the call graph (callee or caller).
    case callGraph = "call_graph"
    /// Same set of referenced strings.
    case strings
    /// Leftovers of a group of byte-identical functions, paired in address order.
    case hashGroup = "hash_group"
    /// Best remaining candidate by feature similarity (MinHash/LSH candidates).
    case fuzzy

    /// Base confidence of the pass before similarity is factored in.
    var baseConfidence: Double {
        switch self {
        case .name: 0.99
        case .exactHash: 0.98
        case .structural: 0.85
        case .callGraph: 0.75
        case .strings: 0.8
        case .hashGroup: 0.8
        case .fuzzy: 0.5
        }
    }
}

public struct FunctionRef: Sendable, Codable, Hashable {
    public var address: Address
    public var name: String
    public var instructions: Int
    public var blocks: Int
}

public struct FunctionMatch: Sendable, Codable, Hashable, Identifiable {
    public var id: String { "\(addressA.hex)-\(addressB.hex)" }
    public var addressA: Address
    public var addressB: Address
    public var nameA: String
    public var nameB: String
    /// 0…1. Exactly 1 only for identical functions.
    public var similarity: Double
    /// 0…1: how sure the matcher is that these are the same function.
    public var confidence: Double
    public var pass: MatchPass
    /// Identical after masking relocatable operands.
    public var identical: Bool
    public var instructionsA: Int
    public var instructionsB: Int
    public var blocksA: Int
    public var blocksB: Int
}

public struct DiffSummary: Sendable, Codable, Hashable {
    public var functionsA: Int
    public var functionsB: Int
    public var matched: Int
    public var identical: Int
    public var changed: Int
    public var unmatchedA: Int
    public var unmatchedB: Int
    /// Instruction-weighted similarity of the two binaries (unmatched functions count as 0).
    public var similarity: Double
    /// Matches per pass name.
    public var passes: [String: Int]
    public var elapsedSeconds: Double
}

public struct BinaryDiffResult: Sendable, Codable, Hashable {
    public var summary: DiffSummary
    /// All matches, address-ordered by A.
    public var matches: [FunctionMatch]
    public var unmatchedA: [FunctionRef]
    public var unmatchedB: [FunctionRef]

    /// Match for a function of A (by entry address).
    public func match(forA a: Address) -> FunctionMatch? {
        var lo = 0, hi = matches.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if matches[mid].addressA < a { lo = mid + 1 } else { hi = mid }
        }
        return lo < matches.count && matches[lo].addressA == a ? matches[lo] : nil
    }

    public func match(forB b: Address) -> FunctionMatch? { matches.first { $0.addressB == b } }
}

public struct BinaryDiffOptions: Sendable, Hashable {
    /// Minimum similarity for fuzzy and call-graph matches.
    public var minimumFuzzySimilarity: Double
    /// Skip the fuzzy pass (faster on huge binaries when only reliable matches matter).
    public var fuzzy: Bool
    public init(minimumFuzzySimilarity: Double = 0.4, fuzzy: Bool = true) {
        self.minimumFuzzySimilarity = minimumFuzzySimilarity
        self.fuzzy = fuzzy
    }
}

// MARK: - Entry point

/// BinDiff-style function matching between two analysed programs.
///
/// Feature extraction runs in parallel over all functions (masked byte hash, structural hash,
/// opcode histogram, MinHash of opcode trigrams, string/import reference sets). Matching runs
/// in passes from most to least reliable; every pass is hash- or bucket-based, so the whole
/// diff is roughly O(n log n) in the number of functions.
public enum BinaryDiffer {
    struct CacheKey: Hashable, Sendable {
        var a: ObjectIdentifier, revA: Int, b: ObjectIdentifier, revB: Int, options: BinaryDiffOptions
    }
    /// Weak references guard against ObjectIdentifier reuse after a Program is freed.
    final class CacheEntry: @unchecked Sendable {
        weak var a: Program?
        weak var b: Program?
        let result: BinaryDiffResult
        init(_ a: Program, _ b: Program, _ result: BinaryDiffResult) { self.a = a; self.b = b; self.result = result }
    }
    static let cache = LRUCache<CacheKey, CacheEntry>(capacity: 8)

    static func lookup(_ key: CacheKey, _ a: Program, _ b: Program) -> BinaryDiffResult? {
        guard let e = cache.get(key), e.a === a, e.b === b else { return nil }
        return e.result
    }

    /// Diff two programs (analysis should be complete). Results are cached per program pair and
    /// analysis revision, so repeated calls (paging, function lookups) are free.
    public static func diff(_ a: Program, _ b: Program, options: BinaryDiffOptions = .init()) -> BinaryDiffResult {
        let key = CacheKey(a: ObjectIdentifier(a), revA: a.revision, b: ObjectIdentifier(b), revB: b.revision, options: options)
        if let hit = lookup(key, a, b) { return hit }
        let r = compute(a, b, options: options)
        cache.set(key, CacheEntry(a, b, r))
        return r
    }

    /// Cached result for a pair, if one exists for the current revisions.
    public static func cached(_ a: Program, _ b: Program, options: BinaryDiffOptions = .init()) -> BinaryDiffResult? {
        lookup(CacheKey(a: ObjectIdentifier(a), revA: a.revision, b: ObjectIdentifier(b), revB: b.revision, options: options), a, b)
    }

    static func compute(_ a: Program, _ b: Program, options: BinaryDiffOptions) -> BinaryDiffResult {
        let start = Date()
        let fa = FeatureExtractor.extract(a)
        let fb = a === b ? fa : FeatureExtractor.extract(b)
        var m = Matcher(a: fa, b: fb, options: options)
        m.run()

        var matches: [FunctionMatch] = []
        matches.reserveCapacity(m.pairs.count)
        var passes: [String: Int] = [:]
        var identical = 0
        var weighted = 0.0
        for (i, j, pass) in m.pairs {
            let x = fa.functions[i], y = fb.functions[j]
            let same = x.isIdentical(to: y)
            let sim = same ? 1.0 : min(0.99, m.score(x, y))
            let conf: Double = switch pass {
            case .name, .exactHash: same ? 1.0 : pass.baseConfidence * (0.9 + 0.1 * sim)
            case .hashGroup: pass.baseConfidence
            default: min(0.99, pass.baseConfidence * (0.5 + 0.5 * sim) + (same ? 0.15 : 0))
            }
            if same { identical += 1 }
            passes[pass.rawValue, default: 0] += 1
            weighted += sim * Double(x.instructionCount + y.instructionCount)
            matches.append(FunctionMatch(addressA: x.address, addressB: y.address, nameA: x.name, nameB: y.name,
                                         similarity: sim, confidence: conf, pass: pass, identical: same,
                                         instructionsA: x.instructionCount, instructionsB: y.instructionCount,
                                         blocksA: x.blockCount, blocksB: y.blockCount))
        }
        matches.sort { $0.addressA < $1.addressA }
        let unA = fa.functions.indices.filter { m.matchA[$0] < 0 }.map { fa.functions[$0].ref }
        let unB = fb.functions.indices.filter { m.matchB[$0] < 0 }.map { fb.functions[$0].ref }
        let total = fa.functions.reduce(0) { $0 + $1.instructionCount } + fb.functions.reduce(0) { $0 + $1.instructionCount }
        let summary = DiffSummary(functionsA: fa.functions.count, functionsB: fb.functions.count, matched: matches.count,
                                  identical: identical, changed: matches.count - identical,
                                  unmatchedA: unA.count, unmatchedB: unB.count,
                                  similarity: total == 0 ? 1 : weighted / Double(total), passes: passes,
                                  elapsedSeconds: Date().timeIntervalSince(start))
        return BinaryDiffResult(summary: summary, matches: matches, unmatchedA: unA, unmatchedB: unB)
    }
}
