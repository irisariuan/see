public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import SeeSignatures
import Foundation

/// One corpus function proposed for a query function.
public struct SimilarityMatch: Sendable, Hashable, Codable, Identifiable {
    public var id: Int64 { function.id }
    public var function: CorpusFunction
    public var binary: CorpusBinary
    /// Feature similarity in 0…1 (cosine of the weighted vectors with a size-ratio factor).
    public var similarity: Double
    /// How likely the name is right, 0…1: similarity, function size, the margin over the best
    /// differently-named candidate and agreement between corpus copies.
    public var confidence: Double
    /// Same register-abstracted p-code (only addresses or registers differ).
    public var exact: Bool
}

public struct SimilarityQueryResult: Sendable, Hashable, Codable, Identifiable {
    public var id: Address { address }
    public var address: Address
    public var name: String
    public var instructions: Int
    public var matches: [SimilarityMatch]
    public var best: SimilarityMatch? { matches.first }
}

public struct SimilarityQueryOptions: Sendable, Hashable {
    /// Matches returned per function.
    public var topK: Int = 5
    /// Matches below this similarity are dropped.
    public var minSimilarity: Double = 0.5
    /// Compare across instruction-set families (scores are much less reliable).
    public var crossArchitecture: Bool = false
    /// Ignore corpus copies of the binary being queried (same SHA-256).
    public var excludeSHA256: String?
    /// Upper bound on candidates re-ranked per function (highest band agreement first).
    public var maxCandidates: Int = 400

    public init(topK: Int = 5, minSimilarity: Double = 0.5, crossArchitecture: Bool = false,
                excludeSHA256: String? = nil, maxCandidates: Int = 400) {
        self.topK = topK
        self.minSimilarity = minSimilarity
        self.crossArchitecture = crossArchitecture
        self.excludeSHA256 = excludeSHA256
        self.maxCandidates = maxCandidates
    }
}

public enum SimilaritySearch {
    /// Similarity of two functions: vector cosine, scaled down when sizes differ a lot
    /// (a 10-instruction function is rarely a rebuild of a 300-instruction one).
    public static func similarity(_ a: SparseVector, _ ai: Int, _ b: SparseVector, _ bi: Int, crossArchitecture: Bool = false) -> Double {
        let hl = FeatureCategory.highLevel
        let bothHigh = a.has(hl) && b.has(hl)
        var c: Double
        if crossArchitecture {
            // Only categories that mean the same in every instruction set, by category weight.
            var sum = 0.0, w = 0.0
            for cat in FeatureCategory.architectureNeutral {
                guard let s = a.cosine(b, category: cat) else { continue }
                sum += Double(cat.weight) * s; w += Double(cat.weight)
            }
            c = w > 0 ? sum / w : 0
        } else {
            c = a.has(hl) || b.has(hl) ? a.cosine(b, excluding: hl) : a.cosine(b)
            if bothHigh, let h = a.cosine(b, category: hl) { c = 0.6 * c + 0.4 * h }
        }
        // Instruction counts differ between instruction sets: the size factor is gentler there.
        let r = Double(min(ai, bi)) / Double(max(1, max(ai, bi)))
        return c * (crossArchitecture ? 0.9 + 0.1 * r.squareRoot() : 0.8 + 0.2 * r.squareRoot())
    }

    /// Agreement of call context (callee and caller names), 0…1; nil when neither side has any.
    public static func contextAgreement(_ f: FunctionFeatures, _ cf: CorpusFunction) -> Double? {
        let a = Set(f.calleeNames.map { "c:" + $0 } + f.callerNames.map { "r:" + $0 })
        let b = Set(cf.callees.map { "c:" + $0 } + cf.callers.map { "r:" + $0 })
        if a.isEmpty && b.isEmpty { return nil }
        if a.isEmpty || b.isEmpty { return 0.3 }
        return Double(a.intersection(b).count) / Double(a.union(b).count)
    }

    /// Confidence that a match's name applies. `margin` is the similarity minus the best
    /// similarity of a candidate with a different name (1 when there is none).
    public static func confidence(similarity s: Double, instructions: Int, margin: Double, copies: Int, exact: Bool) -> Double {
        // Small functions match many unrelated ones; trust grows with size up to ~64 instructions.
        let size = min(1, log2(Double(max(1, instructions)) + 1) / 6)
        var c = pow(s, 2) * (0.5 + 0.5 * size)
        if exact { c = max(c, 0.75 + 0.25 * size) }
        if margin < 0.08 { c *= 0.55 + 0.45 * max(0, margin) / 0.08 }
        if copies >= 2 { c = min(1, c + 0.05) }
        return min(1, max(0, c))
    }

    /// Query many functions. Candidates come from the LSH buckets plus exact-hash hits; each is
    /// re-ranked by full similarity.
    public static func query(_ features: [FunctionFeatures], corpus: SimilarityCorpus, architecture: CPUArchitecture,
                             options: SimilarityQueryOptions = .init()) -> [SimilarityQueryResult] {
        let family = SignatureArchitecture.family(architecture)
        let binaries = Dictionary(corpus.binaries().map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let allowed = Set(binaries.values.filter { b in
            b.featureVersion == SeeSimilarityModule.featureVersion
                && (options.crossArchitecture || SignatureArchitecture.family(CPUArchitecture(rawValue: b.architecture) ?? .arm64) == family
                    || b.architecture == family)
                && b.sha256 != options.excludeSHA256
        }.map(\.id))
        let bands = corpus.lsh.bands
        let lsh = corpus.lsh
        // Batch queries read the LSH table once instead of 20 SQL lookups per function.
        let index: CorpusIndex? = features.count >= 64 ? corpus.loadIndex() : nil
        var results: [SimilarityQueryResult] = []
        results.reserveCapacity(features.count)
        // Groups bound memory: candidate lookups and vector fetches go through the (serial)
        // database once per group, then scoring runs in parallel.
        let group = 1024
        var lo = 0
        while lo < features.count {
            let part = Array(features[lo..<min(features.count, lo + group)])
            lo += part.count
            var ranked: [[Int64]]
            if let index {
                let slots = UnsafeMutableBufferPointer<[Int64]>.allocate(capacity: part.count)
                slots.initialize(repeating: [])
                nonisolated(unsafe) let sink = slots
                DispatchQueue.concurrentPerform(iterations: part.count) { i in
                    let f = part[i]
                    var cands: [Int64: Int] = [:]
                    index.candidates(buckets: lsh.buckets(f.vector), into: &cands)
                    for id in index.functions(exactHash: f.exactHash) { cands[id, default: 0] += bands }
                    sink[i] = top(cands, options.maxCandidates)
                }
                ranked = Array(slots)
                slots.deinitialize()
                slots.deallocate()
            } else {
                ranked = part.map { f in
                    var cands = corpus.candidates(buckets: lsh.buckets(f.vector))
                    for id in corpus.functions(exactHash: f.exactHash) { cands[id, default: 0] += bands }
                    return top(cands, options.maxCandidates)
                }
            }
            var needed = Set<Int64>()
            for r in ranked { needed.formUnion(r) }
            var rows: [Int64: (CorpusFunction, SparseVector)] = [:]
            rows.reserveCapacity(needed.count)
            for row in corpus.functions(ids: Array(needed)) where allowed.contains(row.0.binaryID) { rows[row.0.id] = row }
            let table = rows
            let out = UnsafeMutableBufferPointer<SimilarityQueryResult?>.allocate(capacity: part.count)
            out.initialize(repeating: nil)
            nonisolated(unsafe) let sink = out
            DispatchQueue.concurrentPerform(iterations: part.count) { i in
                sink[i] = rank(part[i], ranked[i], table, binaries, options, family: family)
            }
            results.append(contentsOf: out.map { $0! })
            out.deinitialize()
            out.deallocate()
        }
        return results
    }
}

extension SimilaritySearch {
    /// The `limit` candidates sharing the most bands (ties by id), by counting sort.
    static func top(_ cands: [Int64: Int], _ limit: Int) -> [Int64] {
        guard !cands.isEmpty else { return [] }
        let maxCount = cands.values.max() ?? 0
        var byCount = [[Int64]](repeating: [], count: maxCount + 1)
        for (id, c) in cands { byCount[c].append(id) }
        var out: [Int64] = []
        out.reserveCapacity(min(limit, cands.count))
        var c = maxCount
        while c > 0, out.count < limit {
            let ids = byCount[c].sorted()
            out.append(contentsOf: ids.prefix(limit - out.count))
            c -= 1
        }
        return out
    }

    static func rank(_ f: FunctionFeatures, _ ids: [Int64], _ rows: [Int64: (CorpusFunction, SparseVector)],
                     _ binaries: [Int64: CorpusBinary], _ options: SimilarityQueryOptions, family: String = "") -> SimilarityQueryResult {
        var scored: [SimilarityMatch] = []
        // Ranking score: similarity nudged by call-context agreement, so near-identical twins
        // with different names (floor/ceil) are separated by who they call and who calls them.
        var rankScore: [Int64: Double] = [:]
        var context: [Int64: Double] = [:]
        let small = SimilarityFeatures.smallFunctionInstructions
        for id in ids {
            guard let (cf, v) = rows[id], let b = binaries[cf.binaryID] else { continue }
            let exact = cf.exactHash == f.exactHash && cf.instructions == f.instructions
            // Tiny functions collide constantly: only identical p-code counts.
            if min(f.instructions, cf.instructions) < small, !exact { continue }
            let cross = !family.isEmpty && SignatureArchitecture.family(CPUArchitecture(rawValue: b.architecture) ?? .arm64) != family
                && b.architecture != family
            let s = exact ? 1 : similarity(f.vector, f.instructions, v, cf.instructions, crossArchitecture: cross)
            guard s >= options.minSimilarity else { continue }
            let ctx = contextAgreement(f, cf)
            if let ctx { context[cf.id] = ctx }
            rankScore[cf.id] = s + 0.08 * ((ctx ?? 0.5) - 0.5)
            scored.append(SimilarityMatch(function: cf, binary: b, similarity: s, confidence: 0, exact: exact))
        }
        func key(_ m: SimilarityMatch) -> Double { rankScore[m.function.id] ?? m.similarity }
        scored.sort { key($0) != key($1) ? key($0) > key($1) : $0.function.id < $1.function.id }
        // Confidence per distinct name: margin over the best other name, corpus agreement.
        // `scored` is sorted, so the first row of a name is its best.
        var bestByName: [String: Double] = [:]
        var copies: [String: Set<Int64>] = [:]
        var top1: (String, Double)?, top2: Double = 0
        for m in scored {
            let n = m.function.name
            if bestByName[n] == nil {
                bestByName[n] = key(m)
                if top1 == nil { top1 = (n, key(m)) } else if top2 == 0 { top2 = key(m) }
            }
            if key(m) >= bestByName[n]! - 0.05 { copies[n, default: []].insert(m.binary.id) }
        }
        for i in scored.indices {
            let n = scored[i].function.name
            let other = top1.map { $0.0 == n ? top2 : $0.1 } ?? 0
            let size = min(f.instructions, scored[i].function.instructions)
            var c = confidence(similarity: scored[i].similarity, instructions: size,
                               margin: key(scored[i]) - other, copies: copies[n]?.count ?? 1, exact: scored[i].exact)
            if size < small {
                // Identical tiny bodies: trust needs corpus copies or call context to agree.
                let ctx = context[scored[i].function.id] ?? 0
                c = min(c, 0.45 + ((copies[n]?.count ?? 1) >= 2 ? 0.1 : 0) + 0.3 * ctx)
            }
            scored[i].confidence = c
        }
        // Keep the best row per (name, binary) so the top-k shows different evidence.
        var seen = Set<String>()
        var top: [SimilarityMatch] = []
        for m in scored where seen.insert("\(m.function.name)\u{1}\(m.binary.id)").inserted {
            top.append(m)
            if top.count == options.topK { break }
        }
        top.sort { $0.confidence != $1.confidence ? $0.confidence > $1.confidence : $0.similarity > $1.similarity }
        return SimilarityQueryResult(address: f.address, name: f.name, instructions: f.instructions, matches: top)
    }
}

// MARK: - Indexing

public struct SimilarityIndexOptions: Sendable, Hashable {
    public var minInstructions: Int = SimilarityFeatures.defaultMinInstructions
    /// Also index functions with automatic names (useful only for their comments/prototypes or
    /// for "where else does this code occur" queries).
    public var includeUnnamed: Bool = false
    public var name: String?
    /// Also decompile each function and store decompiler high-IL features (slower to index;
    /// helps match -O0 against -O2 code). Queries use them when both sides have them.
    public var highLevel: Bool = false

    public init(minInstructions: Int = SimilarityFeatures.defaultMinInstructions, includeUnnamed: Bool = false, name: String? = nil,
                highLevel: Bool = false) {
        self.minInstructions = minInstructions
        self.includeUnnamed = includeUnnamed
        self.name = name
        self.highLevel = highLevel
    }
}

public struct SimilarityIndexReport: Sendable, Hashable, Codable {
    public var binary: CorpusBinary
    public var replaced: Bool
    public var considered: Int
    public var indexed: Int
    public var skippedUnnamed: Int
    public var skippedSmall: Int
    public var withPrototype: Int
    public var withComment: Int
    public var elapsed: Double
}

public enum SimilarityIndexer {
    /// Extract and store the functions of an analysed program. `prototype` supplies a C
    /// prototype for a function address (the tool layer reads the type archive).
    public static func index(_ program: Program, into corpus: SimilarityCorpus, options: SimilarityIndexOptions = .init(),
                             prototype: (Address) -> String? = { _ in nil }) throws(SeeError) -> SimilarityIndexReport {
        let start = Date()
        let all = program.functions().filter { $0.kind != .importStub }
        var eligible: [FunctionInfo] = []
        var unnamed = 0, small = 0
        let comments = program.comments()
        for f in all {
            if f.instructionCount < options.minInstructions { small += 1; continue }
            let named = SimilarityFeatures.realName(program, f.address) != nil
            if !named && !options.includeUnnamed && comments[f.address] == nil { unnamed += 1; continue }
            eligible.append(f)
        }
        let feats = SimilarityFeatures.extract(program, functions: eligible, minInstructions: options.minInstructions,
                                               highLevel: options.highLevel)
        var entries: [CorpusEntry] = []
        entries.reserveCapacity(feats.count)
        var protos = 0, notes = 0
        for f in feats {
            let p = prototype(f.address)
            let c = comments[f.address]
            if p != nil { protos += 1 }
            if c != nil { notes += 1 }
            entries.append(CorpusEntry(features: f, prototype: p, comment: c))
        }
        let image = program.image
        let desc = CorpusBinaryDescriptor(name: options.name ?? program.url.lastPathComponent, path: program.url.path,
                                          sha256: image.file.sha256(), architecture: image.architecture.rawValue,
                                          format: image.format.rawValue)
        let (row, replaced) = try corpus.add(desc, entries: entries)
        return SimilarityIndexReport(binary: row, replaced: replaced, considered: all.count, indexed: entries.count,
                                     skippedUnnamed: unnamed, skippedSmall: small, withPrototype: protos, withComment: notes,
                                     elapsed: Date().timeIntervalSince(start))
    }

    /// Functions of `program` that still carry automatic names.
    public static func unnamedFunctions(_ program: Program, minInstructions: Int = SimilarityFeatures.defaultMinInstructions) -> [FunctionInfo] {
        program.functions().filter {
            $0.kind == .normal && $0.instructionCount >= minInstructions && SimilarityFeatures.realName(program, $0.address) == nil
        }
    }
}
