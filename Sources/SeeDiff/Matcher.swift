import SeeCore
import SeeLoaders
import Foundation

/// Runs the matching passes. All passes are hash/bucket based; call-graph propagation is a
/// worklist over matched pairs whose neighbour sets are small.
struct Matcher {
    let a: ProgramFeatures
    let b: ProgramFeatures
    let options: BinaryDiffOptions
    var matchA: [Int32]
    var matchB: [Int32]
    var pairs: [(Int, Int, MatchPass)] = []
    /// Different instruction sets (e.g. arm64 vs x86_64): byte/opcode features are not comparable.
    let crossArch: Bool

    init(a: ProgramFeatures, b: ProgramFeatures, options: BinaryDiffOptions) {
        self.a = a
        self.b = b
        self.options = options
        matchA = [Int32](repeating: -1, count: a.functions.count)
        matchB = [Int32](repeating: -1, count: b.functions.count)
        crossArch = Matcher.family(a.arch) != Matcher.family(b.arch)
    }

    static func family(_ a: CPUArchitecture) -> Int {
        switch a {
        case .arm64, .arm64e: 0
        case .x86_64, .x86: 1
        case .arm: 2
        default: 3 + Int(a.processor.utf8.reduce(UInt32(0)) { $0 &* 31 &+ UInt32($1) } % 10_000)
        }
    }

    func score(_ x: FunctionFeatures, _ y: FunctionFeatures) -> Double { Similarity.score(x, y, crossArch: crossArch) }

    mutating func run() {
        let cross = crossArch
        var seeds: [(Int, Int)] = []
        seeds += uniquePass(.name, key: { $0.matchName })
        seeds += uniquePass(.exactHash, key: { f in f.instructionCount > 0 ? HashKey(f.maskedHash, f.instructionCount) : nil })
        seeds += uniquePass(.structural, key: { f in f.instructionCount >= 6 ? HashKey(f.structHash, 0) : nil },
                            accept: { x, y in Similarity.score(x, y, crossArch: cross) >= 0.5 })
        propagate(seeds)
        let s = uniquePass(.strings, key: { f in f.stringSetHash != 0 ? HashKey(f.stringSetHash, 0) : nil },
                           accept: { x, y in Similarity.score(x, y, crossArch: cross) >= 0.3 })
        propagate(s)
        propagate(hashGroupPass())
        if options.fuzzy {
            // Fuzzy matches unlock further call-graph matches; two rounds catch most of them.
            for _ in 0..<2 {
                let f = fuzzyPass()
                if f.isEmpty { break }
                propagate(f)
            }
        }
    }

    struct HashKey: Hashable {
        var h: UInt64, n: Int
        init(_ h: UInt64, _ n: Int) { self.h = h; self.n = n }
    }

    @inline(__always) mutating func add(_ i: Int, _ j: Int, _ pass: MatchPass) {
        matchA[i] = Int32(j)
        matchB[j] = Int32(i)
        pairs.append((i, j, pass))
    }

    /// Match keys that occur exactly once among the unmatched functions on both sides.
    mutating func uniquePass<K: Hashable>(_ pass: MatchPass, key: (FunctionFeatures) -> K?,
                                          accept: (FunctionFeatures, FunctionFeatures) -> Bool = { _, _ in true }) -> [(Int, Int)] {
        func table(_ p: ProgramFeatures, _ m: [Int32]) -> [K: Int] {
            var t: [K: Int] = [:]
            for (i, f) in p.functions.enumerated() where m[i] < 0 {
                guard let k = key(f) else { continue }
                if t[k] == nil { t[k] = i } else { t[k] = -1 }
            }
            return t
        }
        let ta = table(a, matchA), tb = table(b, matchB)
        var out: [(Int, Int)] = []
        for (k, i) in ta where i >= 0 {
            guard let j = tb[k], j >= 0 else { continue }
            guard accept(a.functions[i], b.functions[j]) else { continue }
            out.append((i, j))
        }
        out.sort { $0.0 < $1.0 }
        for (i, j) in out { add(i, j, pass) }
        return out
    }

    /// Groups of byte-identical functions left over (e.g. duplicated helpers): pair in address order.
    mutating func hashGroupPass() -> [(Int, Int)] {
        var ga: [HashKey: [Int]] = [:], gb: [HashKey: [Int]] = [:]
        for (i, f) in a.functions.enumerated() where matchA[i] < 0 { ga[HashKey(f.maskedHash, f.instructionCount), default: []].append(i) }
        for (j, f) in b.functions.enumerated() where matchB[j] < 0 { gb[HashKey(f.maskedHash, f.instructionCount), default: []].append(j) }
        var out: [(Int, Int)] = []
        for (k, xs) in ga {
            guard let ys = gb[k] else { continue }
            for (x, y) in zip(xs, ys) { out.append((x, y)) }
        }
        out.sort { $0.0 < $1.0 }
        for (i, j) in out { add(i, j, .hashGroup) }
        return out
    }

    /// Worklist propagation over callees and callers of matched pairs.
    mutating func propagate(_ seeds: [(Int, Int)]) {
        var work = seeds
        let minSim = max(0.3, options.minimumFuzzySimilarity)
        while let (i, j) = work.popLast() {
            for side in 0..<2 {
                let na = side == 0 ? a.functions[i].callees : a.functions[i].callers
                let nb = side == 0 ? b.functions[j].callees : b.functions[j].callers
                var ca: [Int] = [], cb: [Int] = []
                var seen = Set<Int32>()
                for x in na where matchA[Int(x)] < 0 && seen.insert(x).inserted { ca.append(Int(x)) }
                seen.removeAll(keepingCapacity: true)
                for y in nb where matchB[Int(y)] < 0 && seen.insert(y).inserted { cb.append(Int(y)) }
                guard !ca.isEmpty, !cb.isEmpty else { continue }
                var cand: [(Double, Int, Int)] = []
                if ca.count * cb.count <= 4096 {
                    for x in ca { for y in cb { cand.append((score(a.functions[x], b.functions[y]), x, y)) } }
                } else {
                    // Hub functions: only exact-code neighbours.
                    var t: [HashKey: Int] = [:]
                    for y in cb { let k = HashKey(b.functions[y].maskedHash, b.functions[y].instructionCount); t[k] = t[k] == nil ? y : -1 }
                    for x in ca {
                        if let y = t[HashKey(a.functions[x].maskedHash, a.functions[x].instructionCount)], y >= 0 { cand.append((1, x, y)) }
                    }
                }
                cand.sort { $0.0 != $1.0 ? $0.0 > $1.0 : ($0.1 != $1.1 ? $0.1 < $1.1 : $0.2 < $1.2) }
                let single = ca.count == 1 && cb.count == 1
                for (s, x, y) in cand {
                    guard matchA[x] < 0, matchB[y] < 0 else { continue }
                    guard s >= (single ? 0.3 : minSim) else { break }
                    // Small functions match too easily: demand more evidence unless unique.
                    if !single, min(a.functions[x].instructionCount, b.functions[y].instructionCount) < 4, s < 0.95 { continue }
                    add(x, y, .callGraph)
                    work.append((x, y))
                }
            }
        }
    }

    /// LSH over MinHash bands plus size neighbours generates candidates; global greedy assignment
    /// by descending similarity keeps it one-to-one.
    mutating func fuzzyPass() -> [(Int, Int)] {
        let ua = a.functions.indices.filter { matchA[$0] < 0 && a.functions[$0].instructionCount > 0 }
        let ub = b.functions.indices.filter { matchB[$0] < 0 && b.functions[$0].instructionCount > 0 }
        guard !ua.isEmpty, !ub.isEmpty else { return [] }
        let bands = 4, rows = FeatureExtractor.minhashSlots / bands
        @Sendable func bandKey(_ f: FunctionFeatures, _ band: Int) -> UInt64 {
            var h = UInt64(band) &+ 0xBA4D
            for r in 0..<rows { h = combine(h, UInt64(f.minhash[band * rows + r])) }
            return h
        }
        var bucketTable: [UInt64: [Int32]] = [:]
        for j in ub { for band in 0..<bands { bucketTable[bandKey(b.functions[j], band), default: []].append(Int32(j)) } }
        let buckets = bucketTable
        let bySize = ub.sorted { b.functions[$0].instructionCount < b.functions[$1].instructionCount }
        let sizes = bySize.map { b.functions[$0].instructionCount }
        let threshold = options.minimumFuzzySimilarity
        let fa = a, fb = b, cross = crossArch

        let perA = 3
        let n = ua.count
        let out = UnsafeMutableBufferPointer<(Double, Int32)>.allocate(capacity: n * perA)
        out.initialize(repeating: (-1, -1))
        defer { out.deallocate() }
        nonisolated(unsafe) let sink = out
        let chunk = 32
        DispatchQueue.concurrentPerform(iterations: (n + chunk - 1) / chunk) { c in
            var cand = Set<Int32>()
            for k in (c * chunk)..<min(n, (c + 1) * chunk) {
                let x = fa.functions[ua[k]]
                cand.removeAll(keepingCapacity: true)
                for band in 0..<bands {
                    if let m = buckets[bandKey(x, band)] { for y in m.prefix(32) { cand.insert(y) } }
                }
                var lo = 0, hi = sizes.count
                while lo < hi { let mid = (lo + hi) / 2; if sizes[mid] < x.instructionCount { lo = mid + 1 } else { hi = mid } }
                for p in max(0, lo - 6)..<min(sizes.count, lo + 6) { cand.insert(Int32(bySize[p])) }
                var best: [(Double, Int32)] = []
                for y in cand {
                    let fy = fb.functions[Int(y)]
                    if Similarity.ratio(x.instructionCount, fy.instructionCount) < 0.3 { continue }
                    let s = Similarity.score(x, fy, crossArch: cross)
                    guard s >= threshold else { continue }
                    if min(x.instructionCount, fy.instructionCount) < 3, s < 0.9 { continue }
                    best.append((s, y))
                }
                best.sort { $0.0 != $1.0 ? $0.0 > $1.0 : $0.1 < $1.1 }
                for (r, e) in best.prefix(perA).enumerated() { sink[k * perA + r] = e }
            }
        }
        var all: [(Double, Int, Int)] = []
        for k in 0..<n { for r in 0..<perA { let e = out[k * perA + r]; if e.1 >= 0 { all.append((e.0, ua[k], Int(e.1))) } } }
        all.sort { $0.0 != $1.0 ? $0.0 > $1.0 : ($0.1 != $1.1 ? $0.1 < $1.1 : $0.2 < $1.2) }
        var got: [(Int, Int)] = []
        for (_, x, y) in all where matchA[x] < 0 && matchB[y] < 0 {
            add(x, y, .fuzzy)
            got.append((x, y))
        }
        return got
    }
}
