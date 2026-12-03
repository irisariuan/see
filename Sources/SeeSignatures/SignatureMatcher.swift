public import SeeCore
public import SeeLoaders
public import SeeAnalysis
public import Foundation

// MARK: Create

public struct SignatureCreateOptions: Sendable, Hashable {
    public var library: String
    public var version: String
    /// Functions with fewer instructions are skipped (they collide too easily).
    public var minInstructions: Int
    /// Functions smaller than this many bytes are skipped.
    public var minBytes: Int

    public init(library: String, version: String = "", minInstructions: Int = 5, minBytes: Int = 16) {
        self.library = library
        self.version = version
        self.minInstructions = minInstructions
        self.minBytes = minBytes
    }
}

public struct SignatureCreateReport: Sendable, Hashable, Codable {
    public var programs: Int
    public var functions: Int
    public var signatures: Int
    public var added: Int
    public var skippedUnnamed: Int
    public var skippedSmall: Int
    public var databaseFunctions: Int
    public var ambiguous: Int
    public var elapsed: Double
}

public enum SignatureCreator {
    /// Real name for a function, or nil for automatic names, import stubs and the like.
    static func realName(_ s: NamedAddress?) -> String? {
        guard let s else { return nil }
        switch s.source {
        case .symbolTable, .objc, .user, .entry: break
        // Signature names are not re-exported as signatures and may be re-matched.
        case .importStub, .auto, .signature: return nil
        }
        return AutoName.isAutomatic(s.name) ? nil : s.name
    }

    /// Signatures for every named, non-trivial function of an analysed program.
    public static func signatures(from program: Program, options: SignatureCreateOptions)
        -> (signatures: [FunctionSignature], skippedUnnamed: Int, skippedSmall: Int, functions: Int) {
        let arch = SignatureArchitecture.family(program.image.architecture)
        var all: [FunctionInfo] = []
        var named: [Address: String] = [:]
        var unnamed = 0, small = 0
        for f in program.functions() where f.kind != .importStub {
            all.append(f)
            guard let n = realName(program.symbol(at: f.address)) else { unnamed += 1; continue }
            guard f.instructionCount >= options.minInstructions, Int(f.byteSize) >= options.minBytes else { small += 1; continue }
            named[f.address] = n
        }
        let total = all.count
        // Every function is hashed so that signatures carry their callees' hashes.
        let hashes = FunctionHasher.hashAll(program, functions: all)
        let sigs = hashes.compactMap { h -> FunctionSignature? in
            guard let n = named[h.address] else { return nil }
            var s = FunctionSignature(name: n, fullHash: h.fullHash, specificHash: h.specificHash, size: h.size,
                                      instructionCount: h.instructionCount, calleeCount: h.calleeCount, calleeNames: h.calleeNames,
                                      calleeHashes: h.calleeHashes, library: options.library, version: options.version, architecture: arch)
            s.looseHash = h.looseHash
            s.minhash = h.minhash
            s.callerNames = h.callerNames.filter { $0 != Demangler.stripUnderscore(n) }
            s.callerHashes = h.callerHashes
            s.stringHashes = h.stringHashes
            return s
        }
        return (sigs, unnamed, small, total)
    }

    /// Build or extend a database from analysed programs.
    public static func create(programs: [Program], database: SignatureDatabase, options: SignatureCreateOptions) -> SignatureCreateReport {
        let start = Date()
        var all: [FunctionSignature] = []
        var unnamed = 0, small = 0, total = 0
        for p in programs {
            let r = signatures(from: p, options: options)
            all += r.signatures
            unnamed += r.skippedUnnamed
            small += r.skippedSmall
            total += r.functions
        }
        let added = database.add(all)
        let info = database.info()
        return SignatureCreateReport(programs: programs.count, functions: total, signatures: all.count, added: added,
                                     skippedUnnamed: unnamed, skippedSmall: small, databaseFunctions: info.functions,
                                     ambiguous: info.ambiguous, elapsed: Date().timeIntervalSince(start))
    }
}

// MARK: Match / apply

public struct SignatureMatchOptions: Sendable, Hashable {
    /// Matches below this confidence are reported but never applied.
    public var minConfidence: Double
    /// Only consider functions without a real name (the normal case). Turn off to verify a
    /// database against a binary that still has symbols.
    public var onlyUnnamed: Bool
    /// Target functions smaller than this are not matched.
    public var minInstructions: Int
    /// Do not rename; only report.
    public var dryRun: Bool
    /// When no full hash matches: try the register-tolerant hash, then MinHash (BSim-style)
    /// candidates at or above `minFuzzySimilarity`. Catches rebuilds with other compiler flags.
    public var fuzzy: Bool
    public var minFuzzySimilarity: Double
    /// Apply names as user renames instead of the `signature` symbol source.
    public var asUserNames: Bool = false

    public init(minConfidence: Double = 0.5, onlyUnnamed: Bool = true, minInstructions: Int = 3, dryRun: Bool = false,
                fuzzy: Bool = true, minFuzzySimilarity: Double = 0.75) {
        self.minConfidence = minConfidence
        self.onlyUnnamed = onlyUnnamed
        self.minInstructions = minInstructions
        self.dryRun = dryRun
        self.fuzzy = fuzzy
        self.minFuzzySimilarity = minFuzzySimilarity
    }
}

/// One candidate name for a function.
public struct SignatureCandidate: Sendable, Hashable, Codable {
    public var name: String
    public var library: String
    public var version: String
    public var confidence: Double
    public var specificMatch: Bool
    /// 0…1 agreement between the target's known callee names and the signature's (0.5 = no evidence).
    public var calleeScore: Double
    public var ambiguous: Bool
    /// 0…1 agreement of callers (names, full hashes) and of referenced strings (0.5 = no evidence).
    public var callerScore: Double = 0.5
    public var stringScore: Double = 0.5
    /// How the body matched: exact (full hash), loose (register-tolerant hash) or fuzzy (MinHash).
    public var kind: SignatureMatchKind = .exact
    /// Estimated body similarity (1 for exact and loose matches).
    public var similarity: Double = 1
}

public enum SignatureMatchKind: String, Sendable, Hashable, Codable {
    case exact, loose, fuzzy
}

public struct SignatureMatch: Sendable, Hashable, Codable, Identifiable {
    public var id: Address { address }
    public enum Status: String, Sendable, Codable {
        case applied, wouldApply = "would_apply", belowThreshold = "below_threshold", ambiguous, nameInUse = "name_in_use", unchanged
    }
    public var address: Address
    public var previousName: String
    /// Name applied to the function (display form of `symbol`).
    public var name: String
    /// Name as stored in the database (raw symbol, e.g. with the Mach-O underscore).
    public var symbol: String
    public var library: String
    public var version: String
    public var confidence: Double
    public var specificMatch: Bool
    public var calleeScore: Double
    public var callerScore: Double = 0.5
    public var stringScore: Double = 0.5
    public var kind: SignatureMatchKind = .exact
    public var similarity: Double = 1
    public var reason: String
    /// Other names that matched (ambiguous or lower-scored).
    public var alternatives: [String]
    public var status: Status
}

public struct SignatureApplyReport: Sendable, Hashable, Codable {
    public var database: String
    public var architecture: String
    public var considered: Int
    public var hashed: Int
    public var matched: Int
    public var applied: Int
    public var ambiguous: Int
    public var belowThreshold: Int
    public var dryRun: Bool
    public var elapsed: Double
    public var matches: [SignatureMatch]
}

public enum SignatureMatcher {
    /// Name a matched function receives: the display form (demangled, no leading underscore)
    /// when it is a valid user name, else the stored name.
    public static func appliedName(_ stored: String) -> String {
        let d = Demangler.displayName(stored)
        if !d.isEmpty, d.count <= 256, !d.contains(where: \.isNewline) { return d }
        return String(stored.prefix(256))
    }

    /// What the target knows about one of its callees.
    public struct CalleeEvidence: Sendable, Hashable {
        public var name: String?
        public var fullHash: UInt64?
    }

    /// 0…1 agreement between a signature's callees and the target's (0.5 = no evidence).
    /// A named target callee must appear among the signature's callee names; an unnamed one
    /// is compared by its full hash against the signature's callee hashes.
    static func calleeScore(_ e: IndexedSignature, target: [CalleeEvidence], targetCalleeCount: Int) -> Double {
        let s = e.signature, names = e.calleeNames, hashes = e.calleeHashes
        var agree = 0.0, conflict = 0.0
        for c in target {
            if let n = c.name {
                if names.contains(n) { agree += 1 }
                else if let h = c.fullHash, hashes.contains(h) { agree += 0.5 }
                else { conflict += 1 }
            } else if let h = c.fullHash, !hashes.isEmpty || !names.isEmpty {
                if hashes.contains(h) { agree += 1 } else { conflict += 0.5 }
            }
        }
        var score = agree + conflict > 0 ? agree / (agree + conflict) : 0.5
        if s.calleeCount != targetCalleeCount { score *= 0.8 }
        return score
    }

    /// 0…1 agreement between a signature's callers and the target's (0.5 = no evidence). This
    /// separates bodies that compile to the same code (template instances, folded twins) by
    /// who calls them.
    static func callerScore(_ e: IndexedSignature, target: [CalleeEvidence]) -> Double {
        guard !e.callerNames.isEmpty || !e.callerHashes.isEmpty else { return 0.5 }
        var agree = 0.0, conflict = 0.0
        for c in target {
            if let n = c.name, e.callerNames.contains(n) { agree += 1 }
            else if let h = c.fullHash, e.callerHashes.contains(h) { agree += 1 }
            else if c.name != nil || c.fullHash != nil { conflict += 0.5 }
        }
        return agree + conflict > 0 ? agree / (agree + conflict) : 0.5
    }

    /// 0…1 overlap of referenced strings (0.5 when neither side references any). Independent of
    /// database size and import names, so it is evidence even for a one-library database.
    static func stringScore(_ e: IndexedSignature, target: [UInt64]) -> Double {
        if e.stringHashes.isEmpty && target.isEmpty { return 0.5 }
        if e.stringHashes.isEmpty || target.isEmpty { return 0.35 }
        let inter = target.filter { e.stringHashes.contains($0) }.count
        return Double(inter) / Double(e.stringHashes.count + target.count - inter)
    }

    /// What the target offers as evidence: callees, callers and strings.
    struct Context: Hashable {
        var callees: [CalleeEvidence]
        var callers: [CalleeEvidence]
        var strings: [UInt64]
    }

    /// Rank candidates for one hashed function.
    public static func candidates(for h: FunctionHash, index: SignatureIndex, names: [Address: String],
                                  hashes: [Address: UInt64] = [:], options: SignatureMatchOptions = .init()) -> [SignatureCandidate] {
        candidates(for: h, context: context(h, names: names, hashes: hashes), index: index, options: options)
    }

    static func evidence(_ addrs: [Address], excluding self_: Address, names: [Address: String], hashes: [Address: UInt64]) -> [CalleeEvidence] {
        Set(addrs).subtracting([self_]).map { CalleeEvidence(name: names[$0], fullHash: hashes[$0]) }
            .sorted { ($0.name ?? "", $0.fullHash ?? 0) < ($1.name ?? "", $1.fullHash ?? 0) }
    }

    static func context(_ h: FunctionHash, names: [Address: String], hashes: [Address: UInt64]) -> Context {
        Context(callees: evidence(h.callees, excluding: h.address, names: names, hashes: hashes),
                callers: evidence(h.callers, excluding: h.address, names: names, hashes: hashes), strings: h.stringHashes)
    }

    /// Everything candidate ranking depends on; identical keys give identical candidates.
    struct RankKey: Hashable {
        var fullHash: UInt64, specificHash: UInt64, looseHash: UInt64, minhash: [UInt32], size: Int, instructionCount: Int, calleeCount: Int
        var context: Context
    }

    /// The body pool for a target: exact full-hash matches, else (fuzzy) register-tolerant
    /// hash matches, else MinHash neighbours.
    static func pool(for h: FunctionHash, index: SignatureIndex, options: SignatureMatchOptions)
        -> [(IndexedSignature, kind: SignatureMatchKind, specific: Bool, similarity: Double)] {
        let (exact, specific) = index.pool(fullHash: h.fullHash, specificHash: h.specificHash)
        if !exact.isEmpty { return exact.map { ($0, .exact, specific, 1) } }
        guard options.fuzzy, h.instructionCount >= 10 else { return [] }
        if h.looseHash != 0, let loose = index.byLooseHash[h.looseHash] { return loose.map { ($0, .loose, false, 1) } }
        return index.fuzzyCandidates(h.minhash, minSimilarity: options.minFuzzySimilarity).prefix(32).compactMap { e, s in
            let ratio = Double(min(e.signature.instructionCount, h.instructionCount)) / Double(max(e.signature.instructionCount, h.instructionCount))
            return ratio >= 0.6 ? (e, .fuzzy, false, s) : nil
        }
    }

    static func candidates(for h: FunctionHash, context: Context, index: SignatureIndex, options: SignatureMatchOptions = .init()) -> [SignatureCandidate] {
        let pool = pool(for: h, index: index, options: options)
        guard !pool.isEmpty else { return [] }
        // Best signature per distinct name.
        var best: [String: SignatureCandidate] = [:]
        for (e, kind, specific, sim) in pool {
            let s = e.signature
            let cs = calleeScore(e, target: context.callees, targetCalleeCount: h.calleeCount)
            let rs = callerScore(e, target: context.callers)
            let ss = stringScore(e, target: context.strings)
            let base: Double = switch kind {
            case .exact: specific ? 0.85 : 0.6
            case .loose: 0.62
            case .fuzzy: 0.2 + 0.5 * sim
            }
            var conf = base + 0.3 * (cs - 0.5) + 0.15 * (rs - 0.5) + 0.1 * (ss - 0.5)
            if h.instructionCount < 6 { conf -= 0.15 } else if h.instructionCount < 10 { conf -= 0.05 }
            if kind == .exact, s.size != h.size { conf -= 0.1 }
            conf = min(1, max(0, conf))
            var c = SignatureCandidate(name: s.name, library: s.library, version: s.version, confidence: conf,
                                       specificMatch: specific, calleeScore: cs, ambiguous: s.ambiguous)
            c.callerScore = rs; c.stringScore = ss; c.kind = kind; c.similarity = sim
            if let e = best[s.name], e.confidence >= conf { continue }
            best[s.name] = c
        }
        var list = best.values.sorted { $0.confidence != $1.confidence ? $0.confidence > $1.confidence : $0.name < $1.name }
        // Several names share these hashes: only strictly better context agreement (callees,
        // callers, strings) decides.
        func evidence(_ c: SignatureCandidate) -> Double { 0.5 * c.calleeScore + 0.3 * c.callerScore + 0.2 * c.stringScore }
        if list.count > 1 {
            let top = list[0], second = list[1]
            let decided = (evidence(top) > evidence(second) + 0.08 && top.confidence > second.confidence)
                || (top.kind == .fuzzy && top.similarity >= second.similarity + 0.12)
            for i in list.indices {
                list[i].ambiguous = true
                if decided && i == 0 { list[i].confidence = max(0, list[i].confidence - 0.1) }
                else { list[i].confidence = min(list[i].confidence, 0.3) }
            }
            if decided { list[0].ambiguous = false }
        }
        return list
    }

    /// Match the functions of `program` against `index`. Up to 8 rounds: names found in one
    /// round serve as callee evidence for their callers in the next. Does not modify the program.
    public static func match(program: Program, index: SignatureIndex, options: SignatureMatchOptions = .init(),
                             only addresses: Set<Address>? = nil) -> (matches: [SignatureMatch], considered: Int, hashed: Int) {
        var names = FunctionHasher.knownNames(program)
        var all: [FunctionInfo] = []
        var targets = Set<Address>()
        var previous: [Address: String] = [:]
        for f in program.functions() where f.kind != .importStub {
            all.append(f)
            guard f.instructionCount >= options.minInstructions else { continue }
            if let addresses, !addresses.contains(f.address) { continue }
            let sym = program.symbol(at: f.address)
            if options.onlyUnnamed, SignatureCreator.realName(sym) != nil { continue }
            previous[f.address] = sym?.displayName ?? f.address.hex
            targets.insert(f.address)
        }
        if !options.onlyUnnamed {
            // Hide the targets' own names so they do not vote for themselves.
            for a in targets { names.removeValue(forKey: a) }
        }
        // Hash everything once (callee hashes need the callees), then keep targets with candidates.
        let everything = FunctionHasher.hashAll(program, functions: all, names: names)
        var fullHashes: [Address: UInt64] = [:]
        fullHashes.reserveCapacity(everything.count)
        for h in everything { fullHashes[h.address] = h.fullHash }
        let hashes = everything.filter { h in
            targets.contains(h.address) && (index.contains(fullHash: h.fullHash) || (options.fuzzy && h.instructionCount >= 10))
        }
        var result: [Address: (SignatureCandidate, [SignatureCandidate])] = [:]
        // Propagate: names recognised in one round become callee evidence for their callers
        // and caller evidence for their callees in the next.
        var learned: [Address: String] = [:]
        var dependents: [Address: [Int]] = [:]
        for (i, h) in hashes.enumerated() {
            for c in Set(h.callees + h.callers) where c != h.address { dependents[c, default: []].append(i) }
        }
        var work = Array(hashes.indices)
        // Many targets share a body and evidence (thunks, outlined copies): rank once.
        var memo: [RankKey: [SignatureCandidate]] = [:]
        for _ in 0..<8 where !work.isEmpty {
            var fresh: [Address] = []
            for i in work {
                let h = hashes[i]
                let ctx = context(h, names: names, hashes: fullHashes)
                let key = RankKey(fullHash: h.fullHash, specificHash: h.specificHash, looseHash: h.looseHash, minhash: h.minhash, size: h.size,
                                  instructionCount: h.instructionCount, calleeCount: h.calleeCount, context: ctx)
                let c: [SignatureCandidate]
                if let cached = memo[key] { c = cached } else {
                    c = candidates(for: h, context: ctx, index: index, options: options)
                    memo[key] = c
                }
                guard let top = c.first else { continue }
                result[h.address] = (top, Array(c.dropFirst().prefix(8)))
                if !top.ambiguous, top.confidence >= options.minConfidence, learned[h.address] == nil {
                    let n = Demangler.stripUnderscore(top.name)
                    learned[h.address] = n
                    names[h.address] = n
                    fresh.append(h.address)
                }
            }
            // Only callers and callees of newly named functions can change.
            var next = Set<Int>()
            for a in fresh { for i in dependents[a] ?? [] where learned[hashes[i].address] == nil { next.insert(i) } }
            work = next.sorted()
        }
        func r3(_ x: Double) -> Double { (x * 1000).rounded() / 1000 }
        var matches = result.keys.sorted().map { a -> SignatureMatch in
            let (top, rest) = result[a]!
            let status: SignatureMatch.Status = top.ambiguous ? .ambiguous
                : top.confidence < options.minConfidence ? .belowThreshold : .wouldApply
            var reason = switch top.kind {
            case .exact: top.specificMatch ? "full+specific hash" : "full hash only"
            case .loose: "register-tolerant hash"
            case .fuzzy: String(format: "fuzzy (MinHash %.2f)", top.similarity)
            }
            reason += String(format: ", callees %.2f, callers %.2f, strings %.2f", top.calleeScore, top.callerScore, top.stringScore)
            if top.ambiguous { reason += ", ambiguous between \(([top] + rest).prefix(4).map(\.name).joined(separator: ", "))" }
            return SignatureMatch(address: a, previousName: previous[a] ?? a.hex, name: appliedName(top.name), symbol: top.name, library: top.library,
                                  version: top.version, confidence: r3(top.confidence),
                                  specificMatch: top.specificMatch, calleeScore: r3(top.calleeScore), callerScore: r3(top.callerScore),
                                  stringScore: r3(top.stringScore), kind: top.kind, similarity: r3(top.similarity),
                                  reason: reason, alternatives: rest.prefix(8).map { appliedName($0.name) }, status: status)
        }
        resolveTwins(&matches)
        return (matches, targets.count, hashes.count)
    }

    /// Several targets want the same name (identical code, one signature): call context picks
    /// the one whose callers and strings agree best; without a clear winner all stay ambiguous.
    static func resolveTwins(_ matches: inout [SignatureMatch]) {
        var byName: [String: [Int]] = [:]
        for (i, m) in matches.enumerated() where m.status == .wouldApply { byName[m.name, default: []].append(i) }
        for name in byName.keys.sorted() {
            guard let ids = byName[name], ids.count > 1 else { continue }
            func ctx(_ m: SignatureMatch) -> Double { 0.5 * m.calleeScore + 0.35 * m.callerScore + 0.15 * m.stringScore }
            let ranked = ids.sorted { ctx(matches[$0]) != ctx(matches[$1]) ? ctx(matches[$0]) > ctx(matches[$1]) : matches[$0].address < matches[$1].address }
            let decided = ctx(matches[ranked[0]]) > ctx(matches[ranked[1]]) + 0.08
            for (k, i) in ranked.enumerated() where !(decided && k == 0) {
                matches[i].status = .ambiguous
                matches[i].reason += decided ? ", a twin with better call context took the name" : ", \(ids.count) functions with identical code want this name"
            }
        }
    }

    /// Match and (unless `dryRun`) rename through `program.apply(.rename)`, one undoable edit
    /// per function.
    public static func apply(program: Program, database: SignatureDatabase, options: SignatureMatchOptions = .init()) -> SignatureApplyReport {
        let start = Date()
        let arch = SignatureArchitecture.family(program.image.architecture)
        let index = database.index(architecture: arch)
        var (matches, considered, hashed) = match(program: program, index: index, options: options)
        var used = Set<String>()
        for i in matches.indices where matches[i].status == .wouldApply {
            let name = matches[i].name
            let addr = matches[i].address
            if let existing = program.resolve(name), existing != addr, AddressParser.parse(name) == nil {
                matches[i].status = .nameInUse; continue
            }
            if used.contains(name) { matches[i].status = .nameInUse; continue }
            used.insert(name)
            if program.name(at: addr) == name { matches[i].status = .unchanged; continue }
            if !options.dryRun {
                program.apply(options.asUserNames ? .rename(addr, name) : Program.signatureName(addr, matches[i].symbol))
                matches[i].status = .applied
            }
        }
        return SignatureApplyReport(
            database: database.url.path, architecture: arch, considered: considered, hashed: hashed,
            matched: matches.filter { $0.status != .belowThreshold && $0.status != .ambiguous }.count,
            applied: matches.filter { $0.status == .applied || $0.status == .wouldApply }.count,
            ambiguous: matches.filter { $0.status == .ambiguous }.count,
            belowThreshold: matches.filter { $0.status == .belowThreshold }.count,
            dryRun: options.dryRun, elapsed: Date().timeIntervalSince(start), matches: matches)
    }
}
