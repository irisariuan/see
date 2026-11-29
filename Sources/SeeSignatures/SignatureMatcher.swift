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
        case .importStub, .auto: return nil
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
            return FunctionSignature(name: n, fullHash: h.fullHash, specificHash: h.specificHash, size: h.size,
                                     instructionCount: h.instructionCount, calleeCount: h.calleeCount, calleeNames: h.calleeNames,
                                     calleeHashes: h.calleeHashes, library: options.library, version: options.version, architecture: arch)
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

    public init(minConfidence: Double = 0.5, onlyUnnamed: Bool = true, minInstructions: Int = 3, dryRun: Bool = false) {
        self.minConfidence = minConfidence
        self.onlyUnnamed = onlyUnnamed
        self.minInstructions = minInstructions
        self.dryRun = dryRun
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

    /// Rank candidates for one hashed function.
    public static func candidates(for h: FunctionHash, index: SignatureIndex, names: [Address: String],
                                  hashes: [Address: UInt64] = [:]) -> [SignatureCandidate] {
        candidates(for: h, evidence: evidence(h, names: names, hashes: hashes), index: index)
    }

    static func evidence(_ h: FunctionHash, names: [Address: String], hashes: [Address: UInt64]) -> [CalleeEvidence] {
        Set(h.callees).subtracting([h.address]).map { CalleeEvidence(name: names[$0], fullHash: hashes[$0]) }
            .sorted { ($0.name ?? "", $0.fullHash ?? 0) < ($1.name ?? "", $1.fullHash ?? 0) }
    }

    /// Everything candidate ranking depends on; identical keys give identical candidates.
    struct RankKey: Hashable {
        var fullHash: UInt64, specificHash: UInt64, size: Int, instructionCount: Int, calleeCount: Int
        var evidence: [CalleeEvidence]
    }

    static func candidates(for h: FunctionHash, evidence: [CalleeEvidence], index: SignatureIndex) -> [SignatureCandidate] {
        let (pool, specific) = index.pool(fullHash: h.fullHash, specificHash: h.specificHash)
        guard !pool.isEmpty else { return [] }
        // Best signature per distinct name.
        var best: [String: SignatureCandidate] = [:]
        for e in pool {
            let s = e.signature
            let cs = calleeScore(e, target: evidence, targetCalleeCount: h.calleeCount)
            var conf = (specific ? 0.85 : 0.6) + 0.3 * (cs - 0.5)
            if h.instructionCount < 6 { conf -= 0.15 } else if h.instructionCount < 10 { conf -= 0.05 }
            if s.size != h.size { conf -= 0.1 }
            conf = min(1, max(0, conf))
            let c = SignatureCandidate(name: s.name, library: s.library, version: s.version, confidence: conf,
                                       specificMatch: specific, calleeScore: cs, ambiguous: s.ambiguous)
            if let e = best[s.name], e.confidence >= conf { continue }
            best[s.name] = c
        }
        var list = best.values.sorted { $0.confidence != $1.confidence ? $0.confidence > $1.confidence : $0.name < $1.name }
        // Several names share these hashes: only a strictly better callee agreement decides.
        if list.count > 1 {
            let top = list[0], second = list[1]
            let decided = top.calleeScore > second.calleeScore + 0.15 && top.confidence > second.confidence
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
        let hashes = everything.filter { targets.contains($0.address) && index.contains(fullHash: $0.fullHash) }
        var result: [Address: (SignatureCandidate, [SignatureCandidate])] = [:]
        // Propagate: names recognised in one round become callee evidence in the next.
        var learned: [Address: String] = [:]
        var callers: [Address: [Int]] = [:]
        for (i, h) in hashes.enumerated() { for c in Set(h.callees) where c != h.address { callers[c, default: []].append(i) } }
        var work = Array(hashes.indices)
        // Many targets share a body and callee evidence (thunks, outlined copies): rank once.
        var memo: [RankKey: [SignatureCandidate]] = [:]
        for _ in 0..<8 where !work.isEmpty {
            var fresh: [Address] = []
            for i in work {
                let h = hashes[i]
                let ev = evidence(h, names: names, hashes: fullHashes)
                let key = RankKey(fullHash: h.fullHash, specificHash: h.specificHash, size: h.size,
                                  instructionCount: h.instructionCount, calleeCount: h.calleeCount, evidence: ev)
                let c: [SignatureCandidate]
                if let cached = memo[key] { c = cached } else {
                    c = candidates(for: h, evidence: ev, index: index)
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
            // Only callers of newly named functions can change.
            var next = Set<Int>()
            for a in fresh { for i in callers[a] ?? [] where learned[hashes[i].address] == nil { next.insert(i) } }
            work = next.sorted()
        }
        let matches = result.keys.sorted().map { a -> SignatureMatch in
            let (top, rest) = result[a]!
            let status: SignatureMatch.Status = top.ambiguous ? .ambiguous
                : top.confidence < options.minConfidence ? .belowThreshold : .wouldApply
            var reason = top.specificMatch ? "full+specific hash" : "full hash only"
            reason += String(format: ", callees %.2f", top.calleeScore)
            if top.ambiguous { reason += ", ambiguous between \(([top] + rest).prefix(4).map(\.name).joined(separator: ", "))" }
            return SignatureMatch(address: a, previousName: previous[a] ?? a.hex, name: appliedName(top.name), symbol: top.name, library: top.library,
                                  version: top.version, confidence: (top.confidence * 1000).rounded() / 1000,
                                  specificMatch: top.specificMatch, calleeScore: (top.calleeScore * 1000).rounded() / 1000,
                                  reason: reason, alternatives: rest.prefix(8).map { appliedName($0.name) }, status: status)
        }
        return (matches, targets.count, hashes.count)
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
                program.apply(.rename(addr, name))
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
