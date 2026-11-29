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
        var eligible: [FunctionInfo] = []
        var named: [Address: String] = [:]
        var unnamed = 0, small = 0, total = 0
        for f in program.functions() where f.kind != .importStub {
            total += 1
            guard let n = realName(program.symbol(at: f.address)) else { unnamed += 1; continue }
            guard f.instructionCount >= options.minInstructions, Int(f.byteSize) >= options.minBytes else { small += 1; continue }
            eligible.append(f)
            named[f.address] = n
        }
        let hashes = FunctionHasher.hashAll(program, functions: eligible)
        let sigs = hashes.compactMap { h -> FunctionSignature? in
            guard let n = named[h.address] else { return nil }
            return FunctionSignature(name: n, fullHash: h.fullHash, specificHash: h.specificHash, size: h.size,
                                     instructionCount: h.instructionCount, calleeCount: h.calleeCount, calleeNames: h.calleeNames,
                                     library: options.library, version: options.version, architecture: arch)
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

    static func calleeScore(signature: [String], known: Set<String>, unknownTargetCallees: Int, signatureCalleeCount: Int, targetCalleeCount: Int) -> Double {
        let d = Set(signature)
        if d.isEmpty && known.isEmpty {
            // No naming evidence: callee counts must at least agree.
            return signatureCalleeCount == targetCalleeCount ? 0.5 : 0.25
        }
        let agree = d.intersection(known).count
        let conflict = known.subtracting(d).count
        let missing = d.subtracting(known).count
        // A signature callee the target cannot name yet (unnamed sub_) is weak negative evidence.
        let denom = Double(agree) + Double(conflict) + 0.5 * Double(missing)
        var s = denom > 0 ? Double(agree) / denom : 0.5
        if signatureCalleeCount != targetCalleeCount { s *= 0.8 }
        return s
    }

    /// Rank candidates for one hashed function.
    public static func candidates(for h: FunctionHash, index: SignatureIndex, names: [Address: String]) -> [SignatureCandidate] {
        let pool = index.candidates(fullHash: h.fullHash)
        guard !pool.isEmpty else { return [] }
        var known = Set<String>()
        var unknown = 0
        for c in Set(h.callees) where c != h.address {
            if let n = names[c] { known.insert(n) } else { unknown += 1 }
        }
        // Best signature per distinct name.
        var best: [String: SignatureCandidate] = [:]
        let anySpecific = pool.contains { $0.specificHash == h.specificHash }
        for s in pool {
            let specific = s.specificHash == h.specificHash
            // Once something matches the specific hash, full-only matches are noise.
            if anySpecific && !specific { continue }
            let cs = calleeScore(signature: s.calleeNames, known: known, unknownTargetCallees: unknown,
                                 signatureCalleeCount: s.calleeCount, targetCalleeCount: h.calleeCount)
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
            let decided = top.calleeScore > second.calleeScore + 0.2 && top.confidence > second.confidence
            for i in list.indices {
                list[i].ambiguous = true
                if decided && i == 0 { list[i].confidence = max(0, list[i].confidence - 0.1) }
                else { list[i].confidence = min(list[i].confidence, 0.3) }
            }
            if decided { list[0].ambiguous = false }
        }
        return list
    }

    /// Match the functions of `program` against `index`. Two rounds: names found in the first
    /// round serve as callee evidence in the second. Does not modify the program.
    public static func match(program: Program, index: SignatureIndex, options: SignatureMatchOptions = .init(),
                             only addresses: Set<Address>? = nil) -> (matches: [SignatureMatch], considered: Int, hashed: Int) {
        var names = FunctionHasher.knownNames(program)
        var targets: [FunctionInfo] = []
        var previous: [Address: String] = [:]
        for f in program.functions() where f.kind != .importStub && f.instructionCount >= options.minInstructions {
            if let addresses, !addresses.contains(f.address) { continue }
            let sym = program.symbol(at: f.address)
            if options.onlyUnnamed, SignatureCreator.realName(sym) != nil { continue }
            previous[f.address] = sym?.displayName ?? f.address.hex
            targets.append(f)
        }
        if !options.onlyUnnamed {
            // Hide the targets' own names so they do not vote for themselves.
            for f in targets { names.removeValue(forKey: f.address) }
        }
        let hashes = FunctionHasher.hashAll(program, functions: targets, names: names).filter { !index.candidates(fullHash: $0.fullHash).isEmpty }
        var result: [Address: (SignatureCandidate, [SignatureCandidate])] = [:]
        for round in 0..<2 {
            var learned: [Address: String] = [:]
            for h in hashes {
                let c = candidates(for: h, index: index, names: names)
                guard let top = c.first else { continue }
                result[h.address] = (top, Array(c.dropFirst()))
                if round == 0, !top.ambiguous, top.confidence >= options.minConfidence {
                    learned[h.address] = Demangler.stripUnderscore(top.name)
                }
            }
            if learned.isEmpty { break }
            names.merge(learned) { a, _ in a }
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
