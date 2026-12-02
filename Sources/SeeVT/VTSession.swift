public import SeeCore
public import SeeAnalysis
public import Foundation
import SeeDiff
import SeeTypes
import Synchronization

/// A Version Tracking session between an annotated source program and a destination program
/// (usually a newer build). Correlators propose matches; accepted matches let their markup
/// (names, signatures, locals, comments, bookmarks, labels, types) be applied to the
/// destination, each application one undo step there. The state is plain `Codable` data
/// (`VTSessionState`) saved as a `.seevt` JSON file.
///
/// Thread-safe: all state sits behind one mutex; correlation and markup generation run
/// outside it.
public final class VTSession: @unchecked Sendable {
    public let source: Program
    public let destination: Program
    private let state: Mutex<VTSessionState>
    private let caches = Mutex<Caches>(Caches())

    struct Caches {
        var sourceIndex: (revision: Int, index: Markup.SourceIndex)?
        var fingerprints: (revS: Int, revD: Int, s: FunctionFingerprints, d: FunctionFingerprints)?
    }

    public init(source: Program, destination: Program, state: VTSessionState) {
        self.source = source
        self.destination = destination
        self.state = Mutex(state)
    }

    public convenience init(source: Program, destination: Program, name: String? = nil) {
        let st = VTSessionState(name: name ?? "\(source.url.lastPathComponent) → \(destination.url.lastPathComponent)",
                                source: VTProgramReference(path: source.url.path, architecture: source.image.architecture.rawValue),
                                destination: VTProgramReference(path: destination.url.path, architecture: destination.image.architecture.rawValue))
        self.init(source: source, destination: destination, state: st)
    }

    /// A copy of the persisted state.
    public var snapshot: VTSessionState { state.withLock { $0 } }
    public var name: String { state.withLock { $0.name } }

    public func setReferences(source: VTProgramReference, destination: VTProgramReference) {
        state.withLock { $0.source = source; $0.destination = destination }
    }

    // MARK: Matches

    public var matches: [VTMatch] { state.withLock { $0.matches } }
    public func match(_ id: Int) -> VTMatch? { state.withLock { s in s.matches.first { $0.id == id } } }

    /// Effective status: an available match sharing its source or destination with an accepted
    /// match is blocked.
    public func status(of m: VTMatch) -> VTMatchStatus { statuses()[m.id] ?? m.stored }

    public func statuses() -> [Int: VTMatchStatus] {
        let ms = matches
        var acceptedS = Set<Address>(), acceptedD = Set<Address>()
        for m in ms where m.stored == .accepted { acceptedS.insert(m.source); acceptedD.insert(m.destination) }
        var out: [Int: VTMatchStatus] = [:]
        for m in ms {
            out[m.id] = m.stored == .available && (acceptedS.contains(m.source) || acceptedD.contains(m.destination)) ? .blocked : m.stored
        }
        return out
    }

    /// Ids of other non-rejected matches of the same kind that share the source or destination.
    public func conflicts() -> [Int: [Int]] {
        let ms = matches.filter { $0.stored != .rejected }
        var bySource: [String: [Int]] = [:], byDest: [String: [Int]] = [:]
        for m in ms {
            bySource["\(m.kind.rawValue)\(m.source)", default: []].append(m.id)
            byDest["\(m.kind.rawValue)\(m.destination)", default: []].append(m.id)
        }
        var out: [Int: [Int]] = [:]
        for m in ms {
            let others = Set((bySource["\(m.kind.rawValue)\(m.source)"] ?? []) + (byDest["\(m.kind.rawValue)\(m.destination)"] ?? [])).subtracting([m.id])
            if !others.isEmpty { out[m.id] = others.sorted() }
        }
        return out
    }

    public func summary() -> VTSummary {
        let ms = matches, st = statuses(), cf = conflicts()
        var s = VTSummary()
        s.matches = ms.count
        for m in ms {
            if m.kind == .function { s.functionMatches += 1 } else { s.dataMatches += 1 }
            switch st[m.id] ?? m.stored {
            case .accepted: s.accepted += 1
            case .rejected: s.rejected += 1
            case .blocked: s.blocked += 1
            case .available: s.available += 1
            }
            if cf[m.id] != nil { s.conflicted += 1 }
            s.markupApplied += m.applied.count
            for c in m.correlators { s.perCorrelator[c.rawValue, default: 0] += 1 }
        }
        return s
    }

    // MARK: Correlation

    func fingerprints() -> (FunctionFingerprints, FunctionFingerprints) {
        let rs = source.revision, rd = destination.revision
        if let f = caches.withLock({ $0.fingerprints }), f.revS == rs, f.revD == rd { return (f.s, f.d) }
        let s = FunctionFingerprints.extract(source)
        let d = source === destination ? s : FunctionFingerprints.extract(destination)
        caches.withLock { $0.fingerprints = (rs, rd, s, d) }
        return (s, d)
    }

    /// Run correlators and merge their proposals into the match table. Returns the number of
    /// new matches and how many each correlator proposed.
    @discardableResult
    public func correlate(_ correlators: [VTCorrelator] = VTCorrelator.defaults) -> (added: Int, proposed: [VTCorrelator: Int]) {
        let (fs, fd) = fingerprints()
        var proposals: [VTProposal] = []
        var proposed: [VTCorrelator: Int] = [:]
        for c in correlators {
            let ps: [VTProposal] = switch c {
            case .exactBytes: Correlators.exactBytes(source, destination)
            case .exactInstructions: Correlators.exactInstructions(source, destination, fs, fd)
            case .symbolName: Correlators.symbolName(source, destination)
            case .dataMatch: Correlators.dataMatch(source, destination)
            case .seeDiff: Correlators.seeDiff(source, destination)
            case .referencePropagation:
                Correlators.referencePropagation(source, destination, accepted: matches.filter { $0.stored == .accepted })
            }
            proposed[c] = ps.count
            proposals += ps
        }
        let added = merge(proposals, fs, fd)
        state.withLock { s in
            for c in correlators where !s.correlatorsRun.contains(c) { s.correlatorsRun.append(c) }
            s.modified = Date()
        }
        return (added, proposed)
    }

    private func label(_ p: Program, _ a: Address) -> String { p.symbol(at: a)?.displayName ?? p.label(for: a) }

    private func length(_ p: Program, _ kind: VTMatchKind, _ a: Address) -> Int {
        switch kind {
        case .function: p.function(at: a)?.instructionCount ?? 0
        case .data: p.string(at: a)?.length ?? 0
        }
    }

    /// Fold proposals into the table: a known pair gains the correlator (and the better
    /// confidence); a new pair becomes an available match.
    private func merge(_ proposals: [VTProposal], _ fs: FunctionFingerprints, _ fd: FunctionFingerprints) -> Int {
        // Compute names/similarities outside the lock.
        struct Row { var p: VTProposal; var sim: Double; var nameS: String; var nameD: String; var lenS: Int; var lenD: Int }
        let rows: [Row] = proposals.map { p in
            let sim = p.similarity ?? (p.kind == .function ? (fs.similarity(p.source, fd, p.destination) ?? 0) : 1)
            return Row(p: p, sim: sim, nameS: label(source, p.source), nameD: label(destination, p.destination),
                       lenS: length(source, p.kind, p.source), lenD: length(destination, p.kind, p.destination))
        }
        return state.withLock { s -> Int in
            var index: [String: Int] = [:]
            for (i, m) in s.matches.enumerated() { index["\(m.kind.rawValue):\(m.source):\(m.destination)"] = i }
            var added = 0
            for r in rows {
                let key = "\(r.p.kind.rawValue):\(r.p.source):\(r.p.destination)"
                // Confidence grows with similarity for the code correlators that are not exact.
                let conf = r.p.correlator == .referencePropagation || r.p.correlator == .symbolName
                    ? min(0.99, r.p.confidence * (0.6 + 0.4 * r.sim) + (r.sim >= 1 ? 0.05 : 0)) : r.p.confidence
                if let i = index[key] {
                    guard !s.matches[i].correlators.contains(r.p.correlator) else { continue }
                    s.matches[i].correlators.append(r.p.correlator)
                    // Independent correlators agreeing: combine as a noisy-OR (exact evidence stays 1).
                    let old = s.matches[i].confidence
                    s.matches[i].confidence = old >= 1 || conf >= 1 ? 1 : min(0.99, 1 - (1 - old) * (1 - conf))
                    s.matches[i].similarity = max(s.matches[i].similarity, r.sim)
                } else {
                    let m = VTMatch(id: s.nextID, kind: r.p.kind, source: r.p.source, destination: r.p.destination,
                                    sourceName: r.nameS, destinationName: r.nameD, correlators: [r.p.correlator],
                                    similarity: r.sim, confidence: conf, stored: .available,
                                    sourceLength: r.lenS, destinationLength: r.lenD, applied: [])
                    s.nextID += 1
                    index[key] = s.matches.count
                    s.matches.append(m)
                    added += 1
                }
            }
            if added > 0 { s.matches.sort { ($0.kind == .function ? 0 : 1, $0.source, $0.destination) < ($1.kind == .function ? 0 : 1, $1.source, $1.destination) } }
            return added
        }
    }

    // MARK: Accept / reject

    public enum Decision: String, Sendable, CaseIterable { case accept, reject, clear }

    /// Set the status of matches. Accepting a match that is blocked (another accepted match
    /// shares its source or destination) fails for that match. Returns the ids changed and
    /// the ids refused with a reason.
    @discardableResult
    public func decide(_ ids: [Int], _ decision: Decision) -> (changed: [Int], refused: [Int: String]) {
        state.withLock { s in
            var changed: [Int] = [], refused: [Int: String] = [:]
            var acceptedS: [String: Int] = [:], acceptedD: [String: Int] = [:]
            for m in s.matches where m.stored == .accepted {
                acceptedS["\(m.kind.rawValue)\(m.source)"] = m.id
                acceptedD["\(m.kind.rawValue)\(m.destination)"] = m.id
            }
            for id in ids {
                guard let i = s.matches.firstIndex(where: { $0.id == id }) else { refused[id] = "no such match"; continue }
                let m = s.matches[i]
                let ks = "\(m.kind.rawValue)\(m.source)", kd = "\(m.kind.rawValue)\(m.destination)"
                switch decision {
                case .accept:
                    if m.stored == .accepted { continue }
                    if let other = acceptedS[ks] ?? acceptedD[kd], other != id { refused[id] = "blocked by accepted match \(other)"; continue }
                    s.matches[i].stored = .accepted
                    acceptedS[ks] = id; acceptedD[kd] = id
                case .reject:
                    if m.stored == .rejected { continue }
                    if m.stored == .accepted { acceptedS[ks] = nil; acceptedD[kd] = nil }
                    s.matches[i].stored = .rejected
                case .clear:
                    if m.stored == .available { continue }
                    if m.stored == .accepted { acceptedS[ks] = nil; acceptedD[kd] = nil }
                    s.matches[i].stored = .available
                }
                changed.append(id)
            }
            if !changed.isEmpty { s.modified = Date() }
            return (changed, refused)
        }
    }

    /// Accept available matches greedily, best confidence first, skipping any that would be
    /// blocked. `uniqueOnly` also skips matches that have any conflict at all.
    @discardableResult
    public func autoAccept(minConfidence: Double = 0.9, minSimilarity: Double = 0, uniqueOnly: Bool = false,
                           kinds: Set<VTMatchKind> = Set(VTMatchKind.allCases)) -> [Int] {
        let cf = uniqueOnly ? conflicts() : [:]
        let candidates = matches.filter {
            $0.stored == .available && kinds.contains($0.kind) && $0.confidence >= minConfidence && $0.similarity >= minSimilarity && cf[$0.id] == nil
        }.sorted { ($0.confidence, $0.similarity, -$0.id) > ($1.confidence, $1.similarity, -$1.id) }
        var accepted: [Int] = []
        for m in candidates { accepted += decide([m.id], .accept).changed }
        return accepted
    }

    // MARK: Markup

    func sourceIndex() -> Markup.SourceIndex {
        let rev = source.annotationRevision
        if let c = caches.withLock({ $0.sourceIndex }), c.revision == rev { return c.index }
        let idx = Markup.SourceIndex(source)
        caches.withLock { $0.sourceIndex = (rev, idx) }
        return idx
    }

    /// The markup items of a match, with their status against the destination.
    public func markup(for id: Int) -> [VTMarkupItem] {
        guard let m = match(id) else { return [] }
        return Markup.items(for: m, source: source, destination: destination, index: sourceIndex())
    }

    public struct ApplyResult: Sendable {
        public var applied: [VTMarkupItem] = []
        public var skipped: [VTMarkupItem] = []
        /// The inverse edit on the destination's undo stack (nil when nothing was applied).
        public var undoEdit: Edit?
    }

    /// Apply markup of accepted matches to the destination as one undo step. `itemIDs`
    /// restricts to those items; `kinds` to those kinds. Conflicting items (the destination
    /// has a different user value) are skipped unless `overwrite`. `dryRun` returns what would
    /// be applied without changing anything.
    public func applyMarkup(matchIDs: [Int], kinds: Set<VTMarkupKind> = Set(VTMarkupKind.allCases), itemIDs: Set<String>? = nil,
                            overwrite: Bool = false, dryRun: Bool = false, requireAccepted: Bool = true) -> ApplyResult {
        var result = ApplyResult()
        var perMatch: [Int: [String]] = [:]
        let st = statuses()
        for id in matchIDs {
            guard let m = match(id) else { continue }
            if requireAccepted, st[id] != .accepted { continue }
            for it in markup(for: id) where kinds.contains(it.kind) && (itemIDs == nil || itemIDs!.contains(it.id)) {
                if it.status == .new || (overwrite && it.status == .conflict) {
                    result.applied.append(it)
                    perMatch[m.id, default: []].append(it.id)
                } else {
                    result.skipped.append(it)
                }
            }
        }
        guard !dryRun, !result.applied.isEmpty else { return result }
        let edits = Markup.edits(for: result.applied, source: source, destination: destination)
        _ = TypeArchive.forProgram(destination) // installs the "types" edit handler
        result.undoEdit = destination.applyBatch(edits, anchor: result.applied.first?.destinationAddress ?? 0)
        state.withLock { s in
            for (id, items) in perMatch {
                guard let i = s.matches.firstIndex(where: { $0.id == id }) else { continue }
                s.matches[i].applied = Array(Set(s.matches[i].applied).union(items)).sorted()
            }
            s.modified = Date()
        }
        return result
    }

    // MARK: Persistence

    public func save(to url: URL) throws(SeeError) {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        do { try enc.encode(snapshot).write(to: url, options: .atomic) }
        catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
    }

    public static func loadState(from url: URL) throws(SeeError) -> VTSessionState {
        let data: Data
        do { data = try Data(contentsOf: url) } catch { throw .notFound("no version tracking session at \(url.path)") }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let st: VTSessionState
        do { st = try dec.decode(VTSessionState.self, from: data) } catch { throw .malformed("\(url.lastPathComponent) is not a version tracking session: \(error.localizedDescription)") }
        guard st.version <= VTSessionState.formatVersion else { throw .malformed("\(url.lastPathComponent) was written by a newer version of See") }
        return st
    }
}
