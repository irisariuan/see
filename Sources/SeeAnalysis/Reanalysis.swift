public import SeeCore
public import Foundation

// MARK: Re-runs

/// What a re-run (Re-analyze, one-shot, scoped) did.
public struct AnalysisRunReport: Sendable, Codable {
    public struct Changes: Sendable, Codable, Hashable {
        public var functionsAdded = 0
        public var functionsRemoved = 0
        public var functionsChanged = 0
        public var names = 0
        /// Instruction sites whose outgoing references changed.
        public var referenceSites = 0
        public var strings = 0
        public var isEmpty: Bool { self == Changes() }
    }
    /// Analyzer ids that ran, in order.
    public var analyzers: [String]
    public var scope: String
    public var oneShot: Bool
    public var cancelled: Bool
    public var changes: Changes
    /// Whether the run was recorded as one undo step (false when nothing changed, or when the
    /// change was too large to keep in the history).
    public var undoable: Bool
    public var notes: [String]
    public var profile: AnalysisProfile
}

extension Analyzer {
    /// Re-run analysis on a program that was analysed before, keeping user edits (names,
    /// comments, types, bookmarks, functions the user defined or undefined), and record what
    /// changed as one undo step. Cancelling stops between work chunks; what was done so far is
    /// kept and is undoable too.
    @concurrent
    public func reanalyze() async -> AnalysisRunReport {
        let flag = CancellationFlag()
        return await withTaskCancellationHandler { reanalyze(cancel: flag) } onCancel: { flag.cancel() }
    }

    func reanalyze(cancel: CancellationFlag) -> AnalysisRunReport {
        program.beginAnalysis()
        defer { program.endAnalysis() }
        let before = program.analysisSnapshot()
        let (ctx, profile) = runReporting(cancel: cancel)
        let after = program.analysisSnapshot()
        let undo = AnalysisDelta(restoring: before, from: after)
        var undoable = false
        if !undo.isEmpty, undo.entryCount <= AnalysisDelta.maxUndoEntries, let payload = undo.payload(),
           payload.count <= AnalysisDelta.maxUndoBytes {
            program.recordUndo(.external(domain: AnalysisDelta.domain, address: undo.firstAddress ?? 0, payload: payload))
            undoable = true
        }
        let scopeText: String = switch scope {
        case .program: "program"
        case .ranges(let rs): rs.map { "\($0.lowerBound.hex)-\($0.upperBound.hex)" }.joined(separator: ",")
        }
        return AnalysisRunReport(analyzers: ctx.plannedIDs.isEmpty ? [] : plan.map(\.id), scope: scopeText, oneShot: only != nil,
                                 cancelled: profile.cancelled, changes: undo.changes(before: before), undoable: undoable,
                                 notes: ctx.notes.withLock { $0 }, profile: profile)
    }
}

// MARK: Program support for analyzers and re-runs

extension Program {
    /// The current automatic names (copy-on-write; cheap).
    func autoNamesSnapshot() -> [Address: NamedAddress] { state.withLock { $0.autoNames } }

    /// Replace automatic names at these addresses.
    func replaceAutoNames(_ names: [NamedAddress]) {
        state.withLock { s in
            for n in names { s.autoNames[n.address] = n }
            s.invalidateNameLookup()
            s.revision += 1
        }
    }

    /// Add references to the index (duplicates are skipped).
    public func addXRefs(_ refs: [XRef]) {
        guard !refs.isEmpty else { return }
        state.withLock { s in
            for r in refs where s.xrefsFrom[r.from]?.contains(r) != true {
                s.xrefsFrom[r.from, default: []].append(r)
                s.xrefsTo[r.to, default: []].append(r)
            }
            s.revision += 1
        }
    }

    /// Drop every reference from `sites`, then add `refs`.
    func replaceXRefs(from sites: Set<Address>, with refs: [XRef]) {
        state.withLock { s in
            for site in sites {
                guard let old = s.xrefsFrom.removeValue(forKey: site) else { continue }
                for r in old {
                    s.xrefsTo[r.to]?.removeAll { $0.from == site }
                    if s.xrefsTo[r.to]?.isEmpty == true { s.xrefsTo.removeValue(forKey: r.to) }
                }
            }
            for r in refs where s.xrefsFrom[r.from]?.contains(r) != true {
                s.xrefsFrom[r.from, default: []].append(r)
                s.xrefsTo[r.to, default: []].append(r)
            }
            s.revision += 1
        }
    }

    /// Patched bytes in string sections: re-read the strings around them, replace the old ones
    /// in each window and their automatic labels. Returns true when the strings changed.
    @discardableResult
    func rescanStrings(around ranges: [Range<Address>]) -> Bool {
        let scans = ranges.compactMap { StringFinder.rescan($0, image: image) }
        guard !scans.isEmpty else { return false }
        let before = strings()
        let inWindow = { (a: Address) in scans.contains { $0.window.contains(a) } }
        let removed = before.filter { inWindow($0.address) }
        let found = scans.flatMap(\.strings)
        guard Set(removed) != Set(found) else { return false }
        commitStrings(before.filter { !inWindow($0.address) } + found)
        state.withLock { s in
            for old in removed where s.autoNames[old.address]?.source == .auto && s.autoNames[old.address]?.isFunction == false {
                s.autoNames.removeValue(forKey: old.address)
            }
            s.invalidateNameLookup()
        }
        let labels = StringFinder.labels(for: found)
        addAutoNames(zip(found, labels).map { NamedAddress(address: $0.address, name: $1, displayName: $1, source: .auto, isFunction: false) })
        return true
    }

    /// Replace the strings inside `scope` with `found` (strings outside it stay).
    func replaceStrings(in scope: AnalysisScope, with found: [StringLiteral]) {
        let kept = strings().filter { !scope.contains($0.address) }
        commitStrings(kept + found)
    }

    func removeFunctions(_ addrs: Set<Address>) {
        guard !addrs.isEmpty else { return }
        updateFunctions { fns in for a in addrs { fns.removeValue(forKey: a) } }
    }

    /// Functions the user defined or undefined, from the undo history (the latest edit per
    /// address wins). A re-run keeps the first and does not bring back the second.
    func userFunctionEdits() -> (defined: Set<Address>, undefined: Set<Address>) {
        let undo = state.withLock { $0.undo }
        var latest: [Address: Bool] = [:]
        for e in undo {
            // The undo stack holds inverses: undoing a define is an undefine.
            switch e {
            case .undefineFunction(let a): latest[a] = true
            case .defineFunction(let a): latest[a] = false
            default: break
            }
        }
        return (Set(latest.filter(\.value).keys), Set(latest.filter { !$0.value }.keys))
    }

    /// Push an inverse edit for work that was already applied (a re-run), as one undo step.
    func recordUndo(_ inverse: Edit) {
        state.withLock { s in
            s.undo.append(inverse)
            s.redo.removeAll()
            s.historyRevision += 1
        }
        notify(.analysis(status))
    }

    struct AnalysisSnapshot {
        var functions: [Address: FunctionInfo]
        var names: [Address: NamedAddress]
        var strings: [StringLiteral]
        var xrefsFrom: [Address: [XRef]]
    }

    func analysisSnapshot() -> AnalysisSnapshot {
        state.withLock { AnalysisSnapshot(functions: $0.functions, names: $0.autoNames, strings: $0.strings, xrefsFrom: $0.xrefsFrom) }
    }

    /// Apply a delta and return the inverse delta.
    func apply(_ delta: AnalysisDelta) -> AnalysisDelta {
        var inverse = AnalysisDelta()
        if !delta.functions.isEmpty {
            updateFunctions { fns in
                for e in delta.functions {
                    inverse.functions.append(.init(address: e.address, value: fns[e.address]))
                    fns[e.address] = e.value
                }
            }
        }
        state.withLock { s in
            for e in delta.names {
                inverse.names.append(.init(address: e.address, value: s.autoNames[e.address]))
                s.autoNames[e.address] = e.value
            }
            for e in delta.xrefs {
                let old = s.xrefsFrom[e.address]
                inverse.xrefs.append(.init(address: e.address, value: old))
                for r in old ?? [] {
                    s.xrefsTo[r.to]?.removeAll { $0 == r }
                    if s.xrefsTo[r.to]?.isEmpty == true { s.xrefsTo.removeValue(forKey: r.to) }
                }
                s.xrefsFrom[e.address] = e.value
                for r in e.value ?? [] { s.xrefsTo[r.to, default: []].append(r) }
            }
            s.invalidateNameLookup()
            s.revision += 1
        }
        if !delta.strings.isEmpty {
            var byAddress = Dictionary(strings().map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
            for e in delta.strings {
                inverse.strings.append(.init(address: e.address, value: byAddress[e.address]))
                byAddress[e.address] = e.value
            }
            commitStrings(Array(byAddress.values))
        }
        notify(.functions)
        return inverse
    }
}

// MARK: Undo payload

/// The difference between two analysis states, as the edits that turn one into the other.
/// Stored in the undo history as `Edit.external(domain: "analysis", …)`.
struct AnalysisDelta: Codable, Sendable {
    struct Entry<T: Codable & Sendable>: Codable, Sendable {
        var address: Address
        var value: T?
    }
    var functions: [Entry<FunctionInfo>] = []
    var names: [Entry<NamedAddress>] = []
    var strings: [Entry<StringLiteral>] = []
    var xrefs: [Entry<[XRef]>] = []

    static let domain = "analysis"
    /// Larger re-runs are not undoable (the history is persisted with the project).
    static let maxUndoEntries = 400_000
    static let maxUndoBytes = 16 << 20

    init() {}

    /// The delta that turns `current` back into `old`.
    init(restoring old: Program.AnalysisSnapshot, from current: Program.AnalysisSnapshot) {
        func diff<T: Equatable>(_ o: [Address: T], _ c: [Address: T]) -> [Entry<T>] {
            var out: [Entry<T>] = []
            for (a, v) in c where o[a] != v { out.append(.init(address: a, value: o[a])) }
            for (a, v) in o where c[a] == nil { out.append(.init(address: a, value: v)) }
            return out.sorted { $0.address < $1.address }
        }
        functions = diff(old.functions, current.functions)
        removedByRun = Set(old.functions.keys.filter { current.functions[$0] == nil })
        names = diff(old.names, current.names)
        xrefs = diff(old.xrefsFrom, current.xrefsFrom)
        strings = diff(Dictionary(old.strings.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a }),
                       Dictionary(current.strings.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a }))
    }

    var isEmpty: Bool { functions.isEmpty && names.isEmpty && strings.isEmpty && xrefs.isEmpty }
    var entryCount: Int { functions.count + names.count + strings.count + xrefs.count }
    var firstAddress: Address? { [functions.first?.address, names.first?.address, strings.first?.address, xrefs.first?.address].compactMap { $0 }.min() }

    /// Counts as seen from the state before the run (this delta restores it).
    func changes(before: Program.AnalysisSnapshot) -> AnalysisRunReport.Changes {
        var c = AnalysisRunReport.Changes()
        for e in functions {
            // The entry restores the old value: nil means the run added the function.
            if e.value == nil { c.functionsAdded += 1 }
            else if before.functions[e.address] != nil, !removedByRun.contains(e.address) { c.functionsChanged += 1 }
            else { c.functionsRemoved += 1 }
        }
        c.names = names.count
        c.referenceSites = xrefs.count
        c.strings = strings.count
        return c
    }

    /// Functions present before the run and gone after it (not encoded).
    var removedByRun = Set<Address>()

    private enum CodingKeys: String, CodingKey { case functions, names, strings, xrefs }

    func payload() -> Data? {
        guard let json = try? JSONEncoder().encode(self) else { return nil }
        return (try? (json as NSData).compressed(using: .lzfse)) as Data?
    }

    static func decode(_ payload: Data) -> AnalysisDelta? {
        guard let raw = try? (payload as NSData).decompressed(using: .lzfse) as Data else { return nil }
        return try? JSONDecoder().decode(AnalysisDelta.self, from: raw)
    }

    /// Installs the undo/redo handler for analysis deltas (once per process).
    static let registered: Void = {
        Program.registerExternalEditHandler(domain: domain) { program, payload in
            guard let delta = AnalysisDelta.decode(payload) else { return payload }
            return program.apply(delta).payload() ?? payload
        }
    }()
}

extension Program {
    /// Mark a program the user chose not to analyse yet (status `.complete`, nothing found), so
    /// views stop waiting for analysis. Re-analyze runs it later.
    public func markNotAnalyzed() {
        guard status.phase == .queued else { return }
        setStatus(AnalysisStatus(phase: .complete, fraction: 1, message: "not analysed", functionCount: functionCount, elapsed: 0))
    }
}
