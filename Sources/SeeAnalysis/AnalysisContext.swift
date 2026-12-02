public import SeeCore
public import SeeLoaders
public import Foundation
import Synchronization

/// The state one analysis run shares between its analyzers, and the API analyzers use to read
/// options and add results. One context per run; analyzers run one at a time on it (the `data`
/// stage runs beside the reference index commit, never beside another analyzer).
public final class AnalysisContext: @unchecked Sendable {
    public let program: Program
    public var image: LoadedImage { program.image }
    /// The options this run uses (the project's options, or a one-shot's).
    public let options: AnalysisOptions
    public let scope: AnalysisScope
    /// True for the whole auto-analysis pipeline (open, Re-analyze Program). False for one-shot
    /// and scoped runs, which start from the program's current results.
    public let isFullRun: Bool
    /// The analyzer running now (set by the runner).
    public internal(set) var analyzerID = ""
    /// Ids of every analyzer this run executes.
    public let plannedIDs: Set<String>

    let analyzer: Analyzer
    let cancel: CancellationFlag
    let started: Date

    // Seeding stage
    /// Names collected by `seeding` analyzers. Committed (replacing the automatic names) when the
    /// stage ends. Later stages: use `addNames(_:)`.
    public internal(set) var names: [Address: NamedAddress] = [:]
    /// Function entry points collected by `seeding` analyzers; descended in `disassembly`.
    public internal(set) var functionSeeds = Set<Address>()
    var stubFunctions: [FunctionInfo] = []
    var stubAddresses = Set<Address>()
    var seedingRan = false

    // Disassembly stage
    var results: [Address: Analyzer.FunctionResult] = [:]
    /// The references this run indexes (from descent plus `addReferences`), for `data` analyzers.
    public internal(set) var references: [XRef] = []
    var descended = false
    /// Every function that existed before this run (empty for full runs).
    var existing = Set<Address>()
    var known = Set<Address>()
    var noReturn = Set<Address>()
    var descentConfig = Analyzer.DescentConfig()
    /// Called when recursive descent runs out of work; returns more entry points to descend.
    var onDescentSettled: [(AnalysisContext) -> [Address]] = []
    /// Called after recursive descent (before the stage's other analyzers).
    var onDescentFinished: [(AnalysisContext) -> Void] = []
    /// Functions whose previous version's references must be replaced (partial runs).
    var replacedFunctions: [Address: FunctionInfo] = [:]
    var extraReferences: [XRef] = []
    var referenceCount = 0
    /// Every function address this run committed.
    var committed = Set<Address>()

    // Report
    let notes = Locked<[String]>([])

    init(analyzer: Analyzer, cancel: CancellationFlag, plannedIDs: Set<String>, isFullRun: Bool) {
        self.analyzer = analyzer
        program = analyzer.program
        options = analyzer.options
        scope = analyzer.scope
        self.cancel = cancel
        self.plannedIDs = plannedIDs
        self.isFullRun = isFullRun
        started = Date()
    }

    // MARK: Options

    /// The current analyzer's option value (its override, else its default).
    public func option(_ key: String) -> AnalyzerOptionValue? { options.value(analyzerID, key) }
    public func bool(_ key: String) -> Bool { option(key)?.boolValue ?? false }
    public func int(_ key: String) -> Int { option(key)?.intValue ?? 0 }
    public func double(_ key: String) -> Double { option(key)?.doubleValue ?? 0 }
    public func string(_ key: String) -> String { option(key)?.stringValue ?? option(key)?.description ?? "" }

    /// Whether `id` runs in this run.
    public func runs(_ id: String) -> Bool { plannedIDs.contains(id) }

    public var isCancelled: Bool { cancel.isCancelled }

    // MARK: Progress

    /// Report progress for the activity UI. `fraction` is the whole run's (0…1), nil keeps it.
    public func progress(_ message: String, fraction: Double? = nil) {
        let s = program.status
        program.setStatus(AnalysisStatus(phase: s.phase, fraction: fraction ?? s.fraction, message: message,
                                         functionCount: program.functionCount, elapsed: Date().timeIntervalSince(started)))
    }

    func status(_ phase: AnalysisPhase, _ fraction: Double, _ msg: String) {
        program.setStatus(AnalysisStatus(phase: phase, fraction: fraction, message: msg,
                                         functionCount: program.functionCount, elapsed: Date().timeIntervalSince(started)))
    }

    /// Add a line to the run's report (tools show it to agents).
    public func note(_ text: String) { notes.withLock { $0.append("\(analyzerID): \(text)") } }

    // MARK: Results (any stage)

    /// Add automatic names. In `seeding` they join `names`; later they are committed at once.
    /// An existing automatic name is replaced only when `replace` is true. User names always
    /// win over automatic ones, whatever happens here.
    public func addNames(_ list: [NamedAddress], replace: Bool = false) {
        let list = list.filter { scope.contains($0.address) }
        guard !list.isEmpty else { return }
        if currentStage == .seeding {
            for n in list where replace || names[n.address] == nil { names[n.address] = n }
        } else if replace {
            program.replaceAutoNames(list)
        } else {
            program.addAutoNames(list)
        }
    }

    /// Declare function entry points. In `seeding` they are descended with the rest; later they
    /// are descended now (addresses that already are functions are left alone).
    public func defineFunctions(_ addresses: [Address]) {
        let list = addresses.filter { image.isExecutable($0) && scope.contains($0) }
        guard !list.isEmpty else { return }
        if currentStage == .seeding {
            functionSeeds.formUnion(list)
        } else {
            let fresh = list.filter { program.function(at: $0) == nil && results[$0] == nil }
            descendNew(Array(Set(fresh)).sorted())
        }
    }

    /// Add cross references. Before `data` they join the run's reference index; later they are
    /// added to the program at once.
    public func addReferences(_ refs: [XRef]) {
        guard !refs.isEmpty else { return }
        if currentStage < .data { extraReferences.append(contentsOf: refs) } else { program.addXRefs(refs) }
    }

    var currentStage: AnalysisStage = .seeding

    // MARK: Descent helpers

    func commit(_ fns: [FunctionInfo]) {
        guard !fns.isEmpty else { return }
        for f in fns { committed.insert(f.address) }
        program.commitFunctions(fns)
    }

    /// Descend `addrs` (new functions) now, committing functions and references.
    func descendNew(_ addrs: [Address]) {
        guard !addrs.isEmpty else { return }
        if known.isEmpty { known = Set(program.functionAddresses()) }
        if noReturn.isEmpty { noReturn = Set(program.functions().filter(\.isNoReturn).map(\.address)) }
        known.formUnion(addrs)
        let out = analyzer.analyzeBatch(addrs, known: known, noReturn: noReturn, cancel: cancel, config: descentConfig)
        for r in out { results[r.function.address] = r }
        commit(out.map(\.function))
        let refs = out.flatMap(\.refs)
        if currentStage >= .data { program.addXRefs(refs) } else { descended = true }
    }

    /// Descent results for the functions in scope. A run that did not descend (a one-shot of a
    /// later analyzer) re-descends the existing functions in scope first.
    func ensureResults() {
        guard !descended else { return }
        analyzer.redescendExisting(self)
    }
}
