public import SwiftUI
public import SeeTools
public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
import SeeLoaders
import SeeSleigh
import SeeTypes
import SeeTelemetry
import Observation

public enum DetailMode: String, CaseIterable, Identifiable, Codable {
    case listing, pseudocode, graph, hex, callGraph, proximity, pcode
    public var id: String { rawValue }
    var title: String {
        switch self {
        case .listing: "Disassembly"; case .pseudocode: "Pseudocode"
        case .graph: "Graph"; case .hex: "Hex"
        case .callGraph: "Call Graph"
        case .proximity: "Proximity"
        case .pcode: "P-code"
        }
    }
    var symbol: String {
        switch self {
        case .listing: "text.alignleft"; case .pseudocode: "curlybraces"
        case .graph: "point.3.connected.trianglepath.dotted"; case .hex: "number"
        case .callGraph: "arrow.triangle.branch"
        case .proximity: "circle.hexagongrid"
        case .pcode: "cpu"
        }
    }
}

public enum NavigatorTab: String, CaseIterable, Identifiable {
    case functions, symbols, strings, imports, objc, swift, cpp, types, bookmarks, dotnet
    public var id: String { rawValue }
    var title: String {
        switch self {
        case .functions: "Functions"; case .symbols: "Symbols"; case .strings: "Strings"
        case .imports: "Imports"; case .objc: "Objective-C"; case .swift: "Swift"; case .cpp: "C++"
        case .types: "Types"; case .bookmarks: "Bookmarks"; case .dotnet: ".NET"
        }
    }
    var symbol: String {
        switch self {
        case .functions: "f.cursive"; case .symbols: "tag"; case .strings: "textformat.abc"
        case .imports: "shippingbox"; case .objc: "cube"; case .swift: "swift"; case .cpp: "curlybraces"
        case .types: "square.stack.3d.up"; case .bookmarks: "bookmark"; case .dotnet: "number.square"
        }
    }
}

enum NavigationOrigin { case user, agent, history }

/// Per-window state. Heavy work (decompile, listing builds, list filtering) runs off the main
/// actor in jobs owned here or by the view models below, and publishes results back here.
/// Edits go through `edits`, a FIFO background queue, so the main actor never waits for
/// persistence, re-analysis or engine locks (see docs/performance.md, "UI concurrency").
@Observable
public final class DocumentModel {
    public let session: Session
    let interactiveEngines: EnginePool
    var program: Program { session.program }
    /// Program edits made from this window, applied in order off the main actor.
    @ObservationIgnored let edits: EditQueue
    /// What each graph pane last drew, for File ▸ Export Graph… (GraphExport.swift).
    @ObservationIgnored var graphExports: [DetailMode: GraphExportSnapshot] = [:]
    /// Navigator rows (filtered off the main actor).
    @ObservationIgnored private(set) lazy var navigator = NavigatorModel(document: self)

    // Navigation
    public private(set) var selection: Address?
    /// Start of the function containing `selection`. Stored (and written only when it changes)
    /// so views that depend on the function, not the exact address (graph, diff, signatures),
    /// aren't re-evaluated on every caret move inside it.
    private(set) var currentFunctionAddress: Address?
    var history: [Address] = []
    var historyIndex = -1
    var linkedAddresses: Set<Address> = []
    /// A reference just jumped to inside the function already shown: the code views briefly
    /// highlight its line so it stands out (a new function needs no help being noticed).
    private(set) var referenceFlash: ReferenceFlash?
    /// Data-flow slice highlighted in the pseudocode and listing (SliceHighlightUI.swift).
    var sliceHighlight: SliceHighlight?

    // UI state
    /// Pane tree of the main window, and of whichever window (main or extracted) is active.
    let layout = PaneLayout.main()
    @ObservationIgnored private var _activeLayout: PaneLayout?
    var activeLayout: PaneLayout {
        get { access(keyPath: \.activeLayout); return _activeLayout ?? layout }
        set { withMutation(keyPath: \.activeLayout) { _activeLayout = newValue } }
    }
    /// The focused pane's view in the active window (toolbar picker, ⌘1–⌘5, listing shortcuts).
    var mode: DetailMode {
        get { activeLayout.focusedKind }
        set { activeLayout.focusedKind = newValue }
    }
    /// Opens a new window for a pane tree (installed by SeeDocument).
    @ObservationIgnored var openPaneWindow: ((PaneLayout, NSRect?) -> NSWindow?)?
    var tab: NavigatorTab = .functions
    var filter = ""
    var showInspector = true
    var showGoTo = false
    var showPalette = false
    var renameTarget: Address?
    var commentTarget: Address?
    /// Name or text selected in the pseudocode; the listing highlights it too.
    var occurrenceText: String?
    var bookmarkTarget: Address?
    /// Drives the function tags editor (FunctionTagsUI.swift).
    var functionTagsTarget: Address?
    /// Drives the "Show All References" sheet.
    var referencesTarget: ReferencesRequest?
    /// Analysis options sheet (Analysis → Options…, or the on-open prompt).
    var analysisSheet: AnalysisSheetPurpose?
    var bookmarkTagFilter: Set<String> = []
    var emulationStartText = ""
    var debugBreakText = "main"
    var patchAddressText = ""
    private(set) var codeBreakpoints: Set<Address> = []
    /// Static addresses executed by debugger traces; the listing and navigation band mark them.
    var debugCoverage: Set<Address> = []
    var inspectedType: String?
    var agentFollow = true
    /// Metadata, debug info, types and hex/listing selection state (M6 integration).
    let m6 = M6State()
    /// Team server push/pull and project sharing (TeamServerUI.swift).
    let team = TeamState()

    // Analysis snapshot
    var status: AnalysisStatus
    /// Number of functions (the navigator lists them lazily from the program; no rows are
    /// built here, so binaries with millions of functions cost nothing until shown).
    var functionCount = 0
    var annotationRevision = 0
    /// Bumps when the set of functions changes.
    var functionsRevision = 0

    // Decompiler
    /// The decompilation in flight (drives the pane's progress bar and the activity button).
    var decompileActivity: DecompileActivity?
    /// Recent work, newest last (activity popover).
    var activityLog: [ActivityEntry] = []
    /// Learned decompiler cost, used to estimate progress inside the engine call.
    @ObservationIgnored var secondsPerInstruction = 0.00025
    var decompiled: DecompiledFunction?
    var decompiling = false
    var decompileError: String?
    /// Decompiler backend the pseudocode pane shows ("ghidra", "native", ...). Persisted in
    /// UserDefaults; changing it re-decompiles the shown function.
    var decompilerBackend: String = "" {
        didSet {
            guard decompilerBackend != oldValue, !oldValue.isEmpty else { return }
            session.decompiler.backendIdentifier = decompilerBackend
            UserDefaults.standard.set(decompilerBackend, forKey: Self.backendDefaultsKey)
            reloadDecompilation()
        }
    }
    static let backendDefaultsKey = "decompilerBackend"
    /// Show constants that hold a string's, function's or symbol's address as that string or
    /// name (pseudocode pane menu). Persisted; applied to returned results, so toggling only
    /// re-reads the cached decompilation.
    var resolvesConstants: Bool = DocumentModel.savedResolvesConstants {
        didSet {
            guard resolvesConstants != oldValue else { return }
            session.decompiler.resolvesConstants = resolvesConstants
            UserDefaults.standard.set(resolvesConstants, forKey: Self.resolvesConstantsDefaultsKey)
            reloadDecompilation()
        }
    }
    static let resolvesConstantsDefaultsKey = "decompilerResolvesConstants"
    static var savedResolvesConstants: Bool {
        UserDefaults.standard.object(forKey: resolvesConstantsDefaultsKey) as? Bool ?? true
    }
    /// Deobfuscation passes for the native decompiler (pseudocode pane menu). Persisted in
    /// UserDefaults; changing them re-decompiles the shown function.
    var deobfuscation: DeobfuscationOptions = DocumentModel.savedDeobfuscation {
        didSet {
            guard deobfuscation != oldValue else { return }
            UserDefaults.standard.set(Int(deobfuscation.rawValue), forKey: Self.deobfuscationDefaultsKey)
            reloadDecompilation()
        }
    }
    static let deobfuscationDefaultsKey = "decompilerDeobfuscation"
    static var savedDeobfuscation: DeobfuscationOptions {
        DeobfuscationOptions(rawValue: UInt8(truncatingIfNeeded: UserDefaults.standard.integer(forKey: deobfuscationDefaultsKey)))
            .intersection(.all)
    }
    /// Native where it handles the function completely, Ghidra otherwise.
    static let defaultBackend = "auto"
    static let backendChoices: [(id: String, title: String, detail: String)] = [
        ("auto", "Native (Ghidra fallback)",
         "Uses the native decompiler, which is faster and lighter, and falls back to Ghidra for functions it does not fully support yet. Each fallback is counted by reason under Diagnostics."),
        ("ghidra", "Ghidra", "Always uses the bundled Ghidra decompiler."),
        ("native", "Native only", "Always uses the native decompiler, even where its output is incomplete."),
    ]
    static func backendTitle(_ id: String) -> String {
        switch id {
        case "auto": "Auto"
        case "native": "Native"
        case "ghidra": "Ghidra"
        case "cil": "CIL"
        case "managed": "Bytecode"
        default: id.capitalized
        }
    }
    @ObservationIgnored nonisolated(unsafe) private var defaultsObserver: (any NSObjectProtocol)?

    deinit {
        if let defaultsObserver { NotificationCenter.default.removeObserver(defaultsObserver) }
    }
    var availableDecompilerBackends: [String] { session.decompiler.availableBackends }
    /// Latest-wins: navigating to another function cancels the decompilation in flight.
    @ObservationIgnored let decompileJob = LatestTask()
    /// The last built listing index (see `ListingCache`).
    @ObservationIgnored var listingCache: ListingCache?
    @ObservationIgnored private let recoveryJob = LatestTask()
    @ObservationIgnored private let agentCursorJob = LatestTask()
    @ObservationIgnored private(set) var visiblePseudocodePanes = 0
    /// How often a pseudocode pane reported appearing (tests: once per pane, not per state).
    @ObservationIgnored private(set) var pseudocodeAppearances = 0
    /// Coalesces bursts of program changes (agent batch renames) into one refresh per turn.
    @ObservationIgnored private var changeRefreshScheduled = false
    @ObservationIgnored private var pendingRefresh: (functions: Bool, decompile: Bool) = (false, false)

    // Agent activity
    var lastAgentCall: ToolCallRecord?
    var agentCursor: Address?

    @ObservationIgnored private var observer: UUID?

    public init(session: Session) {
        self.session = session
        interactiveEngines = session.program.engines.interactivePool()
        edits = EditQueue(label: "dev.see.edits.\(session.id)")
        status = session.program.status
        let saved = UserDefaults.standard.string(forKey: Self.backendDefaultsKey) ?? Self.defaultBackend
        if session.decompiler.availableBackends.contains(saved) { session.decompiler.backendIdentifier = saved }
        decompilerBackend = session.decompiler.backendIdentifier
        session.decompiler.resolvesConstants = resolvesConstants
        // Settings → General → Decompiler changes every open document.
        defaultsObserver = NotificationCenter.default.addObserver(forName: UserDefaults.didChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, let s = UserDefaults.standard.string(forKey: Self.backendDefaultsKey),
                      s != self.decompilerBackend, self.availableDecompilerBackends.contains(s) else { return }
                self.decompilerBackend = s
            }
        }
        observer = session.program.observe { [weak self] change in
            Task { @MainActor in self?.handle(change) }
        }
        AppModel.shared.register(self)
        refreshFunctions()
        startM6()
        if status.isComplete { goToEntry() }
        recordAnalysisProfile()
        // The pseudocode pane looks up type tokens on the main actor (`archivedType`), and the
        // first lookup builds every RTTI class and vtable type (~0.4 s debug for Music).
        let program = program
        Task.detached(priority: .utility) { _ = TypeArchive.forProgram(program).cxxAutomaticTypes() }
        PluginsModel.shared.documentOpened(self)  // plugin hooks and analysis passes
    }

    /// Local diagnostics: analysis stage timings with the binary's format, architecture and a
    /// size class only (no name, path or content).
    private func recordAnalysisProfile() {
        guard let task = session.analysisTask else { return }
        let image = program.image
        let program = self.program
        Task {
            guard let profile = try? await task.value, !profile.cancelled else { return }
            var values: [String: Double] = ["wall_s": profile.wall, "cpu_s": profile.cpu,
                                            "parallelism": profile.wall > 0 ? profile.cpu / profile.wall : 0]
            for s in profile.stages { values["\(s.name)_s"] = s.wall }
            let n = program.functionCount
            let size = n < 1_000 ? "<1k" : n < 10_000 ? "1k-10k" : n < 100_000 ? "10k-100k" : ">=100k"
            Telemetry.record(.init(kind: "analysis", values: values,
                                   tags: ["format": image.format.rawValue, "arch": image.architecture.rawValue, "functions": size]))
        }
    }

    private func handle(_ change: ProgramChange) {
        switch change {
        case .analysis(let s):
            if s.phase != status.phase {
                log(s.phase == .complete ? String(format: "Analysis complete: %d functions in %.2f s", s.functionCount, s.elapsed)
                                         : "Analysis: \(s.phase.rawValue)", isError: s.phase == .failed)
            }
            status = s
            if s.isComplete {
                refreshFunctions()
                if selection == nil { goToEntry() } else { reloadDecompilation() }
            }
        case .functions:
            refreshFunctions()
            if selection == nil, let entry = program.image.entryPoints.first?.address, program.function(at: entry) != nil {
                go(to: entry)
            } else if decompiled == nil, !decompiling, currentFunction != nil {
                reloadDecompilation()
            }
        case .annotations(let rev, _):
            // Names, comments, types and bookmarks changed, not the set of functions: lists and
            // the listing refresh their names from `annotationRevision`. Bumping
            // `functionsRevision` here rebuilt every index (and the Swift type tree) per rename.
            annotationRevision = max(annotationRevision, rev)
            scheduleRefresh(functions: false, decompile: true)
        case .constantRepresentations(let rev, let function):
            annotationRevision = max(annotationRevision, rev)
            if currentFunction?.address == function { scheduleRefresh(functions: false, decompile: true) }
        }
    }

    /// One refresh for a burst of changes (an agent's `rename_many` sends one per name).
    private func scheduleRefresh(functions: Bool, decompile: Bool) {
        pendingRefresh.functions = pendingRefresh.functions || functions
        pendingRefresh.decompile = pendingRefresh.decompile || decompile
        guard !changeRefreshScheduled else { return }
        changeRefreshScheduled = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.changeRefreshScheduled = false
            let work = self.pendingRefresh
            self.pendingRefresh = (false, false)
            if work.functions { self.refreshFunctions() }
            if work.decompile { self.reloadDecompilation() }
        }
    }

    /// Rebuild the function rows off the main actor; overlapping requests coalesce into one
    /// follow-up build.
    /// The function set changed: bump the revision lazy lists and indexes key on. O(1).
    func refreshFunctions() {
        functionCount = program.functionCount
        functionsRevision += 1
        updateCurrentFunctionAddress()
    }

    private func updateCurrentFunctionAddress() {
        let f = selection.flatMap { program.function(containing: $0)?.address ?? program.function(at: $0)?.address }
        if currentFunctionAddress != f { currentFunctionAddress = f }
    }

    /// Go to the entry point (else `main`, else the first function). The fallbacks scan the
    /// name index and function list, so they run off the main actor.
    func goToEntry() {
        let p = program
        if let e = p.image.entryPoints.first?.address { go(to: e, origin: .user); return }
        Task { [weak self] in
            let e = await Background.run("entry") {
                p.resolve("main") ?? p.functions().first(where: { $0.kind == .normal })?.address
            }
            guard let self, let e, self.selection == nil else { return }
            self.go(to: e, origin: .user)
        }
    }

    // MARK: Navigation

    func toggleCodeBreakpoint(at address: Address) {
        guard program.image.isExecutable(address) else { return }
        if codeBreakpoints.remove(address) == nil { codeBreakpoints.insert(address) }
    }

    func breakpointAddress(in line: CodeLine) -> Address? {
        let addresses = line.tokens.lazy
            .filter { $0.kind != .comment }
            .compactMap(\.address)
            .filter(program.image.isExecutable)
        return addresses.first(where: codeBreakpoints.contains) ?? addresses.min()
    }

    func showEmulator(from address: Address) {
        emulationStartText = address.hex
        go(to: address)
        ToolWindows.showInDocument(.emulator, for: self)
    }

    func archivedType(named text: String) -> String? {
        let name = text.replacingOccurrences(of: "^(struct|union|enum) ", with: "", options: .regularExpression)
        return TypeArchive.forProgram(program).definition(named: name)?.name
    }

    func inspectType(named name: String) {
        inspectedType = name
        ToolWindows.showInDocument(.typeEditor, for: self)
    }

    func go(to address: Address, origin: NavigationOrigin = .user) {
        if origin == .agent {
            agentCursor = address
            guard agentFollow else { return }
        }
        if origin != .history, selection != address {
            if historyIndex < history.count - 1 { history.removeSubrange((historyIndex + 1)...) }
            history.append(address)
            if history.count > 256 { history.removeFirst() }
            historyIndex = history.count - 1
        }
        let oldFunction = selection.flatMap { program.function(containing: $0)?.address }
        let oldManaged = managedMethodStart(selection)
        if selection != address { selection = address }
        let newFunction = program.function(containing: address)?.address ?? program.function(at: address)?.address
        if currentFunctionAddress != newFunction { currentFunctionAddress = newFunction }
        if newFunction != oldFunction || decompiled == nil || (newFunction == nil && managedMethodStart(address) != oldManaged) { reloadDecompilation() }
        if linkedAddresses != [address] { linkedAddresses = [address] }
    }

    /// Go to a reference; within the current function, also flash its line.
    func goToReference(_ address: Address) {
        let here = selection.flatMap { program.function(containing: $0)?.address }
        let there = program.function(containing: address)?.address
        go(to: address)
        if let here, here == there {
            referenceFlash = ReferenceFlash(address: address, id: (referenceFlash?.id ?? 0) &+ 1)
        }
    }

    var canGoBack: Bool { historyIndex > 0 }
    var canGoForward: Bool { historyIndex < history.count - 1 }
    func goBack() { guard canGoBack else { return }; historyIndex -= 1; go(to: history[historyIndex], origin: .history) }
    func goForward() { guard canGoForward else { return }; historyIndex += 1; go(to: history[historyIndex], origin: .history) }

    /// Resolve `text` off the main actor (the name index can be rebuilt after a rename) and go
    /// there. False when nothing matches.
    func goTo(text: String) async -> Bool {
        guard let a = await EngineAsync.resolve(program, text) else { return false }
        go(to: a)
        return true
    }

    /// IL body start of the managed .NET method at `address` (decompiled by the CIL backend).
    func managedMethodStart(_ address: Address?) -> Address? {
        guard let address, program.image.isManaged else { return nil }
        return CILBackend.methodStart(program.image, containing: address)
    }

    var currentFunction: FunctionInfo? { selection.flatMap { program.function(containing: $0) ?? program.function(at: $0) } }
    /// `currentFunction` for views: observes only the function changing, not every selection move.
    var observedFunction: FunctionInfo? { currentFunctionAddress.flatMap { program.function(at: $0) } }

    // MARK: Decompiler

    func pseudocodeAppeared() {
        pseudocodeAppearances += 1
        visiblePseudocodePanes += 1
        // A disappear immediately followed by an appear (a pane rebuilt) keeps the work going.
        if visiblePseudocodePanes == 1, !decompiling || decompileActivity == nil { reloadDecompilation() }
    }

    func pseudocodeDisappeared() {
        visiblePseudocodePanes = max(0, visiblePseudocodePanes - 1)
        guard visiblePseudocodePanes == 0 else { return }
        // Decide on the next turn: SwiftUI may report a pane's disappearance before the
        // appearance of the view replacing it. Cancelling at once restarted the decompile on
        // every such swap, in a loop.
        Task { @MainActor [weak self] in
            guard let self, self.visiblePseudocodePanes == 0 else { return }
            self.decompileJob.cancel()
            self.decompiling = false
            self.decompileActivity = nil
        }
    }

    func recoverStructure(function: Address, variable: String) {
        let program = self.program
        let decompiler = session.decompiler
        let session = self.session
        log("Recovering structure for \(variable)")
        recoveryJob.start(priority: .userInitiated) { [weak self] isCurrent in
            let proposed = await EngineAsync.recoverStructure(program: program, decompiler: decompiler, function: function, variable: variable)
            guard let self, isCurrent(), AppModel.shared.workspace.session(session.id) === session else { return }
            switch proposed {
            case .success(let result):
                let name = result.definition.name
                // Applied on the edit queue: the archive's persistence snapshot (JSON of every
                // type) is built by the thread that performs the edit.
                let applied = await self.edits.perform("recoverStructure") { () -> Bool in
                    let archive = TypeArchive.forProgram(program)
                    guard archive.definition(named: name) == nil else { return false }
                    archive.perform([.setType(name: name, result.definition),
                                     .setLocal(function: function, variable: variable, result.variableType)], anchor: function)
                    return true
                }
                if applied { self.inspectType(named: name) }
                else { self.showRecoveryError("A type named \(name) already exists. Run recovery again to use a new name.") }
            case .failure(let error):
                self.showRecoveryError(error.message)
            }
        }
    }

    private func showRecoveryError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = L("Could Not Recover Structure")
        alert.informativeText = message
        if let window = NSApp.keyWindow { alert.beginSheetModal(for: window) }
        else { log(message, isError: true) }
    }

    func reloadDecompilation() {
        guard visiblePseudocodePanes > 0 else { return }
        decompileJob.cancel()
        // A normal function, or a managed (.NET IL) method, which has no native function.
        let target: (address: Address, instructions: Int, blocks: Int)
        if let f = currentFunction, f.kind == .normal {
            target = (f.address, f.instructionCount, f.blocks.count)
        } else if currentFunction == nil, let m = managedMethodStart(selection) {
            target = (m, 0, 0)
        } else {
            decompiled = nil
            decompiling = false
            decompileActivity = nil
            decompileError = currentFunction?.kind == .importStub ? "Import stub — no body to decompile." : nil
            return
        }
        let dec = session.decompiler
        if let hit = dec.cached(target.address, deobfuscation: deobfuscation) {
            decompiled = hit
            decompileError = nil
            decompiling = false
            decompileActivity = nil
            return
        }
        decompiling = true
        let addr = target.address
        let name = program.name(at: addr) ?? addr.hex
        let activity = DecompileActivity(address: addr, name: name, instructions: target.instructions, blocks: target.blocks,
                                         expected: max(0.05, Double(target.instructions) * secondsPerInstruction))
        decompileActivity = activity
        log("Decompiling \(name) (\(target.instructions) instructions, \(target.blocks) blocks)")
        var options = DecompileOptions(progress: { [weak self, weak activity] stage in
            Task { @MainActor in
                guard let activity, self?.decompileActivity === activity else { return }
                activity.advance(to: stage)
                if case .done = stage { return }
                self?.log("  \(stage.title)")
            }
        })
        options.deobfuscation = deobfuscation
        decompileJob.start(priority: .userInitiated) { [weak self] isCurrent in
            let result: Result<DecompiledFunction, SeeError>
            do throws(SeeError) { result = .success(try await EngineAsync.decompile(dec, addr, options: options)) } catch { result = .failure(error) }
            guard isCurrent() else { return }
            do {
                guard let self, self.decompileActivity === activity else { return }
                self.decompiling = false
                let elapsed = Date().timeIntervalSince(activity.started)
                switch result {
                case .success(let d):
                    self.decompiled = d; self.decompileError = nil
                    if activity.instructions > 0 {
                        // Learn the per-instruction cost for the next estimate (EWMA).
                        let spi = elapsed / Double(activity.instructions)
                        self.secondsPerInstruction = self.secondsPerInstruction * 0.7 + spi * 0.3
                    }
                    self.log(String(format: "Decompiled %@ in %.0f ms · %d lines", name, elapsed * 1000, d.lines.count))
                    if let r = d.deobfuscation { self.log("  Deobfuscation: \(r.summary)") }
                    Telemetry.measure("decompile", seconds: elapsed)
                case .failure(let e):
                    self.decompiled = nil; self.decompileError = e.message
                    Telemetry.warning("decompile_failed", detail: e.code)
                    self.log("Failed \(name): \(e.message)", isError: true)
                }
                if self.decompileActivity === activity { self.decompileActivity = nil }
            }
        }
    }

    /// Link the listing to the pseudocode token under the cursor.
    /// Only changed values are written: every write invalidates each view that observes the
    /// property, so unchanged writes would still cost a SwiftUI update per caret move.
    func selectPseudocode(_ token: CodeToken) {
        var linked = linkedAddresses
        if let t = token.target, program.function(at: t) != nil || program.symbol(at: t) != nil {
            linked = [t]
        }
        if let a = token.address {
            if selection != a {
                selection = a
                updateCurrentFunctionAddress()
            }
            linked = [a]
        }
        if linked != linkedAddresses { linkedAddresses = linked }
    }

    // MARK: Edits (shared undo stack with attached agents)
    //
    // Every edit is enqueued on `edits` and returns at once. The queue keeps the user's order,
    // so the shared undo stack and agents see the same sequence as before; observers (project
    // store, decompiler cache, this model) are notified from the queue.

    /// Apply `edit` to the program on the edit queue.
    func apply(_ edit: Edit) {
        let p = program
        edits.async("apply") { p.apply(edit) }
    }

    /// Patch bytes on the edit queue (re-analysis of the patched functions runs there too).
    func patch(_ bytes: [UInt8], at address: Address) async -> SeeError? {
        let p = program
        return await edits.perform("patch") { () -> SeeError? in
            do throws(SeeError) { try p.patch(bytes, at: address); return nil } catch { return error }
        }
    }

    func rename(_ address: Address, to name: String) { apply(.rename(address, name.isEmpty ? nil : name)) }
    func setComment(_ address: Address, _ text: String) { apply(.comment(address, text.isEmpty ? nil : text)) }
    func setInlineComment(_ address: Address, _ text: String) { apply(.inlineComment(address, text.isEmpty ? nil : text)) }

    /// Instruction an end-of-line comment on pseudocode line `index` attaches to: the line's
    /// own first instruction, falling back to the nearest one (see `commentAnchor`).
    func inlineCommentAnchor(line index: Int) -> Address? {
        guard let line = decompiled?.lines[safe: index] else { return nil }
        return line.tokens.first { $0.address != nil && $0.kind != .comment }?.address ?? commentAnchor(line: index)
    }
    func toggleBookmark(_ address: Address) {
        // Decided on the queue, so two quick toggles see each other's result.
        let p = program
        edits.async("toggleBookmark") { p.apply(.bookmark(address, p.bookmark(at: address) == nil ? BookmarkEntry() : nil)) }
    }
    func setBookmark(_ address: Address, _ entry: BookmarkEntry?) { apply(.bookmark(address, entry)) }

    /// Rename whatever a pseudocode token stands for: a decompiler local (per function) or a
    /// program symbol (function, global, label). Empty restores the generated name.
    func renameToken(_ token: CodeToken, to raw: String) {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: " ", with: "_")
        switch token.kind {
        case .variable, .parameter:
            guard let f = decompiled?.address else { return }
            apply(.renameLocal(function: f, original: token.baseName, name: name.isEmpty ? nil : name))
        default:
            if let t = token.target { rename(t, to: name) }
        }
    }

    /// Address a comment typed on pseudocode line `index` attaches to: the line's own
    /// instruction, else the nearest following one, else the nearest preceding one.
    func commentAnchor(line index: Int) -> Address? {
        guard let lines = decompiled?.lines, lines.indices.contains(index) else { return nil }
        func addr(_ l: CodeLine) -> Address? {
            if let c = l.tokens.first(where: { $0.kind == .comment && $0.address != nil }) { return c.address }
            return l.tokens.first(where: { $0.address != nil })?.address
        }
        for i in index..<lines.count { if let a = addr(lines[i]) { return a } }
        for i in stride(from: index - 1, through: 0, by: -1) { if let a = addr(lines[i]) { return a } }
        return decompiled?.address
    }
    var canUndo: Bool {
        _ = annotationRevision
        return program.canUndo
    }

    var canRedo: Bool {
        _ = annotationRevision
        return program.canRedo
    }

    /// Undo/redo run on the edit queue: undoing a patch re-analyses functions and undoing a
    /// type edit re-serialises the archive.
    func undo() { let p = program; edits.async("undo") { p.undo() } }
    func redo() { let p = program; edits.async("redo") { p.redo() } }

    func log(_ text: String, isError: Bool = false) {
        if isError { Telemetry.count("activity_errors") }  // a count only: the text may name target content
        activityLog.append(ActivityEntry(date: Date(), text: text, isError: isError))
        if activityLog.count > 300 { activityLog.removeFirst(activityLog.count - 300) }
    }

    // MARK: Panes

    /// Move a pane into its own window. A window's last pane is copied instead, so no window
    /// is ever left empty.
    /// `frame` (screen coordinates) places the new window.
    @discardableResult
    func extract(_ leaf: UUID, from source: PaneLayout, frame: NSRect? = nil) -> (PaneLayout, NSWindow?)? {
        guard let pane = source.root.leaf(leaf) else { return nil }
        if source.leafCount > 1 { source.close(leaf) }
        let new = PaneLayout(root: .leaf(PaneLeaf(kind: pane.kind, tool: pane.tool)))
        let window = openPaneWindow?(new, frame)
        activeLayout = new
        return (new, window)
    }

    func layoutClosed(_ l: PaneLayout) { if activeLayout === l { activeLayout = layout } }

    /// Show `address` in a listing: reuse a visible listing pane, else split one off.
    func revealInListing(_ address: Address) {
        go(to: address)
        let l = activeLayout
        if let pane = l.root.leaves.first(where: { $0.kind == .listing && $0.tool == nil }) { l.focused = pane.id }
        else { l.split(l.focused, axis: .horizontal, kind: .listing) }
    }

    // MARK: Agent

    func agentDidCall(_ r: ToolCallRecord) {
        lastAgentCall = r
        guard let text = r.arguments["address"]?.stringValue else { return }
        agentCursorJob.start { [weak self] isCurrent in
            guard let self, let a = await EngineAsync.resolve(self.program, text), isCurrent() else { return }
            self.agentCursor = a
        }
    }
}

/// Identity equality. DocumentModel is published as a focused scene value; without Equatable,
/// SwiftUI treats it as changed on every update and re-publishes the scene's focused values
/// (and the toolbar items that depend on them) each time.
extension DocumentModel: Equatable {
    nonisolated public static func == (a: DocumentModel, b: DocumentModel) -> Bool { a === b }
}

struct ActivityEntry: Identifiable {
    let id = UUID()
    var date: Date
    var text: String
    var isError: Bool
}

/// One decompilation's progress. The engine call itself reports no progress, so inside it
/// the fraction is estimated from elapsed time against the learned per-instruction cost.
@Observable
final class DecompileActivity {
    let address: Address
    let name: String
    let instructions: Int
    let blocks: Int
    let expected: Double
    let started = Date()
    private(set) var stage: DecompileStage = .waitingForEngine
    private(set) var stageStarted = Date()

    init(address: Address, name: String, instructions: Int, blocks: Int, expected: Double) {
        self.address = address
        self.name = name
        self.instructions = instructions
        self.blocks = blocks
        self.expected = expected
    }

    func advance(to s: DecompileStage) {
        stage = s
        stageStarted = Date()
    }

    func fraction(at now: Date) -> Double {
        switch stage {
        case .waitingForEngine: 0.03
        case .syncingSymbols: 0.08
        case .decompiling:
            0.12 + 0.8 * (1 - exp(-now.timeIntervalSince(stageStarted) / max(0.05, expected)))
        case .building: 0.95
        case .done: 1
        }
    }
}
