public import SeeCore
public import SeeLoaders
public import SeeAnalysis
public import SeeDecompiler
public import Foundation
import Synchronization
import SeeTypes
import SeePDB

/// One open binary: its program database, decompiler and persistence.
public final class Session: Sendable, Identifiable {
    public let id: String
    public let program: Program
    public let decompiler: Decompiler
    public let store: ProjectStore?
    public let openedAt: Date
    /// Install name of the image when this session is a dylib loaded from a dyld shared cache
    /// (`path` is then the cache's main file).
    public let cacheImage: String?
    /// The `.seeproj` file this session was opened from. Its database is then `store`, so edits
    /// and undo history are saved into that file instead of the automatic project.
    public let projectFile: URL?
    /// Member of a container file (archive member, kernel collection entry) this session
    /// loaded; `path` is then the container.
    public let member: String?

    init(id: String, program: Program, store: ProjectStore?, cacheImage: String? = nil, projectFile: URL? = nil, member: String? = nil,
         applyTypeLibraries: Bool = false) {
        self.id = id
        self.member = member
        self.projectFile = projectFile
        self.program = program
        decompiler = Decompiler(program: program)
        _ = SymbolicPredicateProver.installed   // opaque-predicate prover for the deobfuscation passes
        // Registers the type archive with the decompiler, which also pushes automatic
        // Objective-C method prototypes (see EngineSync.swift), with or without a project store.
        // Type libraries (libc, WinAPI, …) type import stubs when analysis finishes (once per project).
        TypeArchive.forProgram(program).autoApplyLibraries = applyTypeLibraries
        _ = DecompilerOverrides.forProgram(program)
        _ = StackFrames.forProgram(program)  // installs the frame edit handler (undo of restored history)
        self.store = store
        openedAt = Date()
        self.cacheImage = cacheImage
    }

    public var image: LoadedImage { program.image }
    public var path: String { program.url.path }

    private let analysis = Mutex<Task<AnalysisProfile, any Error>?>(nil)

    /// The running (or finished) auto-analysis, if one was started through the workspace.
    /// Awaiting `value` yields the per-stage profile; cancelling it stops the analysis.
    public var analysisTask: Task<AnalysisProfile, any Error>? { analysis.withLock { $0 } }

    func setAnalysisTask(_ task: Task<AnalysisProfile, any Error>) {
        let previous = analysis.withLock { a -> Task<AnalysisProfile, any Error>? in
            let p = a
            a = task
            return p
        }
        previous?.cancel()
    }

    /// Stop auto-analysis (no effect when it already finished).
    public func cancelAnalysis() { analysis.withLock { $0 }?.cancel() }

    private let optionState = Mutex<(defaults: AnalysisOptions, override: AnalysisOptions?)>((.defaults, nil))

    /// The options analysis runs with: this session's override (CLI flags, `open_binary`
    /// arguments) over the project's stored options over the workspace defaults.
    public var analysisOptions: AnalysisOptions {
        let (defaults, override) = optionState.withLock { $0 }
        let base = store?.analysisOptions ?? defaults
        return override.map { $0.layered(over: base) } ?? base
    }

    /// Store options in the project (and drop any per-open override).
    public func setAnalysisOptions(_ options: AnalysisOptions) {
        optionState.withLock { $0.override = nil }
        if let store { store.analysisOptions = options } else { optionState.withLock { $0.defaults = options } }
    }

    /// Whether the project has stored options of its own.
    public var hasProjectAnalysisOptions: Bool { store?.analysisOptions != nil }

    func setAnalysisDefaults(_ defaults: AnalysisOptions, override: AnalysisOptions?) {
        optionState.withLock { $0 = (defaults, override) }
    }

    func updateDefaults(_ defaults: AnalysisOptions) { optionState.withLock { $0.defaults = defaults } }

    /// Re-run analysis: the whole pipeline (`analyzers` nil, scope `.program`), a scope, or a
    /// one-shot of `analyzers`. Waits for any running analysis first (it is cancelled when
    /// `cancelRunning`). The run is one undo step.
    @discardableResult
    public func reanalyze(scope: AnalysisScope = .program, analyzers: [String]? = nil,
                          options: AnalysisOptions? = nil, cancelRunning: Bool = true) -> Task<AnalysisRunReport, Never> {
        let program = self.program
        let opts = options ?? analysisOptions
        let previous = analysis.withLock { $0 }
        if cancelRunning { previous?.cancel() }
        let task = Task.detached(priority: .userInitiated) { () -> AnalysisRunReport in
            _ = try? await previous?.value
            return await Analyzer(program: program, options: opts, scope: scope, only: analyzers.map(Set.init)).reanalyze()
        }
        let tracked = Task<AnalysisProfile, any Error> {
            let r = await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
            if r.cancelled { throw CancellationError() }
            return r.profile
        }
        analysis.withLock { $0 = tracked }
        return task
    }
}

/// Hooks the GUI installs so agents attached to the running app can share its cursor.
public protocol WorkspaceUIDelegate: AnyObject, Sendable {
    func currentLocation(binaryID: String) async -> Address?
    func navigate(binaryID: String, to address: Address) async -> Bool
}

/// All open binaries, addressed by stable handles ("b1", "b2", …). Every per-binary tool takes
/// an explicit `binary_id`: there is no implicit "current binary", so concurrent agents are safe.
public final class Workspace: Sendable {
    private struct State {
        var sessions: [String: Session] = [:]
        var order: [String] = []
        var counter = 0
    }
    private let state = Mutex(State())
    private let delegateBox = Mutex<WeakDelegate>(WeakDelegate())
    /// Directory for automatic annotation persistence (keyed by binary hash).
    public let projectsDirectory: URL?
    private let analysisDefaults = Mutex<AnalysisOptions>(.defaults)

    /// Options for binaries whose project stores none (the app's Settings → Analysis).
    public var defaultAnalysisOptions: AnalysisOptions {
        get { analysisDefaults.withLock { $0 } }
        set {
            analysisDefaults.withLock { $0 = newValue }
            for s in sessions() { s.updateDefaults(newValue) }
        }
    }
    /// Apply bundled type libraries to imports when a binary's analysis finishes (default on;
    /// `SEE_TYPE_LIBRARIES=0` turns it off).
    public let applyTypeLibraries: Bool

    struct WeakDelegate: @unchecked Sendable { weak var value: (any WorkspaceUIDelegate)? }

    /// Name PE binaries from a matching PDB found next to them when their analysis finishes
    /// (default on; `SEE_PDB_AUTO=0` turns it off).
    public let applyPDB: Bool

    public init(projectsDirectory: URL? = Workspace.defaultProjectsDirectory, applyTypeLibraries: Bool? = nil, applyPDB: Bool? = nil) {
        self.projectsDirectory = projectsDirectory
        self.applyTypeLibraries = applyTypeLibraries ?? (ProcessInfo.processInfo.environment["SEE_TYPE_LIBRARIES"] != "0")
        self.applyPDB = applyPDB ?? (ProcessInfo.processInfo.environment["SEE_PDB_AUTO"] != "0")
        PDBDebugInfo.registerManagedReader() // Windows PDBs for .NET local names (docs/dotnet.md)
    }

    public static var defaultProjectsDirectory: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("See/Projects", isDirectory: true)
    }

    public var uiDelegate: (any WorkspaceUIDelegate)? {
        get { delegateBox.withLock { $0.value } }
        set { delegateBox.withLock { $0.value = newValue } }
    }

    public func sessions() -> [Session] { state.withLock { s in s.order.compactMap { s.sessions[$0] } } }
    public func session(_ id: String) -> Session? { state.withLock { $0.sessions[id] } }

    /// Open (or return the already-open) binary. Analysis starts in the background.
    public func open(path: String, options: LoadOptions = .init(), analyze: Bool = true,
                     analysisQoS: DispatchQoS.QoSClass = .userInitiated, analysisOptions: AnalysisOptions? = nil) throws(SeeError) -> Session {
        try open(path: path, options: options, analyze: analyze, analysisQoS: analysisQoS, projectFile: nil, analysisOptions: analysisOptions)
    }

    /// Open a `.seeproj` project file: load the binary it records, restore its annotations and
    /// undo/redo history, and keep saving into the project file. The binary is found through
    /// its bookmark, then its recorded path, then a file of the same name beside the project.
    public func openProject(at projectPath: String, analyze: Bool = true,
                            analysisQoS: DispatchQoS.QoSClass = .userInitiated, analysisOptions: AnalysisOptions? = nil) throws(SeeError) -> Session {
        let projectURL = URL(fileURLWithPath: (projectPath as NSString).expandingTildeInPath).standardizedFileURL
        if let existing = sessions().first(where: { $0.projectFile == projectURL }) { return existing }
        let ref = try ProjectStore.binaryReference(at: projectURL)
        let binary = try Self.locateBinary(ref, projectURL: projectURL)
        var options = LoadOptions(rawBase: ref.rawBase)
        options.member = ref.member
        if let a = ref.architecture { options.architecture = CPUArchitecture(rawValue: a) }
        return try open(path: binary.path, options: options, analyze: analyze, analysisQoS: analysisQoS, projectFile: projectURL,
                        analysisOptions: analysisOptions)
    }

    static func locateBinary(_ ref: ProjectBinaryReference, projectURL: URL) throws(SeeError) -> URL {
        let fm = FileManager.default
        if let data = ref.bookmark {
            var stale = false
            if let u = try? URL(resolvingBookmarkData: data, options: [.withoutUI], bookmarkDataIsStale: &stale), fm.fileExists(atPath: u.path) { return u }
        }
        if fm.fileExists(atPath: ref.path) { return URL(fileURLWithPath: ref.path) }
        let sibling = projectURL.deletingLastPathComponent().appendingPathComponent((ref.path as NSString).lastPathComponent)
        if fm.fileExists(atPath: sibling.path) { return sibling }
        throw .notFound("the binary for \(projectURL.lastPathComponent) is missing (last seen at \(ref.path)); put it back or next to the project file")
    }

    /// Identity used for project files and the automatic project name.
    static func projectKey(_ image: LoadedImage) -> String {
        var key = image.uuid ?? String(image.file.sha256().prefix(32))
        // Annotations are keyed by address: a rebased PE gets its own project.
        if image.format == .pe, image.addressSlide != 0 { key += "-at-\(String(image.imageBase, radix: 16))" }
        return key
    }

    /// Write the session's annotations and undo/redo history to a `.seeproj` file that can be
    /// opened later on its own (`openProject`). Pending edits are flushed first.
    public func saveProject(_ id: String, to dest: URL) throws(SeeError) {
        guard let session = session(id) else { throw .notFound("binary_id \(id) is not open") }
        guard let store = session.store else { throw .capabilityUnavailable("persistence disabled for this workspace") }
        if dest.standardizedFileURL == store.url.standardizedFileURL { store.flush(); return }
        try store.export(to: dest)
        let copy = try ProjectStore(url: dest)
        if copy.binaryReference == nil { copy.binaryReference = Self.binaryReference(for: session) }
        copy.flush()
    }

    static func binaryReference(for session: Session) -> ProjectBinaryReference {
        let url = session.program.url
        return ProjectBinaryReference(path: url.path,
                                      bookmark: try? url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil),
                                      key: projectKey(session.image), architecture: session.image.architecture.rawValue,
                                      rawBase: session.image.format == .raw || (session.image.format == .pe && session.image.addressSlide != 0) ? session.image.imageBase : 0,
                                      member: session.member)
    }

    private func open(path: String, options: LoadOptions, analyze: Bool,
                      analysisQoS: DispatchQoS.QoSClass, projectFile: URL?, analysisOptions: AnalysisOptions?) throws(SeeError) -> Session {
        let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL
        if projectFile == nil, let existing = sessions().first(where: { $0.cacheImage == nil && $0.projectFile == nil && $0.program.url == url && $0.member == options.member && (options.architecture == nil || $0.image.architecture == options.architecture)
            && (options.rawBase == 0 || $0.image.format != .pe || $0.image.imageBase == options.rawBase) }) {
            return existing
        }
        guard FileManager.default.fileExists(atPath: url.path) else { throw .notFound("no file at \(url.path)") }
        let image = try Loader.load(url: url, options: options)
        let id = state.withLock { s -> String in
            s.counter += 1
            return "b\(s.counter)"
        }
        let program = Program(id: id, image: image, url: url)
        var store: ProjectStore?
        if let projectFile {
            store = try ProjectStore(url: projectFile)
            if let expected = store?.binaryReference?.key, expected != Self.projectKey(image) {
                throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) is not the binary \(projectFile.lastPathComponent) was saved from (it has changed or been rebuilt)")
            }
        } else if let dir = projectsDirectory {
            store = try? ProjectStore(url: dir.appendingPathComponent("\(Self.projectKey(image))-\(image.architecture.rawValue).sqlite"))
        }
        let session = Session(id: id, program: program, store: store, projectFile: projectFile, member: options.member,
                              applyTypeLibraries: applyTypeLibraries)
        session.setAnalysisDefaults(defaultAnalysisOptions, override: analysisOptions)
        if applyPDB, image.format == .pe { PDBTools.enableAutoApply(program) }
        if let store {
            store.load(into: program)
            // Remember the binary so a copy of this database (Save Project As…) opens on its own.
            store.binaryReference = Self.binaryReference(for: session)
        }
        store?.attach(to: program)
        let registered = state.withLock { s in
            for openID in s.order where projectFile == nil {
                if let existing = s.sessions[openID], existing.cacheImage == nil, existing.projectFile == nil, existing.program.url == url,
                   existing.member == options.member,
                   options.architecture == nil || existing.image.architecture == options.architecture,
                   existing.image.imageBase == image.imageBase || existing.image.format != .pe {
                    return existing
                }
            }
            s.sessions[id] = session
            s.order.append(id)
            return session
        }
        if analyze, registered === session { startAnalysis(session, qos: analysisQoS) }
        return registered
    }

    /// Open (or return the already-open) dylib from a dyld shared cache. `image` is an install
    /// name or a unique suffix ("libsystem_c.dylib"); `cachePath` nil means the system cache.
    /// Annotations persist under a key built from the cache UUID, architecture and install name.
    public func openCacheImage(cachePath: String?, image: String, analyze: Bool = true) throws(SeeError) -> Session {
        let cacheURL = cachePath.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath).standardizedFileURL }
        if let u = cacheURL, !FileManager.default.fileExists(atPath: u.path) { throw .notFound("no file at \(u.path)") }
        let cache = try DyldSharedCache.open(url: cacheURL)
        let entry = try cache.findImage(image)
        if let existing = sessions().first(where: { $0.cacheImage == entry.path && $0.program.url == cache.url }) {
            return existing
        }
        let loaded = try cache.loadImage(entry)
        let id = state.withLock { s -> String in
            s.counter += 1
            return "b\(s.counter)"
        }
        let program = Program(id: id, image: loaded, url: cache.url)
        var store: ProjectStore?
        if let dir = projectsDirectory {
            var h: UInt64 = 0xcbf2_9ce4_8422_2325
            for b in entry.path.utf8 { h = (h ^ UInt64(b)) &* 0x100_0000_01b3 }
            let base = String((entry.path as NSString).lastPathComponent.map { $0.isLetter || $0.isNumber || $0 == "." ? $0 : "_" }.prefix(48))
            let key = "dsc-\(cache.uuid)-\(cache.architecture.rawValue)-\(base)-\(String(h, radix: 16))"
            store = try? ProjectStore(url: dir.appendingPathComponent("\(key).sqlite"))
        }
        let session = Session(id: id, program: program, store: store, cacheImage: entry.path, applyTypeLibraries: applyTypeLibraries)
        session.setAnalysisDefaults(defaultAnalysisOptions, override: nil)
        if let store { store.load(into: program) }
        store?.attach(to: program)
        state.withLock { s in
            s.sessions[id] = session
            s.order.append(id)
        }
        if analyze { startAnalysis(session) }
        return session
    }

    /// Start auto-analysis as a cancellable task (see `Session.analysisTask`). The work itself
    /// fans out to every core; the task only coordinates it.
    public func startAnalysis(_ session: Session, qos: DispatchQoS.QoSClass = .userInitiated) {
        let program = session.program
        let priority: TaskPriority = switch qos {
        case .userInteractive, .userInitiated: .userInitiated
        case .utility: .utility
        case .background: .background
        default: .medium
        }
        let options = session.analysisOptions
        session.setAnalysisTask(Task.detached(priority: priority) {
            try await Analyzer(program: program, options: options).analyze()
        })
    }

    public func close(_ id: String) throws(SeeError) {
        let removed = state.withLock { s -> Session? in
            s.order.removeAll { $0 == id }
            return s.sessions.removeValue(forKey: id)
        }
        guard let removed else { throw .notFound("binary_id \(id) is not open") }
        removed.cancelAnalysis()
        removed.store?.flush()
    }

    /// Wait until analysis completes or `timeout` elapses. Returns the final status. Wakes on
    /// the program's completion notification (no polling delay).
    public func waitForAnalysis(_ session: Session, timeout: TimeInterval) async -> AnalysisStatus {
        await Self.waitForAnalysis(session.program, timeout: timeout)
    }

    /// Wait for `program`'s auto-analysis to complete (or fail/cancel), up to `timeout`.
    public static func waitForAnalysis(_ program: Program, timeout: TimeInterval) async -> AnalysisStatus {
        if program.status.isComplete { return program.status }
        let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let observer = program.observe { change in
            if case .analysis(let s) = change, s.isComplete { continuation.yield(); continuation.finish() }
        }
        defer { program.removeObserver(observer) }
        if program.status.isComplete { return program.status }
        await withTaskGroup(of: Void.self) { group in
            group.addTask { for await _ in stream { return } }
            group.addTask { try? await Task.sleep(for: .seconds(timeout)) }
            await group.next()
            group.cancelAll()
            continuation.finish()
        }
        return program.status
    }
}
