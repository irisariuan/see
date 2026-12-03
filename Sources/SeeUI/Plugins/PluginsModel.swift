public import SwiftUI
import AppKit
import SeeCore
public import SeeTools
import SeeAnalysis
import Observation

/// App-wide plugin state: what is installed, enabled and trusted, the handlers in flight and
/// their output. Plugins run through `PluginHost` against the app's shared registry, so their
/// tool calls show in the agent strip and their tools are served to attached agents.
@Observable
public final class PluginsModel {
    public static let shared = PluginsModel()

    public private(set) var directory = PluginLoader.defaultDirectory
    public private(set) var plugins: [Plugin] = []
    public private(set) var loadErrors: [PluginLoadError] = []
    /// Last runtime error per plugin id (cleared on the next success of the same handler).
    public private(set) var runtimeErrors: [String: [String]] = [:]
    private(set) var states: [String: PluginStateStore.Entry] = [:]
    /// Handlers in flight that show progress (commands, actions, analysis passes).
    private(set) var running: [RunningHandler] = []
    /// Recent output lines from all plugins, newest last.
    private(set) var output: [OutputLine] = []
    /// Bumps when a document's cursor moves (panels that follow the cursor refresh on it).
    private(set) var cursorRevision = 0

    @ObservationIgnored private var host: PluginHost?
    @ObservationIgnored private var registeredTools: [String: Plugin] = [:]
    @ObservationIgnored private var started = false
    @ObservationIgnored private var documents: [String: DocumentHooks] = [:]
    @ObservationIgnored private var busyHooks: Set<String> = []

    struct RunningHandler: Identifiable {
        let id = UUID()
        var pluginID: String
        var title: String
        var binaryID: String?
        var fraction: Double?
        var message: String?
        var task: Task<Void, Never>?
    }

    struct OutputLine: Identifiable {
        let id = UUID()
        var pluginID: String
        var level: ScriptLogEntry.Level
        var text: String
    }

    private var store: PluginStateStore { PluginStateStore(pluginsDirectory: directory) }

    /// Called once at app launch: load plugins, register tools, ask about untrusted plugins.
    public func start() {
        guard !started else { return }
        started = true
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        reload()
        DispatchQueue.main.async { self.promptForUntrusted() }
    }

    /// Rescan the plugins directory and re-register tools.
    public func reload() {
        // A new host picks up a changed Python interpreter; tools are re-registered below.
        let interpreter = UserDefaults.standard.string(forKey: PythonEngine.interpreterDefaultsKey).flatMap { $0.isEmpty ? nil : $0 }
        host = PluginHost(registry: AppModel.shared.registry, pythonInterpreter: interpreter)
        let (found, errors) = PluginLoader.load(from: directory)
        plugins = found
        loadErrors = errors
        states = store.load()
        syncTools()
    }

    private func syncTools() {
        guard let host else { return }
        for (_, p) in registeredTools { host.unregisterTools(of: p) }
        registeredTools = [:]
        for p in runnablePlugins {
            let problems = host.registerTools(of: p)
            if !problems.isEmpty { runtimeErrors[p.id, default: []].append(contentsOf: problems) }
            registeredTools[p.id] = p
        }
    }

    // MARK: State

    func entry(_ p: Plugin) -> PluginStateStore.Entry { states[p.id] ?? .init() }
    func isTrusted(_ p: Plugin) -> Bool { entry(p).trustedHash == p.contentHash }
    func isEnabled(_ p: Plugin) -> Bool { entry(p).enabled }
    func isRunnable(_ p: Plugin) -> Bool { isEnabled(p) && isTrusted(p) }
    var runnablePlugins: [Plugin] { plugins.filter(isRunnable) }

    func setEnabled(_ p: Plugin, _ on: Bool) { update(p) { $0.enabled = on } }
    func trust(_ p: Plugin) { update(p) { $0.trustedHash = p.contentHash; $0.enabled = true } }
    func revokeTrust(_ p: Plugin) { update(p) { $0.trustedHash = nil } }

    private func update(_ p: Plugin, _ body: (inout PluginStateStore.Entry) -> Void) {
        do throws(SeeError) { try store.update(p.id, body) } catch {
            runtimeErrors[p.id, default: []].append(error.message)
        }
        states = store.load()
        syncTools()
    }

    /// First-run trust prompt, one per enabled plugin that is new or changed since it was trusted.
    func promptForUntrusted() {
        for p in plugins where isEnabled(p) && !isTrusted(p) {
            let alert = NSAlert()
            let changed = entry(p).trustedHash != nil
            alert.messageText = changed ? L("“\(p.manifest.name)” has changed. Allow it to run?") : L("Allow the plugin “\(p.manifest.name)” to run?")
            let author = p.manifest.author.map { L(" by \($0)") } ?? ""
            let warning = p.language == .python
                ? L("Plugins run with the same permissions as your scripts: they can read and edit every open binary, and as Python processes they can also read and write your files and use the network. Only allow plugins you trust.")
                : L("Plugins run with the same permissions as your scripts: they can read and edit every open binary. Only allow plugins you trust.")
            alert.informativeText = """
                \(p.id) \(p.manifest.version)\(author) — \(p.language == .python ? "Python" : "JavaScript")
                \(p.directory.path)

                \(warning)
                """
            alert.addButton(withTitle: L("Allow"))
            alert.addButton(withTitle: L("Don’t Allow"))
            alert.addButton(withTitle: L("Show in Finder"))
            switch alert.runModal() {
            case .alertFirstButtonReturn: trust(p)
            case .alertThirdButtonReturn:
                NSWorkspace.shared.activateFileViewerSelecting([p.directory])
                setEnabled(p, false)
            default: setEnabled(p, false)
            }
        }
    }

    func revealDirectory() {
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        NSWorkspace.shared.activateFileViewerSelecting([directory])
    }

    // MARK: Running handlers

    /// Run a command, address action or analysis pass with progress and cancel.
    func run(_ p: Plugin, kind: PluginHandlerKind, id: String, title: String, in doc: DocumentModel?, address: Address? = nil) {
        guard let host, isRunnable(p) else { return }
        var context: [String: JSONValue] = [:]
        if let address { context["address"] = .string(address.hex) }
        let binaryID = doc?.session.id
        let selected = doc?.selection?.hex
        var handler = RunningHandler(pluginID: p.id, title: title, binaryID: binaryID)
        let rid = handler.id
        handler.task = Task { [weak self] in
            let r = await host.invoke(p, PluginDispatch(kind: kind, id: id, context: .object(context)), binaryID: binaryID,
                                      selectedAddress: selected,
                                      onLog: { e in Task { @MainActor in self?.append(p.id, e.level, e.message) } },
                                      onProgress: { f, m in Task { @MainActor in self?.progress(rid, f, m) } })
            await Task.yield()
            self?.finished(rid, p: p, title: title, result: r, doc: doc)
        }
        running.append(handler)
    }

    func cancel(_ id: UUID) { running.first { $0.id == id }?.task?.cancel() }

    private func progress(_ id: UUID, _ f: Double?, _ m: String?) {
        guard let i = running.firstIndex(where: { $0.id == id }) else { return }
        if let f { running[i].fraction = f }
        if let m { running[i].message = m }
    }

    private func finished(_ id: UUID, p: Plugin, title: String, result r: ScriptResult, doc: DocumentModel?) {
        running.removeAll { $0.id == id }
        if let e = r.error {
            let text = "\(title): \(e.code): \(e.message)" + (e.line.map { " (line \($0))" } ?? "")
            record(p.id, text)
            doc?.log("Plugin \(p.manifest.name) — \(text)", isError: e.code != "cancelled")
        } else {
            runtimeErrors[p.id] = nil
            var summary = "\(title) done in \(Int(r.duration * 1000)) ms"
            if case .string(let s) = r.value { summary += ": " + s } else if r.value != .null { summary += ": " + r.value.jsonString() }
            append(p.id, .info, summary)
            doc?.log("Plugin \(p.manifest.name) — \(summary.prefix(300))")
        }
    }

    private func record(_ pluginID: String, _ text: String) {
        var list = runtimeErrors[pluginID] ?? []
        list.append(text)
        runtimeErrors[pluginID] = Array(list.suffix(10))
        append(pluginID, .error, text)
    }

    private func append(_ pluginID: String, _ level: ScriptLogEntry.Level, _ text: String) {
        output.append(OutputLine(pluginID: pluginID, level: level, text: text))
        if output.count > 1000 { output.removeFirst(output.count - 1000) }
    }

    func clearOutput() { output.removeAll() }

    /// Panel content: the handler's declarative result.
    func panel(_ p: Plugin, _ panelID: String, doc: DocumentModel) async -> Result<JSONValue, ScriptFailure> {
        guard let host, isRunnable(p) else { return .failure(ScriptFailure(code: "disabled", message: "the plugin is disabled or not trusted")) }
        var context: [String: JSONValue] = [:]
        if let a = doc.selection { context["address"] = .string(a.hex) }
        let r = await host.invoke(p, PluginDispatch(kind: .panel, id: panelID, context: .object(context)), binaryID: doc.session.id,
                                  selectedAddress: doc.selection?.hex,
                                  onLog: { [weak self] e in Task { @MainActor in self?.append(p.id, e.level, e.message) } })
        if let e = r.error {
            record(p.id, "panel \(panelID): \(e.code): \(e.message)")
            return .failure(e)
        }
        return .success(r.value)
    }

    /// Fire a hook in every runnable plugin that declares it. One invocation per plugin and
    /// event at a time; events that arrive meanwhile are dropped (cursor moves are frequent).
    func fire(_ hook: PluginManifest.Hook, event: [String: JSONValue], doc: DocumentModel) {
        guard let host else { return }
        for p in runnablePlugins where p.manifest.contributes.hooks.contains(hook) {
            let key = "\(p.id)/\(hook.rawValue)/\(doc.session.id)"
            guard busyHooks.insert(key).inserted else { continue }
            let binaryID = doc.session.id
            let selected = doc.selection?.hex
            Task { [weak self] in
                let r = await host.invoke(p, PluginDispatch(kind: .hook, id: hook.rawValue, context: ["event": .object(event)]),
                                          binaryID: binaryID, selectedAddress: selected,
                                          onLog: { e in Task { @MainActor in self?.append(p.id, e.level, e.message) } })
                guard let self else { return }
                self.busyHooks.remove(key)
                if let e = r.error { self.record(p.id, "hook \(hook.rawValue): \(e.code): \(e.message)") }
            }
        }
    }

    // MARK: Documents (hooks and analysis passes)

    /// Called by DocumentModel when a document opens.
    func documentOpened(_ doc: DocumentModel) {
        guard started else { return }
        let hooks = DocumentHooks(doc: doc, plugins: self)
        documents[doc.session.id] = hooks
        fire(.open, event: ["binary": .string(doc.session.id), "path": .string(doc.session.path)], doc: doc)
        hooks.begin()
    }

    func documentClosed(_ id: String) { documents[id] = nil }

    fileprivate func analysisCompleted(_ doc: DocumentModel) {
        fire(.analysis, event: ["binary": .string(doc.session.id), "functions": .int(Int64(doc.program.functionCount))], doc: doc)
        for p in runnablePlugins {
            for pass in p.manifest.contributes.analysisPasses {
                run(p, kind: .pass, id: pass.id, title: pass.title, in: doc)
            }
        }
    }

    fileprivate func cursorMoved(_ doc: DocumentModel, to address: Address) {
        cursorRevision &+= 1
        fire(.cursor, event: ["binary": .string(doc.session.id), "address": .string(address.hex),
                              "label": .string(doc.program.label(for: address))], doc: doc)
    }

    fileprivate func renamed(_ doc: DocumentModel, address: Address, name: String?, old: String?) {
        fire(.rename, event: ["binary": .string(doc.session.id), "address": .string(address.hex),
                              "name": name.map { .string($0) } ?? .null, "old_name": old.map { .string($0) } ?? .null,
                              "label": .string(doc.program.label(for: address))], doc: doc)
    }

    // MARK: Menus

    struct MenuCommand: Identifiable {
        var id: String { plugin.id + "/" + command.id }
        var plugin: Plugin
        var command: PluginManifest.Command
    }

    var commands: [MenuCommand] {
        runnablePlugins.flatMap { p in p.manifest.contributes.commands.map { MenuCommand(plugin: p, command: $0) } }
    }

    var addressActions: [MenuCommand] {
        runnablePlugins.flatMap { p in p.manifest.contributes.addressActions.map { MenuCommand(plugin: p, command: $0) } }
    }

    /// Command palette entries (⌘K).
    func paletteCommands(for doc: DocumentModel) -> [PaletteCommand] {
        var out = commands.map { c in
            PaletteCommand(title: c.command.title, category: "Plugin · \(c.plugin.manifest.name)", shortcut: nil, isEnabled: true) { [weak doc] in
                PluginsModel.shared.run(c.plugin, kind: .command, id: c.command.id, title: c.command.title, in: doc)
            }
        }
        if let a = doc.selection {
            out += addressActions.map { c in
                PaletteCommand(title: c.command.title + " at \(a.hex)", category: "Plugin · \(c.plugin.manifest.name)", shortcut: nil, isEnabled: true) { [weak doc] in
                    PluginsModel.shared.run(c.plugin, kind: .action, id: c.command.id, title: c.command.title, in: doc, address: a)
                }
            }
        }
        return out
    }

    /// "Plugins" submenu for address context menus, or nil when no plugin contributes actions.
    func addressMenu(_ address: Address, in doc: DocumentModel) -> NSMenuItem? {
        let actions = addressActions
        guard !actions.isEmpty else { return nil }
        let item = NSMenuItem(title: L("Plugins"), action: nil, keyEquivalent: "")
        let menu = NSMenu()
        let grouped = Dictionary(grouping: actions, by: \.plugin.id)
        for (i, pid) in grouped.keys.sorted().enumerated() {
            if i > 0 { menu.addItem(.separator()) }
            if grouped.count > 1, let name = grouped[pid]?.first?.plugin.manifest.name { menu.addItem(NSMenuItem.sectionHeader(title: name)) }
            for c in grouped[pid] ?? [] {
                menu.addItem(ClosureMenuItem(verbatim: c.command.title) { [weak doc] in
                    PluginsModel.shared.run(c.plugin, kind: .action, id: c.command.id, title: c.command.title, in: doc, address: address)
                })
            }
        }
        item.submenu = menu
        return item
    }

    struct PanelRef: Identifiable, Hashable {
        var id: String { plugin.id + "/" + panel.id }
        var plugin: Plugin
        var panel: PluginManifest.Panel
    }

    var panels: [PanelRef] {
        runnablePlugins.flatMap { p in p.manifest.contributes.panels.map { PanelRef(plugin: p, panel: $0) } }
    }

    func runAnalysisPasses(in doc: DocumentModel) {
        for p in runnablePlugins {
            for pass in p.manifest.contributes.analysisPasses { run(p, kind: .pass, id: pass.id, title: pass.title, in: doc) }
        }
    }
}

/// Watches one document for hook events: analysis completion, renames and cursor moves.
@MainActor
private final class DocumentHooks {
    weak var doc: DocumentModel?
    unowned let plugins: PluginsModel
    private let program: Program
    nonisolated(unsafe) private var observer: UUID?
    private var names: [Address: String] = [:]
    private var passesRan = false
    private var cursorTask: Task<Void, Never>?
    private var lastCursor: Address?

    init(doc: DocumentModel, plugins: PluginsModel) {
        self.doc = doc
        self.plugins = plugins
        program = doc.program
    }

    deinit {
        if let observer { program.removeObserver(observer) }
    }

    func begin() {
        guard let doc else { return }
        names = doc.program.userNames()
        let id = doc.session.id
        observer = doc.program.observe { change in
            Task { @MainActor in
                guard let hooks = PluginsModel.shared.hooks(for: id) else { return }
                hooks.handle(change)
            }
        }
        if doc.program.status.isComplete { analysisDone() }
        trackCursor()
    }

    private func handle(_ change: ProgramChange) {
        guard let doc else { return }
        switch change {
        case .analysis(let s) where s.isComplete:
            analysisDone()
        case .annotations(_, let addresses):
            let current = doc.program.userNames()
            for a in addresses where current[a] != names[a] {
                plugins.renamed(doc, address: a, name: current[a], old: names[a])
            }
            names = current
        default:
            break
        }
    }

    private func analysisDone() {
        guard !passesRan, let doc else { return }
        passesRan = true
        plugins.analysisCompleted(doc)
    }

    /// Debounced cursor events (300 ms after the cursor settles).
    private func trackCursor() {
        guard let doc else { return }
        let selection = withObservationTracking { doc.selection } onChange: { [weak self] in
            Task { @MainActor in self?.trackCursor() }
        }
        guard let selection, selection != lastCursor else { return }
        cursorTask?.cancel()
        cursorTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard !Task.isCancelled, let self, let doc = self.doc else { return }
            self.lastCursor = selection
            self.plugins.cursorMoved(doc, to: selection)
        }
    }
}

extension PluginsModel {
    fileprivate func hooks(for id: String) -> DocumentHooks? { documents[id] }
}
