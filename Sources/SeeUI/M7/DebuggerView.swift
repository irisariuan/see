import SwiftUI
import SeeCore
import SeeTools
import SeeAnalysis
import SeeDebugger

/// LLDB panel for one document. All debugger work runs
/// on the DebugSession actor; this view only awaits results, so the main thread never blocks.
struct DebuggerView: View {
    @Bindable var model: DocumentModel
    @State private var session: DebugSession?
    @State private var state: DebugState?
    @State private var frames: [DebugFrame] = []
    @State private var registers: [DebugRegister] = []
    @State private var codeBreakpointIDs: [Address: Int] = [:]
    @State private var argsText = ""
    @State private var error: String?
    @State private var working = false
    @State private var target = DebugTargetSettings()
    @State private var tab: DebuggerTab = .stack
    @State private var breakpointList: [DebugBreakpoint] = []
    @State private var watchpointList: [DebugWatchpoint] = []
    @State private var watchExpressions: [String] = []
    @State private var watchValues: [String: String] = [:]
    @State private var expressionText = ""
    @State private var watchAddressText = ""
    @State private var watchSize = 8
    @State private var watchKind: WatchKind = .write
    @State private var logLines: [DebugLogEntry] = []
    @State private var traceSteps = 10_000
    @State private var traceSummary: String?
    @State private var coverage: DebugCoverage?
    @State private var recording = false
    @State private var recordCount = 0

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            DebugTargetPicker(settings: $target).disabled(session != nil)
            controls
            if let error { Text(error).foregroundStyle(.red).font(.caption).textSelection(.enabled) }
            if let state { Text(summary(state)).font(.callout.monospaced()).textSelection(.enabled) }
            // Segments while they fit; a pop-up menu in narrow panes.
            ViewThatFits(in: .horizontal) {
                tabPicker.pickerStyle(.segmented)
                tabPicker.pickerStyle(.menu).fixedSize()
            }
            switch tab {
            case .stack: stackPane
            case .breakpoints: breakpointsPane
            case .watch: watchPane
            case .log: logPane
            case .trace: tracePane
            }
        }
        .padding(8)
        .onDisappear {
            model.debugCoverage = []
            if let s = session { Task { await DebuggerManager.shared.remove(s.id) } }
        }
        .onAppear { openPendingCore() }
        .onReceive(NotificationCenter.default.publisher(for: .seeOpenCoreFile)) { n in
            if (n.object as AnyObject?) === model { openPendingCore() }
        }
    }

    private var tabPicker: some View {
        Picker("", selection: $tab) {
            ForEach(DebuggerTab.allCases) { Text($0.title).tag($0) }
        }
        .labelsHidden()
    }

    private var stackPane: some View {
            AdaptiveSplit(minFirst: CGSize(width: 200, height: 90), minSecond: CGSize(width: 200, height: 90)) {
                List(frames, id: \.index) { f in
                    HStack {
                        Text("#\(f.index)").foregroundStyle(.secondary)
                        Text(f.label ?? f.function ?? f.pc?.description ?? "?")
                        Spacer()
                        Text(f.staticAddress?.description ?? f.pc?.description ?? "").foregroundStyle(.secondary)
                    }
                    .font(.caption.monospaced())
                    .onTapGesture { if let s = f.staticAddress?.value { model.go(to: s) } }
                }
            } second: {
                List(registers, id: \.name) { r in
                    HStack {
                        Text(r.name).frame(width: 50, alignment: .leading)
                        Text(r.u64?.description ?? r.value ?? "")
                        if let l = r.label { Text(l).foregroundStyle(.secondary) }
                    }
                    .font(.caption.monospaced())
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: Breakpoints

    private var breakpointsPane: some View {
        List(breakpointList, id: \.id) { bp in
            HStack(spacing: 8) {
                Toggle("", isOn: Binding(get: { bp.enabled }, set: { on in modify(bp.id, BreakpointChange(enabled: on)) }))
                    .labelsHidden().toggleStyle(.checkbox)
                Text("\(bp.id)").foregroundStyle(.secondary).frame(width: 24, alignment: .trailing)
                Text(bp.locations.first.map { $0.label ?? $0.function ?? $0.loadAddress?.description ?? "?" } ?? (bp.spec ?? "pending"))
                    .onTapGesture { if let s = bp.locations.first?.staticAddress?.value { model.go(to: s) } }
                Spacer()
                Text("hits \(bp.hitCount)").foregroundStyle(.secondary)
                Stepper("ignore \(bp.ignoreCount ?? 0)", value: Binding(get: { bp.ignoreCount ?? 0 },
                                                                     set: { n in modify(bp.id, BreakpointChange(ignoreCount: max(0, n))) }), in: 0...1_000_000)
                    .fixedSize()
                LogField(initial: bp.log ?? "", placeholder: "log message ({expr})") { text in modify(bp.id, BreakpointChange(log: text)) }
                    .frame(width: 200)
                LogField(initial: bp.condition ?? "", placeholder: "condition") { text in modify(bp.id, BreakpointChange(condition: text)) }
                    .frame(width: 120)
            }
            .font(.caption.monospaced())
        }
        .overlay { if breakpointList.isEmpty { Text("No breakpoints. Set them with ⌘B in the listing or the Break at field.").foregroundStyle(.secondary).font(.caption) } }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func modify(_ id: Int, _ change: BreakpointChange) {
        guard let s = session, state?.isStopped == true || state?.state == "none" else { return }
        Task {
            do { _ = try await s.modifyBreakpoint(id, change); await refreshPanels() } catch { self.error = (error as? SeeError)?.message ?? "\(error)" }
        }
    }

    // MARK: Watch

    private var watchPane: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                TextField("Expression (evaluated at every stop; may call target functions)", text: $expressionText)
                    .onSubmit(addExpression)
                Button("Watch", systemImage: "plus") { addExpression() }.disabled(expressionText.isEmpty)
            }
            List {
                Section("Expressions") {
                    ForEach(watchExpressions, id: \.self) { e in
                        HStack {
                            Text(e)
                            Spacer()
                            Text(watchValues[e] ?? "—").foregroundStyle(.secondary).textSelection(.enabled)
                            Button("Remove", systemImage: "minus.circle") { watchExpressions.removeAll { $0 == e } }
                                .buttonStyle(.borderless).labelStyle(.iconOnly)
                        }
                    }
                }
                Section("Watchpoints") {
                    ToolbarRow {
                        TextField("Address (runtime hex) or See name", text: $watchAddressText).frame(width: 220)
                        Picker("", selection: $watchSize) { ForEach([1, 2, 4, 8], id: \.self) { Text("\($0) B").tag($0) } }.frame(width: 70)
                        Picker("", selection: $watchKind) { ForEach(WatchKind.allCases, id: \.self) { Text($0.rawValue).tag($0) } }.frame(width: 110)
                        Button("Add Watchpoint") { addWatchpoint() }.disabled(watchAddressText.isEmpty || state?.isStopped != true)
                    }
                    ForEach(watchpointList, id: \.id) { w in
                        HStack {
                            Text("\(w.id)").foregroundStyle(.secondary)
                            Text("\(w.kind ?? "?") \(w.size) B at \(w.label ?? w.address?.description ?? "?")")
                            Spacer()
                            Text("hits \(w.hitCount)").foregroundStyle(.secondary)
                            Button("Remove", systemImage: "trash") { removeWatchpoint(w.id) }.buttonStyle(.borderless).labelStyle(.iconOnly)
                        }
                    }
                }
            }
            .font(.caption.monospaced())
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func addExpression() {
        let e = expressionText.trimmingCharacters(in: .whitespaces)
        guard !e.isEmpty, !watchExpressions.contains(e) else { return }
        watchExpressions.append(e)
        expressionText = ""
        Task { await evaluateWatches() }
    }

    private func evaluateWatches() async {
        guard let s = session, state?.isStopped == true else { return }
        for e in watchExpressions {
            do {
                let v = try await s.evaluate(EvaluateRequest(e, depth: 0))
                watchValues[e] = v.error.map { "error: \($0)" } ?? [v.value, v.summary, v.label.map { "<\($0)>" }].compactMap { $0 }.joined(separator: " ")
            } catch {
                watchValues[e] = error.message
            }
        }
    }

    private func addWatchpoint() {
        guard let s = session else { return }
        let text = watchAddressText.trimmingCharacters(in: .whitespaces)
        let program = model.session.program
        let size = watchSize, kind = watchKind
        act {
            var address: UInt64
            if text.hasPrefix("0x"), let v = UInt64(text.dropFirst(2), radix: 16) {
                address = v
            } else if let a = await EngineAsync.resolve(program, text) {
                address = try await s.toRuntime(a)
            } else {
                throw SeeError.invalidArgument(field: "address", message: "'\(text)' is not hex or a name in this binary")
            }
            _ = try await s.setWatchpoint(WatchpointRequest(runtimeAddress: address, size: size, kind: kind))
            watchAddressText = ""
            await refreshPanels()
        }
    }

    private func removeWatchpoint(_ id: Int) {
        guard let s = session else { return }
        act {
            try await s.removeWatchpoint(id)
            await refreshPanels()
        }
    }

    // MARK: Log

    private var logPane: some View {
        List(logLines, id: \.seq) { l in
            HStack(alignment: .firstTextBaseline) {
                Text("#\(l.breakpointId ?? 0)").foregroundStyle(.secondary)
                Text(l.label ?? l.pc?.description ?? "").foregroundStyle(.secondary)
                    .onTapGesture { if let s = l.staticAddress?.value { model.go(to: s) } }
                Text(l.message).textSelection(.enabled)
            }
            .font(.caption.monospaced())
        }
        .overlay { if logLines.isEmpty { Text("Logpoint messages and breakpoint command output appear here.").foregroundStyle(.secondary).font(.caption) } }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: Trace

    private var tracePane: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Stepper("Instructions: \(traceSteps)", value: $traceSteps, in: 100...1_000_000, step: 1000).fixedSize()
                Button("Trace Instructions") { runTrace(TraceRequest(mode: .instructions, maxSteps: traceSteps, timeout: 600)) }
                    .help("Single-step and record every executed address (a few hundred instructions per second)")
                Button("Trace Function at Cursor") { traceFunctionAtCursor() }
                    .help("Run to the function under the cursor and record it until it returns")
                Button("Trace All Functions") { runTrace(TraceRequest(mode: .functions, timeout: 600)) }
                    .help("Auto-continuing breakpoints on every function entry and return address until the process stops or exits")
                Button("Trace All Blocks") { runTrace(TraceRequest(mode: .blocks, timeout: 600)) }
                    .help("Auto-continuing breakpoints on every basic-block start: full coverage at near native speed on static code")
            }
            .disabled(working || state?.isStopped != true)
            HStack {
                Button("Export Coverage…") { exportCoverage() }.disabled(coverage == nil)
                Button("Clear") {
                    guard let s = session else { return }
                    Task { await s.clearTrace(); await refreshCoverage() }
                }
                if let traceSummary { Text(traceSummary).font(.caption).foregroundStyle(.secondary) }
            }
            List(coverage?.functions ?? [], id: \.address) { f in
                HStack {
                    Text(f.name)
                    Spacer()
                    Text("\(f.instructionsHit)/\(f.instructions) insns").foregroundStyle(.secondary)
                    Text("\(f.hits) hits").foregroundStyle(.secondary).frame(width: 90, alignment: .trailing)
                }
                .font(.caption.monospaced())
                .onTapGesture { model.go(to: f.address.value) }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func runTrace(_ r: TraceRequest) {
        act { s in
            let res = try await s.trace(r)
            traceSummary = "\(res.mode): \(res.steps) \(r.mode == .instructions ? "steps" : "hits"), \(res.reason); \(res.uniqueAddresses) addresses covered"
            await refreshCoverage()
            return res.state
        }
    }

    private func traceFunctionAtCursor() {
        let program = model.session.program
        guard let cursor = model.selection, let f = program.function(containing: cursor) else {
            error = "Put the cursor in a function first."
            return
        }
        act { s in
            let lo = try await s.toRuntime(f.lowAddress)
            let hi = try await s.toRuntime(f.highAddress)
            let res = try await s.trace(TraceRequest(mode: .instructions, maxSteps: traceSteps, rangeStart: lo, rangeEnd: hi, timeout: 600))
            traceSummary = "\(program.label(for: f.address)): \(res.steps) steps, \(res.reason)"
            await refreshCoverage()
            return res.state
        }
    }

    private func refreshCoverage() async {
        guard let s = session else { return }
        coverage = await s.coverage()
        model.debugCoverage = await s.coverageStaticAddresses()
    }

    private func exportCoverage() {
        guard let s = session else { return }
        let panel = NSSavePanel()
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = "\(model.session.program.url.deletingPathExtension().lastPathComponent)-coverage.txt"
        panel.message = "Export trace coverage: .txt (module+offset, Lighthouse), .csv, .json, or .addresses."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let format: CoverageFormat = switch url.pathExtension.lowercased() {
        case "csv": .csv
        case "json": .json
        case "addresses": .addresses
        default: .modoff
        }
        Task {
            let text = await s.exportCoverage(format)
            do { try Data(text.utf8).write(to: url, options: .atomic) } catch { self.error = error.localizedDescription }
        }
    }

    // MARK: Record

    private func toggleRecording() {
        guard let s = session else { return }
        Task {
            do {
                if recording { await s.stopRecording() } else { try await s.startRecording() }
                recording = await s.isRecording
                recordCount = await s.recordStatus.records
            } catch { self.error = (error as? SeeError)?.message ?? "\(error)" }
        }
    }

    private var controls: some View {
        ToolbarRow {
            TextField("Break at", text: $model.debugBreakText).frame(width: 140)
            TextField("Arguments", text: $argsText).frame(width: 160)
            Button(target.kind == .local ? "Launch" : "Connect", systemImage: target.kind == .local ? "play.fill" : "network") {
                act { if target.kind == .local { try await launch() } else { try await connect() } }
            }
                .disabled(working || session != nil)
                .help(target.kind == .local ? "Launch under LLDB (runs the target's code)" : "Connect LLDB to \(target.label)")
            Button("Open Core File", systemImage: "doc.text.magnifyingglass") { PendingCoreFiles.choose(for: model) }
                .disabled(working || session != nil)
                .help("Load a Mach-O core, ELF core or minidump of this binary")
            Button("Continue", systemImage: "forward.fill") { act { s in try await s.resume() } }
            Button("Step Over", systemImage: "arrow.turn.down.right") { act { s in try await s.step(.over) } }
            Button("Step Into", systemImage: "arrow.down.to.line") { act { s in try await s.step(.into) } }
            Button("Step Out", systemImage: "arrow.up.to.line") { act { s in try await s.step(.out) } }
            Button("Step Instruction", systemImage: "arrow.down.right") { act { s in try await s.step(.instruction) } }
                .help("Step one instruction")
            Button(recording ? "Stop Recording" : "Record", systemImage: recording ? "record.circle.fill" : "record.circle") { toggleRecording() }
                .foregroundStyle(recording ? .red : .primary)
                .disabled(session == nil || state?.isStopped != true)
                .help("Record each instruction's register and memory changes so you can step back (stepping becomes slower)")
            Button("Step Back", systemImage: "arrow.uturn.backward") { act { s in try await s.stepBack() } }
                .disabled(recordCount == 0)
                .help("Undo the last recorded instruction (\(recordCount) recorded)")
            Button("Interrupt", systemImage: "pause.fill") { act(allowWhileWorking: true) { s in try await s.interrupt() } }
            Button("Kill", systemImage: "stop.fill") {
                guard let s = session else { return }
                Task {
                    state = try? await s.kill()
                    await DebuggerManager.shared.remove(s.id)
                    session = nil
                    codeBreakpointIDs = [:]
                    recording = false
                    recordCount = 0
                }
            }
        }
        .labelStyle(.iconOnly)
    }

    private func summary(_ s: DebugState) -> String {
        var t = s.state
        if let stop = s.stop { t += " — \(stop.reason) at \(stop.frame?.label ?? stop.frame?.function ?? "?")" }
        if let e = s.exitStatus, s.state == "exited" { t += " — exit status \(e)" }
        if s.timedOut { t += " (still running)" }
        if let c = s.connection { t = "\(c): " + t }
        return t
    }

    private func launch() async throws(SeeError) {
        let sess = model.session
        let text = model.debugBreakText.trimmingCharacters(in: .whitespaces)
        let b: BreakpointLocation
        if text.hasPrefix("0x"), let v = UInt64(text.dropFirst(2), radix: 16) {
            b = .staticAddress(v)
        } else if let a = await EngineAsync.resolve(sess.program, text), sess.image.isExecutable(a), sess.program.function(at: a)?.kind != .importStub {
            b = .staticAddress(a)
        } else {
            b = .symbol(text)
        }
        let addresses = model.codeBreakpoints.sorted()
        var breakpoints = addresses.map { BreakpointRequest(.staticAddress($0)) }
        if !text.isEmpty { breakpoints.append(BreakpointRequest(b)) }
        let opts = LaunchOptions(path: sess.path, arch: sess.image.architecture.rawValue,
                                 arguments: argsText.split(separator: " ").map(String.init),
                                 breakpoints: breakpoints)
        let (d, st) = try await DebuggerManager.shared.launch(opts, binding: StaticBinding(binaryID: sess.id, program: sess.program))
        session = d
        let installed = (try? await d.breakpoints()) ?? []
        for address in addresses {
            codeBreakpointIDs[address] = installed.filter { $0.spec == "static \(address.hex)" }.map(\.id).min()
        }
        await show(st)
    }

    private func connect() async throws(SeeError) {
        let sess = model.session
        let (d, st) = try await DebuggerManager.shared.connect(target.remoteOptions(path: sess.path),
                                                               binding: StaticBinding(binaryID: sess.id, program: sess.program))
        session = d
        RecentDebugTargets.remember(target)
        if st.isStopped { try? await syncCodeBreakpoints(d) }
        await show(st)
    }

    private func openPendingCore() {
        guard let url = PendingCoreFiles.take(for: model) else { return }
        guard session == nil else { error = "End the current debug session before opening a core file."; return }
        act {
            let sess = model.session
            let (d, st) = try await DebuggerManager.shared.loadCore(CoreOptions(corePath: url.path, executablePath: sess.path),
                                                                    binding: StaticBinding(binaryID: sess.id, program: sess.program))
            session = d
            await show(st)
        }
    }

    private func syncCodeBreakpoints(_ session: DebugSession) async throws(SeeError) {
        let requested = model.codeBreakpoints
        for (address, id) in codeBreakpointIDs where !requested.contains(address) {
            try await session.removeBreakpoint(id)
            codeBreakpointIDs.removeValue(forKey: address)
        }
        for address in requested.sorted() where codeBreakpointIDs[address] == nil {
            codeBreakpointIDs[address] = try await session.setBreakpoint(BreakpointRequest(.staticAddress(address))).id
        }
    }

    private func act(allowWhileWorking: Bool = false, _ body: @escaping (DebugSession) async throws -> DebugState) {
        guard let s = session, allowWhileWorking || !working else { return }
        working = true
        Task {
            defer { working = false }
            do {
                if !allowWhileWorking, state?.isStopped == true { try await syncCodeBreakpoints(s) }
                await show(try await body(s))
            } catch { self.error = (error as? SeeError)?.message ?? "\(error)" }
        }
    }

    private func act(_ body: @escaping () async throws -> Void) {
        working = true
        Task {
            defer { working = false }
            do { try await body() } catch { self.error = (error as? SeeError)?.message ?? "\(error)" }
        }
    }

    private func show(_ st: DebugState) async {
        error = nil
        state = st
        if let s = session {
            logLines = await s.log(since: 0, limit: 10_000)
            recordCount = await s.recordStatus.records
        }
        guard st.isStopped, let s = session else { frames = []; registers = []; return }
        if let address = st.stop?.frame?.staticAddress?.value { model.go(to: address) }
        frames = (try? await s.backtrace(limit: 64).frames) ?? []
        registers = (try? await s.registers().registers) ?? []
        await refreshPanels()
        await evaluateWatches()
    }

    private func refreshPanels() async {
        guard let s = session, state?.isStopped == true else { return }
        breakpointList = (try? await s.breakpoints()) ?? breakpointList
        watchpointList = (try? await s.watchpoints()) ?? watchpointList
    }
}

enum DebuggerTab: String, CaseIterable, Identifiable {
    case stack, breakpoints, watch, log, trace
    var id: String { rawValue }
    var title: String {
        switch self {
        case .stack: "Stack"
        case .breakpoints: "Breakpoints"
        case .watch: "Watch"
        case .log: "Log"
        case .trace: "Trace"
        }
    }
}

/// Text field that reports its text when the user presses Return.
private struct LogField: View {
    let initial: String
    let placeholder: String
    let commit: (String) -> Void
    @State private var text: String

    init(initial: String, placeholder: String, commit: @escaping (String) -> Void) {
        self.initial = initial
        self.placeholder = placeholder
        self.commit = commit
        _text = State(initialValue: initial)
    }

    var body: some View {
        TextField(placeholder, text: $text)
            .onSubmit { commit(text) }
            .onChange(of: initial) { _, v in text = v }
    }
}
