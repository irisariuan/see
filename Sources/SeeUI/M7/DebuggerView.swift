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

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            DebugTargetPicker(settings: $target).disabled(session != nil)
            controls
            if let error { Text(error).foregroundStyle(.red).font(.caption).textSelection(.enabled) }
            if let state { Text(summary(state)).font(.callout.monospaced()).textSelection(.enabled) }
            HSplitView {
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
                .frame(minWidth: 200, maxHeight: .infinity)
                List(registers, id: \.name) { r in
                    HStack {
                        Text(r.name).frame(width: 50, alignment: .leading)
                        Text(r.u64?.description ?? r.value ?? "")
                        if let l = r.label { Text(l).foregroundStyle(.secondary) }
                    }
                    .font(.caption.monospaced())
                }
                .frame(minWidth: 200, maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .padding(8)
        .onDisappear { if let s = session { Task { await DebuggerManager.shared.remove(s.id) } } }
        .onAppear { openPendingCore() }
        .onReceive(NotificationCenter.default.publisher(for: .seeOpenCoreFile)) { n in
            if (n.object as AnyObject?) === model { openPendingCore() }
        }
    }

    private var controls: some View {
        HStack {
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
            Button("Interrupt", systemImage: "pause.fill") { act(allowWhileWorking: true) { s in try await s.interrupt() } }
            Button("Kill", systemImage: "stop.fill") {
                guard let s = session else { return }
                Task {
                    state = try? await s.kill()
                    await DebuggerManager.shared.remove(s.id)
                    session = nil
                    codeBreakpointIDs = [:]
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
        guard st.isStopped, let s = session else { frames = []; registers = []; return }
        if let address = st.stop?.frame?.staticAddress?.value { model.go(to: address) }
        frames = (try? await s.backtrace(limit: 64).frames) ?? []
        registers = (try? await s.registers().registers) ?? []
    }
}
