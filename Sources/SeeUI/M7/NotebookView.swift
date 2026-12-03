import SwiftUI
import SeeTools
import SeeCore

/// Notebook-style scripting (docs/scripting.md, "Notebook"): a column of JavaScript and Python
/// cells run against the open binary. Each language has one persistent session per notebook
/// (a kept JSContext, a long-lived Python kernel), so variables from one cell are visible to
/// the next; results, logs and errors show under each cell.
struct NotebookView: View {
    let model: DocumentModel

    struct Output: Identifiable, Hashable {
        let id = UUID()
        var level: ScriptLogEntry.Level
        var text: String
    }

    struct Cell: Identifiable, Hashable {
        var id = UUID()
        var language: ScriptLanguage
        var source: String
        var outputs: [Output] = []
        var result: String?
        var error: String?
        /// Execution count, as in Jupyter ([3]); nil = not run in this session.
        var count: Int?
        var duration: TimeInterval?
    }

    /// Saved cell sources (outputs are not saved).
    @AppStorage("notebook.cells") private var saved = ""
    @State private var cells: [Cell] = []
    @State private var running: UUID?
    @State private var queue: Task<Void, Never>?
    @State private var counter = 0
    @State private var engine: ScriptEngine?
    @State private var kernel: PythonKernel?
    /// The JavaScript session key (new after a restart, so the old context is never reused).
    @State private var session = UUID().uuidString

    var body: some View {
        VStack(spacing: 0) {
            toolbar.padding(8)
            Divider()
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach($cells) { $cell in
                        cellView($cell)
                    }
                    HStack {
                        Button("JavaScript Cell", systemImage: "plus") { add(.javascript) }
                        Button("Python Cell", systemImage: "plus") { add(.python) }
                    }
                    .buttonStyle(.borderless)
                    .padding(.leading, 40)
                }
                .padding(12)
            }
        }
        .onAppear(perform: load)
        .onChange(of: cells.map { "\($0.language.rawValue)\u{1}\($0.source)" }) { _, _ in save() }
        .onDisappear { kernel?.restart() }
    }

    private var toolbar: some View {
        HStack {
            Button(queue == nil ? "Run All" : "Stop", systemImage: queue == nil ? "forward.end.fill" : "stop.fill") {
                if queue == nil { runAll() } else { stop() }
            }
            .keyboardShortcut(.return, modifiers: [.command, .shift])
            Button("Restart", systemImage: "arrow.clockwise") { restart() }
                .help("Discard every variable: new JavaScript context and Python kernel")
                .disabled(queue != nil)
            Button("Clear Outputs", systemImage: "trash") {
                for i in cells.indices { cells[i].outputs = []; cells[i].result = nil; cells[i].error = nil; cells[i].duration = nil }
            }
            if let address = model.selection {
                Text("Cursor \(address.hex)").font(.caption.monospaced()).foregroundStyle(.secondary)
                    .help("Each cell sees the cursor at the time it runs (see.selectedAddress / see.selected_address)")
            }
            Spacer()
            if kernel?.isAlive == true {
                Label("Python kernel", systemImage: "circle.fill").font(.caption).foregroundStyle(.green).labelStyle(.titleAndIcon)
            }
        }
        .labelStyle(.titleAndIcon)
    }

    private func cellView(_ cell: Binding<Cell>) -> some View {
        let c = cell.wrappedValue
        let isRunning = running == c.id
        return HStack(alignment: .top, spacing: 8) {
            VStack(spacing: 4) {
                Text(isRunning ? "[*]" : c.count.map { "[\($0)]" } ?? "[ ]")
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                Button("Run", systemImage: isRunning ? "hourglass" : "play.fill") { runCells([c.id]) }
                    .labelStyle(.iconOnly).buttonStyle(.borderless)
                    .disabled(queue != nil)
                    .help("Run this cell")
            }
            .frame(width: 32)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Picker("Language", selection: cell.language) {
                        Text("JavaScript").tag(ScriptLanguage.javascript)
                        Text("Python").tag(ScriptLanguage.python)
                    }
                    .labelsHidden().fixedSize().controlSize(.small)
                    Spacer()
                    Button("Run Cell and Below", systemImage: "arrow.down.to.line") { runFrom(c.id) }
                        .disabled(queue != nil)
                    Button("Move Up", systemImage: "arrow.up") { move(c.id, by: -1) }
                    Button("Move Down", systemImage: "arrow.down") { move(c.id, by: 1) }
                    Button("Delete Cell", systemImage: "xmark") { cells.removeAll { $0.id == c.id } }
                        .disabled(isRunning)
                }
                .labelStyle(.iconOnly).buttonStyle(.borderless).controlSize(.small)
                TextEditor(text: cell.source)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .scrollDisabled(true)
                    .frame(minHeight: max(44, CGFloat(c.source.split(separator: "\n", omittingEmptySubsequences: false).count) * 17 + 10))
                    .padding(4)
                    .background(RoundedRectangle(cornerRadius: 6).fill(.background.secondary))
                outputs(c)
            }
        }
    }

    @ViewBuilder private func outputs(_ c: Cell) -> some View {
        if !c.outputs.isEmpty || c.result != nil || c.error != nil {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(c.outputs) { o in
                    Text(o.text).foregroundStyle(color(o.level))
                }
                if let r = c.result {
                    Text(r).foregroundStyle(.primary)
                        .padding(.top, c.outputs.isEmpty ? 0 : 2)
                }
                if let e = c.error {
                    Text(e).foregroundStyle(.red)
                }
                if let d = c.duration {
                    Text("\(Int(d * 1000)) ms").font(.caption2).foregroundStyle(.tertiary)
                }
            }
            .font(.system(.callout, design: .monospaced))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 6)
        }
    }

    private func color(_ level: ScriptLogEntry.Level) -> Color {
        switch level {
        case .error: .red
        case .warn: .orange
        case .debug: .secondary
        default: .secondary
        }
    }

    // MARK: Cells

    private func add(_ language: ScriptLanguage) {
        cells.append(Cell(language: language, source: ""))
    }

    private func move(_ id: UUID, by delta: Int) {
        guard let i = cells.firstIndex(where: { $0.id == id }) else { return }
        let j = i + delta
        guard cells.indices.contains(j) else { return }
        cells.swapAt(i, j)
    }

    private func load() {
        guard cells.isEmpty else { return }
        if let data = saved.data(using: .utf8),
           let list = try? JSONDecoder().decode([[String]].self, from: data), !list.isEmpty {
            cells = list.compactMap { pair in
                guard pair.count == 2 else { return nil }
                return Cell(language: ScriptLanguage(rawValue: pair[0]) ?? .javascript, source: pair[1])
            }
        }
        if cells.isEmpty {
            cells = [
                Cell(language: .javascript, source: "var b = see.current();\nvar fns = b.functions();\nfns.length"),
                Cell(language: .javascript, source: "// Globals from earlier cells are still here.\nfns.slice(0, 5).map(f => f.name)"),
                Cell(language: .python, source: "import see\nb = see.current()\nbig = [f for f in b.functions() if f.get('size', 0) > 512]\nlen(big)"),
            ]
        }
    }

    private func save() {
        let list = cells.map { [$0.language.rawValue, $0.source] }
        if let data = try? JSONEncoder().encode(list), let s = String(data: data, encoding: .utf8), s != saved { saved = s }
    }

    // MARK: Running

    private func runAll() { runCells(cells.map(\.id)) }

    private func runFrom(_ id: UUID) {
        guard let i = cells.firstIndex(where: { $0.id == id }) else { return }
        runCells(cells[i...].map(\.id))
    }

    private func stop() {
        queue?.cancel()
    }

    private func restart() {
        engine?.resetSession(session)
        session = UUID().uuidString
        kernel?.restart()
        counter = 0
        for i in cells.indices { cells[i].count = nil }
    }

    /// Runs the cells in order; stops at the first error (as Jupyter's Run All does).
    private func runCells(_ ids: [UUID]) {
        guard queue == nil else { return }
        let engine = self.engine ?? ScriptEngine(registry: AppModel.shared.registry)
        self.engine = engine
        let kernel = self.kernel ?? PythonKernel(registry: AppModel.shared.registry,
                                                 interpreter: UserDefaults.standard.string(forKey: PythonEngine.interpreterDefaultsKey).flatMap { $0.isEmpty ? nil : $0 })
        self.kernel = kernel
        let session = self.session
        queue = Task {
            for id in ids {
                if Task.isCancelled { break }
                guard let i = cells.firstIndex(where: { $0.id == id }) else { continue }
                let ok = await run(index: i, engine: engine, kernel: kernel, session: session)
                if !ok { break }
            }
            running = nil
            queue = nil
        }
    }

    private func run(index i: Int, engine: ScriptEngine, kernel: PythonKernel, session: String) async -> Bool {
        let cell = cells[i]
        let id = cell.id
        running = id
        cells[i].outputs = []
        cells[i].result = nil
        cells[i].error = nil
        counter += 1
        let n = counter
        let options = ScriptOptions(timeout: 300, maxOutputBytes: 2_000_000, binaryID: model.session.id,
                                    selectedAddress: model.selection?.hex,
                                    sourceName: cell.language == .python ? "cell\(n).py" : "cell\(n).js",
                                    onLog: { entry in
                                        Task { @MainActor in
                                            if let j = cells.firstIndex(where: { $0.id == id }) {
                                                cells[j].outputs.append(Output(level: entry.level, text: entry.message))
                                            }
                                        }
                                    },
                                    session: session)
        let result = cell.language == .python ? await kernel.run(cell.source, options: options)
                                              : await engine.run(cell.source, options: options)
        await Task.yield()
        guard let j = cells.firstIndex(where: { $0.id == id }) else { return result.error == nil }
        cells[j].count = n
        cells[j].duration = result.duration
        if let e = result.error {
            var text = "\(e.name ?? e.code): \(e.message)"
            if let l = e.line { text += " (line \(l))" }
            if let r = e.remediation { text += "\nhint: \(r)" }
            cells[j].error = text
        } else if result.value != .null {
            cells[j].result = result.value.jsonString(pretty: true)
        }
        return result.error == nil
    }
}
