import SwiftUI
import SeeTools
import SeeCore

/// A small script console for the current document: JavaScript or Python, an editor, Run/Stop
/// and the log.
/// Scripts run through the app's shared registry, so their tool calls show in the agent strip.
struct ScriptConsoleView: View {
    let model: DocumentModel

    @AppStorage("scriptConsoleLanguage") private var language: ScriptLanguage = .javascript
    @AppStorage("scriptConsoleNotebook") private var notebook = false
    @State private var code = "const b = see.current();\nconst fns = b.functions();\nconsole.log(`${fns.length} functions`);\nreturn fns.slice(0, 5).map(f => f.name);\n"
    @State private var pythonCode = "import see\nb = see.current()\nfns = b.functions()\nprint(len(fns), 'functions', 'cursor', see.hex(see.here()) if see.selected_address else None)\n[f['name'] for f in fns[:5]]\n"
    @State private var python: PythonEngine?
    @State private var lines: [Line] = []
    @State private var running: Task<Void, Never>?
    /// Created on first run (each engine owns a thread, so not in the property initializer).
    @State private var engine: ScriptEngine?

    struct Line: Identifiable {
        let id = UUID()
        var level: ScriptLogEntry.Level
        var text: String
    }

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Mode", selection: $notebook) {
                Text("Console").tag(false)
                Text("Notebook").tag(true)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .padding(.top, 8)
            .help("Notebook: cells with persistent variables and inline results")
            if notebook {
                NotebookView(model: model)
            } else {
                console
            }
        }
    }

    private var console: some View {
        // Code beside its output when the pane is wide and short, above it otherwise.
        AdaptiveSplit(minFirst: CGSize(width: 300, height: 140), minSecond: CGSize(width: 260, height: 90),
                      across: 0.55, down: 0.6) {
          VStack(spacing: 0) {
            TextEditor(text: language == .python ? $pythonCode : $code)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
            Divider()
            ToolbarRow {
                Button(running == nil ? "Run" : "Stop", systemImage: running == nil ? "play.fill" : "stop.fill") {
                    if running == nil { run() } else { engine?.cancel(); python?.cancel() }
                }
                .keyboardShortcut(.return, modifiers: .command)
                Picker("Language", selection: $language) {
                    Text("JavaScript").tag(ScriptLanguage.javascript)
                    Text("Python").tag(ScriptLanguage.python)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .disabled(running != nil)
                Button("Clear", systemImage: "trash") { lines.removeAll() }
                    .disabled(lines.isEmpty)
                if let address = model.selection {
                    Text("Cursor \(address.hex)").font(.caption.monospaced()).foregroundStyle(.secondary)
                        .help("Available to scripts as see.selectedAddress")
                }
                Spacer()
                if running != nil { ProgressView().controlSize(.small) }
            }
            .labelStyle(.titleAndIcon)
            .padding(8)
          }
        } second: {
            ScrollViewReader { proxy in
                List(lines) { line in
                    Text(line.text)
                        .font(.system(.callout, design: .monospaced))
                        .foregroundStyle(color(line.level))
                        .textSelection(.enabled)
                        .id(line.id)
                }
                .listStyle(.plain)
                .onChange(of: lines.count) { if let last = lines.last { proxy.scrollTo(last.id, anchor: .bottom) } }
            }
        }
    }

    private func color(_ level: ScriptLogEntry.Level) -> Color {
        switch level {
        case .error: .red
        case .warn: .orange
        case .debug: .secondary
        default: .primary
        }
    }

    private func run() {
        let lang = language
        let source = lang == .python ? pythonCode : code
        let engine = engine ?? ScriptEngine(registry: AppModel.shared.registry)
        self.engine = engine
        let python = python ?? PythonEngine(registry: AppModel.shared.registry,
                                            interpreter: UserDefaults.standard.string(forKey: PythonEngine.interpreterDefaultsKey).flatMap { $0.isEmpty ? nil : $0 })
        self.python = python
        let options = ScriptOptions(timeout: 120, maxOutputBytes: 2_000_000, binaryID: model.session.id,
                                    selectedAddress: model.selection?.hex, sourceName: lang == .python ? "console.py" : "console.js",
                                    onLog: { entry in
                                        Task { @MainActor in lines.append(Line(level: entry.level, text: entry.message)) }
                                    })
        running = Task {
            let result = lang == .python ? await python.run(source, options: options) : await engine.run(source, options: options)
            // Let log lines queued by onLog land first.
            await Task.yield()
            if let e = result.error {
                var text = "\(e.code): \(e.message)"
                if let l = e.line { text += " (line \(l))" }
                if let r = e.remediation { text += "\n  hint: \(r)" }
                lines.append(Line(level: .error, text: text))
            } else if result.value != .null {
                lines.append(Line(level: .info, text: "→ " + result.value.jsonString(pretty: true)))
            }
            lines.append(Line(level: .debug, text: "done in \(Int(result.duration * 1000)) ms, \(result.toolCalls) tool calls" + (result.truncated ? ", output truncated" : "")))
            running = nil
        }
    }
}
