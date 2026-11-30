import SwiftUI
import SeeTools
import SeeCore

/// A small JavaScript console for the current document: an editor, Run/Stop and the log.
/// Scripts run through the app's shared registry, so their tool calls show in the agent strip.
struct ScriptConsoleView: View {
    let model: DocumentModel

    @State private var code = "const b = see.current();\nconst fns = b.functions();\nconsole.log(`${fns.length} functions`);\nreturn fns.slice(0, 5).map(f => f.name);\n"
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
            TextEditor(text: $code)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .frame(minHeight: 120)
            Divider()
            HStack {
                Button(running == nil ? "Run" : "Stop", systemImage: running == nil ? "play.fill" : "stop.fill") {
                    if running == nil { run() } else { engine?.cancel() }
                }
                .keyboardShortcut(.return, modifiers: .command)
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
            Divider()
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
            .frame(minHeight: 100)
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
        let source = code
        let engine = engine ?? ScriptEngine(registry: AppModel.shared.registry)
        self.engine = engine
        let options = ScriptOptions(timeout: 120, maxOutputBytes: 2_000_000, binaryID: model.session.id,
                                    selectedAddress: model.selection?.hex, sourceName: "console.js",
                                    onLog: { entry in
                                        Task { @MainActor in lines.append(Line(level: entry.level, text: entry.message)) }
                                    })
        running = Task {
            let result = await engine.run(source, options: options)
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
