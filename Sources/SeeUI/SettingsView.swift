public import SwiftUI
import SeeMCP

public struct SettingsView: View {
    public init() {}
    public var body: some View {
        TabView {
            Tab("General", systemImage: "gearshape") { GeneralSettings() }
            Tab("Agents", systemImage: "sparkles") { AgentSettings() }
            Tab("Diagnostics", systemImage: "stethoscope") { DiagnosticsSettings() }
        }
        .frame(width: 560)
        .scenePadding()
    }
}

struct GeneralSettings: View {
    @AppStorage("codeFontSize") private var fontSize = 12.0
    @AppStorage(DocumentModel.backendDefaultsKey) private var decompiler = DocumentModel.defaultBackend
    @AppStorage("showCodeLineNumbers") private var showLineNumbers = false
    @AppStorage("padCodeLineNumbers") private var padLineNumbers = false
    var body: some View {
        Form {
            Section {
                Slider(value: $fontSize, in: 9...20, step: 1) { Text("Code font size") } minimumValueLabel: { Text("9") } maximumValueLabel: { Text("20") }
                Text("Applies to disassembly, pseudocode, graph and hex views. Reopen a window to apply.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Line numbers") {
                Toggle("Show line numbers", isOn: $showLineNumbers)
                Toggle("Pad with leading zeros", isOn: $padLineNumbers)
                    .disabled(!showLineNumbers)
                Text("Disassembly and pseudocode. Padding fills each number to the width of the largest, as in 007.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Decompiler") {
                Picker("Decompiler", selection: $decompiler) {
                    ForEach(DocumentModel.backendChoices, id: \.id) { Text($0.title).tag($0.id) }
                }
                Text(DocumentModel.backendChoices.first { $0.id == decompiler }?.detail ?? "")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }
}

struct AgentSettings: View {
    @Environment(AppModel.self) private var app

    var body: some View {
        Form {
            Section("MCP") {
                Toggle("Allow agents to attach to this app", isOn: Binding(get: { app.mcpListening }, set: { app.setMCPEnabled($0) }))
                LabeledContent("Socket") { Text(app.socketPath).font(.caption.monospaced()).textSelection(.enabled) }
                if let e = app.mcpError { Text(e).foregroundStyle(.red) }
                Text("Attached agents share the open documents, cursor and undo stack. The socket is private to your user account (0600).")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Agent configuration") {
                config("Attach to the running app", args: ["mcp", "--attach"])
                config("Headless (no app needed)", args: ["mcp"])
            }
            Section("Command line") {
                LabeledContent("Bundled CLI") { Text(app.cliPath).font(.caption.monospaced()).textSelection(.enabled) }
                Text("Link it onto your PATH:\nln -sf \"\(app.cliPath)\" /usr/local/bin/see")
                    .font(.caption.monospaced()).textSelection(.enabled)
            }
            Section("Recent agent activity") {
                if app.activity.isEmpty { Text("No tool calls yet.").foregroundStyle(.secondary) }
                ForEach(app.activity.suffix(12).reversed()) { r in
                    HStack {
                        Image(systemName: r.isError ? "xmark.octagon" : "checkmark.circle").foregroundStyle(r.isError ? .red : .green)
                        Text(r.tool).font(.callout.monospaced())
                        Text(r.summary).lineLimit(1).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    func config(_ title: String, args: [String]) -> some View {
        let json = "{\n  \"mcpServers\": {\n    \"see\": { \"command\": \"\(app.cliPath)\", \"args\": [\(args.map { "\"\($0)\"" }.joined(separator: ", "))] }\n  }\n}"
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).font(.headline)
                Spacer()
                Button("Copy", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(json, forType: .string)
                }
                .buttonStyle(.glass)
            }
            Text(json).font(.caption.monospaced()).textSelection(.enabled)
        }
    }
}
