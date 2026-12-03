public import SwiftUI
import SeeMCP
import SeeDecompiler
import SeeAnalysis

public struct SettingsView: View {
    public init() {}
    public var body: some View {
        TabView {
            Tab("General", systemImage: "gearshape") { GeneralSettings() }
            Tab("Appearance", systemImage: "textformat") { AppearanceSettings() }
            Tab("Analysis", systemImage: "gearshape.2") { AnalysisSettings() }
            Tab("Agents", systemImage: "sparkles") { AgentSettings() }
            Tab("Plugins", systemImage: "puzzlepiece.extension") { PluginSettings() }
            Tab("Symbols", systemImage: "arrow.down.doc") { SymbolSettings() }
            Tab("Team", systemImage: "person.2") { TeamSettings() }
            Tab("Diagnostics", systemImage: "stethoscope") { DiagnosticsSettings() }
        }
        .frame(width: 560)
        .scenePadding()
    }
}

struct GeneralSettings: View {
    @AppStorage(DocumentModel.backendDefaultsKey) private var decompiler = DocumentModel.defaultBackend
    @AppStorage("showCodeLineNumbers") private var showLineNumbers = false
    @AppStorage("padCodeLineNumbers") private var padLineNumbers = false
    @AppStorage(RustDemangler.hideHashDefaultsKey) private var rustHideHash = false
    var body: some View {
        Form {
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
            Section("Rust names") {
                Toggle("Hide symbol hashes", isOn: $rustHideHash)
                    .onChange(of: rustHideHash) { _, v in RustDemangler.hideHash = v }
                Text("Shows core::fmt::write instead of core::fmt::write::h1a2b3c4d5e6f7a8b. Applies to binaries opened afterwards.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }
}

struct AppearanceSettings: View {
    @Bindable private var appearance = CodeAppearance.shared

    var body: some View {
        Form {
            Section("Code font") {
                Picker("Font", selection: $appearance.fontFamily) {
                    Text("System (SF Mono)").tag("")
                    Divider()
                    ForEach(CodeAppearance.monospacedFamilies, id: \.self) { family in
                        Text(family).font(.custom(family, size: NSFont.systemFontSize)).tag(family)
                    }
                    // Keep a family that has been uninstalled selectable, so the picker shows it.
                    if !appearance.fontFamily.isEmpty, !CodeAppearance.monospacedFamilies.contains(appearance.fontFamily) {
                        Text("\(appearance.fontFamily) (missing)").tag(appearance.fontFamily)
                    }
                }
                LabeledContent("Size") {
                    HStack {
                        Slider(value: $appearance.fontSize, in: CodeAppearance.sizeRange, step: 1)
                        Stepper("\(Int(appearance.fontSize)) pt", value: $appearance.fontSize, in: CodeAppearance.sizeRange)
                            .monospacedDigit()
                    }
                }
                HStack {
                    Text("Only fixed-width fonts are listed. Applies to disassembly, pseudocode, graph and hex views.")
                        .font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button("Reset") { appearance.resetFont() }
                        .disabled(appearance.fontFamily.isEmpty && appearance.fontSize == 12)
                }
            }
            Section("Color theme") {
                Picker("Theme", selection: $appearance.paletteID) {
                    ForEach(CodePalette.all) { Text($0.name).tag($0.id) }
                }
                ThemePreview(palette: appearance.palette, font: appearance.nsFont)
            }
        }
        .formStyle(.grouped)
    }
}

/// A few lines of pseudocode and disassembly in the chosen font and palette.
private struct ThemePreview: View {
    let palette: CodePalette
    let font: NSFont

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            line([("int", .keyword), (" ", .text), ("parse_header", .function), ("(", .text), ("Header", .type),
                  (" *", .text), ("hdr", .parameter), (") {", .text)])
            line([("    if", .keyword), (" (", .text), ("hdr", .parameter), ("->", .text), ("magic", .field),
                  (" != ", .text), ("0xfeedface", .constant), (") ", .text), ("goto", .keyword), (" ", .text), ("fail", .label), (";", .text)])
            line([("    ", .text), ("g_count", .global), (" += ", .text), ("1", .constant), (";  ", .text), ("// bump", .comment)])
            line([("}", .text)])
            Divider().padding(.vertical, 4)
            asm([("100003f20  ", palette.address), ("ff8300d1  ", palette.bytes), ("sub      ", palette.mnemonic),
                 ("sp, sp, #0x20", palette.text)])
            asm([("100003f24  ", palette.address), ("0a000094  ", palette.bytes), ("bl       ", palette.flowMnemonic),
                 ("_puts", palette.text), ("    ; ", palette.listingComment), ("\"hello\"", palette.symbolRef)])
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color(nsColor: .textBackgroundColor), in: .rect(cornerRadius: 6))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Preview of the code font and color theme")
    }

    private func line(_ parts: [(String, CodeTokenKind)]) -> some View {
        asm(parts.map { ($0.0, palette.color($0.1)) }, boldFunctions: parts.map { $0.1 == .function })
    }

    private func asm(_ parts: [(String, NSColor)], boldFunctions: [Bool] = []) -> some View {
        var text = AttributedString()
        for (i, p) in parts.enumerated() {
            var a = AttributedString(p.0)
            a.foregroundColor = Color(nsColor: p.1)
            let bold = boldFunctions.indices.contains(i) && boldFunctions[i]
            a.font = Font(bold ? NSFontManager.shared.convert(font, toHaveTrait: .boldFontMask) : font)
            text += a
        }
        return Text(text).lineLimit(1).fixedSize()
    }
}

struct AgentSettings: View {
    @Environment(AppModel.self) private var app
    @State private var headless = false
    @State private var status: [String: AgentClient.Status] = [:]
    @State private var setupMessage: String?
    @State private var setupFailed = false

    private var setupArgs: [String] { headless ? ["mcp"] : ["mcp", "--attach"] }

    var body: some View {
        Form {
            Section("MCP") {
                Toggle("Allow agents to attach to this app", isOn: Binding(get: { app.mcpListening }, set: { app.setMCPEnabled($0) }))
                LabeledContent("Socket") { Text(app.socketPath).font(.caption.monospaced()).textSelection(.enabled) }
                if let e = app.mcpError { Text(e).foregroundStyle(.red) }
                Text("Attached agents share the open documents, cursor and undo stack. The socket is private to your user account (0600).")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("One-click setup") {
                Picker("Connection", selection: $headless) {
                    Text("Attach to the running app").tag(false)
                    Text("Headless (no app needed)").tag(true)
                }
                ForEach(AgentClient.all) { client in
                    LabeledContent(client.name) { setupControl(client) }
                }
                if let m = setupMessage {
                    Text(m).font(.callout).foregroundStyle(setupFailed ? AnyShapeStyle(.red) : AnyShapeStyle(.secondary))
                }
                Text("Adds a “see” server to the app’s own settings file and keeps a .see-backup copy of the old one. ChatGPT and Codex share one file; ChatGPT on the web can’t use local servers.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Manual configuration") {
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
        .frame(height: 620)  // scrolls; at full height it would run off a laptop screen
        .onAppear(perform: refresh)
        .onChange(of: headless) { setupMessage = nil; refresh() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refresh() }
    }

    @ViewBuilder
    private func setupControl(_ client: AgentClient) -> some View {
        if status[client.id] == .configured {
            Label("Set up", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        } else if client.isInstalled {
            Button(status[client.id] == .different ? "Update" : "Set Up") { setUp(client) }
                .buttonStyle(.glass)
        } else {
            Text("Not installed").foregroundStyle(.secondary)
        }
    }

    private func refresh() {
        status = Dictionary(uniqueKeysWithValues: AgentClient.all.map {
            ($0.id, $0.status(command: app.cliPath, args: setupArgs))
        })
    }

    private func setUp(_ client: AgentClient) {
        do {
            guard FileManager.default.isExecutableFile(atPath: app.cliPath) else {
                throw AgentClient.Failure(errorDescription: "The bundled CLI is missing at \(app.cliPath). Build the app with Xcode.")
            }
            try client.install(command: app.cliPath, args: setupArgs)
            setupFailed = false
            setupMessage = "Added to \(client.name). Restart it to load the server."
        } catch {
            setupFailed = true
            setupMessage = error.localizedDescription
        }
        refresh()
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
