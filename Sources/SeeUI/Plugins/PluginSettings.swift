import SwiftUI
import SeeTools

/// Settings → Plugins: enable/disable and trust plugins, see load and runtime errors, and pick
/// the Python interpreter used by Python scripts and plugins.
struct PluginSettings: View {
    private var plugins: PluginsModel { PluginsModel.shared }
    @AppStorage(PythonEngine.interpreterDefaultsKey) private var interpreter = ""

    var body: some View {
        Form {
            Section {
                if plugins.plugins.isEmpty && plugins.loadErrors.isEmpty {
                    Text("No plugins installed. Put a plugin folder (with a plugin.json) in the Plugins folder; see docs/plugins.md and Examples/plugins.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                ForEach(plugins.plugins) { p in PluginRow(plugin: p) }
                ForEach(plugins.loadErrors) { e in
                    Label {
                        VStack(alignment: .leading) {
                            Text(e.pluginID ?? e.directory.lastPathComponent).font(.headline)
                            Text(e.message).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
            } header: {
                HStack {
                    Text("Installed")
                    Spacer()
                    Button("Show Folder") { plugins.revealDirectory() }
                    Button("Reload") { plugins.reload() }
                }
            } footer: {
                Text("Plugins run with the same permissions as scripts. Each plugin must be allowed before it runs, and again after it changes. \(plugins.directory.path)")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Python") {
                TextField("Interpreter", text: $interpreter, prompt: Text("Automatic"))
                    .onSubmit { plugins.reload() }
                Text(resolved).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
        .formStyle(.grouped)
        .onAppear { plugins.reload() }
    }

    private var resolved: String {
        switch PythonEngine.resolveInterpreter(interpreter.isEmpty ? nil : interpreter) {
        case .success(let p): "Python scripts and plugins run with \(p). Leave empty to use $SEE_PYTHON or python3 from Homebrew, pyenv, python.org or the Command Line Tools."
        case .failure(let e): "\(e.message). \(e.remediation)"
        }
    }
}

private struct PluginRow: View {
    let plugin: Plugin
    private var plugins: PluginsModel { PluginsModel.shared }

    var body: some View {
        let m = plugin.manifest
        let trusted = plugins.isTrusted(plugin)
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Toggle(isOn: Binding(get: { plugins.isEnabled(plugin) }, set: { plugins.setEnabled(plugin, $0) })) {
                    HStack(spacing: 6) {
                        Text(m.name).font(.headline)
                        Text(m.version).foregroundStyle(.secondary)
                        Text(plugin.language == .python ? "Python" : "JavaScript")
                            .font(.caption).padding(.horizontal, 5).padding(.vertical, 1)
                            .background(.quaternary, in: Capsule())
                    }
                }
                Spacer()
                if trusted {
                    Button("Revoke Trust") { plugins.revokeTrust(plugin) }
                } else {
                    Button("Allow…") { allow() }
                }
            }
            if let d = m.description { Text(d).font(.callout).foregroundStyle(.secondary) }
            Text(summary).font(.caption).foregroundStyle(.secondary)
            if !trusted, plugins.isEnabled(plugin) {
                Label(plugins.entry(plugin).trustedHash == nil ? "Not allowed to run yet" : "Changed since it was allowed; not running",
                      systemImage: "hand.raised.fill")
                    .font(.caption).foregroundStyle(.orange)
            }
            ForEach(Array((plugins.runtimeErrors[plugin.id] ?? []).enumerated()), id: \.offset) { _, e in
                Label(e, systemImage: "xmark.octagon.fill").font(.caption).foregroundStyle(.red).textSelection(.enabled)
            }
        }
        .padding(.vertical, 2)
    }

    private var summary: String {
        let c = plugin.manifest.contributes
        var parts = [plugin.id]
        func add(_ n: Int, _ what: String) { if n > 0 { parts.append("\(n) \(what)\(n == 1 ? "" : "s")") } }
        add(c.commands.count, "command")
        add(c.addressActions.count, "address action")
        add(c.analysisPasses.count, "analysis pass")
        add(c.panels.count, "panel")
        if !c.hooks.isEmpty { parts.append("hooks: " + c.hooks.map(\.rawValue).joined(separator: ", ")) }
        if !c.tools.isEmpty { parts.append("tools: " + c.tools.map(\.name).joined(separator: ", ")) }
        return parts.joined(separator: " · ")
    }

    private func allow() {
        let alert = NSAlert()
        alert.messageText = L("Allow “\(plugin.manifest.name)” to run?")
        alert.informativeText = "\(plugin.directory.path)\n\n" + (plugin.language == .python
            ? L("Plugins run with the same permissions as your scripts; Python plugins can also read and write your files and use the network.")
            : L("Plugins run with the same permissions as your scripts."))
        alert.addButton(withTitle: L("Allow"))
        alert.addButton(withTitle: L("Cancel"))
        if alert.runModal() == .alertFirstButtonReturn { plugins.trust(plugin) }
    }
}

/// Items of the Plugins menu: every command of every enabled, trusted plugin.
struct PluginCommands: View {
    let doc: DocumentModel?
    private var plugins: PluginsModel { PluginsModel.shared }

    var body: some View {
        let commands = plugins.commands
        let grouped = Dictionary(grouping: commands, by: \.plugin.id)
        ForEach(grouped.keys.sorted(), id: \.self) { pid in
            let items = grouped[pid] ?? []
            Section(items.first?.plugin.manifest.name ?? pid) {
                ForEach(items) { c in
                    Button(c.command.title) { plugins.run(c.plugin, kind: .command, id: c.command.id, title: c.command.title, in: doc) }
                        .disabled(doc == nil)
                }
            }
        }
        if commands.isEmpty { Text("No Plugin Commands") }
        Divider()
        Button("Plugin Panels") { if let d = doc { ToolWindows.showInDocument(.plugins, for: d) } }
            .disabled(doc == nil)
        Button("Run Analysis Passes") { if let d = doc { plugins.runAnalysisPasses(in: d) } }
            .disabled(doc == nil || !plugins.runnablePlugins.contains { !$0.manifest.contributes.analysisPasses.isEmpty })
        Divider()
        Button("Show Plugins Folder") { plugins.revealDirectory() }
        Button("Reload Plugins") { plugins.reload() }
        SettingsLink { Text("Manage Plugins…") }
    }
}
