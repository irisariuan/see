import SwiftUI
import SeeCore
import SeeTools

/// The Plugins tool panel (⌥⌘K): plugin panels (declarative table/tree/text), the handlers in
/// flight with progress and Cancel, plugin commands and recent plugin output.
struct PluginPanelsView: View {
    let model: DocumentModel
    private var plugins: PluginsModel { PluginsModel.shared }
    @State private var selectedPanel: String?
    @State private var content: Result<JSONValue, ScriptFailure>?
    @State private var loading: Task<Void, Never>?
    @State private var showOutput = true

    private var panel: PluginsModel.PanelRef? {
        plugins.panels.first { $0.id == selectedPanel } ?? plugins.panels.first
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            if !plugins.running.isEmpty {
                runningList
                Divider()
            }
            panelBody
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if showOutput {
                Divider()
                outputList.frame(height: 120)
            }
        }
        .onChange(of: panel?.id, initial: true) { refresh() }
        .onChange(of: plugins.cursorRevision) { if panel?.panel.followsCursor == true { refresh() } }
    }

    private var header: some View {
        HStack(spacing: 8) {
            if plugins.panels.isEmpty {
                Text(plugins.plugins.isEmpty ? "No plugins installed" : "No panels from enabled plugins")
                    .foregroundStyle(.secondary)
            } else {
                Picker("Panel", selection: Binding(get: { panel?.id }, set: { selectedPanel = $0 })) {
                    ForEach(plugins.panels) { p in
                        Label("\(p.plugin.manifest.name) › \(p.panel.title)", systemImage: p.panel.icon ?? "puzzlepiece")
                            .tag(Optional(p.id))
                    }
                }
                .labelsHidden()
                .fixedSize()
                Button("Refresh", systemImage: "arrow.clockwise") { refresh() }
                    .labelStyle(.iconOnly)
                    .disabled(panel == nil)
            }
            Spacer()
            Menu("Run", systemImage: "play") {
                ForEach(plugins.commands) { c in
                    Button(c.command.title) { plugins.run(c.plugin, kind: .command, id: c.command.id, title: c.command.title, in: model) }
                }
                if !plugins.commands.isEmpty { Divider() }
                Button("Run Analysis Passes Again") { plugins.runAnalysisPasses(in: model) }
                    .disabled(!plugins.runnablePlugins.contains { !$0.manifest.contributes.analysisPasses.isEmpty })
            }
            .fixedSize()
            Toggle("Output", systemImage: "text.alignleft", isOn: $showOutput)
                .toggleStyle(.button)
                .labelStyle(.iconOnly)
                .help("Show plugin output")
            SettingsLink { Image(systemName: "gearshape") }
                .help("Manage plugins (Settings → Plugins)")
        }
        .buttonStyle(.borderless)
        .padding(8)
    }

    private var runningList: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(plugins.running) { r in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.title).font(.callout)
                        if let f = r.fraction { ProgressView(value: f) } else { ProgressView().progressViewStyle(.linear) }
                        if let m = r.message { Text(m).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                    }
                    Button("Cancel", systemImage: "xmark.circle.fill") { plugins.cancel(r.id) }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.borderless)
                }
            }
        }
        .padding(8)
    }

    @ViewBuilder private var panelBody: some View {
        if panel == nil {
            ContentUnavailableView {
                Label("No Plugin Panels", systemImage: "puzzlepiece.extension")
            } description: {
                Text("Plugins in \(plugins.directory.path) can add panels, commands and analysis passes.")
            } actions: {
                Button("Show Plugins Folder") { plugins.revealDirectory() }
            }
        } else if loading != nil && content == nil {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            switch content {
            case .success(let v)?: PluginContentView(content: v, model: model)
            case .failure(let e)?:
                ContentUnavailableView("Panel Failed", systemImage: "exclamationmark.triangle",
                                       description: Text("\(e.code): \(e.message)" + (e.line.map { " (line \($0))" } ?? "")))
            case nil: Color.clear
            }
        }
    }

    private var outputList: some View {
        ScrollViewReader { proxy in
            List(plugins.output) { line in
                Text(line.text)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(line.level == .error ? Color.red : line.level == .warn ? Color.orange : Color.primary)
                    .textSelection(.enabled)
                    .id(line.id)
            }
            .listStyle(.plain)
            .onChange(of: plugins.output.count) { if let last = plugins.output.last { proxy.scrollTo(last.id, anchor: .bottom) } }
        }
    }

    private func refresh() {
        guard let panel else { content = nil; return }
        loading?.cancel()
        loading = Task {
            let r = await plugins.panel(panel.plugin, panel.panel.id, doc: model)
            guard !Task.isCancelled else { return }
            content = r
            loading = nil
        }
    }
}

/// Renders the declarative content plugins return: `{type: table|tree|text, …}`. Cells and
/// nodes with a hex address navigate on click.
struct PluginContentView: View {
    let content: JSONValue
    let model: DocumentModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let title = content["title"]?.stringValue {
                Text(title).font(.headline).padding(.horizontal, 8).padding(.top, 6)
            }
            switch content["type"]?.stringValue {
            case "table": table
            case "tree": tree
            case "text":
                ScrollView {
                    Text(content["text"]?.stringValue ?? "")
                        .font(content["monospaced"]?.boolValue == false ? .body : .system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
            default:
                ScrollView {
                    Text(content.jsonString(pretty: true))
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
            }
        }
    }

    struct Row: Identifiable {
        let id: Int
        let cells: [JSONValue]
    }

    private var table: some View {
        let columns = content["columns"]?.arrayValue?.map { $0.stringValue ?? $0.jsonString() } ?? []
        let rows = (content["rows"]?.arrayValue ?? []).enumerated().map { Row(id: $0.offset, cells: $0.element.arrayValue ?? [$0.element]) }
        return ScrollView([.vertical, .horizontal]) {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
                GridRow {
                    ForEach(columns.indices, id: \.self) { i in Text(columns[i]).font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
                }
                Divider()
                ForEach(rows) { row in
                    GridRow {
                        ForEach(row.cells.indices, id: \.self) { i in cell(row.cells[i]) }
                    }
                }
            }
            .padding(8)
        }
    }

    @ViewBuilder private func cell(_ v: JSONValue) -> some View {
        let text: String = switch v {
        case .string(let s): s
        case .null: ""
        default: v.jsonString()
        }
        if let a = Self.address(v) {
            Button(text) { model.go(to: a) }
                .buttonStyle(.link)
                .font(.system(.callout, design: .monospaced))
        } else {
            Text(text).font(.system(.callout, design: .monospaced)).textSelection(.enabled).lineLimit(1)
        }
    }

    struct Node: Identifiable {
        let id: String
        let label: String
        let address: Address?
        let children: [Node]?
    }

    private static func nodes(_ v: JSONValue?, path: String) -> [Node] {
        (v?.arrayValue ?? []).enumerated().map { i, n in
            let kids = nodes(n["children"], path: path + "/\(i)")
            return Node(id: path + "/\(i)", label: n["label"]?.stringValue ?? n.jsonString(), address: n["address"].flatMap(address),
                        children: kids.isEmpty ? nil : kids)
        }
    }

    private var tree: some View {
        List(Self.nodes(content["nodes"], path: ""), children: \.children) { node in
            HStack {
                Text(node.label).lineLimit(1)
                Spacer()
                if let a = node.address {
                    Button(a.hex) { model.go(to: a) }.buttonStyle(.link).font(.caption.monospaced())
                }
            }
        }
        .listStyle(.plain)
    }

    static func address(_ v: JSONValue) -> Address? {
        guard case .string(let s) = v, s.hasPrefix("0x"), s.count > 2, s.count <= 18, let n = UInt64(s.dropFirst(2), radix: 16) else { return nil }
        return Address(n)
    }
}
