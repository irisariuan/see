import SwiftUI
import SeeCore
import SeeAnalysis

/// Window content. Navigation (sidebar, inspector, toolbar) floats on Liquid Glass provided by
/// the standard containers; the code itself stays in the opaque content layer for legibility.
struct DocumentRootView: View {
    @Bindable var model: DocumentModel
    @Environment(\.appearsActive) private var appearsActive

    var body: some View {
        NavigationSplitView {
            NavigatorView(model: model)
                .navigationSplitViewColumnWidth(min: 220, ideal: 290, max: 460)
        } detail: {
            DetailView(model: model)
        }
        .inspector(isPresented: $model.showInspector) {
            InspectorView(model: model)
                .inspectorColumnWidth(min: 260, ideal: 330, max: 520)
        }
        .toolbar { DocumentToolbar(model: model) }
        .safeAreaBar(edge: .bottom) { AgentActivityBar(model: model) }
        .sheet(isPresented: $model.showGoTo) { GoToSheet(model: model) }
        .sheet(item: Binding(get: { model.renameTarget.map(AddressBox.init) }, set: { model.renameTarget = $0?.address })) { box in
            EditSheet(title: "Rename", prompt: "Name for \(box.address.hex)",
                      initial: model.program.symbol(at: box.address)?.displayName ?? "") { model.rename(box.address, to: $0) }
        }
        .sheet(item: Binding(get: { model.commentTarget.map(AddressBox.init) }, set: { model.commentTarget = $0?.address })) { box in
            EditSheet(title: "Comment", prompt: "Comment at \(box.address.hex)",
                      initial: model.program.comment(at: box.address) ?? "", multiline: true) { model.setComment(box.address, $0) }
        }
        .sheet(item: Binding(get: { model.bookmarkTarget.map(AddressBox.init) }, set: { model.bookmarkTarget = $0?.address })) { box in
            BookmarkEditor(model: model, address: box.address)
        }
        .focusedSceneValue(\.documentModel, model)
        .onChange(of: appearsActive, initial: true) { _, active in
            if active { AppModel.shared.activeDocument = model; model.activeLayout = model.layout }
        }
    }
}

struct AddressBox: Identifiable {
    var address: Address
    var id: Address { address }
}

struct DocumentToolbar: ToolbarContent {
    @Bindable var model: DocumentModel

    var body: some ToolbarContent {
        ToolbarItemGroup(placement: .navigation) {
            Button("Back", systemImage: "chevron.backward") { model.goBack() }
                .disabled(!model.canGoBack)
                .help("Back (⌘[)")
            Button("Forward", systemImage: "chevron.forward") { model.goForward() }
                .disabled(!model.canGoForward)
                .help("Forward (⌘])")
        }
        ToolbarItem(placement: .principal) {
            Picker("View", selection: Binding(get: { model.layout.focusedKind }, set: { model.layout.focusedKind = $0 })) {
                ForEach(DetailMode.allCases) { m in
                    Label(m.title, systemImage: m.symbol).tag(m)
                }
            }
            .pickerStyle(.segmented)
            .labelStyle(.iconOnly)
            .help("View shown in the focused pane (⌘1–⌘4). Hover a pane's top-left corner to split, close or pop it out.")
        }
        ToolbarSpacer(.flexible)
        ToolbarItem {
            AnalysisStatusView(status: model.status)
        }
        ToolbarItemGroup {
            Button("Go To", systemImage: "magnifyingglass") { model.showGoTo = true }
                .help("Go to address or symbol (⌘L)")
            Button("Inspector", systemImage: "sidebar.trailing") { model.showInspector.toggle() }
                .help("Show or hide the inspector")
        }
    }
}

struct AnalysisStatusView: View {
    var status: AnalysisStatus
    var body: some View {
        HStack(spacing: 6) {
            if !status.isComplete {
                ProgressView(value: status.fraction).progressViewStyle(.circular).controlSize(.small)
            } else {
                Image(systemName: status.phase == .failed ? "exclamationmark.triangle" : "checkmark.circle")
                    .foregroundStyle(status.phase == .failed ? .red : .secondary)
            }
            Text(status.isComplete ? "\(status.functionCount) functions" : status.phase.rawValue.capitalized)
                .font(.callout).monospacedDigit().foregroundStyle(.secondary)
        }
        .padding(.horizontal, 6)
        .help(status.message)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Analysis: \(status.message)")
    }
}

struct DetailView: View {
    @Bindable var model: DocumentModel

    var body: some View {
        PaneTreeView(model: model, layout: model.layout, isMainWindow: true)
            .task {
                // Debug: SEE_CYCLE_PANES=1 switches every pane through all views (layout stress test).
                guard ProcessInfo.processInfo.environment["SEE_CYCLE_PANES"] != nil else { return }
                try? await Task.sleep(for: .seconds(3))
                for round in 0..<3 {
                    for kind in DetailMode.allCases {
                        for leaf in model.layout.root.leaves { model.layout.focused = leaf.id; model.mode = kind }
                        FileHandle.standardError.write(Data("CYCLE \(round) \(kind)\n".utf8))
                        try? await Task.sleep(for: .milliseconds(700))
                    }
                }
                FileHandle.standardError.write(Data("CYCLE DONE\n".utf8))
            }
    }
}

/// Floating status strip for agent activity (MCP). Custom glass, grouped in a container so the
/// pieces merge into one shape.
struct AgentActivityBar: View {
    @Bindable var model: DocumentModel
    @Environment(AppModel.self) private var app

    var body: some View {
        if let call = model.lastAgentCall {
            GlassEffectContainer(spacing: 8) {
                HStack(spacing: 8) {
                    HStack(spacing: 6) {
                        Image(systemName: call.isError ? "exclamationmark.bubble" : "sparkles")
                            .foregroundStyle(call.isError ? .red : .purple)
                        Text("Agent").fontWeight(.semibold)
                        Text("\(call.tool)").font(.callout.monospaced())
                        Text(call.summary).lineLimit(1).foregroundStyle(.secondary)
                        Text(String(format: "%.0f ms", call.duration * 1000)).monospacedDigit().foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 12).padding(.vertical, 6)
                    .glassEffect(.regular, in: .capsule)

                    Toggle(isOn: $model.agentFollow) { Label("Follow", systemImage: "scope") }
                        .toggleStyle(.button)
                        .buttonStyle(.glass)
                        .help("Move the cursor when the agent navigates")
                }
            }
            .font(.callout)
            .padding(.bottom, 8)
            .frame(maxWidth: .infinity)
        }
    }
}

struct EditSheet: View {
    var title: String
    var prompt: String
    @State var text: String
    var multiline = false
    var commit: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    init(title: String, prompt: String, initial: String, multiline: Bool = false, commit: @escaping (String) -> Void) {
        self.title = title
        self.prompt = prompt
        _text = State(initialValue: initial)
        self.multiline = multiline
        self.commit = commit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            Text(prompt).font(.callout).foregroundStyle(.secondary)
            if multiline {
                TextEditor(text: $text).font(Theme.codeFont).frame(minHeight: 90)
            } else {
                TextField(title, text: $text).font(Theme.codeFont).onSubmit(save)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save).keyboardShortcut(.defaultAction).buttonStyle(.glassProminent)
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    func save() {
        commit(text.trimmingCharacters(in: .whitespacesAndNewlines))
        dismiss()
    }
}
