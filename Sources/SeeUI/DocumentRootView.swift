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
                .navigationSplitViewColumnWidth(min: 250, ideal: 300, max: 460)
        } detail: {
            DetailView(model: model)
        }
        .inspector(isPresented: $model.showInspector) {
            InspectorView(model: model)
                .inspectorColumnWidth(min: 260, ideal: 330, max: 520)
        }
        .navigationSubtitle(model.formatBadge)
        .toolbar { DocumentToolbar(model: model, layout: model.layout) }
        .safeAreaBar(edge: .bottom) { AgentActivityBar(model: model) }
        .sheet(isPresented: $model.showGoTo) { GoToSheet(model: model) }
        .sheet(isPresented: $model.showPalette) { CommandPalette(model: model) }
        .sheet(item: Binding(get: { model.m6.retypeTarget }, set: { model.m6.retypeTarget = $0 })) { target in
            RetypeSheet(model: model, target: target)
        }
        .sheet(item: Binding(get: { model.renameTarget.map(AddressBox.init) }, set: { model.renameTarget = $0?.address })) { box in
            // Demangled names: only the entity name is editable; the context is shown around it.
            let parts = Demangler.editableParts(model.program.symbol(at: box.address)?.displayName ?? "")
            EditSheet(title: "Rename", prompt: "Name for \(box.address.hex)", initial: parts.core,
                      fixedPrefix: parts.prefix, fixedSuffix: parts.suffix) { name in
                if parts.isPartial {
                    let core = name.replacingOccurrences(of: " ", with: "_")
                    if !core.isEmpty, core != parts.core { model.rename(box.address, to: parts.replacingCore(with: core)) }
                } else {
                    model.rename(box.address, to: name)
                }
            }
        }
        .sheet(item: Binding(get: { model.commentTarget.map(AddressBox.init) }, set: { model.commentTarget = $0?.address })) { box in
            EditSheet(title: "Comment", prompt: "Comment at \(box.address.hex)",
                      initial: model.program.comment(at: box.address) ?? "", multiline: true) { model.setComment(box.address, $0) }
        }
        .sheet(item: Binding(get: { model.bookmarkTarget.map(AddressBox.init) }, set: { model.bookmarkTarget = $0?.address })) { box in
            BookmarkEditor(model: model, address: box.address)
        }
        .sheet(item: Binding(get: { model.functionTagsTarget.map(AddressBox.init) }, set: { model.functionTagsTarget = $0?.address })) { box in
            FunctionTagEditor(model: model, function: box.address)
        }
        .sheet(item: $model.referencesTarget) { request in
            ReferencesSheet(model: model, request: request)
        }
        .sheet(item: $model.analysisSheet) { purpose in
            AnalysisOptionsSheet(model: model, purpose: purpose)
        }
        .onAppear {
            // Opened without analysis because Settings asks first (Ghidra's "Analyze now?").
            if model.program.status.phase == .queued, model.session.analysisTask == nil { model.analysisSheet = .onOpen }
        }
        .teamServer(model)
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
    /// The main window's layout, bound by key path: a closure-based Binding never compares
    /// equal to the previous one, so the toolbar would re-vend its items on every update.
    @Bindable var layout: PaneLayout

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
            Picker("View", selection: $layout.focusedKind) {
                ForEach(DetailMode.allCases) { m in
                    Label(m.title, systemImage: m.symbol).tag(m)
                }
            }
            .pickerStyle(.segmented)
            .labelStyle(.iconOnly)
            .help("View shown in the focused pane (⌘1–⌘5). Hover a pane's top-left corner to split, close or pop it out.")
        }
        ToolbarSpacer(.flexible)
        ToolbarItem {
            ActivityButton(model: model)
        }
        ToolbarItemGroup {
            Menu("Tools", systemImage: "wrench.and.screwdriver") {
                ForEach(SeeTool.allCases) { tool in
                    Button(tool.title, systemImage: tool.symbol) { model.activeTool = tool }
                }
                if model.activeTool != nil {
                    Divider()
                    Button("Hide Tool Panel") { model.activeTool = nil }
                }
            }
            .help("Open a tool in this document")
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
    @AppStorage(NavigationBand.visibilityKey) private var showNavigationBand = true

    var body: some View {
        VStack(spacing: 0) {
            if showNavigationBand { NavigationBand(model: model) }
            panes
        }
    }

    private var panes: some View {
        VSplitView {
            PaneTreeView(model: model, layout: model.layout, isMainWindow: true)
                .safeAreaInset(edge: .top, spacing: 0) { DebugInfoBanner(model: model) }
                .frame(minHeight: 140, maxHeight: .infinity)
            if let tool = model.activeTool {
                DocumentToolPanel(model: model, active: tool)
                    .frame(minHeight: 220, idealHeight: 360, maxHeight: .infinity)
            }
        }
    }
}

private struct DocumentToolPanel: View {
    let model: DocumentModel
    let active: SeeTool
    // Keep a script, draft or debug session alive while another tool is visible.
    @State private var opened: Set<SeeTool> = []

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Label(active.title, systemImage: active.symbol).font(.headline)
                Spacer()
                Button("Open in Separate Window", systemImage: "macwindow") { ToolWindows.show(active, for: model) }
                    .labelStyle(.iconOnly)
                    .help("Open in a separate window")
                Button("Close Tool Panel", systemImage: "xmark") { model.activeTool = nil }
                    .labelStyle(.iconOnly)
                    .help("Close tool panel")
            }
            .buttonStyle(.borderless)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            Divider()
            ZStack {
                ForEach(SeeTool.allCases.filter { $0 == active || opened.contains($0) }) { tool in
                    tool.view(model)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .opacity(tool == active ? 1 : 0)
                        .allowsHitTesting(tool == active)
                        .disabled(tool != active)
                        .accessibilityHidden(tool != active)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onChange(of: active, initial: true) { _, tool in opened.insert(tool) }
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
    /// Read-only context shown before and after the editable text (demangled names).
    var fixedPrefix = ""
    var fixedSuffix = ""
    var commit: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    init(title: String, prompt: String, initial: String, multiline: Bool = false,
         fixedPrefix: String = "", fixedSuffix: String = "", commit: @escaping (String) -> Void) {
        self.title = title
        self.prompt = prompt
        _text = State(initialValue: initial)
        self.multiline = multiline
        self.fixedPrefix = fixedPrefix
        self.fixedSuffix = fixedSuffix
        self.commit = commit
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            Text(prompt).font(.callout).foregroundStyle(.secondary)
            if multiline {
                TextEditor(text: $text).font(Theme.codeFont).frame(minHeight: 90)
            } else {
                if !fixedPrefix.isEmpty { context(fixedPrefix.trimmingCharacters(in: .whitespaces)) }
                TextField(title, text: $text).font(Theme.codeFont).onSubmit(save)
                if !fixedSuffix.isEmpty { context(fixedSuffix.trimmingCharacters(in: .whitespaces)) }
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

    private func context(_ s: String) -> some View {
        Text(s).font(Theme.codeFont).foregroundStyle(.secondary).lineLimit(3).truncationMode(.middle).textSelection(.enabled)
    }

    func save() {
        commit(text.trimmingCharacters(in: .whitespacesAndNewlines))
        dismiss()
    }
}
