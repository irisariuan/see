import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Shared state of one hex pane: cursor and selection, search, editing switch, byte classes.
/// The AppKit document view and the SwiftUI chrome (search bar, inspector, status bar) both
/// read and write it.
@Observable
final class HexViewState {
    enum Column { case hex, ascii }

    var cursor: Address?
    var anchor: Address?
    var column: Column = .hex
    var allowEditing = false
    /// Set when the user types while editing is off (the status bar explains the switch).
    var editingHint = false
    var editError: String?

    // Search
    var showSearch = false
    var searchFocus = 0
    var query = ""
    var mode: HexPattern.Mode = .auto
    var matches: [Address] = []
    var matchLength = 0
    var currentMatch: Int?
    var searching = false
    var searchMessage: String?
    @ObservationIgnored var searchedKey: String?
    @ObservationIgnored var searchTask: Task<Void, Never>?
    /// Go to the next (true) / previous match; installed by HexView.
    @ObservationIgnored var step: ((Bool) -> Void)?

    /// Byte classes from analysis (built off the main actor).
    var index: HexClassIndex?
    /// Bumped when drawing inputs change outside the view (index, matches).
    var redrawToken = 0

    @ObservationIgnored weak var view: HexDocumentNSView?

    /// Inclusive selected range (a single byte when nothing is extended).
    var selection: ClosedRange<Address>? {
        guard let c = cursor else { return nil }
        let a = anchor ?? c
        return min(a, c)...max(a, c)
    }

    func openSearch() {
        showSearch = true
        searchFocus += 1
    }
}

/// Byte tints and their legend.
enum HexTint: CaseIterable, Identifiable {
    case code, string, pointer, patched, match, zero
    var id: Self { self }

    var title: String {
        switch self {
        case .code: "Code"; case .string: "String"; case .pointer: "Pointer"
        case .patched: "Patched"; case .match: "Match"; case .zero: "Zero"
        }
    }

    var fill: NSColor {
        switch self {
        case .code: NSColor.systemBlue.withAlphaComponent(0.14)
        case .string: NSColor.systemGreen.withAlphaComponent(0.16)
        case .pointer: NSColor.systemOrange.withAlphaComponent(0.18)
        case .patched: NSColor.systemRed.withAlphaComponent(0.20)
        case .match: NSColor.systemYellow.withAlphaComponent(0.45)
        case .zero: .clear
        }
    }

    var help: String {
        switch self {
        case .code: "Bytes inside a function body"
        case .string: "Bytes of a string found by analysis"
        case .pointer: "Pointer slots and loader fixups"
        case .patched: "Bytes changed by a patch (red text)"
        case .match: "Search matches"
        case .zero: "Zero bytes are dimmed"
        }
    }
}

/// Hex + ASCII view over the whole image with a data inspector, search and patch editing.
struct HexView: View {
    @Bindable var model: DocumentModel
    @State private var state = HexViewState()
    @AppStorage("hexShowInspector") private var showInspector = true
    @AppStorage("hexShowTemplates") private var showTemplates = false
    @FocusState private var searchFocused: Bool

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(spacing: 0) {
            if state.showSearch {
                searchBar
                Divider()
            }
            HStack(spacing: 0) {
                HexRepresentable(model: model, state: state)
                    .accessibilityLabel("Hex bytes")
                if showTemplates && showInspector {
                    // Both panels side by side left the bytes a few columns wide; share one column.
                    Divider()
                    VSplitView {
                        HexTemplatePanel(model: model, state: state).frame(minHeight: 180)
                        HexInspectorPanel(model: model, state: state).frame(minHeight: 180)
                    }
                    .frame(width: 320)
                    .transition(.move(edge: .trailing))
                } else if showTemplates {
                    Divider()
                    HexTemplatePanel(model: model, state: state)
                        .frame(width: 320)
                        .transition(.move(edge: .trailing))
                } else if showInspector {
                    Divider()
                    HexInspectorPanel(model: model, state: state)
                        .frame(width: 270)
                        .transition(.move(edge: .trailing))
                }
            }
            Divider()
            statusBar
        }
        .task(id: model.functionsRevision) { await rebuildIndex() }
        .onAppear { state.step = { [state] forward in step(state: state, forward: forward) } }
        .onChange(of: state.searchFocus) { _, _ in searchFocused = true }
        .onChange(of: state.allowEditing) { _, on in if on { state.editingHint = false } }
    }

    private func rebuildIndex() async {
        // `.task(id:)` cancels a superseded build; only the latest index is applied.
        let idx = await EngineAsync.hexClassIndex(model.program)
        guard !Task.isCancelled else { return }
        state.index = idx
        state.redrawToken += 1
    }

    // MARK: Search

    private var searchBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField("Hex bytes (48 8b ?? 05) or text", text: $state.query)
                .textFieldStyle(.plain)
                .font(.system(.body, design: .monospaced))
                .focused($searchFocused)
                .onSubmit { submit(forward: true) }
                .onKeyPress(.escape) { closeSearch(); return .handled }
                .accessibilityLabel("Search pattern")
            Picker("Search mode", selection: $state.mode) {
                Text("Auto").tag(HexPattern.Mode.auto)
                Text("Hex").tag(HexPattern.Mode.hex)
                Text("Text").tag(HexPattern.Mode.text)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .controlSize(.small)
            .help("Interpret the query as hex bytes, text, or decide automatically")
            if state.searching {
                ProgressView().controlSize(.small)
            } else if let msg = state.searchMessage {
                Text(msg).font(.callout).monospacedDigit().foregroundStyle(.secondary).lineLimit(1)
            }
            ControlGroup {
                Button { submit(forward: false) } label: { Image(systemName: "chevron.up") }
                    .help("Previous match (⇧⌘G)").accessibilityLabel("Previous match")
                Button { submit(forward: true) } label: { Image(systemName: "chevron.down") }
                    .help("Next match (⌘G)").accessibilityLabel("Next match")
            }
            .controlSize(.small)
            .fixedSize()
            .disabled(state.query.isEmpty)
            Button("Done") { closeSearch() }
                .controlSize(.small)
                .accessibilityLabel("Close search")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.bar)
    }

    private func closeSearch() {
        state.showSearch = false
        state.searchTask?.cancel()
        state.matches = []
        state.matchLength = 0
        state.currentMatch = nil
        state.searchMessage = nil
        state.searchedKey = nil
        state.redrawToken += 1
        if let v = state.view { v.window?.makeFirstResponder(v) }
    }

    /// Search if the query changed since the last search, else step to the next match.
    private func submit(forward: Bool) {
        let key = "\(state.mode.rawValue):\(state.query)"
        if key == state.searchedKey, !state.searching { step(state: state, forward: forward); return }
        guard let pattern = HexPattern.parse(state.query, mode: state.mode) else {
            state.matches = []
            state.matchLength = 0
            state.searchMessage = state.query.isEmpty ? nil : "Not a hex pattern"
            state.redrawToken += 1
            return
        }
        state.searchedKey = key
        state.searching = true
        state.searchTask?.cancel()
        let img = model.program.image
        let st = state
        st.searchTask = Task {
            let hits = await EngineAsync.hexSearch(pattern, image: img)
            guard !Task.isCancelled else { return }
            st.searching = false
            st.matches = hits
            st.matchLength = pattern.count
            st.currentMatch = nil
            st.redrawToken += 1
            if hits.isEmpty { st.searchMessage = "No matches" } else { step(state: st, forward: forward) }
        }
    }

    private func step(state st: HexViewState, forward: Bool) {
        if st.matches.isEmpty {
            if st.searchedKey == nil { st.openSearch() }
            return
        }
        let from = st.currentMatch.map { st.matches[$0] } ?? st.cursor ?? 0
        guard let i = HexSearch.next(in: st.matches, from: from, forward: forward) else { return }
        st.currentMatch = i
        let capped = st.matches.count >= 50_000 ? "+" : ""
        st.searchMessage = "\(i + 1) of \(st.matches.count)\(capped)"
        let a = st.matches[i]
        st.view?.select(a..<(a + UInt64(st.matchLength)))
    }

    // MARK: Status bar

    private var statusBar: some View {
        HStack(spacing: 12) {
            ViewThatFits(in: .horizontal) {
                legend
                Menu {
                    ForEach(HexTint.allCases) { t in Text("\(t.title): \(t.help)") }
                } label: {
                    Label("Legend", systemImage: "paintpalette")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel("Colour legend")
            }
            .layoutPriority(-1)
            Spacer(minLength: 8)
            statusText
                .font(.caption)
                .monospacedDigit()
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Toggle("Allow Editing", isOn: $state.allowEditing)
                .toggleStyle(.switch)
                .controlSize(.mini)
                .font(.caption)
                .help("Typing overwrites bytes through undoable patches")
            Button {
                withAnimation(.snappy) { showTemplates.toggle() }
            } label: {
                Image(systemName: "list.bullet.indent")
            }
            .buttonStyle(.borderless)
            .help(showTemplates ? "Hide Binary Templates" : "Show Binary Templates")
            .accessibilityLabel(showTemplates ? "Hide binary templates" : "Show binary templates")
            Button {
                withAnimation(.snappy) { showInspector.toggle() }
            } label: {
                Image(systemName: "sidebar.right")
            }
            .buttonStyle(.borderless)
            .help(showInspector ? "Hide Data Inspector" : "Show Data Inspector")
            .accessibilityLabel(showInspector ? "Hide data inspector" : "Show data inspector")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(.bar)
    }

    private var legend: some View {
        HStack(spacing: 10) {
            ForEach(HexTint.allCases) { t in
                HStack(spacing: 4) {
                    if t == .zero {
                        Text("00").font(.system(size: 9, design: .monospaced)).foregroundStyle(.tertiary)
                    } else {
                        RoundedRectangle(cornerRadius: 2)
                            .fill(Color(nsColor: t.fill))
                            .overlay(RoundedRectangle(cornerRadius: 2).strokeBorder(.separator, lineWidth: 0.5))
                            .frame(width: 11, height: 11)
                    }
                    Text(t.title)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .help(t.help)
                .accessibilityElement(children: .combine)
                .accessibilityLabel("\(t.title): \(t.help)")
            }
        }
        .fixedSize()
    }

    private var statusText: Text {
        if let e = state.editError { return Text(e).foregroundStyle(.red) }
        if state.editingHint && !state.allowEditing { return Text("Turn on Allow Editing to type over bytes") }
        guard let sel = state.selection else { return Text("") }
        let label = model.program.label(for: sel.lowerBound)
        if sel.count > 1 {
            return Text("\(sel.lowerBound.hex)–\(sel.upperBound.hex) · \(sel.count) bytes")
        }
        return Text(label == sel.lowerBound.hex ? label : "\(sel.lowerBound.hex) · \(label)")
    }
}
