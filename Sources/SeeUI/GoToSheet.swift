import SwiftUI
import SeeCore
import SeeAnalysis

/// Go to an address or symbol with incremental fuzzy matching over all names.
struct GoToSheet: View {
    var model: DocumentModel
    @State private var text = ""
    @State private var results: [NamedAddress] = []
    @State private var highlighted = 0
    @State private var job = LatestTask()
    /// All names, fetched off the main actor once per sheet.
    @State private var symbolCache: [NamedAddress]?
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Address, symbol, or name+offset", text: $text)
                    .textFieldStyle(.plain)
                    .font(.title3)
                    .focused($focused)
                    .onSubmit(commit)
                    .onKeyPress(.downArrow) { highlighted = min(results.count - 1, highlighted + 1); return .handled }
                    .onKeyPress(.upArrow) { highlighted = max(0, highlighted - 1); return .handled }
            }
            .padding(14)
            Divider()
            List(Array(results.enumerated()), id: \.offset) { i, r in
                HStack {
                    Image(systemName: r.isFunction ? "f.cursive" : "tag").foregroundStyle(.secondary)
                    Text(r.displayName).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text(r.address.hex).font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                .listRowBackground(i == highlighted ? Color.accentColor.opacity(0.2) : Color.clear)
                .contentShape(Rectangle())
                .peekOnForceClick(model: model, address: r.address, showReferences: false)
                .onTapGesture { guard !ForceClick.justFired else { return }; model.go(to: r.address); dismiss() }
            }
            .listStyle(.plain)
            .frame(height: 300)
        }
        .frame(width: 560)
        .onAppear { focused = true }
        .onChange(of: text) { _, q in search(q) }
        .onKeyPress(.escape) { dismiss(); return .handled }
    }

    /// Match off the main actor; each keystroke cancels the previous search (latest wins).
    private func search(_ q: String) {
        highlighted = 0
        let query = q.lowercased().trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { job.cancel(); results = []; return }
        let program = model.program
        let symbols = symbolCache
        job.start(debounce: .milliseconds(40), priority: .userInitiated) { isCurrent in
            let all: [NamedAddress]
            if let symbols { all = symbols } else {
                all = await EngineAsync.allSymbols(program)
                symbolCache = all
            }
            let matches = await Background.run("goToMatch") { () -> [NamedAddress] in
                var prefix: [NamedAddress] = [], contains: [NamedAddress] = []
                for s in all {
                    if prefix.count >= 100 || Task.isCancelled { break }
                    let name = s.displayName.lowercased()
                    if name.hasPrefix(query) { prefix.append(s) }
                    else if contains.count < 100, name.contains(query) { contains.append(s) }
                }
                return Array((prefix + contains).prefix(100))
            }
            guard isCurrent() else { return }
            results = matches
        }
    }

    private func commit() {
        let text = self.text
        let results = self.results
        let highlighted = self.highlighted
        Task {
            let resolved = await EngineAsync.resolve(model.program, text)
            if highlighted < results.count, AddressParser.parse(text) == nil || !results.isEmpty, resolved == nil {
                model.go(to: results[highlighted].address)
                dismiss()
            } else if let resolved {
                model.go(to: resolved)
                dismiss()
            } else if highlighted < results.count {
                model.go(to: results[highlighted].address)
                dismiss()
            } else {
                NSSound.beep()
            }
        }
    }
}
