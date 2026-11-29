import SwiftUI
import SeeCore
import SeeAnalysis

/// Go to an address or symbol with incremental fuzzy matching over all names.
struct GoToSheet: View {
    var model: DocumentModel
    @State private var text = ""
    @State private var results: [NamedAddress] = []
    @State private var highlighted = 0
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
                .onTapGesture { model.go(to: r.address); dismiss() }
            }
            .listStyle(.plain)
            .frame(height: 300)
        }
        .frame(width: 560)
        .onAppear { focused = true }
        .onChange(of: text) { _, q in search(q) }
        .onKeyPress(.escape) { dismiss(); return .handled }
    }

    private func search(_ q: String) {
        highlighted = 0
        let query = q.lowercased().trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { results = []; return }
        let all = model.program.allSymbols()
        let prefix = all.filter { $0.displayName.lowercased().hasPrefix(query) }
        let contains = all.filter { !$0.displayName.lowercased().hasPrefix(query) && $0.displayName.lowercased().contains(query) }
        results = Array((prefix + contains).prefix(100))
    }

    private func commit() {
        if highlighted < results.count, AddressParser.parse(text) == nil || !results.isEmpty, model.program.resolve(text) == nil {
            model.go(to: results[highlighted].address)
            dismiss()
        } else if model.goTo(text: text) {
            dismiss()
        } else if highlighted < results.count {
            model.go(to: results[highlighted].address)
            dismiss()
        } else {
            NSSound.beep()
        }
    }
}
