import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Hopper-style navigator: functions, symbols, strings, imports, Objective-C and bookmarks,
/// filtered by the sidebar search field. Lists are lazy, so large binaries stay responsive.
struct NavigatorView: View {
    @Bindable var model: DocumentModel

    private var selection: Binding<Address?> {
        Binding(get: { model.selection }, set: { a in
            // Defer: navigating synchronously inside the table's selection callback is reentrant.
            if let a { Task { @MainActor in model.go(to: a) } }
        })
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Navigator", selection: $model.tab) {
                ForEach(NavigatorTab.allCases) { t in
                    Label(t.title, systemImage: t.symbol).tag(t)
                }
            }
            .pickerStyle(.segmented)
            .labelStyle(.iconOnly)
            .labelsHidden()
            .padding(.horizontal, 10)
            .padding(.vertical, 6)

            content
        }
        .searchable(text: $model.filter, placement: .sidebar, prompt: Text("Filter \(model.tab.title)"))
        .navigationTitle(model.tab.title)
    }

    @ViewBuilder private var content: some View {
        let q = model.filter.lowercased()
        switch model.tab {
        case .functions:
            let rows = q.isEmpty ? model.functions : model.functions.filter { $0.name.lowercased().contains(q) }
            List(rows, selection: selection) { f in
                HStack {
                    Image(systemName: f.isStub ? "arrow.up.right.square" : "f.cursive")
                        .foregroundStyle(f.isStub ? Color.secondary : Color.accentColor)
                        .frame(width: 16)
                    Text(f.name).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 4)
                    Text(f.address.hex).font(.caption.monospaced()).foregroundStyle(.tertiary)
                }
                .tag(f.address)
                .contextMenu { RowMenu(model: model, address: f.address) }
            }
            .overlay { if rows.isEmpty { emptyState } }
        case .symbols:
            let rows = symbols(q)
            List(rows, id: \.address, selection: selection) { s in
                HStack {
                    Image(systemName: s.isFunction ? "f.cursive" : "square.stack.3d.down.right").foregroundStyle(.secondary).frame(width: 16)
                    Text(s.displayName).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 4)
                    Text(s.address.hex).font(.caption.monospaced()).foregroundStyle(.tertiary)
                }
                .tag(s.address)
            }
        case .strings:
            let rows = model.program.strings().filter { q.isEmpty || $0.value.lowercased().contains(q) }.prefix(20_000)
            List(Array(rows), id: \.address, selection: selection) { s in
                VStack(alignment: .leading, spacing: 2) {
                    Text(s.value).lineLimit(2).font(.callout)
                    HStack {
                        Text(s.address.hex).font(.caption.monospaced())
                        Text(s.section).font(.caption)
                        let refs = model.program.xrefs(to: s.address).count
                        if refs > 0 { Text("\(refs) ref\(refs == 1 ? "" : "s")").font(.caption) }
                    }
                    .foregroundStyle(.tertiary)
                }
                .tag(s.address)
            }
        case .imports:
            let rows = model.program.image.imports.filter { q.isEmpty || $0.name.lowercased().contains(q) }
            List(rows, id: \.address, selection: selection) { i in
                VStack(alignment: .leading, spacing: 2) {
                    Text(Demangler.displayName(i.name)).lineLimit(1)
                    Text("\(i.site.rawValue) · \(i.library.map { ($0 as NSString).lastPathComponent } ?? "?")")
                        .font(.caption).foregroundStyle(.tertiary)
                }
                .tag(i.address)
            }
        case .objc:
            let classes = model.program.image.objc.classes.filter { q.isEmpty || $0.name.lowercased().contains(q) || $0.methods.contains { $0.selector.lowercased().contains(q) } }
            List(selection: selection) {
                ForEach(classes, id: \.address) { c in
                    DisclosureGroup {
                        ForEach(c.methods, id: \.implementation) { m in
                            Text(c.displayName(m)).lineLimit(1).font(.callout).tag(m.implementation)
                        }
                    } label: {
                        Label(c.name, systemImage: c.isCategory ? "puzzlepiece.extension" : "cube")
                    }
                }
            }
        case .bookmarks:
            BookmarksList(model: model, query: q, selection: selection)
        }
    }

    private func symbols(_ q: String) -> [NamedAddress] {
        _ = model.annotationRevision
        let all = model.program.allSymbols()
        return q.isEmpty ? all : all.filter { $0.displayName.lowercased().contains(q) || $0.name.lowercased().contains(q) }
    }

    @ViewBuilder private var emptyState: some View {
        if !model.status.isComplete {
            ProgressView(model.status.message)
        } else if !model.filter.isEmpty {
            ContentUnavailableView.search(text: model.filter)
        }
    }
}

struct RowMenu: View {
    var model: DocumentModel
    var address: Address
    var body: some View {
        Button("Rename…") { model.renameTarget = address }
        Button("Comment…") { model.commentTarget = address }
        Button("Toggle Bookmark") { model.toggleBookmark(address) }
        Button("Edit Bookmark…") { model.bookmarkTarget = address }
        Divider()
        Button("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(address.hex, forType: .string)
        }
    }
}
