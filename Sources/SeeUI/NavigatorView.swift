import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Hopper-style navigator: functions, symbols, strings, imports, Objective-C, Swift, types and
/// bookmarks, filtered by the sidebar search field. Lists are lazy, so large binaries stay responsive.
struct NavigatorView: View {
    @Bindable var model: DocumentModel
    @State private var functionLimit = 500
    @State private var functionSearchResults: [DocumentModel.FunctionRow] = []
    @State private var completedSearch: FunctionSearch?

    private struct FunctionSearch: Equatable {
        var query: String
        var revision: Int
    }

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
        .safeAreaInset(edge: .bottom, spacing: 0) { DebugInfoIndicator(model: model) }
        .searchable(text: $model.filter, placement: .sidebar, prompt: Text("Filter \(model.tab.title)"))
        .navigationTitle(model.tab.title)
    }

    @ViewBuilder private var content: some View {
        let q = model.filter.lowercased()
        switch model.tab {
        case .functions:
            let request = FunctionSearch(query: q, revision: model.functionsRevision)
            let searching = !q.isEmpty && completedSearch != request
            let rows = q.isEmpty ? model.functions : (searching ? [] : functionSearchResults)
            List(selection: selection) {
                ForEach(rows.prefix(functionLimit)) { f in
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
                if rows.count > functionLimit {
                    Button("Show More Functions") { functionLimit += 500 }
                }
            }
            .overlay {
                if searching { ProgressView().controlSize(.small) }
                else if rows.isEmpty { emptyState }
            }
            .onChange(of: q) { functionLimit = 500 }
            .task(id: request) {
                guard !q.isEmpty else { return }
                try? await Task.sleep(for: .milliseconds(100))
                guard !Task.isCancelled else { return }
                let snapshot = model.functions
                let matches = await Task.detached(priority: .userInitiated) {
                    snapshot.filter { $0.name.lowercased().contains(q) }
                }.value
                guard !Task.isCancelled else { return }
                functionSearchResults = matches
                completedSearch = request
            }
        case .symbols:
            let rows = symbols(q)
            List(rows, id: \.address, selection: selection) { s in
                HStack {
                    Image(systemName: s.isFunction ? "f.cursive" : "square.stack.3d.down.right").foregroundStyle(.secondary).frame(width: 16)
                    Text(model.prettyName(s.displayName)).lineLimit(1).truncationMode(.middle)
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
            let metadata = model.program.image.objc
            let classes = metadata.classes.filter {
                q.isEmpty || $0.readableName.lowercased().contains(q) || $0.name.lowercased().contains(q) ||
                    $0.methods.contains { $0.selector.lowercased().contains(q) }
            }
            let protocols = metadata.protocols.filter {
                q.isEmpty || ($0.swiftName ?? $0.name).lowercased().contains(q) ||
                    $0.methods.contains { $0.selector.lowercased().contains(q) }
            }
            List(selection: selection) {
                ForEach(classes, id: \.address) { c in
                    DisclosureGroup {
                        ForEach(Array(c.methods.enumerated()), id: \.offset) { _, m in
                            Text("\(m.isClassMethod ? "+" : "-")[\(c.readableName) \(m.selector)]").lineLimit(1).font(.callout).tag(m.implementation)
                                .help(c.displayName(m))
                        }
                        ForEach(Array((c.properties + c.classProperties).enumerated()), id: \.offset) { _, property in
                            Label(property.name, systemImage: "square.stack").font(.callout)
                        }
                        ForEach(Array(c.ivarList.enumerated()), id: \.offset) { _, ivar in
                            Label(ivar.name, systemImage: "list.bullet.indent").font(.callout)
                        }
                    } label: {
                        Label(c.readableName, systemImage: c.isCategory ? "puzzlepiece.extension" : "cube")
                    }
                }
                ForEach(protocols, id: \.address) { p in
                    DisclosureGroup {
                        ForEach(Array(p.methods.enumerated()), id: \.offset) { _, method in
                            Text("\(method.isClassMethod ? "+" : "-") \(method.selector)").font(.callout)
                        }
                    } label: {
                        Label(p.swiftName ?? p.name, systemImage: "p.square")
                    }
                }
            }
            .overlay {
                if classes.isEmpty && protocols.isEmpty {
                    if q.isEmpty { ContentUnavailableView("No Objective-C Metadata", systemImage: "cube") }
                    else { ContentUnavailableView.search(text: model.filter) }
                }
            }
        case .swift:
            SwiftNavigatorList(model: model, query: q)
        case .types:
            TypesNavigatorList(model: model, query: q)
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
        Button("Show in Disassembly") { model.revealInListing(address) }
        Button("Show in Hex") { model.revealInHex(address) }
        Divider()
        Button("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(address.hex, forType: .string)
        }
    }
}
