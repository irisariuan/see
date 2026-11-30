import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Hopper-style navigator: functions, symbols, strings, imports, Objective-C, Swift, types and
/// bookmarks, filtered by the sidebar search field. Rows come from `NavigatorModel` (and the M6
/// model for Swift and types), which build and filter them off the main actor; lists are lazy.
struct NavigatorView: View {
    @Bindable var model: DocumentModel
    @State private var functionLimit = 500

    private var navigator: NavigatorModel { model.navigator }

    /// The rows the current tab and query need.
    private var request: NavigatorModel.Request {
        let q = model.filter.lowercased()
        let revision: Int = switch model.tab {
        case .functions, .strings: model.functionsRevision
        case .symbols: model.functionsRevision << 32 | model.annotationRevision
        case .imports, .objc, .swift, .types, .bookmarks: 0
        }
        return NavigatorModel.Request(tab: model.tab, query: q, revision: revision)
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
        .onChange(of: request, initial: true) { _, r in navigator.request(r) }
    }

    /// Spinner while a request is in flight and nothing has been published for it yet.
    private func busyOverlay(empty: Bool) -> some View {
        Group {
            if navigator.searching && empty { ProgressView().controlSize(.small) }
            else if empty { emptyState }
        }
    }

    @ViewBuilder private var content: some View {
        let q = model.filter.lowercased()
        switch model.tab {
        case .functions:
            let rows = q.isEmpty ? model.functions : navigator.functionRows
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
            .overlay { busyOverlay(empty: rows.isEmpty) }
            .onChange(of: q) { functionLimit = 500 }
        case .symbols:
            let rows = navigator.symbolRows
            List(rows, id: \.address, selection: selection) { s in
                HStack {
                    Image(systemName: s.isFunction ? "f.cursive" : "square.stack.3d.down.right").foregroundStyle(.secondary).frame(width: 16)
                    Text(model.prettyName(s.displayName)).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 4)
                    Text(s.address.hex).font(.caption.monospaced()).foregroundStyle(.tertiary)
                }
                .tag(s.address)
            }
            .overlay { busyOverlay(empty: rows.isEmpty) }
        case .strings:
            let rows = navigator.stringRows
            List(rows, selection: selection) { s in
                VStack(alignment: .leading, spacing: 2) {
                    Text(s.value).lineLimit(2).font(.callout)
                    HStack {
                        Text(s.address.hex).font(.caption.monospaced())
                        Text(s.section).font(.caption)
                        if s.refs > 0 { Text("\(s.refs) ref\(s.refs == 1 ? "" : "s")").font(.caption) }
                    }
                    .foregroundStyle(.tertiary)
                }
                .tag(s.address)
            }
            .overlay { busyOverlay(empty: rows.isEmpty) }
        case .imports:
            let rows = navigator.importRows
            List(rows, id: \.address, selection: selection) { i in
                VStack(alignment: .leading, spacing: 2) {
                    Text(Demangler.displayName(i.name)).lineLimit(1)
                    Text("\(i.site.rawValue) · \(i.library.map { ($0 as NSString).lastPathComponent } ?? "?")")
                        .font(.caption).foregroundStyle(.tertiary)
                }
                .tag(i.address)
            }
        case .objc:
            let classes = navigator.objcClasses
            let protocols = navigator.objcProtocols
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
                    if navigator.searching { ProgressView().controlSize(.small) }
                    else if q.isEmpty { ContentUnavailableView("No Objective-C Metadata", systemImage: "cube") }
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
