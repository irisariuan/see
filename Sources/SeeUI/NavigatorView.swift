import SwiftUI
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Hopper-style navigator: functions, symbols, strings, imports, Objective-C, Swift, types and
/// bookmarks, filtered by the sidebar search field. Rows come from `NavigatorModel` (and the M6
/// model for Swift and types), which build and filter them off the main actor; lists are lazy.
struct NavigatorView: View {
    @Bindable var model: DocumentModel

    private var navigator: NavigatorModel { model.navigator }

    /// The rows the current tab and query need.
    private var request: NavigatorModel.Request {
        let q = model.filter.lowercased()
        let revision: Int = switch model.tab {
        // A `tag:` filter depends on the tags, which change with annotations.
        case .functions: model.functionsRevision << 32 | (FunctionTagQuery.split(q).tags.isEmpty ? 0 : model.annotationRevision)
        case .strings: model.functionsRevision
        // User names add symbols, so renames change the symbol keys.
        case .symbols: model.functionsRevision << 32 | model.annotationRevision
        case .imports, .objc, .swift, .cpp, .types, .bookmarks, .dotnet: 0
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
            NavigatorTabBar(selection: $model.tab)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)

            content
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { DebugInfoIndicator(model: model) }
        .searchable(text: $model.filter, placement: .sidebar, prompt: Text(model.tab == .functions ? "Filter Functions (tag:name)" : "Filter \(model.tab.title)"))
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
        case .functions, .symbols, .strings, .imports:
            lazyList
        case .objc:
            Group {
                if let tree = navigator.objcTree {
                    LazyOutlineView(tree: tree, onSelect: { model.go(to: $0) }, menu: { RowMenu.menu(model: model, address: $0) })
                } else {
                    Color.clear
                }
            }
            .overlay {
                if navigator.objcTree?.roots.isEmpty ?? true {
                    if navigator.searching { ProgressView().controlSize(.small) }
                    else if q.isEmpty { ContentUnavailableView("No Objective-C Metadata", systemImage: "cube") }
                    else { ContentUnavailableView.search(text: model.filter) }
                }
            }
        case .swift:
            SwiftNavigatorList(model: model, query: q)
        case .cpp:
            CXXNavigatorList(model: model, query: q)
        case .types:
            TypesNavigatorList(model: model, query: q)
        case .bookmarks:
            BookmarksList(model: model, query: q, selection: selection)
        case .dotnet:
            DotNetNavigatorList(model: model, query: q)
        }
    }

    /// Functions, symbols, strings and imports: a virtualised table over the lazy source (only
    /// visible rows are built), with the row count underneath.
    @ViewBuilder private var lazyList: some View {
        let list = navigator.completed?.tab == model.tab || navigator.searching ? navigator.list : nil
        VStack(spacing: 0) {
            if let list {
                SelectionSyncedList(model: model, source: list)
                    .overlay { busyOverlay(empty: list.count == 0) }
                countLine(list)
            } else {
                Spacer()
                busyOverlay(empty: true)
                Spacer()
            }
        }
    }

    private func countLine(_ list: LazyListSource) -> some View {
        let n = list.count.formatted()
        let noun = list.count == 1 ? list.noun.one : list.noun.many
        let text = list.count == list.total ? "\(n) \(noun)" : "\(n) of \(list.total.formatted()) \(list.noun.many)"
        return HStack(spacing: 6) {
            Text(text).font(.caption).foregroundStyle(.secondary).monospacedDigit()
            if navigator.searching { ProgressView().controlSize(.mini) }
            Spacer()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
    }

    @ViewBuilder private var emptyState: some View {
        if !model.status.isComplete {
            ProgressView(model.status.message)
        } else if !model.filter.isEmpty {
            ContentUnavailableView.search(text: model.filter)
        }
    }
}

/// The lazy table plus the document selection it follows. Only this view reads
/// `model.selection`, so a caret move re-evaluates it alone (an O(log n) row lookup), not the
/// whole navigator with its picker, search field and overlays.
private struct SelectionSyncedList: View {
    var model: DocumentModel
    var source: LazyListSource

    var body: some View {
        LazyListView(source: source, contentRevision: model.annotationRevision &* 31 &+ model.m6.displayNames.classNames.count,
                     selection: model.selection,
                     fallback: model.currentFunctionAddress,
                     onSelect: { model.go(to: $0) },
                     menu: { RowMenu.menu(model: model, address: $0) },
                     peek: { Peek.show(model: model, address: $0, relativeTo: $1, of: $2, edge: .maxX) })
    }
}

struct RowMenu: View {
    /// The same actions as an AppKit menu, for the lazy tables.
    @MainActor static func menu(model: DocumentModel, address: Address) -> NSMenu {
        let m = NSMenu()
        func add(_ title: String.LocalizationValue, _ action: @escaping @MainActor () -> Void) { m.addItem(ClosureMenuItem(title, action)) }
        if model.program.string(at: address) != nil {
            m.addItem(usageItem(model: model, address: address))
            m.addItem(.separator())
        }
        add("Rename…") { model.renameTarget = address }
        add("Comment…") { model.commentTarget = address }
        add("Toggle Bookmark") { model.toggleBookmark(address) }
        add("Edit Bookmark…") { model.bookmarkTarget = address }
        if let f = model.taggableFunction(address) { add("Function Tags…") { model.functionTagsTarget = f } }
        m.addItem(.separator())
        add("Show in Disassembly") { model.revealInListing(address) }
        add("Show in Hex") { model.revealInHex(address) }
        add("Show All References") { model.referencesTarget = ReferencesRequest(address: address, outgoing: false) }
        m.addItem(.separator())
        add("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(address.hex, forType: .string)
        }
        return m
    }

    /// Most uses listed directly in the "See Usage" submenu; the rest are under "Show All".
    static let usageLimit = 25

    /// "See Usage": each place that uses a string (its function and address), to jump to.
    @MainActor static func usageItem(model: DocumentModel, address: Address) -> NSMenuItem {
        let refs = model.program.xrefs(to: address)
        let item = NSMenuItem(title: refs.isEmpty ? String(localized: "No Usage") : String(localized: "See Usage (\(refs.count))"),
                              action: nil, keyEquivalent: "")
        guard !refs.isEmpty else { item.isEnabled = false; return item }
        let sub = NSMenu()
        for r in refs.prefix(usageLimit) {
            let name = model.prettyName(model.program.label(for: r.from))
            let row = ClosureMenuItem(verbatim: "\(name)  \(r.from.hex)") { model.goToReference(r.from) }
            row.image = NSImage(systemSymbolName: XRefRow.icon(r.kind), accessibilityDescription: nil)
            sub.addItem(row)
        }
        sub.addItem(.separator())
        sub.addItem(ClosureMenuItem(refs.count > usageLimit ? "Show All \(refs.count)…" : "Show All…") {
            model.referencesTarget = ReferencesRequest(address: address, outgoing: false)
        })
        item.submenu = sub
        return item
    }

    var model: DocumentModel
    var address: Address
    var body: some View {
        if model.program.string(at: address) != nil {
            let refs = model.program.xrefs(to: address)
            if refs.isEmpty {
                Button("No Usage") {}.disabled(true)
            } else {
                Menu("See Usage (\(refs.count))") {
                    ForEach(Array(refs.prefix(Self.usageLimit).enumerated()), id: \.offset) { _, r in
                        Button {
                            model.goToReference(r.from)
                        } label: {
                            Label("\(model.prettyName(model.program.label(for: r.from)))  \(r.from.hex)", systemImage: XRefRow.icon(r.kind))
                        }
                    }
                    Divider()
                    Button(refs.count > Self.usageLimit ? "Show All \(refs.count)…" : "Show All…") {
                        model.referencesTarget = ReferencesRequest(address: address, outgoing: false)
                    }
                }
            }
            Divider()
        }
        Button("Rename…") { model.renameTarget = address }
        Button("Comment…") { model.commentTarget = address }
        Button("Toggle Bookmark") { model.toggleBookmark(address) }
        Button("Edit Bookmark…") { model.bookmarkTarget = address }
        if let f = model.taggableFunction(address) { Button("Function Tags…") { model.functionTagsTarget = f } }
        Divider()
        Button("Show in Disassembly") { model.revealInListing(address) }
        Button("Show in Hex") { model.revealInHex(address) }
        Button("Show All References") { model.referencesTarget = ReferencesRequest(address: address, outgoing: false) }
        Divider()
        Button("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(address.hex, forType: .string)
        }
    }
}


/// Liquid Glass tab bar for the navigator: one glass capsule of icon buttons, with a tinted pill
/// that slides to the selected tab.
private struct NavigatorTabBar: View {
    @Binding var selection: NavigatorTab
    @Namespace private var pill

    var body: some View {
        HStack(spacing: 0) {
            ForEach(NavigatorTab.allCases) { t in
                let selected = selection == t
                Button {
                    withAnimation(.smooth(duration: 0.25)) { selection = t }
                } label: {
                    Image(systemName: t.symbol)
                        .font(.system(size: 12, weight: selected ? .semibold : .regular))
                        .frame(maxWidth: .infinity, minHeight: 24)
                        .contentShape(.capsule)
                }
                .buttonStyle(.plain)
                .foregroundStyle(selected ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
                .background {
                    if selected {
                        Capsule()
                            .fill(.tint.opacity(0.18))
                            .matchedGeometryEffect(id: "selection", in: pill)
                    }
                }
                .help(t.title)
                .accessibilityLabel(t.title)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(3)
        .glassEffect(.regular.interactive(), in: .capsule)
    }
}
