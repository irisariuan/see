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
        case .functions, .strings: model.functionsRevision
        // User names add symbols, so renames change the symbol keys.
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
        case .functions, .symbols, .strings, .imports:
            lazyList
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
                     onSelect: { model.go(to: $0) },
                     menu: { RowMenu.menu(model: model, address: $0) })
    }
}

struct RowMenu: View {
    /// The same actions as an AppKit menu, for the lazy tables.
    @MainActor static func menu(model: DocumentModel, address: Address) -> NSMenu {
        let m = NSMenu()
        func add(_ title: String, _ action: @escaping @MainActor () -> Void) { m.addItem(ClosureMenuItem(title, action)) }
        add("Rename…") { model.renameTarget = address }
        add("Comment…") { model.commentTarget = address }
        add("Toggle Bookmark") { model.toggleBookmark(address) }
        add("Edit Bookmark…") { model.bookmarkTarget = address }
        m.addItem(.separator())
        add("Show in Disassembly") { model.revealInListing(address) }
        add("Show in Hex") { model.revealInHex(address) }
        m.addItem(.separator())
        add("Copy Address") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(address.hex, forType: .string)
        }
        return m
    }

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

