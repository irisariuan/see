import SwiftUI
import AppKit
import Synchronization
import SeeCore
import SeeLoaders
import SeeAnalysis

// MARK: - Rows and sources

/// What one list row shows. Built only for rows on screen (a page at a time, off the main actor).
nonisolated struct LazyRow: Sendable, Hashable {
    enum Tint: Sendable, Hashable { case accent, secondary }
    var symbol: String
    var tint: Tint
    var title: String
    /// Trailing, monospaced (an address).
    var trailing: String
    /// Optional second line (strings: section and references).
    var subtitle: String?
    /// Highlight colour name (function colours, ListingAnnotations).
    var highlight: String? = nil
}

/// A list of up to millions of rows, held as compact keys only.
///
/// `keys` maps a row to a key (an address, or an index into a backing array); `address`
/// maps a key to the address a row navigates to. Row contents (`rows`) and searchable text
/// (`text`) are produced in batches, on demand, off the main actor. Filtering produces a new
/// source over a subset of the keys, scanning in parallel chunks.
nonisolated final class LazyListSource: Sendable {
    let keys: [UInt64]
    /// Singular and plural noun for the count line ("function", "functions").
    let noun: (one: String, many: String)
    /// Total rows before filtering (for "N of M").
    let total: Int
    /// Keys are ascending by address, so `row(of:)` can binary search.
    let ascendingAddresses: Bool
    let address: @Sendable (UInt64) -> Address
    let rows: @Sendable ([UInt64]) -> [LazyRow]
    let text: @Sendable ([UInt64]) -> [String]
    /// Two-line rows (strings).
    let tall: Bool

    init(keys: [UInt64], noun: (one: String, many: String), total: Int? = nil, ascendingAddresses: Bool, tall: Bool = false,
         address: @escaping @Sendable (UInt64) -> Address,
         rows: @escaping @Sendable ([UInt64]) -> [LazyRow],
         text: @escaping @Sendable ([UInt64]) -> [String]) {
        self.keys = keys; self.noun = noun; self.total = total ?? keys.count
        self.ascendingAddresses = ascendingAddresses; self.tall = tall
        self.address = address; self.rows = rows; self.text = text
    }

    var count: Int { keys.count }

    func subset(_ keys: [UInt64]) -> LazyListSource {
        LazyListSource(keys: keys, noun: noun, total: total, ascendingAddresses: ascendingAddresses, tall: tall,
                       address: address, rows: rows, text: text)
    }

    /// Row showing `addr`, if any.
    func row(of addr: Address) -> Int? {
        if ascendingAddresses {
            var lo = 0, hi = keys.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if address(keys[mid]) < addr { lo = mid + 1 } else { hi = mid }
            }
            return lo < keys.count && address(keys[lo]) == addr ? lo : nil
        }
        return keys.firstIndex { address($0) == addr }
    }

    /// Keys whose text contains `query` (already lower-cased), in order. Chunks of the keys are
    /// scanned in parallel; the matching prefix found so far is published after each wave, and
    /// cancellation is checked between waves. Nil when cancelled.
    func filter(_ query: String, limit: Int = .max,
                publish: (@MainActor @Sendable (LazyListSource) -> Void)? = nil) async -> LazyListSource? {
        if query.isEmpty { return self }
        let chunk = 8192
        let chunks = (keys.count + chunk - 1) / chunk
        let wave = max(1, Parallel.batchWorkers)
        var matched: [UInt64] = []
        var next = 0
        let clock = ContinuousClock()
        var lastPublish = clock.now
        while next < chunks {
            if Task.isCancelled { return nil }
            let end = min(chunks, next + wave)
            let first = next
            let keys = self.keys
            let text = self.text
            let parts: [[UInt64]] = await Background.run("filterWave") {
                Parallel.map(count: end - first) { i in
                    let c = first + i
                    let slice = Array(keys[c * chunk..<min(keys.count, (c + 1) * chunk)])
                    let texts = text(slice)
                    var out: [UInt64] = []
                    for (k, t) in zip(slice, texts) where t.range(of: query, options: [.caseInsensitive, .diacriticInsensitive]) != nil {
                        out.append(k)
                    }
                    return out
                }
            }
            for p in parts { matched.append(contentsOf: p) }
            next = end
            if matched.count >= limit { matched.removeLast(matched.count - limit); break }
            if let publish, clock.now - lastPublish > .milliseconds(80), next < chunks {
                lastPublish = clock.now
                let partial = subset(matched)
                await publish(partial)
            }
        }
        if Task.isCancelled { return nil }
        return subset(matched)
    }
}

// MARK: - Sources for the navigator tabs

nonisolated enum NavigatorSources {
    static func functions(_ p: Program, names: DisplayNames) -> LazyListSource {
        let addrs = p.functionAddresses()
        return LazyListSource(
            keys: addrs, noun: ("function", "functions"), ascendingAddresses: true,
            address: { $0 },
            rows: { keys in
                let colors = ListingAnnotations.existing(for: p)?.functionColors() ?? [:]
                let tags = FunctionTags.existing(for: p)
                return p.summaries(at: keys).enumerated().map { i, s in
                    let stub = s?.isImportStub ?? false
                    let t = tags?.tags(of: keys[i]) ?? []
                    return LazyRow(symbol: stub ? "arrow.up.right.square" : "f.cursive", tint: stub ? .secondary : .accent,
                                   title: names.pretty(s?.displayName ?? keys[i].hex) + (t.isEmpty ? "" : "  " + t.map { "#" + $0 }.joined(separator: " ")),
                                   trailing: keys[i].hex, highlight: colors[keys[i]])
                }
            },
            text: { keys in
                let tags = FunctionTags.existing(for: p)
                return p.summaries(at: keys).enumerated().map { i, s in
                    let t = tags?.tags(of: keys[i]) ?? []
                    return names.pretty(s?.displayName ?? keys[i].hex) + (t.isEmpty ? "" : " " + t.map { "#" + $0 }.joined(separator: " "))
                }
            })
    }

    static func symbols(_ p: Program, names: DisplayNames) -> LazyListSource {
        let addrs = p.symbolAddresses()
        return LazyListSource(
            keys: addrs, noun: ("symbol", "symbols"), ascendingAddresses: true,
            address: { $0 },
            rows: { keys in
                p.summaries(at: keys).enumerated().map { i, s in
                    LazyRow(symbol: s?.isFunction == true ? "f.cursive" : "square.stack.3d.down.right", tint: .secondary,
                            title: names.pretty(s?.displayName ?? keys[i].hex), trailing: keys[i].hex)
                }
            },
            text: { keys in
                p.summaries(at: keys).enumerated().map { i, s in
                    guard let s else { return keys[i].hex }
                    return s.displayName == s.name ? names.pretty(s.displayName) : names.pretty(s.displayName) + "\u{1F}" + s.name
                }
            })
    }

    static func strings(_ p: Program) -> LazyListSource {
        let strings = p.strings()  // shares the program's storage
        let sorted = zip(strings.indices, strings).allSatisfy { i, s in i == 0 || strings[i - 1].address <= s.address }
        return LazyListSource(
            keys: strings.indices.map { UInt64($0) }, noun: ("string", "strings"), ascendingAddresses: sorted, tall: true,
            address: { strings[Int($0)].address },
            rows: { keys in
                keys.map { k in
                    let s = strings[Int(k)]
                    let refs = p.xrefs(to: s.address).count
                    let sub = "\(s.address.hex)  \(s.section)" + (refs > 0 ? "  \(refs) ref\(refs == 1 ? "" : "s")" : "")
                    return LazyRow(symbol: "textformat.abc", tint: .secondary, title: s.value, trailing: "", subtitle: sub)
                }
            },
            text: { keys in keys.map { strings[Int($0)].value } })
    }

    static func imports(_ image: LoadedImage) -> LazyListSource {
        let imports = image.imports.sorted { $0.address < $1.address }
        return LazyListSource(
            keys: imports.indices.map { UInt64($0) }, noun: ("import", "imports"), ascendingAddresses: true, tall: true,
            address: { imports[Int($0)].address },
            rows: { keys in
                keys.map { k in
                    let i = imports[Int(k)]
                    let lib = i.library.map { ($0 as NSString).lastPathComponent } ?? "?"
                    return LazyRow(symbol: i.site == .stub ? "arrow.up.right.square" : "link", tint: .secondary,
                                   title: Demangler.displayName(i.name), trailing: i.address.hex, subtitle: "\(i.site.rawValue) · \(lib)")
                }
            },
            text: { keys in keys.map { imports[Int($0)].name } })
    }
}

// MARK: - Table view

/// A virtualised AppKit table over a `LazyListSource`: fixed row height, cells for visible rows
/// only, row contents fetched a page at a time off the main actor (rows not loaded yet show
/// their address), and an O(log n) jump to the selected address.
struct LazyListView: NSViewRepresentable {
    var source: LazyListSource
    /// Bumps when row contents may have changed without the keys changing (renames).
    var contentRevision: Int
    var selection: Address?
    /// Row to select when no row shows `selection` itself: the start of the function containing
    /// it. The caret usually sits inside a function (the pseudocode puts it on the first
    /// statement once it loads), and that function's row should stay selected meanwhile.
    var fallback: Address? = nil
    var onSelect: @MainActor (Address) -> Void
    var menu: @MainActor (Address) -> NSMenu?
    /// Force click on a row: the row's address, its rect and the table to anchor a popover to.
    var peek: (@MainActor (Address, NSRect, NSView) -> Void)? = nil

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let table = PeekTableView()
        table.headerView = nil
        table.usesAutomaticRowHeights = false
        table.rowSizeStyle = .custom
        table.style = .sourceList
        table.allowsMultipleSelection = false
        table.allowsEmptySelection = true
        table.allowsTypeSelect = false
        table.intercellSpacing = NSSize(width: 0, height: 0)
        let column = NSTableColumn(identifier: .init("row"))
        column.resizingMask = .autoresizingMask
        table.addTableColumn(column)
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        table.dataSource = context.coordinator
        table.delegate = context.coordinator
        table.menu = NSMenu()
        table.menu?.delegate = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        context.coordinator.table = table
        let coordinator = context.coordinator
        table.onPeek = { [weak coordinator] row in coordinator?.peek(row: row) }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let c = context.coordinator
        c.onSelect = onSelect
        c.menuProvider = menu
        c.peekProvider = peek
        let sourceChanged = c.source !== source
        let contentChanged = c.contentRevision != contentRevision
        c.contentRevision = contentRevision
        if sourceChanged || contentChanged {
            c.source = source
            c.pages.removeAll()
            c.loading.removeAll()
            c.generation &+= 1
            c.table?.rowHeight = source.tall ? 38 : 24
            if sourceChanged {
                c.table?.reloadData()
            } else if let t = c.table {
                let visible = t.rows(in: t.visibleRect)
                if visible.length > 0 {
                    t.reloadData(forRowIndexes: IndexSet(integersIn: visible.location..<(visible.location + visible.length)), columnIndexes: [0])
                }
            }
        }
        let target = c.target(selection, fallback: fallback)
        c.select(target, scroll: sourceChanged || c.lastSelection != target)
    }

    @MainActor final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
        weak var table: NSTableView?
        var source: LazyListSource?
        var contentRevision = -1
        var onSelect: (@MainActor (Address) -> Void)?
        var menuProvider: (@MainActor (Address) -> NSMenu?)?
        var peekProvider: (@MainActor (Address, NSRect, NSView) -> Void)?
        /// Loaded pages (page index → rows), bounded.
        var pages: [Int: [LazyRow]] = [:]
        var pageOrder: [Int] = []
        var loading: Set<Int> = []
        var generation = 0
        var lastSelection: Address?
        /// A clicked row whose navigation hasn't run yet: until it does, the document selection
        /// still names the previous address and mustn't undo the click.
        var pendingClick: Address?
        private var applyingSelection = false
        static let pageSize = 256
        static let maxPages = 64

        func numberOfRows(in tableView: NSTableView) -> Int { source?.count ?? 0 }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            guard let source, row < source.count else { return nil }
            let cell = (tableView.makeView(withIdentifier: RowCell.id, owner: nil) as? RowCell) ?? RowCell()
            if let r = loaded(row) {
                cell.show(r)
            } else {
                let a = source.address(source.keys[row])
                cell.show(LazyRow(symbol: "circle.dotted", tint: .secondary, title: a.hex, trailing: "",
                                  subtitle: source.tall ? " " : nil), placeholder: true)
                load(page: row / Self.pageSize)
            }
            return cell
        }

        private func loaded(_ row: Int) -> LazyRow? {
            guard let page = pages[row / Self.pageSize] else { return nil }
            let i = row % Self.pageSize
            return i < page.count ? page[i] : nil
        }

        private func load(page: Int) {
            guard let source, !loading.contains(page) else { return }
            loading.insert(page)
            let gen = generation
            let lo = page * Self.pageSize, hi = min(source.count, lo + Self.pageSize)
            let keys = Array(source.keys[lo..<hi])
            Task { [weak self] in
                let rows = await Background.run("listPage") { source.rows(keys) }
                guard let self, self.generation == gen, let table = self.table else { return }
                self.loading.remove(page)
                self.pages[page] = rows
                self.pageOrder.append(page)
                if self.pageOrder.count > Self.maxPages { self.pages.removeValue(forKey: self.pageOrder.removeFirst()) }
                // Redraw the part of the page still on screen (none if it scrolled away meanwhile).
                let visible = table.rows(in: table.visibleRect)
                let from = max(lo, visible.location), to = min(hi, visible.location + visible.length)
                if from < to { table.reloadData(forRowIndexes: IndexSet(integersIn: from..<to), columnIndexes: [0]) }
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !applyingSelection, let table, let source, table.selectedRow >= 0, table.selectedRow < source.count else { return }
            let a = source.address(source.keys[table.selectedRow])
            lastSelection = a
            pendingClick = a
            // Defer: navigating synchronously inside the selection callback is reentrant.
            let onSelect = self.onSelect
            DispatchQueue.main.async { [weak self] in
                onSelect?(a)
                if self?.pendingClick == a { self?.pendingClick = nil }
            }
        }

        /// The address whose row should be selected: `selection` if a row shows it, else `fallback`.
        func target(_ selection: Address?, fallback: Address?) -> Address? {
            guard let source, let selection else { return selection }
            if source.row(of: selection) != nil { return selection }
            if let fallback, source.row(of: fallback) != nil { return fallback }
            return selection
        }

        func select(_ address: Address?, scroll: Bool) {
            guard let table, let source else { return }
            if let p = pendingClick, p != address { return }
            lastSelection = address
            let row = address.flatMap { source.row(of: $0) }
            applyingSelection = true
            defer { applyingSelection = false }
            if let row {
                if table.selectedRow != row { table.selectRowIndexes([row], byExtendingSelection: false) }
                if scroll { table.scrollRowToVisible(row) }
            } else if table.selectedRow >= 0 {
                table.deselectAll(nil)
            }
        }

        func peek(row: Int) {
            guard let table, let source, row >= 0, row < source.count, let peekProvider else { return }
            peekProvider(source.address(source.keys[row]), table.rect(ofRow: row), table)
        }

        // Context menu for the clicked row.
        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let table, let source, table.clickedRow >= 0, table.clickedRow < source.count,
                  let m = menuProvider?(source.address(source.keys[table.clickedRow])) else { return }
            for item in m.items { m.removeItem(item); menu.addItem(item) }
        }
    }

    /// Reusable row cell: icon, title (middle truncation), trailing address, optional subtitle.
    final class RowCell: NSTableCellView {
        static let id = NSUserInterfaceItemIdentifier("LazyRowCell")
        private let icon = NSImageView()
        private let title = NSTextField(labelWithString: "")
        private let trailing = NSTextField(labelWithString: "")
        private let subtitle = NSTextField(labelWithString: "")

        init() {
            super.init(frame: .zero)
            identifier = Self.id
            icon.imageScaling = .scaleProportionallyDown
            title.lineBreakMode = .byTruncatingMiddle
            title.font = .systemFont(ofSize: NSFont.systemFontSize)
            trailing.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
            trailing.textColor = .tertiaryLabelColor
            trailing.alignment = .right
            trailing.setContentCompressionResistancePriority(.required, for: .horizontal)
            title.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
            subtitle.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
            subtitle.textColor = .tertiaryLabelColor
            subtitle.lineBreakMode = .byTruncatingTail
            // Hovering truncated text overlays the full text in place (no delayed tooltip).
            title.allowsExpansionToolTips = true
            subtitle.allowsExpansionToolTips = true
            for v in [icon, title, trailing, subtitle] { v.translatesAutoresizingMaskIntoConstraints = false; addSubview(v) }
            textField = title
            imageView = icon
            NSLayoutConstraint.activate([
                icon.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
                icon.widthAnchor.constraint(equalToConstant: 16),
                icon.heightAnchor.constraint(equalToConstant: 16),
                icon.centerYAnchor.constraint(equalTo: title.centerYAnchor),
                title.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: 6),
                title.topAnchor.constraint(equalTo: topAnchor, constant: 3),
                trailing.leadingAnchor.constraint(greaterThanOrEqualTo: title.trailingAnchor, constant: 6),
                trailing.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -6),
                trailing.firstBaselineAnchor.constraint(equalTo: title.firstBaselineAnchor),
                subtitle.leadingAnchor.constraint(equalTo: title.leadingAnchor),
                subtitle.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -6),
                subtitle.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 1),
            ])
        }

        required init?(coder: NSCoder) { fatalError() }

        func show(_ r: LazyRow, placeholder: Bool = false) {
            icon.image = NSImage(systemSymbolName: r.symbol, accessibilityDescription: nil)
            icon.contentTintColor = r.tint == .accent ? .controlAccentColor : .secondaryLabelColor
            if let h = r.highlight, let c = HighlightColors.nsColor(h) {
                icon.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: h)
                icon.contentTintColor = c
            }
            title.stringValue = r.title
            title.textColor = placeholder ? .tertiaryLabelColor : .labelColor
            trailing.stringValue = r.trailing
            subtitle.stringValue = r.subtitle ?? ""
            subtitle.isHidden = r.subtitle == nil
        }
    }
}

/// Table that reports force clicks (and the system look-up gesture) on a row.
final class PeekTableView: NSTableView {
    var onPeek: ((Int) -> Void)?
    private var forceStage = ForceClick.Stage()

    override func pressureChange(with event: NSEvent) {
        if forceStage.isForceClick(event) { report(event) }
        super.pressureChange(with: event)
    }

    override func quickLook(with event: NSEvent) {
        guard !ForceClick.justFired else { return }
        report(event)
    }

    private func report(_ event: NSEvent) {
        let row = row(at: convert(event.locationInWindow, from: nil))
        guard row >= 0, onPeek != nil else { return }
        ForceClick.fire()
        onPeek?(row)
    }
}
