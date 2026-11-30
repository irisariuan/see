import SwiftUI
import AppKit
import SeeCore

/// A node of a navigator tree (Swift types, Objective-C classes). Built off the main actor,
/// immutable afterwards; a reference type so the outline view can hold items without copying
/// subtrees (value-type trees were copied wholesale on every SwiftUI diff).
nonisolated final class OutlineNode: Sendable {
    let id: String
    let row: LazyRow
    let address: Address?
    let children: [OutlineNode]
    /// Shown with a disclosure triangle even when `children` is empty (never, today).
    var isExpandable: Bool { !children.isEmpty }

    init(id: String, title: String, detail: String = "", symbol: String, address: Address? = nil, children: [OutlineNode] = []) {
        self.id = id
        self.row = LazyRow(symbol: symbol, tint: address == nil ? .secondary : .accent, title: title, trailing: detail)
        self.address = address
        self.children = children
    }
}

/// The roots of a tree plus how it should open. A new identity means "reload".
nonisolated final class OutlineTree: Sendable {
    let roots: [OutlineNode]
    /// Expand this many levels after loading (filtering shows matches opened).
    let expandDepth: Int
    init(roots: [OutlineNode], expandDepth: Int = 0) { self.roots = roots; self.expandDepth = expandDepth }
}

/// A lazy AppKit outline over an `OutlineTree`: rows exist only for expanded nodes, cells are
/// reused, a rebuild is one `reloadData` (expansion is kept by node id), and selecting a node
/// with an address navigates there.
struct LazyOutlineView: NSViewRepresentable {
    var tree: OutlineTree
    var onSelect: @MainActor (Address) -> Void
    var menu: @MainActor (Address) -> NSMenu?

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let outline = NSOutlineView()
        outline.headerView = nil
        outline.usesAutomaticRowHeights = false
        outline.rowHeight = 24
        outline.rowSizeStyle = .custom
        outline.style = .sourceList
        outline.allowsMultipleSelection = false
        outline.allowsTypeSelect = false
        outline.indentationPerLevel = 12
        outline.autoresizesOutlineColumn = false
        let column = NSTableColumn(identifier: .init("node"))
        column.resizingMask = .autoresizingMask
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        outline.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        outline.dataSource = context.coordinator
        outline.delegate = context.coordinator
        outline.menu = NSMenu()
        outline.menu?.delegate = context.coordinator
        let scroll = NSScrollView()
        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        context.coordinator.outline = outline
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        let c = context.coordinator
        c.onSelect = onSelect
        c.menuProvider = menu
        if c.tree !== tree { c.load(tree) }
    }

    @MainActor final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate, NSMenuDelegate {
        weak var outline: NSOutlineView?
        var tree: OutlineTree?
        var onSelect: (@MainActor (Address) -> Void)?
        var menuProvider: (@MainActor (Address) -> NSMenu?)?
        /// Expanded node ids, kept across reloads.
        var expanded: Set<String> = []
        private var restoring = false

        func load(_ tree: OutlineTree) {
            self.tree = tree
            guard let outline else { return }
            restoring = true
            defer { restoring = false }
            outline.reloadData()
            func open(_ nodes: [OutlineNode], depth: Int) {
                for n in nodes where n.isExpandable && (depth < tree.expandDepth || expanded.contains(n.id)) {
                    outline.expandItem(n)
                    open(n.children, depth: depth + 1)
                }
            }
            open(tree.roots, depth: 0)
        }

        func outlineView(_ outlineView: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int {
            (item as? OutlineNode)?.children.count ?? tree?.roots.count ?? 0
        }

        func outlineView(_ outlineView: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
            (item as? OutlineNode)?.children[index] ?? tree!.roots[index]
        }

        func outlineView(_ outlineView: NSOutlineView, isItemExpandable item: Any) -> Bool {
            (item as? OutlineNode)?.isExpandable ?? false
        }

        func outlineView(_ outlineView: NSOutlineView, viewFor tableColumn: NSTableColumn?, item: Any) -> NSView? {
            guard let node = item as? OutlineNode else { return nil }
            let cell = (outlineView.makeView(withIdentifier: LazyListView.RowCell.id, owner: nil) as? LazyListView.RowCell) ?? LazyListView.RowCell()
            cell.show(node.row)
            cell.toolTip = node.address.map { "\(node.row.title) · \($0.hex)" } ?? node.row.title
            return cell
        }

        func outlineViewItemDidExpand(_ notification: Notification) {
            guard !restoring, let n = notification.userInfo?["NSObject"] as? OutlineNode else { return }
            expanded.insert(n.id)
        }

        func outlineViewItemDidCollapse(_ notification: Notification) {
            guard !restoring, let n = notification.userInfo?["NSObject"] as? OutlineNode else { return }
            expanded.remove(n.id)
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard let outline, let node = outline.item(atRow: outline.selectedRow) as? OutlineNode, let a = node.address else { return }
            let onSelect = self.onSelect
            // Defer: navigating synchronously inside the selection callback is reentrant.
            DispatchQueue.main.async { onSelect?(a) }
        }

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let outline, outline.clickedRow >= 0, let node = outline.item(atRow: outline.clickedRow) as? OutlineNode,
                  let a = node.address, let m = menuProvider?(a) else { return }
            for item in m.items { m.removeItem(item); menu.addItem(item) }
        }
    }
}
