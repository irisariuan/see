import SwiftUI
import Observation

/// One leaf in a window's pane tree: a view of the document (listing, pseudocode, graph, hex),
/// or a tool (debugger, type editor, ...) when `tool` is set.
struct PaneLeaf: Identifiable, Hashable, Codable {
    var id = UUID()
    var kind: DetailMode
    /// Shown instead of `kind` when set; `kind` is what the pane returns to if the tool is
    /// swapped for a view.
    var tool: SeeTool?
}

/// Binary split tree. Every split has an axis and the fraction of space given to `first`.
indirect enum PaneNode: Hashable, Codable {
    case leaf(PaneLeaf)
    case split(id: UUID, axis: PaneAxis, fraction: Double, first: PaneNode, second: PaneNode)

    var id: UUID {
        switch self {
        case .leaf(let l): l.id
        case .split(let id, _, _, _, _): id
        }
    }

    var leaves: [PaneLeaf] {
        switch self {
        case .leaf(let l): [l]
        case .split(_, _, _, let a, let b): a.leaves + b.leaves
        }
    }

    /// Number of splits above the leaf (0 for a lone pane), nil if absent.
    func depth(of leaf: UUID, _ d: Int = 0) -> Int? {
        switch self {
        case .leaf(let l): l.id == leaf ? d : nil
        case .split(_, _, _, let a, let b): a.depth(of: leaf, d + 1) ?? b.depth(of: leaf, d + 1)
        }
    }

    func leaf(_ id: UUID) -> PaneLeaf? { leaves.first { $0.id == id } }

    /// Rewrites nodes bottom-up; `transform` returns nil to keep a node unchanged.
    func mapped(_ transform: (PaneNode) -> PaneNode?) -> PaneNode {
        if let t = transform(self) { return t }
        if case .split(let id, let axis, let f, let a, let b) = self {
            return .split(id: id, axis: axis, fraction: f, first: a.mapped(transform), second: b.mapped(transform))
        }
        return self
    }

    /// The tree without `leaf`: its parent split collapses into the sibling.
    func removing(_ leaf: UUID) -> PaneNode? {
        switch self {
        case .leaf(let l): return l.id == leaf ? nil : self
        case .split(let id, let axis, let f, let a, let b):
            let ra = a.removing(leaf), rb = b.removing(leaf)
            switch (ra, rb) {
            case (nil, let x?), (let x?, nil): return x
            case (let x?, let y?): return .split(id: id, axis: axis, fraction: f, first: x, second: y)
            case (nil, nil): return nil
            }
        }
    }
}

enum PaneAxis: String, Hashable, Codable {
    /// Side by side (divider is vertical).
    case horizontal
    /// Stacked (divider is horizontal).
    case vertical
}

/// Where a dragged pane lands on another: the centre swaps the two, an edge splits the
/// destination and puts the dragged pane on that side.
enum PaneDropZone: Hashable {
    case center, top, bottom, leading, trailing

    /// The split a drop here creates (nil for a swap).
    var axis: PaneAxis? {
        switch self {
        case .center: nil
        case .top, .bottom: .vertical
        case .leading, .trailing: .horizontal
        }
    }

    /// The zone under `point` in a pane occupying `frame`: the middle half (each way) swaps,
    /// the rest goes to the nearest edge.
    static func at(_ point: CGPoint, in frame: CGRect) -> PaneDropZone {
        let x = (point.x - frame.minX) / max(frame.width, 1), y = (point.y - frame.minY) / max(frame.height, 1)
        if (0.25...0.75).contains(x) && (0.25...0.75).contains(y) { return .center }
        let edges: [(PaneDropZone, CGFloat)] = [(.leading, x), (.trailing, 1 - x), (.top, y), (.bottom, 1 - y)]
        return edges.min { $0.1 < $1.1 }!.0
    }

    /// The part of a pane (in its own coordinates) the dragged pane would take.
    func highlight(in size: CGSize) -> CGRect {
        switch self {
        case .center: CGRect(origin: .zero, size: size)
        case .top: CGRect(x: 0, y: 0, width: size.width, height: size.height / 2)
        case .bottom: CGRect(x: 0, y: size.height / 2, width: size.width, height: size.height / 2)
        case .leading: CGRect(x: 0, y: 0, width: size.width / 2, height: size.height)
        case .trailing: CGRect(x: size.width / 2, y: 0, width: size.width / 2, height: size.height)
        }
    }
}

/// Pane tree of one window plus the focused pane. The main window and every extracted
/// window own one; all of them show the same document and follow the same cursor.
@Observable
final class PaneLayout: Identifiable {
    static let maxDepth = 8
    let id = UUID()
    var root: PaneNode
    var focused: UUID
    /// Persist under this key (main window only).
    @ObservationIgnored var persistenceKey: String?

    init(root: PaneNode, persistenceKey: String? = nil) {
        self.root = root
        self.focused = root.leaves.first!.id
        self.persistenceKey = persistenceKey
    }

    convenience init(kind: DetailMode) { self.init(root: .leaf(PaneLeaf(kind: kind))) }

    /// Listing beside pseudocode, or the layout saved last time.
    static func main() -> PaneLayout {
        let key = "paneLayout.v1"
        if let data = UserDefaults.standard.data(forKey: key), let root = try? JSONDecoder().decode(PaneNode.self, from: data), !root.leaves.isEmpty {
            return PaneLayout(root: root, persistenceKey: key)
        }
        return PaneLayout(root: .split(id: UUID(), axis: .horizontal, fraction: 0.56,
                                       first: .leaf(PaneLeaf(kind: .listing)), second: .leaf(PaneLeaf(kind: .pseudocode))),
                          persistenceKey: key)
    }

    var leafCount: Int { root.leaves.count }
    var focusedKind: DetailMode {
        get { root.leaf(focused)?.kind ?? .listing }
        set { setKind(focused, newValue) }
    }

    func canSplit(_ leaf: UUID) -> Bool { (root.depth(of: leaf) ?? .max) < Self.maxDepth }

    func setKind(_ leaf: UUID, _ kind: DetailMode) {
        root = root.mapped { n in
            if case .leaf(var l) = n, l.id == leaf { l.kind = kind; l.tool = nil; return .leaf(l) }
            return nil
        }
        save()
    }

    func setTool(_ leaf: UUID, _ tool: SeeTool) {
        root = root.mapped { n in
            if case .leaf(var l) = n, l.id == leaf { l.tool = tool; return .leaf(l) }
            return nil
        }
        save()
    }

    /// The pane showing `tool`, if any.
    func leaf(showing tool: SeeTool) -> UUID? { root.leaves.first { $0.tool == tool }?.id }

    /// Show `tool` in a pane: focus the one already showing it, else add a full-width pane
    /// along the bottom (where the tool panel used to be). When the tree is too deep to grow,
    /// the focused pane switches to the tool instead.
    func showTool(_ tool: SeeTool) {
        if let existing = leaf(showing: tool) { focused = existing; return }
        let new = PaneLeaf(kind: root.leaf(focused)?.kind ?? .listing, tool: tool)
        let deepest = root.leaves.compactMap { root.depth(of: $0.id) }.max() ?? 0
        guard deepest < Self.maxDepth else { setTool(focused, tool); return }
        root = .split(id: UUID(), axis: .vertical, fraction: 0.6, first: root, second: .leaf(new))
        focused = new.id
        save()
    }

    /// Exchange the two panes while keeping each split's position and size.
    func swap(_ source: UUID, with destination: UUID) {
        guard source != destination,
              let first = root.leaf(source), let second = root.leaf(destination) else { return }
        root = root.mapped { node in
            guard case .leaf(let leaf) = node else { return nil }
            if leaf.id == source { return .leaf(second) }
            if leaf.id == destination { return .leaf(first) }
            return nil
        }
        focused = source
        save()
    }

    /// Drop `source` on `destination`: the centre swaps them, an edge moves `source` beside
    /// `destination` on that side, splitting it in half.
    func move(_ source: UUID, onto destination: UUID, at zone: PaneDropZone) {
        guard source != destination, let moving = root.leaf(source), root.leaf(destination) != nil else { return }
        guard let axis = zone.axis else { swap(source, with: destination); return }
        guard let rest = root.removing(source), (rest.depth(of: destination) ?? .max) < Self.maxDepth else { return }
        root = rest.mapped { n in
            guard case .leaf(let l) = n, l.id == destination else { return nil }
            let before = zone == .top || zone == .leading
            return .split(id: UUID(), axis: axis, fraction: 0.5,
                          first: .leaf(before ? moving : l), second: .leaf(before ? l : moving))
        }
        focused = source
        save()
    }

    /// Put `pane` (from another window) beside `destination` on the side `axis`/`before` name.
    /// False when `destination` is gone or too deep to split.
    func insert(_ pane: PaneLeaf, beside destination: UUID, axis: PaneAxis, before: Bool) -> Bool {
        guard root.leaf(destination) != nil, canSplit(destination) else { return false }
        root = root.mapped { n in
            guard case .leaf(let l) = n, l.id == destination else { return nil }
            return .split(id: UUID(), axis: axis, fraction: 0.5,
                          first: .leaf(before ? pane : l), second: .leaf(before ? l : pane))
        }
        focused = pane.id
        save()
        return true
    }

    /// Swap one pane for another in place.
    func replace(_ leaf: UUID, with pane: PaneLeaf) {
        root = root.mapped { n in
            if case .leaf(let l) = n, l.id == leaf { return .leaf(pane) }
            return nil
        }
        if focused == leaf { focused = pane.id }
        save()
    }

    /// Split `leaf`; the new pane goes second (right or below) and takes focus.
    @discardableResult
    func split(_ leaf: UUID, axis: PaneAxis, kind: DetailMode? = nil) -> UUID? {
        guard canSplit(leaf), let current = root.leaf(leaf) else { return nil }
        let new = PaneLeaf(kind: kind ?? Self.complement(of: current.kind, in: root))
        root = root.mapped { n in
            if case .leaf(let l) = n, l.id == leaf {
                return .split(id: UUID(), axis: axis, fraction: 0.5, first: .leaf(l), second: .leaf(new))
            }
            return nil
        }
        focused = new.id
        save()
        return new.id
    }

    /// Close a pane. Returns false when it was the last one (the window should close).
    @discardableResult
    func close(_ leaf: UUID) -> Bool {
        guard let rest = root.removing(leaf) else { return false }
        root = rest
        if root.leaf(focused) == nil { focused = root.leaves.first!.id }
        save()
        return true
    }

    func setFraction(_ split: UUID, _ f: Double) {
        root = root.mapped { n in
            if case .split(let id, let axis, _, let a, let b) = n, id == split {
                return .split(id: id, axis: axis, fraction: f, first: a, second: b)
            }
            return nil
        }
    }

    func save() {
        guard let key = persistenceKey, let data = try? JSONEncoder().encode(root) else { return }
        UserDefaults.standard.set(data, forKey: key)
    }

    /// A sensible kind for a new pane: the first view not already on screen.
    static func complement(of kind: DetailMode, in root: PaneNode) -> DetailMode {
        let shown = Set(root.leaves.map(\.kind))
        let order: [DetailMode] = kind == .listing ? [.pseudocode, .graph, .hex] : [.listing, .pseudocode, .graph, .hex]
        return order.first { !shown.contains($0) } ?? kind
    }
}
