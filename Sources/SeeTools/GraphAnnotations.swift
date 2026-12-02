public import SeeCore
public import SeeAnalysis
public import Foundation
import Synchronization

// MARK: User graph annotations (CFG groups and block colour tags)

/// Colour tags a user can put on a basic block (IDA's node colours). Named rather than RGB so
/// exports and agents can talk about them.
public enum BlockColor: String, Sendable, Codable, CaseIterable, Hashable {
    case red, orange, yellow, green, blue, purple, gray

    /// sRGB components used by the UI and the image exporters.
    public var rgb: (r: Double, g: Double, b: Double) {
        switch self {
        case .red: (0.94, 0.33, 0.31)
        case .orange: (0.98, 0.60, 0.22)
        case .yellow: (0.98, 0.83, 0.25)
        case .green: (0.35, 0.78, 0.40)
        case .blue: (0.30, 0.55, 0.96)
        case .purple: (0.66, 0.42, 0.90)
        case .gray: (0.60, 0.60, 0.62)
        }
    }
    /// "#rrggbb", for DOT/SVG.
    public var hexString: String {
        let c = rgb
        func h(_ v: Double) -> String { let s = String(Int((v * 255).rounded()), radix: 16); return s.count == 1 ? "0" + s : s }
        return "#" + h(c.r) + h(c.g) + h(c.b)
    }
}

/// A user group of basic blocks in one function's CFG. Collapsed, the blocks draw as one
/// titled node; expanded, they draw normally inside a titled frame.
public struct BlockGroup: Sendable, Codable, Hashable, Identifiable {
    /// The group's lowest block start: stable, unique within the function (a block belongs to
    /// at most one group).
    public var id: Address { blocks.first ?? 0 }
    public var title: String
    /// Member block starts, sorted.
    public var blocks: [Address]
    public var collapsed: Bool

    public init(title: String, blocks: some Sequence<Address>, collapsed: Bool = true) {
        self.title = title
        self.blocks = Array(Set(blocks)).sorted()
        self.collapsed = collapsed
    }
}

/// Everything the user set on one function's graph.
public struct FunctionGraphAnnotations: Sendable, Codable, Hashable {
    public var groups: [BlockGroup] = []
    public var colors: [Address: BlockColor] = [:]

    public init(groups: [BlockGroup] = [], colors: [Address: BlockColor] = [:]) {
        self.groups = groups
        self.colors = colors
    }

    public var isEmpty: Bool { groups.isEmpty && colors.isEmpty }

    /// The group containing a block.
    public func group(containing block: Address) -> BlockGroup? { groups.first { $0.blocks.contains(block) } }

    /// Add a group of `blocks`. Blocks already in another group leave it (a group left with
    /// fewer than one block is removed). Returns false for an empty selection.
    @discardableResult
    public mutating func addGroup(title: String, blocks: some Sequence<Address>, collapsed: Bool = true) -> Bool {
        let members = Set(blocks)
        guard !members.isEmpty else { return false }
        groups = groups.compactMap { g in
            var g = g
            g.blocks.removeAll { members.contains($0) }
            return g.blocks.isEmpty ? nil : g
        }
        let t = title.trimmingCharacters(in: .whitespacesAndNewlines)
        groups.append(BlockGroup(title: t.isEmpty ? "Group" : t, blocks: members, collapsed: collapsed))
        groups.sort { $0.id < $1.id }
        return true
    }

    public mutating func removeGroup(_ id: Address) { groups.removeAll { $0.id == id } }

    public mutating func setCollapsed(_ id: Address, _ collapsed: Bool) {
        if let i = groups.firstIndex(where: { $0.id == id }) { groups[i].collapsed = collapsed }
    }

    public mutating func rename(_ id: Address, to title: String) {
        if let i = groups.firstIndex(where: { $0.id == id }) { groups[i].title = title }
    }

    /// Block → the node it is drawn as: a collapsed group's id, or itself.
    public func representative(of block: Address) -> Address {
        if let g = group(containing: block), g.collapsed { return g.id }
        return block
    }
}

/// The graph annotations of one program, keyed by function. Edits go through the program's
/// undo stack as `Edit.external(domain: "graph", …)` and are persisted by `ProjectStore`.
public final class GraphAnnotationStore: @unchecked Sendable {
    public static let editDomain = "graph"

    private let state = Mutex<[Address: FunctionGraphAnnotations]>([:])
    private let persistence = Mutex<(@Sendable ([Address: FunctionGraphAnnotations]) -> Void)?>(nil)
    weak var program: Program?

    init(program: Program?) { self.program = program }

    /// A store without a program (tests): edits apply directly, without undo.
    public static func detached() -> GraphAnnotationStore { GraphAnnotationStore(program: nil) }

    // MARK: Per-program registry

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: GraphAnnotationStore
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: GraphAnnotationStore.editDomain) { program, payload in
            GraphAnnotationStore.forProgram(program).applyPayload(payload)
        }
    }()

    /// The store of `program`, created on first use. Also installs the undo handler.
    public static func forProgram(_ program: Program) -> GraphAnnotationStore {
        _ = handlerInstalled
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.store }
            r = r.filter { $0.value.program != nil }
            let s = GraphAnnotationStore(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return s
        }
    }

    // MARK: Reading

    public func annotations(function: Address) -> FunctionGraphAnnotations { state.withLock { $0[function] ?? .init() } }
    public func all() -> [Address: FunctionGraphAnnotations] { state.withLock { $0 } }

    // MARK: Editing

    private struct Payload: Codable {
        var function: Address
        var value: FunctionGraphAnnotations?
    }

    /// Replace a function's annotations as one undoable edit.
    public func set(_ value: FunctionGraphAnnotations, function: Address) {
        let v: FunctionGraphAnnotations? = value.isEmpty ? nil : value
        guard v != state.withLock({ $0[function] }) else { return }
        let payload = (try? JSONEncoder().encode(Payload(function: function, value: v))) ?? Data()
        if let program {
            program.apply(.external(domain: Self.editDomain, address: function, payload: payload))
        } else {
            _ = applyPayload(payload)
        }
    }

    /// Change a function's annotations in place, as one undoable edit.
    public func update(function: Address, _ body: (inout FunctionGraphAnnotations) -> Void) {
        var a = annotations(function: function)
        body(&a)
        set(a, function: function)
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let p = try? JSONDecoder().decode(Payload.self, from: payload) else { return payload }
        let (old, all) = state.withLock { s -> (FunctionGraphAnnotations?, [Address: FunctionGraphAnnotations]) in
            let old = s[p.function]
            s[p.function] = p.value
            return (old, s)
        }
        persistence.withLock { $0 }?(all)
        return (try? JSONEncoder().encode(Payload(function: p.function, value: old))) ?? payload
    }

    // MARK: Persistence (ProjectStore)

    /// Called with the whole table after every change.
    public func setPersistence(_ body: (@Sendable ([Address: FunctionGraphAnnotations]) -> Void)?) {
        persistence.withLock { $0 = body }
    }

    /// Replace everything (loading a project). Not undoable, not persisted back.
    public func restore(_ all: [Address: FunctionGraphAnnotations]) {
        state.withLock { $0 = all.filter { !$0.value.isEmpty } }
    }

    /// JSON for the project file (keys are hex addresses so the file stays readable).
    public static func encode(_ all: [Address: FunctionGraphAnnotations]) -> String {
        let keyed = Dictionary(uniqueKeysWithValues: all.map { ($0.key.hex, $0.value) })
        let enc = JSONEncoder()
        enc.outputFormatting = .sortedKeys
        return (try? String(decoding: enc.encode(keyed), as: UTF8.self)) ?? "{}"
    }

    public static func decode(_ json: String) -> [Address: FunctionGraphAnnotations] {
        guard let keyed = try? JSONDecoder().decode([String: FunctionGraphAnnotations].self, from: Data(json.utf8)) else { return [:] }
        var out: [Address: FunctionGraphAnnotations] = [:]
        for (k, v) in keyed { if let a = AddressParser.parse(k) { out[a] = v } }
        return out
    }
}
