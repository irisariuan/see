public import SeeCore
import Foundation
import Synchronization

// MARK: Model

/// One operand of one instruction (0-based, in the order the disassembler prints them).
public struct OperandRef: Sendable, Hashable, Codable, Comparable {
    public var address: Address
    public var operand: Int

    public init(address: Address, operand: Int) {
        self.address = address
        self.operand = operand
    }

    public static func < (a: OperandRef, b: OperandRef) -> Bool { (a.address, a.operand) < (b.address, b.operand) }
}

/// A named constant applied to an operand (IDA's equate / enum member, Ghidra's equate).
public struct Equate: Sendable, Hashable, Codable {
    public var name: String
    /// The constant as a 64-bit pattern (negative values sign-extended).
    public var value: UInt64
    /// Where the name came from: `enum <type>`, `#define (<library>)`, or nil for a user name.
    public var source: String?

    public init(name: String, value: UInt64, source: String? = nil) {
        self.name = name
        self.value = value
        self.source = source
    }
}

/// A struct-offset operand (IDA's T): the operand's constant is an offset into `type`.
/// `delta` is how far into the record the base register points (non-zero for a pointer to a
/// member, e.g. a list link inside a containing record); the accessed offset is `delta + value`.
public struct StructOffset: Sendable, Hashable, Codable {
    public var type: String
    /// The operand constant this replaces (sign-extended).
    public var value: Int64
    public var delta: Int64
    /// Rendered member path, e.g. `stat.st_mtimespec.tv_sec`, `-node.link` or `pair+0x4`.
    public var path: String

    public init(type: String, value: Int64, delta: Int64 = 0, path: String) {
        self.type = type
        self.value = value
        self.delta = delta
        self.path = path
    }
}

/// How the listing prints an operand's constant (the pseudocode has `ConstantRepresentation`).
public enum OperandFormat: String, Sendable, Codable, CaseIterable, Hashable {
    case hex, decimal, signed, octal, binary
    /// Character literal: `'A'`, multi-byte `'ABCD'` (little-endian bytes).
    case char
    /// Offset: the name of the address the constant points to.
    case offset
    /// Two's-complement negation: `0xfffffff0` prints as `-0x10`.
    case negate
    /// Bitwise complement: `0xfffffff0` prints as `~0xf`.
    case invert

    public var title: String {
        switch self {
        case .hex: "Hexadecimal"
        case .decimal: "Decimal"
        case .signed: "Signed Decimal"
        case .octal: "Octal"
        case .binary: "Binary"
        case .char: "Character"
        case .offset: "Offset (Symbol)"
        case .negate: "Negate"
        case .invert: "Bitwise Invert"
        }
    }
}

/// Comment kinds. `regular` and `inline` are the program's built-in comments
/// (`Edit.comment` / `Edit.inlineComment`); the others live in `ListingAnnotations`.
public enum CommentKind: String, Sendable, Codable, CaseIterable, Hashable {
    /// End-of-line comment in the listing, `//` line in pseudocode (Edit.comment).
    case regular
    /// End-of-statement comment in pseudocode (Edit.inlineComment).
    case inline
    /// Shown at the address and at every instruction that references it (IDA's repeatable).
    case repeatable
    /// Line(s) above the instruction; also a `//` line in pseudocode.
    case pre
    /// Line(s) below the instruction.
    case post
    /// A framed block above the line or, at a function entry, above the function header.
    case plate

    public var title: String {
        switch self {
        case .regular: "Comment"
        case .inline: "Inline Comment"
        case .repeatable: "Repeatable Comment"
        case .pre: "Pre Comment"
        case .post: "Post Comment"
        case .plate: "Plate Comment"
        }
    }
}

/// Highlight colours for listing lines and functions. The names match the graph's block colour
/// tags (`SeeTools.BlockColor`), so one palette serves listing, graph and navigator.
public enum HighlightPalette {
    public static let names = ["red", "orange", "yellow", "green", "blue", "purple", "gray"]
    public static func isValid(_ name: String) -> Bool { names.contains(name) }
}

/// One change to the listing annotations. Each carries the new value (nil removes).
public enum ListingAnnotationOp: Sendable, Hashable, Codable {
    case equate(OperandRef, Equate?)
    case structOffset(OperandRef, StructOffset?)
    case format(OperandRef, OperandFormat?)
    case color(Address, String?)
    case functionColor(Address, String?)
    case comment(Address, CommentKind, String?)

    var address: Address {
        switch self {
        case .equate(let r, _), .structOffset(let r, _), .format(let r, _): r.address
        case .color(let a, _), .functionColor(let a, _), .comment(let a, _, _): a
        }
    }
}

/// Everything in the store (also the persisted form).
public struct ListingAnnotationSnapshot: Sendable, Hashable, Codable {
    public var equates: [OperandRef: Equate] = [:]
    public var structOffsets: [OperandRef: StructOffset] = [:]
    public var formats: [OperandRef: OperandFormat] = [:]
    public var colors: [Address: String] = [:]
    public var functionColors: [Address: String] = [:]
    /// Repeatable, pre, post and plate comments (regular/inline stay in `Program`).
    public var comments: [Address: [String: String]] = [:]

    public init() {}

    public var isEmpty: Bool {
        equates.isEmpty && structOffsets.isEmpty && formats.isEmpty && colors.isEmpty && functionColors.isEmpty && comments.isEmpty
    }
}

/// What one operand carries, in display priority (equate, struct offset, format).
public struct OperandAnnotation: Sendable, Hashable {
    public var equate: Equate?
    public var structOffset: StructOffset?
    public var format: OperandFormat?
    public init(equate: Equate? = nil, structOffset: StructOffset? = nil, format: OperandFormat? = nil) {
        self.equate = equate
        self.structOffset = structOffset
        self.format = format
    }
    public var isEmpty: Bool { equate == nil && structOffset == nil && format == nil }
}

// MARK: Store

/// Operand and listing annotations of one program: equates, struct offsets, operand formats,
/// line and function colours, and the repeatable / pre / post / plate comments. Edits go
/// through the program's undo stack as `Edit.external(domain: "listing-annotations", …)`, are
/// persisted by `ProjectStore`, and reach the decompiler (equates are pushed into Ghidra
/// engines; every backend's output is overlaid with equate names and struct offsets).
public final class ListingAnnotations: @unchecked Sendable {
    public static let editDomain = "listing-annotations"

    struct State {
        var data = ListingAnnotationSnapshot()
        var revision = 0
        /// Bumped when pre/post/plate comments change (the listing's row layout).
        var layoutRevision = 0
    }
    private let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (String?) -> Void)?>(nil)
    weak var program: Program?

    init(program: Program?) { self.program = program }

    /// A store without a program (tests): edits apply directly, without undo.
    public static func detached() -> ListingAnnotations { ListingAnnotations(program: nil) }

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: ListingAnnotations
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: ListingAnnotations.editDomain) { program, payload in
            ListingAnnotations.forProgram(program).applyPayload(payload)
        }
    }()

    /// The store of `program`, created on first use (also installs the undo handler).
    public static func forProgram(_ program: Program) -> ListingAnnotations {
        _ = handlerInstalled
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.store }
            r = r.filter { $0.value.program != nil }
            let s = ListingAnnotations(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return s
        }
    }

    /// The store if one exists (readers that must not create one, e.g. the decompiler).
    public static func existing(for program: Program) -> ListingAnnotations? {
        registry.withLock { r in
            guard let e = r[ObjectIdentifier(program)], e.program === program else { return nil }
            return e.store
        }
    }

    // MARK: Reading

    public var snapshot: ListingAnnotationSnapshot { state.withLock { $0.data } }
    public var revision: Int { state.withLock { $0.revision } }
    public var layoutRevision: Int { state.withLock { $0.layoutRevision } }

    public func equate(_ ref: OperandRef) -> Equate? { state.withLock { $0.data.equates[ref] } }
    public func structOffset(_ ref: OperandRef) -> StructOffset? { state.withLock { $0.data.structOffsets[ref] } }
    public func format(_ ref: OperandRef) -> OperandFormat? { state.withLock { $0.data.formats[ref] } }

    /// The annotations of every operand of the instruction at `address`, by operand index.
    public func operands(at address: Address) -> [Int: OperandAnnotation] {
        state.withLock { s in
            var out: [Int: OperandAnnotation] = [:]
            for (r, e) in s.data.equates where r.address == address { out[r.operand, default: .init()].equate = e }
            for (r, o) in s.data.structOffsets where r.address == address { out[r.operand, default: .init()].structOffset = o }
            for (r, f) in s.data.formats where r.address == address { out[r.operand, default: .init()].format = f }
            return out
        }
    }

    /// Equates sorted by address and operand; with `range`, only those inside it.
    public func equates(in range: Range<Address>? = nil) -> [(OperandRef, Equate)] {
        state.withLock { s in s.data.equates.filter { range?.contains($0.key.address) ?? true } }.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    }

    public func structOffsets(in range: Range<Address>? = nil) -> [(OperandRef, StructOffset)] {
        state.withLock { s in s.data.structOffsets.filter { range?.contains($0.key.address) ?? true } }.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }
    }

    public func color(at address: Address) -> String? { state.withLock { $0.data.colors[address] } }
    public func colors() -> [Address: String] { state.withLock { $0.data.colors } }
    public func functionColor(_ function: Address) -> String? { state.withLock { $0.data.functionColors[function] } }
    public func functionColors() -> [Address: String] { state.withLock { $0.data.functionColors } }

    /// A repeatable, pre, post or plate comment (regular and inline comments are on `Program`).
    public func comment(at address: Address, kind: CommentKind) -> String? {
        state.withLock { $0.data.comments[address]?[kind.rawValue] }
    }

    /// True when any repeatable, pre, post or plate comment exists.
    public var hasComments: Bool { state.withLock { !$0.data.comments.isEmpty } }

    /// Every stored comment of `kind`, by address.
    public func comments(kind: CommentKind) -> [Address: String] {
        state.withLock { s in s.data.comments.compactMapValues { $0[kind.rawValue] } }
    }

    // MARK: Editing

    /// Apply operations as one undoable edit (anchored at the first operation's address, so
    /// the decompiler cache drops that function).
    public func perform(_ ops: [ListingAnnotationOp], anchor: Address? = nil) {
        guard let first = ops.first else { return }
        let payload = (try? JSONEncoder().encode(ops)) ?? Data()
        if let program {
            program.apply(.external(domain: Self.editDomain, address: anchor ?? first.address, payload: payload))
        } else {
            _ = applyPayload(payload)
        }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([ListingAnnotationOp].self, from: payload) else { return payload }
        return (try? JSONEncoder().encode(applyRaw(ops))) ?? payload
    }

    @discardableResult
    func applyRaw(_ ops: [ListingAnnotationOp]) -> [ListingAnnotationOp] {
        let inverse = state.withLock { s -> [ListingAnnotationOp] in
            var inv: [ListingAnnotationOp] = []
            var layout = false
            for op in ops {
                switch op {
                case .equate(let r, let v):
                    inv.append(.equate(r, s.data.equates[r]))
                    s.data.equates[r] = v
                case .structOffset(let r, let v):
                    inv.append(.structOffset(r, s.data.structOffsets[r]))
                    s.data.structOffsets[r] = v
                case .format(let r, let v):
                    inv.append(.format(r, s.data.formats[r]))
                    s.data.formats[r] = v
                case .color(let a, let v):
                    inv.append(.color(a, s.data.colors[a]))
                    s.data.colors[a] = v
                case .functionColor(let a, let v):
                    inv.append(.functionColor(a, s.data.functionColors[a]))
                    s.data.functionColors[a] = v
                case .comment(let a, let kind, let v):
                    inv.append(.comment(a, kind, s.data.comments[a]?[kind.rawValue]))
                    let text = v.flatMap { $0.isEmpty ? nil : $0 }
                    s.data.comments[a, default: [:]][kind.rawValue] = text
                    if s.data.comments[a]?.isEmpty == true { s.data.comments.removeValue(forKey: a) }
                    if kind != .repeatable { layout = true }
                }
            }
            s.revision += 1
            if layout { s.layoutRevision += 1 }
            return inv.reversed()
        }
        persist()
        return inverse
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (String?) -> Void)?) { persistence.withLock { $0 = body } }

    private func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(json())
    }

    /// The annotations as JSON (nil when there are none).
    public func json() -> String? {
        let d = snapshot
        guard !d.isEmpty else { return nil }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return (try? enc.encode(d)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Replace the contents (loading a project: no undo, not persisted back).
    public func restore(json: String?) {
        let d = json.flatMap { try? JSONDecoder().decode(ListingAnnotationSnapshot.self, from: Data($0.utf8)) } ?? .init()
        state.withLock { s in
            s.data = d
            s.revision += 1
            s.layoutRevision += 1
        }
    }
}

// MARK: Comments shared by listing and decompiler

extension Program {
    /// Text the decompilers show as `//` lines above an address: the plate, pre and regular
    /// comments, in that order.
    public func decompilerComment(at address: Address) -> String? {
        let store = ListingAnnotations.existing(for: self)
        let parts = [store?.comment(at: address, kind: .plate), store?.comment(at: address, kind: .pre), comment(at: address)].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: "\n")
    }

    /// Addresses with a decompiler comment (see `decompilerComment(at:)`).
    public func decompilerCommentAddresses() -> Set<Address> {
        var out = Set(comments().keys)
        if let store = ListingAnnotations.existing(for: self) {
            out.formUnion(store.comments(kind: .plate).keys)
            out.formUnion(store.comments(kind: .pre).keys)
        }
        return out
    }

    /// Repeatable comments to show at `address`: its own, then those of the addresses it
    /// references (IDA shows a target's repeatable comment at every reference).
    public func repeatableComments(at address: Address) -> [String] {
        guard let store = ListingAnnotations.existing(for: self), store.hasComments else { return [] }
        var out: [String] = []
        if let own = store.comment(at: address, kind: .repeatable) { out.append(own) }
        for r in xrefs(from: address) where r.to != address {
            if let c = store.comment(at: r.to, kind: .repeatable), !out.contains(c) { out.append(c) }
        }
        return out
    }
}
