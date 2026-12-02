public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
public import Foundation
public import SeeSleigh
import CSeeGhidra
import Synchronization

// Stack frames: the automatic frame (SeeAnalysis.StackFrameAnalysis) merged with user edits,
// decompiler names and types. See docs/stack-frames.md.

// MARK: Model

/// A user change to one frame member, keyed by its entry-relative offset.
public struct StackMemberOverride: Sendable, Hashable, Codable {
    public var name: String?
    public var type: TypeRef?
    /// Size when no type is given (an untyped member of this many bytes).
    public var size: Int?
    /// Mark the member as an incoming argument (or not); nil keeps the analysis' role.
    public var isArgument: Bool?
    /// Hides the automatic member at this offset.
    public var deleted: Bool
    public var comment: String?

    public init(name: String? = nil, type: TypeRef? = nil, size: Int? = nil, isArgument: Bool? = nil, deleted: Bool = false, comment: String? = nil) {
        self.name = name
        self.type = type
        self.size = size
        self.isArgument = isArgument
        self.deleted = deleted
        self.comment = comment
    }

    var isEmpty: Bool { name == nil && type == nil && size == nil && isArgument == nil && !deleted && comment == nil }
    /// Whether the decompiler needs a locked symbol for it.
    var needsSymbol: Bool { !deleted && (name != nil || type != nil || size != nil) }
}

/// One reversible frame change; applying a list returns the inverse list.
public enum StackFrameOp: Sendable, Hashable, Codable {
    case setMember(function: Address, offset: Int64, StackMemberOverride?)

    var function: Address { switch self { case .setMember(let f, _, _): f } }
}

/// Everything persisted (meta key `stack_frames`).
public struct StackFrameSnapshot: Sendable, Hashable, Codable {
    public var members: [Address: [Int64: StackMemberOverride]] = [:]
    public init() {}
    public var isEmpty: Bool { members.isEmpty }
}

/// A member of the merged frame.
public struct StackFrameMember: Sendable, Hashable {
    public var offset: Int64
    public var size: Int
    /// The name shown everywhere (user, pseudocode rename, or default).
    public var name: String
    /// `var_18`, `arg_8`, `saved_x19`, `return_address`.
    public var defaultName: String
    /// The name the native decompiler (and usually Ghidra) gives the slot (`local_18`, `stack0x8`).
    public var decompilerName: String
    public var type: TypeRef?
    public var typeName: String
    public var role: StackSlotRole
    public var register: String?
    public var comment: String?
    /// Has a user override.
    public var isUser: Bool
    /// Found by analysis (accesses or saved registers), as opposed to user-only or decompiler-only.
    public var isAuto: Bool
    /// Ghidra placed a variable here (when decompiler storage was merged in).
    public var fromDecompiler: Bool
    public var accesses: [StackAccess]

    public var end: Int64 { offset + Int64(max(1, size)) }
}

/// A frame as the editor, listing and tools see it.
public struct StackFrameInfo: Sendable, Hashable {
    public var function: Address
    public var frameSize: Int64
    public var argumentBase: Int64
    public var returnAddressOffset: Int64?
    public var frameRegister: String?
    public var frameRegisterOffset: Int64?
    public var pointerSize: Int
    public var incomplete: Bool
    /// By offset, non-overlapping.
    public var members: [StackFrameMember]
    /// Accesses that fall in no member (deleted members, gaps).
    public var unassigned: [StackAccess]

    public func member(containing offset: Int64) -> StackFrameMember? {
        members.first { $0.offset <= offset && offset < $0.end }
    }

    public func member(named name: String) -> StackFrameMember? {
        members.first { $0.name == name || $0.defaultName == name || $0.decompilerName == name }
    }

    /// Unused byte ranges between members, from the lowest member (or frame bottom) to the
    /// highest member (or the argument base).
    public var gaps: [Range<Int64>] {
        var out: [Range<Int64>] = []
        var cursor = min(-frameSize, members.first?.offset ?? 0)
        let top = max(members.last?.end ?? 0, 0)
        for m in members {
            if m.offset > cursor { out.append(cursor..<m.offset) }
            cursor = max(cursor, m.end)
        }
        if cursor < top { out.append(cursor..<top) }
        return out
    }
}

/// A stack variable Ghidra found after decompiling (see_arch_stack_variables).
public struct DecompilerStackVariable: Sendable, Hashable, Codable {
    public var name: String
    public var offset: Int64
    public var size: Int
    public var type: String
    public var category: Int
    public var locked: Bool
}

// MARK: Store

/// The user side of stack frames for one program: member overrides by function and offset.
///
/// Edits go through the program's undo stack (`Edit.external(domain: "stack-frame", …)`),
/// batched with the matching local renames and type clears so the native decompiler's
/// overlay and pseudocode stay in step. Named or typed members are pushed into Ghidra engines
/// as locked stack symbols (by `DecompilerOverrides.syncOverrides`); functions with typed members
/// decompile with Ghidra.
public final class StackFrames: @unchecked Sendable {
    public static let editDomain = "stack-frame"

    weak var program: Program?
    struct State {
        var data = StackFrameSnapshot()
        var revision = 0
        var decompilerVariables: [Address: [DecompilerStackVariable]] = [:]
    }
    let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (String?) -> Void)?>(nil)

    init(program: Program) { self.program = program }

    /// Pseudocode renames of a function with frame edits change the pushed symbol names: bump
    /// the revision so engines re-sync, and drop that function's cached decompilation.
    private func observe(_ program: Program) {
        _ = program.observe { [weak self] change in
            guard let self, case .annotations(_, let addrs) = change else { return }
            let hit = self.state.withLock { s in addrs.filter { s.data.members[$0] != nil } }
            guard !hit.isEmpty, let program = self.program else { return }
            self.state.withLock { $0.revision += 1 }
            DecompilerTypeHooks.typesChanged(program, addresses: hit)
        }
    }

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: StackFrames
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: StackFrames.editDomain) { program, payload in
            StackFrames.forProgram(program).applyPayload(payload)
        }
    }()

    public static func forProgram(_ program: Program) -> StackFrames {
        _ = handlerInstalled
        let (store, created) = registry.withLock { r -> (StackFrames, Bool) in
            if let e = r[ObjectIdentifier(program)], e.program === program { return (e.store, false) }
            r = r.filter { $0.value.program != nil }
            let s = StackFrames(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return (s, true)
        }
        if created { store.observe(program) }
        return store
    }

    public var snapshot: StackFrameSnapshot { state.withLock { $0.data } }
    public var revision: Int { state.withLock { $0.revision } }
    public func overrides(function: Address) -> [Int64: StackMemberOverride] { state.withLock { $0.data.members[function] ?? [:] } }

    /// Functions with typed or sized members (Ghidra honours them; native cannot type locals).
    public func requiresGhidra(_ function: Address) -> Bool {
        state.withLock { s in (s.data.members[function] ?? [:]).values.contains { !$0.deleted && ($0.type != nil || $0.size != nil) } }
    }

    // MARK: Names

    public static func defaultName(offset: Int64, role: StackSlotRole, argumentBase: Int64, register: String?) -> String {
        switch role {
        case .returnAddress: return "return_address"
        case .savedRegister: return "saved_" + (register ?? hex(offset))
        case .argument: return "arg_" + String(UInt64(max(0, offset - argumentBase)), radix: 16)
        case .local: return offset < 0 ? "var_" + String(UInt64(-offset), radix: 16) : "arg_" + String(UInt64(max(0, offset - argumentBase)), radix: 16)
        }
    }

    /// The native decompiler's name for a slot (Ghidra uses the same for most locals).
    public static func decompilerName(offset: Int64) -> String {
        offset < 0 ? "local_" + String(UInt64(-offset), radix: 16) : "stack0x" + String(UInt64(offset), radix: 16)
    }

    static func hex(_ o: Int64) -> String { o < 0 ? "-0x" + String(UInt64(-o), radix: 16) : "0x" + String(UInt64(o), radix: 16) }

    /// The stack offset a decompiler-generated name refers to (`local_18`, `uStack_18`,
    /// `auStack_28`, `stack0x8`, `in_stack_00000008`, `var_18`, `arg_8` needs the base: nil).
    public static func offset(ofDecompilerName name: String) -> Int64? {
        func hexTail(after prefixEnd: String.Index) -> Int64? {
            let t = name[prefixEnd...]
            guard !t.isEmpty, t.count <= 16, let v = UInt64(t, radix: 16), v <= UInt64(Int64.max) else { return nil }
            return Int64(v)
        }
        if name.hasPrefix("local_"), let v = hexTail(after: name.index(name.startIndex, offsetBy: 6)) { return -v }
        if name.hasPrefix("var_"), let v = hexTail(after: name.index(name.startIndex, offsetBy: 4)) { return -v }
        if name.hasPrefix("stack0x"), let v = hexTail(after: name.index(name.startIndex, offsetBy: 7)) { return v }
        if name.hasPrefix("in_stack_"), let v = hexTail(after: name.index(name.startIndex, offsetBy: 9)) { return v }
        if let r = name.range(of: "Stack_"), name[..<r.lowerBound].allSatisfy({ $0.isLowercase }), let v = hexTail(after: r.upperBound) { return -v }
        return nil
    }

    static func isIdentifier(_ s: String) -> Bool {
        guard let f = s.unicodeScalars.first, f == "_" || CharacterSet.letters.contains(f) else { return false }
        return s.unicodeScalars.allSatisfy { $0 == "_" || CharacterSet.alphanumerics.contains($0) } && s.unicodeScalars.allSatisfy(\.isASCII)
    }

    // MARK: Merged frame

    /// The frame of the function at `function` (automatic analysis + overrides + pseudocode
    /// names and types + decompiler storage when it was fetched). Nil when there is no function.
    public func frame(function: Address) -> StackFrameInfo? {
        guard let program, let f = program.function(at: function) else { return nil }
        let auto = StackFrameCache.forProgram(program).frame(of: f) ?? AutoStackFrame(function: function, pointerSize: program.image.architecture.pointerSize)
        let (overrides, decomp) = state.withLock { ($0.data.members[function] ?? [:], $0.decompilerVariables[function] ?? []) }
        let archive = TypeArchive.forProgram(program)
        let localNames = program.localNames(function: function)
        let localTypes = archive.localTypes(function: function)
        let base = auto.argumentBase

        struct Draft {
            var offset: Int64
            var size: Int
            var role: StackSlotRole
            var register: String?
            var isAuto: Bool
            var fromDecompiler: Bool
            var ghidraName: String?
            var ghidraType: String?
        }
        var drafts: [Int64: Draft] = [:]
        for s in auto.slots {
            drafts[s.offset] = Draft(offset: s.offset, size: s.size, role: s.role, register: s.register, isAuto: true, fromDecompiler: false)
        }
        // Decompiler storage: variables the analysis did not see (e.g. accessed through
        // pointers it lost track of), and Ghidra's names for slots it did see.
        for v in decomp where v.size > 0 {
            if var d = drafts[v.offset] {
                d.fromDecompiler = true
                d.ghidraName = v.name
                d.ghidraType = v.type
                if d.size < v.size, !drafts.values.contains(where: { $0.offset > v.offset && $0.offset < v.offset + Int64(v.size) }) { d.size = v.size }
                drafts[v.offset] = d
            } else if !drafts.values.contains(where: { $0.offset <= v.offset && v.offset < $0.offset + Int64(max(1, $0.size)) }) {
                drafts[v.offset] = Draft(offset: v.offset, size: v.size, role: v.offset >= base ? .argument : .local, isAuto: false,
                                         fromDecompiler: true, ghidraName: v.name, ghidraType: v.type)
            }
        }
        // User members: explicit sizes absorb the automatic slots they cover.
        for (o, ov) in overrides {
            if ov.deleted { drafts.removeValue(forKey: o); continue }
            let size = ov.type.flatMap { archive.sizeIfKnown($0) } ?? ov.size
            var d = drafts[o] ?? Draft(offset: o, size: size ?? program.image.architecture.pointerSize, role: o >= base ? .argument : .local,
                                       isAuto: false, fromDecompiler: false)
            if let size {
                d.size = size
                for k in drafts.keys where k != o && k > o && k < o + Int64(size) && overrides[k] == nil { drafts.removeValue(forKey: k) }
            }
            if let a = ov.isArgument { d.role = a ? .argument : (d.role == .argument ? .local : d.role) }
            drafts[o] = d
        }
        var sorted = drafts.values.sorted { $0.offset < $1.offset }
        // Keep members non-overlapping: a user member wins over an automatic one it overlaps.
        var kept: [Draft] = []
        for d in sorted {
            if let last = kept.last, last.offset + Int64(max(1, last.size)) > d.offset {
                if overrides[d.offset] != nil, overrides[last.offset] == nil {
                    kept[kept.count - 1].size = Int(d.offset - last.offset)
                } else if d.offset + Int64(d.size) <= last.offset + Int64(last.size) {
                    continue
                } else {
                    kept[kept.count - 1].size = Int(d.offset - last.offset)
                }
                if kept[kept.count - 1].size <= 0 { kept.removeLast() }
            }
            kept.append(d)
        }
        sorted = kept

        var members: [StackFrameMember] = []
        var unassigned: [StackAccess] = []
        for d in sorted {
            let ov = overrides[d.offset]
            let def = Self.defaultName(offset: d.offset, role: d.role, argumentBase: base, register: d.register)
            let dname = Self.decompilerName(offset: d.offset)
            // Pseudocode names for this slot, newest wins over the stored name when they differ.
            var candidates = [dname]
            if let g = d.ghidraName, g != dname { candidates.append(g) }
            candidates += localNames.keys.filter { Self.offset(ofDecompilerName: $0) == d.offset && !candidates.contains($0) }.sorted()
            var name = ov?.name ?? d.ghidraName.flatMap { Self.offset(ofDecompilerName: $0) == nil ? $0 : nil } ?? def
            if let stored = ov?.name, let r = localNames[stored], r != stored { name = r }
            else if let r = candidates.lazy.compactMap({ localNames[$0] }).first(where: { $0 != ov?.name }) { name = r }
            var type = ov?.type
            for key in [name, ov?.name].compactMap({ $0 }) + candidates {
                if let t = localTypes[key] { type = t; break }
            }
            let typeName: String
            if let type { typeName = CRender.declaration(type, name: "", resolver: archive).trimmingCharacters(in: .whitespaces) }
            else if let g = d.ghidraType, !g.isEmpty { typeName = g }
            else { typeName = Self.untypedName(size: d.size) }
            members.append(StackFrameMember(offset: d.offset, size: max(1, d.size), name: name, defaultName: def, decompilerName: dname,
                                            type: type, typeName: typeName, role: d.role, register: d.register, comment: ov?.comment,
                                            isUser: ov != nil, isAuto: d.isAuto, fromDecompiler: d.fromDecompiler, accesses: []))
        }
        for a in auto.accesses {
            if let i = members.firstIndex(where: { $0.offset <= a.offset && a.offset < $0.end }) { members[i].accesses.append(a) }
            else { unassigned.append(a) }
        }
        return StackFrameInfo(function: function, frameSize: auto.frameSize, argumentBase: base, returnAddressOffset: auto.returnAddressOffset,
                              frameRegister: auto.frameRegister, frameRegisterOffset: auto.frameRegisterOffset, pointerSize: auto.pointerSize,
                              incomplete: auto.incomplete, members: members, unassigned: unassigned)
    }

    static func untypedName(size: Int) -> String {
        switch size {
        case 1: "undefined1"
        case 2: "undefined2"
        case 4: "undefined4"
        case 8: "undefined8"
        default: "undefined[\(size)]"
        }
    }

    // MARK: Edits

    /// Create or change the member at `offset` of `function`. Nil arguments keep the current
    /// value; `clearType` drops a user type. Name, type and role changes are one undo step.
    public func setMember(function: Address, offset: Int64, name: String? = nil, type: TypeRef? = nil, clearType: Bool = false,
                          size: Int? = nil, isArgument: Bool? = nil, comment: String? = nil) throws(SeeError) {
        guard let program else { throw .invalidArgument(field: "binary_id", message: "the program is closed") }
        guard program.function(at: function) != nil else { throw .notFound("no function at \(function.hex)") }
        let archive = TypeArchive.forProgram(program)
        var ov = overrides(function: function)[offset] ?? StackMemberOverride()
        ov.deleted = false
        let frame = self.frame(function: function)
        if let name {
            let n = name.trimmingCharacters(in: .whitespaces)
            if n.isEmpty { ov.name = nil } else {
                guard Self.isIdentifier(n) else { throw .invalidArgument(field: "name", message: "'\(n)' is not a C identifier") }
                if let other = frame?.members.first(where: { $0.offset != offset && ($0.name == n) }) {
                    throw .invalidArgument(field: "name", message: "'\(n)' is already the member at \(Self.hex(other.offset))")
                }
                ov.name = n
            }
        }
        if clearType { ov.type = nil }
        if let type {
            if case .void = type.unqualified { throw .invalidArgument(field: "type", message: "a stack variable cannot be void") }
            try archive.validate(type, field: "type")
            guard let sz = archive.sizeIfKnown(type), sz > 0 else { throw .invalidArgument(field: "type", message: "type has no size") }
            ov.type = type
            ov.size = nil
        }
        if let size {
            guard size > 0, size <= 1 << 20 else { throw .invalidArgument(field: "size", message: "size must be 1…1048576") }
            if let t = ov.type, archive.sizeIfKnown(t) != size {
                ov.type = nil
            }
            ov.size = size
        }
        if let isArgument { ov.isArgument = isArgument }
        if let comment { ov.comment = comment.isEmpty ? nil : comment }
        // Overlap with other user members.
        let newSize = ov.type.flatMap { archive.sizeIfKnown($0) } ?? ov.size
        if let newSize {
            for (o, other) in overrides(function: function) where o != offset && !other.deleted {
                let os = other.type.flatMap { archive.sizeIfKnown($0) } ?? other.size ?? 1
                if o < offset + Int64(newSize) && offset < o + Int64(os) {
                    throw .invalidArgument(field: "size", message: "overlaps the member at \(Self.hex(o)) (\(other.name ?? "unnamed")); delete or shrink it first")
                }
            }
        }
        try commit(function: function, offset: offset, ov.isEmpty ? nil : ov, previous: frame?.member(containing: offset).flatMap { $0.offset == offset ? $0 : nil })
    }

    /// Delete the member at `offset`: user members are removed; automatic ones are hidden
    /// (`reset` instead drops every user change and shows the automatic member again).
    public func deleteMember(function: Address, offset: Int64, reset: Bool = false) throws(SeeError) {
        guard let program, program.function(at: function) != nil else { throw .notFound("no function at \(function.hex)") }
        let frame = self.frame(function: function)
        let existing = frame?.members.first { $0.offset == offset }
        if existing == nil && overrides(function: function)[offset] == nil {
            throw .notFound("no stack variable at \(Self.hex(offset)) in \(program.label(for: function))")
        }
        let ov: StackMemberOverride?
        if reset || !(existing?.isAuto ?? false) { ov = nil } else { ov = StackMemberOverride(deleted: true) }
        try commit(function: function, offset: offset, ov, previous: existing)
    }

    /// One undo step: the frame op, local renames for the decompilers' own names, and
    /// type-archive clears so the frame's type is the one the pseudocode uses.
    private func commit(function: Address, offset: Int64, _ ov: StackMemberOverride?, previous: StackFrameMember?) throws(SeeError) {
        guard let program else { return }
        var edits: [Edit] = []
        let op = StackFrameOp.setMember(function: function, offset: offset, ov)
        guard let payload = try? JSONEncoder().encode([op]) else { throw .engine("cannot encode frame edit") }
        edits.append(.external(domain: Self.editDomain, address: function, payload: payload))
        let localNames = program.localNames(function: function)
        let dname = Self.decompilerName(offset: offset)
        // Pseudocode renames of the slot (by any of its decompiler names, or of the old member
        // name) are folded into the member name: the frame is now the one source.
        for (k, _) in localNames where Self.offset(ofDecompilerName: k) == offset || k == previous?.name {
            edits.append(.renameLocal(function: function, original: k, name: nil))
        }
        // Pseudocode types for the slot's names would win over ours: clear them on a retype/delete.
        let archive = TypeArchive.forProgram(program)
        let types = archive.localTypes(function: function)
        var typeOps: [TypeArchiveOp] = []
        let names = Set([dname, previous?.name, previous?.decompilerName, ov?.name].compactMap { $0 })
        for (k, _) in types where names.contains(k) || Self.offset(ofDecompilerName: k) == offset {
            typeOps.append(.setLocal(function: function, variable: k, nil))
        }
        if !typeOps.isEmpty, let p = try? JSONEncoder().encode(typeOps) {
            edits.append(.external(domain: TypeArchive.editDomain, address: function, payload: p))
        }
        if edits.count == 1 { program.apply(edits[0]) } else { program.applyBatch(edits, anchor: function) }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([StackFrameOp].self, from: payload) else { return payload }
        return (try? JSONEncoder().encode(applyRaw(ops))) ?? payload
    }

    @discardableResult
    func applyRaw(_ ops: [StackFrameOp]) -> [StackFrameOp] {
        var affected = Set<Address>()
        let inverse = state.withLock { s -> [StackFrameOp] in
            var inv: [StackFrameOp] = []
            for op in ops {
                switch op {
                case .setMember(let f, let o, let v):
                    inv.append(.setMember(function: f, offset: o, s.data.members[f]?[o]))
                    s.data.members[f, default: [:]][o] = v
                    if s.data.members[f]?.isEmpty == true { s.data.members.removeValue(forKey: f) }
                }
                affected.insert(op.function)
            }
            s.revision += 1
            return inv.reversed()
        }
        if let program { DecompilerTypeHooks.typesChanged(program, addresses: affected.sorted()) }
        persist()
        return inverse
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (String?) -> Void)?) { persistence.withLock { $0 = body } }

    private func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(json())
    }

    public func json() -> String? {
        let d = snapshot
        guard !d.isEmpty else { return nil }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return (try? enc.encode(d)).map { String(decoding: $0, as: UTF8.self) }
    }

    public func restore(json: String?) {
        let d = json.flatMap { try? JSONDecoder().decode(StackFrameSnapshot.self, from: Data($0.utf8)) } ?? .init()
        state.withLock { s in
            s.data = d
            s.revision += 1
        }
        if let program { DecompilerTypeHooks.typesChanged(program, addresses: nil) }
    }

    // MARK: Decompiler storage

    /// Decompile `function` with Ghidra and remember the stack variables it placed; `frame`
    /// then merges them (names, types, and slots the analysis missed).
    @discardableResult
    public func loadDecompilerVariables(function: Address, using decompiler: Decompiler) throws(SeeError) -> [DecompilerStackVariable] {
        guard let program else { return [] }
        let vars = try DecompilerOverrides.forProgram(program).withEngine(decompiler) { h throws(SeeError) in
            var err: UnsafeMutablePointer<CChar>?
            let p = see_arch_stack_variables(h, function, &err)
            return try DecompilerOverrides.takeJSON(p, err, as: [DecompilerStackVariable].self)
        }
        state.withLock { $0.decompilerVariables[function] = vars }
        return vars
    }

    public func decompilerVariables(function: Address) -> [DecompilerStackVariable]? { state.withLock { $0.decompilerVariables[function] } }

    // MARK: Engine push

    /// Push named/typed members as locked stack symbols (after split/merge symbols, before the
    /// type push, which may retype them by name). Called from `DecompilerOverrides.syncOverrides`.
    func push(handle h: OpaquePointer, builder: inout EngineTypeBuilder, issues: inout [String]) {
        guard let program else { return }
        let data = snapshot
        guard !data.isEmpty else { return }
        let archive = TypeArchive.forProgram(program)
        for (f, members) in data.members.sorted(by: { $0.key < $1.key }) where program.function(at: f) != nil {
            let wanted = members.filter { $0.value.needsSymbol }
            guard !wanted.isEmpty, let frame = frame(function: f) else { continue }
            for (o, ov) in wanted.sorted(by: { $0.key < $1.key }) {
                guard let m = frame.members.first(where: { $0.offset == o }) else { continue }
                let type: TypeRef = m.type ?? ov.type ?? (m.size <= 8 && [1, 2, 4, 8].contains(m.size) ? .undefined(size: m.size) : .array(.undefined(size: 1), count: m.size))
                // The member's current name (a later pseudocode rename included), else the
                // decompiler's own so an only-typed member keeps its familiar name.
                let name = (ov.name != nil || m.name != m.defaultName) ? m.name : Self.decompilerName(offset: o)
                do throws(SeeError) {
                    let dt = try builder.build(type)
                    var err: UnsafeMutablePointer<CChar>?
                    if see_arch_add_stack_symbol(h, f, name, o, dt, &err) != 0 {
                        issues.append("stack variable \(name) in \(f.hex): \(EngineTypeBuilder.takeError(err))")
                    }
                } catch {
                    issues.append("stack variable \(name) in \(f.hex): \(error.message)")
                }
            }
            _ = archive
        }
    }
}

// MARK: Decompiler output

extension StackFrames {
    /// Rename slot variables in any backend's output (`local_18`, `uStack_18`) to the frame
    /// member's name. Ghidra already prints pushed names; this covers the native backend and
    /// slots Ghidra names on its own. Called from `DecompilerOverrides.adjust`.
    func adjust(_ result: inout DecompiledFunction) {
        guard state.withLock({ $0.data.members[result.address]?.isEmpty == false }), let frame = frame(function: result.address) else { return }
        var byOffset: [Int64: String] = [:]
        for m in frame.members where m.name != m.defaultName { byOffset[m.offset] = m.name }
        guard !byOffset.isEmpty else { return }
        for li in result.lines.indices {
            for ti in result.lines[li].tokens.indices {
                let t = result.lines[li].tokens[ti]
                guard t.kind == .variable || t.kind == .parameter else { continue }
                var base = t.text
                var prefix = ""
                if base.hasPrefix("&") { prefix = "&"; base.removeFirst() }
                guard let o = Self.offset(ofDecompilerName: base), !base.hasPrefix("var_"), let n = byOffset[o], n != base else { continue }
                result.lines[li].tokens[ti].originalText = t.originalText ?? t.text
                result.lines[li].tokens[ti].text = prefix + n
            }
        }
    }
}

// MARK: Listing

extension StackFrames {
    /// Operand text with stack displacements replaced by member names (`[sp, #0x28]` →
    /// `[sp, #var_28]`, `[RBP + -0x18]` → `[RBP + count]`). Nil when nothing changes.
    /// Computes (and caches) the containing function's frame: call off the main thread.
    public func displayOperands(_ insn: Instruction) -> String? {
        guard let program, let f = program.function(containing: insn.address) ?? program.function(at: insn.address),
              f.kind == .normal else { return nil }
        guard let auto = StackFrameCache.forProgram(program).frame(of: f) else { return nil }
        let accesses = auto.accesses.filter { $0.instruction == insn.address && $0.displacement != nil && $0.displacement != 0 }
        guard !accesses.isEmpty, let frame = frame(function: f.address) else { return nil }
        var text = insn.operands
        var changed = false
        for a in accesses {
            guard let d = a.displacement, let m = frame.member(containing: a.offset) else { continue }
            let inner = a.offset - m.offset
            let label = inner == 0 ? m.name : "\(m.name)+\(String(UInt64(inner), radix: 16))"
            // `add x0, sp, #0x28` takes the address without brackets.
            // `sub x0, x29, #0x28` subtracts a positive literal.
            let shown = a.kind == .addressOf && insn.mnemonic.lowercased().hasPrefix("sub") ? -d : d
            if let r = Self.replaceDisplacement(in: text, displacement: shown, with: label, anywhere: a.kind == .addressOf) { text = r; changed = true }
        }
        return changed ? text : nil
    }

    /// Replace the literal for `displacement` inside a memory operand (`[...]`).
    static func replaceDisplacement(in text: String, displacement d: Int64, with label: String, anywhere: Bool = false) -> String? {
        let mag = String(UInt64(d < 0 ? -d : d), radix: 16)
        let chars = Array(text)
        var depth = 0
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "[" { depth += 1 } else if c == "]" { depth = max(0, depth - 1) }
            if depth > 0 || anywhere, c == "0", i + 1 < chars.count, chars[i + 1] == "x" || chars[i + 1] == "X" {
                var j = i + 2
                while j < chars.count, chars[j].isHexDigit { j += 1 }
                let lit = String(chars[(i + 2)..<j]).lowercased().drop { $0 == "0" }
                guard String(lit) == mag else { i = j; continue }
                // Sign: "-0x18", "#-0x18" or "- 0x18".
                var start = i
                var negative = false
                if start > 0, chars[start - 1] == "-" { negative = true; start -= 1 }
                else if start > 1, chars[start - 1] == " ", chars[start - 2] == "-" { negative = true }
                guard negative == (d < 0) else { i = j; continue }
                var out = chars
                if start > 1, chars[start - 1] == " ", chars[start - 2] == "-" {
                    // "RBP - 0x18" → "RBP + label"
                    out.replaceSubrange((start - 2)..<j, with: Array("+ " + label))
                } else {
                    out.replaceSubrange(start..<j, with: Array(label))
                }
                return String(out)
            }
            i += 1
        }
        return nil
    }
}

// MARK: Cross references

extension StackFrames {
    /// Stack variables accessed by the instruction at `address`, with the access kind.
    public func accesses(at address: Address) -> [(member: StackFrameMember, access: StackAccess)] {
        guard let program, let f = program.function(containing: address) ?? program.function(at: address),
              let frame = frame(function: f.address) else { return [] }
        var out: [(StackFrameMember, StackAccess)] = []
        for m in frame.members { for a in m.accesses where a.instruction == address { out.append((m, a)) } }
        return out
    }
}
