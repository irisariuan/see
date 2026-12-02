public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
public import Foundation
import SeeSleigh
import CSeeGhidra
import Synchronization

// MARK: Model

/// One storage location of a user local symbol.
public struct OverrideSymbolEntry: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable { case storage, dynamic }
    public var kind: Kind
    public var size: Int
    /// Storage: address space name ("register", "stack") and offset.
    public var space: String?
    public var offset: UInt64?
    /// Storage: first use (0 = the whole function). Dynamic: the address the hash belongs to.
    public var pc: Address
    /// Dynamic: the decompiler's hash of the varnode.
    public var hash: UInt64?

    public init(kind: Kind, size: Int, space: String? = nil, offset: UInt64? = nil, pc: Address, hash: UInt64? = nil) {
        self.kind = kind
        self.size = size
        self.space = space
        self.offset = offset
        self.pc = pc
        self.hash = hash
    }
}

/// A user local symbol: a split-out variable or a merge of several variables.
public struct LocalSymbolOverride: Sendable, Hashable, Codable {
    public enum Kind: String, Sendable, Codable { case split, merge }
    public var kind: Kind
    public var name: String
    public var entries: [OverrideSymbolEntry]
    /// Decompiler names the symbol was made from (when it was made).
    public var sources: [String]
    /// Split: the definition addresses that went into the new variable.
    public var definitions: [Address]

    public init(kind: Kind, name: String, entries: [OverrideSymbolEntry], sources: [String], definitions: [Address] = []) {
        self.kind = kind
        self.name = name
        self.entries = entries
        self.sources = sources
        self.definitions = definitions
    }
}

/// Which member of a union one access uses.
public struct UnionFieldOverride: Sendable, Hashable, Codable {
    /// The instruction the user picked.
    public var instruction: Address
    /// Address and hash identifying the p-code access.
    public var use: Address
    public var hash: UInt64
    public var unionType: String
    /// Field index in the union (-1 = the whole union, no field).
    public var field: Int
    public var fieldName: String?

    public init(instruction: Address, use: Address, hash: UInt64, unionType: String, field: Int, fieldName: String?) {
        self.instruction = instruction
        self.use = use
        self.hash = hash
        self.unionType = unionType
        self.field = field
        self.fieldName = fieldName
    }
}

/// A prototype, calling convention or no-return flag for one call instruction.
public struct CallSiteOverride: Sendable, Hashable, Codable {
    /// Locked parameters and return type (nil: the decompiler recovers them).
    public var prototype: FunctionPrototype?
    /// Calling convention (decompiler model name); nil uses the prototype's or the default.
    public var callingConvention: String?
    public var noReturn: Bool

    public init(prototype: FunctionPrototype? = nil, callingConvention: String? = nil, noReturn: Bool = false) {
        self.prototype = prototype
        self.callingConvention = callingConvention
        self.noReturn = noReturn
    }
}

/// Function-level flags (nil fields leave the analysis/signature value alone).
public struct FunctionFlags: Sendable, Hashable, Codable {
    public var callingConvention: String?
    public var noReturn: Bool?
    public var inline: Bool?

    public init(callingConvention: String? = nil, noReturn: Bool? = nil, inline: Bool? = nil) {
        self.callingConvention = callingConvention
        self.noReturn = noReturn
        self.inline = inline
    }

    public var isEmpty: Bool { callingConvention == nil && noReturn == nil && inline == nil }
}

/// One reversible override change; applying a list returns the inverse list (undo).
public enum DecompilerOverrideOp: Sendable, Hashable, Codable {
    case setSymbol(function: Address, name: String, LocalSymbolOverride?)
    case setUnionField(function: Address, hash: UInt64, UnionFieldOverride?)
    case setCall(function: Address, site: Address, CallSiteOverride?)
    case setFlags(function: Address, FunctionFlags?)

    var function: Address {
        switch self {
        case .setSymbol(let f, _, _), .setUnionField(let f, _, _), .setCall(let f, _, _), .setFlags(let f, _): f
        }
    }
}

/// Everything persisted for a program (ProjectStore writes it as one JSON value).
public struct DecompilerOverrideSnapshot: Sendable, Hashable, Codable {
    public var symbols: [Address: [String: LocalSymbolOverride]] = [:]
    public var unions: [Address: [UInt64: UnionFieldOverride]] = [:]
    public var calls: [Address: [Address: CallSiteOverride]] = [:]
    public var flags: [Address: FunctionFlags] = [:]
    public init() {}

    public var isEmpty: Bool { symbols.isEmpty && unions.isEmpty && calls.isEmpty && flags.isEmpty }
    /// Functions whose own decompilation carries an override.
    public var functions: Set<Address> {
        Set(symbols.keys).union(unions.keys).union(calls.keys).union(flags.keys)
    }
}

// MARK: Store

/// Advanced decompiler controls of one program: split and merged variables, union field
/// choices, call-site prototype / calling convention / no-return overrides and function flags.
///
/// Like `TypeArchive`: edits go through the program's undo stack
/// (`Edit.external(domain: "decompiler-overrides", …)`), invalidate only the affected
/// decompilations (the function, and for flags its callers through the dependency index), are
/// persisted by `ProjectStore`, and are pushed into Ghidra engines by `GhidraBackend.sync`.
/// Other backends fall back to Ghidra for functions with overrides.
public final class DecompilerOverrides: @unchecked Sendable, DecompilerOverrideProvider {
    public static let editDomain = "decompiler-overrides"

    weak var program: Program?
    struct State {
        var data = DecompilerOverrideSnapshot()
        var revision = 0
    }
    let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (String?) -> Void)?>(nil)
    /// Per-engine push state.
    struct EngineState: @unchecked Sendable {
        weak var engine: AnyObject?
        var revision: Int
        var typesRevision: Int
        var flagged: Set<Address>
    }
    let engineStates = Mutex<[ObjectIdentifier: EngineState]>([:])
    let syncIssues = Mutex<[String]>([])

    init(program: Program) { self.program = program }

    // MARK: Registry

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let store: DecompilerOverrides
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: DecompilerOverrides.editDomain) { program, payload in
            DecompilerOverrides.forProgram(program).applyPayload(payload)
        }
    }()

    /// The override store of `program` (created on first use and registered with the decompiler).
    public static func forProgram(_ program: Program) -> DecompilerOverrides {
        _ = handlerInstalled
        let (store, created) = registry.withLock { r -> (DecompilerOverrides, Bool) in
            if let e = r[ObjectIdentifier(program)], e.program === program { return (e.store, false) }
            r = r.filter { $0.value.program != nil }
            let s = DecompilerOverrides(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, store: s)
            return (s, true)
        }
        if created {
            DecompilerOverrideHooks.register(store, for: program)
            _ = TypeArchive.forProgram(program)  // types are pushed in the same engine pass
        }
        return store
    }

    // MARK: Queries

    public var snapshot: DecompilerOverrideSnapshot { state.withLock { $0.data } }
    public var overrideRevision: Int { state.withLock { $0.revision } &+ frameRevision << 24 }
    /// Stack frame edits (StackFrames.swift) are pushed with the overrides.
    var frameRevision: Int { program.map { StackFrames.forProgram($0).revision } ?? 0 }
    public func symbols(function: Address) -> [LocalSymbolOverride] {
        state.withLock { ($0.data.symbols[function] ?? [:]).values.sorted { $0.name < $1.name } }
    }
    public func unionFields(function: Address) -> [UnionFieldOverride] {
        state.withLock { ($0.data.unions[function] ?? [:]).values.sorted { ($0.instruction, $0.hash) < ($1.instruction, $1.hash) } }
    }
    public func callOverrides(function: Address) -> [Address: CallSiteOverride] { state.withLock { $0.data.calls[function] ?? [:] } }
    public func callOverride(function: Address, site: Address) -> CallSiteOverride? { state.withLock { $0.data.calls[function]?[site] } }
    public func flags(function: Address) -> FunctionFlags? { state.withLock { $0.data.flags[function] } }
    /// Problems from the latest engine pushes (e.g. a call site that is no longer a call).
    public var lastSyncIssues: [String] { syncIssues.withLock { $0 } }

    public func requiresGhidra(_ function: Address) -> Bool {
        if let program, StackFrames.forProgram(program).requiresGhidra(function) { return true }
        let d = state.withLock { $0.data }
        if d.isEmpty { return false }
        if d.functions.contains(function) { return true }
        guard !d.flags.isEmpty, let f = program?.function(at: function) else { return false }
        return f.callees.contains { d.flags[$0] != nil }
    }

    /// Split and merged variables are size-locked, so Ghidra notes "Unable to use type for
    /// symbol X" when it maps one late and gives it the propagated type. That is the intent:
    /// drop the note for our own symbols.
    public func adjust(_ result: inout DecompiledFunction) {
        if let program { StackFrames.forProgram(program).adjust(&result) }
        let names = Set(symbols(function: result.address).map(\.name))
        guard !names.isEmpty else { return }
        func ours(_ text: String) -> Bool {
            guard let r = text.range(of: "Unable to use type for symbol ") else { return false }
            let rest = text[r.upperBound...].prefix { $0.isLetter || $0.isNumber || $0 == "_" }
            return names.contains(String(rest))
        }
        result.warnings.removeAll(where: ours)
        result.lines.removeAll { line in line.tokens.contains { $0.kind == .comment } && ours(line.text) }
        while let f = result.lines.first, f.tokens.allSatisfy({ $0.text.trimmingCharacters(in: .whitespaces).isEmpty }) { result.lines.removeFirst() }
    }

    // MARK: Edits

    /// Apply operations as one undoable edit.
    public func perform(_ ops: [DecompilerOverrideOp]) {
        guard !ops.isEmpty else { return }
        if let program, let payload = try? JSONEncoder().encode(ops) {
            program.apply(.external(domain: Self.editDomain, address: ops[0].function, payload: payload))
        } else {
            _ = applyRaw(ops)
        }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([DecompilerOverrideOp].self, from: payload) else { return payload }
        return (try? JSONEncoder().encode(applyRaw(ops))) ?? payload
    }

    @discardableResult
    func applyRaw(_ ops: [DecompilerOverrideOp]) -> [DecompilerOverrideOp] {
        var affected = Set<Address>()
        let inverse = state.withLock { s -> [DecompilerOverrideOp] in
            var inv: [DecompilerOverrideOp] = []
            for op in ops {
                switch op {
                case .setSymbol(let f, let name, let v):
                    inv.append(.setSymbol(function: f, name: name, s.data.symbols[f]?[name]))
                    s.data.symbols[f, default: [:]][name] = v
                    if s.data.symbols[f]?.isEmpty == true { s.data.symbols.removeValue(forKey: f) }
                case .setUnionField(let f, let hash, let v):
                    inv.append(.setUnionField(function: f, hash: hash, s.data.unions[f]?[hash]))
                    s.data.unions[f, default: [:]][hash] = v
                    if s.data.unions[f]?.isEmpty == true { s.data.unions.removeValue(forKey: f) }
                case .setCall(let f, let site, let v):
                    inv.append(.setCall(function: f, site: site, s.data.calls[f]?[site]))
                    s.data.calls[f, default: [:]][site] = v
                    if s.data.calls[f]?.isEmpty == true { s.data.calls.removeValue(forKey: f) }
                case .setFlags(let f, let v):
                    inv.append(.setFlags(function: f, s.data.flags[f]))
                    s.data.flags[f] = (v?.isEmpty ?? true) ? nil : v
                }
                affected.insert(op.function)
            }
            s.revision += 1
            return inv.reversed()
        }
        // Flags change how callers decompile too: the facade's dependency index invalidates
        // every cached caller of an affected function.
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

    /// The overrides as JSON (nil when there are none).
    public func json() -> String? {
        let d = snapshot
        guard !d.isEmpty else { return nil }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return (try? enc.encode(d)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Replace the contents (no undo history).
    public func restore(json: String?) {
        let d = json.flatMap { try? JSONDecoder().decode(DecompilerOverrideSnapshot.self, from: Data($0.utf8)) } ?? .init()
        state.withLock { s in
            s.data = d
            s.revision += 1
        }
        if let program { DecompilerTypeHooks.typesChanged(program, addresses: nil) }
    }
}

// MARK: Engine sync

extension DecompilerOverrides {
    /// Push into one engine. Order: reset, local symbols / union fields / call sites, then a
    /// full type push (signatures and variable types may name split or merged variables, and a
    /// type reset would clear calling conventions), then function flags.
    public func syncOverrides(into engineObject: AnyObject) {
        guard let engine = engineObject as? SleighEngine, let h = EngineHandle.of(engine), let program else { return }
        var s = state.withLock { $0 }
        let frames = StackFrames.forProgram(program)
        s.revision = s.revision &+ frames.revision << 24
        let archive = TypeArchive.forProgram(program)
        let typesRevision = archive.revision
        let key = ObjectIdentifier(engine)
        var previous = engineStates.withLock { $0[key] }
        if previous?.engine !== engine { previous = nil }
        if let p = previous, p.revision == s.revision, p.typesRevision == typesRevision { return }
        if previous == nil, s.data.isEmpty, frames.snapshot.isEmpty { return }

        see_arch_reset_overrides(h)
        for f in previous?.flagged ?? [] { engine.setNoReturn(f, program.function(at: f)?.isNoReturn ?? false) }

        let generation = archive.state.withLock { $0.definitionGeneration }
        let cache = archive.engineStates.withLock { st -> [String: OpaquePointer] in
            guard let e = st[key], e.engine === engine, e.generation == generation else { return [:] }
            return e.cache
        }
        var builder = EngineTypeBuilder(handle: h, archive: archive, generation: generation, cache: cache)
        var issues: [String] = []
        func take(_ err: UnsafeMutablePointer<CChar>?) -> String { EngineTypeBuilder.takeError(err) }

        for (f, syms) in s.data.symbols.sorted(by: { $0.key < $1.key }) {
            for sym in syms.values.sorted(by: { $0.name < $1.name }) {
                var err: UnsafeMutablePointer<CChar>?
                let rc = Self.withEntries(sym.entries) { buf in
                    see_arch_add_local_symbol(h, f, sym.name, buf.baseAddress, Int32(buf.count), sym.kind == .split ? 1 : 0, &err)
                }
                if rc != 0 { issues.append("\(sym.kind.rawValue) \(sym.name) in \(f.hex): \(take(err))") }
            }
        }
        frames.push(handle: h, builder: &builder, issues: &issues)
        for (f, unions) in s.data.unions.sorted(by: { $0.key < $1.key }) {
            for u in unions.values {
                var dt = see_type_find(h, u.unionType, 0)
                if dt == nil, archive.definition(named: u.unionType) != nil {
                    do throws(SeeError) { dt = try builder.build(.named(u.unionType)) } catch {
                        issues.append("union field at \(u.instruction.hex): \(error.message)")
                        continue
                    }
                }
                guard let dt else { issues.append("union field at \(u.instruction.hex): unknown union '\(u.unionType)'"); continue }
                var err: UnsafeMutablePointer<CChar>?
                if see_arch_set_union_facet(h, f, dt, Int32(u.field), u.use, u.hash, &err) != 0 {
                    issues.append("union field at \(u.instruction.hex): \(take(err))")
                }
            }
        }
        for (f, calls) in s.data.calls.sorted(by: { $0.key < $1.key }) {
            for (site, c) in calls.sorted(by: { $0.key < $1.key }) {
                do throws(SeeError) { try Self.pushCall(c, function: f, site: site, handle: h, builder: &builder) } catch {
                    issues.append("call at \(site.hex): \(error.message)")
                }
            }
        }

        // Full type push, reusing (and handing back) the engine's type cache.
        archive.engineStates.withLock { st in
            if var e = st[key], e.engine === engine, e.generation == generation {
                e.cache = builder.cache
                e.revision = Int.min
                st[key] = e
            } else {
                st[key] = EngineSyncState(engine: engine, revision: Int.min, generation: generation, names: [:], cache: builder.cache)
            }
        }
        archive.syncTypes(into: engine)

        for (f, fl) in s.data.flags.sorted(by: { $0.key < $1.key }) {
            var err: UnsafeMutablePointer<CChar>?
            let nr: Int32 = fl.noReturn.map { $0 ? 1 : 0 } ?? -1
            let inl: Int32 = fl.inline.map { $0 ? 1 : 0 } ?? -1
            if see_arch_set_function_flags(h, f, fl.callingConvention, nr, inl, &err) != 0 {
                issues.append("flags of \(f.hex): \(take(err))")
            }
        }
        let st = EngineState(engine: engine, revision: s.revision, typesRevision: typesRevision, flagged: Set(s.data.flags.keys))
        engineStates.withLock { $0[key] = st }
        syncIssues.withLock { $0 = issues }
    }

    static func withEntries<R>(_ entries: [OverrideSymbolEntry], _ body: (UnsafeBufferPointer<see_symentry>) -> R) -> R {
        let spaces = entries.map { $0.space.map { strdup($0) } ?? nil }
        defer { spaces.forEach { free($0) } }
        var c: [see_symentry] = []
        for (i, e) in entries.enumerated() {
            c.append(see_symentry(kind: e.kind == .dynamic ? Int32(SEE_SYMENTRY_DYNAMIC) : Int32(SEE_SYMENTRY_STORAGE),
                                  size: Int32(e.size), space: spaces[i].map { UnsafePointer($0) },
                                  offset: e.offset ?? 0, pc: e.pc, hash: e.hash ?? 0))
        }
        return c.withUnsafeBufferPointer(body)
    }

    static func pushCall(_ c: CallSiteOverride, function f: Address, site: Address, handle h: OpaquePointer,
                         builder: inout EngineTypeBuilder) throws(SeeError) {
        let model = c.callingConvention ?? c.prototype?.callingConvention
        var err: UnsafeMutablePointer<CChar>?
        guard let proto = c.prototype else {
            guard see_arch_set_call_override(h, f, site, model, 0, nil, nil, nil, 0, 0, c.noReturn ? 1 : 0, &err) == 0 else {
                throw .engine(EngineTypeBuilder.takeError(err))
            }
            return
        }
        let ret = try builder.build(proto.returnType)
        var params: [OpaquePointer?] = []
        for p in proto.parameters { params.append(try builder.build(p.type)) }
        let names = proto.parameters.enumerated().map { strdup($0.element.name ?? "param_\($0.offset + 1)") }
        defer { names.forEach { free($0) } }
        var cnames = names.map { UnsafePointer<CChar>($0) }
        let rc = params.withUnsafeBufferPointer { pb in
            cnames.withUnsafeMutableBufferPointer { nb in
                see_arch_set_call_override(h, f, site, model, 1, ret, pb.baseAddress, nb.baseAddress, Int32(pb.count),
                                           proto.variadic ? 1 : 0, c.noReturn ? 1 : 0, &err)
            }
        }
        guard rc == 0 else { throw .engine(EngineTypeBuilder.takeError(err)) }
    }
}

// MARK: Engine queries

/// A decompiler variable as the engine sees it (see `see_arch_variable_info`).
public struct DecompilerVariableInfo: Sendable, Hashable, Decodable {
    public struct Entry: Sendable, Hashable, Decodable {
        public var dynamic: Bool
        public var size: Int
        public var pc: String
        public var hash: String?
        public var space: String?
        public var offset: String?
    }
    public struct Instance: Sendable, Hashable, Decodable {
        public var group: Int
        public var pc: String
        public var use: String
        public var hash: String
        public var size: Int
        public var space: String
        public var offset: String
        public var written: Bool
        public var input: Bool
        public var addrTied: Bool
        public var phi: Bool
        enum CodingKeys: String, CodingKey {
            case group, pc, use, hash, size, space, offset, written, input, phi
            case addrTied = "addr_tied"
        }
        public var pcAddress: Address { Address(hexString: pc) }
    }
    public var name: String
    public var type: String
    public var size: Int
    public var category: Int?
    public var entries: [Entry]?
    public var instances: [Instance]

    /// Definition webs (instances that must stay one variable), in address order.
    public var groups: [[Instance]] {
        Dictionary(grouping: instances, by: \.group).values
            .map { $0.sorted { $0.pcAddress < $1.pcAddress } }
            .sorted { ($0.first?.pcAddress ?? 0) < ($1.first?.pcAddress ?? 0) }
    }

    /// The instance a dynamic symbol for `group` should map: a real (non-phi) definition, else
    /// any definition, else an input.
    public static func representative(of group: [Instance]) -> Instance? {
        group.first { $0.written && !$0.phi } ?? group.first { $0.written } ?? group.first
    }
}

/// A union-typed access the engine found at one instruction.
public struct UnionAccess: Sendable, Hashable, Decodable {
    public var slot: Int
    public var op: String
    public var hash: String
    public var use: String
    public var union: String
    /// Field the decompiler picked (-1: none / the whole union).
    public var field: Int
    public var fields: [String]
    public var hashValue64: UInt64 { UInt64(hexString: hash) }
    public var useAddress: Address { Address(hexString: use) }
}

extension UInt64 {
    /// "0x1f" → 31 (0 when malformed).
    init(hexString s: String) {
        let t = s.hasPrefix("0x") ? String(s.dropFirst(2)) : s
        self = UInt64(t, radix: 16) ?? 0
    }
}

extension DecompilerOverrides {
    func withEngine<R>(_ decompiler: Decompiler, _ body: (OpaquePointer) throws(SeeError) -> R) throws(SeeError) -> R {
        guard let g = decompiler.ghidraBackend else { throw .capabilityUnavailable("the Ghidra decompiler backend is not registered") }
        let result: Result<R, SeeError>
        do {
            result = try g.withSyncedEngine { obj -> Result<R, SeeError> in
                guard let e = obj as? SleighEngine, let h = EngineHandle.of(e) else { return .failure(.engine("no engine handle")) }
                do throws(SeeError) { return .success(try body(h)) } catch { return .failure(error) }
            }
        } catch let e as SeeError { throw e } catch { throw .engine("\(error)") }
        return try result.get()
    }

    static func takeJSON<T: Decodable>(_ p: UnsafeMutablePointer<CChar>?, _ err: UnsafeMutablePointer<CChar>?, as: T.Type) throws(SeeError) -> T {
        guard let p else { throw .invalidArgument(field: "variable", message: EngineTypeBuilder.takeError(err)) }
        defer { see_free(p) }
        do { return try JSONDecoder().decode(T.self, from: Data(String(cString: p).utf8)) } catch {
            throw .engine("bad engine reply: \(error)")
        }
    }

    /// Engine view of the variable `name` (decompiler name) of `function`.
    public func variableInfo(function: Address, name: String, using decompiler: Decompiler) throws(SeeError) -> DecompilerVariableInfo {
        try withEngine(decompiler) { h throws(SeeError) in
            var err: UnsafeMutablePointer<CChar>?
            let p = see_arch_variable_info(h, function, name, &err)
            return try Self.takeJSON(p, err, as: DecompilerVariableInfo.self)
        }
    }

    /// Union accesses made by the instruction at `address` (inside `function`).
    public func unionAccesses(function: Address, at address: Address, using decompiler: Decompiler) throws(SeeError) -> [UnionAccess] {
        try withEngine(decompiler) { h throws(SeeError) in
            var err: UnsafeMutablePointer<CChar>?
            let p = see_arch_union_accesses(h, function, address, &err)
            return try Self.takeJSON(p, err, as: [UnionAccess].self)
        }
    }
}

// MARK: High-level operations (tools and UI)

extension DecompilerOverrides {
    public struct SplitResult: Sendable {
        public var created: [LocalSymbolOverride]
        /// Definition webs the variable had.
        public var groups: Int
    }

    /// Split the variable `name` of `function` into one variable per definition web. With `at`,
    /// only the web defined at that instruction becomes a new variable (named `newName`).
    public func split(function: Address, variable name: String, at: Address? = nil, newName: String? = nil,
                      using decompiler: Decompiler) throws(SeeError) -> SplitResult {
        let info = try variableInfo(function: function, name: name, using: decompiler)
        let groups = info.groups.filter { !$0.isEmpty }
        if info.instances.contains(where: \.addrTied) || info.entries?.contains(where: { !$0.dynamic && $0.space == "stack" }) == true {
            throw .invalidArgument(field: "variable", message: "\(name) lives in memory (a stack slot or global); only register and temporary variables can be split")
        }
        guard groups.count > 1 else {
            throw .invalidArgument(field: "variable", message: "\(name) has a single definition web; there is nothing to split")
        }
        var targets: [[DecompilerVariableInfo.Instance]]
        if let at {
            guard let g = groups.first(where: { $0.contains { $0.written && $0.pcAddress == at } }) else {
                let defs = groups.flatMap { $0.filter(\.written).map(\.pc) }
                throw .invalidArgument(field: "at", message: "\(name) is not defined at \(at.hex) (definitions: \(defs.joined(separator: ", ")))")
            }
            targets = [g]
        } else {
            targets = Array(groups.dropFirst())
        }
        var taken = Set(symbols(function: function).map(\.name))
        taken.insert(name)
        var created: [LocalSymbolOverride] = []
        for (i, g) in targets.enumerated() {
            guard let rep = DecompilerVariableInfo.representative(of: g) else { continue }
            var newVar = (targets.count == 1 ? newName : nil) ?? "\(name)_\(i + 1)"
            if newName == nil || targets.count > 1 {
                var n = i + 1
                while taken.contains(newVar) { n += 1; newVar = "\(name)_\(n)" }
            }
            guard isIdentifier(newVar) else { throw .invalidArgument(field: "new_name", message: "'\(newVar)' is not a C identifier") }
            taken.insert(newVar)
            let entry = OverrideSymbolEntry(kind: .dynamic, size: rep.size, pc: Address(hexString: rep.use), hash: UInt64(hexString: rep.hash))
            created.append(LocalSymbolOverride(kind: .split, name: newVar, entries: [entry], sources: [name],
                                               definitions: g.filter(\.written).map(\.pcAddress)))
        }
        perform(created.map { .setSymbol(function: function, name: $0.name, $0) })
        return SplitResult(created: created, groups: groups.count)
    }

    /// Force the variables `names` of `function` to share one name (and storage, where their
    /// lifetimes do not overlap). The merged variable is called `newName` or the first name.
    public func merge(function: Address, variables names: [String], newName: String? = nil,
                      using decompiler: Decompiler) throws(SeeError) -> LocalSymbolOverride {
        let unique = names.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        guard unique.count >= 2 else { throw .invalidArgument(field: "variables", message: "pass at least two different variables") }
        let existing = state.withLock { $0.data.symbols[function] ?? [:] }
        var entries: [OverrideSymbolEntry] = []
        var size: Int?
        for n in unique {
            var own: [OverrideSymbolEntry]
            if let o = existing[n] {
                own = o.entries
            } else {
                let info = try variableInfo(function: function, name: n, using: decompiler)
                own = Self.entries(for: info)
            }
            guard let s = own.first?.size else { throw .invalidArgument(field: "variables", message: "\(n) has no storage to merge") }
            if let size, size != s {
                throw .invalidArgument(field: "variables", message: "\(n) is \(s) bytes but \(unique[0]) is \(size); only variables of the same size can be merged")
            }
            size = s
            entries += own.filter { $0.size == s }
        }
        let name = newName ?? unique[0]
        guard isIdentifier(name) else { throw .invalidArgument(field: "name", message: "'\(name)' is not a C identifier") }
        let merged = LocalSymbolOverride(kind: .merge, name: name, entries: entries.reduce(into: []) { if !$0.contains($1) { $0.append($1) } },
                                         sources: unique)
        var ops: [DecompilerOverrideOp] = unique.filter { $0 != name && existing[$0] != nil }.map { .setSymbol(function: function, name: $0, nil) }
        ops.append(.setSymbol(function: function, name: name, merged))
        perform(ops)
        return merged
    }

    /// Storage entries describing a whole variable: its fixed storage, else one dynamic entry
    /// per definition web.
    static func entries(for info: DecompilerVariableInfo) -> [OverrideSymbolEntry] {
        let storage = (info.entries ?? []).filter { !$0.dynamic && $0.space != nil && $0.size == info.size }
        if !storage.isEmpty {
            return storage.map {
                OverrideSymbolEntry(kind: .storage, size: $0.size, space: $0.space, offset: $0.offset.map { UInt64(hexString: $0) },
                                    pc: Address(hexString: $0.pc))
            }
        }
        return info.groups.compactMap { g in
            DecompilerVariableInfo.representative(of: g).flatMap { r in
                r.size == info.size ? OverrideSymbolEntry(kind: .dynamic, size: r.size, pc: Address(hexString: r.use), hash: UInt64(hexString: r.hash)) : nil
            }
        }
    }

    /// Remove a split or merged variable by name (restores the decompiler's own variables).
    public func removeSymbol(function: Address, name: String) throws(SeeError) {
        guard state.withLock({ $0.data.symbols[function]?[name] }) != nil else {
            throw .notFound("no split or merged variable named '\(name)' in \(function.hex)")
        }
        perform([.setSymbol(function: function, name: name, nil)])
    }

    /// Choose the union member used by the access at `address`. `field` is a member name or
    /// index; nil clears the choice. `access` picks among several union accesses at the
    /// instruction (index into `unionAccesses`), default the first.
    @discardableResult
    public func setUnionField(function: Address, at address: Address, field: String?, access: Int? = nil,
                              using decompiler: Decompiler) throws(SeeError) -> (UnionAccess, UnionFieldOverride?) {
        let accesses = try unionAccesses(function: function, at: address, using: decompiler)
        guard !accesses.isEmpty else { throw .notFound("no union-typed access at \(address.hex); type the variable as a union (or pointer to one) first") }
        let i = access ?? 0
        guard accesses.indices.contains(i) else { throw .invalidArgument(field: "access", message: "\(accesses.count) union access(es) at \(address.hex)") }
        let acc = accesses[i]
        guard let field else {
            perform([.setUnionField(function: function, hash: acc.hashValue64, nil)])
            return (acc, nil)
        }
        let index: Int
        if let n = Int(field), n >= -1, n < acc.fields.count { index = n }
        else if let n = acc.fields.firstIndex(of: field) { index = n }
        else { throw .invalidArgument(field: "field", message: "\(acc.union) has no member '\(field)' (members: \(acc.fields.joined(separator: ", ")))") }
        let o = UnionFieldOverride(instruction: address, use: acc.useAddress, hash: acc.hashValue64, unionType: acc.union,
                                   field: index, fieldName: index >= 0 ? acc.fields[index] : nil)
        perform([.setUnionField(function: function, hash: o.hash, o)])
        return (acc, o)
    }

    /// The function containing call instruction `site`, after checking it is a call.
    public func callingFunction(of site: Address) throws(SeeError) -> Address {
        guard let program else { throw .engine("program released") }
        guard let f = program.function(containing: site) ?? program.function(at: site) else { throw .notFound("no function contains \(site.hex)") }
        let isCall = program.xrefs(from: site).contains { $0.kind == .call }
            || program.instruction(at: site).map { $0.flow == .call || $0.flow == .indirectCall } == true
        guard isCall else { throw .invalidArgument(field: "address", message: "\(site.hex) is not a call instruction") }
        return f.address
    }

    /// Override (or clear with nil) the call at `site`.
    public func setCallOverride(_ o: CallSiteOverride?, at site: Address) throws(SeeError) {
        let f = try callingFunction(of: site)
        if let o, o.prototype == nil, o.callingConvention == nil, !o.noReturn {
            perform([.setCall(function: f, site: site, nil)])
            return
        }
        if let p = o?.prototype, let program { try TypeArchive.forProgram(program).validate(.function(p), field: "prototype") }
        perform([.setCall(function: f, site: site, o)])
    }

    public func setFlags(_ flags: FunctionFlags?, function: Address) {
        perform([.setFlags(function: function, flags)])
    }

    private func isIdentifier(_ s: String) -> Bool {
        guard let f = s.unicodeScalars.first, f == "_" || CharacterSet.letters.contains(f) else { return false }
        return s.unicodeScalars.allSatisfy { $0 == "_" || CharacterSet.alphanumerics.contains($0) }
    }
}
