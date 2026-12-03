public import SeeCore
public import SeeAnalysis
public import SeeDecompiler
public import Foundation
import Synchronization
import SeeLoaders

/// One reversible change to an archive. A type edit is a list of these; applying it returns
/// the inverse list, which is what the program's undo stack stores.
public enum TypeArchiveOp: Sendable, Hashable, Codable {
    case setType(name: String, TypeDefinition?)
    case setSignature(Address, FunctionPrototype?)
    case setGlobal(Address, GlobalVariableType?)
    case setLocal(function: Address, variable: String, TypeRef?)
    /// Replace the list of loaded type libraries (TypeArchive+Libraries.swift).
    case setLibraries([TypeLibraryReference])
}

/// Where a decompiler variable is stored: a register or stack slot (`space`, `offset`, `size`)
/// or, for a temporary, the dynamic hash of its defining varnode.
public struct VariableStorageKey: Sendable, Hashable, Codable {
    public var space: String?
    public var offset: UInt64
    public var size: Int
    public var hash: UInt64?
    public init(space: String?, offset: UInt64, size: Int, hash: UInt64? = nil) {
        self.space = space
        self.offset = offset
        self.size = size
        self.hash = hash
    }
    public var description: String { space.map { "\($0):0x\(String(offset, radix: 16)):\(size)" } ?? "hash:0x\(String(hash ?? 0, radix: 16))" }
}

/// A persisted variable type with its storage (older projects store the bare type).
struct StoredLocal: Codable {
    var type: TypeRef
    var storage: VariableStorageKey
}

/// Rows for persistence (ProjectStore writes them to its own tables).
public struct TypeArchiveRows: Sendable {
    public var types: [(name: String, json: String)] = []
    public var signatures: [(address: Address, json: String)] = []
    public var globals: [(address: Address, json: String)] = []
    public var locals: [(function: Address, name: String, json: String)] = []
    /// Loaded type libraries and auto-apply state (`TypeLibraryState` as JSON), nil when none.
    public var libraries: String?
    public init() {}
    public var isEmpty: Bool { types.isEmpty && signatures.isEmpty && globals.isEmpty && locals.isEmpty && libraries == nil }
}

/// The type store of one program: user-defined types (over the curated Darwin library),
/// function signatures by address, global variable types by address and decompiler variable
/// types by (function, original variable name).
///
/// Edits go through the program's undo stack (`Edit.external(domain: "types", …)`), invalidate
/// exactly the affected decompilations, are persisted by `ProjectStore`, and are pushed into
/// each decompiler engine by `GhidraBackend.sync` (see EngineSync.swift).
public final class TypeArchive: @unchecked Sendable, TypeResolver {
    public static let editDomain = "types"

    public let dataModel: DataModel
    public let library: TypeLibrary
    weak var program: Program?

    struct State {
        var types: [String: TypeDefinition] = [:]
        var signatures: [Address: FunctionPrototype] = [:]
        var globals: [Address: GlobalVariableType] = [:]
        var locals: [Address: [String: TypeRef]] = [:]
        /// Where each typed variable lived when its type was last applied (EngineSync.swift):
        /// found again by storage when code changes rename the variable.
        var localStorage: [Address: [String: VariableStorageKey]] = [:]
        var revision = 0
        /// Bumped when type definitions change (engines then rebuild types under new ids).
        var definitionGeneration = 0
    }
    let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (TypeArchiveRows) -> Void)?>(nil)
    /// Per-engine push state (EngineSync.swift).
    let engineStates = Mutex<[ObjectIdentifier: EngineSyncState]>([:])
    /// Problems from the latest engine pushes (e.g. a variable name that no longer exists).
    let syncIssues = Mutex<[String]>([])
    /// Prototypes derived from Objective-C method type encodings, keyed by implementation, with
    /// the definition generation they were resolved against (EngineSync.swift). Not user edits:
    /// never persisted or undoable, and a user signature at the same address wins.
    let automaticSignatureCache = Mutex<(generation: Int, signatures: [Address: FunctionPrototype])?>(nil)
    /// Loaded type libraries, between user types and the builtin library (TypeArchive+Libraries.swift).
    let libraryLayer = Mutex(TypeLibraryLayer())
    /// Types and `this` hints derived from C++ RTTI (CXXTypes.swift), computed once.
    let cxxCache = Mutex<CXXAutomaticTypes?>(nil)
    /// Serialises the first build so concurrent callers wait for it instead of building twice.
    let cxxBuildLock = NSLock()
    /// Constant-family rules added at run time (LibraryEquates.swift); not persisted.
    let extraConstantFamilies = Mutex<[ConstantFamily]>([])

    /// A standalone archive (no program): parsing, layout and persistence only.
    public init(dataModel: DataModel) {
        self.dataModel = dataModel
        library = TypeLibrary.darwin(dataModel)
    }

    init(program: Program) {
        dataModel = Self.dataModel(for: program.image)
        library = TypeLibrary.darwin(dataModel)
        self.program = program
    }

    /// The binary's C data model: LLP64 on PE (as the Windows libraries are built), LP64/ILP32
    /// elsewhere, with the target's `va_list` layout.
    static func dataModel(for image: LoadedImage) -> DataModel {
        let os: TargetOS = switch TypeLibraryCatalog.platform(of: image) {
        case .windows: .windows
        case .macos: .darwin
        case .linux: .linux
        case .any: .other
        }
        var dm = DataModel.forTarget(architecture: image.architecture.rawValue, os: os)
        // Keep the pointer size the loader reports (e.g. arm64_32, x32).
        if dm.pointerSize != image.architecture.pointerSize {
            dm = DataModel(pointerSize: image.architecture.pointerSize, longSize: os == .windows ? 4 : nil,
                           wcharSize: dm.wcharSize, vaList: nil)
        }
        return dm
    }

    // MARK: Per-program registry

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let archive: TypeArchive
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: TypeArchive.editDomain) { program, payload in
            TypeArchive.forProgram(program).applyPayload(payload)
        }
        registerLibraryAutoApply()
    }()

    /// The program's archive if one was created (never creates one).
    public static func existing(for program: Program) -> TypeArchive? {
        registry.withLock { r in r[ObjectIdentifier(program)].flatMap { $0.program === program ? $0.archive : nil } }
    }

    /// The archive of `program` (created on first use and registered with the decompiler).
    public static func forProgram(_ program: Program) -> TypeArchive {
        _ = handlerInstalled
        let (archive, created) = registry.withLock { r -> (TypeArchive, Bool) in
            if let e = r[ObjectIdentifier(program)], e.program === program { return (e.archive, false) }
            r = r.filter { $0.value.program != nil }
            let a = TypeArchive(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, archive: a)
            return (a, true)
        }
        if created { DecompilerTypeHooks.register(archive, for: program) }
        return archive
    }

    // MARK: Lookup

    public func definition(named name: String) -> TypeDefinition? {
        state.withLock { $0.types[name] } ?? libraryLayer.withLock { $0.types[name] } ?? library.types[name] ?? cxxAutomaticTypes().types[name]
    }

    /// User (and recovered) types, by name.
    public func userTypes() -> [TypeDefinition] { state.withLock { $0.types.values.sorted { $0.name < $1.name } } }

    /// All visible types: user types plus builtins not shadowed by them.
    public func allTypes(includeBuiltins: Bool = true) -> [TypeDefinition] {
        let user = state.withLock { $0.types }
        var out = Array(user.values)
        let fromLibraries = libraryLayer.withLock { $0.types }
        if includeBuiltins {
            out += fromLibraries.values.filter { user[$0.name] == nil }
            out += library.types.values.filter { user[$0.name] == nil && fromLibraries[$0.name] == nil }
        }
        out += cxxAutomaticTypes().types.values.filter { user[$0.name] == nil && library.types[$0.name] == nil && fromLibraries[$0.name] == nil }
        return out.sorted { $0.name < $1.name }
    }

    public func signature(at address: Address) -> FunctionPrototype? { state.withLock { $0.signatures[address] } }
    public func signatures() -> [Address: FunctionPrototype] { state.withLock { $0.signatures } }
    public func globalType(at address: Address) -> GlobalVariableType? { state.withLock { $0.globals[address] } }
    public func globals() -> [Address: GlobalVariableType] { state.withLock { $0.globals } }
    public func localTypes(function: Address) -> [String: TypeRef] { state.withLock { $0.locals[function] ?? [:] } }
    public func allLocalTypes() -> [Address: [String: TypeRef]] { state.withLock { $0.locals } }
    /// Where a typed variable was stored when its type was last applied (nil until the type
    /// has reached a decompiler once).
    public func localStorage(function: Address, variable: String) -> VariableStorageKey? {
        state.withLock { $0.localStorage[function]?[variable] }
    }
    public var revision: Int { state.withLock { $0.revision } }

    /// Types (user or builtin) that refer to `name` directly, plus signatures/globals/locals using it.
    public func references(to name: String) -> [String] {
        let s = state.withLock { $0 }
        var out: [String] = []
        for d in allTypes() where d.name != name && d.referencedNames.contains(name) { out.append("type \(d.name)") }
        for (a, f) in s.signatures where f.referencedNames.contains(name) { out.append("signature \(a.hex)") }
        for (a, g) in s.globals where g.type.referencedNames.contains(name) { out.append("global \(a.hex)") }
        for (f, m) in s.locals { for (v, t) in m where t.referencedNames.contains(name) { out.append("variable \(v) in \(f.hex)") } }
        return out.sorted()
    }

    /// Named types reachable from `roots` through definitions (dependency closure).
    public func closure(of roots: Set<String>) -> Set<String> {
        var seen = Set<String>()
        var work = Array(roots)
        while let n = work.popLast() {
            guard seen.insert(n).inserted, let d = definition(named: n) else { continue }
            work.append(contentsOf: d.referencedNames)
        }
        return seen
    }

    // MARK: Parsing helpers

    /// Preprocessor defaults for this archive: the program's architecture, no search paths,
    /// missing includes skipped with a warning.
    public var preprocessorOptions: PreprocessorOptions {
        var target = PreprocessorOptions.Target.forDataModel(dataModel)
        if let arch = program?.image.architecture, let t = PreprocessorOptions.Target(architectureName: arch.rawValue) { target = t }
        return PreprocessorOptions(target: target)
    }

    public var parser: CParser { CParser(resolver: self, options: preprocessorOptions) }

    /// A parser with explicit preprocessor settings (search paths, defines, SDK).
    public func parser(options: PreprocessorOptions) -> CParser { CParser(resolver: self, options: options) }

    public func parseType(_ text: String) throws(SeeError) -> TypeRef {
        let t: TypeRef
        do throws(CParseError) { t = try parser.parseTypeName(text) } catch {
            throw .invalidArgument(field: "type", message: "\(error)")
        }
        try validate(t, field: "type")
        return t
    }

    public func parsePrototype(_ text: String) throws(SeeError) -> FunctionPrototype {
        let p: FunctionPrototype
        do throws(CParseError) { p = try parser.parsePrototype(text) } catch {
            throw .invalidArgument(field: "prototype", message: "\(error)")
        }
        try validate(.function(p), field: "prototype")
        return p
    }

    /// Every named type must exist and every by-value use must have a known size.
    func validate(_ t: TypeRef, field: String) throws(SeeError) {
        for n in t.referencedNames where definition(named: n) == nil {
            throw .invalidArgument(field: field, message: "unknown type '\(n)'; define it first with define_types")
        }
        switch t.unqualified {
        case .pointer, .function, .void: return
        default:
            do throws(TypeLayoutError) { _ = try size(of: t) } catch {
                throw .invalidArgument(field: field, message: "\(error)")
            }
        }
    }

    // MARK: Edits

    /// Result of `define(cSource:)`.
    public struct DefineResult: Sendable {
        public var defined: [String] = []
        public var replaced: [String] = []
        /// Parsed prototypes applied to functions of the program, by address.
        public var signaturesApplied: [(name: String, address: Address)] = []
        public var unmatchedPrototypes: [String] = []
        public var variables: [String] = []
        public var warnings: [String] = []
    }

    /// Parse C declarations and add their types. Prototypes whose name matches a function of
    /// the program become its signature when `applyPrototypes` is set. One undoable edit.
    @discardableResult
    public func define(cSource: String, origin: TypeDefinition.Origin = .user, applyPrototypes: Bool = true,
                       preprocessor: PreprocessorOptions? = nil) throws(SeeError) -> DefineResult {
        let decls: CDeclarations
        do throws(CParseError) { decls = try parser(options: preprocessor ?? preprocessorOptions).parse(cSource) } catch {
            throw .invalidArgument(field: "c_source", message: "\(error)")
        }
        var r = DefineResult()
        r.warnings = decls.warnings
        var ops: [TypeArchiveOp] = []
        let existing = state.withLock { $0.types }
        for var d in decls.types {
            // A forward declaration never replaces a full definition.
            if d.layout?.isOpaque == true, let old = definition(named: d.name), old.layout?.isOpaque != true { continue }
            d.origin = origin
            if existing[d.name] == d { continue }
            if existing[d.name] != nil { r.replaced.append(d.name) } else { r.defined.append(d.name) }
            ops.append(.setType(name: d.name, d))
        }
        for f in decls.functions {
            guard let name = f.name else { continue }
            if applyPrototypes, let program, let a = program.resolve(name), program.function(at: a) != nil {
                ops.append(.setSignature(a, f))
                r.signaturesApplied.append((name, a))
            } else {
                r.unmatchedPrototypes.append(name)
            }
        }
        r.variables = decls.variables.map(\.name)
        if !ops.isEmpty { perform(ops, anchor: r.signaturesApplied.first?.address ?? 0) }
        return r
    }

    /// Add or replace whole definitions (the type editor, struct recovery).
    public func define(_ defs: [TypeDefinition]) throws(SeeError) {
        for d in defs {
            guard !d.name.isEmpty else { throw .invalidArgument(field: "name", message: "type name must not be empty") }
            for n in d.referencedNames where n != d.name && definition(named: n) == nil && !defs.contains(where: { $0.name == n }) {
                throw .invalidArgument(field: "type", message: "\(d.name) refers to unknown type '\(n)'")
            }
        }
        perform(defs.map { .setType(name: $0.name, $0) }, anchor: 0)
    }

    public func deleteType(_ name: String) throws(SeeError) {
        guard state.withLock({ $0.types[name] }) != nil else {
            if library.types[name] != nil { throw .invalidArgument(field: "name", message: "'\(name)' is a builtin type and cannot be deleted") }
            throw .notFound("no user type named '\(name)'")
        }
        perform([.setType(name: name, nil)], anchor: 0)
    }

    public func renameType(_ name: String, to newName: String) throws(SeeError) {
        guard var d = state.withLock({ $0.types[name] }) else { throw .notFound("no user type named '\(name)'") }
        guard definition(named: newName) == nil else { throw .invalidArgument(field: "name", message: "'\(newName)' already exists") }
        let s = state.withLock { $0 }
        d.name = newName
        var ops: [TypeArchiveOp] = [.setType(name: name, nil), .setType(name: newName, Self.rename(d, name, newName))]
        for (n, other) in s.types where n != name && other.referencedNames.contains(name) { ops.append(.setType(name: n, Self.rename(other, name, newName))) }
        for (a, f) in s.signatures where f.referencedNames.contains(name) { ops.append(.setSignature(a, Self.rename(f, name, newName))) }
        for (a, g) in s.globals where g.type.referencedNames.contains(name) {
            ops.append(.setGlobal(a, GlobalVariableType(type: Self.rename(g.type, name, newName), name: g.name)))
        }
        for (f, m) in s.locals { for (v, t) in m where t.referencedNames.contains(name) { ops.append(.setLocal(function: f, variable: v, Self.rename(t, name, newName))) } }
        perform(ops, anchor: 0)
    }

    /// Set (or clear with nil) the signature of the function at `address`. Callers re-decompile.
    public func setSignature(_ prototype: FunctionPrototype?, at address: Address) throws(SeeError) {
        if let prototype { try validate(.function(prototype), field: "prototype") }
        perform([.setSignature(address, prototype)], anchor: address)
    }

    public func setGlobalType(_ type: TypeRef?, at address: Address, name: String? = nil) throws(SeeError) {
        if let type {
            try validate(type, field: "type")
            if case .void = type.unqualified { throw .invalidArgument(field: "type", message: "a global cannot be void") }
        }
        perform([.setGlobal(address, type.map { GlobalVariableType(type: $0, name: name) })], anchor: address)
    }

    /// Type a decompiler variable by its original (decompiler) name, e.g. "param_1", "local_18".
    public func setLocalType(_ type: TypeRef?, function: Address, variable: String) throws(SeeError) {
        guard !variable.isEmpty else { throw .invalidArgument(field: "variable", message: "required") }
        if let type {
            try validate(type, field: "type")
            if case .void = type.unqualified { throw .invalidArgument(field: "type", message: "a variable cannot be void") }
        }
        perform([.setLocal(function: function, variable: variable, type)], anchor: function)
    }

    /// Apply library prototypes to import stubs and thunks whose names match (one undoable edit).
    @discardableResult
    public func applyBuiltinSignatures(overwrite: Bool = false) -> [(name: String, address: Address)] {
        guard let program else { return [] }
        let existing = signatures()
        var ops: [TypeArchiveOp] = []
        var applied: [(String, Address)] = []
        for f in program.functions() where f.kind != .normal {
            guard overwrite || existing[f.address] == nil else { continue }
            let name = f.importName ?? program.symbol(at: f.address)?.name ?? ""
            guard let proto = library.prototype(forImport: name) else { continue }
            ops.append(.setSignature(f.address, proto))
            applied.append((name, f.address))
        }
        if !ops.isEmpty { perform(ops, anchor: applied[0].1) }
        return applied
    }

    /// A prototype the archive knows (builtin library or a loaded type library) and where it
    /// would apply in this program.
    public struct KnownPrototype: Sendable {
        public var name: String
        public var prototype: FunctionPrototype
        /// "builtin" or the type library's name.
        public var source: String
        /// Import stubs/thunks of this program the prototype matches.
        public var importAddresses: [Address]
        /// Of those, the ones that already carry a signature.
        public var typedAddresses: [Address]
    }

    /// Every prototype visible to the archive, filtered by a case-insensitive name substring:
    /// the builtin library (applied only on request, `applyBuiltinSignatures`) and the loaded
    /// type libraries, each with the imports it matches. Sorted by name; libraries first win.
    public func knownPrototypes(matching filter: String? = nil, onlyImported: Bool = false) -> [KnownPrototype] {
        let f = filter?.lowercased()
        var imports: [String: [Address]] = [:]
        if let program {
            for fn in program.functions() where fn.kind != .normal {
                let n = fn.importName ?? program.symbol(at: fn.address)?.name ?? ""
                if !n.isEmpty { imports[LibraryEquates.normalize(n), default: []].append(fn.address) }
            }
        }
        let sigs = signatures()
        var out: [String: KnownPrototype] = [:]
        var sources: [(String, [String: FunctionPrototype])] = loadedLibraries.map { ($0.name, $0.functions) }
        sources.append(("builtin", library.functions))
        for (src, fns) in sources {
            for (name, p) in fns where out[name] == nil {
                guard f.map({ name.lowercased().contains($0) }) ?? true else { continue }
                let at = imports[LibraryEquates.normalize(name)] ?? []
                if onlyImported, at.isEmpty { continue }
                out[name] = KnownPrototype(name: name, prototype: p, source: src, importAddresses: at,
                                           typedAddresses: at.filter { sigs[$0] != nil })
            }
        }
        return out.values.sorted { $0.name < $1.name }
    }

    /// Apply operations as one edit: through the program's undo stack when attached.
    public func perform(_ ops: [TypeArchiveOp], anchor: Address) {
        guard !ops.isEmpty else { return }
        if let program, let payload = try? JSONEncoder().encode(ops) {
            program.apply(.external(domain: Self.editDomain, address: anchor, payload: payload))
        } else {
            _ = applyRaw(ops)
        }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([TypeArchiveOp].self, from: payload) else { return payload }
        let inverse = applyRaw(ops)
        return (try? JSONEncoder().encode(inverse)) ?? payload
    }

    /// Apply without undo bookkeeping; returns the inverse operations.
    @discardableResult
    func applyRaw(_ ops: [TypeArchiveOp]) -> [TypeArchiveOp] {
        var definitionsChanged = false
        var affected = Set<Address>()
        // Library contents are loaded outside the state lock (loading may read or build files).
        var libraryInverse: [TypeLibraryReference]?
        if let refs = ops.reversed().lazy.compactMap({ op -> [TypeLibraryReference]? in
            if case .setLibraries(let r) = op { return r }
            return nil
        }).first {
            libraryInverse = libraryLayer.withLock { $0.references }
            setLibraryReferences(refs)
        }
        let inverse = state.withLock { s -> [TypeArchiveOp] in
            var inv: [TypeArchiveOp] = []
            for op in ops {
                switch op {
                case .setType(let name, let d):
                    inv.append(.setType(name: name, s.types[name]))
                    s.types[name] = d
                    definitionsChanged = true
                case .setSignature(let a, let f):
                    inv.append(.setSignature(a, s.signatures[a]))
                    s.signatures[a] = f
                    affected.insert(a)
                case .setGlobal(let a, let g):
                    inv.append(.setGlobal(a, s.globals[a]))
                    s.globals[a] = g
                    affected.insert(a)
                case .setLocal(let f, let v, let t):
                    inv.append(.setLocal(function: f, variable: v, s.locals[f]?[v]))
                    if let t { s.locals[f, default: [:]][v] = t } else {
                        s.locals[f]?.removeValue(forKey: v)
                        if s.locals[f]?.isEmpty == true { s.locals.removeValue(forKey: f) }
                        s.localStorage[f]?.removeValue(forKey: v)
                    }
                    affected.insert(f)
                case .setLibraries:
                    inv.append(.setLibraries(libraryInverse ?? []))
                    definitionsChanged = true
                }
            }
            s.revision += 1
            if definitionsChanged { s.definitionGeneration += 1 }
            return inv.reversed()
        }
        if let program {
            DecompilerTypeHooks.typesChanged(program, addresses: definitionsChanged ? nil : affected.sorted())
        }
        persist()
        return inverse
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (TypeArchiveRows) -> Void)?) { persistence.withLock { $0 = body } }

    func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(rows())
    }

    public func rows() -> TypeArchiveRows {
        let s = state.withLock { $0 }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        func json<T: Encodable>(_ v: T) -> String { (try? String(decoding: enc.encode(v), as: UTF8.self)) ?? "null" }
        var r = TypeArchiveRows()
        r.types = s.types.sorted { $0.key < $1.key }.map { ($0.key, json($0.value)) }
        r.signatures = s.signatures.sorted { $0.key < $1.key }.map { ($0.key, json($0.value)) }
        r.globals = s.globals.sorted { $0.key < $1.key }.map { ($0.key, json($0.value)) }
        for (f, m) in s.locals.sorted(by: { $0.key < $1.key }) {
            for (v, t) in m.sorted(by: { $0.key < $1.key }) {
                if let key = s.localStorage[f]?[v] {
                    r.locals.append((f, v, json(StoredLocal(type: t, storage: key))))
                } else {
                    r.locals.append((f, v, json(t)))
                }
            }
        }
        let lib = libraryState
        if !lib.libraries.isEmpty || lib.autoApplied { r.libraries = json(lib) }
        return r
    }

    /// Replace the archive's contents (no undo history). Rows that fail to decode are skipped.
    public func restore(rows: TypeArchiveRows) {
        let dec = JSONDecoder()
        func decode<T: Decodable>(_ t: T.Type, _ s: String) -> T? { try? dec.decode(t, from: Data(s.utf8)) }
        var n = State()
        for (name, j) in rows.types { if let d = decode(TypeDefinition.self, j) { n.types[name] = d } }
        for (a, j) in rows.signatures { if let f = decode(FunctionPrototype.self, j) { n.signatures[a] = f } }
        for (a, j) in rows.globals { if let g = decode(GlobalVariableType.self, j) { n.globals[a] = g } }
        for (f, v, j) in rows.locals {
            if let t = decode(TypeRef.self, j) { n.locals[f, default: [:]][v] = t }
            else if let sl = decode(StoredLocal.self, j) {
                n.locals[f, default: [:]][v] = sl.type
                n.localStorage[f, default: [:]][v] = sl.storage
            }
        }
        let lib = rows.libraries.flatMap { decode(TypeLibraryState.self, $0) } ?? TypeLibraryState()
        restoreLibraryState(lib)
        state.withLock { s in
            n.revision = s.revision + 1
            n.definitionGeneration = s.definitionGeneration + 1
            s = n
        }
        if let program { DecompilerTypeHooks.typesChanged(program, addresses: nil) }
    }

    // MARK: Renaming helpers

    static func rename(_ t: TypeRef, _ from: String, _ to: String) -> TypeRef {
        switch t {
        case .named(let n): n == from ? .named(to) : t
        case .pointer(let p): .pointer(rename(p, from, to))
        case .array(let e, let c): .array(rename(e, from, to), count: c)
        case .function(let f): .function(rename(f, from, to))
        case .qualified(let inner, let q): rename(inner, from, to).qualified(q)
        default: t
        }
    }

    static func rename(_ f: FunctionPrototype, _ from: String, _ to: String) -> FunctionPrototype {
        var f = f
        f.returnType = rename(f.returnType, from, to)
        f.parameters = f.parameters.map { var p = $0; p.type = rename(p.type, from, to); return p }
        return f
    }

    static func rename(_ d: TypeDefinition, _ from: String, _ to: String) -> TypeDefinition {
        var d = d
        switch d.body {
        case .structure(var l): l.members = l.members.map { var m = $0; m.type = rename(m.type, from, to); return m }; d.body = .structure(l)
        case .union(var l): l.members = l.members.map { var m = $0; m.type = rename(m.type, from, to); return m }; d.body = .union(l)
        case .typedef(let t): d.body = .typedef(rename(t, from, to))
        case .function(let f): d.body = .function(rename(f, from, to))
        case .enumeration: break
        }
        return d
    }

    // MARK: Presentation

    public func cDeclaration(of name: String) -> String? { definition(named: name).map { CRender.definition($0, resolver: self) } }

    public func describe(_ t: TypeRef) -> String { t.cName(self) }

    /// The latest engine push problems (cleared on each full push).
    public var lastSyncIssues: [String] { syncIssues.withLock { $0 } }
}
