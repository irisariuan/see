public import SeeCore
public import SeeAnalysis
public import SeeLoaders
import Foundation
import Synchronization

/// A loaded type library, as recorded in the project.
public struct TypeLibraryReference: Sendable, Hashable, Codable {
    public var name: String
    /// The `.seetil` file, for libraries that are not in the catalog (loaded by path).
    public var path: String?
    public init(name: String, path: String? = nil) {
        self.name = name
        self.path = path
    }
}

/// What the project stores about type libraries.
public struct TypeLibraryState: Sendable, Hashable, Codable {
    public var libraries: [TypeLibraryReference] = []
    /// Auto-apply already ran for this project (it runs once; undoing it is respected).
    public var autoApplied = false
    public init(libraries: [TypeLibraryReference] = [], autoApplied: Bool = false) {
        self.libraries = libraries
        self.autoApplied = autoApplied
    }
}

/// The archive's view of its loaded libraries.
struct TypeLibraryLayer {
    var references: [TypeLibraryReference] = []
    var loaded: [LoadedTypeLibrary] = []
    /// Union of the loaded libraries' types (the first library defining a name wins).
    var types: [String: TypeDefinition] = [:]
    var autoApplied = false
    /// Set by the workspace: apply libraries at the end of auto-analysis.
    var autoApplyEnabled = false
    var issues: [String] = []
}

extension TypeArchive {
    // MARK: State

    /// Libraries loaded into this archive, in lookup order.
    public var loadedLibraries: [LoadedTypeLibrary] { libraryLayer.withLock { $0.loaded } }
    public var libraryReferences: [TypeLibraryReference] { libraryLayer.withLock { $0.references } }
    /// Libraries that could not be loaded (e.g. a missing file or SDK).
    public var libraryIssues: [String] { libraryLayer.withLock { $0.issues } }

    public var libraryState: TypeLibraryState {
        libraryLayer.withLock { TypeLibraryState(libraries: $0.references, autoApplied: $0.autoApplied) }
    }

    /// Whether type libraries are applied when auto-analysis finishes (the workspace turns
    /// this on for the binaries it opens).
    public var autoApplyLibraries: Bool {
        get { libraryLayer.withLock { $0.autoApplyEnabled } }
        set { libraryLayer.withLock { $0.autoApplyEnabled = newValue } }
    }

    /// The target whose library variants this archive uses.
    public var libraryTarget: PreprocessorOptions.Target { preprocessorOptions.target }

    func restoreLibraryState(_ s: TypeLibraryState) {
        libraryLayer.withLock { $0.autoApplied = s.autoApplied }
        setLibraryReferences(s.libraries)
    }

    /// Load the referenced libraries and rebuild the lookup layer.
    func setLibraryReferences(_ refs: [TypeLibraryReference]) {
        var loaded: [LoadedTypeLibrary] = []
        var issues: [String] = []
        for r in refs {
            do throws(SeeError) { loaded.append(try Self.loadLibrary(r, target: libraryTarget)) } catch {
                issues.append("\(r.name): \(error.message)")
            }
        }
        var types: [String: TypeDefinition] = [:]
        for l in loaded { for (n, d) in l.types where types[n] == nil { types[n] = d } }
        libraryLayer.withLock { layer in
            layer.references = refs
            layer.loaded = loaded
            layer.types = types
            layer.issues = issues
        }
    }

    static func loadLibrary(_ ref: TypeLibraryReference, target: PreprocessorOptions.Target) throws(SeeError) -> LoadedTypeLibrary {
        let catalog = TypeLibraryCatalog.shared
        if catalog.entry(named: ref.name) == nil, let p = ref.path { try catalog.register(file: URL(fileURLWithPath: p)) }
        return try catalog.load(ref.name, target: target)
    }

    // MARK: Lookup

    /// A prototype for an imported name from the loaded libraries, then the builtin library.
    public func libraryPrototype(forImport name: String) -> (prototype: FunctionPrototype, library: String)? {
        for l in loadedLibraries { if let p = l.prototype(forImport: name) { return (p, l.name) } }
        if let p = library.prototype(forImport: name) { return (p, "builtin") }
        return nil
    }

    /// An integer constant (`#define` or enum value) from the loaded libraries.
    public func libraryConstant(named name: String) -> (value: Int64, library: String)? {
        for l in loadedLibraries { if let v = l.constants[name] { return (v, l.name) } }
        return nil
    }

    // MARK: Edits

    /// Load libraries by name (or `.seetil` path): their types become visible to C parsing,
    /// signatures and the decompiler. One undoable edit.
    @discardableResult
    public func loadLibraries(_ refs: [TypeLibraryReference]) throws(SeeError) -> [LoadedTypeLibrary] {
        var loaded: [LoadedTypeLibrary] = []
        for r in refs { loaded.append(try Self.loadLibrary(r, target: libraryTarget)) }
        let current = libraryReferences
        let new = current + refs.filter { r in !current.contains { $0.name == r.name } }
        if new != current { perform([.setLibraries(new)], anchor: 0) }
        return loaded
    }

    /// Unload a library. Refuses while signatures, globals or variables use its types unless
    /// `force` is set. Undoable.
    public func unloadLibrary(_ name: String, force: Bool = false) throws(SeeError) {
        let current = libraryReferences
        guard current.contains(where: { $0.name == name }) else { throw .notFound("type library '\(name)' is not loaded") }
        if !force, let lib = loadedLibraries.first(where: { $0.name == name }) {
            let s = state.withLock { $0 }
            var used = Set<String>()
            for f in s.signatures.values { used.formUnion(f.referencedNames) }
            for g in s.globals.values { used.formUnion(g.type.referencedNames) }
            for m in s.locals.values { for t in m.values { used.formUnion(t.referencedNames) } }
            let others = libraryLayer.withLock { $0.loaded.filter { $0.name != name } }
            let only = used.filter { n in lib.types[n] != nil && s.types[n] == nil && !others.contains { $0.types[n] != nil } }
            if !only.isEmpty {
                throw .invalidArgument(field: "name", message: "'\(name)' provides types in use (\(only.sorted().prefix(5).joined(separator: ", "))); pass force=true")
            }
        }
        perform([.setLibraries(current.filter { $0.name != name })], anchor: 0)
    }

    /// Result of `applyLibraries`.
    public struct LibraryApplyResult: Sendable {
        public var libraries: [String] = []
        public var signatures: [(name: String, address: Address, library: String)] = []
        public var globals: [(name: String, address: Address, library: String)] = []
        /// Import stubs no library has a prototype for.
        public var unmatched: [String] = []
        public var skippedExisting = 0
    }

    /// Load libraries and type the program's imports from them: prototypes on import stubs and
    /// thunks (their callers then show typed calls) and pointer types on import pointer slots
    /// (PE import address tables, GOT entries). Existing signatures and global types are kept
    /// unless `overwrite`. Everything is one undoable edit, recorded in the project.
    @discardableResult
    public func applyLibraries(_ refs: [TypeLibraryReference], overwrite: Bool = false) throws(SeeError) -> LibraryApplyResult {
        var libs: [LoadedTypeLibrary] = []
        for r in refs { libs.append(try Self.loadLibrary(r, target: libraryTarget)) }
        return applyLoaded(refs: refs, libs: libs, overwrite: overwrite)
    }

    func applyLoaded(refs: [TypeLibraryReference], libs: [LoadedTypeLibrary], overwrite: Bool, markAutoApplied: Bool = false) -> LibraryApplyResult {
        var r = LibraryApplyResult()
        r.libraries = libs.map(\.name)
        guard let program else { return r }
        let current = libraryReferences
        let newRefs = current + refs.filter { n in !current.contains { $0.name == n.name } }
        // Lookup order: the libraries being applied, then the ones already loaded.
        let order = libs + loadedLibraries.filter { l in !libs.contains { $0.name == l.name } }
        func lookup(_ name: String) -> (FunctionPrototype, String)? {
            for l in order { if let p = l.prototype(forImport: name) { return (p, l.name) } }
            return nil
        }
        var ops: [TypeArchiveOp] = []
        if newRefs != current { ops.append(.setLibraries(newRefs)) }
        let existingSigs = signatures()
        let existingGlobals = globals()
        var seen = Set<Address>()
        for f in program.functions() where f.kind != .normal {
            let name = f.importName ?? program.symbol(at: f.address)?.name ?? ""
            guard !name.isEmpty, !Self.excludedFromLibraries(name) else { continue }
            guard let (proto, lib) = lookup(name) else { r.unmatched.append(name); continue }
            if existingSigs[f.address] != nil, !overwrite { r.skippedExisting += 1; continue }
            var p = proto
            p.name = nil
            ops.append(.setSignature(f.address, p))
            r.signatures.append((name, f.address, lib))
            seen.insert(f.address)
        }
        for imp in program.image.imports where imp.site == .pointer && !seen.contains(imp.address) {
            guard !Self.excludedFromLibraries(imp.name), program.function(at: imp.address) == nil else { continue }
            var type: TypeRef?
            var lib = ""
            if let (proto, l) = lookup(imp.name) {
                var p = proto
                p.name = nil
                type = .pointer(.function(p))
                lib = l
            } else {
                for l in order {
                    for c in LoadedTypeLibrary.candidates(forImport: imp.name) {
                        if let g = l.globals[c] { type = .pointer(g); lib = l.name; break }
                    }
                    if type != nil { break }
                }
            }
            guard let type else { continue }
            if existingGlobals[imp.address] != nil, !overwrite { r.skippedExisting += 1; continue }
            let name = program.name(at: imp.address) ?? "PTR_" + Demangler.stripUnderscore(imp.name)
            ops.append(.setGlobal(imp.address, GlobalVariableType(type: type, name: name)))
            r.globals.append((imp.name, imp.address, lib))
        }
        if markAutoApplied {
            libraryLayer.withLock { $0.autoApplied = true }
        }
        if !ops.isEmpty {
            perform(ops, anchor: r.signatures.first?.address ?? 0)
        } else if markAutoApplied {
            persist()
        }
        return r
    }

    /// Names typed by other means: Objective-C sends are rendered by the decompiler's message
    /// support, which needs the stubs' prototypes left open.
    static func excludedFromLibraries(_ name: String) -> Bool {
        let n = name.hasPrefix("_") ? name.dropFirst() : Substring(name)
        return n.hasPrefix("objc_msgSend") || n.hasPrefix("objc_msgLookup")
    }

    // MARK: Auto-apply

    /// Apply the libraries that fit the binary (TypeLibraryCatalog.select), once per project.
    /// Runs at the end of auto-analysis when `autoApplyLibraries` is on.
    @discardableResult
    public func autoApplyTypeLibraries(force: Bool = false) -> LibraryApplyResult? {
        guard let program else { return nil }
        if !force, libraryLayer.withLock({ $0.autoApplied }) { return nil }
        let target = libraryTarget
        var refs: [TypeLibraryReference] = []
        var libs: [LoadedTypeLibrary] = []
        var issues: [String] = []
        for e in TypeLibraryCatalog.shared.select(for: program.image) {
            let ref = TypeLibraryReference(name: e.name, path: e.kind == .file ? e.path : nil)
            do throws(SeeError) {
                libs.append(try Self.loadLibrary(ref, target: target))
                refs.append(ref)
            } catch { issues.append("\(e.name): \(error.message)") }
        }
        let result = applyLoaded(refs: refs, libs: libs, overwrite: false, markAutoApplied: true)
        if !issues.isEmpty { libraryLayer.withLock { $0.issues += issues } }
        return result
    }

    static func registerLibraryAutoApply() {
        Analyzer.registerPostAnalysisPass(name: "type-libraries", message: "applying type libraries") { program in
            guard let archive = TypeArchive.existing(for: program), archive.autoApplyLibraries else { return }
            archive.autoApplyTypeLibraries()
        }
    }
}
