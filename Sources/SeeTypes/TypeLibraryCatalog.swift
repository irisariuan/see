public import Foundation
public import SeeCore
public import SeeLoaders
import Synchronization

/// The type libraries See knows about, and where their contents come from:
///
/// - **SDK** libraries (libc/POSIX, pthread, dispatch, the Objective-C runtime, CoreFoundation,
///   CommonCrypto, Security) are generated from the macOS SDK installed on this Mac, the first
///   time they are needed, and cached in `cacheDirectory`. Apple's headers are never
///   redistributed with See. Without an SDK, `darwin-core` (See's own curated declarations)
///   stands in for libc.
/// - **Bundled** libraries (Linux glibc, the Windows API core) are declarations written for See
///   (TypeLibrarySources+*.swift), compiled on first use and cached the same way.
/// - **Installed** libraries: `.seetil` files in `userDirectory` (`see til install`) or in a
///   directory named by `$SEE_TYPE_LIBRARY_PATH`.
public final class TypeLibraryCatalog: @unchecked Sendable {
    public static let shared = TypeLibraryCatalog()

    public enum Kind: String, Sendable, Codable {
        /// Generated from the macOS SDK on this machine.
        case sdk
        /// Declarations shipped with See.
        case bundled
        /// A `.seetil` file.
        case file
    }

    public struct Entry: Sendable, Hashable, Identifiable {
        public var name: String
        public var title: String
        public var platform: TypeLibraryFile.Platform
        public var modules: [String]
        public var kind: Kind
        /// For `.file` entries.
        public var path: String?
        /// Applied automatically to binaries of the platform even when no module matches
        /// (the C library: every program links it, often through a re-export).
        public var always: Bool
        public var id: String { name }
        var recipe: TypeLibraryBuilder.Recipe?
    }

    private struct State {
        var extra: [String: Entry] = [:]
        var loaded: [String: LoadedTypeLibrary] = [:]
        var failures: [String: String] = [:]
    }
    private let state = Mutex(State())
    /// Serializes builds so two threads never generate the same library twice.
    private let buildLock = NSLock()

    /// Bump when the builder or the bundled declarations change in a way that alters output.
    static let builderRevision = 2

    public init() {}

    // MARK: Locations

    /// Generated libraries (`$SEE_TYPE_LIBRARY_CACHE`, else ~/Library/Caches/See/TypeLibraries).
    public static var cacheDirectory: URL? {
        if let env = ProcessInfo.processInfo.environment["SEE_TYPE_LIBRARY_CACHE"], !env.isEmpty {
            return URL(fileURLWithPath: (env as NSString).expandingTildeInPath, isDirectory: true)
        }
        return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first?
            .appendingPathComponent("See/TypeLibraries", isDirectory: true)
    }

    /// Libraries installed by the user (~/Library/Application Support/See/TypeLibraries).
    public static var userDirectory: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("See/TypeLibraries", isDirectory: true)
    }

    static var searchDirectories: [URL] {
        var dirs: [URL] = []
        if let env = ProcessInfo.processInfo.environment["SEE_TYPE_LIBRARY_PATH"] {
            for p in env.split(separator: ":") where !p.isEmpty {
                dirs.append(URL(fileURLWithPath: (String(p) as NSString).expandingTildeInPath, isDirectory: true))
            }
        }
        if let u = userDirectory { dirs.append(u) }
        return dirs
    }

    // MARK: Entries

    /// Every known library: built-in recipes, then installed `.seetil` files and files
    /// registered in this process (a file whose name matches a recipe replaces it).
    public func entries() -> [Entry] {
        var byName: [String: Entry] = [:]
        var order: [String] = []
        func add(_ e: Entry) {
            if byName[e.name] == nil { order.append(e.name) }
            byName[e.name] = e
        }
        for e in Self.recipeEntries { add(e) }
        for dir in Self.searchDirectories {
            let files = (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
            for f in files.sorted(by: { $0.path < $1.path }) where f.pathExtension == TypeLibraryFile.fileExtension {
                if let e = Self.fileEntry(f) { add(e) }
            }
        }
        for e in state.withLock({ $0.extra.values.sorted { $0.name < $1.name } }) { add(e) }
        return order.compactMap { byName[$0] }
    }

    public func entry(named name: String) -> Entry? { entries().first { $0.name == name } }

    /// Read a `.seetil` file's header as a catalog entry (nil when it does not decode).
    static func fileEntry(_ url: URL) -> Entry? {
        guard let f = try? TypeLibraryFile.read(from: url) else { return nil }
        return Entry(name: f.name, title: f.title, platform: f.platform, modules: f.modules, kind: .file, path: url.path, always: false)
    }

    /// Make a `.seetil` file known to this process (e.g. `load_type_library path=…`). Returns its entry.
    @discardableResult
    public func register(file url: URL) throws(SeeError) -> Entry {
        let f = try TypeLibraryFile.read(from: url)
        let e = Entry(name: f.name, title: f.title, platform: f.platform, modules: f.modules, kind: .file, path: url.path, always: false)
        state.withLock { s in
            s.extra[f.name] = e
            s.loaded = s.loaded.filter { !$0.key.hasPrefix(f.name + "#") }
        }
        return e
    }

    /// Copy a `.seetil` file into `userDirectory` so every session finds it.
    @discardableResult
    public func install(file url: URL) throws(SeeError) -> URL {
        let f = try TypeLibraryFile.read(from: url)
        guard let dir = Self.userDirectory else { throw .capabilityUnavailable("no Application Support directory") }
        let dest = dir.appendingPathComponent("\(f.name).\(TypeLibraryFile.fileExtension)")
        try f.write(to: dest)
        state.withLock { s in s.loaded = s.loaded.filter { !$0.key.hasPrefix(f.name + "#") } }
        return dest
    }

    // MARK: Loading

    /// The library's variant for `target`: from memory, the disk cache, a `.seetil` file, or
    /// built now (SDK and bundled recipes; the first build of an SDK library takes a moment).
    public func load(_ name: String, target: PreprocessorOptions.Target) throws(SeeError) -> LoadedTypeLibrary {
        let key = "\(name)#\(target.rawValue)"
        if let l = state.withLock({ $0.loaded[key] }) { return l }
        guard let entry = entry(named: name) else {
            throw .notFound("no type library named '\(name)'; see list_type_libraries")
        }
        buildLock.lock()
        defer { buildLock.unlock() }
        if let l = state.withLock({ $0.loaded[key] }) { return l }
        let file = try contents(of: entry, target: target)
        guard let v = file.variant(for: target) else {
            throw .notFound("type library '\(name)' has no variant for \(target.rawValue) (has \(file.variants.map(\.target).joined(separator: ", ")))")
        }
        let l = LoadedTypeLibrary(file: file, variant: v)
        state.withLock { $0.loaded[key] = l }
        return l
    }

    /// Whether `load` would succeed without building (cached or a file).
    public func isAvailableWithoutBuilding(_ name: String, target: PreprocessorOptions.Target) -> Bool {
        if state.withLock({ $0.loaded["\(name)#\(target.rawValue)"] }) != nil { return true }
        guard let e = entry(named: name) else { return false }
        if e.kind == .file { return true }
        guard let r = e.recipe, let url = cacheURL(r, target: target) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    private func contents(of entry: Entry, target: PreprocessorOptions.Target) throws(SeeError) -> TypeLibraryFile {
        if entry.kind == .file, let p = entry.path { return try TypeLibraryFile.read(from: URL(fileURLWithPath: p)) }
        guard var recipe = entry.recipe else { throw .notFound("type library '\(entry.name)' has no source") }
        if recipe.useSDK, DarwinSDK.path() == nil {
            throw .capabilityUnavailable("type library '\(entry.name)' is generated from the macOS SDK, which is not installed (xcode-select --install)")
        }
        recipe.targets = recipe.targets.contains(target) ? [target] : Array(recipe.targets.prefix(1))
        let cache = cacheURL(recipe, target: target)
        if let cache, let f = try? TypeLibraryFile.read(from: cache) { return f }
        var built = try TypeLibraryBuilder.build(recipe).library
        if recipe.useSDK { Self.fillParameterNames(&built) }
        if let cache {
            // Drop files of the same library and target built from older sources or SDKs.
            let prefix = "\(recipe.name)-\(target.rawValue)-"
            let dir = cache.deletingLastPathComponent()
            for f in (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? [] where f.hasPrefix(prefix) && f != cache.lastPathComponent {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(f))
            }
            try? built.write(to: cache)
        }
        return built
    }

    /// SDK headers often leave parameters unnamed (`int open(const char *, int, ...)`). Name
    /// them from See's own declarations of the same function (darwin-core, then glibc) when the
    /// parameter counts agree; types always come from the SDK.
    static func fillParameterNames(_ file: inout TypeLibraryFile) {
        let sources: [[String: FunctionPrototype]] = [TypeLibrary.darwin(.lp64).functions, glibcNames]
        for vi in file.variants.indices {
            for fi in file.variants[vi].functions.indices {
                var f = file.variants[vi].functions[fi]
                guard let name = f.name, f.parameters.contains(where: { ($0.name ?? "").isEmpty || $0.name!.hasPrefix("__") }) else { continue }
                for src in sources {
                    guard let named = src[name], named.parameters.count == f.parameters.count else { continue }
                    for pi in f.parameters.indices {
                        let n = f.parameters[pi].name ?? ""
                        if n.isEmpty || n.hasPrefix("__"), let better = named.parameters[pi].name, !better.isEmpty { f.parameters[pi].name = better }
                    }
                    break
                }
                file.variants[vi].functions[fi] = f
            }
        }
    }

    /// Parameter names from the glibc declarations (POSIX names, shared with Darwin).
    static let glibcNames: [String: FunctionPrototype] = {
        guard let e = recipeEntries.first(where: { $0.name == "glibc" }), var r = e.recipe else { return [:] }
        r.targets = [.arm64]
        guard let v = (try? TypeLibraryBuilder.build(r))?.library.variants.first else { return [:] }
        return Dictionary(v.functions.compactMap { f in f.name.map { ($0, f) } }, uniquingKeysWith: { a, _ in a })
    }()

    func cacheURL(_ recipe: TypeLibraryBuilder.Recipe, target: PreprocessorOptions.Target) -> URL? {
        guard let dir = Self.cacheDirectory else { return nil }
        var h: UInt64 = 0xcbf2_9ce4_8422_2325
        func mix(_ s: String) { for b in s.utf8 { h = (h ^ UInt64(b)) &* 0x100_0000_01b3 }; h = (h ^ 0xff) &* 0x100_0000_01b3 }
        mix("\(Self.builderRevision)")
        mix(recipe.source)
        mix(recipe.defines.joined(separator: ","))
        mix(recipe.onlyFiles.joined(separator: ","))
        if recipe.useSDK { mix(Self.sdkIdentity() ?? "") }
        let file = "\(recipe.name)-\(target.rawValue)-\(String(h, radix: 16)).\(TypeLibraryFile.fileExtension)"
        return dir.appendingPathComponent(file)
    }

    /// Path and version of the SDK, so a new SDK regenerates the libraries.
    static func sdkIdentity() -> String? {
        guard let p = DarwinSDK.path() else { return nil }
        let real = URL(fileURLWithPath: p).resolvingSymlinksInPath().path
        var version = ""
        if let d = try? Data(contentsOf: URL(fileURLWithPath: real).appendingPathComponent("SDKSettings.json")),
           let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            version = (o["Version"] as? String) ?? ""
        }
        return "\(real)@\(version)"
    }

    static func sdkVersion() -> String {
        sdkIdentity().flatMap { $0.split(separator: "@").last.map(String.init) } ?? "?"
    }

    // MARK: Selection

    /// The libraries that fit a binary: its platform's libraries whose modules it links, plus
    /// the platform's C library. On macOS, SDK libraries are used when the SDK is installed and
    /// `darwin-core` otherwise.
    public func select(for image: LoadedImage) -> [Entry] {
        let platform = Self.platform(of: image)
        guard platform != .any else { return [] }
        let linked = Set(image.libraries.map(Self.moduleKey) + image.imports.compactMap(\.library).map(Self.moduleKey))
        let sdk = DarwinSDK.path() != nil
        var out: [Entry] = []
        for e in entries() where e.platform == platform {
            if e.kind == .sdk, !sdk { continue }
            if e.name == "darwin-core", sdk { continue }
            if e.always || e.modules.contains(where: { linked.contains(Self.moduleKey($0)) }) { out.append(e) }
        }
        return out
    }

    public static func platform(of image: LoadedImage) -> TypeLibraryFile.Platform {
        switch image.format {
        case .machO: .macos
        case .pe: .windows
        case .elf: .linux
        default: .any
        }
    }

    /// Compare modules by file name, case-insensitively and without version suffixes:
    /// `/usr/lib/libSystem.B.dylib` → `libsystem`, `KERNEL32.dll` → `kernel32`,
    /// `libc.so.6` → `libc`, `…/CoreFoundation.framework/Versions/A/CoreFoundation` → `corefoundation`.
    public static func moduleKey(_ module: String) -> String {
        var n = (module as NSString).lastPathComponent.lowercased()
        if let r = n.range(of: ".so") { n = String(n[..<r.lowerBound]) }
        for ext in [".dylib", ".dll", ".drv", ".sys", ".exe", ".tbd"] where n.hasSuffix(ext) { n = String(n.dropLast(ext.count)) }
        if n.hasSuffix(".a") || n.hasSuffix(".b") { n = String(n.dropLast(2)) }  // libobjc.A, libSystem.B
        return n
    }
}
