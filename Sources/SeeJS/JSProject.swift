public import Foundation

/// A set of JavaScript files analysed together: parsed files, recovered modules, the resolved
/// module graph, source maps, and (lazily) symbols and the Electron IPC map.
public final class JSProject: @unchecked Sendable {
    public let provider: any JSFileProvider
    public let files: [JSFile]
    public let modules: [JSModule]
    public let moduleByID: [String: JSModule]
    public let fileByPath: [String: JSFile]
    /// package.json files by directory ("" for the root).
    public let packages: [String: [String: Any]]
    /// Files skipped (too large, unreadable).
    public let skipped: [String: String]
    public let parseSeconds: Double
    private let lock = NSLock()
    private var ipcCache: JSIPCMap?

    public static let maxFileSize = 64 << 20

    /// Parse and analyse everything the provider offers (runs on a large-stack thread).
    public static func open(_ provider: any JSFileProvider) -> JSProject {
        JSStack.run { JSProject(provider: provider) }
    }

    /// Async variant of `open`: suspends instead of blocking the calling thread.
    public static func load(_ provider: any JSFileProvider) async -> JSProject {
        await JSStack.run { JSProject(provider: provider) }
    }

    public static func open(path: String, includeNodeModules: Bool = false) throws -> JSProject {
        open(try DirectoryFileProvider(path: path, includeNodeModules: includeNodeModules))
    }

    init(provider: any JSFileProvider) {
        self.provider = provider
        let start = Date()
        var files: [JSFile] = []
        var skipped: [String: String] = [:]
        var packages: [String: [String: Any]] = [:]
        let paths = provider.paths()
        for p in paths where (p as NSString).lastPathComponent == "package.json" {
            if let d = provider.data(at: p), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { packages[JSFiles.directory(of: p)] = o }
        }
        let scripts = paths.filter(JSFiles.isScript)
        // Parse files in parallel, each on its own large-stack thread.
        let results = Self.parseAll(scripts, provider)
        for (p, r) in zip(scripts, results) {
            switch r {
            case .success(let f): files.append(f)
            case .failure(let e): skipped[p] = e.description
            case nil: skipped[p] = "unreadable"
            }
        }
        for f in files {
            JSBundles.recover(f)
            let sm = JSSourceMap.load(for: f.path, comments: f.parse.comments, provider: provider)
            f.sourceMap = sm.map
            f.sourceMapURL = sm.url
            f.sourceMapError = sm.error
        }
        self.files = files
        self.skipped = skipped
        self.packages = packages
        let mods = files.flatMap(\.modules)
        modules = mods
        moduleByID = Dictionary(mods.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        fileByPath = Dictionary(uniqueKeysWithValues: files.map { ($0.path, $0) })
        parseSeconds = Date().timeIntervalSince(start)
        resolveGraph()
    }

    enum ParseFailure: Error, CustomStringConvertible {
        case tooLarge(Int)
        var description: String { switch self { case .tooLarge(let n): "file too large (\(n) bytes)" } }
    }

    static func parseAll(_ paths: [String], _ provider: any JSFileProvider) -> [Result<JSFile, ParseFailure>?] {
        let out = UnsafeMutableBufferPointer<Result<JSFile, ParseFailure>?>.allocate(capacity: paths.count)
        out.initialize(repeating: nil)
        defer { out.deallocate() }
        let group = DispatchGroup()
        let width = max(1, min(ProcessInfo.processInfo.activeProcessorCount, 8))
        let next = NSLock()
        var cursor = 0
        nonisolated(unsafe) let buffer = out
        for _ in 0..<width {
            group.enter()
            let t = Thread {
                while true {
                    next.lock()
                    let i = cursor
                    cursor += 1
                    next.unlock()
                    guard i < paths.count else { break }
                    guard let data = provider.data(at: paths[i]) else { continue }
                    if data.count > maxFileSize { buffer[i] = .failure(.tooLarge(data.count)); continue }
                    let r = JSParser.parse([UInt8](data))
                    buffer[i] = .success(JSFile(path: paths[i], parse: r))
                }
                group.leave()
            }
            t.stackSize = JSStack.stackSize
            t.start()
        }
        group.wait()
        return Array(out)
    }

    // MARK: Graph

    func resolveGraph() {
        // Bundle module ids are global within a webpack build: index keys by format family.
        var bundleKeys: [String: [JSModule]] = [:]
        for m in modules { if let k = m.key { bundleKeys[k, default: []].append(m) } }
        for m in modules {
            for i in m.dependencies.indices where m.dependencies[i].resolved == nil {
                let d = m.dependencies[i]
                if d.kind == .bundleRequire || d.kind == .lazy {
                    let candidates = bundleKeys[d.specifier] ?? []
                    m.dependencies[i].resolved = (candidates.first { $0.file == m.file } ?? candidates.first)?.id
                } else {
                    m.dependencies[i].resolved = resolveSpecifier(d.specifier, from: m.file)
                }
            }
        }
        for m in modules {
            for d in m.dependencies { if let r = d.resolved, let t = moduleByID[r], !t.dependents.contains(m.id) { t.dependents.append(m.id) } }
        }
    }

    static let extensions = ["", ".js", ".mjs", ".cjs", ".jsx", "/index.js", "/index.mjs", "/index.cjs"]

    /// Node-style resolution inside the project: relative paths, then node_modules packages.
    public func resolveSpecifier(_ spec: String, from file: String) -> String? {
        if spec.hasPrefix("./") || spec.hasPrefix("../") || spec == "." || spec == ".." {
            return resolvePath(JSFiles.join(JSFiles.directory(of: file), spec))
        }
        if spec.hasPrefix("/") { return resolvePath(JSFiles.normalize(spec)) }
        if spec.hasPrefix("node:") || spec.contains(":") { return nil }
        // Bare specifier: walk up looking for node_modules/<pkg>.
        var dir = JSFiles.directory(of: file)
        while true {
            let base = dir.isEmpty ? "node_modules/\(spec)" : "\(dir)/node_modules/\(spec)"
            if let r = resolvePath(base) { return r }
            if dir.isEmpty { break }
            dir = JSFiles.directory(of: dir)
        }
        return nil
    }

    func resolvePath(_ base: String) -> String? {
        if let pkg = packages[base], let main = (pkg["main"] as? String) ?? (pkg["module"] as? String) {
            for e in Self.extensions { let c = JSFiles.join(base, main) + e; if fileByPath[c] != nil { return c } }
        }
        for e in Self.extensions { let c = base + e; if fileByPath[c] != nil { return c } }
        return nil
    }

    // MARK: Lookup

    public func file(_ path: String) -> JSFile? { fileByPath[path] ?? files.first { $0.path.hasSuffix("/" + path) } }

    /// A module by id, key, or name (exact, then suffix).
    public func module(named q: String) -> JSModule? {
        if let m = moduleByID[q] { return m }
        if let m = modules.first(where: { $0.name == q || $0.key == q }) { return m }
        return modules.first { $0.name.hasSuffix(q) || $0.id.hasSuffix(q) }
    }

    /// Electron IPC channels, linked across processes, and dangerous sinks.
    public var ipc: JSIPCMap {
        lock.lock()
        defer { lock.unlock() }
        if let c = ipcCache { return c }
        let m = JSIPCMap.build(self)
        ipcCache = m
        return m
    }

    /// The `main` entry of the root package.json (the Electron main process script).
    public var mainEntry: String? {
        guard let main = packages[""]?["main"] as? String else { return nil }
        return resolvePath(JSFiles.normalize(main))
    }
}
