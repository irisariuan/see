public import Foundation

/// How a file packages its code.
public enum JSBundleFormat: String, Sendable, Codable {
    case script, commonjs, esm
    case webpack4, webpack5, webpackChunk = "webpack-chunk"
    case esbuild, rollup, vite, browserify
    public var isBundle: Bool { ![.script, .commonjs, .esm].contains(self) }
}

public enum JSDependencyKind: String, Sendable, Codable {
    case require, `import`, dynamicImport = "dynamic-import", reexport, bundleRequire = "bundle-require", lazy
}

/// One edge of the module graph.
public struct JSDependency: Sendable, Codable, Hashable {
    /// As written: "./util", "electron", or a bundle module id ("123").
    public var specifier: String
    public var kind: JSDependencyKind
    /// The target module id, when it is part of the project.
    public var resolved: String?
    /// Byte offset of the call or import in the file.
    public var offset: Int
    /// Not part of the project: a Node built-in, `electron`, or an unresolved package.
    public var external: Bool { resolved == nil }
}

/// A module: a whole file, or one module recovered from a bundle.
public final class JSModule: @unchecked Sendable {
    /// Unique in the project: the file path, or "path#key" for bundle modules.
    public let id: String
    /// Key inside the bundle ("123", "./src/a.js"), nil for file modules.
    public let key: String?
    /// Best-known name: original path from the bundle, a source map, or the file path.
    public var name: String
    public let file: String
    public let format: JSBundleFormat
    /// Byte range in the file (the module function for bundle modules).
    public let start: Int
    public let end: Int
    /// The module's code: Program for files, the module function (or section) for bundles.
    public unowned let node: JSNode
    public var dependencies: [JSDependency] = []
    public var exports: [String] = []
    /// Names of the module wrapper parameters (module, exports, require) for bundle modules.
    public var wrapperParams: [String] = []
    /// For section modules (esbuild scope hoisting): the top-level statements that belong to it.
    public var statements: [JSNode] = []
    /// Module ids that depend on this one (filled by the graph pass).
    public var dependents: [String] = []

    init(id: String, key: String?, name: String, file: String, format: JSBundleFormat, start: Int, end: Int, node: JSNode) {
        self.id = id
        self.key = key
        self.name = name
        self.file = file
        self.format = format
        self.start = start
        self.end = end
        self.node = node
    }

    public func contains(_ offset: Int) -> Bool { offset >= start && offset < end }
}

/// One parsed file with its scopes, modules and source map.
public final class JSFile: @unchecked Sendable {
    public let path: String
    public let parse: JSParseResult
    public let scopes: JSScopeAnalysis
    public internal(set) var format: JSBundleFormat = .script
    public internal(set) var modules: [JSModule] = [] {
        didSet { sortedModules = modules.sorted { $0.start < $1.start } }
    }
    public internal(set) var sourceMap: JSSourceMap?
    public internal(set) var sourceMapURL: String?
    public internal(set) var sourceMapError: String?
    /// Lazily computed beautified text.
    private var beautifiedCache: JSBeautified?
    private let lock = NSLock()

    init(path: String, parse: JSParseResult) {
        self.path = path
        self.parse = parse
        self.scopes = JSScopeAnalysis.analyze(parse.program)
    }

    public var bytes: [UInt8] { parse.bytes }
    public var size: Int { parse.bytes.count }

    public var beautified: JSBeautified {
        lock.lock()
        defer { lock.unlock() }
        if let b = beautifiedCache { return b }
        let b = JSBeautifier.beautify(parse.bytes)
        beautifiedCache = b
        return b
    }

    /// The innermost module containing an offset.
    public func module(at offset: Int) -> JSModule? {
        let ms = sortedModules
        var lo = 0, hi = ms.count
        while lo < hi { let mid = (lo + hi) / 2; if ms[mid].start <= offset { lo = mid + 1 } else { hi = mid } }
        var best: JSModule?
        var i = lo - 1
        var scanned = 0
        // Modules rarely nest more than a level or two: look back a bounded distance for the innermost container.
        while i >= 0, scanned < 64 {
            let m = ms[i]
            if m.contains(offset), best.map({ (m.end - m.start) < ($0.end - $0.start) }) ?? true { best = m }
            i -= 1
            scanned += 1
        }
        return best ?? modules.first
    }
    private var sortedModules: [JSModule] = []

    public func position(_ offset: Int) -> JSPosition { parse.position(offset) }

    /// Heuristic: a minified file has long lines.
    public var looksMinified: Bool {
        let lines = parse.lines.lineCount
        return size > 2000 && size / max(1, lines) > 250
    }
}
