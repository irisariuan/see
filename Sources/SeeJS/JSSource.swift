public import Foundation

/// Where JavaScript files come from. A folder on disk, an in-memory set (tests), or a container
/// such as an ASAR archive: an adapter only has to list paths and return bytes.
public protocol JSFileProvider: Sendable {
    /// Short description shown in results ("folder /x/app", "asar app.asar").
    var displayName: String { get }
    /// All file paths, relative, '/'-separated, sorted.
    func paths() -> [String]
    /// The bytes of one file, or nil if it does not exist.
    func data(at path: String) -> Data?
}

extension JSFileProvider {
    public func text(at path: String) -> String? {
        guard let d = data(at: path) else { return nil }
        return String(decoding: d, as: UTF8.self)
    }
    public func exists(_ path: String) -> Bool { paths().contains(path) }
}

/// Files of a folder (recursively) or a single file. `node_modules` is included only on request,
/// since Electron apps ship large dependency trees.
public struct DirectoryFileProvider: JSFileProvider {
    public let root: URL
    public let isSingleFile: Bool
    private let list: [String]

    public init(path: String, includeNodeModules: Bool = false, maxFiles: Int = 20_000) throws {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else {
            throw JSError.io("no such file or folder: \(path)")
        }
        if !isDir.boolValue {
            root = url.deletingLastPathComponent()
            isSingleFile = true
            list = [url.lastPathComponent]
            return
        }
        root = url
        isSingleFile = false
        var found: [String] = []
        let base = url.path.hasSuffix("/") ? url.path : url.path + "/"
        if let e = FileManager.default.enumerator(at: url, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsHiddenFiles]) {
            for case let f as URL in e {
                if !includeNodeModules, f.lastPathComponent == "node_modules" { e.skipDescendants(); continue }
                guard (try? f.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { continue }
                let p = f.standardizedFileURL.path
                guard p.hasPrefix(base), JSFiles.isRelevant(p) else { continue }
                found.append(String(p.dropFirst(base.count)))
                if found.count >= maxFiles { break }
            }
        }
        list = found.sorted()
    }

    public var displayName: String { isSingleFile ? root.appendingPathComponent(list[0]).path : "folder \(root.path)" }
    public func paths() -> [String] { list }
    public func data(at path: String) -> Data? {
        try? Data(contentsOf: root.appendingPathComponent(path))
    }
}

/// In-memory files (tests, editors, and adapters that already hold the bytes).
public struct MemoryFileProvider: JSFileProvider {
    public let displayName: String
    public let files: [String: Data]
    public init(_ files: [String: String], name: String = "memory") {
        self.files = files.mapValues { Data($0.utf8) }
        displayName = name
    }
    public init(data: [String: Data], name: String) {
        files = data
        displayName = name
    }
    public func paths() -> [String] { files.keys.sorted() }
    public func data(at path: String) -> Data? { files[path] }
}

/// Maps an input path to a provider. Folders and plain files are built in; containers (an ASAR
/// archive, a zip) register a factory that returns a provider for paths they recognise.
public enum JSProviderRegistry {
    public typealias Factory = @Sendable (_ path: String, _ includeNodeModules: Bool) throws -> (any JSFileProvider)?
    nonisolated(unsafe) private static var factories: [Factory] = []
    private static let lock = NSLock()

    public static func register(_ factory: @escaping Factory) {
        lock.lock(); defer { lock.unlock() }
        factories.append(factory)
    }

    public static func provider(for path: String, includeNodeModules: Bool = false) throws -> any JSFileProvider {
        lock.lock()
        let fs = factories
        lock.unlock()
        for f in fs { if let p = try f(path, includeNodeModules) { return p } }
        return try DirectoryFileProvider(path: path, includeNodeModules: includeNodeModules)
    }
}

public enum JSFiles {
    static let scriptExtensions: Set<String> = ["js", "mjs", "cjs", "jsx"]
    /// Scripts plus the files analysis reads beside them (source maps, package.json).
    public static func isRelevant(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        if name == "package.json" { return true }
        let ext = (path as NSString).pathExtension.lowercased()
        return scriptExtensions.contains(ext) || ext == "map"
    }
    public static func isScript(_ path: String) -> Bool {
        scriptExtensions.contains((path as NSString).pathExtension.lowercased())
    }

    /// Normalise "a/./b/../c" to "a/c". Leading ".." segments are kept.
    public static func normalize(_ path: String) -> String {
        var out: [Substring] = []
        for part in path.split(separator: "/", omittingEmptySubsequences: true) {
            if part == "." { continue }
            if part == "..", let last = out.last, last != ".." { out.removeLast(); continue }
            out.append(part)
        }
        return out.joined(separator: "/")
    }

    public static func directory(of path: String) -> String {
        guard let i = path.lastIndex(of: "/") else { return "" }
        return String(path[..<i])
    }

    public static func join(_ dir: String, _ rel: String) -> String {
        dir.isEmpty ? normalize(rel) : normalize(dir + "/" + rel)
    }
}

public enum JSError: Error, CustomStringConvertible, Sendable {
    case io(String)
    case syntax(String, offset: Int)
    public var description: String {
        switch self {
        case .io(let m): m
        case .syntax(let m, let o): "\(m) at offset \(o)"
        }
    }
}

/// A position as 1-based line and 0-based column (UTF-8 bytes), the way editors and source maps report them.
public struct JSPosition: Sendable, Hashable, Codable, CustomStringConvertible {
    public var line: Int
    public var column: Int
    public init(line: Int, column: Int) { self.line = line; self.column = column }
    public var description: String { "\(line):\(column)" }
}

/// Maps UTF-8 byte offsets to line/column and back.
public struct JSLineIndex: Sendable {
    /// Byte offset of the start of each line.
    public let lineStarts: [Int]
    public let length: Int

    public init(_ bytes: [UInt8]) {
        var starts = [0]
        var i = 0
        let n = bytes.count
        while i < n {
            let c = bytes[i]
            if c == 0x0A { starts.append(i + 1) }
            else if c == 0x0D { if i + 1 < n, bytes[i + 1] == 0x0A { i += 1 }; starts.append(i + 1) }
            else if c == 0xE2, i + 2 < n, bytes[i + 1] == 0x80, bytes[i + 2] == 0xA8 || bytes[i + 2] == 0xA9 { i += 2; starts.append(i + 1) }
            i += 1
        }
        lineStarts = starts
        length = n
    }

    public func position(of offset: Int) -> JSPosition {
        var lo = 0, hi = lineStarts.count - 1
        while lo < hi {
            let mid = (lo + hi + 1) / 2
            if lineStarts[mid] <= offset { lo = mid } else { hi = mid - 1 }
        }
        return JSPosition(line: lo + 1, column: offset - lineStarts[lo])
    }

    public func offset(of p: JSPosition) -> Int {
        let l = max(1, min(p.line, lineStarts.count)) - 1
        return min(length, lineStarts[l] + max(0, p.column))
    }

    public var lineCount: Int { lineStarts.count }
}
