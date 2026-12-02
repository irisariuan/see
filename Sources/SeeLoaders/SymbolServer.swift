public import SeeCore
public import Foundation

// Symbol servers: fetch PDBs (Microsoft symsrv protocol) and ELF debug info (debuginfod) for
// a binary, keeping them in a local cache that the PDB and DWARF locators search. Network
// access is opt-in: nothing is requested unless the user enabled a server (in settings, in
// `_NT_SYMBOL_PATH`/`DEBUGINFOD_URLS` for the CLI, or by passing one explicitly).

/// One symbol store: a symsrv HTTP(S) server or directory, or a debuginfod server.
public struct SymbolServer: Sendable, Hashable, Codable, Identifiable {
    public enum Kind: String, Sendable, Codable, CaseIterable {
        /// Microsoft symbol server layout: `<name>/<GUID><age>/<name>` (PE/PDB).
        case symsrv
        /// debuginfod: `buildid/<id>/debuginfo` (ELF).
        case debuginfod
    }
    public var id = UUID()
    public var kind: Kind
    /// http(s):// or file:// URL, or a local directory path.
    public var url: String
    /// Downstream store for files fetched from this server (`srv*<cache>*<url>`); nil uses the
    /// shared cache.
    public var cache: String?
    public var enabled: Bool

    public init(kind: Kind, url: String, cache: String? = nil, enabled: Bool = true) {
        self.kind = kind
        self.url = url
        self.cache = cache
        self.enabled = enabled
    }

    public static func == (a: Self, b: Self) -> Bool {
        a.kind == b.kind && a.url == b.url && a.cache == b.cache && a.enabled == b.enabled
    }
    public func hash(into h: inout Hasher) { h.combine(kind); h.combine(url); h.combine(cache); h.combine(enabled) }

    /// Whether requests go over the network (not a local directory or file:// URL).
    public var isRemote: Bool {
        let l = url.lowercased()
        return l.hasPrefix("http://") || l.hasPrefix("https://")
    }

    /// Microsoft's public symbol server.
    public static let microsoftURL = "https://msdl.microsoft.com/download/symbols"
}

/// `_NT_SYMBOL_PATH` and `DEBUGINFOD_URLS` parsing.
public enum SymbolPath {
    /// Parses a `_NT_SYMBOL_PATH`-style string: `;`-separated `srv*[cache*]url`,
    /// `symsrv*symsrv.dll*[cache*]url`, `cache*dir` and plain directories. A `cache*dir` entry
    /// is searched itself and becomes the downstream store of later `srv*url` entries without
    /// one. Every parsed server is enabled.
    public static func parse(_ text: String) -> [SymbolServer] {
        var out: [SymbolServer] = []
        var defaultCache: String?
        for raw in text.split(separator: ";") {
            let entry = raw.trimmingCharacters(in: .whitespaces)
            guard !entry.isEmpty else { continue }
            var parts = entry.split(separator: "*", omittingEmptySubsequences: false).map { String($0).trimmingCharacters(in: .whitespaces) }
            let head = parts[0].lowercased()
            if head == "srv" || head == "symsrv" {
                parts.removeFirst()
                if head == "symsrv", !parts.isEmpty { parts.removeFirst() } // symsrv.dll
                parts.removeAll { $0.isEmpty }
                guard let url = parts.popLast() else { continue }
                // srv*c1*c2*url: the store nearest the server (last cache) is where files land.
                let cache = parts.last ?? defaultCache
                out.append(SymbolServer(kind: .symsrv, url: url, cache: cache))
            } else if head == "cache" {
                let dir = parts.dropFirst().first { !$0.isEmpty }
                if let dir {
                    defaultCache = dir
                    out.append(SymbolServer(kind: .symsrv, url: dir))
                }
            } else {
                out.append(SymbolServer(kind: .symsrv, url: entry))
            }
        }
        return out
    }

    /// Formats symsrv servers back into `_NT_SYMBOL_PATH` form.
    public static func format(_ servers: [SymbolServer]) -> String {
        servers.filter { $0.kind == .symsrv }.map { s in
            if !s.isRemote && !s.url.lowercased().hasPrefix("file:") && s.cache == nil { return s.url }
            return (["srv"] + (s.cache.map { [$0] } ?? []) + [s.url]).joined(separator: "*")
        }.joined(separator: ";")
    }

    /// Parses `DEBUGINFOD_URLS` (whitespace-separated URLs).
    public static func parseDebuginfod(_ text: String) -> [SymbolServer] {
        text.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).map { SymbolServer(kind: .debuginfod, url: String($0)) }
    }

    /// Servers configured by `_NT_SYMBOL_PATH` and `DEBUGINFOD_URLS`.
    public static func environmentServers(_ env: [String: String] = ProcessInfo.processInfo.environment) -> [SymbolServer] {
        parse(env["_NT_SYMBOL_PATH"] ?? "") + parse(env["_NT_ALT_SYMBOL_PATH"] ?? "") + parseDebuginfod(env["DEBUGINFOD_URLS"] ?? "")
    }
}

/// What to fetch for a binary.
public enum SymbolRequest: Sendable, Hashable, CustomStringConvertible {
    /// A PDB: file name from the CodeView record and the symsrv key (`GUID` without dashes +
    /// age in hex, or the NB10 signature + age).
    case pdb(name: String, key: String)
    /// ELF separate debug info by GNU build id (lowercase hex).
    case buildID(String)

    /// The request for `image`: its CodeView record (PE) or build id (ELF). nil when the binary
    /// has neither, or the recorded name is not a plain file name.
    public static func forImage(_ image: LoadedImage) -> SymbolRequest? {
        switch image.format {
        case .pe:
            guard let cv = PELoader.debugHeaders(file: image.file)?.codeView else { return nil }
            return pdb(codeView: cv)
        case .elf:
            return image.uuid.flatMap(buildID(hex:))
        default:
            return nil
        }
    }

    public static func pdb(codeView cv: PELoader.CodeViewRecord) -> SymbolRequest? {
        let name = cv.path.split(whereSeparator: { $0 == "\\" || $0 == "/" }).last.map(String.init) ?? ""
        let key = cv.guid.replacingOccurrences(of: "-", with: "") + String(cv.age, radix: 16, uppercase: true)
        guard safeName(name), isHex(key) else { return nil }
        return .pdb(name: name, key: key.uppercased())
    }

    public static func buildID(hex: String) -> SymbolRequest? {
        let id = hex.replacingOccurrences(of: "-", with: "").lowercased()
        guard id.count >= 2, isHex(id) else { return nil }
        return .buildID(id)
    }

    /// Path inside a symbol store, relative to its root.
    public var storePath: String {
        switch self {
        case .pdb(let name, let key): "\(name)/\(key)/\(name)"
        case .buildID(let id): "buildid/\(id)/debuginfo"
        }
    }

    public var kind: SymbolServer.Kind { if case .pdb = self { .symsrv } else { .debuginfod } }

    public var description: String {
        switch self {
        case .pdb(let name, let key): "\(name) (\(key))"
        case .buildID(let id): "build id \(id)"
        }
    }

    /// A file name the binary recorded: no separators, not `.`/`..`, printable, short.
    static func safeName(_ n: String) -> Bool {
        !n.isEmpty && n.count <= 255 && n != "." && n != ".." && !n.contains("/") && !n.contains("\\")
            && n.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value != 0x7f && $0 != ":" }
    }

    static func isHex(_ s: String) -> Bool { !s.isEmpty && s.allSatisfy(\.isHexDigit) }
}

/// The local cache of fetched symbol files (`~/Library/Caches/See/symbols` by default), laid
/// out like a symbol store: `<name>/<key>/<name>` and `buildid/<id>/debuginfo`.
public enum SymbolCache {
    /// UserDefaults key / environment variable overriding the cache directory.
    public static let directoryDefaultsKey = "symbolCacheDirectory"
    public static let directoryEnvironment = "SEE_SYMBOL_CACHE"

    public static var defaultDirectory: URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Caches")
        return caches.appendingPathComponent("See/symbols", isDirectory: true)
    }

    /// The cache directory: `SEE_SYMBOL_CACHE`, the app setting, or the default.
    public static var directory: URL {
        if let e = ProcessInfo.processInfo.environment[directoryEnvironment], !e.isEmpty {
            return URL(fileURLWithPath: (e as NSString).expandingTildeInPath, isDirectory: true)
        }
        if let d = UserDefaults.standard.string(forKey: directoryDefaultsKey), !d.isEmpty {
            return URL(fileURLWithPath: (d as NSString).expandingTildeInPath, isDirectory: true)
        }
        return defaultDirectory
    }

    /// Stores searched for an already-fetched file: the cache, then the configured servers'
    /// downstream caches and local directories.
    public static var searchDirectories: [URL] {
        var out = [directory]
        for s in SymbolServerSettings.load().servers where s.enabled {
            if let c = s.cache { out.append(URL(fileURLWithPath: (c as NSString).expandingTildeInPath, isDirectory: true)) }
            if let d = localDirectory(s.url) { out.append(d) }
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0.standardizedFileURL.path).inserted }
    }

    /// Where `request` lives in `store`.
    public static func path(for request: SymbolRequest, in store: URL = directory) -> URL {
        store.appendingPathComponent(request.storePath)
    }

    /// The first existing copy of `request` in `stores`.
    public static func cachedFile(for request: SymbolRequest, in stores: [URL] = searchDirectories) -> URL? {
        stores.map { path(for: request, in: $0) }.first { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// The directory a server URL names when it is local (a path or file:// URL).
    public static func localDirectory(_ url: String) -> URL? {
        if url.lowercased().hasPrefix("file://") { return URL(string: url).map { URL(fileURLWithPath: $0.path, isDirectory: true) } }
        if url.contains("://") { return nil }
        return URL(fileURLWithPath: (url as NSString).expandingTildeInPath, isDirectory: true)
    }

    /// Bytes used by the cache.
    public static func size(of dir: URL = directory) -> Int64 {
        guard let e = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
        var total: Int64 = 0
        for case let u as URL in e { total += Int64((try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0) }
        return total
    }

    public static func clear(_ dir: URL = directory) throws(SeeError) {
        guard FileManager.default.fileExists(atPath: dir.path) else { return }
        do { try FileManager.default.removeItem(at: dir) } catch { throw .io("cannot clear \(dir.path): \(error.localizedDescription)") }
    }
}

/// Symbol server settings, shared by the app (Settings ▸ Symbols) and the engine.
public struct SymbolServerSettings: Sendable, Codable, Equatable {
    public static let defaultsKey = "symbolServerSettings"

    /// The servers, in search order. The default list holds Microsoft's server, disabled.
    public var servers: [SymbolServer]
    /// Fetch and apply symbols when a binary is opened (only with an enabled server).
    public var fetchOnOpen: Bool

    public init(servers: [SymbolServer] = [SymbolServer(kind: .symsrv, url: SymbolServer.microsoftURL, enabled: false)],
                fetchOnOpen: Bool = true) {
        self.servers = servers
        self.fetchOnOpen = fetchOnOpen
    }

    public var enabledServers: [SymbolServer] { servers.filter(\.enabled) }
    /// Whether any server is enabled (fetching is off otherwise).
    public var isEnabled: Bool { !enabledServers.isEmpty }

    public static func load(_ defaults: UserDefaults = .standard) -> SymbolServerSettings {
        guard let data = defaults.data(forKey: defaultsKey),
              let s = try? JSONDecoder().decode(SymbolServerSettings.self, from: data) else { return SymbolServerSettings() }
        return s
    }

    public func save(_ defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(self) { defaults.set(data, forKey: Self.defaultsKey) }
    }
}

// MARK: - Fetching

public struct SymbolFetchProgress: Sendable {
    public var request: SymbolRequest
    /// The URL being downloaded.
    public var url: String
    public var bytes: Int64
    public var total: Int64?
    public var fraction: Double? { total.flatMap { $0 > 0 ? min(1, Double(bytes) / Double($0)) : nil } }
}

public struct SymbolFetchResult: Sendable {
    /// The local file (in a cache or local store).
    public var path: String
    /// Where it came from: a server URL, or the store it was already in.
    public var source: String
    public var fromCache: Bool
    /// Whether the server sent a cabinet (`.pd_`) that was extracted.
    public var decompressed: Bool
    /// Every URL tried, with its outcome.
    public var attempts: [String]
}

/// Looks up a symbol file in the cache and then on `servers`, in order.
public struct SymbolFetcher: Sendable {
    public var servers: [SymbolServer]
    public var cacheDirectory: URL
    public var timeout: TimeInterval = 60

    public init(servers: [SymbolServer], cacheDirectory: URL = SymbolCache.directory) {
        self.servers = servers.filter(\.enabled)
        self.cacheDirectory = cacheDirectory
    }

    /// Finds `request` in the caches or downloads it. Throws `.notFound` (with every URL tried)
    /// when no server has it.
    public func fetch(_ request: SymbolRequest, progress: (@Sendable (SymbolFetchProgress) -> Void)? = nil) async throws(SeeError) -> SymbolFetchResult {
        let relevant = servers.filter { $0.kind == request.kind }
        var stores = [cacheDirectory]
        for s in relevant {
            if let c = s.cache { stores.append(Self.directory(c)) }
        }
        if let hit = SymbolCache.cachedFile(for: request, in: stores) {
            return SymbolFetchResult(path: hit.path, source: hit.deletingLastPathComponent().path, fromCache: true, decompressed: false, attempts: [])
        }
        guard !relevant.isEmpty else {
            throw .capabilityUnavailable("no \(request.kind == .symsrv ? "symbol (symsrv)" : "debuginfod") server is enabled; enable one in Settings ▸ Symbols, set \(request.kind == .symsrv ? "_NT_SYMBOL_PATH" : "DEBUGINFOD_URLS"), or pass servers")
        }
        var attempts: [String] = []
        for server in relevant {
            try Task.checkCancellation(or: SeeError.timeout("symbol fetch cancelled"))
            let store = server.cache.map(Self.directory) ?? cacheDirectory
            let dest = SymbolCache.path(for: request, in: store)
            for candidate in Self.candidates(request, server: server) {
                let url = Self.join(server.url, candidate.path)
                let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("see-sym-\(UUID().uuidString)")
                defer { try? FileManager.default.removeItem(at: tmp) }
                let status: Int
                do {
                    status = try await get(url, to: tmp) { bytes, total in
                        progress?(SymbolFetchProgress(request: request, url: url, bytes: bytes, total: total))
                    }
                } catch {
                    if case .timeout = error, Task.isCancelled { throw error }
                    attempts.append("\(url): \(error.message)")
                    continue
                }
                guard status == 200 else {
                    attempts.append("\(url): HTTP \(status)")
                    continue
                }
                do {
                    switch candidate.form {
                    case .plain, .compressed:
                        let decompressed = try Self.install(tmp, at: dest, request: request)
                        return SymbolFetchResult(path: dest.path, source: url, fromCache: false, decompressed: decompressed, attempts: attempts + ["\(url): OK"])
                    case .pointer:
                        let text = (try? String(contentsOf: tmp, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        if text.hasPrefix("PATH:") {
                            let target = String(text.dropFirst(5))
                            guard let local = Self.localFile(target), FileManager.default.fileExists(atPath: local.path) else {
                                attempts.append("\(url): file.ptr points to \(target), which is not reachable from here")
                                continue
                            }
                            let decompressed = try Self.install(local, at: dest, request: request, move: false)
                            return SymbolFetchResult(path: dest.path, source: url, fromCache: false, decompressed: decompressed, attempts: attempts + ["\(url): OK → \(target)"])
                        }
                        attempts.append("\(url): \(text.isEmpty ? "empty file.ptr" : String(text.prefix(200)))")
                    }
                } catch {
                    attempts.append("\(url): \(error.message)")
                }
            }
        }
        throw .notFound("no server has \(request): " + attempts.joined(separator: "; "))
    }

    // MARK: Helpers

    enum Form { case plain, compressed, pointer }

    static func candidates(_ r: SymbolRequest, server: SymbolServer) -> [(path: String, form: Form)] {
        switch r {
        case .pdb(let name, let key):
            var out: [(String, Form)] = [("\(name)/\(key)/\(name)", .plain), ("\(name)/\(key)/\(String(name.dropLast()))_", .compressed),
                                         ("\(name)/\(key)/file.ptr", .pointer)]
            if SymbolCache.localDirectory(server.url) != nil, !server.url.lowercased().hasPrefix("file:") { out.append((name, .plain)) }
            return out
        case .buildID(let id):
            var out: [(String, Form)] = [("buildid/\(id)/debuginfo", .plain)]
            if SymbolCache.localDirectory(server.url) != nil { out.append((".build-id/\(id.prefix(2))/\(id.dropFirst(2)).debug", .plain)) }
            return out
        }
    }

    static func directory(_ path: String) -> URL {
        SymbolCache.localDirectory(path) ?? URL(fileURLWithPath: (path as NSString).expandingTildeInPath, isDirectory: true)
    }

    static func join(_ base: String, _ path: String) -> String {
        let b = base.hasSuffix("/") ? String(base.dropLast()) : base
        let escaped = path.split(separator: "/").map { $0.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/;?#"))) ?? String($0) }
        return b + "/" + escaped.joined(separator: "/")
    }

    /// A local file for a `file.ptr` PATH: or a directory server's path.
    static func localFile(_ s: String) -> URL? {
        if s.lowercased().hasPrefix("file://") { return URL(string: s).map { URL(fileURLWithPath: $0.path) } }
        if s.hasPrefix("/") || s.hasPrefix("~") { return URL(fileURLWithPath: (s as NSString).expandingTildeInPath) }
        return nil
    }

    /// Validates the downloaded file (extracting a cabinet), then moves it into the store.
    /// Returns whether it was decompressed.
    static func install(_ file: URL, at dest: URL, request: SymbolRequest, move: Bool = true) throws(SeeError) -> Bool {
        let fm = FileManager.default
        var source = file
        var decompressed = false
        let head: [UInt8]
        do {
            let h = try FileHandle(forReadingFrom: file)
            defer { try? h.close() }
            head = Array(try h.read(upToCount: 64) ?? Data())
        } catch { throw .io("cannot read \(file.path): \(error.localizedDescription)") }
        let staged = dest.deletingLastPathComponent().appendingPathComponent(".\(dest.lastPathComponent).\(UUID().uuidString)")
        do { try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true) }
        catch { throw .io("cannot create \(dest.deletingLastPathComponent().path): \(error.localizedDescription)") }
        defer { try? fm.removeItem(at: staged) }
        if Cabinet.isCabinet(head) {
            let bytes: [UInt8]
            do { bytes = Array(try Data(contentsOf: file)) } catch { throw .io("cannot read \(file.path): \(error.localizedDescription)") }
            let want: String? = if case .pdb(let name, _) = request { name } else { nil }
            let (_, data) = try Cabinet.extract(bytes, name: want)
            do { try Data(data).write(to: staged) } catch { throw .io("cannot write \(staged.path): \(error.localizedDescription)") }
            source = staged
            decompressed = true
            guard checkMagic(Array(data.prefix(64)), request) else { throw .malformed("the extracted file is not a \(request.kind == .symsrv ? "PDB" : "ELF file")") }
        } else {
            guard checkMagic(head, request) else {
                throw .malformed("the response is not a \(request.kind == .symsrv ? "PDB" : "ELF file") (starts with \(head.prefix(8).map { String(format: "%02x", $0) }.joined()))")
            }
            do {
                if move { try fm.moveItem(at: file, to: staged) } else { try fm.copyItem(at: file, to: staged) }
            } catch { throw .io("cannot store \(dest.path): \(error.localizedDescription)") }
            source = staged
        }
        do {
            if fm.fileExists(atPath: dest.path) { _ = try fm.replaceItemAt(dest, withItemAt: source) } else { try fm.moveItem(at: source, to: dest) }
        } catch { throw .io("cannot store \(dest.path): \(error.localizedDescription)") }
        return decompressed
    }

    static func checkMagic(_ head: [UInt8], _ r: SymbolRequest) -> Bool {
        switch r {
        case .pdb:
            return head.starts(with: Array("Microsoft C/C++ MSF 7.00".utf8)) || head.starts(with: Array("Microsoft C/C++ program database 2.00".utf8))
        case .buildID:
            return head.starts(with: [0x7f, 0x45, 0x4c, 0x46])
        }
    }

    /// Downloads `url` to `dest`; returns the HTTP status (200, or 404 for a missing local file).
    func get(_ url: String, to dest: URL, progress: @escaping @Sendable (Int64, Int64?) -> Void) async throws(SeeError) -> Int {
        if let local = SymbolCache.localDirectory(url) ?? Self.localFile(url) {
            let file = URL(fileURLWithPath: local.path)
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: file.path, isDirectory: &isDir), !isDir.boolValue else { return 404 }
            do { try FileManager.default.copyItem(at: file, to: dest) } catch { throw .io(error.localizedDescription) }
            let size = (try? FileManager.default.attributesOfItem(atPath: dest.path)[.size] as? Int64) ?? 0
            progress(size, size)
            return 200
        }
        guard let u = URL(string: url), let scheme = u.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw .invalidArgument(field: "servers", message: "unsupported symbol server URL \(url)")
        }
        return try await Download.run(u, to: dest, timeout: timeout, progress: progress)
    }
}

/// One URLSession download with byte progress and cancellation.
final class Download: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    let destination: URL
    let progress: @Sendable (Int64, Int64?) -> Void
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Int, any Error>?
    private var status = 0
    private var moveError: (any Error)?

    /// URLProtocol stubs used by tests in place of the network.
    nonisolated(unsafe) static var testProtocols: [AnyClass] = []

    init(destination: URL, progress: @escaping @Sendable (Int64, Int64?) -> Void) {
        self.destination = destination
        self.progress = progress
    }

    static func run(_ url: URL, to dest: URL, timeout: TimeInterval, progress: @escaping @Sendable (Int64, Int64?) -> Void) async throws(SeeError) -> Int {
        let d = Download(destination: dest, progress: progress)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.httpAdditionalHeaders = ["User-Agent": "See-SymbolFetcher/1.0"]
        config.protocolClasses = testProtocols + (config.protocolClasses ?? [])
        let session = URLSession(configuration: config, delegate: d, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.downloadTask(with: URLRequest(url: url))
        do {
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Int, any Error>) in
                    d.lock.withLock { d.continuation = c }
                    task.resume()
                }
            } onCancel: { task.cancel() }
        } catch {
            if (error as? URLError)?.code == .cancelled { throw .timeout("symbol download cancelled") }
            throw .io(error.localizedDescription)
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        let code = (downloadTask.response as? HTTPURLResponse)?.statusCode ?? 0
        var err: (any Error)?
        if code == 200 {
            do {
                try? FileManager.default.removeItem(at: destination)
                try FileManager.default.moveItem(at: location, to: destination)
            } catch { err = error }
        }
        lock.withLock { status = code; moveError = err }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
                    totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        progress(totalBytesWritten, totalBytesExpectedToWrite > 0 ? totalBytesExpectedToWrite : nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let (c, code, moveErr) = lock.withLock { () -> (CheckedContinuation<Int, any Error>?, Int, (any Error)?) in
            defer { continuation = nil }
            return (continuation, status, moveError)
        }
        if let error = error ?? moveErr { c?.resume(throwing: error) } else {
            c?.resume(returning: code != 0 ? code : (task.response as? HTTPURLResponse)?.statusCode ?? 0)
        }
    }
}

extension Task where Success == Never, Failure == Never {
    static func checkCancellation(or error: SeeError) throws(SeeError) {
        if Task.isCancelled { throw error }
    }
}
