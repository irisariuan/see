public import SeeCore
public import Foundation
import SQLite3

/// One indexed binary.
public struct CorpusBinary: Sendable, Hashable, Codable, Identifiable {
    public var id: Int64
    public var name: String
    public var path: String
    public var sha256: String
    public var architecture: String
    public var format: String
    public var functions: Int
    public var featureVersion: Int
    public var added: String
}

/// One indexed function with what can be applied from it.
public struct CorpusFunction: Sendable, Hashable, Codable, Identifiable {
    public var id: Int64
    public var binaryID: Int64
    public var address: Address
    public var name: String
    public var symbol: String?
    public var prototype: String?
    public var comment: String?
    public var instructions: Int
    public var blocks: Int
    public var exactHash: UInt64
    /// Real names of the function's callees and callers when it was indexed.
    public var callees: [String] = []
    public var callers: [String] = []
}

/// What the corpus stores for one function being added.
public struct CorpusEntry: Sendable {
    public var features: FunctionFeatures
    public var prototype: String?
    public var comment: String?

    public init(features: FunctionFeatures, prototype: String? = nil, comment: String? = nil) {
        self.features = features
        self.prototype = prototype
        self.comment = comment
    }
}

/// Identity of a binary being added.
public struct CorpusBinaryDescriptor: Sendable {
    public var name: String
    public var path: String
    public var sha256: String
    public var architecture: String
    public var format: String

    public init(name: String, path: String, sha256: String, architecture: String, format: String) {
        self.name = name
        self.path = path
        self.sha256 = sha256
        self.architecture = architecture
        self.format = format
    }
}

public struct CorpusInfo: Sendable, Hashable, Codable {
    public var path: String
    public var formatVersion: Int
    public var featureVersion: Int
    public var bands: Int
    public var bitsPerBand: Int
    public var binaries: [CorpusBinary]
    public var functions: Int
    public var distinctNames: Int
    public var withPrototype: Int
    public var withComment: Int
    public var fileSize: Int
}

/// In-memory copy of a corpus's LSH table and exact hashes. Immutable and thread-safe.
public struct CorpusIndex: Sendable {
    let buckets: [Int64]
    let funcs: [Int64]
    let exactHashes: [UInt64]
    let exactIDs: [Int64]

    public var count: Int { buckets.count }

    @inline(__always) static func lowerBound<T: Comparable>(_ a: [T], _ v: T) -> Int {
        var lo = 0, hi = a.count
        while lo < hi { let m = (lo + hi) / 2; if a[m] < v { lo = m + 1 } else { hi = m } }
        return lo
    }

    /// Same contract as `SimilarityCorpus.candidates(buckets:maxBucket:)`, adding into `out`.
    public func candidates(buckets keys: [Int64], maxBucket: Int = 4096, into out: inout [Int64: Int]) {
        for k in keys {
            let lo = Self.lowerBound(buckets, k)
            var hi = lo
            while hi < buckets.count, buckets[hi] == k { hi += 1 }
            guard hi > lo, hi - lo <= maxBucket else { continue }
            for i in lo..<hi { out[funcs[i], default: 0] += 1 }
        }
    }

    public func functions(exactHash h: UInt64, limit: Int = 64) -> ArraySlice<Int64> {
        let lo = Self.lowerBound(exactHashes, h)
        var hi = lo
        while hi < exactHashes.count, exactHashes[hi] == h, hi - lo < limit { hi += 1 }
        return exactIDs[lo..<hi]
    }
}

/// A function-similarity corpus: one SQLite database (WAL) holding indexed binaries, their
/// functions' names, prototypes and comments, feature vectors, and the LSH buckets.
///
/// Schema:
/// - `meta(key, value)`: `format`, `features`, `bands`, `bits`, `created`.
/// - `binaries(id, name, path, sha256, architecture, format, functions, feature_version, added)`,
///   unique on (sha256, architecture).
/// - `functions(id, binary, address, name, symbol, prototype, comment, instructions, blocks,
///   exact_hash, vector, buckets)` — `vector` is the sparse feature vector, `buckets` the band
///   keys (so removal can delete exactly its `lsh` rows).
/// - `lsh(bucket, func)` WITHOUT ROWID, primary key (bucket, func).
///
/// Thread-safe (one connection, serialised).
public final class SimilarityCorpus: @unchecked Sendable {
    public let url: URL
    public let lsh: LSHParameters
    private let db: OpaquePointer
    private let lock = NSRecursiveLock()
    private var bucketStatement: OpaquePointer?

    /// `~/Library/Application Support/See/Similarity/corpus.seecorpus`, or `$SEE_SIMILARITY_CORPUS`.
    public static var defaultURL: URL {
        if let p = ProcessInfo.processInfo.environment["SEE_SIMILARITY_CORPUS"], !p.isEmpty {
            return URL(fileURLWithPath: (p as NSString).expandingTildeInPath)
        }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appending(path: "Library/Application Support")
        return base.appending(path: "See/Similarity/corpus.\(SeeSimilarityModule.fileExtension)")
    }

    /// Open a corpus, creating it (with `lsh` parameters) when `create` is true and it does not exist.
    public init(url: URL, create: Bool = true, lsh parameters: LSHParameters = .default) throws(SeeError) {
        self.url = url
        let exists = FileManager.default.fileExists(atPath: url.path)
        if !exists && !create { throw .notFound("no similarity corpus at \(url.path)") }
        if !exists { try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true) }
        var h: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0) | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(url.path, &h, flags, nil) == SQLITE_OK, let h else {
            if let h { sqlite3_close(h) }
            throw .io("cannot open similarity corpus at \(url.path)")
        }
        db = h
        sqlite3_busy_timeout(db, 5000)
        sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA mmap_size=4294967296; PRAGMA cache_size=-131072;", nil, nil, nil)
        if !exists || Self.scalar(db, "SELECT count(*) FROM sqlite_master WHERE name='meta'") == 0 {
            sqlite3_exec(db, """
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS binaries(id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL,
                sha256 TEXT NOT NULL, architecture TEXT NOT NULL, format TEXT NOT NULL, functions INTEGER NOT NULL,
                feature_version INTEGER NOT NULL, added TEXT NOT NULL, UNIQUE(sha256, architecture));
            CREATE TABLE IF NOT EXISTS functions(id INTEGER PRIMARY KEY,
                binary INTEGER NOT NULL REFERENCES binaries(id) ON DELETE CASCADE,
                address INTEGER NOT NULL, name TEXT NOT NULL, symbol TEXT, prototype TEXT, comment TEXT,
                instructions INTEGER NOT NULL, blocks INTEGER NOT NULL, exact_hash INTEGER NOT NULL,
                vector BLOB NOT NULL, buckets BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS functions_binary ON functions(binary);
            CREATE INDEX IF NOT EXISTS functions_exact ON functions(exact_hash);
            CREATE INDEX IF NOT EXISTS functions_name ON functions(name);
            CREATE TABLE IF NOT EXISTS lsh(bucket INTEGER NOT NULL, func INTEGER NOT NULL, PRIMARY KEY(bucket, func)) WITHOUT ROWID;
            INSERT OR IGNORE INTO meta VALUES('format', '\(SeeSimilarityModule.formatVersion)');
            INSERT OR IGNORE INTO meta VALUES('features', '\(SeeSimilarityModule.featureVersion)');
            INSERT OR IGNORE INTO meta VALUES('bands', '\(parameters.bands)');
            INSERT OR IGNORE INTO meta VALUES('bits', '\(parameters.bitsPerBand)');
            INSERT OR IGNORE INTO meta VALUES('created', '\(ISO8601DateFormatter().string(from: Date()))');
            """, nil, nil, nil)
        }
        guard let f = Self.text(db, "SELECT value FROM meta WHERE key='format'").flatMap({ Int($0) }),
              let bands = Self.text(db, "SELECT value FROM meta WHERE key='bands'").flatMap({ Int($0) }),
              let bits = Self.text(db, "SELECT value FROM meta WHERE key='bits'").flatMap({ Int($0) }) else {
            sqlite3_close(db)
            throw .malformed("\(url.lastPathComponent) is not a See similarity corpus")
        }
        guard f <= SeeSimilarityModule.formatVersion else {
            sqlite3_close(db)
            throw .unsupported("similarity corpus format \(f) is newer than this build supports (\(SeeSimilarityModule.formatVersion))")
        }
        lsh = LSHParameters(bands: bands, bitsPerBand: bits)
        // Call context (added after format 1 shipped; empty in older corpora).
        for column in ["callees", "callers"]
            where Self.scalar(db, "SELECT count(*) FROM pragma_table_info('functions') WHERE name='\(column)'") == 0 {
            sqlite3_exec(db, "ALTER TABLE functions ADD COLUMN \(column) TEXT NOT NULL DEFAULT ''", nil, nil, nil)
        }
    }

    deinit {
        if let bucketStatement { sqlite3_finalize(bucketStatement) }
        sqlite3_close(db)
    }

    // MARK: SQL helpers

    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private func exec(_ sql: String) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, sql, nil, nil, nil)
    }

    private static func scalar(_ db: OpaquePointer, _ sql: String) -> Int64 {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return 0 }
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 0
    }

    private static func text(_ db: OpaquePointer, _ sql: String) -> String? {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW, let c = sqlite3_column_text(stmt, 0) else { return nil }
        return String(cString: c)
    }

    private func prepare(_ sql: String) -> OpaquePointer? {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return nil }
        return stmt
    }

    private func bind(_ s: OpaquePointer?, _ i: Int32, _ v: String?) {
        if let v { sqlite3_bind_text(s, i, v, -1, Self.transient) } else { sqlite3_bind_null(s, i) }
    }

    private func bind(_ s: OpaquePointer?, _ i: Int32, _ d: Data) {
        _ = d.withUnsafeBytes { sqlite3_bind_blob(s, i, $0.baseAddress, Int32($0.count), Self.transient) }
    }

    private static func columnText(_ s: OpaquePointer?, _ i: Int32) -> String? {
        guard let c = sqlite3_column_text(s, i) else { return nil }
        return String(cString: c)
    }

    private static func bucketBlob(_ b: [Int64]) -> Data {
        var d = Data(capacity: b.count * 8)
        for v in b { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        return d
    }

    private static func buckets(_ s: OpaquePointer?, _ col: Int32) -> [Int64] {
        guard let p = sqlite3_column_blob(s, col) else { return [] }
        let n = Int(sqlite3_column_bytes(s, col)) / 8
        let raw = UnsafeRawBufferPointer(start: p, count: n * 8)
        return (0..<n).map { Int64(littleEndian: raw.loadUnaligned(fromByteOffset: $0 * 8, as: Int64.self)) }
    }

    // MARK: Binaries

    private static let binaryColumns = "id, name, path, sha256, architecture, format, functions, feature_version, added"

    private static func binaryRow(_ s: OpaquePointer?) -> CorpusBinary {
        CorpusBinary(id: sqlite3_column_int64(s, 0), name: columnText(s, 1) ?? "", path: columnText(s, 2) ?? "",
                     sha256: columnText(s, 3) ?? "", architecture: columnText(s, 4) ?? "", format: columnText(s, 5) ?? "",
                     functions: Int(sqlite3_column_int64(s, 6)), featureVersion: Int(sqlite3_column_int64(s, 7)),
                     added: columnText(s, 8) ?? "")
    }

    public func binaries() -> [CorpusBinary] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT \(Self.binaryColumns) FROM binaries ORDER BY id") else { return [] }
        defer { sqlite3_finalize(s) }
        var out: [CorpusBinary] = []
        while sqlite3_step(s) == SQLITE_ROW { out.append(Self.binaryRow(s)) }
        return out
    }

    public func binary(id: Int64) -> CorpusBinary? { binaries().first { $0.id == id } }

    /// Binaries whose id, SHA-256 (prefix of 8 or more), name or path equals `key`.
    public func binaries(matching key: String) -> [CorpusBinary] {
        let all = binaries()
        if let id = Int64(key), let b = all.first(where: { $0.id == id }) { return [b] }
        let lower = key.lowercased()
        return all.filter {
            (lower.count >= 8 && $0.sha256.hasPrefix(lower)) || $0.name == key || $0.path == key
                || $0.path == (key as NSString).expandingTildeInPath
        }
    }

    /// Where a corpus binary's file is now. The recorded path when its SHA-256 still matches;
    /// otherwise a file with the same SHA-256 found by name in `searchDirectories`, next to the
    /// corpus, beside the recorded path's parent directories, or in the user's usual folders.
    /// A file found elsewhere is recorded as the binary's new path. Nil when nothing matches.
    public func locate(_ b: CorpusBinary, searchDirectories: [URL] = []) -> URL? {
        let fm = FileManager.default
        func matches(_ u: URL) -> Bool {
            guard fm.fileExists(atPath: u.path), let f = try? MappedFile(url: u) else { return false }
            return f.sha256() == b.sha256
        }
        let recorded = URL(fileURLWithPath: b.path)
        if matches(recorded) { return recorded }
        let name = recorded.lastPathComponent
        var dirs = searchDirectories + [url.deletingLastPathComponent()]
        var parent = recorded.deletingLastPathComponent()
        for _ in 0..<3 { parent = parent.deletingLastPathComponent(); dirs.append(parent) }
        let home = URL(fileURLWithPath: NSHomeDirectory())
        dirs += ["Downloads", "Desktop", "Documents"].map { home.appending(path: $0) }
        var seen = Set<String>()
        for d in dirs where seen.insert(d.standardizedFileURL.path).inserted {
            // The directory itself, then (shallowly) its subdirectories.
            if matches(d.appending(path: name)) { relocate(binaryID: b.id, to: d.appending(path: name)); return d.appending(path: name) }
            guard let e = fm.enumerator(at: d, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles, .skipsPackageDescendants]) else { continue }
            var visited = 0
            while let u = e.nextObject() as? URL, visited < 20_000 {
                visited += 1
                if e.level > 3 { e.skipDescendants(); continue }
                if u.lastPathComponent == name, matches(u) { relocate(binaryID: b.id, to: u); return u }
            }
        }
        return nil
    }

    /// Record a new path for a corpus binary (after the file moved).
    @discardableResult
    public func relocate(binaryID: Int64, to newURL: URL) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("UPDATE binaries SET path=? WHERE id=?") else { return false }
        defer { sqlite3_finalize(s) }
        bind(s, 1, newURL.path)
        sqlite3_bind_int64(s, 2, binaryID)
        return sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) > 0
    }

    /// Add (or replace, when the same file and architecture is already indexed) a binary.
    /// One transaction. Returns the new binary row and whether an older copy was replaced.
    @discardableResult
    public func add(_ binary: CorpusBinaryDescriptor, entries: [CorpusEntry]) throws(SeeError) -> (binary: CorpusBinary, replaced: Bool) {
        lock.lock(); defer { lock.unlock() }
        exec("BEGIN IMMEDIATE")
        var ok = false
        defer { exec(ok ? "COMMIT" : "ROLLBACK") }
        var replaced = false
        if let s = prepare("SELECT id FROM binaries WHERE sha256=? AND architecture=?") {
            bind(s, 1, binary.sha256); bind(s, 2, binary.architecture)
            if sqlite3_step(s) == SQLITE_ROW {
                let old = sqlite3_column_int64(s, 0)
                sqlite3_finalize(s)
                deleteBinaryLocked(old)
                replaced = true
            } else {
                sqlite3_finalize(s)
            }
        }
        let added = ISO8601DateFormatter().string(from: Date())
        guard let ins = prepare("INSERT INTO binaries(name, path, sha256, architecture, format, functions, feature_version, added) VALUES(?,?,?,?,?,?,?,?)") else {
            throw .io("cannot write to the similarity corpus")
        }
        bind(ins, 1, binary.name); bind(ins, 2, binary.path); bind(ins, 3, binary.sha256)
        bind(ins, 4, binary.architecture); bind(ins, 5, binary.format)
        sqlite3_bind_int64(ins, 6, Int64(entries.count))
        sqlite3_bind_int64(ins, 7, Int64(SeeSimilarityModule.featureVersion))
        bind(ins, 8, added)
        let rc = sqlite3_step(ins)
        sqlite3_finalize(ins)
        guard rc == SQLITE_DONE else { throw .io("cannot add binary to the similarity corpus: \(String(cString: sqlite3_errmsg(db)))") }
        let bid = sqlite3_last_insert_rowid(db)

        guard let fs = prepare("""
            INSERT INTO functions(binary, address, name, symbol, prototype, comment, instructions, blocks, exact_hash, vector, buckets, callees, callers)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            """), let ls = prepare("INSERT OR IGNORE INTO lsh(bucket, func) VALUES(?,?)") else {
            throw .io("cannot write to the similarity corpus")
        }
        defer { sqlite3_finalize(fs); sqlite3_finalize(ls) }
        for e in entries {
            let f = e.features
            let buckets = lsh.buckets(f.vector)
            sqlite3_reset(fs)
            sqlite3_bind_int64(fs, 1, bid)
            sqlite3_bind_int64(fs, 2, Int64(bitPattern: f.address))
            bind(fs, 3, f.name); bind(fs, 4, f.symbol); bind(fs, 5, e.prototype); bind(fs, 6, e.comment)
            sqlite3_bind_int64(fs, 7, Int64(f.instructions))
            sqlite3_bind_int64(fs, 8, Int64(f.blocks))
            sqlite3_bind_int64(fs, 9, Int64(bitPattern: f.exactHash))
            bind(fs, 10, f.vector.blob)
            bind(fs, 11, Self.bucketBlob(buckets))
            bind(fs, 12, f.calleeNames.joined(separator: "\n"))
            bind(fs, 13, f.callerNames.joined(separator: "\n"))
            guard sqlite3_step(fs) == SQLITE_DONE else { throw .io("cannot add function: \(String(cString: sqlite3_errmsg(db)))") }
            let fid = sqlite3_last_insert_rowid(db)
            for b in buckets {
                sqlite3_reset(ls)
                sqlite3_bind_int64(ls, 1, b)
                sqlite3_bind_int64(ls, 2, fid)
                _ = sqlite3_step(ls)
            }
        }
        ok = true
        let row = CorpusBinary(id: bid, name: binary.name, path: binary.path, sha256: binary.sha256, architecture: binary.architecture,
                               format: binary.format, functions: entries.count, featureVersion: SeeSimilarityModule.featureVersion, added: added)
        return (row, replaced)
    }

    /// Remove a binary and its functions. Returns false when there is no such binary.
    @discardableResult
    public func remove(binaryID: Int64) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard Self.scalar(db, "SELECT count(*) FROM binaries WHERE id=\(binaryID)") > 0 else { return false }
        exec("BEGIN IMMEDIATE")
        deleteBinaryLocked(binaryID)
        exec("COMMIT")
        return true
    }

    private func deleteBinaryLocked(_ id: Int64) {
        if let s = prepare("SELECT id, buckets FROM functions WHERE binary=?"), let d = prepare("DELETE FROM lsh WHERE bucket=? AND func=?") {
            sqlite3_bind_int64(s, 1, id)
            while sqlite3_step(s) == SQLITE_ROW {
                let fid = sqlite3_column_int64(s, 0)
                for b in Self.buckets(s, 1) {
                    sqlite3_reset(d)
                    sqlite3_bind_int64(d, 1, b)
                    sqlite3_bind_int64(d, 2, fid)
                    _ = sqlite3_step(d)
                }
            }
            sqlite3_finalize(s); sqlite3_finalize(d)
        }
        exec("DELETE FROM functions WHERE binary=\(id); DELETE FROM binaries WHERE id=\(id);")
    }

    /// Reclaim space after removals.
    public func vacuum() { exec("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;") }

    // MARK: Lookup

    /// Function ids sharing at least one bucket with `buckets`, with the number of shared bands.
    /// Buckets holding more than `maxBucket` functions are skipped (they are generic code).
    public func candidates(buckets: [Int64], maxBucket: Int = 4096) -> [Int64: Int] {
        lock.lock(); defer { lock.unlock() }
        if bucketStatement == nil { bucketStatement = prepare("SELECT func FROM lsh WHERE bucket=? LIMIT ?") }
        guard let s = bucketStatement else { return [:] }
        var out: [Int64: Int] = [:]
        for b in buckets {
            sqlite3_reset(s)
            sqlite3_bind_int64(s, 1, b)
            sqlite3_bind_int64(s, 2, Int64(maxBucket + 1))
            var ids: [Int64] = []
            while sqlite3_step(s) == SQLITE_ROW { ids.append(sqlite3_column_int64(s, 0)) }
            if ids.count > maxBucket { continue }
            for id in ids { out[id, default: 0] += 1 }
        }
        return out
    }

    /// The whole LSH table and exact-hash column in memory (sorted arrays, binary-searched), for
    /// batch queries that would otherwise make tens of SQL lookups per function.
    public func loadIndex() -> CorpusIndex {
        lock.lock(); defer { lock.unlock() }
        var buckets: [Int64] = [], funcs: [Int64] = []
        let n = Int(Self.scalar(db, "SELECT count(*) FROM lsh"))
        buckets.reserveCapacity(n); funcs.reserveCapacity(n)
        if let s = prepare("SELECT bucket, func FROM lsh ORDER BY bucket, func") {
            while sqlite3_step(s) == SQLITE_ROW { buckets.append(sqlite3_column_int64(s, 0)); funcs.append(sqlite3_column_int64(s, 1)) }
            sqlite3_finalize(s)
        }
        var pairs: [(UInt64, Int64)] = []
        if let s = prepare("SELECT exact_hash, id FROM functions") {
            while sqlite3_step(s) == SQLITE_ROW { pairs.append((UInt64(bitPattern: sqlite3_column_int64(s, 0)), sqlite3_column_int64(s, 1))) }
            sqlite3_finalize(s)
        }
        pairs.sort { $0.0 != $1.0 ? $0.0 < $1.0 : $0.1 < $1.1 }
        return CorpusIndex(buckets: buckets, funcs: funcs, exactHashes: pairs.map(\.0), exactIDs: pairs.map(\.1))
    }

    /// Ids of functions with this exact hash.
    public func functions(exactHash: UInt64, limit: Int = 64) -> [Int64] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT id FROM functions WHERE exact_hash=? LIMIT ?") else { return [] }
        defer { sqlite3_finalize(s) }
        sqlite3_bind_int64(s, 1, Int64(bitPattern: exactHash))
        sqlite3_bind_int64(s, 2, Int64(limit))
        var out: [Int64] = []
        while sqlite3_step(s) == SQLITE_ROW { out.append(sqlite3_column_int64(s, 0)) }
        return out
    }

    /// Functions (with vectors) by id. Missing ids are skipped.
    public func functions(ids: [Int64]) -> [(CorpusFunction, SparseVector)] {
        guard !ids.isEmpty else { return [] }
        lock.lock(); defer { lock.unlock() }
        var out: [(CorpusFunction, SparseVector)] = []
        out.reserveCapacity(ids.count)
        // Chunked IN lists keep the statement count low for batch queries.
        var start = 0
        while start < ids.count {
            let part = ids[start..<min(ids.count, start + 500)]
            start += part.count
            let sql = "SELECT id, binary, address, name, symbol, prototype, comment, instructions, blocks, exact_hash, vector, callees, callers FROM functions WHERE id IN (\(part.map(String.init).joined(separator: ",")))"
            guard let s = prepare(sql) else { continue }
            while sqlite3_step(s) == SQLITE_ROW {
                var f = CorpusFunction(id: sqlite3_column_int64(s, 0), binaryID: sqlite3_column_int64(s, 1),
                                       address: UInt64(bitPattern: sqlite3_column_int64(s, 2)), name: Self.columnText(s, 3) ?? "",
                                       symbol: Self.columnText(s, 4), prototype: Self.columnText(s, 5), comment: Self.columnText(s, 6),
                                       instructions: Int(sqlite3_column_int64(s, 7)), blocks: Int(sqlite3_column_int64(s, 8)),
                                       exactHash: UInt64(bitPattern: sqlite3_column_int64(s, 9)))
                f.callees = (Self.columnText(s, 11) ?? "").split(separator: "\n").map(String.init)
                f.callers = (Self.columnText(s, 12) ?? "").split(separator: "\n").map(String.init)
                var v = SparseVector()
                if let p = sqlite3_column_blob(s, 10) {
                    v = SparseVector(blob: UnsafeRawBufferPointer(start: p, count: Int(sqlite3_column_bytes(s, 10))))
                }
                out.append((f, v))
            }
            sqlite3_finalize(s)
        }
        return out
    }

    public func function(id: Int64) -> CorpusFunction? { functions(ids: [id]).first?.0 }

    /// Functions of one binary (no vectors), by address.
    public func functions(binaryID: Int64) -> [CorpusFunction] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT id FROM functions WHERE binary=? ORDER BY address") else { return [] }
        sqlite3_bind_int64(s, 1, binaryID)
        var ids: [Int64] = []
        while sqlite3_step(s) == SQLITE_ROW { ids.append(sqlite3_column_int64(s, 0)) }
        sqlite3_finalize(s)
        return functions(ids: ids).map(\.0)
    }

    /// Distinct function names, optionally leaving out one binary's copies (by SHA-256).
    public func names(excludingSHA256 sha: String? = nil) -> Set<String> {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT DISTINCT f.name FROM functions f JOIN binaries b ON b.id = f.binary WHERE b.sha256 <> ?") else { return [] }
        defer { sqlite3_finalize(s) }
        bind(s, 1, sha ?? "")
        var out = Set<String>()
        while sqlite3_step(s) == SQLITE_ROW { if let n = Self.columnText(s, 0) { out.insert(n) } }
        return out
    }

    public func info() -> CorpusInfo {
        lock.lock(); defer { lock.unlock() }
        let size = ((try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0)
            + ((try? FileManager.default.attributesOfItem(atPath: url.path + "-wal")[.size] as? Int) ?? 0)
        return CorpusInfo(path: url.path, formatVersion: SeeSimilarityModule.formatVersion,
                          featureVersion: SeeSimilarityModule.featureVersion, bands: lsh.bands, bitsPerBand: lsh.bitsPerBand,
                          binaries: binaries(), functions: Int(Self.scalar(db, "SELECT count(*) FROM functions")),
                          distinctNames: Int(Self.scalar(db, "SELECT count(DISTINCT name) FROM functions")),
                          withPrototype: Int(Self.scalar(db, "SELECT count(*) FROM functions WHERE prototype IS NOT NULL")),
                          withComment: Int(Self.scalar(db, "SELECT count(*) FROM functions WHERE comment IS NOT NULL")),
                          fileSize: size)
    }
}
