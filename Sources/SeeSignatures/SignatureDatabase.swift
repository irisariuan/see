public import SeeCore
public import Foundation
import SQLite3

/// Statistics for one library inside a database.
public struct SignatureLibraryInfo: Sendable, Hashable, Codable {
    public var name: String
    public var version: String
    public var architecture: String
    public var functions: Int
}

public struct SignatureDatabaseInfo: Sendable, Hashable, Codable {
    public var path: String
    public var formatVersion: Int
    public var functions: Int
    public var ambiguous: Int
    public var uniqueFullHashes: Int
    public var architectures: [String]
    public var libraries: [SignatureLibraryInfo]
    public var fileSize: Int
}

/// A signature prepared for matching: callee sets are built once, not per comparison.
public struct IndexedSignature: Sendable {
    public let signature: FunctionSignature
    public let calleeNames: Set<String>
    public let calleeHashes: Set<UInt64>
    public let callerNames: Set<String>
    public let callerHashes: Set<UInt64>
    public let stringHashes: Set<UInt64>

    public init(_ s: FunctionSignature) {
        signature = s
        calleeNames = Set(s.calleeNames)
        calleeHashes = Set(s.calleeHashes)
        callerNames = Set(s.callerNames)
        callerHashes = Set(s.callerHashes)
        stringHashes = Set(s.stringHashes)
    }
}

/// In-memory index for matching: full hash → specific hash → signatures. Built once per apply run.
public struct SignatureIndex: Sendable {
    public let architecture: String
    public let byFullHash: [UInt64: [UInt64: [IndexedSignature]]]
    public let count: Int
    /// Register-tolerant hash → signatures.
    public let byLooseHash: [UInt64: [IndexedSignature]]
    /// Every signature with a MinHash, and LSH band key → indices into it.
    public let fuzzy: [IndexedSignature]
    public let bands: [UInt64: [Int32]]

    public init(architecture: String, signatures: [FunctionSignature]) {
        self.architecture = architecture
        var m: [UInt64: [UInt64: [IndexedSignature]]] = [:]
        m.reserveCapacity(signatures.count)
        var loose: [UInt64: [IndexedSignature]] = [:]
        var fz: [IndexedSignature] = []
        var bk: [UInt64: [Int32]] = [:]
        var n = 0
        for s in signatures where s.architecture == architecture {
            let e = IndexedSignature(s)
            m[s.fullHash, default: [:]][s.specificHash, default: []].append(e)
            if s.looseHash != 0 { loose[s.looseHash, default: []].append(e) }
            if s.minhash.count == FuzzyHash.slots {
                for k in FuzzyHash.bandKeys(s.minhash) { bk[k, default: []].append(Int32(fz.count)) }
                fz.append(e)
            }
            n += 1
        }
        byFullHash = m
        byLooseHash = loose
        fuzzy = fz
        bands = bk
        count = n
    }

    /// Signatures whose MinHash shares at least one LSH band with `minhash`, with their
    /// estimated similarity, best first.
    public func fuzzyCandidates(_ minhash: [UInt32], minSimilarity: Double, maxBucket: Int = 512) -> [(IndexedSignature, Double)] {
        var seen = Set<Int32>()
        var out: [(IndexedSignature, Double)] = []
        for k in FuzzyHash.bandKeys(minhash) {
            for i in (bands[k] ?? []).prefix(maxBucket) where seen.insert(i).inserted {
                let s = FuzzyHash.similarity(minhash, fuzzy[Int(i)].signature.minhash)
                if s >= minSimilarity { out.append((fuzzy[Int(i)], s)) }
            }
        }
        return out.sorted { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0.signature.name < $1.0.signature.name }
    }

    public func contains(fullHash: UInt64) -> Bool { byFullHash[fullHash] != nil }

    /// Signatures sharing the full hash; when some also share the specific hash, only those.
    public func pool(fullHash: UInt64, specificHash: UInt64) -> (signatures: [IndexedSignature], specific: Bool) {
        guard let bySpecific = byFullHash[fullHash] else { return ([], false) }
        if let exact = bySpecific[specificHash] { return (exact, true) }
        return (bySpecific.values.flatMap { $0 }, false)
    }

    public func candidates(fullHash: UInt64) -> [FunctionSignature] {
        (byFullHash[fullHash]?.values.flatMap { $0 } ?? []).map(\.signature)
    }
}

/// A `.seesig` signature database: SQLite (system `SQLite3`), WAL off so the file is a single
/// self-contained artifact that can be copied or shipped. Thread-safe.
///
/// Schema:
/// - `meta(key, value)` — `format`, `created`.
/// - `libraries(id, name, version, architecture)`.
/// - `functions(id, library, name, full_hash, specific_hash, size, instructions, callee_count,
///   callees, ambiguous)` with indexes on `full_hash` and `specific_hash`.
public final class SignatureDatabase: @unchecked Sendable {
    public let url: URL
    private let db: OpaquePointer
    private let lock = NSLock()

    /// Open an existing database, or create one when `create` is true.
    public init(url: URL, create: Bool = false) throws(SeeError) {
        self.url = url
        let exists = FileManager.default.fileExists(atPath: url.path)
        if !exists && !create { throw .notFound("no signature database at \(url.path)") }
        if create { try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true) }
        var h: OpaquePointer?
        let flags = create ? (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) : SQLITE_OPEN_READWRITE
        guard sqlite3_open_v2(url.path, &h, flags | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let h else {
            if let h { sqlite3_close(h) }
            throw .io("cannot open signature database at \(url.path)")
        }
        db = h
        if create {
            exec("""
            PRAGMA journal_mode=DELETE;
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS libraries(id INTEGER PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL,
                architecture TEXT NOT NULL, UNIQUE(name, version, architecture));
            CREATE TABLE IF NOT EXISTS functions(id INTEGER PRIMARY KEY, library INTEGER NOT NULL REFERENCES libraries(id),
                name TEXT NOT NULL, full_hash INTEGER NOT NULL, specific_hash INTEGER NOT NULL, size INTEGER NOT NULL,
                instructions INTEGER NOT NULL, callee_count INTEGER NOT NULL, callees TEXT NOT NULL,
                callee_hashes TEXT NOT NULL DEFAULT '', ambiguous INTEGER NOT NULL DEFAULT 0, UNIQUE(library, name, full_hash, specific_hash));
            CREATE INDEX IF NOT EXISTS functions_full ON functions(full_hash);
            CREATE INDEX IF NOT EXISTS functions_specific ON functions(specific_hash);
            INSERT OR IGNORE INTO meta VALUES('format', '\(SeeSignaturesModule.formatVersion)');
            INSERT OR IGNORE INTO meta VALUES('created', '\(ISO8601DateFormatter().string(from: Date()))');
            """)
        }
        guard let f = metaValue("format"), let v = Int(f) else {
            sqlite3_close(db)
            throw .malformed("\(url.lastPathComponent) is not a See signature database (.seesig)")
        }
        guard v <= SeeSignaturesModule.formatVersion else {
            sqlite3_close(db)
            throw .unsupported("signature database format \(v) is newer than this build supports (\(SeeSignaturesModule.formatVersion))")
        }
        // Early format-1 files predate callee hashes, fuzzy hashes and call context.
        for (column, type) in [("callee_hashes", "TEXT NOT NULL DEFAULT ''"), ("loose_hash", "INTEGER NOT NULL DEFAULT 0"),
                               ("minhash", "TEXT NOT NULL DEFAULT ''"), ("callers", "TEXT NOT NULL DEFAULT ''"),
                               ("caller_hashes", "TEXT NOT NULL DEFAULT ''"), ("strings", "TEXT NOT NULL DEFAULT ''")]
            where !hasColumn("functions", column) {
            exec("ALTER TABLE functions ADD COLUMN \(column) \(type)")
        }
        exec("CREATE INDEX IF NOT EXISTS functions_loose ON functions(loose_hash)")
    }

    deinit { sqlite3_close(db) }

    // MARK: SQL helpers

    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private func exec(_ sql: String) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, sql, nil, nil, nil)
    }

    private func hasColumn(_ table: String, _ column: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &stmt, nil) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let n = sqlite3_column_text(stmt, 1), String(cString: n) == column { return true }
        }
        return false
    }

    private func metaValue(_ key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key = ?", -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, key, -1, Self.transient)
        guard sqlite3_step(stmt) == SQLITE_ROW, let t = sqlite3_column_text(stmt, 0) else { return nil }
        return String(cString: t)
    }

    private func libraryID(name: String, version: String, architecture: String) -> Int64? {
        var stmt: OpaquePointer?
        sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO libraries(name, version, architecture) VALUES(?, ?, ?)", -1, &stmt, nil)
        sqlite3_bind_text(stmt, 1, name, -1, Self.transient)
        sqlite3_bind_text(stmt, 2, version, -1, Self.transient)
        sqlite3_bind_text(stmt, 3, architecture, -1, Self.transient)
        sqlite3_step(stmt)
        sqlite3_finalize(stmt)
        stmt = nil
        guard sqlite3_prepare_v2(db, "SELECT id FROM libraries WHERE name = ? AND version = ? AND architecture = ?", -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, name, -1, Self.transient)
        sqlite3_bind_text(stmt, 2, version, -1, Self.transient)
        sqlite3_bind_text(stmt, 3, architecture, -1, Self.transient)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        return sqlite3_column_int64(stmt, 0)
    }

    // MARK: Writing

    /// Insert signatures in one transaction. Rows identical in (library, name, hashes) are
    /// skipped. Ambiguity flags are recomputed afterwards. Returns the number of new rows.
    @discardableResult
    public func add(_ signatures: [FunctionSignature]) -> Int {
        guard !signatures.isEmpty else { return 0 }
        lock.lock()
        sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil)
        var libs: [String: Int64] = [:]
        var stmt: OpaquePointer?
        sqlite3_prepare_v2(db, """
            INSERT OR IGNORE INTO functions(library, name, full_hash, specific_hash, size, instructions, callee_count, callees, callee_hashes,
                loose_hash, minhash, callers, caller_hashes, strings)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, -1, &stmt, nil)
        var added = 0
        for s in signatures {
            let key = "\(s.library)\u{0}\(s.version)\u{0}\(s.architecture)"
            let lib: Int64
            if let l = libs[key] { lib = l } else {
                guard let l = libraryID(name: s.library, version: s.version, architecture: s.architecture) else { continue }
                libs[key] = l
                lib = l
            }
            sqlite3_reset(stmt)
            sqlite3_bind_int64(stmt, 1, lib)
            sqlite3_bind_text(stmt, 2, s.name, -1, Self.transient)
            sqlite3_bind_int64(stmt, 3, Int64(bitPattern: s.fullHash))
            sqlite3_bind_int64(stmt, 4, Int64(bitPattern: s.specificHash))
            sqlite3_bind_int64(stmt, 5, Int64(s.size))
            sqlite3_bind_int64(stmt, 6, Int64(s.instructionCount))
            sqlite3_bind_int64(stmt, 7, Int64(s.calleeCount))
            sqlite3_bind_text(stmt, 8, s.calleeNames.joined(separator: "\n"), -1, Self.transient)
            sqlite3_bind_text(stmt, 9, Self.encodeHashes(s.calleeHashes), -1, Self.transient)
            sqlite3_bind_int64(stmt, 10, Int64(bitPattern: s.looseHash))
            sqlite3_bind_text(stmt, 11, FuzzyHash.encode(s.minhash), -1, Self.transient)
            sqlite3_bind_text(stmt, 12, s.callerNames.joined(separator: "\n"), -1, Self.transient)
            sqlite3_bind_text(stmt, 13, Self.encodeHashes(s.callerHashes), -1, Self.transient)
            sqlite3_bind_text(stmt, 14, Self.encodeHashes(s.stringHashes), -1, Self.transient)
            if sqlite3_step(stmt) == SQLITE_DONE, sqlite3_changes(db) > 0 { added += 1 }
        }
        sqlite3_finalize(stmt)
        sqlite3_exec(db, "COMMIT", nil, nil, nil)
        lock.unlock()
        recomputeAmbiguity()
        return added
    }

    static func encodeHashes(_ h: [UInt64]) -> String { h.map { String($0, radix: 16) }.joined(separator: ",") }
    static func decodeHashes(_ s: String) -> [UInt64] { s.isEmpty ? [] : s.split(separator: ",").compactMap { UInt64($0, radix: 16) } }

    /// Mark rows that cannot be told apart as ambiguous: same architecture, full hash, specific
    /// hash, callee names and callee hashes, but a different name.
    public func recomputeAmbiguity() {
        exec("""
        BEGIN IMMEDIATE;
        UPDATE functions SET ambiguous = 0;
        UPDATE functions SET ambiguous = 1 WHERE id IN (
            SELECT f.id FROM functions f JOIN libraries l ON l.id = f.library
            JOIN (SELECT f2.full_hash AS fh, f2.specific_hash AS sh, f2.callees AS ce, f2.callee_hashes AS ch, f2.callers AS cr,
                         f2.caller_hashes AS crh, f2.strings AS st, l2.architecture AS arch
                  FROM functions f2 JOIN libraries l2 ON l2.id = f2.library
                  GROUP BY f2.full_hash, f2.specific_hash, f2.callees, f2.callee_hashes, f2.callers, f2.caller_hashes, f2.strings, l2.architecture
                  HAVING COUNT(DISTINCT f2.name) > 1) d
            ON d.fh = f.full_hash AND d.sh = f.specific_hash AND d.ce = f.callees AND d.ch = f.callee_hashes AND d.cr = f.callers
               AND d.crh = f.caller_hashes AND d.st = f.strings AND d.arch = l.architecture);
        COMMIT;
        """)
    }

    /// Copy every signature from another database into this one. Returns rows added.
    @discardableResult
    public func merge(from other: SignatureDatabase) -> Int {
        add(other.signatures())
    }

    @discardableResult
    public func merge(from otherURL: URL) throws(SeeError) -> Int {
        let other = try SignatureDatabase(url: otherURL)
        return merge(from: other)
    }

    /// Remove all functions of one library (all versions when `version` is nil).
    @discardableResult
    public func removeLibrary(_ name: String, version: String? = nil) -> Int {
        lock.lock()
        var stmt: OpaquePointer?
        let sql = version == nil
            ? "DELETE FROM functions WHERE library IN (SELECT id FROM libraries WHERE name = ?)"
            : "DELETE FROM functions WHERE library IN (SELECT id FROM libraries WHERE name = ? AND version = ?)"
        sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        sqlite3_bind_text(stmt, 1, name, -1, Self.transient)
        if let version { sqlite3_bind_text(stmt, 2, version, -1, Self.transient) }
        sqlite3_step(stmt)
        let n = Int(sqlite3_changes(db))
        sqlite3_finalize(stmt)
        sqlite3_exec(db, "DELETE FROM libraries WHERE id NOT IN (SELECT DISTINCT library FROM functions)", nil, nil, nil)
        lock.unlock()
        recomputeAmbiguity()
        return n
    }

    // MARK: Reading

    private static let selectColumns = """
        SELECT f.name, f.full_hash, f.specific_hash, f.size, f.instructions, f.callee_count, f.callees, f.ambiguous,
               l.name, l.version, l.architecture, f.callee_hashes, f.loose_hash, f.minhash, f.callers, f.caller_hashes, f.strings
               FROM functions f JOIN libraries l ON l.id = f.library
        """

    private func rows(_ sql: String, bind: (OpaquePointer?) -> Void = { _ in }) -> [FunctionSignature] {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
        defer { sqlite3_finalize(stmt) }
        bind(stmt)
        var out: [FunctionSignature] = []
        func text(_ i: Int32) -> String { sqlite3_column_text(stmt, i).map { String(cString: $0) } ?? "" }
        while sqlite3_step(stmt) == SQLITE_ROW {
            let callees = text(6), callers = text(14)
            var sig = FunctionSignature(
                name: text(0),
                fullHash: UInt64(bitPattern: sqlite3_column_int64(stmt, 1)),
                specificHash: UInt64(bitPattern: sqlite3_column_int64(stmt, 2)),
                size: Int(sqlite3_column_int64(stmt, 3)),
                instructionCount: Int(sqlite3_column_int64(stmt, 4)),
                calleeCount: Int(sqlite3_column_int64(stmt, 5)),
                calleeNames: callees.isEmpty ? [] : callees.split(separator: "\n").map(String.init),
                calleeHashes: Self.decodeHashes(text(11)),
                library: text(8), version: text(9), architecture: text(10),
                ambiguous: sqlite3_column_int64(stmt, 7) != 0)
            sig.looseHash = UInt64(bitPattern: sqlite3_column_int64(stmt, 12))
            sig.minhash = FuzzyHash.decode(text(13))
            sig.callerNames = callers.isEmpty ? [] : callers.split(separator: "\n").map(String.init)
            sig.callerHashes = Self.decodeHashes(text(15))
            sig.stringHashes = Self.decodeHashes(text(16))
            out.append(sig)
        }
        return out
    }

    /// Every signature, optionally limited to one architecture family.
    public func signatures(architecture: String? = nil) -> [FunctionSignature] {
        guard let architecture else { return rows(Self.selectColumns) }
        return rows(Self.selectColumns + " WHERE l.architecture = ?") { sqlite3_bind_text($0, 1, architecture, -1, Self.transient) }
    }

    /// Indexed lookup by full hash.
    public func lookup(fullHash: UInt64, architecture: String? = nil) -> [FunctionSignature] {
        rows(Self.selectColumns + " WHERE f.full_hash = ?" + (architecture == nil ? "" : " AND l.architecture = ?")) { s in
            sqlite3_bind_int64(s, 1, Int64(bitPattern: fullHash))
            if let architecture { sqlite3_bind_text(s, 2, architecture, -1, Self.transient) }
        }
    }

    /// Indexed lookup by specific hash.
    public func lookup(specificHash: UInt64, architecture: String? = nil) -> [FunctionSignature] {
        rows(Self.selectColumns + " WHERE f.specific_hash = ?" + (architecture == nil ? "" : " AND l.architecture = ?")) { s in
            sqlite3_bind_int64(s, 1, Int64(bitPattern: specificHash))
            if let architecture { sqlite3_bind_text(s, 2, architecture, -1, Self.transient) }
        }
    }

    /// Signatures stored under a name (exact match).
    public func lookup(name: String) -> [FunctionSignature] {
        rows(Self.selectColumns + " WHERE f.name = ?") { sqlite3_bind_text($0, 1, name, -1, Self.transient) }
    }

    public func index(architecture: String) -> SignatureIndex {
        SignatureIndex(architecture: architecture, signatures: signatures(architecture: architecture))
    }

    private func scalar(_ sql: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return 0 }
        defer { sqlite3_finalize(stmt) }
        return sqlite3_step(stmt) == SQLITE_ROW ? Int(sqlite3_column_int64(stmt, 0)) : 0
    }

    public var count: Int { scalar("SELECT COUNT(*) FROM functions") }

    public func info() -> SignatureDatabaseInfo {
        var libs: [SignatureLibraryInfo] = []
        lock.lock()
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, """
            SELECT l.name, l.version, l.architecture, COUNT(f.id) FROM libraries l LEFT JOIN functions f ON f.library = l.id
            GROUP BY l.id ORDER BY l.name, l.version, l.architecture
            """, -1, &stmt, nil) == SQLITE_OK {
            while sqlite3_step(stmt) == SQLITE_ROW {
                func text(_ i: Int32) -> String { sqlite3_column_text(stmt, i).map { String(cString: $0) } ?? "" }
                libs.append(SignatureLibraryInfo(name: text(0), version: text(1), architecture: text(2), functions: Int(sqlite3_column_int64(stmt, 3))))
            }
        }
        sqlite3_finalize(stmt)
        lock.unlock()
        let size = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0
        return SignatureDatabaseInfo(
            path: url.path, formatVersion: Int(metaValue("format") ?? "") ?? 0,
            functions: count, ambiguous: scalar("SELECT COUNT(*) FROM functions WHERE ambiguous != 0"),
            uniqueFullHashes: scalar("SELECT COUNT(DISTINCT full_hash) FROM functions"),
            architectures: Array(Set(libs.map(\.architecture))).sorted(), libraries: libs, fileSize: size)
    }

    /// Compact the file (after large deletes or merges).
    public func vacuum() { exec("VACUUM") }
}
