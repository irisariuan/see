public import SeeCore
public import Foundation
import SeeSignatures
import SeeLoaders
import CryptoKit
import Security
import SQLite3

/// A user of a team server.
public struct TeamUser: Sendable, Hashable, Codable {
    public var name: String
    public var created: String
    public var role: TeamRole = .writer
}

/// What a user may do. Ordered: each level includes the ones below it.
public enum TeamRole: String, Sendable, Hashable, Codable, CaseIterable, Comparable {
    /// No access (only meaningful as a per-project level).
    case none
    /// Query and read records, history and events.
    case reader
    /// Also push records and publish events.
    case writer
    /// Everything, on every project, whatever the project access list says.
    case admin

    var rank: Int { Self.allCases.firstIndex(of: self) ?? 0 }
    public static func < (a: Self, b: Self) -> Bool { a.rank < b.rank }
}

/// The team server's database: users (hashed tokens), shared function records with their LSH
/// buckets and edit history, and project events. One SQLite file (WAL), thread-safe.
///
/// Schema:
/// - `users(name, token_hash, created)`: tokens are stored as SHA-256 only.
/// - `functions(id, binary_sha256, binary_name, architecture, address, exact_hash, instructions,
///   blocks, feature_version, vector, buckets, name, prototype, comment, types, user, updated)`,
///   unique on (binary_sha256, architecture, address).
/// - `history(id, func, name, prototype, comment, types, user, updated)`: every overwritten version.
/// - `lsh(bucket, func)`.
/// - `events(seq, binary_sha256, kind, address, value, user, client, time)`.
/// - `users.role`: admin, writer (default) or reader.
/// - `project_access(binary_sha256, user, level)`: a project with any rows is restricted to the
///   users listed (admins always have access); the level is capped by the user's role.
/// - `links(binary_sha256, other_sha256, user, time)`: rebuilt binaries that share a project.
public final class TeamStore: @unchecked Sendable {
    public static let formatVersion = 1
    public let url: URL
    public let lsh = LSHParameters.default
    private let db: OpaquePointer
    private let lock = NSRecursiveLock()

    public init(url: URL) throws(SeeError) {
        self.url = url
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var h: OpaquePointer?
        guard sqlite3_open_v2(url.path, &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let h else {
            if let h { sqlite3_close(h) }
            throw .io("cannot open team server database at \(url.path)")
        }
        db = h
        sqlite3_busy_timeout(db, 5000)
        sqlite3_exec(db, """
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS functions(id INTEGER PRIMARY KEY, binary_sha256 TEXT NOT NULL, binary_name TEXT,
            architecture TEXT NOT NULL, address INTEGER NOT NULL, exact_hash INTEGER NOT NULL, instructions INTEGER NOT NULL,
            blocks INTEGER NOT NULL, feature_version INTEGER NOT NULL, vector BLOB NOT NULL, buckets BLOB NOT NULL,
            name TEXT NOT NULL, prototype TEXT, comment TEXT, types TEXT, user TEXT NOT NULL, updated TEXT NOT NULL,
            UNIQUE(binary_sha256, architecture, address));
        CREATE INDEX IF NOT EXISTS functions_exact ON functions(exact_hash);
        CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, func INTEGER NOT NULL REFERENCES functions(id) ON DELETE CASCADE,
            name TEXT NOT NULL, prototype TEXT, comment TEXT, types TEXT, user TEXT NOT NULL, updated TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS lsh(bucket INTEGER NOT NULL, func INTEGER NOT NULL, PRIMARY KEY(bucket, func)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, binary_sha256 TEXT NOT NULL, kind TEXT NOT NULL,
            address INTEGER NOT NULL, name TEXT, value TEXT, user TEXT NOT NULL, client TEXT NOT NULL, time TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS events_binary ON events(binary_sha256, seq);
        CREATE TABLE IF NOT EXISTS project_access(binary_sha256 TEXT NOT NULL, user TEXT NOT NULL, level TEXT NOT NULL,
            PRIMARY KEY(binary_sha256, user)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS links(binary_sha256 TEXT NOT NULL, other_sha256 TEXT NOT NULL, user TEXT NOT NULL, time TEXT NOT NULL,
            PRIMARY KEY(binary_sha256, other_sha256)) WITHOUT ROWID;
        INSERT OR IGNORE INTO meta VALUES('format', '\(Self.formatVersion)');
        """, nil, nil, nil)
        // Added after format 1 shipped; fails harmlessly when the column exists.
        sqlite3_exec(db, "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'writer'", nil, nil, nil)
        guard let f = text("SELECT value FROM meta WHERE key='format'").flatMap({ Int($0) }) else {
            sqlite3_close(db)
            throw .malformed("\(url.lastPathComponent) is not a See team server database")
        }
        guard f <= Self.formatVersion else {
            sqlite3_close(db)
            throw .unsupported("team server database format \(f) is newer than this build supports (\(Self.formatVersion))")
        }
    }

    deinit { sqlite3_close(db) }

    /// `~/Library/Application Support/See/TeamServer/team.seeteam`.
    public static var defaultURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appending(path: "Library/Application Support")
        return base.appending(path: "See/TeamServer/team.seeteam")
    }

    // MARK: SQL helpers

    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private func exec(_ sql: String) { sqlite3_exec(db, sql, nil, nil, nil) }

    private func prepare(_ sql: String) -> OpaquePointer? {
        var s: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &s, nil) == SQLITE_OK else { return nil }
        return s
    }

    private func scalar(_ sql: String) -> Int64 {
        guard let s = prepare(sql) else { return 0 }
        defer { sqlite3_finalize(s) }
        return sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int64(s, 0) : 0
    }

    private func text(_ sql: String) -> String? {
        guard let s = prepare(sql) else { return nil }
        defer { sqlite3_finalize(s) }
        guard sqlite3_step(s) == SQLITE_ROW else { return nil }
        return Self.col(s, 0)
    }

    private func bind(_ s: OpaquePointer?, _ i: Int32, _ v: String?) {
        if let v { sqlite3_bind_text(s, i, v, -1, Self.transient) } else { sqlite3_bind_null(s, i) }
    }

    private func bind(_ s: OpaquePointer?, _ i: Int32, _ d: Data) {
        _ = d.withUnsafeBytes { sqlite3_bind_blob(s, i, $0.baseAddress, Int32($0.count), Self.transient) }
    }

    private static func col(_ s: OpaquePointer?, _ i: Int32) -> String? {
        guard let c = sqlite3_column_text(s, i) else { return nil }
        return String(cString: c)
    }

    private static func blob(_ s: OpaquePointer?, _ i: Int32) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: sqlite3_column_blob(s, i), count: Int(sqlite3_column_bytes(s, i)))
    }

    private static func bucketBlob(_ b: [Int64]) -> Data {
        var d = Data(capacity: b.count * 8)
        for v in b { var x = v.littleEndian; withUnsafeBytes(of: &x) { d.append(contentsOf: $0) } }
        return d
    }

    private static func buckets(_ raw: UnsafeRawBufferPointer) -> [Int64] {
        guard raw.baseAddress != nil else { return [] }
        return (0..<raw.count / 8).map { Int64(littleEndian: raw.loadUnaligned(fromByteOffset: $0 * 8, as: Int64.self)) }
    }

    // MARK: Users

    static func hashToken(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// A new random token (32 bytes, hex).
    public static func generateToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            for i in bytes.indices { bytes[i] = UInt8.random(in: 0...255) }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Add a user (or give an existing one a new token). Returns the token; only its hash is kept.
    @discardableResult
    public func addUser(_ name: String, token: String? = nil) throws(SeeError) -> String {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 64, !name.contains(where: { $0.isNewline }) else {
            throw .invalidArgument(field: "name", message: "user names are 1 to 64 characters on one line")
        }
        let token = token ?? Self.generateToken()
        guard token.count >= 16 else { throw .invalidArgument(field: "token", message: "tokens must be at least 16 characters") }
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("INSERT INTO users(name, token_hash, created) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET token_hash=excluded.token_hash") else {
            throw .io("cannot write users")
        }
        defer { sqlite3_finalize(s) }
        bind(s, 1, name); bind(s, 2, Self.hashToken(token)); bind(s, 3, TeamWire.now())
        guard sqlite3_step(s) == SQLITE_DONE else { throw .io("cannot add user: \(String(cString: sqlite3_errmsg(db)))") }
        return token
    }

    @discardableResult
    public func removeUser(_ name: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("DELETE FROM users WHERE name=?") else { return false }
        defer { sqlite3_finalize(s) }
        bind(s, 1, name)
        _ = sqlite3_step(s)
        return sqlite3_changes(db) > 0
    }

    public func users() -> [TeamUser] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT name, created, role FROM users ORDER BY name") else { return [] }
        defer { sqlite3_finalize(s) }
        var out: [TeamUser] = []
        while sqlite3_step(s) == SQLITE_ROW {
            out.append(TeamUser(name: Self.col(s, 0) ?? "", created: Self.col(s, 1) ?? "",
                                role: Self.col(s, 2).flatMap(TeamRole.init(rawValue:)) ?? .writer))
        }
        return out
    }

    // MARK: Roles and project access

    /// Set a user's global role.
    public func setRole(_ name: String, _ role: TeamRole) throws(SeeError) {
        guard role != .none else { throw .invalidArgument(field: "role", message: "a user's role is admin, writer or reader; remove the user instead") }
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("UPDATE users SET role=? WHERE name=?") else { throw .io("cannot write users") }
        defer { sqlite3_finalize(s) }
        bind(s, 1, role.rawValue); bind(s, 2, name)
        _ = sqlite3_step(s)
        guard sqlite3_changes(db) > 0 else { throw .notFound("no user named \(name)") }
    }

    /// A user's global role (nil for an unknown user).
    public func role(of name: String) -> TeamRole? {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT role FROM users WHERE name=?") else { return nil }
        defer { sqlite3_finalize(s) }
        bind(s, 1, name)
        guard sqlite3_step(s) == SQLITE_ROW else { return nil }
        return Self.col(s, 0).flatMap(TeamRole.init(rawValue:)) ?? .writer
    }

    /// Give `user` `level` on one project (restricting the project to its access list), or with
    /// `level` nil remove the user's row (a project with no rows left is open again).
    public func grant(binarySha256 sha: String, user: String, level: TeamRole?) throws(SeeError) {
        let sha = sha.lowercased()
        guard sha.count == 64, sha.allSatisfy(\.isHexDigit) else { throw .invalidArgument(field: "sha256", message: "not a SHA-256") }
        lock.lock(); defer { lock.unlock() }
        let sql = level == nil ? "DELETE FROM project_access WHERE binary_sha256=? AND user=?"
            : "INSERT INTO project_access VALUES(?,?,?) ON CONFLICT(binary_sha256, user) DO UPDATE SET level=excluded.level"
        guard let s = prepare(sql) else { throw .io("cannot write project access") }
        defer { sqlite3_finalize(s) }
        bind(s, 1, sha); bind(s, 2, user)
        if let level { bind(s, 3, level.rawValue) }
        guard sqlite3_step(s) == SQLITE_DONE else { throw .io("cannot write project access: \(String(cString: sqlite3_errmsg(db)))") }
    }

    /// The access list of one project (empty when the project is open to every user).
    public func access(binarySha256 sha: String) -> [String: TeamRole] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT user, level FROM project_access WHERE binary_sha256=?") else { return [:] }
        defer { sqlite3_finalize(s) }
        bind(s, 1, sha.lowercased())
        var out: [String: TeamRole] = [:]
        while sqlite3_step(s) == SQLITE_ROW { out[Self.col(s, 0) ?? ""] = Self.col(s, 1).flatMap(TeamRole.init(rawValue:)) ?? TeamRole.none }
        return out
    }

    /// Answers "what may this user do on that project" for one request, caching per project.
    public final class Access: @unchecked Sendable {
        public let user: String
        public let role: TeamRole
        private let store: TeamStore
        private var cache: [String: TeamRole] = [:]
        init(store: TeamStore, user: String, role: TeamRole) { self.store = store; self.user = user; self.role = role }

        public func level(_ sha: String) -> TeamRole {
            if role == .admin { return .admin }
            let sha = sha.lowercased()
            if let l = cache[sha] { return l }
            let list = store.access(binarySha256: sha)
            let l = list.isEmpty ? role : min(role, list[user] ?? TeamRole.none)
            cache[sha] = l
            return l
        }
        public func canRead(_ sha: String) -> Bool { level(sha) >= .reader }
        public func canWrite(_ sha: String) -> Bool { level(sha) >= .writer }
    }

    /// The access checker for one user (nil for an unknown user).
    public func access(for user: String) -> Access? {
        role(of: user).map { Access(store: self, user: user, role: $0) }
    }

    /// The user owning `token`, or nil.
    public func user(token: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT name FROM users WHERE token_hash=?") else { return nil }
        defer { sqlite3_finalize(s) }
        bind(s, 1, Self.hashToken(token))
        return sqlite3_step(s) == SQLITE_ROW ? Self.col(s, 0) : nil
    }

    // MARK: Functions

    private static let recordColumns = "id, binary_sha256, binary_name, architecture, address, exact_hash, instructions, blocks, feature_version, vector, name, prototype, comment, types, user, updated"

    private static func record(_ s: OpaquePointer?) -> (Int64, TeamFunctionRecord) {
        let v = SparseVector(blob: blob(s, 9))
        var r = TeamFunctionRecord(binarySha256: col(s, 1) ?? "", binaryName: col(s, 2), architecture: col(s, 3) ?? "",
                                   features: FunctionFeatures(address: UInt64(bitPattern: sqlite3_column_int64(s, 4)), symbol: nil, name: col(s, 10) ?? "",
                                                              instructions: Int(sqlite3_column_int64(s, 6)), blocks: Int(sqlite3_column_int64(s, 7)),
                                                              exactHash: UInt64(bitPattern: sqlite3_column_int64(s, 5)), vector: v),
                                   prototype: col(s, 11), comment: col(s, 12), types: col(s, 13))
        r.featureVersion = Int(sqlite3_column_int64(s, 8))
        r.user = col(s, 14)
        r.updated = col(s, 15)
        return (sqlite3_column_int64(s, 0), r)
    }

    private static func validate(_ r: TeamFunctionRecord) -> String? {
        if r.binarySha256.count != 64 || !r.binarySha256.allSatisfy(\.isHexDigit) { return "binary_sha256 must be 64 hex digits" }
        if r.architecture.isEmpty || r.architecture.count > 32 { return "architecture is missing" }
        if TeamWire.parseHex(r.exactHash) == nil { return "exact_hash is not hex" }
        if r.name.isEmpty || r.name.count > 4096 { return "name must be 1 to 4096 characters" }
        if (r.prototype?.count ?? 0) > 16_384 || (r.comment?.count ?? 0) > 65_536 || (r.types?.count ?? 0) > 262_144 { return "metadata too large" }
        if r.vector.ids.count != r.vector.weights.count || r.vector.ids.count > 4096 { return "malformed vector" }
        return nil
    }

    /// Store pushed records for `user`. Same (file, architecture, address) replaces the earlier
    /// record (last writer wins); the old version goes to `history`, and a replacement of
    /// another user's different metadata is reported.
    public func push(_ records: [TeamFunctionRecord], user: String) -> TeamPushResponse {
        lock.lock(); defer { lock.unlock() }
        var out = TeamPushResponse(created: 0, updated: 0, unchanged: 0, rejected: [], replaced: [])
        exec("BEGIN IMMEDIATE")
        defer { exec("COMMIT") }
        let now = TeamWire.now()
        guard let find = prepare("SELECT \(Self.recordColumns), buckets FROM functions WHERE binary_sha256=? AND architecture=? AND address=?"),
              let ins = prepare("""
                INSERT INTO functions(binary_sha256, binary_name, architecture, address, exact_hash, instructions, blocks, feature_version,
                    vector, buckets, name, prototype, comment, types, user, updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """),
              let upd = prepare("""
                UPDATE functions SET binary_name=?, exact_hash=?, instructions=?, blocks=?, feature_version=?, vector=?, buckets=?,
                    name=?, prototype=?, comment=?, types=?, user=?, updated=? WHERE id=?
                """),
              let hist = prepare("INSERT INTO history(func, name, prototype, comment, types, user, updated) VALUES(?,?,?,?,?,?,?)"),
              let addL = prepare("INSERT OR IGNORE INTO lsh(bucket, func) VALUES(?,?)"),
              let delL = prepare("DELETE FROM lsh WHERE bucket=? AND func=?") else {
            out.rejected = records.map { "\($0.id): database error" }
            return out
        }
        defer { [find, ins, upd, hist, addL, delL].forEach { sqlite3_finalize($0) } }
        for var r in records {
            if let why = Self.validate(r) { out.rejected.append("\(r.id): \(why)"); continue }
            r.binarySha256 = r.binarySha256.lowercased()
            let v = r.vector.sparse
            let buckets = lsh.buckets(v)
            sqlite3_reset(find)
            bind(find, 1, r.binarySha256); bind(find, 2, r.architecture); sqlite3_bind_int64(find, 3, Int64(bitPattern: r.address))
            if sqlite3_step(find) == SQLITE_ROW {
                let (id, old) = Self.record(find)
                let oldBuckets = Self.buckets(Self.blob(find, 16))
                if old.sameMetadata(r) && old.exactHash == r.exactHash { out.unchanged += 1; continue }
                sqlite3_reset(hist)
                sqlite3_bind_int64(hist, 1, id)
                bind(hist, 2, old.name); bind(hist, 3, old.prototype); bind(hist, 4, old.comment); bind(hist, 5, old.types)
                bind(hist, 6, old.user ?? ""); bind(hist, 7, old.updated ?? "")
                _ = sqlite3_step(hist)
                if old.user != user && !old.sameMetadata(r) { out.replaced.append(TeamReplacement(previous: old, name: r.name)) }
                sqlite3_reset(upd)
                bind(upd, 1, r.binaryName ?? old.binaryName)
                sqlite3_bind_int64(upd, 2, Int64(bitPattern: r.exactHashValue))
                sqlite3_bind_int64(upd, 3, Int64(r.instructions)); sqlite3_bind_int64(upd, 4, Int64(r.blocks))
                sqlite3_bind_int64(upd, 5, Int64(r.featureVersion))
                bind(upd, 6, v.blob); bind(upd, 7, Self.bucketBlob(buckets))
                bind(upd, 8, r.name); bind(upd, 9, r.prototype); bind(upd, 10, r.comment); bind(upd, 11, r.types)
                bind(upd, 12, user); bind(upd, 13, now)
                sqlite3_bind_int64(upd, 14, id)
                guard sqlite3_step(upd) == SQLITE_DONE else { out.rejected.append("\(r.id): \(String(cString: sqlite3_errmsg(db)))"); continue }
                for b in oldBuckets {
                    sqlite3_reset(delL); sqlite3_bind_int64(delL, 1, b); sqlite3_bind_int64(delL, 2, id); _ = sqlite3_step(delL)
                }
                for b in buckets {
                    sqlite3_reset(addL); sqlite3_bind_int64(addL, 1, b); sqlite3_bind_int64(addL, 2, id); _ = sqlite3_step(addL)
                }
                out.updated += 1
            } else {
                sqlite3_reset(ins)
                bind(ins, 1, r.binarySha256); bind(ins, 2, r.binaryName); bind(ins, 3, r.architecture)
                sqlite3_bind_int64(ins, 4, Int64(bitPattern: r.address))
                sqlite3_bind_int64(ins, 5, Int64(bitPattern: r.exactHashValue))
                sqlite3_bind_int64(ins, 6, Int64(r.instructions)); sqlite3_bind_int64(ins, 7, Int64(r.blocks))
                sqlite3_bind_int64(ins, 8, Int64(r.featureVersion))
                bind(ins, 9, v.blob); bind(ins, 10, Self.bucketBlob(buckets))
                bind(ins, 11, r.name); bind(ins, 12, r.prototype); bind(ins, 13, r.comment); bind(ins, 14, r.types)
                bind(ins, 15, user); bind(ins, 16, now)
                guard sqlite3_step(ins) == SQLITE_DONE else { out.rejected.append("\(r.id): \(String(cString: sqlite3_errmsg(db)))"); continue }
                let id = sqlite3_last_insert_rowid(db)
                for b in buckets {
                    sqlite3_reset(addL); sqlite3_bind_int64(addL, 1, b); sqlite3_bind_int64(addL, 2, id); _ = sqlite3_step(addL)
                }
                out.created += 1
            }
        }
        return out
    }

    private func records(where clause: String, _ binder: (OpaquePointer?) -> Void, limit: Int = 100_000) -> [(Int64, TeamFunctionRecord)] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT \(Self.recordColumns) FROM functions WHERE \(clause) LIMIT \(limit)") else { return [] }
        defer { sqlite3_finalize(s) }
        binder(s)
        var out: [(Int64, TeamFunctionRecord)] = []
        while sqlite3_step(s) == SQLITE_ROW { out.append(Self.record(s)) }
        return out
    }

    /// Records with this exact hash.
    public func records(exactHash: UInt64, limit: Int = 200) -> [TeamFunctionRecord] {
        records(where: "exact_hash=?", { sqlite3_bind_int64($0, 1, Int64(bitPattern: exactHash)) }, limit: limit).map(\.1)
    }

    /// Every record of one file, by address.
    public func records(binarySha256 sha: String) -> [TeamFunctionRecord] {
        records(where: "binary_sha256=? ORDER BY address", { self.bind($0, 1, sha.lowercased()) }).map(\.1)
    }

    /// Earlier versions of one record, oldest first.
    public func history(binarySha256 sha: String, architecture: String, address: UInt64) -> [TeamFunctionRecord] {
        lock.lock(); defer { lock.unlock() }
        guard let current = records(where: "binary_sha256=? AND architecture=? AND address=?", {
            self.bind($0, 1, sha.lowercased()); self.bind($0, 2, architecture); sqlite3_bind_int64($0, 3, Int64(bitPattern: address))
        }).first, let s = prepare("SELECT name, prototype, comment, types, user, updated FROM history WHERE func=? ORDER BY id") else { return [] }
        defer { sqlite3_finalize(s) }
        sqlite3_bind_int64(s, 1, current.0)
        var out: [TeamFunctionRecord] = []
        while sqlite3_step(s) == SQLITE_ROW {
            var r = current.1
            r.name = Self.col(s, 0) ?? ""; r.prototype = Self.col(s, 1); r.comment = Self.col(s, 2); r.types = Self.col(s, 3)
            r.user = Self.col(s, 4); r.updated = Self.col(s, 5)
            out.append(r)
        }
        return out
    }

    /// Restore an earlier version of one record (`version` indexes `history`, oldest first; −1 is
    /// the newest earlier version). The current version goes to history, as with a push.
    @discardableResult
    public func rollback(binarySha256 sha: String, architecture: String, address: UInt64, version: Int = -1, user: String) throws(SeeError) -> TeamFunctionRecord {
        lock.lock(); defer { lock.unlock() }
        let versions = history(binarySha256: sha, architecture: architecture, address: address)
        guard !versions.isEmpty else { throw .notFound("no earlier version of \(architecture) \(TeamWire.hex(address)) in \(sha)") }
        let i = version < 0 ? versions.count + version : version
        guard versions.indices.contains(i) else { throw .invalidArgument(field: "version", message: "versions are 0…\(versions.count - 1)") }
        let r = versions[i]
        let out = push([r], user: user)
        if let why = out.rejected.first { throw .io("rollback failed: \(why)") }
        return r
    }

    /// Record that `other` is a rebuild of `sha` (both directions are returned by `links`).
    public func link(binarySha256 sha: String, to other: String, user: String) throws(SeeError) {
        let a = sha.lowercased(), b = other.lowercased()
        guard [a, b].allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }), a != b else {
            throw .invalidArgument(field: "sha256", message: "need two different SHA-256 values")
        }
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("INSERT OR REPLACE INTO links VALUES(?,?,?,?)") else { throw .io("cannot write links") }
        defer { sqlite3_finalize(s) }
        bind(s, 1, a); bind(s, 2, b); bind(s, 3, user); bind(s, 4, TeamWire.now())
        guard sqlite3_step(s) == SQLITE_DONE else { throw .io("cannot write links: \(String(cString: sqlite3_errmsg(db)))") }
    }

    /// Files linked to `sha` as rebuilds, in either direction.
    public func links(binarySha256 sha: String) -> [String] {
        lock.lock(); defer { lock.unlock() }
        guard let s = prepare("SELECT other_sha256 FROM links WHERE binary_sha256=?1 UNION SELECT binary_sha256 FROM links WHERE other_sha256=?1 ORDER BY 1") else { return [] }
        defer { sqlite3_finalize(s) }
        bind(s, 1, sha.lowercased())
        var out: [String] = []
        while sqlite3_step(s) == SQLITE_ROW { if let v = Self.col(s, 0) { out.append(v) } }
        return out
    }

    /// Similar records for each query function: the same function of the same file first, then
    /// exact-hash and LSH candidates re-ranked by `SimilaritySearch.similarity`.
    /// LSH buckets holding more functions than this are skipped (they match everything).
    static let popularBucket = 4096

    /// Candidate rows for every query function, fetched in batches: one temp-table join for the
    /// LSH buckets, one `IN` query per 500 exact hashes, and one fetch of all candidate rows.
    private func candidates(_ qs: [TeamQueryFunction], _ vectors: [SparseVector]) -> [[Int64: TeamFunctionRecord]] {
        lock.lock(); defer { lock.unlock() }
        var perQuery = [Set<Int64>](repeating: [], count: qs.count)
        var rowCache: [Int64: TeamFunctionRecord] = [:]
        // Same function of the same file.
        for (i, q) in qs.enumerated() {
            guard let sha = q.binarySha256, let a = q.address else { continue }
            for (id, r) in records(where: "binary_sha256=? AND architecture=? AND address=?", {
                self.bind($0, 1, sha.lowercased()); self.bind($0, 2, q.architecture); sqlite3_bind_int64($0, 3, Int64(bitPattern: a))
            }) { perQuery[i].insert(id); rowCache[id] = r }
        }
        // Exact hashes.
        var byHash: [UInt64: [Int]] = [:]
        for (i, q) in qs.enumerated() { byHash[TeamWire.parseHex(q.exactHash) ?? 0, default: []].append(i) }
        let hashes = Array(byHash.keys)
        for chunk in stride(from: 0, to: hashes.count, by: 500).map({ Array(hashes[$0..<min(hashes.count, $0 + 500)]) }) {
            let list = chunk.map { String(Int64(bitPattern: $0)) }.joined(separator: ",")
            var perHash: [UInt64: Int] = [:]
            for (id, r) in records(where: "exact_hash IN (\(list))", { _ in }, limit: 200 * chunk.count) {
                let h = r.exactHashValue
                guard perHash[h, default: 0] < 200 else { continue }
                perHash[h, default: 0] += 1
                rowCache[id] = r
                for i in byHash[h] ?? [] { perQuery[i].insert(id) }
            }
        }
        // LSH buckets through a temp table.
        exec("CREATE TEMP TABLE IF NOT EXISTS team_qb(q INTEGER NOT NULL, bucket INTEGER NOT NULL)")
        exec("DELETE FROM team_qb")
        if let ins = prepare("INSERT INTO team_qb VALUES(?,?)") {
            exec("BEGIN")
            for (i, v) in vectors.enumerated() {
                for b in lsh.buckets(v) {
                    sqlite3_reset(ins); sqlite3_bind_int64(ins, 1, Int64(i)); sqlite3_bind_int64(ins, 2, b); _ = sqlite3_step(ins)
                }
            }
            exec("COMMIT")
            sqlite3_finalize(ins)
        }
        if let s = prepare("""
            SELECT qb.q, l.func FROM team_qb qb JOIN lsh l ON l.bucket = qb.bucket
            WHERE qb.bucket NOT IN (SELECT bucket FROM lsh WHERE bucket IN (SELECT DISTINCT bucket FROM team_qb)
                                    GROUP BY bucket HAVING count(*) > \(Self.popularBucket))
            """) {
            var counts = [[Int64: Int]](repeating: [:], count: qs.count)
            while sqlite3_step(s) == SQLITE_ROW { counts[Int(sqlite3_column_int64(s, 0))][sqlite3_column_int64(s, 1), default: 0] += 1 }
            sqlite3_finalize(s)
            for i in counts.indices {
                for id in counts[i].sorted(by: { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }).prefix(400).map(\.key) {
                    perQuery[i].insert(id)
                }
            }
        }
        exec("DELETE FROM team_qb")
        let missing = Set(perQuery.joined()).subtracting(rowCache.keys).sorted()
        for chunk in stride(from: 0, to: missing.count, by: 5000).map({ Array(missing[$0..<min(missing.count, $0 + 5000)]) }) {
            for (id, r) in records(where: "id IN (\(chunk.map(String.init).joined(separator: ",")))", { _ in }) { rowCache[id] = r }
        }
        return perQuery.map { ids in Dictionary(uniqueKeysWithValues: ids.compactMap { id in rowCache[id].map { (id, $0) } }) }
    }

    public func query(_ request: TeamQueryRequest, access: Access? = nil) -> TeamQueryResponse {
        let topK = max(1, min(50, request.topK))
        var results: [TeamQueryResult] = []
        let qs = Array(request.functions.prefix(20_000))
        let vectors = qs.map(\.vector.sparse)
        let candidates = candidates(qs, vectors)
        for (qi, q) in qs.enumerated() {
            let qv = vectors[qi]
            let qHash = TeamWire.parseHex(q.exactHash) ?? 0
            let family = CPUArchitecture(rawValue: q.architecture).map(SignatureArchitecture.family) ?? q.architecture
            var scored: [TeamMatch] = []
            for r in candidates[qi].values {
                if let access, !access.canRead(r.binarySha256) { continue }
                let same = q.binarySha256?.lowercased() == r.binarySha256 && q.address == r.address && q.architecture == r.architecture
                var shared: Set<FeatureCategory>?
                if !same {
                    if r.featureVersion != q.featureVersion {
                        let s = FeatureSchemes.shared(q.featureVersion, r.featureVersion)
                        guard !s.isEmpty else { continue }
                        shared = s
                    }
                    let rf = CPUArchitecture(rawValue: r.architecture).map(SignatureArchitecture.family) ?? r.architecture
                    guard request.crossArchitecture || rf == family else { continue }
                }
                let exact = same || (shared == nil && r.exactHashValue == qHash && r.instructions == q.instructions)
                var sim: Double
                if exact { sim = 1 }
                else if let shared {
                    let rv = r.vector.sparse
                    sim = SimilaritySearch.similarity(qv.restricted(to: shared), q.instructions, rv.restricted(to: shared), r.instructions)
                    // Less evidence when the shared categories carry little of either vector.
                    sim *= 0.85 + 0.15 * min(qv.coverage(of: shared), rv.coverage(of: shared))
                } else { sim = SimilaritySearch.similarity(qv, q.instructions, r.vector.sparse, r.instructions) }
                guard same || sim >= request.minSimilarity else { continue }
                scored.append(TeamMatch(record: r, similarity: sim, confidence: 0, exact: exact, sameFunction: same, partial: shared == nil ? nil : true))
            }
            scored.sort {
                $0.sameFunction != $1.sameFunction ? $0.sameFunction
                    : $0.similarity != $1.similarity ? $0.similarity > $1.similarity : $0.record.id < $1.record.id
            }
            var best: [String: Double] = [:]
            var top1: (String, Double)?, top2: Double = 0
            for m in scored where best[m.record.name] == nil {
                best[m.record.name] = m.similarity
                if top1 == nil { top1 = (m.record.name, m.similarity) } else if top2 == 0 { top2 = m.similarity }
            }
            for i in scored.indices {
                let n = scored[i].record.name
                let other = top1.map { $0.0 == n ? top2 : $0.1 } ?? 0
                let copies = scored.filter { $0.record.name == n }.count
                scored[i].confidence = scored[i].sameFunction ? 1
                    : SimilaritySearch.confidence(similarity: scored[i].similarity, instructions: min(q.instructions, scored[i].record.instructions),
                                                  margin: scored[i].similarity - other, copies: copies, exact: scored[i].exact)
                if scored[i].partial == true { scored[i].confidence *= 0.8 }
            }
            results.append(TeamQueryResult(key: q.key, matches: Array(scored.prefix(topK))))
        }
        return TeamQueryResponse(results: results)
    }

    // MARK: Events

    /// Append events for one project (binary SHA-256) and return them with their sequence numbers.
    public func publish(binarySha256 sha: String, _ request: TeamPublishRequest, user: String) -> [TeamEvent] {
        lock.lock(); defer { lock.unlock() }
        let sha = sha.lowercased()
        let now = TeamWire.now()
        guard let s = prepare("INSERT INTO events(binary_sha256, kind, address, name, value, user, client, time) VALUES(?,?,?,?,?,?,?,?)") else { return [] }
        defer { sqlite3_finalize(s) }
        exec("BEGIN IMMEDIATE")
        defer { exec("COMMIT") }
        var out: [TeamEvent] = []
        for e in request.events.prefix(10_000) where (e.value?.count ?? 0) <= 262_144 {
            sqlite3_reset(s)
            bind(s, 1, sha); bind(s, 2, e.kind.rawValue); sqlite3_bind_int64(s, 3, Int64(bitPattern: e.address))
            bind(s, 4, e.name); bind(s, 5, e.value); bind(s, 6, user); bind(s, 7, String(request.client.prefix(64))); bind(s, 8, now)
            guard sqlite3_step(s) == SQLITE_DONE else { continue }
            out.append(TeamEvent(seq: sqlite3_last_insert_rowid(db), binarySha256: sha, kind: e.kind, address: e.address, name: e.name, value: e.value,
                                 user: user, client: String(request.client.prefix(64)), time: now))
        }
        return out
    }

    /// Events of one project after `since`, oldest first.
    public func events(binarySha256 sha: String, since: Int64, limit: Int = 5000, kinds: Set<TeamEventKind> = Set(TeamEventKind.allCases)) -> TeamEventsResponse {
        lock.lock(); defer { lock.unlock() }
        let sha = sha.lowercased()
        var out: [TeamEvent] = []
        if let s = prepare("SELECT seq, kind, address, name, value, user, client, time FROM events WHERE binary_sha256=? AND seq>? ORDER BY seq LIMIT ?") {
            bind(s, 1, sha); sqlite3_bind_int64(s, 2, since); sqlite3_bind_int64(s, 3, Int64(limit))
            while sqlite3_step(s) == SQLITE_ROW {
                guard let kind = Self.col(s, 1).flatMap(TeamEventKind.init(rawValue:)), kinds.contains(kind) else { continue }
                out.append(TeamEvent(seq: sqlite3_column_int64(s, 0), binarySha256: sha, kind: kind,
                                     address: UInt64(bitPattern: sqlite3_column_int64(s, 2)), name: Self.col(s, 3), value: Self.col(s, 4),
                                     user: Self.col(s, 5) ?? "", client: Self.col(s, 6) ?? "", time: Self.col(s, 7) ?? ""))
            }
            sqlite3_finalize(s)
        }
        var latest: Int64 = since
        if let s = prepare("SELECT max(seq) FROM events WHERE binary_sha256=?") {
            bind(s, 1, sha)
            if sqlite3_step(s) == SQLITE_ROW { latest = max(latest, sqlite3_column_int64(s, 0)) }
            sqlite3_finalize(s)
        }
        return TeamEventsResponse(events: out, latest: out.last.map { max($0.seq, out.count == limit ? $0.seq : latest) } ?? latest)
    }

    public func status(user: String) -> TeamStatus {
        lock.lock(); defer { lock.unlock() }
        return TeamStatus(protocolVersion: TeamWire.protocolVersion, featureVersion: SeeSimilarityModule.featureVersion, user: user,
                          functions: Int(scalar("SELECT count(*) FROM functions")),
                          binaries: Int(scalar("SELECT count(DISTINCT binary_sha256) FROM functions")),
                          users: Int(scalar("SELECT count(*) FROM users")),
                          latestEvent: scalar("SELECT coalesce(max(seq), 0) FROM events"),
                          role: role(of: user)?.rawValue)
    }
}
