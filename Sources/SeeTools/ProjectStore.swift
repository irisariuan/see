public import SeeCore
public import SeeAnalysis
public import SeeLoaders
public import Foundation
import SQLite3
import SeeTypes
import Synchronization

/// SQLite-backed persistence for user annotations (names, comments, bookmarks, local variable names). Writes are
/// incremental: each edit upserts one row inside a WAL-mode database. Analysis results are
/// recomputed on open (fast and parallel), so only human/agent work is stored.
public final class ProjectStore: @unchecked Sendable {
    public let url: URL
    private let db: OpaquePointer
    private let lock = NSLock()
    private var observer: UUID?
    private weak var program: Program?

    public init(url: URL) throws(SeeError) {
        self.url = url
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var h: OpaquePointer?
        guard sqlite3_open_v2(url.path, &h, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let h else {
            throw .io("cannot open project database at \(url.path)")
        }
        db = h
        exec("""
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS names(address INTEGER PRIMARY KEY, name TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS comments(address INTEGER PRIMARY KEY, text TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS inline_comments(address INTEGER PRIMARY KEY, text TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS bookmarks(address INTEGER PRIMARY KEY, note TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS locals(function INTEGER NOT NULL, original TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(function, original));
        CREATE TABLE IF NOT EXISTS constant_representations(function INTEGER PRIMARY KEY, formats TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS patches(address INTEGER PRIMARY KEY, original BLOB NOT NULL, patched BLOB NOT NULL);
        INSERT OR IGNORE INTO meta VALUES('schema','1');
        """)
        // v2: bookmark tags (JSON array).
        if !columnExists("bookmarks", "tags") { exec("ALTER TABLE bookmarks ADD COLUMN tags TEXT NOT NULL DEFAULT '[]'; UPDATE meta SET value='2' WHERE key='schema';") }
        createTypeTables()
    }

    deinit {
        if let observer { program?.removeObserver(observer) }
        sqlite3_close(db)
    }

    private func exec(_ sql: String) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, sql, nil, nil, nil)
    }

    private func columnExists(_ table: String, _ column: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table))", -1, &stmt, nil) == SQLITE_OK else { return false }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let n = sqlite3_column_text(stmt, 1), String(cString: n) == column { return true }
        }
        return false
    }

    /// Generic text-column query; column 0 is the address, the rest are strings.
    private func textRows(_ sql: String, columns: Int) -> [(Address, [String])] {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
        defer { sqlite3_finalize(stmt) }
        var out: [(Address, [String])] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let a = Address(bitPattern: sqlite3_column_int64(stmt, 0))
            out.append((a, (1...columns).map { i in sqlite3_column_text(stmt, Int32(i)).map { String(cString: $0) } ?? "" }))
        }
        return out
    }

    private func run(_ sql: String, _ addr: Address, _ texts: [String]) {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int64(stmt, 1, Int64(bitPattern: addr))
        for (i, t) in texts.enumerated() { sqlite3_bind_text(stmt, Int32(i + 2), t, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        sqlite3_step(stmt)
    }

    private func rows(_ sql: String) -> [(Address, String)] {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return [] }
        defer { sqlite3_finalize(stmt) }
        var out: [(Address, String)] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let a = Address(bitPattern: sqlite3_column_int64(stmt, 0))
            let t = sqlite3_column_text(stmt, 1).map { String(cString: $0) } ?? ""
            out.append((a, t))
        }
        return out
    }

    private func upsert(_ table: String, _ column: String, _ addr: Address, _ snapshot: @autoclosure () -> String?,
                        key: String = "address") {
        lock.lock(); defer { lock.unlock() }
        let value = snapshot()
        var stmt: OpaquePointer?
        let sql = value == nil ? "DELETE FROM \(table) WHERE \(key)=?1" : "INSERT INTO \(table)(\(key),\(column)) VALUES(?1,?2) ON CONFLICT(\(key)) DO UPDATE SET \(column)=excluded.\(column)"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int64(stmt, 1, Int64(bitPattern: addr))
        if let value { sqlite3_bind_text(stmt, 2, value, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
        sqlite3_step(stmt)
    }

    public func load(into program: Program) {
        let names = Dictionary(rows("SELECT address,name FROM names"), uniquingKeysWith: { $1 })
        let comments = Dictionary(rows("SELECT address,text FROM comments"), uniquingKeysWith: { $1 })
        let inlineComments = Dictionary(rows("SELECT address,text FROM inline_comments"), uniquingKeysWith: { $1 })
        var bookmarks: [Address: BookmarkEntry] = [:]
        for (a, cols) in textRows("SELECT address,note,tags FROM bookmarks", columns: 2) {
            let tags = (try? JSONDecoder().decode([String].self, from: Data(cols[1].utf8))) ?? []
            bookmarks[a] = BookmarkEntry(note: cols[0], tags: tags)
        }
        var locals: [Address: [String: String]] = [:]
        for (f, cols) in textRows("SELECT function,original,name FROM locals", columns: 2) { locals[f, default: [:]][cols[0]] = cols[1] }
        var representations: [Address: [ConstantSite: ConstantRepresentation]] = [:]
        for (function, json) in rows("SELECT function,formats FROM constant_representations") {
            representations[function] = try? JSONDecoder().decode([ConstantSite: ConstantRepresentation].self, from: Data(json.utf8))
        }
        if !names.isEmpty || !comments.isEmpty || !bookmarks.isEmpty || !locals.isEmpty || !inlineComments.isEmpty || !representations.isEmpty {
            program.restore(names: names, comments: comments, bookmarks: bookmarks, localNames: locals,
                            inlineComments: inlineComments, constantRepresentations: representations)
        }
        let patches = loadPatches()
        if !patches.isEmpty { program.restorePatches(patches) }
        loadTypes(into: program)
        lock.lock(); savedPatchGeneration = program.image.patchGeneration; lock.unlock()
    }

    // MARK: Patches

    private var savedPatchGeneration = 0

    /// Persisted byte patches (address, original bytes, patched bytes).
    public func loadPatches() -> [BytePatch] {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT address,original,patched FROM patches ORDER BY address", -1, &stmt, nil) == SQLITE_OK else { return [] }
        defer { sqlite3_finalize(stmt) }
        func blob(_ i: Int32) -> [UInt8] {
            let n = Int(sqlite3_column_bytes(stmt, i))
            guard n > 0, let p = sqlite3_column_blob(stmt, i) else { return [] }
            return Array(UnsafeRawBufferPointer(start: p, count: n))
        }
        var out: [BytePatch] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            out.append(BytePatch(address: Address(bitPattern: sqlite3_column_int64(stmt, 0)), original: blob(1), patched: blob(2)))
        }
        return out
    }

    /// Replace the stored patch set with the image's current patches.
    public func savePatches(_ patches: [BytePatch]) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, "BEGIN; DELETE FROM patches;", nil, nil, nil)
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "INSERT INTO patches(address,original,patched) VALUES(?1,?2,?3)", -1, &stmt, nil) == SQLITE_OK {
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
            for p in patches {
                sqlite3_reset(stmt)
                sqlite3_bind_int64(stmt, 1, Int64(bitPattern: p.address))
                p.original.withUnsafeBytes { _ = sqlite3_bind_blob(stmt, 2, $0.baseAddress, Int32($0.count), transient) }
                p.patched.withUnsafeBytes { _ = sqlite3_bind_blob(stmt, 3, $0.baseAddress, Int32($0.count), transient) }
                sqlite3_step(stmt)
            }
            sqlite3_finalize(stmt)
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }

    private func persistPatchesIfChanged(_ program: Program) {
        let gen = program.image.patchGeneration
        lock.lock()
        let changed = gen != savedPatchGeneration
        savedPatchGeneration = gen
        lock.unlock()
        if changed { savePatches(program.image.patches) }
    }

    /// Persist every annotation change as it happens.
    public func attach(to program: Program) {
        self.program = program
        attachTypes(to: program)
        observer = program.observe { [weak self, weak program] change in
            guard let self, let program else { return }
            if case .constantRepresentations(_, let function) = change {
                self.upsert("constant_representations", "formats", function,
                            self.constantFormatsJSON(program, function: function), key: "function")
                return
            }
            self.persistPatchesIfChanged(program)
            guard case .annotations(_, let addrs) = change else { return }
            // One snapshot of the user names and one transaction per change: a batch edit
            // (rename_many, restore) is a single WAL commit instead of one per row.
            let userNames = program.userNames()
            let batch = addrs.count > 1
            if batch { self.exec("BEGIN") }
            defer { if batch { self.exec("COMMIT") } }
            for a in addrs {
                self.upsert("names", "name", a, userNames[a])
                self.upsert("comments", "text", a, program.comment(at: a))
                self.upsert("inline_comments", "text", a, program.inlineComment(at: a))
                if let b = program.bookmark(at: a) {
                    let tags = (try? String(decoding: JSONEncoder().encode(b.tags), as: UTF8.self)) ?? "[]"
                    self.run("INSERT INTO bookmarks(address,note,tags) VALUES(?1,?2,?3) ON CONFLICT(address) DO UPDATE SET note=excluded.note, tags=excluded.tags", a, [b.note, tags])
                } else {
                    self.upsert("bookmarks", "note", a, nil)
                }
                // Local renames are keyed by function; rewrite that function's rows.
                let locals = program.localNames(function: a)
                self.run("DELETE FROM locals WHERE function=?1", a, [])
                for (orig, name) in locals { self.run("INSERT INTO locals(function,original,name) VALUES(?1,?2,?3)", a, [orig, name]) }
            }
        }
    }

    private func constantFormatsJSON(_ program: Program, function: Address) -> String? {
        let formats = program.constantRepresentations(function: function)
        guard !formats.isEmpty, let data = try? JSONEncoder().encode(formats) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    public func flush() { exec("PRAGMA wal_checkpoint(TRUNCATE);") }

    /// Export a full copy (used by "Save As" / save_project).
    public func export(to dest: URL) throws(SeeError) {
        flush()
        do {
            if FileManager.default.fileExists(atPath: dest.path) { try FileManager.default.removeItem(at: dest) }
            try FileManager.default.copyItem(at: url, to: dest)
        } catch { throw .io("cannot write \(dest.path): \(error.localizedDescription)") }
    }
}

// MARK: Types (SeeTypes archive: user types, signatures, global and variable types)

extension ProjectStore {
    fileprivate func createTypeTables() {
        exec("""
        CREATE TABLE IF NOT EXISTS types(name TEXT PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS type_signatures(address INTEGER PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS type_globals(address INTEGER PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS type_locals(function INTEGER NOT NULL, name TEXT NOT NULL, json TEXT NOT NULL, PRIMARY KEY(function, name));
        """)
    }

    /// Restore the program's type archive (no undo history; decompiler engines resync).
    fileprivate func loadTypes(into program: Program) {
        var r = TypeArchiveRows()
        r.types = textRows("SELECT 0,name,json FROM types", columns: 2).map { ($0.1[0], $0.1[1]) }
        r.signatures = rows("SELECT address,json FROM type_signatures")
        r.globals = rows("SELECT address,json FROM type_globals")
        r.locals = textRows("SELECT function,name,json FROM type_locals", columns: 2).map { ($0.0, $0.1[0], $0.1[1]) }
        guard !r.isEmpty else { return }
        TypeArchive.forProgram(program).restore(rows: r)
    }

    /// Persist the archive after every type edit (the archive is small: rewrite it whole).
    fileprivate func attachTypes(to program: Program) {
        TypeArchive.forProgram(program).setPersistence { [weak self] rows in self?.saveTypes(rows) }
    }

    func saveTypes(_ rows: TypeArchiveRows) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, "BEGIN; DELETE FROM types; DELETE FROM type_signatures; DELETE FROM type_globals; DELETE FROM type_locals;", nil, nil, nil)
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        func insert(_ sql: String, _ bind: (OpaquePointer?) -> Void) {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
            bind(stmt)
            sqlite3_step(stmt)
            sqlite3_finalize(stmt)
        }
        for (name, json) in rows.types {
            insert("INSERT INTO types(name,json) VALUES(?1,?2)") { s in
                sqlite3_bind_text(s, 1, name, -1, transient); sqlite3_bind_text(s, 2, json, -1, transient)
            }
        }
        for (table, list) in [("type_signatures", rows.signatures), ("type_globals", rows.globals)] {
            for (a, json) in list {
                insert("INSERT INTO \(table)(address,json) VALUES(?1,?2)") { s in
                    sqlite3_bind_int64(s, 1, Int64(bitPattern: a)); sqlite3_bind_text(s, 2, json, -1, transient)
                }
            }
        }
        for (f, name, json) in rows.locals {
            insert("INSERT INTO type_locals(function,name,json) VALUES(?1,?2,?3)") { s in
                sqlite3_bind_int64(s, 1, Int64(bitPattern: f)); sqlite3_bind_text(s, 2, name, -1, transient)
                sqlite3_bind_text(s, 3, json, -1, transient)
            }
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }
}
