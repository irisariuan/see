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
///
/// Edits never write on the thread that made them (often the app's main thread): an edit only
/// marks its addresses dirty, and one background writer coalesces everything dirty into a
/// single transaction. `flush()` (and so `Workspace.close` and `export`) waits for pending writes.
public final class ProjectStore: @unchecked Sendable {
    public let url: URL
    private let db: OpaquePointer
    private let lock = NSLock()
    private var observer: UUID?
    private weak var program: Program?

    /// Coalesced pending writes (guarded by `pendingLock`, applied on `writer`).
    private struct Pending {
        var addresses = Set<Address>()
        var constantFunctions = Set<Address>()
        var patches = false
        var types: TypeArchiveRows?
        /// Graph annotations (CFG groups, block colours) as JSON.
        var graph: String?
        var dataItems: DataItemRows?
        var history = false
        var scheduled = false
        var isEmpty: Bool { addresses.isEmpty && constantFunctions.isEmpty && !patches && types == nil && graph == nil && dataItems == nil && !history }
    }
    private let pendingLock = NSLock()
    private var pending = Pending()
    private let writer = DispatchQueue(label: "dev.see.project-store.writer", qos: .utility)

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
        createDataItemTables()
        createHistoryTables()
    }

    deinit {
        if let observer { program?.removeObserver(observer) }
        writePending()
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
        if let json = meta("signature_names"),
           let rows = try? JSONDecoder().decode([String: String].self, from: Data(json.utf8)) {
            let names = Dictionary(rows.compactMap { k, v in UInt64(k, radix: 16).map { ($0, v) } }, uniquingKeysWith: { a, _ in a })
            if !names.isEmpty { program.restoreSignatureNames(names) }
        }
        loadMemoryMap(into: program) // blocks first: patches may be in added memory
        let patches = loadPatches()
        if !patches.isEmpty { program.restorePatches(patches) }
        loadTypes(into: program)
        GraphAnnotationStore.forProgram(program).restore(GraphAnnotationStore.decode(meta("graph_annotations") ?? "{}"))
        loadDataItems(into: program)
        if let json = meta(Self.overridesKey) { DecompilerOverrides.forProgram(program).restore(json: json) }
        if let json = meta(Self.stackFramesKey) { StackFrames.forProgram(program).restore(json: json) }
        ListingAnnotations.forProgram(program).restore(json: meta(Self.listingAnnotationsKey))
        if let json = meta(Self.functionTagsKey) { FunctionTags.forProgram(program).restore(json: json) }
        if let json = meta(Self.templateRunsKey) { TemplateRuns.forProgram(program).restore(json: json) }
        lock.lock(); savedPatchGeneration = program.image.patchGeneration; lock.unlock()
        loadHistory(into: program)
    }

    // MARK: Patches

    private var savedPatchGeneration = 0
    /// `Program.history().revision` last written (only touched on the writer queue and in `load`).
    fileprivate var savedHistoryRevision = 0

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

    /// Persist every annotation change. The observer only records what changed; the writer
    /// queue applies it shortly after, off the editing thread.
    public func attach(to program: Program) {
        self.program = program
        attachTypes(to: program)
        GraphAnnotationStore.forProgram(program).setPersistence { [weak self] all in
            self?.enqueue { $0.graph = GraphAnnotationStore.encode(all) }
        }
        attachDataItems(to: program)
        attachMemoryMap(to: program)
        // Decompiler overrides (split/merge, union fields, call sites, flags): one JSON value.
        DecompilerOverrides.forProgram(program).setPersistence { [weak self] json in
            self?.writer.async { [weak self] in self?.setMeta(Self.overridesKey, json) }
        }
        // Stack frame member edits (StackFrames.swift): one JSON value.
        StackFrames.forProgram(program).setPersistence { [weak self] json in
            self?.writer.async { [weak self] in self?.setMeta(Self.stackFramesKey, json) }
        }
        // Equates, struct offsets, operand formats, colours, extra comment kinds: one JSON value.
        ListingAnnotations.forProgram(program).setPersistence { [weak self] json in
            self?.writer.async { [weak self] in self?.setMeta(Self.listingAnnotationsKey, json) }
        }
        // Function tags (FunctionTags.swift): one JSON value.
        FunctionTags.forProgram(program).setPersistence { [weak self] json in
            self?.writer.async { [weak self] in self?.setMeta(Self.functionTagsKey, json) }
        }
        // Last binary template result per template (TemplateRuns.swift): one JSON value.
        TemplateRuns.forProgram(program).setPersistence { [weak self] json in
            self?.writer.async { [weak self] in self?.setMeta(Self.templateRunsKey, json) }
        }
        observer = program.observe { [weak self] change in
            guard let self else { return }
            switch change {
            case .constantRepresentations(_, let function):
                self.enqueue { $0.history = true; $0.constantFunctions.insert(function) }
            case .annotations(_, let addrs):
                self.enqueue { $0.history = true; $0.patches = true; $0.addresses.formUnion(addrs) }
            default:
                self.enqueue { $0.history = true; $0.patches = true }
            }
        }
    }

    private func enqueue(_ update: (inout Pending) -> Void) {
        pendingLock.lock()
        update(&pending)
        let schedule = !pending.scheduled
        pending.scheduled = true
        pendingLock.unlock()
        if schedule { writer.async { [weak self] in self?.writePending() } }
    }

    /// Apply everything pending in one transaction (on the writer queue, or in flush/deinit).
    private func writePending() {
        pendingLock.lock()
        let work = pending
        pending = Pending()
        pendingLock.unlock()
        guard !work.isEmpty else { return }
        if let rows = work.types { saveTypes(rows) }
        if let graph = work.graph { setMeta("graph_annotations", graph == "{}" ? nil : graph) }
        if let rows = work.dataItems { saveDataItems(rows) }
        guard let program else { return }
        if work.patches { persistPatchesIfChanged(program) }
        if work.history { persistHistoryIfChanged(program) }
        guard !work.addresses.isEmpty || !work.constantFunctions.isEmpty else { return }
        exec("BEGIN;")
        for function in work.constantFunctions {
            upsert("constant_representations", "formats", function, constantFormatsJSON(program, function: function), key: "function")
        }
        if !work.addresses.isEmpty {
            persistSignatureNames(program)
            let names = program.userNames()
            for a in work.addresses {
                upsert("names", "name", a, names[a])
                upsert("comments", "text", a, program.comment(at: a))
                upsert("inline_comments", "text", a, program.inlineComment(at: a))
                if let b = program.bookmark(at: a) {
                    let tags = (try? String(decoding: JSONEncoder().encode(b.tags), as: UTF8.self)) ?? "[]"
                    run("INSERT INTO bookmarks(address,note,tags) VALUES(?1,?2,?3) ON CONFLICT(address) DO UPDATE SET note=excluded.note, tags=excluded.tags", a, [b.note, tags])
                } else {
                    upsert("bookmarks", "note", a, nil)
                }
                // Local renames are keyed by function; rewrite that function's rows.
                let locals = program.localNames(function: a)
                run("DELETE FROM locals WHERE function=?1", a, [])
                for (orig, name) in locals { run("INSERT INTO locals(function,original,name) VALUES(?1,?2,?3)", a, [orig, name]) }
            }
        }
        exec("COMMIT;")
    }

    private func constantFormatsJSON(_ program: Program, function: Address) -> String? {
        let formats = program.constantRepresentations(function: function)
        guard !formats.isEmpty, let data = try? JSONEncoder().encode(formats) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Write everything pending, then checkpoint the WAL.
    public func flush() {
        writer.sync { writePending() }
        exec("PRAGMA wal_checkpoint(TRUNCATE);")
    }

    /// Export a full copy (used by "Save As" / save_project).
    public func export(to dest: URL) throws(SeeError) {
        flush()
        do {
            for suffix in ["", "-wal", "-shm"] {
                let side = URL(fileURLWithPath: dest.path + suffix)
                if FileManager.default.fileExists(atPath: side.path) { try FileManager.default.removeItem(at: side) }
            }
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
        CREATE TABLE IF NOT EXISTS type_libraries(key TEXT PRIMARY KEY, json TEXT NOT NULL);
        """)
    }

    /// Restore the program's type archive (no undo history; decompiler engines resync).
    fileprivate func loadTypes(into program: Program) {
        var r = TypeArchiveRows()
        r.types = textRows("SELECT 0,name,json FROM types", columns: 2).map { ($0.1[0], $0.1[1]) }
        r.signatures = rows("SELECT address,json FROM type_signatures")
        r.globals = rows("SELECT address,json FROM type_globals")
        r.locals = textRows("SELECT function,name,json FROM type_locals", columns: 2).map { ($0.0, $0.1[0], $0.1[1]) }
        r.libraries = textRows("SELECT 0,json FROM type_libraries WHERE key='state'", columns: 1).first?.1[0]
        guard !r.isEmpty else { return }
        TypeArchive.forProgram(program).restore(rows: r)
    }

    /// Persist the archive after every type edit (the archive is small: rewrite it whole, on
    /// the writer queue; only the latest snapshot is written).
    fileprivate func attachTypes(to program: Program) {
        TypeArchive.forProgram(program).setPersistence { [weak self] rows in self?.enqueue { $0.types = rows } }
    }

    func saveTypes(_ rows: TypeArchiveRows) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, "BEGIN; DELETE FROM types; DELETE FROM type_signatures; DELETE FROM type_globals; DELETE FROM type_locals; DELETE FROM type_libraries;", nil, nil, nil)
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
        if let lib = rows.libraries {
            insert("INSERT INTO type_libraries(key,json) VALUES('state',?1)") { s in sqlite3_bind_text(s, 1, lib, -1, transient) }
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }
}

// MARK: Data items (SeeTypes `DataItems`: defined data and user code flows)

extension ProjectStore {
    fileprivate func createDataItemTables() {
        exec("""
        CREATE TABLE IF NOT EXISTS data_items(address INTEGER PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS user_code(address INTEGER PRIMARY KEY);
        """)
    }

    /// Restore defined data and user code flows (after types: struct sizes come from them).
    fileprivate func loadDataItems(into program: Program) {
        var r = DataItemRows()
        r.items = rows("SELECT address,json FROM data_items")
        r.codeFlows = rows("SELECT address,'' FROM user_code").map(\.0)
        guard !r.isEmpty else { return }
        DataItems.forProgram(program).restore(rows: r)
    }

    fileprivate func attachDataItems(to program: Program) {
        DataItems.forProgram(program).setPersistence { [weak self] rows in self?.enqueue { $0.dataItems = rows } }
    }

    func saveDataItems(_ rows: DataItemRows) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, "BEGIN; DELETE FROM data_items; DELETE FROM user_code;", nil, nil, nil)
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "INSERT INTO data_items(address,json) VALUES(?1,?2)", -1, &stmt, nil) == SQLITE_OK {
            for (a, json) in rows.items {
                sqlite3_reset(stmt)
                sqlite3_bind_int64(stmt, 1, Int64(bitPattern: a))
                sqlite3_bind_text(stmt, 2, json, -1, transient)
                sqlite3_step(stmt)
            }
            sqlite3_finalize(stmt)
        }
        if sqlite3_prepare_v2(db, "INSERT INTO user_code(address) VALUES(?1)", -1, &stmt, nil) == SQLITE_OK {
            for a in rows.codeFlows {
                sqlite3_reset(stmt)
                sqlite3_bind_int64(stmt, 1, Int64(bitPattern: a))
                sqlite3_step(stmt)
            }
            sqlite3_finalize(stmt)
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }
}

// MARK: Undo/redo history and the binary a project belongs to

/// Where a project's binary lives, recorded in the project's `meta` table so a `.seeproj` file
/// can be opened on its own.
public struct ProjectBinaryReference: Sendable, Equatable {
    public var path: String
    /// macOS bookmark data for the binary (survives moves and renames on the same volume).
    public var bookmark: Data?
    /// The image's identity: Mach-O UUID or the file's SHA-256 prefix.
    public var key: String?
    public var architecture: String?
    public var rawBase: Address
    /// Container member (archive member, fileset entry) the project annotates.
    public var member: String?

    public init(path: String, bookmark: Data? = nil, key: String? = nil, architecture: String? = nil, rawBase: Address = 0,
                member: String? = nil) {
        self.member = member
        self.path = path
        self.bookmark = bookmark
        self.key = key
        self.architecture = architecture
        self.rawBase = rawBase
    }
}

extension ProjectStore {
    /// Most entries kept per stack. Older undo steps are dropped first.
    public static let historyLimit = 5_000

    fileprivate func createHistoryTables() {
        // stack 0 = undo, 1 = redo; seq orders each stack oldest first. `edit` is a JSON `Edit`.
        exec("CREATE TABLE IF NOT EXISTS history(stack INTEGER NOT NULL, seq INTEGER NOT NULL, edit TEXT NOT NULL, PRIMARY KEY(stack, seq));")
    }

    fileprivate func loadHistory(into program: Program) {
        let decoder = JSONDecoder()
        var stacks: [[Edit]] = [[], []]
        for (stack, cols) in textRows("SELECT stack,edit FROM history ORDER BY stack,seq", columns: 1) {
            guard stack <= 1, let edit = try? decoder.decode(Edit.self, from: Data(cols[0].utf8)) else { continue }
            stacks[Int(stack)].append(edit)
        }
        if !stacks[0].isEmpty || !stacks[1].isEmpty { program.restoreHistory(undo: stacks[0], redo: stacks[1]) }
        savedHistoryRevision = program.history().revision
    }

    fileprivate func persistHistoryIfChanged(_ program: Program) {
        let h = program.history()
        guard h.revision != savedHistoryRevision else { return }
        savedHistoryRevision = h.revision
        saveHistory(undo: h.undo, redo: h.redo)
    }

    /// Replace the stored undo/redo stacks.
    public func saveHistory(undo: [Edit], redo: [Edit]) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, "BEGIN; DELETE FROM history;", nil, nil, nil)
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "INSERT INTO history(stack,seq,edit) VALUES(?1,?2,?3)", -1, &stmt, nil) == SQLITE_OK {
            for (stack, edits) in [undo.suffix(Self.historyLimit), redo.suffix(Self.historyLimit)].enumerated() {
                for (seq, edit) in edits.enumerated() {
                    guard let data = try? encoder.encode(edit) else { continue }
                    sqlite3_reset(stmt)
                    sqlite3_bind_int64(stmt, 1, Int64(stack))
                    sqlite3_bind_int64(stmt, 2, Int64(seq))
                    sqlite3_bind_text(stmt, 3, String(decoding: data, as: UTF8.self), -1, transient)
                    sqlite3_step(stmt)
                }
            }
            sqlite3_finalize(stmt)
        }
        sqlite3_exec(db, "COMMIT;", nil, nil, nil)
    }

    // MARK: Meta

    static let overridesKey = "decompiler_overrides"
    static let stackFramesKey = "stack_frames"
    static let listingAnnotationsKey = "listing_annotations"
    static let functionTagsKey = "function_tags"
    static let templateRunsKey = "template_runs"

    func meta(_ key: String) -> String? {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key=?1", -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, key, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
        guard sqlite3_step(stmt) == SQLITE_ROW, let t = sqlite3_column_text(stmt, 0) else { return nil }
        return String(cString: t)
    }

    /// Signature-database names (`SymbolSource.signature`) as one JSON object (hex address → name).
    func persistSignatureNames(_ program: Program) {
        let names = program.signatureNames()
        guard !names.isEmpty || meta("signature_names") != nil else { return }
        let rows = Dictionary(uniqueKeysWithValues: names.map { (String($0.key, radix: 16), $0.value) })
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        setMeta("signature_names", names.isEmpty ? nil : (try? encoder.encode(rows)).map { String(decoding: $0, as: UTF8.self) })
    }

    func setMeta(_ key: String, _ value: String?) {
        lock.lock(); defer { lock.unlock() }
        var stmt: OpaquePointer?
        let sql = value == nil ? "DELETE FROM meta WHERE key=?1" : "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
        defer { sqlite3_finalize(stmt) }
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        sqlite3_bind_text(stmt, 1, key, -1, transient)
        if let value { sqlite3_bind_text(stmt, 2, value, -1, transient) }
        sqlite3_step(stmt)
    }

    /// The binary this project annotates, if one was recorded.
    public var binaryReference: ProjectBinaryReference? {
        get {
            guard let path = meta("binary_path") else { return nil }
            return ProjectBinaryReference(path: path, bookmark: meta("binary_bookmark").flatMap { Data(base64Encoded: $0) },
                                          key: meta("binary_key"), architecture: meta("binary_architecture"),
                                          rawBase: meta("binary_raw_base").flatMap { Address($0) } ?? 0,
                                          member: meta("binary_member"))
        }
        set {
            setMeta("binary_path", newValue?.path)
            setMeta("binary_bookmark", newValue?.bookmark?.base64EncodedString())
            setMeta("binary_key", newValue?.key)
            setMeta("binary_architecture", newValue?.architecture)
            setMeta("binary_raw_base", newValue.map { String($0.rawBase) })
            setMeta("binary_member", newValue?.member)
        }
    }

    /// Per-project analysis options (which analyzers run, option values). Nil when the project
    /// has never stored any: the workspace defaults apply.
    public var analysisOptions: AnalysisOptions? {
        get { meta("analysis_options").flatMap(AnalysisOptions.decode) }
        set { setMeta("analysis_options", newValue?.encoded()) }
    }

    /// Read the binary reference of a project file without keeping it open.
    public static func binaryReference(at url: URL) throws(SeeError) -> ProjectBinaryReference {
        guard FileManager.default.fileExists(atPath: url.path) else { throw .notFound("no project at \(url.path)") }
        let store = try ProjectStore(url: url)
        guard let ref = store.binaryReference else {
            throw .malformed("\(url.lastPathComponent) does not record which binary it belongs to; open the binary and use Save Project As… again")
        }
        return ref
    }
}
