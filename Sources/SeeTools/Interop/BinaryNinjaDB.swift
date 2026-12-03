public import SeeCore
public import Foundation
import SQLite3

/// Reads symbols, functions and comments from a Binary Ninja database (`.bndb`) without
/// Binary Ninja.
///
/// A `.bndb` is SQLite. Its tables (`global`, `snapshot`, …) are readable, but the snapshot
/// payload is Binary Ninja's undocumented KeyValueStore serialization. This reader is therefore
/// heuristic: it takes the newest snapshot's blobs and the `global` values, inflates zlib
/// streams, and decodes every JSON document embedded in them, collecting objects that look
/// like symbols (`name` + `address`), functions (`type` mentioning "Function", or a `functions`
/// list) and comment maps (`comments`: address → text, or a list of {address, comment}). It
/// never guesses from binary structures, so it reports what it finds and warns when it finds
/// nothing. See docs/interop.md.
public enum BinaryNinjaDB {
    public static func read(_ url: URL) throws(SeeError) -> InteropAnalysis {
        var h: OpaquePointer?
        guard sqlite3_open_v2(url.path, &h, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db = h else {
            throw .io("cannot open \(url.path) as SQLite")
        }
        defer { sqlite3_close(db) }

        func query(_ sql: String, _ row: (OpaquePointer) -> Void) {
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return }
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW { row(stmt) }
        }
        func column(_ stmt: OpaquePointer, _ i: Int32) -> Data? {
            switch sqlite3_column_type(stmt, i) {
            case SQLITE_BLOB, SQLITE_TEXT:
                let n = Int(sqlite3_column_bytes(stmt, i))
                guard n > 0, let p = sqlite3_column_blob(stmt, i) else { return nil }
                return Data(bytes: p, count: n)
            default: return nil
            }
        }

        // Schema detection: table names and columns, matched loosely so renamed or added
        // tables in other Binary Ninja versions still work.
        var tables: [String] = []
        query("SELECT name FROM sqlite_master WHERE type='table'") { s in
            if let t = sqlite3_column_text(s, 0) { tables.append(String(cString: t)) }
        }
        guard !tables.isEmpty else { throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) has no tables: not a Binary Ninja database") }
        let schema = Schema(tables: tables) { t in
            var cols: [String] = []
            query("PRAGMA table_info(\"\(t.replacingOccurrences(of: "\"", with: "\"\""))\")") { s in
                if let c = sqlite3_column_text(s, 1) { cols.append(String(cString: c)) }
            }
            return cols
        }
        guard schema.looksLikeBinaryNinja else {
            throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) is SQLite but has no snapshot/global tables: not a Binary Ninja database")
        }

        var globals: [String: Data] = [:]
        var blobs: [Data] = []
        if let g = schema.globalTable {
            query("SELECT * FROM \"\(g)\"") { s in
                let key = sqlite3_column_count(s) > 1 ? sqlite3_column_text(s, 0).map { String(cString: $0) } : nil
                for i in 0..<sqlite3_column_count(s) {
                    guard let d = column(s, i) else { continue }
                    blobs.append(d)
                    if let key, i > 0 { globals[key] = d }
                }
            }
        }
        if let snap = schema.snapshotTable {
            // The current snapshot when `global` names one, else the newest with contents.
            let current = ["currentSnapshot", "current_snapshot", "snapshot", "head"].lazy.compactMap { globals[$0] }
                .compactMap { Int64(String(decoding: $0, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) }.first
            let idColumn = schema.columns[snap]?.first { $0.lowercased() == "id" } ?? "rowid"
            let order = current.map { "\(idColumn) = \($0) DESC, " } ?? ""
            var newest: [Data] = []
            query("SELECT * FROM \"\(snap)\" ORDER BY \(order)rowid DESC") { s in
                guard newest.isEmpty else { return }
                var row: [Data] = []
                for i in 0..<sqlite3_column_count(s) { if let d = column(s, i), d.count > 16 { row.append(d) } }
                newest = row
            }
            blobs += newest
        }
        // Other tables with payload columns (file data, undo entries of other versions) are
        // scanned too, newest rows first, within a budget.
        for t in schema.extraPayloadTables {
            var rows = 0
            query("SELECT * FROM \"\(t)\" ORDER BY rowid DESC LIMIT 64") { s in
                rows += 1
                for i in 0..<sqlite3_column_count(s) { if let d = column(s, i), d.count > 16, d.count < 64 << 20 { blobs.append(d) } }
            }
        }
        var out = InteropAnalysis(format: .binaryNinja, programName: url.deletingPathExtension().lastPathComponent)
        var collector = Collector()
        for b in blobs {
            for payload in expand(b) {
                for json in jsonDocuments(in: payload) { collector.walk(json, key: nil) }
                for (key, value) in keyValueEntries(in: payload) {
                    for inner in expand(value) { for json in jsonDocuments(in: inner) { collector.walk(json, key: key) } }
                }
            }
        }
        out.functions = collector.functions.sorted { $0.key < $1.key }.map { addr, name in
            InteropAnalysis.Function(address: addr, name: name)
        }
        out.symbols = collector.symbols.filter { collector.functions[$0.key] == nil }.sorted { $0.key < $1.key }
            .map { .init(address: $0.key, name: $0.value) }
        out.comments = collector.comments.sorted { $0.key < $1.key }.map { .init(address: $0.key, kind: .regular, text: $0.value) }
        if let base = collector.imageBase { out.imageBase = base }
        if out.isEmpty {
            out.warnings.append("no symbols or comments were recognised (tables: \(tables.sorted().joined(separator: ", "))): this Binary Ninja version stores them in a binary form See cannot read; export them from Binary Ninja as Ghidra XML or IDC instead")
        } else if out.imageBase == nil {
            out.warnings.append("the database records no image base See could find; pass source_base if Binary Ninja loaded the binary elsewhere")
        }
        return out
    }

    /// Which tables hold what, found by name and columns.
    struct Schema {
        var tables: [String]
        var columns: [String: [String]] = [:]
        var globalTable: String?
        var snapshotTable: String?
        var extraPayloadTables: [String] = []

        init(tables: [String], columnsOf: (String) -> [String]) {
            self.tables = tables
            for t in tables { columns[t] = columnsOf(t) }
            let lower = Dictionary(tables.map { ($0.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })
            globalTable = lower["global"] ?? lower["globals"] ?? tables.first { $0.lowercased().hasPrefix("global") }
            snapshotTable = lower["snapshot"] ?? lower["snapshots"] ?? tables.first { $0.lowercased().contains("snapshot") }
            let skip = Set([globalTable, snapshotTable].compactMap { $0 })
            extraPayloadTables = tables.filter { t in
                guard !skip.contains(t), !t.hasPrefix("sqlite_") else { return false }
                let cols = (columns[t] ?? []).map { $0.lowercased() }
                return cols.contains { ["contents", "data", "value", "payload", "blob", "kvs"].contains($0) }
            }.sorted()
        }

        var looksLikeBinaryNinja: Bool { globalTable != nil || snapshotTable != nil }
    }

    /// The blob itself plus every zlib stream found in it (any offset, up to 64 streams in the
    /// first 4 MiB), each expanded once more for nested compression.
    static func expand(_ blob: Data, depth: Int = 0) -> [Data] {
        var out = [blob]
        guard depth < 2 else { return out }
        let bytes = [UInt8](blob.prefix(4 << 20))
        var found = 0
        var i = 0
        while i < bytes.count - 1, found < 64 {
            if bytes[i] == 0x78, [0x01, 0x5E, 0x9C, 0xDA].contains(bytes[i + 1]), (UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1])) % 31 == 0,
               let d = try? (blob.dropFirst(i + 2) as NSData).decompressed(using: .zlib), d.length > 0 {
                found += 1
                out += expand(d as Data, depth: depth + 1)
                // Skip past what was consumed is unknown; step forward and keep scanning.
            }
            i += 1
        }
        return out
    }

    /// Length-prefixed key/value pairs as KeyValueStore-style serializations lay them out:
    /// a UTF-8 key (32- or 64-bit little-endian length) followed by a length-prefixed value.
    /// Only keys that are printable and short count, so random data yields nothing.
    static func keyValueEntries(in data: Data) -> [(String, Data)] {
        let b = [UInt8](data.prefix(64 << 20))
        func le(_ o: Int, _ n: Int) -> Int? {
            guard o >= 0, o + n <= b.count else { return nil }
            var v: UInt64 = 0
            for k in 0..<n { v |= UInt64(b[o + k]) << (8 * UInt64(k)) }
            return v <= UInt64(Int32.max) ? Int(v) : nil
        }
        var out: [(String, Data)] = []
        var i = 0
        while i + 8 < b.count, out.count < 10_000 {
            var matched = false
            for w in [4, 8] {
                guard let kl = le(i, w), kl >= 3, kl <= 128, i + w + kl + w <= b.count else { continue }
                let key = b[(i + w)..<(i + w + kl)]
                guard key.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }), key.contains(where: { ($0 | 0x20) >= 0x61 && ($0 | 0x20) <= 0x7A }) else { continue }
                guard let vl = le(i + w + kl, w), i + w + kl + w + vl <= b.count else { continue }
                let start = i + w + kl + w
                out.append((String(decoding: key, as: UTF8.self), Data(b[start..<(start + vl)])))
                i = start + vl
                matched = true
                break
            }
            if !matched { i += 1 }
        }
        return out
    }

    /// Every top-level JSON object or array embedded in `data`.
    static func jsonDocuments(in data: Data) -> [Any] {
        let b = [UInt8](data)
        var out: [Any] = []
        var i = 0
        while i < b.count {
            guard b[i] == UInt8(ascii: "{") || b[i] == UInt8(ascii: "[") else { i += 1; continue }
            // Find the matching close bracket, honouring strings.
            var depth = 0, j = i, inString = false
            var end: Int?
            while j < b.count {
                let c = b[j]
                if inString {
                    if c == UInt8(ascii: "\\") { j += 1 } else if c == UInt8(ascii: "\"") { inString = false }
                } else if c == UInt8(ascii: "\"") { inString = true }
                else if c == UInt8(ascii: "{") || c == UInt8(ascii: "[") { depth += 1 }
                else if c == UInt8(ascii: "}") || c == UInt8(ascii: "]") {
                    depth -= 1
                    if depth == 0 { end = j; break }
                } else if c < 0x09 { break }  // binary data: not JSON
                j += 1
            }
            if let end, end - i >= 2,
               let v = try? JSONSerialization.jsonObject(with: Data(b[i...end]), options: [.fragmentsAllowed]),
               v is [String: Any] || ((v as? [Any])?.isEmpty == false) {
                out.append(v)
                i = end + 1
            } else {
                i += 1
            }
        }
        return out
    }

    struct Collector {
        var symbols: [UInt64: String] = [:]
        var functions: [UInt64: String?] = [:]
        var comments: [UInt64: String] = [:]
        var imageBase: UInt64?

        static func address(_ v: Any?) -> UInt64? {
            switch v {
            case let n as NSNumber where CFGetTypeID(n) != CFBooleanGetTypeID(): return n.uint64Value
            case let s as String: return InteropText.parseInteger(s)
            default: return nil
            }
        }

        mutating func walk(_ v: Any, key: String?) {
            if let d = v as? [String: Any] {
                let addr = Self.address(d["address"] ?? d["addr"] ?? d["start"] ?? d["ea"])
                let name = (d["full_name"] ?? d["name"] ?? d["raw_name"] ?? d["short_name"]) as? String
                if let addr, let name, !name.isEmpty {
                    let type = (d["type"] as? String ?? d["symbol_type"] as? String ?? "").lowercased()
                    if type.contains("function") || key == "functions" { functions[addr] = name } else { symbols[addr] = name }
                } else if let addr, key == "functions" {
                    if functions.index(forKey: addr) == nil { functions.updateValue(nil, forKey: addr) }
                }
                if let addr, let text = (d["comment"] ?? d["text"]) as? String, !text.isEmpty, name == nil { comments[addr] = text }
                if let base = Self.address(d["image_base"] ?? d["imageBase"] ?? d["original_base"] ?? d["originalImageBase"] ?? d["base_address"]) {
                    imageBase = base
                }
                for (k, child) in d {
                    if k == "comments" || k == "user_comments" || k == "address_comments", let map = child as? [String: Any] {
                        for (ak, text) in map { if let a = InteropText.parseInteger(ak), let t = text as? String, !t.isEmpty { comments[a] = t } }
                        continue
                    }
                    walk(child, key: k)
                }
            } else if let a = v as? [Any] {
                for child in a { walk(child, key: key) }
            }
        }
    }
}
