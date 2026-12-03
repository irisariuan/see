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

        var tables: [String] = []
        query("SELECT name FROM sqlite_master WHERE type='table'") { s in
            if let t = sqlite3_column_text(s, 0) { tables.append(String(cString: t)) }
        }
        guard !tables.isEmpty else { throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) has no tables: not a Binary Ninja database") }
        guard tables.contains("snapshot") || tables.contains("global") else {
            throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) is SQLite but has no snapshot/global tables: not a Binary Ninja database")
        }

        var blobs: [Data] = []
        if tables.contains("global") {
            query("SELECT * FROM global") { s in
                for i in 0..<sqlite3_column_count(s) { if let d = column(s, i) { blobs.append(d) } }
            }
        }
        if tables.contains("snapshot") {
            // Newest snapshot with contents (the highest id).
            var newest: [Data] = []
            query("SELECT * FROM snapshot ORDER BY rowid DESC") { s in
                guard newest.isEmpty else { return }
                var row: [Data] = []
                for i in 0..<sqlite3_column_count(s) { if let d = column(s, i), d.count > 16 { row.append(d) } }
                newest = row
            }
            blobs += newest
        }
        var out = InteropAnalysis(format: .binaryNinja, programName: url.deletingPathExtension().lastPathComponent)
        var collector = Collector()
        for b in blobs {
            for payload in expand(b) { for json in jsonDocuments(in: payload) { collector.walk(json, key: nil) } }
        }
        out.functions = collector.functions.sorted { $0.key < $1.key }.map { addr, name in
            InteropAnalysis.Function(address: addr, name: name)
        }
        out.symbols = collector.symbols.filter { collector.functions[$0.key] == nil }.sorted { $0.key < $1.key }
            .map { .init(address: $0.key, name: $0.value) }
        out.comments = collector.comments.sorted { $0.key < $1.key }.map { .init(address: $0.key, kind: .regular, text: $0.value) }
        if let base = collector.imageBase { out.imageBase = base }
        if out.isEmpty {
            out.warnings.append("no symbols or comments were recognised: this Binary Ninja version stores them in a binary form See cannot read; export them from Binary Ninja as Ghidra XML or IDC instead")
        }
        return out
    }

    /// The blob itself plus any zlib streams found in it (at the start or after a short header).
    static func expand(_ blob: Data) -> [Data] {
        var out = [blob]
        let bytes = [UInt8](blob.prefix(64))
        for i in 0..<max(0, bytes.count - 1) where bytes[i] == 0x78 && [0x01, 0x5E, 0x9C, 0xDA].contains(bytes[i + 1]) {
            if let d = try? (blob.dropFirst(i + 2) as NSData).decompressed(using: .zlib) { out.append(d as Data); break }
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
                if let base = Self.address(d["image_base"] ?? d["imageBase"]) { imageBase = base }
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
