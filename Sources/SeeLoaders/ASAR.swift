public import SeeCore
public import Foundation
import CryptoKit

// Electron ASAR archives (docs/electron.md).
//
// Layout: a Chromium Pickle holding one UInt32 (the size S of the next pickle), then the header
// pickle (UInt32 payload size, UInt32 string length, the JSON index, padding to 4), then the
// file data starting at 8 + S. The JSON index is a tree:
//   {"files": {"name": {"files": {...}}                        directory
//              "name": {"size": N, "offset": "123", ...}       packed file (offset into the data)
//              "name": {"size": N, "unpacked": true}           file in <archive>.unpacked/
//              "name": {"link": "target/path"}}}               symbolic link
// Files may carry "executable": true and "integrity": {algorithm, hash, blockSize, blocks}.
// Electron's ElectronAsarIntegrity (Info.plist on macOS) is the SHA-256 of the JSON string.

/// A parsed ASAR archive. Packed file bytes are read from the mapping; unpacked files from the
/// `<archive>.unpacked` directory next to it. Other modules read app files through this type.
public struct ASARArchive: Sendable {
    public enum EntryKind: String, Sendable, Codable { case file, directory, link }

    public struct Integrity: Sendable, Codable, Hashable {
        public var algorithm: String
        public var hash: String
        public var blockSize: Int?
        public var blocks: [String]
    }

    public struct Entry: Sendable, Codable, Hashable {
        /// Slash-separated path inside the archive ("dist/main.js").
        public var path: String
        public var kind: EntryKind
        public var size: Int
        /// Offset into the data area (packed files only).
        public var offset: Int?
        public var unpacked: Bool
        public var executable: Bool
        /// Target of a link, relative to the archive root.
        public var link: String?
        public var integrity: Integrity?

        public var name: String { path.split(separator: "/").last.map(String.init) ?? path }
        public var fileExtension: String { (name as NSString).pathExtension.lowercased() }
    }

    public let file: MappedFile
    /// The JSON index exactly as stored (its SHA-256 is the ElectronAsarIntegrity hash).
    public let headerJSON: String
    /// Absolute file offset where packed file data begins.
    public let dataOffset: Int
    /// Every entry, directories included, depth-first in index order.
    public let entries: [Entry]
    private let byPath: [String: Int]

    public var url: URL { file.url }
    /// Directory holding unpacked files.
    public var unpackedDirectory: URL { URL(fileURLWithPath: file.url.path + ".unpacked") }

    // MARK: Detection

    /// Header check: pickle sizes agree and the JSON starts with `{"files"`.
    public static func isASAR(_ buf: UnsafeRawBufferPointer) -> Bool {
        (try? headerRange(buf)) != nil
    }

    static func u32(_ buf: UnsafeRawBufferPointer, _ at: Int) -> Int {
        Int(buf.loadUnaligned(fromByteOffset: at, as: UInt32.self).littleEndian)
    }

    /// Range of the JSON string and the data offset.
    static func headerRange(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> (json: Range<Int>, data: Int) {
        guard buf.count >= 16 else { throw .malformed("ASAR: file too small") }
        guard u32(buf, 0) == 4 else { throw .malformed("ASAR: size pickle is not 4 bytes") }
        let headerSize = u32(buf, 4)
        let payload = u32(buf, 8)
        let len = u32(buf, 12)
        guard headerSize >= 8, 8 + headerSize <= buf.count, payload + 4 <= headerSize,
              len > 0, 16 + len <= 8 + headerSize else { throw .malformed("ASAR: header pickle sizes are inconsistent") }
        let prefix = Array(buf[16..<min(16 + len, 16 + 16)])
        let text = String(decoding: prefix, as: UTF8.self).filter { !$0.isWhitespace }
        guard text.hasPrefix("{\"files\"") else { throw .malformed("ASAR: index is not a {\"files\": …} object") }
        return (16..<(16 + len), 8 + headerSize)
    }

    // MARK: Parsing

    public init(url: URL) throws(SeeError) {
        try self.init(file: try MappedFile(url: url))
    }

    public init(file: MappedFile) throws(SeeError) {
        let buf = file.bytes
        let (json, data) = try Self.headerRange(buf)
        let bytes = Data(buf[json])
        guard let text = String(data: bytes, encoding: .utf8) else { throw .malformed("ASAR: index is not UTF-8") }
        guard let root = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let files = root["files"] as? [String: Any] else { throw .malformed("ASAR: index JSON does not parse") }
        var out: [Entry] = []
        Self.walk(files, prefix: "", into: &out)
        self.file = file
        self.headerJSON = text
        self.dataOffset = data
        self.entries = out
        var map: [String: Int] = [:]
        for (i, e) in out.enumerated() { map[e.path] = i }
        self.byPath = map
    }

    private static func walk(_ files: [String: Any], prefix: String, into out: inout [Entry]) {
        for name in files.keys.sorted() {
            guard let node = files[name] as? [String: Any] else { continue }
            let path = prefix.isEmpty ? name : prefix + "/" + name
            if let sub = node["files"] as? [String: Any] {
                out.append(Entry(path: path, kind: .directory, size: 0, offset: nil, unpacked: node["unpacked"] as? Bool ?? false,
                                 executable: false, link: nil, integrity: nil))
                walk(sub, prefix: path, into: &out)
            } else if let link = node["link"] as? String {
                out.append(Entry(path: path, kind: .link, size: 0, offset: nil, unpacked: false, executable: false, link: link, integrity: nil))
            } else {
                let size = (node["size"] as? NSNumber)?.intValue ?? 0
                var offset: Int?
                if let s = node["offset"] as? String { offset = Int(s) } else if let n = node["offset"] as? NSNumber { offset = n.intValue }
                var integrity: Integrity?
                if let i = node["integrity"] as? [String: Any], let h = i["hash"] as? String {
                    integrity = Integrity(algorithm: i["algorithm"] as? String ?? "SHA256", hash: h,
                                          blockSize: (i["blockSize"] as? NSNumber)?.intValue, blocks: i["blocks"] as? [String] ?? [])
                }
                out.append(Entry(path: path, kind: .file, size: size, offset: offset, unpacked: node["unpacked"] as? Bool ?? false,
                                 executable: node["executable"] as? Bool ?? false, link: nil, integrity: integrity))
            }
        }
    }

    // MARK: Lookup

    public var files: [Entry] { entries.filter { $0.kind == .file } }

    /// Entry at `path` (leading "/" or "./" ignored).
    public func entry(_ path: String) -> Entry? {
        byPath[Self.normalize(path)].map { entries[$0] }
    }

    /// Direct children of a directory ("" for the root).
    public func children(of dir: String) -> [Entry] {
        let d = Self.normalize(dir)
        return entries.filter { e in
            let parent = e.path.split(separator: "/").dropLast().joined(separator: "/")
            return parent == d
        }
    }

    /// Archive path form: no leading "/" or "./", no trailing "/".
    public static func normalize(_ p: String) -> String {
        var s = p
        while s.hasPrefix("/") || s.hasPrefix("./") { s.removeFirst(s.hasPrefix("/") ? 1 : 2) }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    /// Follows links (up to 16 hops) to a file or directory entry.
    public func resolve(_ path: String) throws(SeeError) -> Entry {
        var p = Self.normalize(path)
        for _ in 0..<16 {
            guard let e = entry(p) else { throw .notFound("no file '\(p)' in \(url.lastPathComponent) (\(files.count) files; list them with asar_list)") }
            guard e.kind == .link, let target = e.link else { return e }
            p = Self.normalize(target)
        }
        throw .malformed("ASAR: link loop at '\(path)'")
    }

    // MARK: Reading

    /// Bytes of a file (packed or unpacked; links followed).
    public func contents(of path: String) throws(SeeError) -> [UInt8] {
        let e = try resolve(path)
        guard e.kind == .file else { throw .invalidArgument(field: "path", message: "'\(e.path)' is a directory") }
        if e.unpacked {
            let u = unpackedDirectory.appendingPathComponent(e.path)
            guard let d = FileManager.default.contents(atPath: u.path) else {
                throw .notFound("'\(e.path)' is unpacked but \(u.path) is missing")
            }
            return [UInt8](d)
        }
        guard let off = e.offset else { throw .malformed("ASAR: '\(e.path)' has no offset") }
        let start = dataOffset + off
        guard off >= 0, e.size >= 0, start + e.size <= file.size else { throw .malformed("ASAR: '\(e.path)' lies outside the file") }
        return Array(file.bytes[start..<(start + e.size)])
    }

    /// File contents decoded as UTF-8 (invalid sequences replaced).
    public func text(of path: String) throws(SeeError) -> String {
        String(decoding: try contents(of: path), as: UTF8.self)
    }

    /// Writes files under `directory`, keeping their paths. `paths` nil means every file;
    /// a directory path extracts everything under it. Returns the written archive paths.
    @discardableResult
    public func extract(to directory: URL, paths: [String]? = nil) throws(SeeError) -> [String] {
        let wanted = paths?.map(Self.normalize)
        let selected = files.filter { e in
            guard let wanted else { return true }
            return wanted.contains { $0.isEmpty || e.path == $0 || e.path.hasPrefix($0 + "/") }
        }
        if let wanted, selected.isEmpty { throw .notFound("nothing in \(url.lastPathComponent) matches \(wanted.joined(separator: ", "))") }
        let fm = FileManager.default
        let root = directory.standardizedFileURL
        var written: [String] = []
        for e in selected {
            let dest = root.appendingPathComponent(e.path).standardizedFileURL
            guard dest.path.hasPrefix(root.path + "/") else { throw .malformed("ASAR: path '\(e.path)' escapes the output directory") }
            do {
                try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data(try contents(of: e.path)).write(to: dest)
            } catch let err as SeeError {
                throw err
            } catch {
                throw .io("cannot write \(dest.path): \(error.localizedDescription)")
            }
            written.append(e.path)
        }
        return written
    }

    // MARK: Integrity

    /// SHA-256 (hex) of the JSON index: the value Electron compares with ElectronAsarIntegrity.
    public var headerHash: String { Self.sha256(Array(headerJSON.utf8)) }

    static func sha256(_ bytes: [UInt8]) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    public struct FileIntegrityResult: Sendable, Codable {
        public var path: String
        public var ok: Bool
        public var detail: String
    }

    /// Checks a file's whole-file hash and block hashes against its "integrity" record;
    /// nil when the file has none.
    public func verifyIntegrity(of path: String) throws(SeeError) -> FileIntegrityResult? {
        let e = try resolve(path)
        guard let i = e.integrity else { return nil }
        guard i.algorithm.uppercased() == "SHA256" else { return FileIntegrityResult(path: e.path, ok: false, detail: "unsupported algorithm \(i.algorithm)") }
        let bytes = try contents(of: e.path)
        let whole = Self.sha256(bytes)
        guard whole == i.hash.lowercased() else { return FileIntegrityResult(path: e.path, ok: false, detail: "file hash \(whole) != \(i.hash)") }
        if let bs = i.blockSize, bs > 0, !i.blocks.isEmpty {
            var k = 0, idx = 0
            while k < max(bytes.count, 1) {
                let end = min(k + bs, bytes.count)
                guard idx < i.blocks.count else { return FileIntegrityResult(path: e.path, ok: false, detail: "more blocks than recorded") }
                if Self.sha256(Array(bytes[k..<end])) != i.blocks[idx].lowercased() {
                    return FileIntegrityResult(path: e.path, ok: false, detail: "block \(idx) hash mismatch")
                }
                idx += 1; k += bs
                if bytes.isEmpty { break }
            }
        }
        return FileIntegrityResult(path: e.path, ok: true, detail: "sha256 matches")
    }

    // MARK: Container members

    /// Files as container members; native addons and other executables are loadable.
    public func members() -> [ContainerMember] {
        files.map { e in
            var format: String?
            var kind = e.fileExtension.isEmpty ? "data" : e.fileExtension
            if let head = try? head(of: e, count: 4096), !head.isEmpty {
                format = head.withUnsafeBytes { Loader.detectFormat($0) }
            }
            let native = ["mach-o", "elf", "pe"].contains(format ?? "")
            if native { kind = e.fileExtension == "node" ? "addon" : "native" }
            return ContainerMember(name: e.path, kind: kind, format: format, size: e.size, offset: e.offset.map { dataOffset + $0 } ?? 0,
                                   detail: e.unpacked ? "unpacked" : nil, loadable: native)
        }
    }

    /// First bytes of a file (cheap for packed files).
    func head(of e: Entry, count: Int) throws(SeeError) -> [UInt8] {
        if e.unpacked {
            let u = unpackedDirectory.appendingPathComponent(e.path)
            guard let h = FileHandle(forReadingAtPath: u.path) else { return [] }
            defer { try? h.close() }
            return [UInt8]((try? h.read(upToCount: count)) ?? Data())
        }
        guard let off = e.offset else { return [] }
        let start = dataOffset + off
        let end = min(start + min(count, e.size), file.size)
        guard start >= 0, start < end else { return [] }
        return Array(file.bytes[start..<end])
    }
}
