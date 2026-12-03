import SeeCore
import Foundation
import Darwin

// Electron fuses, version strings, webPreferences scanning and the security report
// (docs/electron.md).

/// The fuse wire compiled into Electron: the sentinel, a version byte, a length byte, then one
/// ASCII byte per fuse ('0' disabled, '1' enabled, 'r' removed).
public enum ElectronFuses {
    public static let sentinel: [UInt8] = Array("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX".utf8)

    /// Fuse names of wire version 1, in wire order (@electron/fuses FuseV1Options).
    public static let v1Names = [
        "RunAsNode", "EnableCookieEncryption", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments",
        "EnableEmbeddedAsarIntegrityValidation", "OnlyLoadAppFromAsar", "LoadBrowserProcessSpecificV8Snapshot",
        "GrantFileProtocolExtraPrivileges", "WasmTrapHandlers",
    ]

    public enum State: String, Sendable, Codable { case enabled, disabled, removed, unknown }

    public struct Fuse: Sendable, Codable, Hashable {
        public var index: Int
        public var name: String
        public var state: State
    }

    public struct Wire: Sendable, Codable, Hashable {
        /// File offset of the sentinel (first copy when the binary is universal).
        public var offset: Int
        public var version: Int
        public var fuses: [Fuse]
        /// Number of copies found (one per slice of a universal binary).
        public var copies: Int

        public func state(_ name: String) -> State { fuses.first { $0.name == name }?.state ?? .unknown }
    }

    /// Finds and decodes the fuse wire; nil when the sentinel is absent.
    public static func read(_ buf: UnsafeRawBufferPointer) -> Wire? {
        let offsets = ByteSearch.all(sentinel, in: buf, limit: 8)
        guard let first = offsets.first else { return nil }
        var p = first + sentinel.count
        guard p + 2 <= buf.count else { return nil }
        let version = Int(buf[p]), length = Int(buf[p + 1])
        p += 2
        guard length > 0, length < 256, p + length <= buf.count else { return nil }
        var fuses: [Fuse] = []
        for i in 0..<length {
            let b = buf[p + i]
            let state: State = b == 0x31 ? .enabled : b == 0x30 ? .disabled : b == 0x72 ? .removed : .unknown
            let name = version == 1 && i < v1Names.count ? v1Names[i] : "Fuse\(i)"
            fuses.append(Fuse(index: i, name: name, state: state))
        }
        return Wire(offset: first, version: version, fuses: fuses, copies: offsets.count)
    }
}

/// memmem-based search over large mappings.
enum ByteSearch {
    static func all(_ needle: [UInt8], in buf: UnsafeRawBufferPointer, limit: Int) -> [Int] {
        guard let base = buf.baseAddress, !needle.isEmpty else { return [] }
        var out: [Int] = []
        var start = 0
        needle.withUnsafeBytes { n in
            while out.count < limit, start < buf.count {
                guard let hit = memmem(base + start, buf.count - start, n.baseAddress!, n.count) else { break }
                let off = UnsafeRawPointer(hit) - base
                out.append(off)
                start = off + 1
            }
        }
        return out
    }

    /// Version strings following `prefix` ("Chrome/120.0.6099.56"), most frequent first.
    static func versions(after prefix: String, in buf: UnsafeRawBufferPointer, parts: ClosedRange<Int>, limit: Int = 64) -> [String] {
        let p = Array(prefix.utf8)
        var counts: [String: Int] = [:]
        for off in all(p, in: buf, limit: limit) {
            var i = off + p.count
            var s = ""
            while i < buf.count, s.count < 24, buf[i] == 0x2e || (buf[i] >= 0x30 && buf[i] <= 0x39) {
                s.append(Character(UnicodeScalar(buf[i]))); i += 1
            }
            while s.hasSuffix(".") { s.removeLast() }
            let n = s.split(separator: ".").count
            if parts.contains(n), !s.hasPrefix(".") { counts[s, default: 0] += 1 }
        }
        return counts.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key > $1.key }.map(\.key)
    }
}

extension ElectronApp {
    // MARK: Versions

    public struct Versions: Sendable, Codable {
        public var electron: String?
        public var chromium: String?
        public var node: String?
        /// Where each value came from.
        public var sources: [String]
    }

    public func versions() -> Versions {
        var v = Versions(sources: [])
        let fm = FileManager.default
        if let fw = frameworkBinary {
            // macOS: Electron Framework.framework/Resources/Info.plist carries the Electron version.
            var dir = fw.deletingLastPathComponent()
            for _ in 0..<3 {
                let plist = dir.appendingPathComponent("Resources/Info.plist")
                if fm.fileExists(atPath: plist.path), let d = fm.contents(atPath: plist.path),
                   let p = (try? PropertyListSerialization.propertyList(from: d, format: nil)) as? [String: Any],
                   let ver = p["CFBundleVersion"] as? String ?? p["CFBundleShortVersionString"] as? String {
                    v.electron = ver
                    v.sources.append("electron: framework Info.plist")
                    break
                }
                dir = dir.deletingLastPathComponent()
            }
            // Windows/Linux distributions ship a `version` file next to the executable.
            let versionFile = fw.deletingLastPathComponent().appendingPathComponent("version")
            if v.electron == nil, let d = fm.contents(atPath: versionFile.path),
               let s = String(data: d, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty, s.count < 32 {
                v.electron = s.hasPrefix("v") ? String(s.dropFirst()) : s
                v.sources.append("electron: version file")
            }
            if let f = try? MappedFile(url: fw) {
                let buf = f.bytes
                if v.electron == nil, let e = ByteSearch.versions(after: "Electron/", in: buf, parts: 3...3).first {
                    v.electron = e
                    v.sources.append("electron: binary string Electron/")
                }
                if let c = ByteSearch.versions(after: "Chrome/", in: buf, parts: 4...4).first {
                    v.chromium = c
                    v.sources.append("chromium: binary string Chrome/")
                }
                if let n = (ByteSearch.versions(after: "node.js/v", in: buf, parts: 3...3) + ByteSearch.versions(after: "node/v", in: buf, parts: 3...3)).first {
                    v.node = n
                    v.sources.append("node: binary string node.js/v")
                }
            }
        }
        if v.electron == nil, let dep = packageInfo().flatMap({ $0.devDependencies["electron"] ?? $0.dependencies["electron"] }) {
            v.electron = dep
            v.sources.append("electron: package.json devDependencies (declared range, not the shipped build)")
        }
        return v
    }

    public var electronMajor: Int? {
        versions().electron.flatMap { s in Int(s.drop { !$0.isNumber }.prefix { $0.isNumber }) }
    }

    // MARK: Fuses

    public func fuses() -> ElectronFuses.Wire? {
        guard let fw = frameworkBinary, let f = try? MappedFile(url: fw) else { return nil }
        return ElectronFuses.read(f.bytes)
    }

    // MARK: ASAR integrity

    public struct IntegrityCheck: Sendable, Codable {
        /// Key in ElectronAsarIntegrity ("Resources/app.asar").
        public var archive: String
        public var expected: String?
        public var actual: String
        /// nil when there is no record to compare with.
        public var matches: Bool?
        /// Files with per-file integrity records that failed (first few).
        public var fileFailures: [String]
        public var filesChecked: Int
    }

    /// Compares the header hash with Info.plist ElectronAsarIntegrity and spot-checks per-file hashes.
    public func checkIntegrity(maxFiles: Int = 200) -> IntegrityCheck? {
        guard let asar else { return nil }
        let key = "Resources/" + asar.url.lastPathComponent
        let record = infoPlist?.asarIntegrity[key] ?? infoPlist?.asarIntegrity.first { $0.key.hasSuffix(asar.url.lastPathComponent) }?.value
        let actual = asar.headerHash
        var failures: [String] = []
        var checked = 0
        for e in asar.files where e.integrity != nil && checked < maxFiles {
            checked += 1
            if let r = try? asar.verifyIntegrity(of: e.path), !r.ok { failures.append("\(e.path): \(r.detail)") }
        }
        return IntegrityCheck(archive: key, expected: record?.hash, actual: actual,
                              matches: record.map { $0.hash.lowercased() == actual }, fileFailures: Array(failures.prefix(20)), filesChecked: checked)
    }

    // MARK: Native addons

    public struct NativeAddon: Sendable, Codable, Hashable {
        /// Path inside the app (archive path).
        public var path: String
        public var format: String?
        public var size: Int
        public var unpacked: Bool
        /// Filesystem path when the file exists on disk (unpacked or app folder): open it directly.
        public var diskPath: String?

        public init(path: String, format: String?, size: Int, unpacked: Bool, diskPath: String?) {
            self.path = path
            self.format = format
            self.size = size
            self.unpacked = unpacked
            self.diskPath = diskPath
        }
    }

    public func nativeAddons() -> [NativeAddon] {
        if let asar {
            return asar.members().filter(\.loadable).map { m in
                let e = asar.entry(m.name)
                let disk = e?.unpacked == true ? asar.unpackedDirectory.appendingPathComponent(m.name).path : nil
                return NativeAddon(path: m.name, format: m.format, size: m.size, unpacked: e?.unpacked ?? false, diskPath: disk)
            }
        }
        guard let appFolder else { return [] }
        return filePaths().filter { $0.hasSuffix(".node") }.compactMap { p in
            let u = appFolder.appendingPathComponent(p)
            guard let h = FileHandle(forReadingAtPath: u.path) else { return nil }
            defer { try? h.close() }
            let head = [UInt8]((try? h.read(upToCount: 4096)) ?? Data())
            let size = ((try? FileManager.default.attributesOfItem(atPath: u.path)[.size]) as? NSNumber)?.intValue ?? head.count
            return NativeAddon(path: p, format: head.withUnsafeBytes { Loader.detectFormat($0) }, size: size, unpacked: true, diskPath: u.path)
        }
    }
}
