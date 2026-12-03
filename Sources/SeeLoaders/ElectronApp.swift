public import SeeCore
public import Foundation

// Electron application inspection (docs/electron.md): versions, package.json, fuses, ASAR
// integrity, BrowserWindow webPreferences found in JS text, native addons and a security summary.

/// An Electron app located from a `.app` bundle, an install folder (Windows/Linux layout), an
/// `app.asar` file, or an unpacked `resources/app` folder. Other modules read app files through
/// `readFile` / `jsFiles` without caring whether the app is packed.
public struct ElectronApp: Sendable {
    public enum Layout: String, Sendable, Codable { case macBundle = "mac-bundle", installFolder = "install-folder", asar, folder }

    /// What was opened.
    public let root: URL
    public let layout: Layout
    /// `app.asar` when the app is packed.
    public let asar: ASARArchive?
    /// Unpacked app folder (`resources/app`) when there is no ASAR.
    public let appFolder: URL?
    /// Binary carrying the fuse wire: `Electron Framework` on macOS, the app executable elsewhere.
    public let frameworkBinary: URL?
    /// What matters from `Contents/Info.plist` of a macOS bundle.
    public let infoPlist: BundleInfo?

    public struct BundleInfo: Sendable, Codable {
        public var identifier: String?
        public var name: String?
        public var version: String?
        public var executable: String?
        /// ElectronAsarIntegrity: archive path relative to Contents ("Resources/app.asar") → record.
        public var asarIntegrity: [String: ASARIntegrityRecord]
    }

    public struct ASARIntegrityRecord: Sendable, Codable, Hashable {
        public var algorithm: String
        public var hash: String
    }
    /// The `resources` directory (holding app.asar), if known.
    public let resourcesDirectory: URL?

    // MARK: Locating

    public init(url: URL) throws(SeeError) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { throw .notFound("no file at \(url.path)") }
        root = url
        if !isDir.boolValue {
            let a = try ASARArchive(url: url)
            asar = a
            appFolder = nil
            layout = .asar
            resourcesDirectory = url.deletingLastPathComponent()
            // app.asar inside Foo.app/Contents/Resources or install/resources: find the rest.
            let contents = resourcesDirectory!.deletingLastPathComponent()
            if resourcesDirectory!.lastPathComponent == "Resources", fm.fileExists(atPath: contents.appendingPathComponent("Info.plist").path) {
                infoPlist = Self.plist(contents.appendingPathComponent("Info.plist"))
                frameworkBinary = Self.macFramework(contents)
            } else {
                infoPlist = nil
                frameworkBinary = Self.installExecutable(contents)
            }
            return
        }
        // Directory: a bundle, a Contents folder, an install folder, or an app folder.
        var contents = url
        if fm.fileExists(atPath: url.appendingPathComponent("Contents/Info.plist").path) { contents = url.appendingPathComponent("Contents") }
        if fm.fileExists(atPath: contents.appendingPathComponent("Info.plist").path),
           fm.fileExists(atPath: contents.appendingPathComponent("Resources").path) {
            layout = .macBundle
            infoPlist = Self.plist(contents.appendingPathComponent("Info.plist"))
            frameworkBinary = Self.macFramework(contents)
            resourcesDirectory = contents.appendingPathComponent("Resources")
        } else if fm.fileExists(atPath: url.appendingPathComponent("resources").path) {
            layout = .installFolder
            infoPlist = nil
            frameworkBinary = Self.installExecutable(url)
            resourcesDirectory = url.appendingPathComponent("resources")
        } else if fm.fileExists(atPath: url.appendingPathComponent("package.json").path) {
            layout = .folder
            infoPlist = nil
            frameworkBinary = nil
            resourcesDirectory = nil
            asar = nil
            appFolder = url
            return
        } else {
            throw .invalidArgument(field: "path", message: "\(url.lastPathComponent) is not an Electron app: expected a .app bundle, an install folder with resources/, app.asar, or a folder with package.json")
        }
        let res = resourcesDirectory!
        let asarURL = res.appendingPathComponent("app.asar")
        if fm.fileExists(atPath: asarURL.path) {
            asar = try ASARArchive(url: asarURL)
            appFolder = nil
        } else if fm.fileExists(atPath: res.appendingPathComponent("app/package.json").path) {
            asar = nil
            appFolder = res.appendingPathComponent("app")
        } else {
            throw .notFound("\(url.lastPathComponent): no app.asar or app/package.json under \(res.path) — not an Electron app?")
        }
    }

    static func plist(_ url: URL) -> BundleInfo? {
        guard let d = FileManager.default.contents(atPath: url.path),
              let p = (try? PropertyListSerialization.propertyList(from: d, format: nil)) as? [String: Any] else { return nil }
        var records: [String: ASARIntegrityRecord] = [:]
        for (k, v) in p["ElectronAsarIntegrity"] as? [String: Any] ?? [:] {
            guard let r = v as? [String: Any], let h = r["hash"] as? String else { continue }
            records[k] = ASARIntegrityRecord(algorithm: r["algorithm"] as? String ?? "SHA256", hash: h)
        }
        return BundleInfo(identifier: p["CFBundleIdentifier"] as? String, name: p["CFBundleName"] as? String,
                          version: p["CFBundleShortVersionString"] as? String, executable: p["CFBundleExecutable"] as? String,
                          asarIntegrity: records)
    }

    static func macFramework(_ contents: URL) -> URL? {
        let fw = contents.appendingPathComponent("Frameworks/Electron Framework.framework")
        for p in ["Versions/A/Electron Framework", "Electron Framework"] {
            let u = fw.appendingPathComponent(p)
            if FileManager.default.fileExists(atPath: u.path) { return u.resolvingSymlinksInPath() }
        }
        return nil
    }

    /// The largest executable in an install folder that carries the fuse sentinel.
    static func installExecutable(_ dir: URL) -> URL? {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey]) else { return nil }
        let candidates = items.filter { u in
            let ext = u.pathExtension.lowercased()
            guard (try? u.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { return false }
            return ext == "exe" || (ext.isEmpty && fm.isExecutableFile(atPath: u.path))
        }.sorted { a, b in
            ((try? a.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0) > ((try? b.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        for c in candidates.prefix(4) {
            if let f = try? MappedFile(url: c), ElectronFuses.read(f.bytes) != nil { return c }
        }
        return candidates.first
    }

    // MARK: Files

    /// Paths of every app file (archive paths, or paths relative to the app folder).
    public func filePaths() -> [String] {
        if let asar { return asar.files.map(\.path) }
        guard let appFolder, let e = FileManager.default.enumerator(at: appFolder, includingPropertiesForKeys: [.isRegularFileKey]) else { return [] }
        var out: [String] = []
        let base = appFolder.standardizedFileURL.path + "/"
        for case let u as URL in e where (try? u.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true {
            out.append(String(u.standardizedFileURL.path.dropFirst(base.count)))
        }
        return out.sorted()
    }

    public func readFile(_ path: String) throws(SeeError) -> [UInt8] {
        if let asar { return try asar.contents(of: path) }
        guard let appFolder else { throw .notFound(path) }
        let u = appFolder.appendingPathComponent(ASARArchive.normalize(path)).standardizedFileURL
        guard u.path.hasPrefix(appFolder.standardizedFileURL.path + "/"), let d = FileManager.default.contents(atPath: u.path) else {
            throw .notFound("no file '\(path)' in \(appFolder.path)")
        }
        return [UInt8](d)
    }

    public func readText(_ path: String) throws(SeeError) -> String { String(decoding: try readFile(path), as: UTF8.self) }

    /// JavaScript files (`.js`, `.cjs`, `.mjs`), optionally without `node_modules`.
    public func jsFiles(includeNodeModules: Bool = false) -> [String] {
        filePaths().filter { p in
            let ext = (p as NSString).pathExtension.lowercased()
            guard ["js", "cjs", "mjs"].contains(ext) else { return false }
            return includeNodeModules || !p.split(separator: "/").contains("node_modules")
        }
    }

    // MARK: package.json

    public struct PackageInfo: Sendable, Codable {
        public var name: String?
        public var productName: String?
        public var version: String?
        public var main: String?
        public var description: String?
        public var dependencies: [String: String]
        public var devDependencies: [String: String]
    }

    public func packageInfo() -> PackageInfo? {
        guard let bytes = try? readFile("package.json"),
              let o = try? JSONSerialization.jsonObject(with: Data(bytes)) as? [String: Any] else { return nil }
        return PackageInfo(name: o["name"] as? String, productName: o["productName"] as? String, version: o["version"] as? String,
                           main: o["main"] as? String, description: o["description"] as? String,
                           dependencies: o["dependencies"] as? [String: String] ?? [:], devDependencies: o["devDependencies"] as? [String: String] ?? [:])
    }

    /// The main entry file path (package.json `main`, default `index.js`), normalised.
    public func mainEntry() -> String {
        var m = ASARArchive.normalize(packageInfo()?.main ?? "index.js")
        let files = Set(filePaths())
        if !files.contains(m) {
            if files.contains(m + ".js") { m += ".js" } else if files.contains(m + "/index.js") { m += "/index.js" }
        }
        return m
    }
}
