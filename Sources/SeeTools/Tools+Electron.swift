import SeeCore
import SeeLoaders
import Foundation

/// Electron apps and ASAR archives (docs/electron.md).
enum ElectronTools {
    static func url(_ args: ToolArguments) throws(SeeError) -> URL {
        try FormatTools.fileURL(args)
    }

    /// The ASAR for `path`: an .asar file, or the app.asar of an Electron app.
    static func archive(_ args: ToolArguments) throws(SeeError) -> ASARArchive {
        let u = try url(args)
        var isDir: ObjCBool = false
        FileManager.default.fileExists(atPath: u.path, isDirectory: &isDir)
        if !isDir.boolValue { return try ASARArchive(url: u) }
        let app = try ElectronApp(url: u)
        guard let a = app.asar else {
            throw .unsupported("\(u.lastPathComponent) is not packed (app folder \(app.appFolder?.path ?? "?")); read its files directly")
        }
        return a
    }

    struct EntryDTO: Encodable {
        var path: String
        var kind: String
        var size: Int
        var offset: String?
        var unpacked: Bool
        var executable: Bool
        var link: String?
        var format: String?
        var integrity: Bool
    }

    /// UTF-8 without NULs; a truncated tail may cut one multi-byte character.
    static func isText(_ bytes: [UInt8], truncated: Bool) -> Bool {
        guard !bytes.prefix(8192).contains(0) else { return false }
        for cut in 0...(truncated ? min(3, bytes.count) : 0) where String(validating: bytes.dropLast(cut), as: UTF8.self) != nil {
            return true
        }
        return false
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "electron_info", title: "Electron app info",
            description: "Inspect an Electron app (.app bundle, Windows/Linux install folder, app.asar, or unpacked app folder): Electron/Chromium/Node versions, package.json (main entry, dependencies), fuses read from the framework binary's fuse wire (RunAsNode = ELECTRON_RUN_AS_NODE, NODE_OPTIONS, --inspect, ASAR integrity, OnlyLoadAppFromAsar…), ElectronAsarIntegrity check, BrowserWindow webPreferences and preload scripts found by a lexical JS scan, native .node addons (open them with open_binary {path: app.asar, member} or their disk path) and a security summary.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .app, install folder, app.asar or app folder."),
                "include_node_modules": Schema.boolean("Also scan JS under node_modules (slower).", default: false),
                "limit": Schema.integer("Maximum scan hits (windows, webPreferences, preloads) to return.", min: 1, max: 5000, default: 200),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let app = try ElectronApp(url: try url(args))
            var r = app.report(includeNodeModules: args.bool("include_node_modules", default: false))
            let limit = try args.int("limit", default: 200, min: 1, max: 5000)
            r.scan.browserWindows = Array(r.scan.browserWindows.prefix(limit))
            r.scan.webPreferences = Array(r.scan.webPreferences.prefix(limit))
            r.scan.preloads = Array(r.scan.preloads.prefix(limit))
            r.scan.runAsNodeReferences = Array(r.scan.runAsNodeReferences.prefix(limit))
            let high = r.findings.filter { $0.severity == .high }.count
            let medium = r.findings.filter { $0.severity == .medium }.count
            let name = r.package?.productName ?? r.package?.name ?? app.root.lastPathComponent
            let summary = "\(name): Electron \(r.versions.electron ?? "?"), Chromium \(r.versions.chromium ?? "?"), \(r.fileCount) files, "
                + "\(r.fuses.map { "\($0.fuses.count) fuses" } ?? "no fuse wire"), \(r.nativeAddons.count) native addons, "
                + "\(r.scan.browserWindows.count) BrowserWindow, \(high) high / \(medium) medium findings"
            return ToolOutput(JSONValue.from(r), summary: summary)
        },
        ToolSpec(
            name: "asar_list", title: "List ASAR files",
            description: "List the files of an Electron ASAR archive (an .asar file, or the app.asar of an Electron app/install folder): path, size, packed offset or unpacked, executable flag, link target, detected format (mach-o/elf/pe for native addons) and whether a per-file integrity hash exists. Also reports the header hash used by ElectronAsarIntegrity.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .asar or Electron app."),
                "directory": Schema.string("Only entries under this archive directory."),
                "query": Schema.string("Case-insensitive substring filter on paths."),
                "include_directories": Schema.boolean("Include directory entries.", default: false),
                "limit": Schema.integer("Maximum entries.", min: 1, max: 20000, default: 1000),
                "cursor": Schema.string("next_cursor from a previous call."),
            ], required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let a = try archive(args)
            let dir = args.optionalString("directory").map { ASARArchive.normalize($0) }
            let q = args.optionalString("query")?.lowercased()
            let dirs = args.bool("include_directories", default: false)
            let formats = Dictionary(a.members().map { ($0.name, $0.format) }, uniquingKeysWith: { x, _ in x })
            let items = a.entries.filter { e in
                (dirs || e.kind != .directory)
                    && (dir == nil || dir!.isEmpty || e.path.hasPrefix(dir! + "/"))
                    && (q == nil || e.path.lowercased().contains(q!))
            }.map { e in
                EntryDTO(path: e.path, kind: e.kind.rawValue, size: e.size, offset: e.offset.map { String(format: "0x%x", a.dataOffset + $0) },
                         unpacked: e.unpacked, executable: e.executable, link: e.link, format: formats[e.path] ?? nil, integrity: e.integrity != nil)
            }
            let (offset, limit) = try args.page(defaultLimit: 1000, maxLimit: 20000)
            let (v, _) = paginate(items, offset: offset, limit: limit, key: "entries", extra: [
                "archive": .string(a.url.path),
                "header_hash": .string(a.headerHash),
                "data_offset": .string(String(format: "0x%x", a.dataOffset)),
                "file_count": .int(Int64(a.files.count)),
                "unpacked_count": .int(Int64(a.files.filter(\.unpacked).count)),
            ])
            return ToolOutput(v, summary: "\(a.url.lastPathComponent): \(a.files.count) files, \(items.count) listed")
        },
        ToolSpec(
            name: "asar_extract", title: "Extract ASAR files",
            description: "Read or extract files from an Electron ASAR archive (packed or .unpacked, links followed). With file and no output_directory, returns the file's text (or base64 for binary data). With output_directory, writes the selected files (files/file, a directory, or everything) keeping their paths. Per-file integrity hashes are checked when present.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the .asar or Electron app."),
                "file": Schema.string("Archive path of one file or directory (\"dist/main.js\")."),
                "files": Schema.array("Archive paths to extract (files or directories).", items: Schema.string("Archive path."), maxItems: 10000),
                "output_directory": Schema.string("Directory to write into (created if needed). Omit to return one file's contents inline."),
                "max_bytes": Schema.integer("Maximum bytes returned inline.", min: 1, max: 16 << 20, default: 1 << 20),
            ], required: ["path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let a = try archive(args)
            var paths = (args.raw["files"]?.arrayValue ?? []).compactMap(\.stringValue)
            if let f = args.optionalString("file") { paths.append(f) }
            if let out = args.optionalString("output_directory") {
                let dir = URL(fileURLWithPath: (out as NSString).expandingTildeInPath).standardizedFileURL
                let written = try a.extract(to: dir, paths: paths.isEmpty ? nil : paths)
                let failures = written.compactMap { p in (try? a.verifyIntegrity(of: p)).flatMap { $0 }.flatMap { $0.ok ? nil : "\(p): \($0.detail)" } }
                let v: JSONValue = .object([
                    "output_directory": .string(dir.path),
                    "written": .int(Int64(written.count)),
                    "files": .from(Array(written.prefix(500))),
                    "integrity_failures": .from(failures),
                ])
                return ToolOutput(v, summary: "wrote \(written.count) files to \(dir.path)")
            }
            guard paths.count == 1 else {
                throw .invalidArgument(field: "file", message: "pass one file to read inline, or output_directory to extract several")
            }
            let e = try a.resolve(paths[0])
            let bytes = try a.contents(of: e.path)
            let max = try args.int("max_bytes", default: 1 << 20, min: 1, max: 16 << 20)
            let shown = Array(bytes.prefix(max))
            var o: [String: JSONValue] = [
                "file": .string(e.path),
                "size": .int(Int64(bytes.count)),
                "truncated": .bool(bytes.count > max),
                "unpacked": .bool(e.unpacked),
            ]
            if let r = try a.verifyIntegrity(of: e.path) { o["integrity"] = .string(r.ok ? "ok" : "mismatch: \(r.detail)") }
            if let fmt = shown.withUnsafeBytes({ Loader.detectFormat($0) }) { o["format"] = .string(fmt) }
            if isText(shown, truncated: bytes.count > max) {
                o["encoding"] = "utf-8"
                o["text"] = .string(String(decoding: shown, as: UTF8.self))
            } else {
                o["encoding"] = "base64"
                o["base64"] = .string(Data(shown).base64EncodedString())
            }
            return ToolOutput(.object(o), summary: "\(e.path): \(bytes.count) bytes")
        },
    ]
}
