public import SeeCore
public import SeeJS
public import Foundation

/// Open JavaScript projects, by id ("js1", "js2"…). JavaScript is not a binary, so it has its own
/// handles instead of `binary_id`. The GUI's JavaScript windows register their projects here too.
public enum JSProjects {
    private static let store = Locked<(next: Int, byID: [String: JSProject], paths: [String: String])>((1, [:], [:]))

    /// Register a project and return its id (the same id when the path is already open).
    public static func add(_ p: JSProject, path: String) -> String {
        store.withLock { s in
            if let id = s.paths[path] { s.byID[id] = p; return id }
            let id = "js\(s.next)"
            s.next += 1
            s.byID[id] = p
            s.paths[path] = id
            return id
        }
    }

    public static func get(_ id: String) -> JSProject? { store.withLock { $0.byID[id] } }
    public static func id(forPath path: String) -> String? { store.withLock { $0.paths[path] } }
    public static func remove(_ id: String) {
        store.withLock { s in
            s.byID[id] = nil
            s.paths = s.paths.filter { $0.value != id }
        }
    }
    public static var all: [(id: String, project: JSProject)] { store.withLock { s in s.byID.sorted { $0.key < $1.key }.map { ($0.key, $0.value) } } }
}

extension ToolArguments {
    func jsProject() throws(SeeError) -> (String, JSProject) {
        let id = try string("js_id")
        guard let p = JSProjects.get(id) else {
            let open = JSProjects.all.map(\.id)
            throw .invalidArgument(field: "js_id", message: "unknown js_id '\(id)'" + (open.isEmpty ? "; call js_open first" : " (open: \(open.joined(separator: ", ")))"))
        }
        return (id, p)
    }

    func jsFile(_ p: JSProject, key: String = "file") throws(SeeError) -> JSFile? {
        guard let path = optionalString(key) else { return nil }
        guard let f = p.file(path) else {
            throw .invalidArgument(field: key, message: "no file '\(path)' in the project; js_modules lists files (\(p.files.prefix(5).map(\.path).joined(separator: ", "))…)")
        }
        return f
    }
}

/// For clients that do not import SeeJS (the CLI's `see js beautify`).
public enum JSBeautifierBridge {
    public static func beautify(_ data: Data) -> String { JSBeautifier.beautify([UInt8](data)).text }
}

enum JavaScriptTools {
    static let jsID = Schema.string("Handle returned by js_open (e.g. \"js1\").")
    static let fileArg = Schema.string("File path inside the project (as js_modules lists it; a unique suffix is enough).")

    struct DependencyDTO: Encodable { var specifier: String; var kind: String; var resolved: String?; var line: Int }
    struct ModuleDTO: Encodable {
        var id: String; var name: String; var file: String; var format: String; var key: String?
        var startLine: Int; var endLine: Int; var size: Int
        var dependencies: [DependencyDTO]?; var dependencyCount: Int; var dependents: [String]?; var dependentCount: Int
        var exports: [String]; var wrapperParams: [String]?
    }

    static func moduleDTO(_ m: JSModule, _ p: JSProject, full: Bool) -> ModuleDTO {
        let f = p.fileByPath[m.file]
        let deps = m.dependencies.map { DependencyDTO(specifier: $0.specifier, kind: $0.kind.rawValue, resolved: $0.resolved, line: f?.position($0.offset).line ?? 0) }
        return ModuleDTO(id: m.id, name: m.name, file: m.file, format: m.format.rawValue, key: m.key,
                         startLine: f?.position(m.start).line ?? 0, endLine: f?.position(m.end).line ?? 0, size: m.end - m.start,
                         dependencies: full || deps.count <= 50 ? deps : Array(deps.prefix(50)), dependencyCount: deps.count,
                         dependents: full || m.dependents.count <= 50 ? m.dependents : Array(m.dependents.prefix(50)), dependentCount: m.dependents.count,
                         exports: m.exports, wrapperParams: m.wrapperParams.isEmpty ? nil : m.wrapperParams)
    }

    static func summary(_ id: String, _ p: JSProject) -> JSONValue {
        var formats: [String: Int] = [:]
        for f in p.files { formats[f.format.rawValue, default: 0] += 1 }
        let maps = p.files.filter { $0.sourceMap != nil }
        let errors = p.files.reduce(0) { $0 + $1.parse.errors.count }
        return .object([
            "js_id": .string(id), "source": .string(p.provider.displayName),
            "files": .int(Int64(p.files.count)), "modules": .int(Int64(p.modules.count)),
            "bundle_modules": .int(Int64(p.modules.filter { $0.key != nil }.count)),
            "formats": .from(formats), "bytes": .int(Int64(p.files.reduce(0) { $0 + $1.size })),
            "minified_files": .int(Int64(p.files.filter(\.looksMinified).count)),
            "source_maps": .from(maps.map { ["file": $0.path, "map": $0.sourceMapURL ?? "", "sources": String($0.sourceMap?.sources.count ?? 0),
                                              "with_content": String($0.sourceMap?.sourcesContent.compactMap { $0 }.count ?? 0)] }),
            "source_map_errors": .from(p.files.compactMap { f in f.sourceMapError.map { ["file": f.path, "error": $0] } }),
            "main_entry": p.mainEntry.map { .string($0) } ?? .null,
            "syntax_errors": .int(Int64(errors)),
            "files_with_errors": .from(p.files.filter { !$0.parse.errors.isEmpty }.prefix(20).map { f in
                ["file": f.path, "first_error": "\(f.parse.errors[0].message) at \(f.position(f.parse.errors[0].offset))"] }),
            "skipped": .from(p.skipped),
            "seconds": .double((p.parseSeconds * 1000).rounded() / 1000),
        ])
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "js_open", title: "Open JavaScript",
            description: "Parse a JavaScript file or folder (an unpacked Electron app, a dist/ directory, a single bundle) and analyse it: ES2022+/JSX parser, scope analysis, bundle recovery (webpack 4/5 and chunks, esbuild, rollup/vite, browserify), module graph with require/import resolution (relative paths, node_modules, package.json main), and source maps (//# sourceMappingURL, inline data: URLs, .map files). Returns js_id for the other js_* tools plus files, module counts, formats, source maps, parse errors and the package.json main entry. node_modules is skipped unless include_node_modules is true. Reopening the same path re-parses it under the same js_id.",
            inputSchema: Schema.object(["path": Schema.string("JavaScript file or folder."),
                                        "include_node_modules": Schema.boolean("Also parse node_modules (large).", default: false)],
                                       required: ["path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let path = (try args.string("path") as NSString).expandingTildeInPath
            let provider: any JSFileProvider
            do { provider = try JSProviderRegistry.provider(for: path, includeNodeModules: args.bool("include_node_modules", default: false)) }
            catch { throw .io("\(error)") }
            let p = await JSProject.load(provider)
            guard !p.files.isEmpty else { throw .notFound("no JavaScript files (.js, .mjs, .cjs, .jsx) under \(path)") }
            let id = JSProjects.add(p, path: URL(fileURLWithPath: path).standardizedFileURL.path)
            let s = summary(id, p)
            return ToolOutput(s, summary: "\(id): \(p.files.count) files, \(p.modules.count) modules (\(p.provider.displayName))")
        },
        ToolSpec(
            name: "js_modules", title: "JavaScript modules",
            description: "List the modules of an opened JavaScript project: one per file plus every module recovered from bundles (id \"file#key\"), with format, best-known name (original path from webpack/esbuild/browserify, or the file), line range, dependencies (specifier, kind, resolved module id, or null when external such as electron/fs), dependents and exports. Filter with file, query (substring of id or name) or bundled_only. Pass module (id, key or name) for a single module with all edges.",
            inputSchema: Schema.object(["js_id": jsID, "file": fileArg,
                                        "query": Schema.string("Substring of module id or name."),
                                        "module": Schema.string("One module: id, bundle key or name."),
                                        "bundled_only": Schema.boolean("Only modules recovered from bundles.", default: false),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["js_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, p) = try args.jsProject()
            if let q = args.optionalString("module") {
                guard let m = p.module(named: q) else { throw .notFound("no module '\(q)'") }
                return ToolOutput(.from(moduleDTO(m, p, full: true)), summary: "\(m.id): \(m.dependencies.count) deps, \(m.dependents.count) dependents")
            }
            let file = try args.jsFile(p)
            let q = args.optionalString("query")?.lowercased()
            let bundled = args.bool("bundled_only", default: false)
            let mods = p.modules.filter { m in
                (file == nil || m.file == file!.path) && (!bundled || m.key != nil)
                    && (q == nil || m.id.lowercased().contains(q!) || m.name.lowercased().contains(q!))
            }
            let (o, l) = try args.page(defaultLimit: 100)
            let (json, next) = paginate(mods.map { moduleDTO($0, p, full: false) }, offset: o, limit: l, key: "modules")
            return ToolOutput(json, summary: "\(mods.count) modules", nextCursor: next)
        },
        ToolSpec(
            name: "js_symbols", title: "JavaScript symbols",
            description: "Functions (with names inferred from declarations, assignments, object keys, class members and callbacks), classes, methods, exports and string literals of an opened JavaScript project, with file, module, line:column and, when a source map is present, the original location and original name. kind: functions (functions and methods), classes, exports, strings or all (except strings). Filter by file, module or query (substring, case-insensitive); strings honour min_length.",
            inputSchema: Schema.object(["js_id": jsID, "file": fileArg,
                                        "module": Schema.string("Only symbols inside this module (id, key or name)."),
                                        "kind": Schema.enumeration("What to list.", ["functions", "classes", "exports", "strings", "all"]),
                                        "query": Schema.string("Substring of the name."),
                                        "min_length": Schema.integer("Minimum string length (strings).", min: 1, max: 1000, default: 4),
                                        "limit": Schema.limit, "cursor": Schema.cursor], required: ["js_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, p) = try args.jsProject()
            let kind = args.optionalString("kind") ?? "all"
            let q = args.optionalString("query")?.lowercased()
            var files = p.files
            if let f = try args.jsFile(p) { files = [f] }
            var module: JSModule?
            if let mq = args.optionalString("module") {
                guard let m = p.module(named: mq) else { throw .notFound("no module '\(mq)'") }
                module = m
                files = files.filter { $0.path == m.file }
            }
            let minLength = try args.int("min_length", default: 4, min: 1, max: 1000)
            let scanFiles = files
            let syms = await JSStack.run { () -> [JSSymbol] in
                var out: [JSSymbol] = []
                for f in scanFiles {
                    switch kind {
                    case "functions": out += JSSymbols.definitions(f).filter { $0.kind != .class }
                    case "classes": out += JSSymbols.definitions(f).filter { $0.kind == .class }
                    case "exports": out += JSSymbols.exports(f)
                    case "strings": out += JSSymbols.strings(f, minLength: minLength)
                    default: out += JSSymbols.definitions(f) + JSSymbols.exports(f)
                    }
                }
                return out
            }
            let filtered = syms.filter { s in
                (q == nil || s.name.lowercased().contains(q!) || s.originalName?.lowercased().contains(q!) == true)
                    && (module == nil || (s.offset >= module!.start && s.offset < module!.end))
            }
            let (o, l) = try args.page(defaultLimit: 100)
            let (json, next) = paginate(filtered, offset: o, limit: l, key: "symbols")
            return ToolOutput(json, summary: "\(filtered.count) symbols", nextCursor: next)
        },
        ToolSpec(
            name: "js_xrefs", title: "JavaScript cross references",
            description: "Definitions and uses of a JavaScript name, resolved through scopes (var/let/const/function/class/parameter/import/catch bindings, shadowing respected). Give file plus line and column (1-based line, 0-based column) or offset to resolve the identifier there; or name (optionally with file) for every binding of that name. property=true (or a position on `obj.name` / `{name: …}`) lists property uses across the project instead: property names survive minification. Each location has access (definition/read/write/readwrite/property), the enclosing function and a snippet.",
            inputSchema: Schema.object(["js_id": jsID, "file": fileArg,
                                        "line": Schema.integer("1-based line.", min: 1), "column": Schema.integer("0-based column (UTF-8 bytes).", min: 0),
                                        "offset": Schema.integer("Byte offset in the file (instead of line/column).", min: 0),
                                        "name": Schema.string("Identifier or property name."),
                                        "property": Schema.boolean("Search property uses of name across the project.", default: false),
                                        "limit": Schema.integer("Maximum locations per result.", min: 1, max: 5000, default: 500)],
                                       required: ["js_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, p) = try args.jsProject()
            let file = try args.jsFile(p)
            let limit = try args.int("limit", default: 500, min: 1, max: 5000)
            func trim(_ r: JSXRefResult) -> JSXRefResult {
                var r = r
                r.definitions = Array(r.definitions.prefix(limit))
                r.references = Array(r.references.prefix(limit))
                return r
            }
            var results: [JSXRefResult] = []
            if let name = args.optionalString("name") {
                if args.bool("property", default: false) {
                    results = [await JSStack.run { JSXRefs.property(name, project: p, files: file.map { [$0] }) }]
                } else {
                    results = await JSStack.run { JSXRefs.named(name, project: p, file: file) }
                }
            } else {
                guard let f = file else { throw .invalidArgument(field: "file", message: "give file with line/column or offset, or name") }
                let off: Int
                if let o = args.raw["offset"]?.intValue { off = o } else {
                    let line = try args.int("line", default: 0, min: 1)
                    guard line >= 1 else { throw .invalidArgument(field: "line", message: "give line (and column) or offset") }
                    off = f.parse.lines.offset(of: JSPosition(line: line, column: try args.int("column", default: 0, min: 0)))
                }
                guard let r = await JSStack.run({ JSXRefs.at(off, in: f, project: p) }) else {
                    throw .notFound("no identifier at \(f.path):\(f.position(off)); point at a name")
                }
                results = [r]
            }
            let trimmed = results.map(trim)
            let total = results.reduce(0) { $0 + $1.references.count }
            return ToolOutput(.object(["results": .from(trimmed), "total_references": .int(Int64(total))]),
                              summary: "\(results.count) bindings, \(total) references")
        },
        ToolSpec(
            name: "js_ipc_map", title: "Electron IPC map",
            description: "Electron IPC across the project: ipcMain.handle/on/once, ipcRenderer.invoke/send/sendSync/on, webContents.send, event.reply and contextBridge.exposeInMainWorld, with channel names resolved through constants (\"x\", const X = \"x\", C.KEY of a constant object), receivers resolved through aliases (destructured require('electron'), bundled re-exports), and renderer calls through exposed APIs (window.api.open → its channels). Channels link renderer callers to main handlers and main senders to renderer listeners; linked=false marks orphans. Also lists dangerous sinks by severity: eval/Function, string timers, child_process, shell.openExternal/openPath, risky webPreferences (nodeIntegration, contextIsolation:false, sandbox:false, webSecurity:false…), @electron/remote, executeJavaScript, vm, HTML injection. Filter with channel (substring); sinks=false omits sinks.",
            inputSchema: Schema.object(["js_id": jsID, "channel": Schema.string("Only channels containing this text."),
                                        "sinks": Schema.boolean("Include dangerous sinks.", default: true),
                                        "endpoints": Schema.boolean("Include the flat endpoint list (channels already group them).", default: false)],
                                       required: ["js_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, p) = try args.jsProject()
            let ipc = await JSStack.run { p.ipc }
            let q = args.optionalString("channel")
            let channels = ipc.channels.filter { q == nil || $0.channel.contains(q!) }
            var out: [String: JSONValue] = [
                "channels": .from(channels), "exposed": .from(ipc.exposed), "processes": .from(ipc.processes),
                "dynamic_channels": .from(ipc.endpoints.filter { $0.channel == nil }),
                "unlinked": .from(channels.filter { !$0.linked }.map(\.channel)),
            ]
            if args.bool("sinks", default: true) { out["sinks"] = .from(ipc.sinks) }
            if args.bool("endpoints", default: false) { out["endpoints"] = .from(ipc.endpoints) }
            let high = ipc.sinks.filter { $0.severity == "high" }.count
            return ToolOutput(.object(out), summary: "\(channels.count) channels (\(channels.filter(\.linked).count) linked), \(ipc.exposed.count) exposed APIs, \(ipc.sinks.count) sinks (\(high) high)")
        },
        ToolSpec(
            name: "js_source", title: "JavaScript source",
            description: "Read code from an opened JavaScript project: a file or a module (bundle modules are cut from their bundle), beautified by default (minified code reformatted, comments kept), optionally a line range of the result. original=<source path> returns an original source embedded in a source map (sourcesContent); js_open lists maps and their sources.",
            inputSchema: Schema.object(["js_id": jsID, "file": fileArg,
                                        "module": Schema.string("Module id, key or name (instead of file)."),
                                        "beautify": Schema.boolean("Reformat minified code.", default: true),
                                        "original": Schema.string("An original source path from a source map of file (or of any file when file is omitted)."),
                                        "start_line": Schema.integer("First line of the output to return (1-based).", min: 1, default: 1),
                                        "max_lines": Schema.integer("Maximum lines to return.", min: 1, max: 20000, default: 400)],
                                       required: ["js_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let (_, p) = try args.jsProject()
            let startLine = try args.int("start_line", default: 1, min: 1)
            let maxLines = try args.int("max_lines", default: 400, min: 1, max: 20000)
            var text: String
            var origin: String
            if let orig = args.optionalString("original") {
                let candidates = try args.jsFile(p).map { [$0] } ?? p.files
                var found: String?
                for f in candidates {
                    guard let m = f.sourceMap else { continue }
                    for (i, s) in m.resolvedSources.enumerated() where s == orig || s.hasSuffix(orig) {
                        if i < m.sourcesContent.count, let c = m.sourcesContent[i] { found = c; origin = "\(f.path) → \(s)"; break }
                    }
                    if found != nil { break }
                }
                guard let c = found else { throw .notFound("no embedded original source '\(orig)' (sourcesContent missing or no such source)") }
                text = c
                origin = "source map: \(orig)"
            } else {
                var file: JSFile
                var range: (Int, Int)?
                if let mq = args.optionalString("module") {
                    guard let m = p.module(named: mq), let f = p.fileByPath[m.file] else { throw .notFound("no module '\(mq)'") }
                    file = f
                    if m.key != nil { range = (m.start, m.end) }
                    origin = m.id
                } else {
                    guard let f = try args.jsFile(p) else { throw .invalidArgument(field: "file", message: "give file, module or original") }
                    file = f
                    origin = f.path
                }
                let bytes = range.map { Array(file.bytes[$0.0..<$0.1]) } ?? file.bytes
                text = args.bool("beautify", default: true) ? (range == nil ? file.beautified.text : JSBeautifier.beautify(bytes).text)
                    : String(decoding: bytes, as: UTF8.self)
            }
            let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
            let slice = lines.dropFirst(startLine - 1).prefix(maxLines)
            let more = startLine - 1 + slice.count < lines.count
            return ToolOutput(.object(["origin": .string(origin), "total_lines": .int(Int64(lines.count)), "start_line": .int(Int64(startLine)),
                                       "text": .string(slice.joined(separator: "\n")), "truncated": .bool(more)]),
                              summary: "\(origin): lines \(startLine)–\(startLine + slice.count - 1) of \(lines.count)")
        },
    ]
}
