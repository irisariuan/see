public import SeeCore
public import SeeLoaders
import SeeAnalysis
import SeePDB
import SeeDWARF
public import Foundation

/// Symbol servers for the app, the CLI and the `fetch_symbols` tool: look up a binary's PDB
/// (Microsoft symsrv) or ELF debug info (debuginfod) in the local cache, download it from the
/// enabled servers, and apply it through the PDB/DWARF importers. Nothing goes over the
/// network unless a server was enabled (settings, `_NT_SYMBOL_PATH`/`DEBUGINFOD_URLS`, or
/// passed explicitly).
public enum SymbolFetchQueries {
    public struct Applied: Sendable {
        public var functionsRenamed: Int
        public var globalsRenamed: Int
        public var alreadyNamed: Int
        public var summary: String
    }

    /// What to fetch for the session's binary (PE CodeView record or ELF build id).
    public static func request(_ s: Session) -> SymbolRequest? { SymbolRequest.forImage(s.image) }

    /// Servers to use: the enabled ones from settings, the environment's, and `extra` entries
    /// (`_NT_SYMBOL_PATH` syntax for PE, debuginfod URLs for ELF).
    public static func servers(for request: SymbolRequest, settings: Bool = true, environment: Bool = false, extra: [String] = [],
                               defaults: UserDefaults = .standard) -> [SymbolServer] {
        var out: [SymbolServer] = []
        for e in extra {
            switch request.kind {
            case .symsrv: out += SymbolPath.parse(e)
            case .debuginfod: out += SymbolPath.parseDebuginfod(e)
            }
        }
        if settings { out += SymbolServerSettings.load(defaults).enabledServers }
        if environment { out += SymbolPath.environmentServers() }
        var seen = Set<String>()
        return out.filter { $0.enabled && $0.kind == request.kind && seen.insert("\($0.kind):\($0.url):\($0.cache ?? "")").inserted }
    }

    /// Finds the session's symbols in the cache or on `servers`.
    public static func fetch(_ s: Session, servers: [SymbolServer], cacheDirectory: URL = SymbolCache.directory,
                             progress: (@Sendable (SymbolFetchProgress) -> Void)? = nil) async throws(SeeError) -> SymbolFetchResult {
        guard let request = request(s) else { throw unsupported(s) }
        return try await SymbolFetcher(servers: servers, cacheDirectory: cacheDirectory).fetch(request, progress: progress)
    }

    static func unsupported(_ s: Session) -> SeeError {
        switch s.image.format {
        case .pe: .notFound("\(s.program.url.lastPathComponent) has no usable CodeView (RSDS/NB10) record naming a PDB")
        case .elf: .notFound("\(s.program.url.lastPathComponent) has no GNU build id note")
        default: .unsupported("symbol servers serve PE (PDB) and ELF (debuginfod) binaries; this is \(s.image.format.rawValue)")
        }
    }

    /// Names unnamed functions and globals from a fetched file (PDB or ELF debug info); each
    /// rename is an undoable edit. The file must match the binary (GUID/age or build id).
    public static func apply(_ s: Session, path: String) throws(SeeError) -> Applied {
        if s.image.format == .pe {
            let info = try PDBTools.info(s, pdbPath: path, allowMismatch: false)
            let r = PDBImporter(info: info).apply(to: s.program, options: .init(maxItems: 0))
            return Applied(functionsRenamed: r.functionsRenamed, globalsRenamed: r.globalsRenamed,
                           alreadyNamed: r.functionsAlreadyNamed + r.globalsAlreadyNamed,
                           summary: "renamed \(r.functionsRenamed) functions and \(r.globalsRenamed) globals from \((path as NSString).lastPathComponent)")
        }
        let info = try DWARFTools.info(s, dsymPath: path, allowMismatch: false)
        let r = DWARFImporter(info: info).apply(to: s.program, options: DWARFApplyOptions(maxItems: 0))
        return Applied(functionsRenamed: r.functionsRenamed, globalsRenamed: r.globalsRenamed,
                       alreadyNamed: r.functionsAlreadyNamed + r.globalsAlreadyNamed,
                       summary: "renamed \(r.functionsRenamed) functions and \(r.globalsRenamed) globals from debug info")
    }
}

enum SymbolServerTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "fetch_symbols", title: "Fetch symbols",
            description: "Find a binary's debug symbols on symbol servers and apply them. PE: the PDB named by the CodeView (RSDS) record, via the Microsoft symsrv protocol (<server>/<pdb>/<GUID><age>/<pdb>, the CAB-compressed .pd_ variant, and file.ptr). ELF: separate debug info by GNU build id via debuginfod (<server>/buildid/<id>/debuginfo). Files are cached in ~/Library/Caches/See/symbols (or cache_dir) and later found by the pdb_*/dwarf_* tools without network access. Servers come from the user's enabled servers in Settings ▸ Symbols, `servers`, and (with use_environment) _NT_SYMBOL_PATH / DEBUGINFOD_URLS; with none, only the cache is checked. Applying renames unnamed functions and globals (undoable); wait for analysis first for best results.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "servers": Schema.array("Extra servers: _NT_SYMBOL_PATH entries for PE (\"srv*C:\\\\cache*https://msdl.microsoft.com/download/symbols\", a URL or a directory) or debuginfod URLs for ELF.",
                                        items: ["type": "string"], maxItems: 16),
                "use_settings": Schema.boolean("Use the servers enabled in See's settings.", default: true),
                "use_environment": Schema.boolean("Also use _NT_SYMBOL_PATH / DEBUGINFOD_URLS from the environment.", default: false),
                "cache_dir": Schema.string("Cache directory instead of ~/Library/Caches/See/symbols."),
                "apply": Schema.boolean("Apply the symbols (rename functions and globals).", default: true),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true, openWorld: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let request = SymbolFetchQueries.request(s) else { throw SymbolFetchQueries.unsupported(s) }
            var extra: [String] = []
            if let list = args.raw["servers"] {
                guard let a = list.arrayValue else { throw .invalidArgument(field: "servers", message: "expected an array of strings") }
                extra = a.compactMap(\.stringValue)
            }
            let servers = SymbolFetchQueries.servers(for: request, settings: args.bool("use_settings", default: true),
                                                     environment: args.bool("use_environment", default: false), extra: extra)
            let cache = args.optionalString("cache_dir").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath, isDirectory: true) }
                ?? SymbolCache.directory
            let r = try await SymbolFetchQueries.fetch(s, servers: servers, cacheDirectory: cache)
            var o: [String: JSONValue] = [
                "request": .string(request.description), "kind": .string(request.kind.rawValue), "path": .string(r.path),
                "source": .string(r.source), "from_cache": .bool(r.fromCache), "decompressed": .bool(r.decompressed),
                "attempts": .array(r.attempts.map(JSONValue.string)), "servers": .array(servers.map { .string($0.url) }),
            ]
            var summary = r.fromCache ? "found \(request) in the cache" : "downloaded \(request) from \(r.source)"
            if args.bool("apply", default: true) {
                let a = try SymbolFetchQueries.apply(s, path: r.path)
                o["functions_renamed"] = .int(Int64(a.functionsRenamed))
                o["globals_renamed"] = .int(Int64(a.globalsRenamed))
                o["already_named"] = .int(Int64(a.alreadyNamed))
                summary += "; \(a.summary)"
            }
            return ToolOutput(.object(o), summary: summary)
        },
    ]
}
