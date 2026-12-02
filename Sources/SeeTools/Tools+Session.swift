import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

struct FunctionDTO: Encodable {
    var address: String
    var name: String
    var kind: String
    var size: UInt64
    var instructions: Int
    var blocks: Int
    var noReturn: Bool
    var callers: Int?

    init(_ f: FunctionInfo, _ p: Program, callers: Bool = false) {
        address = f.address.hex
        name = p.name(at: f.address) ?? f.address.hex
        kind = f.kind.rawValue
        size = f.byteSize
        instructions = f.instructionCount
        blocks = f.blocks.count
        noReturn = f.isNoReturn
        self.callers = callers ? p.callers(of: f.address).count : nil
    }
}

struct StatusDTO: Encodable {
    var phase: String
    var fraction: Double
    var message: String
    var functions: Int
    var elapsedSeconds: Double
    var complete: Bool
    init(_ s: AnalysisStatus) {
        phase = s.phase.rawValue
        fraction = (s.fraction * 1000).rounded() / 1000
        message = s.message
        functions = s.functionCount
        elapsedSeconds = (s.elapsed * 1000).rounded() / 1000
        complete = s.isComplete
    }
}

struct BinaryDTO: Encodable {
    var binaryId: String
    var path: String
    var cacheImage: String?
    var member: String?
    var format: String
    var architecture: String
    /// SLEIGH language + compiler spec the engines use.
    var language: String
    var fileType: String
    var uuid: String?
    var platform: String?
    var minOs: String?
    var imageBase: String
    var entryPoints: [String: String]
    var segments: Int
    var sections: Int
    var symbols: Int
    var imports: Int
    var libraries: [String]
    var objcClasses: Int
    var analysis: StatusDTO

    init(_ s: Session) {
        let i = s.image
        binaryId = s.id
        path = s.path
        cacheImage = s.cacheImage
        member = s.member
        format = i.format.rawValue
        architecture = i.architecture.rawValue
        language = i.languageID
        fileType = i.fileType
        uuid = i.uuid
        platform = i.platform
        minOs = i.minOS
        imageBase = i.imageBase.hex
        entryPoints = Dictionary(i.entryPoints.map { ($0.name, $0.address.hex) }, uniquingKeysWith: { a, _ in a })
        segments = i.segments.count
        sections = i.sections.count
        symbols = i.symbols.count
        imports = Set(i.imports.map(\.name)).count
        libraries = i.libraries
        objcClasses = i.objc.classes.count
        analysis = StatusDTO(s.program.status)
    }
}

enum SessionTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "open_binary", title: "Open binary",
            description: "Load a Mach-O (thin or universal, MH_OBJECT included), ELF, PE, COFF object (.obj, bigobj), Intel HEX / S-record firmware (pass arch) or raw binary and start background auto-analysis. Returns a binary_id handle used by every other tool. Re-opening the same path returns the existing handle. Previously saved names/comments are restored automatically. Containers open one member at a time: pass member for an ar archive (.a/.lib, also universal static libraries; arch picks the slice), a kernel collection (MH_FILESET) or an IMG4/IM4P kernelcache (entry bundle id such as \"com.apple.kernel\"); list_members lists them. WebAssembly modules use wasm_info/wasm_disassemble instead. A .seeproj path opens that project file: its binary, annotations and undo/redo history. To open a dylib from the dyld shared cache pass cache_image (install name or unique suffix such as \"libsystem_c.dylib\"); path is then the cache file and defaults to the system cache.",
            inputSchema: Schema.object([
                "path": Schema.string("Absolute or ~-relative path to the binary (or to a dyld shared cache when cache_image is set)."),
                "member": Schema.string("Member of a container: archive member name (or #N, or a unique suffix) or kernel collection entry bundle id (\"com.apple.kernel\", or a unique suffix such as \"IOSurface\"). See list_members."),
                "cache_image": Schema.string("Image inside a dyld shared cache: full install name or a unique path suffix (\"libsystem_c.dylib\", \"AppKit\"). See list_cache_images."),
                "arch": Schema.string("Slice to load from a universal binary (arm64, arm64e, x86_64, x86, arm), or the architecture of a raw binary: any short name from list_languages (mips, ppc64le, riscv64, avr8, …)."),
                "language": Schema.string("SLEIGH language for a raw binary, or to override the one the loader picks: an id from list_languages (\"MIPS:LE:32:default\", optionally with \":compiler\") or a short name. Takes precedence over arch."),
                "compiler": Schema.string("Compiler spec id for `language` (e.g. \"gcc\", \"windows\", \"eabi\"); default: the language's default."),
                "base": Schema.string("Load address (hex) for raw binaries; also relocates ELF PIE/shared objects (default 0x100000 when linked at 0) and rebases PE images by re-applying their base relocations (default: the preferred ImageBase)."),
                "wait_seconds": Schema.integer("Wait up to this long for analysis to finish before returning.", min: 0, max: 600, default: 0),
                "analyze": Schema.boolean("Start auto-analysis (false: load only; run reanalyze later).", default: true),
                "analyzers": Schema.array("Run exactly these analyzers for this open (see list_analyzers). Not saved in the project.", items: ["type": "string"]),
                "enable_analyzers": Schema.array("Also run these analyzers for this open.", items: ["type": "string"]),
                "disable_analyzers": Schema.array("Skip these analyzers for this open.", items: ["type": "string"]),
                "analysis_options": AnalysisTools.optionsSchema,
            ], required: []),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            if let ci = args.optionalString("cache_image") {
                let s = try args.workspace.openCacheImage(cachePath: args.optionalString("path"), image: ci)
                let wait = try args.int("wait_seconds", default: 0, min: 0, max: 600)
                if wait > 0 { _ = await args.workspace.waitForAnalysis(s, timeout: TimeInterval(wait)) }
                let dto = BinaryDTO(s)
                return ToolOutput(.from(dto), summary: "\(s.id): \(ci) from shared cache — analysis \(dto.analysis.phase)")
            }
            guard args.optionalString("path") != nil else { throw .invalidArgument(field: "path", message: "required (or pass cache_image to open a dyld shared cache image)") }
            var opts = LoadOptions()
            if let a = args.optionalString("arch") {
                guard let arch = CPUArchitecture(rawValue: a) else { throw .invalidArgument(field: "arch", message: "unknown architecture") }
                opts.architecture = arch
            }
            if let l = args.optionalString("language") {
                opts.architecture = try LanguageSelection.architecture(language: l, compiler: args.optionalString("compiler"))
            } else if let c = args.optionalString("compiler") {
                guard let a = opts.architecture else { throw .invalidArgument(field: "compiler", message: "pass language (or arch) with compiler") }
                opts.architecture = try LanguageSelection.architecture(language: a.languageID, compiler: c)
            }
            if let b = args.optionalString("base") {
                guard let base = AddressParser.parse(b) else { throw .invalidArgument(field: "base", message: "expected hex address") }
                opts.rawBase = base
            }
            opts.member = args.optionalString("member")
            let path = try args.string("path")
            let analyze = args.bool("analyze", default: true)
            let override: AnalysisOptions? = AnalysisTools.hasOptions(args, keys: .open)
                ? try AnalysisTools.options(from: args, base: AnalysisOptions(), keys: .open) : nil
            let s = path.lowercased().hasSuffix(".seeproj")
                ? try args.workspace.openProject(at: path, analyze: analyze, analysisOptions: override)
                : try args.workspace.open(path: path, options: opts, analyze: analyze, analysisOptions: override)
            if !analyze { s.program.markNotAnalyzed() }
            let wait = try args.int("wait_seconds", default: 0, min: 0, max: 600)
            if wait > 0 { _ = await args.workspace.waitForAnalysis(s, timeout: TimeInterval(wait)) }
            let dto = BinaryDTO(s)
            return ToolOutput(.from(dto), summary: "\(s.id): \(s.member.map { "\($0): " } ?? "")\(dto.architecture) \(dto.fileType) — analysis \(dto.analysis.phase)")
        },
        ToolSpec(
            name: "list_binaries", title: "List open binaries",
            description: "List all open binaries with their handles and analysis status.",
            inputSchema: Schema.object([:]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let list = args.workspace.sessions().map(BinaryDTO.init)
            return ToolOutput(["binaries": .from(list)], summary: "\(list.count) open")
        },
        ToolSpec(
            name: "close_binary", title: "Close binary",
            description: "Close a binary and release its memory. Annotations are already persisted.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let id = try args.string("binary_id")
            try args.workspace.close(id)
            return ToolOutput(["closed": .string(id)], summary: "closed \(id)")
        },
        ToolSpec(
            name: "analysis_status", title: "Analysis status",
            description: "Report auto-analysis progress for a binary. Results from other tools may be incomplete until phase is 'complete'.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let st = StatusDTO(s.program.status)
            return ToolOutput(.from(st), summary: "\(st.phase) \(Int(st.fraction * 100))% — \(st.message)")
        },
        ToolSpec(
            name: "wait_for_analysis", title: "Wait for analysis",
            description: "Block until auto-analysis completes or the timeout elapses; returns the status.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "timeout_seconds": Schema.integer("Maximum wait.", min: 1, max: 600, default: 120)], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let st = await args.workspace.waitForAnalysis(s, timeout: TimeInterval(try args.int("timeout_seconds", default: 120, min: 1, max: 600)))
            if !st.isComplete { throw .timeout("analysis still \(st.phase.rawValue) (\(Int(st.fraction * 100))%) after timeout") }
            return ToolOutput(.from(StatusDTO(st)), summary: st.message)
        },
        ToolSpec(
            name: "save_project", title: "Save project",
            description: "Write the binary's annotations (names, comments, bookmarks, types, patches) and undo/redo history to a .seeproj project file. Open it later with open_binary. Annotations are also auto-saved continuously.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "path": Schema.string("Destination .seeproj/.sqlite path.")], required: ["binary_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let dest = URL(fileURLWithPath: (try args.string("path") as NSString).expandingTildeInPath)
            try args.workspace.saveProject(s.id, to: dest)
            return ToolOutput(["saved": .string(dest.path)], summary: "saved \(dest.path)")
        },
    ]
}
