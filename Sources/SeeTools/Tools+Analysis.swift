import SeeCore
import SeeLoaders
import SeeAnalysis
import Foundation

/// Analyzer registry, per-project analysis options and re-runs (Ghidra's Auto Analysis dialog,
/// Re-analyze and One Shot). See docs/analysis.md.
enum AnalysisTools {
    static func optionValue(_ v: JSONValue) -> AnalyzerOptionValue? {
        switch v {
        case .bool(let b): .bool(b)
        case .int(let i): .int(Int(i))
        case .double(let d): .double(d)
        case .string(let s): .string(s)
        default: nil
        }
    }

    static func json(_ v: AnalyzerOptionValue) -> JSONValue {
        switch v {
        case .bool(let b): .bool(b)
        case .int(let i): .int(Int64(i))
        case .double(let d): .double(d)
        case .string(let s): .string(s)
        }
    }

    static func ids(_ args: ToolArguments, _ key: String) throws(SeeError) -> [String]? {
        guard let raw = args.raw[key] else { return nil }
        guard let list = raw.arrayValue?.compactMap(\.stringValue) else { throw .invalidArgument(field: key, message: "expected an array of analyzer ids") }
        let unknown = AnalyzerRegistry.unknown(list)
        if !unknown.isEmpty {
            throw .invalidArgument(field: key, message: "unknown analyzer \(unknown.joined(separator: ", ")); known: \(AnalyzerRegistry.all.map(\.id).joined(separator: ", "))")
        }
        return list
    }

    struct OptionKeys {
        var only = "analyzers", enable = "enable", disable = "disable", options = "options"
        /// `open_binary`'s names for the same arguments.
        static let open = OptionKeys(only: "analyzers", enable: "enable_analyzers", disable: "disable_analyzers", options: "analysis_options")
    }

    /// Applies the only/enable/disable/options arguments onto `base`.
    static func options(from args: ToolArguments, base: AnalysisOptions, keys: OptionKeys = OptionKeys()) throws(SeeError) -> AnalysisOptions {
        var o = base
        if let only = try ids(args, keys.only) { o = .only(only, base: o) }
        for id in try ids(args, keys.enable) ?? [] { o.enabled[id] = true }
        for id in try ids(args, keys.disable) ?? [] { o.enabled[id] = false }
        if let raw = args.raw[keys.options] {
            guard let byAnalyzer = raw.objectValue else { throw .invalidArgument(field: keys.options, message: "expected {analyzer: {option: value}}") }
            for (id, kv) in byAnalyzer {
                guard let kv = kv.objectValue else { throw .invalidArgument(field: id, message: "expected {option: value}") }
                for (key, v) in kv {
                    guard let value = optionValue(v) else { throw .invalidArgument(field: "\(id).\(key)", message: "expected a scalar value") }
                    try o.setValue(id, key, value)
                }
            }
        }
        return o
    }

    /// Whether any analysis-option argument is present.
    static func hasOptions(_ args: ToolArguments, keys: OptionKeys) -> Bool {
        [keys.only, keys.enable, keys.disable, keys.options].contains { args.raw[$0] != nil }
    }

    static func describe(_ d: AnalyzerDescriptor, options: AnalysisOptions?, image: LoadedImage?) -> JSONValue {
        var obj: [String: JSONValue] = [
            "id": .string(d.id), "name": .string(d.name), "description": .string(d.summary),
            "stage": .string(d.stage.key), "priority": .int(Int64(d.priority)),
            "default_enabled": .bool(d.defaultEnabled), "supports_scope": .bool(d.supportsScope),
            "after": .array(d.after.map { .string($0) }),
            "formats": d.formats.map { .array($0.map(\.rawValue).sorted().map { .string($0) }) } ?? .null,
            "architectures": d.architectures.map { .array($0.map(\.rawValue).sorted().map { .string($0) }) } ?? .null,
        ]
        if let options { obj["enabled"] = .bool(options.isEnabled(d)) }
        if let image { obj["applicable"] = .bool(d.applies(to: image)) }
        obj["options"] = .array(d.options.map { opt in
            var o: [String: JSONValue] = ["key": .string(opt.key), "name": .string(opt.name), "description": .string(opt.summary),
                                          "type": .string(opt.kind.rawValue), "default": json(opt.defaultValue)]
            if let r = opt.range { o["minimum"] = .double(r.lowerBound); o["maximum"] = .double(r.upperBound) }
            if !opt.choices.isEmpty { o["choices"] = .array(opt.choices.map { .string($0) }) }
            if let options, let v = options.value(d.id, opt.key) { o["value"] = json(v) }
            return .object(o)
        })
        return .object(obj)
    }

    static let optionsSchema: JSONValue = ["type": "object", "description": "Option values by analyzer id, e.g. {\"strings\": {\"min-data-length\": 8}}. See list_analyzers for keys, types and ranges.",
                                           "additionalProperties": ["type": "object"]]
    static let idList = Schema.array("Analyzer ids (see list_analyzers).", items: ["type": "string"])

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_analyzers", title: "List analyzers",
            description: "List the auto-analysis analyzers in run order: id, stage, description, default state and typed options. With binary_id, also whether each applies to that binary, whether it is enabled in the binary's analysis options, and current option values.",
            inputSchema: Schema.object(["binary_id": Schema.string("Optional: report enabled state and values for this binary.")]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = args.optionalString("binary_id") != nil ? try args.session() : nil
            let opts = s?.analysisOptions
            let list = AnalyzerRegistry.all.map { describe($0, options: opts, image: s?.image) }
            var out: [String: JSONValue] = ["analyzers": .array(list), "stages": .array(AnalysisStage.allCases.map { .string($0.key) })]
            if let s { out["project_options"] = .bool(s.hasProjectAnalysisOptions) }
            return ToolOutput(.object(out), summary: "\(list.count) analyzers")
        },
        ToolSpec(
            name: "set_analysis_options", title: "Set analysis options",
            description: "Change which analyzers run for a binary and their option values. Saved in the binary's project and used by later analysis and reanalyze calls. Does not re-run anything: call reanalyze afterwards. reset restores the defaults first.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "enable": idList, "disable": idList,
                "analyzers": Schema.array("Enable exactly these analyzers and disable the rest.", items: ["type": "string"]),
                "options": optionsSchema,
                "reset": Schema.boolean("Start from the defaults instead of the current options.", default: false),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let base = args.bool("reset", default: false) ? AnalysisOptions.defaults : s.analysisOptions
            let o = try options(from: args, base: base)
            s.setAnalysisOptions(o)
            let enabled = AnalyzerRegistry.all.filter { o.isEnabled($0) }.map(\.id)
            return ToolOutput(["enabled": .array(enabled.map { .string($0) }),
                               "options": .from(o), "persisted": .bool(s.store != nil)],
                              summary: "\(enabled.count) analyzers enabled")
        },
        ToolSpec(
            name: "reanalyze", title: "Re-analyze",
            description: "Re-run analysis. scope \"program\" (default) re-runs the whole pipeline with the binary's options; \"function\" or \"range\" re-run the scoped analyzers (disassembly, constant references, non-returning, strings) on that function or address range. analyzers runs only those analyzers once (One Shot), enabled or not. User names, comments, types, bookmarks and user-defined or undefined functions are kept. The result is one undo step (undo reverts it) unless nothing changed.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "scope": Schema.enumeration("What to re-analyze.", ["program", "function", "range"]),
                "address": Schema.string("Function (scope function) or range start (scope range): hex or symbol."),
                "end": Schema.string("Range end, exclusive (scope range)."),
                "length": Schema.integer("Range length in bytes (scope range; alternative to end).", min: 1),
                "analyzers": Schema.array("One Shot: run exactly these analyzer ids.", items: ["type": "string"]),
                "options": optionsSchema,
                "wait_seconds": Schema.integer("Wait up to this long for the run to finish.", min: 0, max: 600, default: 120),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let scope: AnalysisScope
            switch args.optionalString("scope") ?? "program" {
            case "program": scope = .program
            case "function":
                let a = try args.address(in: s)
                guard let f = s.program.function(containing: a) ?? s.program.function(at: a) else {
                    throw .invalidArgument(field: "address", message: "\(a.hex) is not inside a function; use scope range or define_function")
                }
                scope = .ranges([f.lowAddress..<max(f.highAddress, f.lowAddress + 1)])
            case "range":
                let a = try args.address(in: s)
                let end: Address
                if let e = try args.optionalAddress("end", in: s) { end = e }
                else { end = a + UInt64(try args.int("length", default: 1, min: 1)) }
                guard end > a else { throw .invalidArgument(field: "end", message: "must be greater than address") }
                scope = .ranges([a..<end])
            default:
                throw .invalidArgument(field: "scope", message: "program, function or range")
            }
            let only = try ids(args, "analyzers")
            var keys = OptionKeys()
            keys.only = "_"; keys.enable = "_"; keys.disable = "_"
            let opts = args.raw["options"] == nil ? nil : try options(from: args, base: s.analysisOptions, keys: keys)
            let task = s.reanalyze(scope: scope, analyzers: only, options: opts)
            let wait = try args.int("wait_seconds", default: 120, min: 0, max: 600)
            if wait == 0 {
                return ToolOutput(["started": true, "status": .from(StatusDTO(s.program.status))], summary: "re-analysis started")
            }
            let report: AnalysisRunReport? = await withTaskGroup(of: AnalysisRunReport?.self) { g in
                g.addTask { await task.value }
                g.addTask { try? await Task.sleep(for: .seconds(wait)); return nil }
                let first = await g.next() ?? nil
                g.cancelAll()
                return first
            }
            guard let report else { throw .timeout("re-analysis still running after \(wait)s; check analysis_status") }
            let c = report.changes
            return ToolOutput(.from(report),
                              summary: (report.cancelled ? "cancelled: " : "") + "ran \(report.analyzers.joined(separator: ", ")) on \(report.scope): +\(c.functionsAdded) −\(c.functionsRemoved) ~\(c.functionsChanged) functions, \(c.names) names, \(c.referenceSites) reference sites, \(c.strings) strings" + (report.undoable ? " (undoable)" : ""))
        },
    ]
}
