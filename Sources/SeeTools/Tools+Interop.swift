import SeeCore
import SeeAnalysis
import Foundation

/// import_analysis / export_analysis: interchange with Ghidra, IDA, Binary Ninja and BinDiff
/// (docs/interop.md).
enum InteropTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "import_analysis", title: "Import analysis",
            description: """
            Import names, comments, bookmarks, types, prototypes, data definitions, function starts, stack variables, \
            locals, equates, operand formats, colours and function tags from another tool: Ghidra XML export \
            (ghidra_xml), IDC script (idc), IDA database .idb/.i64 (ida_db: names, comments, functions, prototypes, \
            types) or Binary Ninja database .bndb (bndb: symbols, functions, comments, best effort). The format is \
            detected from the file when omitted. Addresses are rebased when the file records an image base (Ghidra, \
            IDA and Binary Ninja databases do) or source_base is given. The whole import is one undoable edit. \
            dry_run reports what would change.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("File to import."),
                "format": Schema.enumeration("Format (default: detected).", InteropFormat.allCases.filter(\.canImport).map(\.rawValue)),
                "source_base": Schema.string("Image base the file's addresses are relative to (hex); overrides the file's own."),
                "rebase": Schema.boolean("Shift addresses to this binary's image base.", default: true),
                "overwrite": Schema.boolean("Replace existing user names, comments and prototypes.", default: true),
                "include": Schema.array("What to import (default all): \(InteropApplyOptions.categories.joined(separator: ", ")).",
                                        items: Schema.string("Category.")),
                "dry_run": Schema.boolean("Only parse and report counts.", default: false),
            ], required: ["binary_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let url = URL(fileURLWithPath: (try args.string("path") as NSString).expandingTildeInPath)
            var format: InteropFormat?
            if let f = args.optionalString("format") {
                guard let v = InteropFormat(rawValue: f) else { throw .invalidArgument(field: "format", message: "expected one of \(Interop.importFormats)") }
                format = v
            }
            var options = InteropApplyOptions()
            options.rebase = args.bool("rebase", default: true)
            options.overwrite = args.bool("overwrite", default: true)
            if let b = args.optionalString("source_base") {
                guard let v = AddressParser.parse(b) else { throw .invalidArgument(field: "source_base", message: "expected a hex address") }
                options.sourceBase = v
            }
            if let include = args.raw["include"]?.arrayValue?.compactMap(\.stringValue) {
                let set = Set(include)
                if let bad = set.subtracting(InteropApplyOptions.categories).first { throw .invalidArgument(field: "include", message: "unknown category '\(bad)'") }
                options.restrict(to: set)
            }
            let analysis = try Interop.read(url, format: format)
            if args.bool("dry_run", default: false) {
                let out: JSONValue = [
                    "format": .string(analysis.format.rawValue), "dry_run": true,
                    "image_base": analysis.imageBase.map { .string($0.hex) } ?? .null,
                    "functions": .int(Int64(analysis.functions.count)), "names": .int(Int64(analysis.symbols.count)),
                    "comments": .int(Int64(analysis.comments.count)), "bookmarks": .int(Int64(analysis.bookmarks.count)),
                    "types": .int(Int64(analysis.types.count)), "data": .int(Int64(analysis.data.count)),
                    "prototypes": .int(Int64(analysis.functions.filter { $0.prototype != nil }.count)),
                    "stack_variables": .int(Int64(analysis.stackVariables.count)), "locals": .int(Int64(analysis.locals.count)),
                    "equates": .int(Int64(analysis.equates.count)), "formats": .int(Int64(analysis.operandFormats.count)),
                    "colors": .int(Int64(analysis.colors.count)), "tags": .int(Int64(analysis.functionTags.count)),
                    "properties": .int(Int64(analysis.properties.count)),
                    "warnings": .array(analysis.warnings.map { .string($0) }),
                ]
                return ToolOutput(out, summary: "\(analysis.format.title): \(analysis.functions.count) functions, \(analysis.symbols.count) names, \(analysis.comments.count) comments (dry run)", untrusted: true)
            }
            let r = InteropApplier.apply(analysis, to: s.program, options: options)
            let out: JSONValue = [
                "format": .string(r.format.rawValue),
                "rebase_delta": .int(r.delta),
                "functions_created": .int(Int64(r.functionsCreated)),
                "names": .int(Int64(r.names)), "comments": .int(Int64(r.comments)), "bookmarks": .int(Int64(r.bookmarks)),
                "types": .int(Int64(r.types)), "prototypes": .int(Int64(r.prototypes)), "data": .int(Int64(r.data)),
                "stack_variables": .int(Int64(r.stackVariables)), "locals": .int(Int64(r.locals)), "equates": .int(Int64(r.equates)),
                "formats": .int(Int64(r.formats)), "colors": .int(Int64(r.colors)), "tags": .int(Int64(r.tags)),
                "skipped": .int(Int64(r.skipped)),
                "warnings": .array(r.warnings.prefix(200).map { .string($0) }),
                "undo": .string(r.total > 0 ? "one undo step reverts the whole import" : "nothing changed"),
            ]
            return ToolOutput(out, summary: r.summary, untrusted: true)
        },
        ToolSpec(
            name: "export_analysis", title: "Export analysis",
            description: """
            Write this binary's analysis for another tool: binexport (BinExport v2 protobuf for BinDiff: functions, \
            basic blocks, instructions, flow and call graphs), ghidra_xml (Ghidra's XML importer), idc (IDC script) \
            or idapython (IDAPython script). The scripts and XML carry function names, prototypes, names, \
            comments, bookmarks, user types and the library types they use, data definitions, stack variables, \
            equates and function tags; the scripts also carry operand formats, colours and decompiler locals. \
            Format defaults to the path's extension.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("Output file."),
                "format": Schema.enumeration("Format (default: from the extension).", InteropFormat.allCases.filter(\.canExport).map(\.rawValue)),
                "all_names": Schema.boolean("Also export loader/analysis names of data addresses (not just user names).", default: false),
            ], required: ["binary_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let url = URL(fileURLWithPath: (try args.string("path") as NSString).expandingTildeInPath)
            let format: InteropFormat
            if let f = args.optionalString("format") {
                guard let v = InteropFormat(rawValue: f), v.canExport else { throw .invalidArgument(field: "format", message: "expected one of \(Interop.exportFormats)") }
                format = v
            } else {
                guard let v = InteropFormat.exportFormat(forExtension: url.pathExtension) else {
                    throw .invalidArgument(field: "format", message: "cannot tell the format from '.\(url.pathExtension)'; pass one of \(Interop.exportFormats)")
                }
                format = v
            }
            let counts = try Interop.exportAnalysis(s.program, to: url, format: format, allNames: args.bool("all_names", default: false))
            var out: [String: JSONValue] = ["path": .string(url.path), "format": .string(format.rawValue)]
            for (k, v) in counts { out[k] = .int(Int64(v)) }
            let detail = counts.sorted { $0.key < $1.key }.filter { $0.value > 0 }.map { "\($0.value) \($0.key.replacingOccurrences(of: "_", with: " "))" }.joined(separator: ", ")
            return ToolOutput(.object(out), summary: "\(format.title) → \(url.lastPathComponent): \(detail)")
        },
    ]
}

extension InteropFormat {
    /// Export format implied by a file extension.
    public static func exportFormat(forExtension ext: String) -> InteropFormat? {
        switch ext.lowercased() {
        case "binexport": .binExport
        case "xml": .ghidraXML
        case "idc": .idc
        case "py": .idapython
        default: nil
        }
    }
}
