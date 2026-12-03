import SeeCore
import SeeAnalysis
import Foundation

/// Binary templates (docs/binary-templates.md): `list_templates`, `run_template`, `apply_template`.
enum TemplateTools {
    static let common: [String: JSONValue] = [
        "binary_id": Schema.binaryID,
        "template": Schema.string("Template name (list_templates) or path to a .bt file."),
        "source": Schema.string("Template source instead of a name (010 Editor .bt subset)."),
        "scope": Schema.enumeration("file: raw file bytes from offset 0; memory: mapped bytes from address. Default: the template's own.", ["file", "memory"]),
        "address": Schema.string("Memory scope: where offset 0 is (default: the image base). File scope: ignored."),
    ]

    static func prepare(_ args: ToolArguments) throws(SeeError) -> (Session, BinaryTemplateInfo, TemplateBinding.Target, TemplateResult) {
        let s = try args.session()
        let t = try TemplateBinding.template(named: args.optionalString("template"), source: args.optionalString("source"))
        let scope = args.optionalString("scope").flatMap(BinaryTemplateInfo.Scope.init(rawValue:)) ?? t.scope
        let address = try args.optionalAddress("address", in: s)
        let target = try TemplateBinding.target(image: s.image, scope: scope, address: address)
        let result = BinaryTemplate.run(t.source, input: target.input, options: TemplateBinding.options(for: t))
        TemplateRuns.forProgram(s.program).record(.init(template: t.name, scope: target.scope, start: target.start, result: result))
        return (s, t, target, result)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "list_templates", title: "List binary templates",
            description: "Binary templates available to run_template: bundled (png, zip, macho-header, elf-header) and user .bt files in ~/Library/Application Support/See/Templates.",
            inputSchema: Schema.object([:]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { _ throws(SeeError) in
            let list: [JSONValue] = BundledTemplates.all().map {
                ["name": .string($0.name), "title": .string($0.title), "scope": .string($0.scope.rawValue),
                 "bundled": .bool(BundledTemplates.bundled.contains($0))]
            }
            return ToolOutput(["templates": .array(list), "user_directory": .string(BundledTemplates.userDirectory.path)],
                              summary: "\(list.count) templates")
        },
        ToolSpec(
            name: "run_template", title: "Run binary template",
            description: """
            Parse bytes with a binary template (a practical subset of 010 Editor's .bt language) and return the field \
            tree: name, type, offset, size, mapped address and display value per field. Read-only. On an error the \
            fields parsed so far are returned with `error`. Output is cut at `limit` fields / `depth` levels.
            """,
            inputSchema: Schema.object(common.merging([
                "limit": Schema.integer("Most fields to return.", min: 1, max: 100_000, default: 5000),
                "depth": Schema.integer("Deepest level to return.", min: 1, max: 64, default: 32),
                "saved": Schema.boolean("Return the result saved in the project from the last run of `template` instead of running it.", default: false),
            ]) { a, _ in a }, required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let t: BinaryTemplateInfo, target: TemplateBinding.Target, result: TemplateResult
            if args.bool("saved", default: false) {
                let s = try args.session()
                guard let name = args.optionalString("template"), let run = TemplateRuns.forProgram(s.program).run(named: name) else {
                    throw .notFound("no saved run of \(args.optionalString("template") ?? "that template") in this project")
                }
                t = try TemplateBinding.template(named: name, source: nil)
                target = try TemplateBinding.target(image: s.image, scope: run.scope, address: run.start)
                result = run.result
            } else {
                (_, t, target, result) = try prepare(args)
            }
            let (tree, truncated) = TemplateBinding.json(result, target: target, limit: try args.int("limit", default: 5000, min: 1, max: 100_000),
                                                         depth: try args.int("depth", default: 32, min: 1, max: 64))
            var o: [String: JSONValue] = ["template": .string(t.name), "scope": .string(target.scope.rawValue), "fields": tree,
                                          "field_count": .int(Int64(result.allFields.count)), "end_offset": .string("0x" + String(result.end, radix: 16)),
                                          "messages": .array(result.messages.map { .string($0) }), "truncated": .bool(truncated)]
            if let start = target.start { o["start"] = .string(start.hex) }
            if let e = result.error { o["error"] = .string(e) }
            return ToolOutput(.object(o), summary: "\(t.name): \(result.allFields.count) fields" + (result.error.map { " (error: \($0))" } ?? ""))
        },
        ToolSpec(
            name: "apply_template", title: "Apply binary template",
            description: """
            Run a template, then define each leaf field as data at its mapped address (integers as byte/word/dword/qword, \
            floats, strings, arrays of primitives) and, with name_prefix, name each top-level field <prefix>_<field> \
            where no user name exists. File bytes that are not mapped are skipped. One undoable edit.
            """,
            inputSchema: Schema.object(common.merging([
                "name_prefix": Schema.string("Prefix for names of top-level fields (omit to define data only)."),
            ]) { a, _ in a }, required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let (s, t, target, result) = try prepare(args)
            if result.fields.isEmpty, let e = result.error { throw .malformed(e) }
            let report = TemplateBinding.apply(result, target: target, program: s.program, namePrefix: args.optionalString("name_prefix"))
            var o: [String: JSONValue] = ["template": .string(t.name), "defined": .int(Int64(report.defined)), "named": .int(Int64(report.named)),
                                          "skipped": .array(report.skipped.prefix(200).map { .string($0) }),
                                          "skipped_count": .int(Int64(report.skipped.count))]
            if let e = result.error { o["template_error"] = .string(e) }
            return ToolOutput(.object(o), summary: "\(report.defined) data items defined, \(report.named) named, \(report.skipped.count) skipped")
        },
    ]
}
