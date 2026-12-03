import SeeCore
import SeeAnalysis
import Foundation

/// Function tags (docs/function-tags.md): `tag_function`, `list_function_tags`,
/// `list_functions_by_tag`, `rename_function_tag`. Edits are undoable and persisted.
enum FunctionTagTools {
    static func tagList(_ args: ToolArguments, _ key: String = "tags") -> [String] {
        args.raw[key]?.arrayValue?.compactMap(\.stringValue) ?? []
    }

    /// Resolve `functions` (array) or `address` (one) to function starts.
    static func targets(_ args: ToolArguments, _ s: Session) throws(SeeError) -> [Address] {
        var texts: [String] = args.raw["functions"]?.arrayValue?.compactMap(\.stringValue) ?? []
        if let a = args.optionalString("address") { texts.insert(a, at: 0) }
        guard !texts.isEmpty else { throw .invalidArgument(field: "address", message: "pass address or functions") }
        var out: [Address] = []
        for t in texts {
            guard let a = s.program.resolve(t) else { throw .invalidArgument(field: "functions", message: "'\(t)' is not an address or known symbol") }
            guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
            out.append(f.address)
        }
        return out
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "tag_function", title: "Tag function",
            description: """
            Set, add or remove user tags on one or more functions (e.g. crypto, network, todo). mode: set (replace \
            the tags; an empty list clears them), add (default) or remove. Tags are lower-cased and spaces become \
            dashes. One undoable edit for all functions; persisted with the project.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Function (address or name), or an address inside it."),
                "functions": Schema.array("More functions to tag in the same edit.", items: Schema.string("Function."), maxItems: 10_000),
                "tags": Schema.array("Tags.", items: Schema.string("Tag.")),
                "mode": Schema.enumeration("How to apply tags (default add).", ["add", "remove", "set"]),
            ], required: ["binary_id", "tags"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let fns = try targets(args, s)
            let tags = tagList(args)
            let store = FunctionTags.forProgram(s.program)
            switch args.optionalString("mode") ?? "add" {
            case "add":
                guard !FunctionTags.normalize(tags).isEmpty else { throw .invalidArgument(field: "tags", message: "at least one tag") }
                store.add(tags, to: fns)
            case "remove": store.remove(tags, from: fns)
            case "set": store.perform(fns.map { FunctionTagOp(function: $0, tags: FunctionTags.normalize(tags)) })
            case let m: throw .invalidArgument(field: "mode", message: "unknown mode '\(m)' (add, remove, set)")
            }
            let rows: [JSONValue] = fns.map { f in
                ["address": .string(f.hex), "name": .string(s.program.label(for: f)), "tags": .array(store.tags(of: f).map { .string($0) })]
            }
            return ToolOutput(["functions": .array(rows)], summary: "tags updated on \(fns.count) function\(fns.count == 1 ? "" : "s")")
        },
        ToolSpec(
            name: "list_function_tags", title: "List function tags",
            description: "Every function tag in use with how many functions carry it. With address, the tags of that function only.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.string("Optional function (address or name).")],
                                       required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let store = FunctionTags.forProgram(s.program)
            if args.optionalString("address") != nil {
                let f = try targets(args, s)[0]
                let tags = store.tags(of: f)
                return ToolOutput(["address": .string(f.hex), "tags": .array(tags.map { .string($0) })],
                                  summary: tags.isEmpty ? "no tags" : tags.joined(separator: ", "))
            }
            let tags: [JSONValue] = store.tagCounts().map { ["tag": .string($0.tag), "count": .int(Int64($0.count))] }
            return ToolOutput(["tags": .array(tags)], summary: "\(tags.count) tags")
        },
        ToolSpec(
            name: "list_functions_by_tag", title: "List functions by tag",
            description: "Functions carrying every tag in `tags` and, if `any` is given, at least one of `any`. With neither, every tagged function. Entries may use `*`/`?` wildcards (`crypto*`). Paginated.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "tags": Schema.array("Required tags (all).", items: Schema.string("Tag.")),
                "any": Schema.array("At least one of these tags.", items: Schema.string("Tag.")),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (offset, limit) = try args.page()
            let store = FunctionTags.forProgram(s.program)
            // Tags outlive an undefined function (they return if it is defined again); skip those.
            let fns = store.functions(withAll: tagList(args), any: tagList(args, "any")).filter { s.program.function(at: $0) != nil }
            struct Row: Encodable { var address: String; var name: String; var tags: [String] }
            let rows = fns.map { Row(address: $0.hex, name: s.program.label(for: $0), tags: store.tags(of: $0)) }
            let (v, next) = paginate(rows, offset: offset, limit: limit, key: "functions")
            return ToolOutput(v, summary: "\(fns.count) tagged functions", nextCursor: next)
        },
        ToolSpec(
            name: "rename_function_tag", title: "Rename function tag",
            description: "Rename a tag on every function that carries it (merges into `new` if it exists). One undoable edit.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "old": Schema.string("Existing tag."), "new": Schema.string("New tag.")],
                                       required: ["binary_id", "old", "new"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let n = FunctionTags.forProgram(s.program).rename(try args.string("old"), to: try args.string("new"))
            return ToolOutput(["changed": .int(Int64(n))], summary: "\(n) functions retagged")
        },
    ]
}
