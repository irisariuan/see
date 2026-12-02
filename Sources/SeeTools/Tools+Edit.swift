import SeeCore
import SeeAnalysis
import Foundation

enum EditTools {
    static func validateName(_ n: String) throws(SeeError) {
        guard !n.isEmpty, n.count <= 256 else { throw .invalidArgument(field: "name", message: "1–256 characters") }
        guard !n.contains(where: { $0.isNewline }) else { throw .invalidArgument(field: "name", message: "no newlines") }
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "rename", title: "Rename",
            description: "Set a user name for a function or data address (empty name restores the automatic name). Undoable; persisted automatically; decompiler output that depended on the old name is invalidated.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address, "name": Schema.string("New name.")],
                                       required: ["binary_id", "address", "name"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let n = args.optionalString("name") ?? ""
            if !n.isEmpty { try validateName(n) }
            if !n.isEmpty, let existing = s.program.resolve(n), existing != a, AddressParser.parse(n) == nil {
                throw .invalidArgument(field: "name", message: "'\(n)' already names \(existing.hex)")
            }
            let old = s.program.name(at: a)
            s.program.apply(.rename(a, n.isEmpty ? nil : n))
            return ToolOutput(["address": .string(a.hex), "old_name": old.map { .string($0) } ?? .null, "name": .string(s.program.name(at: a) ?? a.hex)],
                              summary: "\(a.hex): \(old ?? "-") → \(s.program.name(at: a) ?? "-")")
        },
        ToolSpec(
            name: "rename_many", title: "Rename many",
            description: "Apply up to 500 renames in one call. Each item reports success independently.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "items": Schema.array("Renames.", items: Schema.object(["address": Schema.address, "name": Schema.string("New name.")], required: ["address", "name"]), maxItems: 500)],
                                       required: ["binary_id", "items"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            var results: [JSONValue] = []
            for item in try args.array("items").prefix(500) {
                guard let t = item["address"]?.stringValue, let n = item["name"]?.stringValue else {
                    results.append(["status": "error", "error": "address and name required"]); continue
                }
                guard let a = s.program.resolve(t) else { results.append(["address": .string(t), "status": "error", "error": "unresolved"]); continue }
                do throws(SeeError) { try validateName(n) } catch { results.append(["address": .string(t), "status": "error", "error": .string(error.message)]); continue }
                s.program.apply(.rename(a, n))
                results.append(["address": .string(a.hex), "status": "ok", "name": .string(n)])
            }
            let ok = results.filter { $0["status"] == "ok" }.count
            return ToolOutput(["results": .array(results)], summary: "\(ok)/\(results.count) renamed")
        },
        ToolSpec(
            name: "set_comment", title: "Set comment",
            description: """
            Attach a comment to an address. Empty text removes it. kind: regular (default; end of line in the \
            listing, `//` line in pseudocode), inline (end of the pseudocode statement), repeatable (also shown at \
            every instruction referencing the address), pre (lines above the instruction, also in pseudocode), post \
            (lines below it) or plate (a framed block above the line; at a function entry, above the header).
            """,
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address, "text": Schema.string("Comment text."),
                                        "kind": Schema.enumeration("Comment kind (default regular).", CommentKind.allCases.map(\.rawValue))],
                                       required: ["binary_id", "address", "text"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let t = args.optionalString("text")
            let kindName = args.optionalString("kind") ?? "regular"
            guard let kind = CommentKind(rawValue: kindName) else {
                throw .invalidArgument(field: "kind", message: "unknown kind '\(kindName)' (use \(CommentKind.allCases.map(\.rawValue).joined(separator: ", ")))")
            }
            ListingAnnotationEditor.setComment(s.program, at: a, kind: kind, text: t)
            return ToolOutput(["address": .string(a.hex), "kind": .string(kind.rawValue), "comment": t.map { .string($0) } ?? .null],
                              summary: t == nil ? "removed \(kind.rawValue) comment at \(a.hex)" : "\(kind.rawValue) comment set at \(a.hex)")
        },
        ToolSpec(
            name: "rename_variable", title: "Rename decompiler variable",
            description: "Rename a local variable or parameter in one function's pseudocode. `variable` is the name as the decompiler first printed it (e.g. uVar3, param_1) or its current user name; omit `new_name` to restore the generated name.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.string("Function start (address or name)."),
                                        "variable": Schema.string("Variable to rename."), "new_name": Schema.string("New name.")],
                                       required: ["binary_id", "address", "variable"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
            var original = try args.string("variable")
            // Accept the current user name too.
            if let (orig, _) = s.program.localNames(function: f.address).first(where: { $0.value == original }) { original = orig }
            let name = args.optionalString("new_name")?.replacingOccurrences(of: " ", with: "_")
            s.program.apply(.renameLocal(function: f.address, original: original, name: name))
            return ToolOutput(["function": .string(f.address.hex), "variable": .string(original), "new_name": name.map { .string($0) } ?? .null],
                              summary: name.map { "\(original) → \($0)" } ?? "restored \(original)")
        },
        ToolSpec(
            name: "bookmark", title: "Bookmark",
            description: "Add, update or remove (remove=true) a bookmark with an optional note and tags. Tags are lower-cased; spaces become dashes. Omitted note/tags keep their current values when updating.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address, "note": Schema.string("Note."),
                                        "tags": Schema.array("Tags, e.g. [\"crypto\", \"todo\"]. Replaces the existing tags.", items: Schema.string("Tag.")),
                                        "remove": Schema.boolean("Remove the bookmark.", default: false)], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            if args.bool("remove", default: false) {
                s.program.apply(.bookmark(a, nil))
                return ToolOutput(["address": .string(a.hex), "removed": true], summary: "bookmark removed")
            }
            let current = s.program.bookmark(at: a)
            let tags = args.raw["tags"]?.arrayValue.map { $0.compactMap(\.stringValue) } ?? current?.tags ?? []
            let entry = BookmarkEntry(note: args.raw["note"]?.stringValue ?? current?.note ?? "", tags: tags)
            s.program.apply(.bookmark(a, entry))
            return ToolOutput(["address": .string(a.hex), "removed": false, "note": .string(entry.note), "tags": .array(entry.tags.map { .string($0) })],
                              summary: "bookmarked \(a.hex)" + (entry.tags.isEmpty ? "" : " [\(entry.tags.joined(separator: ", "))]"))
        },
        ToolSpec(
            name: "list_bookmarks", title: "List bookmarks",
            description: "Bookmarks with notes and tags, optionally filtered to those carrying all of the given tags.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID,
                                        "tags": Schema.array("Only bookmarks that have every one of these tags.", items: Schema.string("Tag."))], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let want = BookmarkEntry.normalize(args.raw["tags"]?.arrayValue?.compactMap(\.stringValue) ?? [])
            let list: [JSONValue] = s.program.bookmarks().filter { b in want.allSatisfy(b.tags.contains) }.map {
                ["address": .string($0.address.hex), "label": .string(s.program.label(for: $0.address)), "note": .string($0.note),
                 "tags": .array($0.tags.map { .string($0) })]
            }
            return ToolOutput(["bookmarks": .array(list)], summary: "\(list.count) bookmarks")
        },
        ToolSpec(
            name: "list_bookmark_tags", title: "List bookmark tags",
            description: "Every bookmark tag in use with how many bookmarks carry it.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let tags: [JSONValue] = s.program.bookmarkTags().map { ["tag": .string($0.tag), "count": .int(Int64($0.count))] }
            return ToolOutput(["tags": .array(tags)], summary: "\(tags.count) tags")
        },
        ToolSpec(
            name: "define_function", title: "Define function",
            description: "Create a function at an address and analyse it (e.g. code reached only through function pointers).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard s.image.isExecutable(a) else { throw .invalidArgument(field: "address", message: "\(a.hex) is not in executable memory") }
            s.program.apply(.defineFunction(a))
            let f = s.program.function(at: a)
            return ToolOutput(["address": .string(a.hex), "instructions": .int(Int64(f?.instructionCount ?? 0))], summary: "function defined at \(a.hex)")
        },
        ToolSpec(
            name: "undefine_function", title: "Undefine function",
            description: "Remove a function definition (undoable).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard s.program.function(at: a) != nil else { throw .notFound("no function starts at \(a.hex)") }
            s.program.apply(.undefineFunction(a))
            return ToolOutput(["address": .string(a.hex)], summary: "function removed at \(a.hex)")
        },
        ToolSpec(
            name: "undo", title: "Undo",
            description: "Undo the most recent edit (rename, comment, bookmark, define/undefine) on a binary. Shared with the GUI undo stack when attached.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let e = s.program.undo() else { throw .notFound("nothing to undo") }
            return ToolOutput(["undone": .string("\(e)")], summary: "undid edit at \(e.address.hex)")
        },
        ToolSpec(
            name: "redo", title: "Redo",
            description: "Redo the most recently undone edit.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let e = s.program.redo() else { throw .notFound("nothing to redo") }
            return ToolOutput(["redone": .string("\(e)")], summary: "redid edit at \(e.address.hex)")
        },
    ]
}
