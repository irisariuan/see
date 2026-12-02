import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import Foundation

/// Advanced decompiler controls: split/merge variables, union field selection, call-site and
/// function overrides, and whole-program C export. Every edit is one undoable step, persisted
/// with the project, and re-decompiles only the affected functions (and, for function flags,
/// their callers). Overrides need the Ghidra engine; other backends fall back to it for the
/// functions concerned.
enum DecompilerControlTools {
    static func overrides(_ s: Session) -> DecompilerOverrides { DecompilerOverrides.forProgram(s.program) }

    /// Function argument, or the function containing `address`.
    static func owningFunction(_ args: ToolArguments, _ s: Session) throws(SeeError) -> Address {
        if args.optionalString("function") != nil { return try TypeTools.function(args, s) }
        let a = try args.address(in: s)
        guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function contains \(a.hex)") }
        return f.address
    }

    /// A pseudocode name (user rename accepted) → the decompiler's own name.
    static func originalName(_ v: String, _ f: Address, _ s: Session) -> String {
        s.program.localNames(function: f).first(where: { $0.value == v })?.key ?? v
    }

    static func symbolJSON(_ o: LocalSymbolOverride) -> JSONValue {
        ["name": .string(o.name), "kind": .string(o.kind.rawValue), "sources": .array(o.sources.map { .string($0) }),
         "definitions": .array(o.definitions.map { .string($0.hex) }), "entries": .int(Int64(o.entries.count))]
    }

    static func callJSON(_ site: Address, _ c: CallSiteOverride, _ s: Session) -> JSONValue {
        let a = TypeArchive.forProgram(s.program)
        return ["address": .string(site.hex),
                "prototype": c.prototype.map { .string(CRender.prototype($0, name: "f", resolver: a)) } ?? .null,
                "calling_convention": c.callingConvention.map { .string($0) } ?? .null,
                "no_return": .bool(c.noReturn)]
    }

    static func flagsJSON(_ f: FunctionFlags) -> JSONValue {
        ["calling_convention": f.callingConvention.map { .string($0) } ?? .null,
         "no_return": f.noReturn.map { .bool($0) } ?? .null, "inline": f.inline.map { .bool($0) } ?? .null]
    }

    /// Re-decompile once so engine-side problems surface in the tool result.
    static func issues(_ s: Session, _ f: Address, _ o: DecompilerOverrides) -> [JSONValue] {
        _ = try? s.decompiler.decompile(f, backend: "ghidra")
        return o.lastSyncIssues.filter { $0.contains(f.hex) }.map { .string($0) }
    }

    static func optionalBool(_ args: ToolArguments, _ key: String) -> Bool? { args.raw[key]?.boolValue }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "split_variable", title: "Split variable",
            description: """
            Split a decompiler variable that merges unrelated values into one variable per definition web \
            (Ghidra's Split Out As New Variable). With `at` (a defining instruction) only that definition is \
            split out, optionally named `new_name`; without it every web but the first gets `<name>_N`. \
            Register and temporary variables only. clear=true removes a split variable by name. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name)."),
                "variable": Schema.string("Variable as shown in the pseudocode (\"uVar2\"; user renames are accepted)."),
                "at": Schema.string("Address of the defining instruction to split out."),
                "new_name": Schema.string("Name for the split-out variable (with at)."),
                "clear": Schema.boolean("Remove the split variable named `variable`.", default: false),
            ], required: ["binary_id", "function", "variable"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let f = try TypeTools.function(args, s)
            let v = originalName(try args.string("variable"), f, s)
            if args.bool("clear", default: false) {
                try o.removeSymbol(function: f, name: v)
                return ToolOutput(["function": .string(f.hex), "removed": .string(v)], summary: "removed split variable \(v)")
            }
            let r = try o.split(function: f, variable: v, at: try args.optionalAddress("at", in: s),
                                newName: args.optionalString("new_name"), using: s.decompiler)
            var out: [String: JSONValue] = ["function": .string(f.hex), "variable": .string(v), "definition_webs": .int(Int64(r.groups)),
                                            "created": .array(r.created.map(symbolJSON))]
            let warn = issues(s, f, o)
            if !warn.isEmpty { out["warnings"] = .array(warn) }
            return ToolOutput(.object(out), summary: "split \(v) into \(r.created.map(\.name).joined(separator: ", "))")
        },
        ToolSpec(
            name: "merge_variables", title: "Merge variables",
            description: """
            Force two or more decompiler variables of one function to be one variable (shared name, and shared \
            storage where their lifetimes do not overlap). Variables must have the same size. The result is \
            named `name` or the first variable. Undo with undo, or split_variable clear=true on the merged name.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name)."),
                "variables": Schema.array("Variables to merge, as shown in the pseudocode.", items: Schema.string("variable"), maxItems: 16),
                "name": Schema.string("Name of the merged variable (default: the first)."),
            ], required: ["binary_id", "function", "variables"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let f = try TypeTools.function(args, s)
            let vars = try args.array("variables").compactMap(\.stringValue).map { originalName($0, f, s) }
            let m = try o.merge(function: f, variables: vars, newName: args.optionalString("name"), using: s.decompiler)
            var out: [String: JSONValue] = ["function": .string(f.hex), "merged": symbolJSON(m)]
            let warn = issues(s, f, o)
            if !warn.isEmpty { out["warnings"] = .array(warn) }
            return ToolOutput(.object(out), summary: "merged \(vars.joined(separator: ", ")) into \(m.name)")
        },
        ToolSpec(
            name: "set_union_field", title: "Set union field",
            description: """
            Choose which member of a union an access uses (Ghidra's Force Union Field), persisted per access. \
            `address` is the instruction making the access; `field` is a member name or index; omit field to list \
            the union accesses there and their members without changing anything; clear=true restores the \
            decompiler's choice. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Instruction address making the union access."),
                "function": Schema.string("Function (default: the one containing address)."),
                "field": Schema.string("Union member name or index."),
                "access": Schema.integer("Which union access at the instruction (index from the listing).", min: 0, max: 64, default: 0),
                "clear": Schema.boolean("Remove the choice.", default: false),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let at = try args.address(in: s)
            let f = try owningFunction(args, s)
            let field = args.optionalString("field")
            let clear = args.bool("clear", default: false)
            if field == nil, !clear {
                let acc = try o.unionAccesses(function: f, at: at, using: s.decompiler)
                let list: [JSONValue] = acc.enumerated().map { i, a in
                    ["access": .int(Int64(i)), "union": .string(a.union), "op": .string(a.op), "slot": .int(Int64(a.slot)),
                     "field": a.field >= 0 && a.field < a.fields.count ? .string(a.fields[a.field]) : .null,
                     "members": .array(a.fields.map { .string($0) })]
                }
                var out: [String: JSONValue] = ["function": .string(f.hex), "address": .string(at.hex), "accesses": .array(list)]
                let set = (o.snapshot.unions[f]?.values ?? [:].values).filter { $0.instruction == at }
                if !set.isEmpty {
                    out["overrides"] = .array(set.map { ["union": .string($0.unionType), "field": $0.fieldName.map { .string($0) } ?? .null] })
                }
                return ToolOutput(.object(out), summary: "\(acc.count) union access(es) at \(at.hex)")
            }
            let (acc, chosen) = try o.setUnionField(function: f, at: at, field: clear ? nil : field,
                                                    access: try args.int("access", default: 0, min: 0, max: 64), using: s.decompiler)
            var out: [String: JSONValue] = ["function": .string(f.hex), "address": .string(at.hex), "union": .string(acc.union),
                                            "field": chosen?.fieldName.map { .string($0) } ?? .null]
            let warn = issues(s, f, o)
            if !warn.isEmpty { out["warnings"] = .array(warn) }
            return ToolOutput(.object(out), summary: chosen.map { "\(acc.union).\($0.fieldName ?? "(whole)") at \(at.hex)" } ?? "cleared union field at \(at.hex)")
        },
        ToolSpec(
            name: "override_call", title: "Override call site",
            description: """
            Override how one call instruction is decompiled: a C prototype for the callee at this site only \
            ("int f(char *s, int n)", name ignored), a calling convention, and/or no_return (code after the call is \
            unreachable). Without a prototype the parameters are still recovered. clear=true removes the override. \
            Use set_function_flags to change the callee everywhere. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Address of the call instruction."),
                "prototype": Schema.string("C prototype used at this call."),
                "calling_convention": Schema.string("Calling convention (decompiler model name, see list_calling_conventions)."),
                "no_return": Schema.boolean("This call does not return.", default: false),
                "clear": Schema.boolean("Remove the override.", default: false),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let site = try args.address(in: s)
            if args.bool("clear", default: false) {
                try o.setCallOverride(nil, at: site)
                return ToolOutput(["address": .string(site.hex), "override": .null], summary: "cleared call override at \(site.hex)")
            }
            var c = CallSiteOverride(callingConvention: args.optionalString("calling_convention"), noReturn: args.bool("no_return", default: false))
            if let text = args.optionalString("prototype") {
                var proto = try TypeArchive.forProgram(s.program).parsePrototype(text)
                proto.name = nil
                c.prototype = proto
            }
            try o.setCallOverride(c, at: site)
            let f = try o.callingFunction(of: site)
            var out = callJSON(site, c, s).objectValue ?? [:]
            out["function"] = .string(f.hex)
            let warn = issues(s, f, o)
            if !warn.isEmpty { out["warnings"] = .array(warn) }
            return ToolOutput(.object(out), summary: "call override at \(site.hex)")
        },
        ToolSpec(
            name: "set_function_flags", title: "Set function flags",
            description: """
            Set a function's calling convention, no-return and inline flags for the decompiler. No-return makes \
            callers treat calls to it as terminating; inline makes callers decompile its body in place. Omitted \
            flags keep their value; clear=true removes every flag. The function and its callers are \
            re-decompiled. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "calling_convention": Schema.string("Calling convention (decompiler model name); empty string removes it."),
                "no_return": Schema.boolean("The function never returns."),
                "inline": Schema.boolean("Inline the function into its callers."),
                "clear": Schema.boolean("Remove all flags.", default: false),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let f = try TypeTools.function(args, s, key: "address")
            if args.bool("clear", default: false) {
                o.setFlags(nil, function: f)
                return ToolOutput(["address": .string(f.hex), "flags": .null], summary: "cleared flags of \(s.program.label(for: f))")
            }
            var flags = o.flags(function: f) ?? FunctionFlags()
            if let cc = args.raw["calling_convention"]?.stringValue {
                if !cc.isEmpty {
                    let known = TypeArchive.forProgram(s.program).callingConventions(using: s.decompiler)
                    guard known.isEmpty || known.contains(cc) else {
                        throw .invalidArgument(field: "calling_convention", message: "unknown calling convention '\(cc)' (known: \(known.joined(separator: ", ")))")
                    }
                }
                flags.callingConvention = cc.isEmpty ? nil : cc
            }
            if let v = optionalBool(args, "no_return") { flags.noReturn = v }
            if let v = optionalBool(args, "inline") { flags.inline = v }
            o.setFlags(flags, function: f)
            var out: [String: JSONValue] = ["address": .string(f.hex), "flags": flagsJSON(flags),
                                            "callers": .int(Int64(s.program.callers(of: f).count))]
            let warn = issues(s, f, o)
            if !warn.isEmpty { out["warnings"] = .array(warn) }
            return ToolOutput(.object(out), summary: "flags of \(s.program.label(for: f)) set")
        },
        ToolSpec(
            name: "list_decompiler_overrides", title: "List decompiler overrides",
            description: "Split and merged variables, union field choices, call-site overrides and function flags, for one function or the whole program.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name); omit for every function."),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let o = overrides(s)
            let d = o.snapshot
            let only = args.optionalString("function") != nil ? try TypeTools.function(args, s) : nil
            var list: [JSONValue] = []
            for f in d.functions.sorted() where only == nil || only == f {
                var e: [String: JSONValue] = ["function": .string(f.hex), "name": .string(s.program.label(for: f))]
                if let syms = d.symbols[f] { e["variables"] = .array(syms.values.sorted { $0.name < $1.name }.map(symbolJSON)) }
                if let u = d.unions[f] {
                    e["union_fields"] = .array(u.values.sorted { $0.instruction < $1.instruction }.map {
                        ["address": .string($0.instruction.hex), "union": .string($0.unionType), "field": $0.fieldName.map { .string($0) } ?? .null]
                    })
                }
                if let c = d.calls[f] { e["calls"] = .array(c.sorted { $0.key < $1.key }.map { callJSON($0.key, $0.value, s) }) }
                if let fl = d.flags[f] { e["flags"] = flagsJSON(fl) }
                list.append(.object(e))
            }
            return ToolOutput(["functions": .array(list)], summary: "\(list.count) function(s) with overrides")
        },
        ToolSpec(
            name: "export_c", title: "Export C",
            description: """
            Export the whole program as one C file plus a header: base typedefs, the type archive's types in \
            dependency order, globals, every function prototype and every decompiled function body (names made \
            C identifiers). With `path` the files are written (`out.c` and `out.h`); without it the source is \
            returned, paged by line.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("Output .c path; the header is written next to it with a .h extension."),
                "functions": Schema.array("Only these functions (addresses or names).", items: Schema.string("address"), maxItems: 100_000),
                "backend": Schema.string("Decompiler backend (default: the session's)."),
                "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let backend = args.optionalString("backend")
            try s.decompiler.validateBackend(backend)
            var only: [Address]?
            if args.raw["functions"] != nil {
                only = try args.array("functions").compactMap(\.stringValue).map { t throws(SeeError) in
                    guard let a = s.program.resolve(t) else { throw .notFound("unresolved function '\(t)'") }
                    return a
                }
            }
            let path = args.optionalString("path").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
            let r = await CExport.export(session: s, functions: only, backend: backend,
                                         headerName: path.map(CExport.headerName(for:)) ?? "program.h")
            var out: [String: JSONValue] = ["functions": .int(Int64(r.functions)), "types": .int(Int64(r.types)),
                                            "globals": .int(Int64(r.globals)), "failed": .int(Int64(r.failed.count))]
            if let path {
                try CExport.write(r, to: path)
                out["path"] = .string(path.path)
                out["header"] = .string(path.deletingPathExtension().appendingPathExtension("h").path)
                return ToolOutput(.object(out), summary: "wrote \(r.functions) functions to \(path.lastPathComponent)")
            }
            let (off, _) = try args.page()
            let lines = r.source.split(separator: "\n", omittingEmptySubsequences: false)
            let end = min(lines.count, off + textLineBudget)
            out["source"] = .string(off < lines.count ? lines[off..<end].joined(separator: "\n") : "")
            if off == 0 { out["header_text"] = .string(r.header) }
            out["total_lines"] = .int(Int64(lines.count))
            let next = end < lines.count ? String(end) : nil
            out["next_cursor"] = next.map { .string($0) } ?? .null
            return ToolOutput(.object(out), summary: "\(r.functions) functions, \(lines.count) lines", nextCursor: next)
        },
    ]
}
