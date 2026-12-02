import SeeCore
import SeeAnalysis
import SeeTypes
import Foundation

/// Operand and listing annotations (IDA's M / T / colours / comment kinds, Ghidra's equates):
/// `set_equate`, `list_equates`, `suggest_equates`, `set_struct_offset`, `set_operand_format`,
/// `set_color`, `list_annotations`. `set_comment` (Tools+Edit) takes a `kind`. All edits are
/// undoable and persisted; equates and struct offsets also show in the decompiler output.
enum AnnotationTools {
    static let operandSchema = Schema.integer("Operand index (0-based, as printed). Default: the operand holding `value`, else the first operand with a constant.", min: 0, max: 15)
    static let valueSchema = Schema.string("The constant, e.g. \"0x10\", \"16\" or \"-8\". Default: the operand's first constant.")

    static func parseValue(_ args: ToolArguments, _ key: String = "value") throws(SeeError) -> UInt64? {
        if let i = args.raw[key]?.intValue { return UInt64(bitPattern: Int64(i)) }
        guard let text = args.optionalString(key)?.trimmingCharacters(in: .whitespaces) else { return nil }
        let neg = text.hasPrefix("-")
        let body = neg ? String(text.dropFirst()) : text
        let mag: UInt64?
        if body.lowercased().hasPrefix("0x") { mag = UInt64(body.dropFirst(2), radix: 16) }
        else if body.lowercased().hasPrefix("0b") { mag = UInt64(body.dropFirst(2), radix: 2) }
        else { mag = UInt64(body) }
        guard let m = mag else { throw .invalidArgument(field: key, message: "'\(text)' is not an integer") }
        return neg ? 0 &- m : m
    }

    static func operand(_ args: ToolArguments) throws(SeeError) -> Int? {
        args.raw["operand"] == nil ? nil : try args.int("operand", default: 0, min: 0, max: 15)
    }

    static func hex(_ v: UInt64) -> String { "0x" + String(v, radix: 16) }

    static func equateJSON(_ r: OperandRef, _ e: Equate, _ p: Program) -> JSONValue {
        var o: [String: JSONValue] = ["address": .string(r.address.hex), "operand": .int(Int64(r.operand)),
                                      "name": .string(e.name), "value": .string(hex(e.value)),
                                      "signed": .int(Int64(bitPattern: e.value))]
        if let s = e.source { o["source"] = .string(s) }
        if let f = p.function(containing: r.address) { o["function"] = .string(p.label(for: f.address)) }
        return .object(o)
    }

    static func structOffsetJSON(_ r: OperandRef, _ s: StructOffset) -> JSONValue {
        ["address": .string(r.address.hex), "operand": .int(Int64(r.operand)), "type": .string(s.type),
         "value": .int(s.value), "delta": .int(s.delta), "path": .string(s.path)]
    }

    /// The function range filter of the list tools.
    static func functionFilter(_ args: ToolArguments, _ s: Session) throws(SeeError) -> Set<Address>? {
        guard let a = try args.optionalAddress("function", in: s) else { return nil }
        guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
        return Set(f.blocks.flatMap(\.instructionAddresses))
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "set_equate", title: "Set equate",
            description: """
            Name a constant operand (IDA's M / enum member, Ghidra's Set Equate). The listing shows the name in \
            place of the number and the pseudocode prints it for the same constant (Ghidra engine equates, overlay \
            for other backends). Pick the operand with `operand` and/or `value`. With all_in_function, every \
            instruction of the function using the same value gets the name too. Omit `name` to remove. \
            suggest_equates lists enum members and #define constants with the value. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "operand": operandSchema, "value": valueSchema,
                "name": Schema.string("Equate name, e.g. O_RDONLY or SIGINT. Omit to remove."),
                "all_in_function": Schema.boolean("Apply to every use of the value in the containing function.", default: false),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let r = try ListingAnnotationEditor.setEquate(s.program, at: a, operand: try operand(args), value: try parseValue(args),
                                                          name: args.optionalString("name"), allInFunction: args.bool("all_in_function", default: false))
            let out: JSONValue = [
                "address": .string(a.hex), "operand": .int(Int64(r.target.ref.operand)), "value": .string(hex(r.target.value)),
                "name": r.equate.map { .string($0.name) } ?? .null, "source": r.equate?.source.map { .string($0) } ?? .null,
                "applied": .array(r.applied.map { ["address": .string($0.address.hex), "operand": .int(Int64($0.operand))] }),
            ]
            let what = r.equate.map { "\($0.name) = \(hex(r.target.value))" } ?? "removed equate \(hex(r.target.value))"
            return ToolOutput(out, summary: "\(what) at \(r.applied.count) operand\(r.applied.count == 1 ? "" : "s")")
        },
        ToolSpec(
            name: "list_equates", title: "List equates",
            description: "List equates (named constants) and struct-offset operands, optionally only those in one function.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "function": Schema.string("Only this function (address or name)."),
                "limit": Schema.integer("Max entries.", min: 1, max: 1000, default: 200), "cursor": Schema.string("Pagination cursor."),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (offset, limit) = try args.page(defaultLimit: 200, maxLimit: 1000)
            let inside = try functionFilter(args, s)
            let store = ListingAnnotations.forProgram(s.program)
            let eq = store.equates().filter { inside?.contains($0.0.address) ?? true }
            let so = store.structOffsets().filter { inside?.contains($0.0.address) ?? true }
            let slice = offset < eq.count ? Array(eq[offset..<min(eq.count, offset + limit)]) : []
            let next = offset + slice.count < eq.count ? String(offset + slice.count) : nil
            let out: JSONValue = [
                "equates": .array(slice.map { equateJSON($0.0, $0.1, s.program) }),
                "total": .int(Int64(eq.count)), "next_cursor": next.map { .string($0) } ?? .null,
                "struct_offsets": .array(so.prefix(1000).map { structOffsetJSON($0.0, $0.1) }),
            ]
            return ToolOutput(out, summary: "\(eq.count) equate(s), \(so.count) struct offset(s)", untrusted: true, nextCursor: next)
        },
        ToolSpec(
            name: "suggest_equates", title: "Suggest equates",
            description: """
            Names for a constant: enum members from the type archive, equates already used in this binary, and \
            #define / enum constants of the loaded type libraries whose value matches (also as a 32-bit pattern). \
            Give `value`, or `address` (+ `operand`) to take the constant from an instruction.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "operand": operandSchema, "value": valueSchema,
                "filter": Schema.string("Only names containing this text."),
                "limit": Schema.integer("Max candidates.", min: 1, max: 1000, default: 50),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            var value = try parseValue(args)
            if let a = try args.optionalAddress("address", in: s) {
                value = try ListingAnnotationEditor.target(s.program, at: a, operand: try operand(args), value: value).value
            }
            guard let v = value else { throw .invalidArgument(field: "value", message: "give value or address") }
            let inUse = ListingAnnotations.forProgram(s.program).equates().map(\.1)
            let c = TypeArchive.forProgram(s.program).equateCandidates(for: v, filter: args.optionalString("filter"),
                                                                       limit: try args.int("limit", default: 50, min: 1, max: 1000), inUse: inUse)
            let out: JSONValue = ["value": .string(hex(v)), "candidates": .array(c.map { ["name": .string($0.name), "value": .int($0.value), "source": .string($0.source)] })]
            return ToolOutput(out, summary: "\(c.count) candidate(s) for \(hex(v))")
        },
        ToolSpec(
            name: "set_struct_offset", title: "Set struct offset",
            description: """
            Show an operand's constant as a struct member path (IDA's T): `[x0, #0x10]` → `[x0, #stat.st_size]`. \
            Nested members and arrays give paths like `stat.st_mtimespec.tv_nsec` or `pair.items[2]`. A negative \
            constant that is minus a member's offset gives `-node.link` (containing record). `delta` is how far \
            into the record the base register points. The pseudocode prints `offsetof(T, member)` for the same \
            constant. Omit `type` to remove. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "operand": operandSchema, "value": valueSchema,
                "type": Schema.string("Struct or union name (\"stat\", \"struct stat\"). Omit to remove."),
                "delta": Schema.integer("Offset of the base register into the record (default 0)."),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let delta = Int64(try args.int("delta", default: 0))
            let (t, o) = try ListingAnnotationEditor.setStructOffset(s.program, at: a, operand: try operand(args), value: try parseValue(args),
                                                                     type: args.optionalString("type"), delta: delta)
            let out: JSONValue = ["address": .string(a.hex), "operand": .int(Int64(t.ref.operand)), "value": .string(hex(t.value)),
                                  "path": o.map { .string($0.path) } ?? .null, "type": o.map { .string($0.type) } ?? .null]
            return ToolOutput(out, summary: o.map { "\(hex(t.value)) → \($0.path)" } ?? "removed struct offset at \(a.hex)")
        },
        ToolSpec(
            name: "set_operand_format", title: "Set operand format",
            description: """
            How the listing prints an operand's constant: hex, decimal, signed, octal, binary, char ('A'), offset \
            (the name of the address it points to), negate (0xfffffff0 → -0x10) or invert (→ ~0xf). "default" clears. \
            Pseudocode literals have their own Show Constant As (in the app).
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "operand": operandSchema,
                "format": Schema.enumeration("Display format.", OperandFormat.allCases.map(\.rawValue) + ["default"]),
            ], required: ["binary_id", "address", "format"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let name = try args.string("format")
            let format = OperandFormat(rawValue: name)
            guard format != nil || name == "default" else {
                throw .invalidArgument(field: "format", message: "unknown format '\(name)'")
            }
            let t = try ListingAnnotationEditor.setFormat(s.program, at: a, operand: try operand(args), format: format)
            let insn = s.program.instruction(at: a)
            let shown = insn.map { ListingAnnotationEditor.renderedOperands(s.program, $0) } ?? ""
            return ToolOutput(["address": .string(a.hex), "operand": .int(Int64(t.ref.operand)), "format": .string(name), "operands": .string(shown)],
                              summary: "\(insn?.mnemonic ?? "") \(shown)", untrusted: true)
        },
        ToolSpec(
            name: "set_color", title: "Set colour",
            description: """
            Highlight an instruction or data line (scope "address"), a function (header, navigator, graph) or a \
            graph block (scope "block", the graph's colour tags). Colours: red, orange, yellow, green, blue, \
            purple, gray. Omit `color` to clear. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "color": Schema.enumeration("Colour; omit to clear.", HighlightPalette.names),
                "scope": Schema.enumeration("What to colour (default address).", ListingAnnotationEditor.ColorScope.allCases.map(\.rawValue)),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let scopeName = args.optionalString("scope") ?? "address"
            guard let scope = ListingAnnotationEditor.ColorScope(rawValue: scopeName) else {
                throw .invalidArgument(field: "scope", message: "use address, function or block")
            }
            let color = args.optionalString("color")
            let at = try ListingAnnotationEditor.setColor(s.program, at: a, scope: scope, color: color)
            return ToolOutput(["address": .string(at.hex), "scope": .string(scope.rawValue), "color": color.map { .string($0) } ?? .null],
                              summary: color.map { "\(scope.rawValue) \(at.hex) is \($0)" } ?? "cleared \(scope.rawValue) colour at \(at.hex)")
        },
        ToolSpec(
            name: "list_annotations", title: "List listing annotations",
            description: "Colours (lines and functions), repeatable/pre/post/plate comments and operand formats, optionally in one function.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "function": Schema.string("Only this function (address or name)."),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let inside = try functionFilter(args, s)
            let snap = ListingAnnotations.forProgram(s.program).snapshot
            func keep(_ a: Address) -> Bool { inside?.contains(a) ?? true }
            let colors = snap.colors.filter { keep($0.key) }.sorted { $0.key < $1.key }
            let fcolors = snap.functionColors.filter { keep($0.key) }.sorted { $0.key < $1.key }
            var comments: [JSONValue] = []
            for (a, kinds) in snap.comments.sorted(by: { $0.key < $1.key }) where keep(a) {
                for (k, t) in kinds.sorted(by: { $0.key < $1.key }) { comments.append(["address": .string(a.hex), "kind": .string(k), "text": .string(t)]) }
            }
            let formats = snap.formats.filter { keep($0.key.address) }.sorted { $0.key < $1.key }
            let out: JSONValue = [
                "colors": .array(colors.prefix(2000).map { ["address": .string($0.key.hex), "color": .string($0.value)] }),
                "function_colors": .array(fcolors.prefix(2000).map { ["function": .string($0.key.hex), "name": .string(s.program.label(for: $0.key)), "color": .string($0.value)] }),
                "comments": .array(Array(comments.prefix(2000))),
                "operand_formats": .array(formats.prefix(2000).map { ["address": .string($0.key.address.hex), "operand": .int(Int64($0.key.operand)), "format": .string($0.value.rawValue)] }),
            ]
            return ToolOutput(out, summary: "\(colors.count + fcolors.count) colour(s), \(comments.count) comment(s), \(formats.count) operand format(s)", untrusted: true)
        },
    ]
}
