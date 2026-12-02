import SeeCore
import SeeAnalysis
import SeeTypes
import Foundation

/// Manual code/data definition (IDA's C/D/A/U/*, Ghidra's Disassemble / Create Data / Clear):
/// `define_code`, `define_data`, `undefine`, `list_data_items`. Edits are undoable through
/// `undo` and persisted with the project; analysis never disassembles over defined data, and
/// pointers inside items become cross references.
enum DataItemTools {
    static func itemJSON(_ it: DataItem, _ d: DataItems, _ p: Program, detail: Bool) -> JSONValue {
        var o: [String: JSONValue] = [
            "address": .string(it.address.hex),
            "end": .string((it.address + UInt64(it.size)).hex),
            "size": .int(Int64(it.size)),
            "type": .string(d.describe(it.type)),
        ]
        switch it.type {
        case .string(let e, _): o["kind"] = "string"; o["encoding"] = .string(e.rawValue)
        case .value(let t):
            switch d.resolved(t) {
            case .array(_, let n): o["kind"] = "array"; o["count"] = .int(Int64(n))
            case .pointer: o["kind"] = "pointer"
            case .float: o["kind"] = "float"
            case .int, .char, .bool: o["kind"] = "integer"
            case .named(let n):
                o["kind"] = .string(d.archive.definition(named: n)?.kind.rawValue ?? "type")
            default: o["kind"] = "value"
            }
        }
        if let n = p.name(at: it.address) { o["name"] = .string(n) }
        let lines = d.lines(for: it)
        if let first = lines.first { o["value"] = .string(first.isHeader ? "{\(lines.count - 1) lines}" : first.value) }
        let refs = p.xrefs(from: it.address)
        if detail {
            o["lines"] = .array(lines.prefix(256).map { l in
                var x: [String: JSONValue] = ["address": .string(l.address.hex), "depth": .int(Int64(l.depth)),
                                              "directive": .string(l.directive), "value": .string(l.value)]
                if let label = l.label { x["label"] = .string(label) }
                if let t = l.target { x["target"] = .string(t.hex); if let n = p.name(at: t) { x["target_name"] = .string(n) } }
                return .object(x)
            })
            let all = d.references(of: it)
            o["references"] = .array(all.prefix(256).map { ["from": .string($0.from.hex), "to": .string($0.to.hex), "to_name": p.name(at: $0.to).map { .string($0) } ?? .null] })
        } else if !refs.isEmpty {
            o["points_to"] = .string(refs[0].to.hex)
        }
        return .object(o)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "define_code", title: "Define code",
            description: """
            Disassemble from an address by recursive descent (IDA's C). A data item at the address is undefined \
            first. With create_function (default true) the code becomes a function; otherwise it is kept as a \
            code flow outside any function (shown as instructions in the listing, its references indexed). \
            Descent stops at defined data. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "create_function": Schema.boolean("Create a function at the address.", default: true),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let createFunction = args.bool("create_function", default: true)
            let n = try DataItems.forProgram(s.program).defineCode(at: a, createFunction: createFunction)
            return ToolOutput(["address": .string(a.hex), "function": .bool(createFunction), "instructions": .int(Int64(n))],
                              summary: "\(n) instructions defined at \(a.hex)" + (createFunction ? " (function)" : ""))
        },
        ToolSpec(
            name: "define_data", title: "Define data",
            description: """
            Define a typed data item at an address (IDA's D/A/*, Ghidra's Create Data). type is a keyword — byte, \
            word, dword, qword, float, double, pointer, string (C), utf16, pascal — or any C type known to the \
            archive: "uint32_t", "char *", "struct stat", "int[4]" (define new structs with define_types). count \
            makes an array of type. Strings take their length from the bytes. Overlapping items are replaced, \
            functions or code flows starting inside are removed, and the archive's global type at the address is \
            set so the decompiler agrees. Pointers inside the item become xrefs. Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "type": Schema.string("Keyword (byte/word/dword/qword/float/double/pointer/string/utf16/pascal) or C type."),
                "count": Schema.integer("Array element count (makes an array of type).", min: 1, max: 1 << 24),
                "name": Schema.string("Optional name for the address."),
            ], required: ["binary_id", "address", "type"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let d = DataItems.forProgram(s.program)
            let count: Int? = args.raw["count"] == nil ? nil : try args.int("count", default: 1, min: 1, max: 1 << 24)
            let type = try d.parse(try args.string("type"), count: count, at: a)
            let item = try d.define(type, at: a)
            if let n = args.optionalString("name") {
                try EditTools.validateName(n)
                s.program.apply(.rename(a, n))
            }
            return ToolOutput(itemJSON(item, d, s.program, detail: true), summary: "\(d.describe(item.type)) at \(a.hex), \(item.size) bytes")
        },
        ToolSpec(
            name: "undefine", title: "Undefine",
            description: """
            Turn a range back into raw bytes (IDA's U, Ghidra's Clear): data items overlapping it, and functions or \
            code flows starting in it, are removed. length defaults to the item at the address (or 1 byte). Undoable.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "length": Schema.integer("Bytes to clear from the address.", min: 1, max: 1 << 30),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            let d = DataItems.forProgram(s.program)
            let start = args.raw["length"] == nil ? (d.item(containing: a)?.address ?? a) : a
            let length = try args.int("length", default: d.item(containing: a)?.size ?? 1, min: 1, max: 1 << 30)
            let n = d.undefine(start..<(start + UInt64(length)))
            guard n > 0 else { throw .notFound("nothing is defined in \(start.hex)..<\((start + UInt64(length)).hex)") }
            return ToolOutput(["address": .string(start.hex), "length": .int(Int64(length)), "removed": .int(Int64(n))],
                              summary: "undefined \(n) unit\(n == 1 ? "" : "s") at \(start.hex)")
        },
        ToolSpec(
            name: "list_data_items", title: "List data items",
            description: """
            List manually defined data items in address order (type, size, value, name) and user code flows. \
            With address, returns the one item containing it with its rendered lines (struct members, array \
            elements) and pointer references. Paginated.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Only the item containing this address (detailed)."),
                "kind": Schema.enumeration("Only this kind.", ["integer", "float", "pointer", "string", "array", "struct", "union", "enum", "typedef"]),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let d = DataItems.forProgram(s.program)
            if let a = try args.optionalAddress("address", in: s) {
                guard let it = d.item(containing: a) else { throw .notFound("no data item contains \(a.hex)") }
                return ToolOutput(itemJSON(it, d, s.program, detail: true), summary: "\(d.describe(it.type)) at \(it.address.hex)")
            }
            let (offset, limit) = try args.page()
            var list = d.items().map { itemJSON($0, d, s.program, detail: false) }
            if let k = args.optionalString("kind") { list = list.filter { $0["kind"]?.stringValue == k } }
            let flows: [JSONValue] = s.program.userCodeFlows().map {
                ["entry": .string($0.entry.hex), "instructions": .int(Int64($0.instructionCount)), "end": .string($0.highAddress.hex)]
            }
            let (out, next) = paginate(list, offset: offset, limit: limit, key: "items", extra: ["code_flows": .array(flows)])
            return ToolOutput(out, summary: "\(min(limit, max(0, list.count - offset))) of \(list.count) data items, \(flows.count) code flows", nextCursor: next)
        },
    ]
}
