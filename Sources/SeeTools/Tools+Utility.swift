import SeeCore
import SeeAnalysis
import Foundation

enum UtilityTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "int_convert", title: "Convert integer",
            description: "Convert a number between hex, decimal (signed/unsigned), binary and ASCII. Use this instead of mental base conversion. Accepts 0x…, #decimal, plain decimal, or 'h'-suffixed hex.",
            inputSchema: Schema.object(["value": Schema.string("Number to convert, e.g. \"0x7fffffff\", \"-1\", \"#4096\"."),
                                        "size": Schema.integer("Width in bytes for signed interpretation.", min: 1, max: 8, default: 8)], required: ["value"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let t = try args.string("value").trimmingCharacters(in: .whitespaces)
            let size = try args.int("size", default: 8, min: 1, max: 8)
            var v: UInt64
            if let i = Int64(t) { v = UInt64(bitPattern: i) }
            else if let a = AddressParser.parse(t) { v = a }
            else { throw .invalidArgument(field: "value", message: "not a number") }
            let bits = UInt64(size * 8)
            if bits < 64 { v &= (1 << bits) - 1 }
            let signed: Int64 = bits < 64 && v & (1 << (bits - 1)) != 0 ? Int64(bitPattern: v | ~((1 << bits) - 1)) : Int64(bitPattern: v)
            let ascii = withUnsafeBytes(of: v.littleEndian) { b in String(b.prefix(size).map { (0x20..<0x7f).contains($0) ? Character(UnicodeScalar($0)) : "." }) }
            return ToolOutput(["hex": .string(v.hex), "unsigned": .string(String(v)), "signed": .string(String(signed)),
                               "binary": .string(String(v, radix: 2)), "ascii_le": .string(ascii)], summary: "\(v.hex) = \(v) = \(signed)")
        },
        ToolSpec(
            name: "resolve", title: "Resolve",
            description: "Resolve a symbol name to an address or describe an address (containing function, section, symbol). Accepts name+offset.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "query": Schema.string("Name, name+0xoff, or address.")], required: ["binary_id", "query"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            let q = try args.string("query")
            guard let a = p.resolve(q) else { throw .notFound("'\(q)' does not resolve; try list_symbols with a query") }
            let f = p.function(containing: a)
            return ToolOutput(["address": .string(a.hex), "label": .string(p.label(for: a)),
                               "symbol": p.symbol(at: a).map { .string($0.displayName) } ?? .null,
                               "function": f.map { .string(p.name(at: $0.address) ?? $0.address.hex) } ?? .null,
                               "function_start": f.map { .string($0.address.hex) } ?? .null,
                               "section": s.image.section(containing: a).map { .string($0.fullName) } ?? .null,
                               "mapped": .bool(s.image.isMapped(a)), "executable": .bool(s.image.isExecutable(a))],
                              summary: "\(q) → \(a.hex) (\(p.label(for: a)))")
        },
        ToolSpec(
            name: "current_location", title: "Current location (GUI)",
            description: "Address under the cursor in the running See app (only when attached to the GUI).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let ui = args.workspace.uiDelegate else { throw .capabilityUnavailable("not attached to the See app; run `see mcp --attach` while the app is open") }
            guard let a = await ui.currentLocation(binaryID: s.id) else { throw .notFound("no cursor for \(s.id)") }
            return ToolOutput(["address": .string(a.hex), "label": .string(s.program.label(for: a))], summary: s.program.label(for: a))
        },
        ToolSpec(
            name: "goto", title: "Go to (GUI)",
            description: "Move the See app's cursor to an address so the human sees what the agent is looking at.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard let ui = args.workspace.uiDelegate else { throw .capabilityUnavailable("not attached to the See app") }
            let ok = await ui.navigate(binaryID: s.id, to: a)
            return ToolOutput(["address": .string(a.hex), "navigated": .bool(ok)], summary: ok ? "navigated to \(s.program.label(for: a))" : "navigation failed")
        },
    ]
}
