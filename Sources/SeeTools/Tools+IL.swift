import SeeCore
import SeeAnalysis
import SeeDecompiler
import Foundation

/// IL levels (docs/decompiler-controls.md): `get_il` shows the native decompiler's IR of a
/// function as three-address code at one stage (lifted, ssa, mlil).
enum ILTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "get_il", title: "Get intermediate language",
            description: """
            The native decompiler's IR of a function as three-address code, one operation per line, grouped by basic \
            block. stage: lifted (p-code in blocks, before any pass), ssa (after the ABI and SSA passes: versioned \
            registers, φ nodes, call arguments) or mlil (default: after every IR pass — simplified, coalesced into \
            variables, switches recovered; what the structurer turns into pseudocode). Raw per-instruction p-code is \
            get_pcode; the Ghidra decompiler's high p-code is decompile with include_ir.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.string("Function (address or name), or an address inside it."),
                "stage": Schema.enumeration("IR stage (default mlil).", NILStage.allCases.map(\.rawValue)),
                "limit": Schema.integer("Most lines to return.", min: 1, max: 100_000, default: 5000),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard let fn = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function contains \(a.hex)") }
            let stageName = args.optionalString("stage") ?? "mlil"
            guard let stage = NILStage(rawValue: stageName) else {
                throw .invalidArgument(field: "stage", message: "unknown stage '\(stageName)' (\(NILStage.allCases.map(\.rawValue).joined(separator: ", ")))")
            }
            let limit = try args.int("limit", default: 5000, min: 1, max: 100_000)
            let lines = try NativeBackend(program: s.program).intermediateListing(function: fn.address, stage: stage)
            let rows: [JSONValue] = lines.prefix(limit).map { l in
                var o: [String: JSONValue] = ["kind": .string(l.kind.rawValue), "block": .int(Int64(l.block)), "text": .string(l.text)]
                if let ad = l.address { o["address"] = .string(ad.hex) }
                return .object(o)
            }
            let text = lines.prefix(limit).map { l in l.kind == .block ? l.text : "    " + l.text }.joined(separator: "\n")
            return ToolOutput(["function": .string(fn.address.hex), "stage": .string(stage.rawValue), "lines": .array(rows),
                               "text": .string(text), "truncated": .bool(lines.count > limit)],
                              summary: "\(stage.title): \(lines.count) lines")
        },
    ]
}
