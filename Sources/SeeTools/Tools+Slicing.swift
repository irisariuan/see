import SeeCore
import SeeAnalysis
import SeeDecompiler
import Foundation

/// Data-flow slicing and taint on the decompiler's high SSA (Ghidra's def-use graph).
enum SlicingTools {
    /// The function containing `address` and the seed the arguments name.
    static func resolveSeed(_ args: ToolArguments, _ s: Session) throws(SeeError) -> (function: Address, seed: SliceSeed) {
        let a = try args.address("address", in: s)
        guard let fn = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
        let line = try args.optionalInt("line").map { $0 - 1 }
        if let line, line < 0 { throw .invalidArgument(field: "line", message: "lines are 1-based") }
        if let v = args.optionalString("variable") { return (fn.address, .variable(v, line: line)) }
        let f = try s.decompiler.decompileWithDataFlow(fn.address)
        if let line {
            guard f.lines.indices.contains(line) else {
                throw .invalidArgument(field: "line", message: "\(f.name) has \(f.lines.count) lines")
            }
            let tokens = f.lines[line].tokens
            let index: Int?
            if let t = args.optionalString("token") {
                if let i = Int(t) { index = tokens.indices.contains(i) ? i : nil }
                else { index = tokens.firstIndex { ($0.text == t || $0.baseName == t) && ($0.dataFlowVarnode != nil || $0.dataFlowOp != nil) } }
            } else {
                index = tokens.firstIndex { $0.dataFlowVarnode != nil && $0.kind != .constant }
            }
            guard let index else { throw .notFound("no data-flow token \(args.optionalString("token").map { "'\($0)' " } ?? "")on line \(line + 1): \(f.lines[line].text)") }
            return (fn.address, .token(TokenRef(line: line, token: index)))
        }
        // An instruction address: the first variable written or read there.
        if a != fn.address {
            for (li, l) in f.lines.enumerated() {
                if let ti = l.tokens.firstIndex(where: { $0.address == a && $0.dataFlowVarnode != nil && $0.kind != .constant }) {
                    return (fn.address, .token(TokenRef(line: li, token: ti)))
                }
            }
            throw .notFound("no pseudocode variable at instruction \(a.hex)")
        }
        throw .invalidArgument(field: "variable", message: "pass variable, line (+ token), or an instruction address inside the function")
    }

    static func sliceJSON(_ fs: FunctionSlice, _ s: Session) throws(SeeError) -> JSONValue {
        let f = try s.decompiler.decompileWithDataFlow(fs.function)
        let defs = Set(fs.definitionLines)
        let lines: [JSONValue] = fs.lines.map { i in
            var o: [String: JSONValue] = ["line": .int(Int64(i + 1)), "text": .string(f.lines.indices.contains(i) ? f.lines[i].text : "")]
            if !defs.isEmpty { o["definition"] = .bool(defs.contains(i)) }
            return .object(o)
        }
        return [
            "function": .string(fs.function.hex), "name": .string(fs.name), "depth": .int(Int64(fs.depth)), "via": .string(fs.via),
            "lines": .array(lines), "addresses": .array(fs.addresses.map { .string($0.hex) }),
        ]
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "slice", title: "Data-flow slice",
            description: """
            Backward or forward data-flow slice (Ghidra's decompiler slices, IDA's value tracking) on the \
            decompiler's high SSA def-use graph. backward: every statement the selected value is computed from; \
            forward: every statement computed from it; def-use: every definition and use of the variable. \
            Select the value by `variable` (all its occurrences, or those on `line`), by `line` + `token` (text or \
            0-based index), or by an instruction `address` inside the function. `depth` > 0 follows arguments \
            into callees and return values into callers (forward), or call results into callees and parameters \
            into callers (backward). Returns 1-based pseudocode lines with text and the instruction addresses.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Function (address or name), or an instruction inside it."),
                "variable": Schema.string("Pseudocode variable name (e.g. \"iVar1\", \"param_1\", or a user rename)."),
                "line": Schema.integer("1-based pseudocode line to slice from.", min: 1),
                "token": Schema.string("Token on `line`: its text or 0-based index (default: the first variable)."),
                "direction": Schema.enumeration("Slice direction.", ["backward", "forward", "def-use"]),
                "depth": Schema.integer("Interprocedural depth (calls to follow).", min: 0, max: 8, default: 0),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let dirText = args.optionalString("direction") ?? "backward"
            guard let dir = SliceDirection(argument: dirText) else {
                throw .invalidArgument(field: "direction", message: "backward, forward or def-use")
            }
            let (fn, seed) = try resolveSeed(args, s)
            let r = try s.decompiler.slice(function: fn, seed: seed, direction: dir, depth: try args.int("depth", default: 0, min: 0, max: 8))
            var fns: [JSONValue] = []
            for f in r.functions { fns.append(try sliceJSON(f, s)) }
            let lineCount = r.functions.reduce(0) { $0 + $1.lines.count }
            return ToolOutput(["direction": .string(dir.rawValue), "seed": .string(r.seed), "functions": .array(fns)],
                              summary: "\(dir.rawValue) slice of \(r.seed): \(lineCount) lines in \(r.functions.count) function(s)",
                              untrusted: true)
        },
        ToolSpec(
            name: "taint", title: "Taint analysis",
            description: """
            Simple forward taint over the decompiler's def-use graph across the call graph. Mark a source: \
            `source_function` + `argument` (a parameter), `source_call` (the return value of every call to \
            e.g. "recv" or "read"), or `source_call` + `argument` (the buffer passed as that argument, e.g. read's \
            1). Taint flows through assignments, arithmetic, phi nodes, call arguments into callees and return \
            values into callers, up to `depth` calls. Returns every call reached with tainted arguments (sinks); \
            `sinks` limits them to names such as ["system", "memcpy", "strcpy"]. Memory is not tracked.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "source_function": Schema.string("Function whose parameter is the source (with `argument`)."),
                "source_call": Schema.string("Callee name whose return value (or `argument` buffer) is the source."),
                "argument": Schema.integer("0-based parameter / argument index.", min: 0, max: 64),
                "sinks": Schema.array("Only report calls to these functions.", items: ["type": "string"], maxItems: 256),
                "depth": Schema.integer("Calls to follow.", min: 0, max: 8, default: 3),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let arg = try args.optionalInt("argument")
            let source: TaintSource
            if args.optionalString("source_function") != nil {
                let a = try args.address("source_function", in: s)
                guard let fn = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
                guard let arg else { throw .invalidArgument(field: "argument", message: "required with source_function") }
                source = .argument(function: fn.address, index: arg)
            } else if let c = args.optionalString("source_call") {
                source = arg.map { .callArgument(callee: c, index: $0) } ?? .callReturn(callee: c)
            } else {
                throw .invalidArgument(field: "source_function", message: "pass source_function + argument, or source_call")
            }
            let sinkNames = Set((args.raw["sinks"]?.arrayValue ?? []).compactMap(\.stringValue))
            let r = try s.decompiler.taint(source, depth: try args.int("depth", default: 3, min: 0, max: 8), sinks: sinkNames)
            let sinks: [JSONValue] = r.sinks.map { k in
                var o: [String: JSONValue] = [
                    "function": .string(k.function.hex), "function_name": .string(k.functionName), "call_site": .string(k.callSite.hex),
                    "callee": .string(k.callee), "arguments": .array(k.arguments.map { .int(Int64($0)) }),
                    "path": .array(k.path.map { .string(s.program.label(for: $0)) }),
                ]
                if let c = k.calleeAddress { o["callee_address"] = .string(c.hex) }
                if let l = k.line { o["line"] = .int(Int64(l + 1)) }
                return .object(o)
            }
            var fns: [JSONValue] = []
            for f in r.functions { fns.append(try sliceJSON(f, s)) }
            return ToolOutput(["source": .string(r.source), "sinks": .array(sinks), "functions": .array(fns)],
                              summary: "taint from \(r.source): \(r.sinks.count) sink call(s) in \(r.functions.count) function(s)",
                              untrusted: true)
        },
    ]
}

extension ToolArguments {
    /// Integer argument that may be absent.
    func optionalInt(_ key: String) throws(SeeError) -> Int? {
        guard let v = raw[key], v != .null else { return nil }
        guard let i = v.intValue else { throw .invalidArgument(field: key, message: "expected integer") }
        return i
    }
}
