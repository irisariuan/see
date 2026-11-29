import SeeCore
import Foundation

enum ScriptTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "run_script", title: "Run script",
            description: """
            Run JavaScript (JavaScriptCore) that drives the same tools you call: see.call(name, args), see.tools.<name>(args), \
            see.open(path) / see.current() -> binary handle with functions(), decompile(addr), rename(addr, name), comment(), \
            xrefsTo(), strings(), undo() and more; console.log is captured; see.args and see.binary hold the inputs. \
            Addresses are hex strings ("0x100003f20"); BigInt is accepted. A top-level `return` (or the last expression) \
            is the result. Use it to batch many calls into one round trip. NOT read-only: scripts can rename, comment, \
            bookmark, define/undefine functions and close binaries (all undoable except close). Script errors, tool errors \
            and timeouts come back in `error` (code, message, remediation) with the logs so far; the call itself succeeds. \
            Logs and the value can contain target strings.
            """,
            inputSchema: Schema.object([
                "code": Schema.string("JavaScript source."),
                "binary_id": Schema.string("Optional binary handle; exposed as see.binary and used as the default binary_id for tool calls."),
                "args": ["description": "Optional JSON value exposed as see.args (an array is conventional)."],
                "timeout_seconds": Schema.integer("Wall-clock limit.", min: 1, max: 600, default: 30),
                "max_output_bytes": Schema.integer("Cap on captured logs plus the JSON value.", min: 1024, max: 1_000_000, default: 40_000),
            ], required: ["code"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let code = try args.string("code")
            let binaryID = args.optionalString("binary_id")
            if binaryID != nil { _ = try args.session() }
            let options = ScriptOptions(
                timeout: TimeInterval(try args.int("timeout_seconds", default: 30, min: 1, max: 600)),
                maxOutputBytes: try args.int("max_output_bytes", default: 40_000, min: 1024, max: 1_000_000),
                binaryID: binaryID,
                args: args.raw["args"] ?? .array([]),
                sourceName: "run_script.js")
            let result = await ScriptEngine(workspace: args.workspace).run(code, options: options)
            let ms = Int((result.duration * 1000).rounded())
            let summary = result.error.map { "script failed after \(ms) ms: \($0.code): \($0.message)" }
                ?? "script ok in \(ms) ms (\(result.toolCalls) tool calls, \(result.logs.count) log lines)"
            return ToolOutput(result.json, summary: summary, untrusted: true)
        },
    ]
}
