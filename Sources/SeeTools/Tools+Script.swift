public import SeeCore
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
            Logs and the value can contain target strings. \
            language "python" (or a .py `path`) runs Python 3 instead, with the same API as `import see` \
            (see.call, see.tools.<name>(**args), see.current(), see.here(), get_name/set_name, xrefs_to, decompile); \
            print() is captured and the value is see.set_result(v) or a final expression.
            """,
            inputSchema: Schema.object([
                "code": Schema.string("Script source (JavaScript unless language is python). Omit when passing path."),
                "path": Schema.string("Run this .js or .py file instead of code."),
                "language": Schema.enumeration("Script language (default: from path's extension, else javascript).", ["javascript", "python"]),
                "binary_id": Schema.string("Optional binary handle; exposed as see.binary and used as the default binary_id for tool calls."),
                "args": ["description": "Optional JSON value exposed as see.args (an array is conventional)."],
                "timeout_seconds": Schema.integer("Wall-clock limit.", min: 1, max: 600, default: 30),
                "max_output_bytes": Schema.integer("Cap on captured logs plus the JSON value.", min: 1024, max: 1_000_000, default: 40_000),
            ]),
            annotations: .init(readOnly: false, destructive: true, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let path = args.optionalString("path").map { ($0 as NSString).expandingTildeInPath }
            let code: String
            if let path {
                guard args.optionalString("code") == nil else { throw .invalidArgument(field: "path", message: "pass code or path, not both") }
                do { code = try String(contentsOfFile: path, encoding: .utf8) } catch {
                    throw .io("cannot read \(path): \(error.localizedDescription)")
                }
            } else {
                code = try args.string("code")
            }
            let language = try ScriptLanguage(argument: args.optionalString("language"), path: path)
            let binaryID = args.optionalString("binary_id")
            if binaryID != nil { _ = try args.session() }
            let options = ScriptOptions(
                timeout: TimeInterval(try args.int("timeout_seconds", default: 30, min: 1, max: 600)),
                maxOutputBytes: try args.int("max_output_bytes", default: 40_000, min: 1024, max: 1_000_000),
                binaryID: binaryID,
                args: args.raw["args"] ?? .array([]),
                sourceName: path.map { ($0 as NSString).lastPathComponent } ?? (language == .python ? "run_script.py" : "run_script.js"))
            let result = await language.run(code, options: options, registry: ToolRegistry(workspace: args.workspace),
                                            scriptDirectory: path.map { ($0 as NSString).deletingLastPathComponent })
            let ms = Int((result.duration * 1000).rounded())
            let summary = result.error.map { "script failed after \(ms) ms: \($0.code): \($0.message)" }
                ?? "script ok in \(ms) ms (\(result.toolCalls) tool calls, \(result.logs.count) log lines)"
            return ToolOutput(result.json, summary: summary, untrusted: true)
        },
    ]
}

/// JavaScript (JavaScriptCore, in process) or Python 3 (external `python3`, docs/python.md).
public enum ScriptLanguage: String, Sendable, CaseIterable {
    case javascript, python

    /// From an explicit name (`js`, `javascript`, `py`, `python`) or else the file extension.
    public init(argument: String?, path: String?) throws(SeeError) {
        if let a = argument?.lowercased() {
            switch a {
            case "js", "javascript": self = .javascript
            case "py", "python", "python3": self = .python
            default: throw .invalidArgument(field: "language", message: "expected javascript or python")
            }
        } else if let path, ["py"].contains((path as NSString).pathExtension.lowercased()) {
            self = .python
        } else {
            self = .javascript
        }
    }

    /// Run `code` with a fresh engine bound to `registry`.
    public func run(_ code: String, options: ScriptOptions, registry: ToolRegistry, scriptDirectory: String? = nil) async -> ScriptResult {
        switch self {
        case .javascript: await ScriptEngine(registry: registry).run(code, options: options)
        case .python: await PythonEngine(registry: registry).run(code, options: options, scriptDirectory: scriptDirectory)
        }
    }
}
