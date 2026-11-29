import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see script <file.js> [--binary <path>] [-- args…]` / `see script --eval '<code>'`
struct Script: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "script",
        abstract: "Run a JavaScript file (JavaScriptCore) against the tool layer.",
        discussion: """
        The script gets a `see` global (see.call, see.tools.*, see.open, see.current(), see.args, \
        see.binary, see.hex) and a captured `console`. console.log/info/debug go to stdout, warn/error \
        to stderr. A non-undefined result (last expression or top-level return) is printed as JSON. \
        Exit status: 0 ok, 1 script error, 3 timeout. See docs/scripting.md.
        """
    )

    @Argument(help: "Script file (omit when using --eval).") var file: String?
    @Option(name: .customLong("eval"), help: "Run this code instead of a file.") var code: String?
    @Option(help: "Open this binary first and expose it as see.binary.") var binary: String?
    @Option(help: "Architecture slice for --binary (arm64, arm64e, x86_64, …).") var arch: String?
    @Option(help: "Script time limit in seconds.") var timeout: Int = 300
    @Option(help: "Seconds to wait for auto-analysis of --binary.") var analysisTimeout: Int = 300
    @Flag(help: "Print the whole result envelope (logs, value, error, duration) as JSON instead of streaming logs.") var json = false
    @Flag(help: "Do not load or save annotations.") var ephemeral = false
    @Argument(parsing: .postTerminator, help: "Arguments exposed to the script as see.args.") var scriptArgs: [String] = []

    func validate() throws {
        if (file == nil) == (code == nil) { throw ValidationError("pass exactly one of <file> or --eval '<code>'") }
        if timeout < 1 { throw ValidationError("--timeout must be at least 1") }
    }

    func run() async throws {
        let source: String
        let name: String
        if let code {
            source = code
            name = "eval.js"
        } else {
            let path = (file! as NSString).expandingTildeInPath
            do { source = try String(contentsOfFile: path, encoding: .utf8) } catch {
                FileHandle.standardError.write(Data("error: io_error: cannot read \(path): \(error.localizedDescription)\n".utf8))
                throw ExitCode(4)
            }
            name = (path as NSString).lastPathComponent
        }

        let ws = Workspace(projectsDirectory: ephemeral ? nil : Workspace.defaultProjectsDirectory)
        let registry = ToolRegistry(workspace: ws)
        var binaryID: String?
        if let binary {
            var a: [String: JSONValue] = ["path": .string(binary), "wait_seconds": .int(Int64(min(600, max(0, analysisTimeout))))]
            if let arch { a["arch"] = .string(arch) }
            do {
                let out = try await registry.call("open_binary", arguments: a)
                binaryID = out.structured["binary_id"]?.stringValue
            } catch {
                FileHandle.standardError.write(Data("error: \(error.code): \(error.message)\n".utf8))
                if let r = error.remediation { FileHandle.standardError.write(Data("hint: \(r)\n".utf8)) }
                throw ExitCode(ExitCodes.code(for: error))
            }
        }

        let stream = !json
        let options = ScriptOptions(
            timeout: TimeInterval(timeout), maxOutputBytes: 64 << 20, binaryID: binaryID,
            args: .array(scriptArgs.map { .string($0) }), sourceName: name,
            onLog: { entry in
                guard stream else { return }
                let line = Data((entry.message + "\n").utf8)
                switch entry.level {
                case .warn, .error: FileHandle.standardError.write(line)
                default: FileHandle.standardOutput.write(line)
                }
            })
        let result = await ScriptEngine(registry: registry).run(source, options: options)
        for s in ws.sessions() { s.store?.flush() }

        if json {
            print(result.json.jsonString(pretty: true))
        } else if result.value != .null {
            if case .string(let text) = result.value { print(text) } else { print(result.value.jsonString(pretty: true)) }
        }
        if let e = result.error {
            if !json {
                var where_ = ""
                if let l = e.line { where_ = " (\(name):\(l)" + (e.column.map { ":\($0)" } ?? "") + ")" }
                FileHandle.standardError.write(Data("error: \(e.code): \(e.message)\(where_)\n".utf8))
                if let r = e.remediation { FileHandle.standardError.write(Data("hint: \(r)\n".utf8)) }
                if let st = e.stack, !st.isEmpty { FileHandle.standardError.write(Data("stack:\n\(st)\n".utf8)) }
            }
            throw ExitCode(e.code == "timeout" ? 3 : 1)
        }
    }
}
