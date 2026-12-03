import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see js open|modules|symbols|xrefs|ipc|source|beautify`: JavaScript files and folders (Electron apps).
struct JS: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "js", abstract: "JavaScript: bundles and modules, symbols, cross references, Electron IPC map and sinks, beautified source.",
        subcommands: [JSOpen.self, JSModules.self, JSSymbolsCmd.self, JSXRefsCmd.self, JSIPC.self, JSSource.self, JSBeautify.self])
}

struct JSCommon: ParsableArguments {
    @Argument(help: "JavaScript file or folder.") var path: String
    @Flag(help: "Also parse node_modules.") var includeNodeModules = false
    @Option(help: "Output format.") var format: OutputFormat = .text
}

/// Opens the project as "js1" in a fresh registry.
struct JSContext {
    let registry: ToolRegistry
    let id: String
    let opened: ToolOutput

    init(_ c: JSCommon) async {
        registry = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        do {
            let out = try await registry.call("js_open", arguments: ["path": .string(c.path), "include_node_modules": .bool(c.includeNodeModules)])
            opened = out
            id = out.structured["js_id"]?.stringValue ?? "js1"
            let errors = out.structured["syntax_errors"]?.intValue ?? 0
            FileHandle.standardError.write(Data("\(out.summary)\(errors > 0 ? ", \(errors) syntax errors" : "")\n".utf8))
        } catch { Context.fail(error) }
    }

    func call(_ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
        var a = args
        a["js_id"] = .string(id)
        do { return try await registry.call(tool, arguments: a) } catch { Context.fail(error) }
    }
}

private func t(_ v: JSONValue?) -> String { v?.stringValue ?? v?.intValue.map(String.init) ?? v?.boolValue.map(String.init) ?? "" }

struct JSOpen: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "open", abstract: "Parse and summarise: files, formats, modules, source maps, errors.")
    @OptionGroup var common: JSCommon
    func run() async throws {
        let ctx = await JSContext(common)
        emit(ctx.opened, format: common.format) { v in
            var lines = ["\(t(v["source"])): \(t(v["files"])) files, \(t(v["modules"])) modules (\(t(v["bundle_modules"])) from bundles), \(t(v["bytes"])) bytes, \(t(v["seconds"]))s"]
            lines.append("  formats: " + (v["formats"]?.objectValue ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key) \(t($0.value))" }.joined(separator: ", "))
            if let m = v["main_entry"]?.stringValue { lines.append("  main: \(m)") }
            for m in v["source_maps"]?.arrayValue ?? [] { lines.append("  source map: \(t(m["file"])) → \(t(m["map"])) (\(t(m["sources"])) sources, \(t(m["with_content"])) with content)") }
            for e in v["source_map_errors"]?.arrayValue ?? [] { lines.append("  source map error: \(t(e["file"])): \(t(e["error"]))") }
            for e in v["files_with_errors"]?.arrayValue ?? [] { lines.append("  syntax error: \(t(e["file"])): \(t(e["first_error"]))") }
            for (k, r) in v["skipped"]?.objectValue ?? [:] { lines.append("  skipped \(k): \(t(r))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct JSModules: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "modules", abstract: "Modules (files and recovered bundle modules) with dependencies and exports.")
    @OptionGroup var common: JSCommon
    @OptionGroup var list: ListOptions
    @Option(help: "Only modules of this file.") var file: String?
    @Option(help: "One module (id, key or name) with all edges.") var module: String?
    @Flag(help: "Only modules recovered from bundles.") var bundledOnly = false
    func run() async throws {
        let ctx = await JSContext(common)
        var a = list.args
        if let file { a["file"] = .string(file) }
        if bundledOnly { a["bundled_only"] = true }
        func line(_ m: JSONValue) -> String {
            var s = "\(pad(t(m["format"]), 13)) \(t(m["id"]))"
            if t(m["name"]) != t(m["id"]), t(m["name"]) != t(m["file"]) { s += "  [\(t(m["name"]))]" }
            s += "  lines \(t(m["start_line"]))–\(t(m["end_line"])), \(t(m["dependency_count"])) deps, \(t(m["dependent_count"])) dependents"
            let ex = (m["exports"]?.arrayValue ?? []).map(t)
            if !ex.isEmpty { s += "\n    exports: " + ex.prefix(20).joined(separator: ", ") + (ex.count > 20 ? " …" : "") }
            for d in m["dependencies"]?.arrayValue ?? [] {
                s += "\n    \(pad(t(d["kind"]), 14)) \(t(d["specifier"]))" + (d["resolved"]?.stringValue.map { " → \($0)" } ?? " (external)")
            }
            return s
        }
        if let module {
            a["module"] = .string(module)
            emit(await ctx.call("js_modules", a), format: common.format) { v in
                line(v) + "\n    dependents: " + (v["dependents"]?.arrayValue ?? []).map(t).joined(separator: ", ")
            }
            return
        }
        emit(await ctx.call("js_modules", a), format: common.format, listKey: "modules") { v in
            (v["modules"]?.arrayValue ?? []).map(line).joined(separator: "\n")
        }
    }
}

struct JSSymbolsCmd: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "symbols", abstract: "Functions, classes, exports or strings.")
    @OptionGroup var common: JSCommon
    @OptionGroup var list: ListOptions
    @Option(help: "functions, classes, exports, strings or all.") var kind: String = "all"
    @Option(help: "Only this file.") var file: String?
    @Option(help: "Only this module.") var module: String?
    @Option(help: "Minimum string length.") var minLength: Int?
    func run() async throws {
        let ctx = await JSContext(common)
        var a = list.args
        a["kind"] = .string(kind)
        if let file { a["file"] = .string(file) }
        if let module { a["module"] = .string(module) }
        if let minLength { a["min_length"] = .int(Int64(minLength)) }
        emit(await ctx.call("js_symbols", a), format: common.format, listKey: "symbols") { v in
            (v["symbols"]?.arrayValue ?? []).map { s in
                var l = "\(t(s["file"])):\(t(s["line"])):\(t(s["column"]))  \(pad(t(s["kind"]), 8)) \(t(s["kind"]) == "string" ? "\"\(t(s["name"]).prefix(160))\"" : t(s["name"]))"
                if let d = s["detail"]?.stringValue { l += " \(d)" }
                if let o = s["original_name"]?.stringValue { l += "  (originally \(o))" }
                if let o = s["original"]?.stringValue { l += "  ← \(o)" }
                return l
            }.joined(separator: "\n")
        }
    }
}

struct JSXRefsCmd: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "xrefs", abstract: "Definitions and uses of a name (scope-resolved), or property uses.")
    @OptionGroup var common: JSCommon
    @Option(help: "File containing the position.") var file: String?
    @Option(help: "1-based line.") var line: Int?
    @Option(help: "0-based column.") var column: Int?
    @Option(help: "Name to look up (instead of a position).") var name: String?
    @Flag(help: "Property uses of --name across the project.") var property = false
    func run() async throws {
        let ctx = await JSContext(common)
        var a: [String: JSONValue] = [:]
        if let file { a["file"] = .string(file) }
        if let line { a["line"] = .int(Int64(line)) }
        if let column { a["column"] = .int(Int64(column)) }
        if let name { a["name"] = .string(name) }
        if property { a["property"] = true }
        emit(await ctx.call("js_xrefs", a), format: common.format) { v in
            (v["results"]?.arrayValue ?? []).map { r in
                var lines = ["\(t(r["kind"])) \(t(r["name"]))"]
                for l in (r["definitions"]?.arrayValue ?? []) + (r["references"]?.arrayValue ?? []) {
                    lines.append("  \(pad(t(l["access"]), 10)) \(t(l["file"])):\(t(l["line"])):\(t(l["column"]))  in \(t(l["context"]))  \(t(l["snippet"]))")
                }
                return lines.joined(separator: "\n")
            }.joined(separator: "\n")
        }
    }
}

struct JSIPC: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "ipc", abstract: "Electron IPC channels (renderer callers linked to main handlers) and dangerous sinks.")
    @OptionGroup var common: JSCommon
    @Option(help: "Only channels containing this text.") var channel: String?
    @Flag(help: "Omit sinks.") var noSinks = false
    func run() async throws {
        let ctx = await JSContext(common)
        var a: [String: JSONValue] = ["sinks": .bool(!noSinks)]
        if let channel { a["channel"] = .string(channel) }
        emit(await ctx.call("js_ipc_map", a), format: common.format) { v in
            func loc(_ e: JSONValue) -> String { "\(t(e["location"]?["file"])):\(t(e["location"]?["line"]))" }
            var lines: [String] = []
            for c in v["channels"]?.arrayValue ?? [] {
                lines.append("\(c["linked"]?.boolValue == true ? "✓" : "✗") \(t(c["channel"]))  (\((c["directions"]?.arrayValue ?? []).map(t).joined(separator: ", ")))")
                for e in c["handlers"]?.arrayValue ?? [] { lines.append("    handler \(pad(t(e["api"]), 22)) \(pad(t(e["process"]), 8)) \(loc(e))" + (e["target"]?.stringValue.map { "  → \($0)" } ?? "")) }
                for e in c["callers"]?.arrayValue ?? [] { lines.append("    caller  \(pad(t(e["api"]), 22)) \(pad(t(e["process"]), 8)) \(loc(e))") }
            }
            for e in v["dynamic_channels"]?.arrayValue ?? [] { lines.append("? \(t(e["channel_expression"]))  \(t(e["api"])) \(loc(e))") }
            for x in v["exposed"]?.arrayValue ?? [] {
                lines.append("exposed window.\(t(x["key"])) at \(loc(x)):")
                for m in x["members"]?.arrayValue ?? [] { lines.append("    \(t(m["name"])) → " + (m["channels"]?.arrayValue ?? []).map(t).joined(separator: ", ")) }
            }
            for s in v["sinks"]?.arrayValue ?? [] {
                lines.append("[\(t(s["severity"]))] \(pad(t(s["kind"]), 20)) \(loc(s))  \(t(s["message"]))  — \(t(s["location"]?["snippet"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct JSSource: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "source", abstract: "Beautified code of a file or module, or an original source from a source map.")
    @OptionGroup var common: JSCommon
    @Option(help: "File.") var file: String?
    @Option(help: "Module id, key or name.") var module: String?
    @Option(help: "Original source path from a source map.") var original: String?
    @Flag(help: "Do not beautify.") var raw = false
    @Option(help: "First line.") var startLine: Int = 1
    @Option(help: "Maximum lines.") var maxLines: Int = 20000
    func run() async throws {
        let ctx = await JSContext(common)
        var a: [String: JSONValue] = ["beautify": .bool(!raw), "start_line": .int(Int64(startLine)), "max_lines": .int(Int64(maxLines))]
        if let file { a["file"] = .string(file) }
        if let module { a["module"] = .string(module) }
        if let original { a["original"] = .string(original) }
        emit(await ctx.call("js_source", a), format: common.format) { v in t(v["text"]) }
    }
}

struct JSBeautify: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "beautify", abstract: "Print a beautified copy of one JavaScript file (no project analysis).")
    @Argument(help: "JavaScript file.") var file: String
    func run() async throws {
        guard let d = FileManager.default.contents(atPath: (file as NSString).expandingTildeInPath) else { Context.fail(.io("cannot read \(file)")) }
        print(JSBeautifierBridge.beautify(d), terminator: "")
    }
}
