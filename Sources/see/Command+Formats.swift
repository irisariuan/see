import ArgumentParser
import Foundation
import SeeCore
import SeeTools

private func callTool(_ reg: ToolRegistry, _ name: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(name, arguments: args) } catch { Context.fail(error) }
}

/// `see members FILE`: list the members of an archive, kernel collection or kernelcache.
struct Members: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "members",
        abstract: "List archive members (.a/.lib), kernel collection entries (MH_FILESET) or IMG4 kernelcache entries; open one with --member.")
    @Argument(help: "Container file.") var file: String
    @Option(help: "Slice of a universal static library.") var arch: String?
    @Option(help: "Substring filter.") var query: String?
    @Option(help: "Maximum results.") var limit: Int = 5000
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a: [String: JSONValue] = ["path": .string(file), "limit": .int(Int64(limit))]
        if let arch { a["arch"] = .string(arch) }
        if let query { a["query"] = .string(query) }
        emit(await callTool(reg, "list_members", a), format: format, listKey: "members") { v in
            var lines: [String] = []
            if let p = v["payload"]?.stringValue { lines.append("payload: \(p)") }
            for m in v["members"]?.arrayValue ?? [] {
                let where_ = m["address"]?.stringValue ?? s(m["offset"])
                var line = "\(pad(where_, 20)) \(pad(s(m["kind"]), 8)) \(pad("\(m["size"]?.intValue ?? 0)", 10)) \(s(m["name"]))"
                if let d = m["detail"]?.stringValue { line += "  — \(d)" }
                lines.append(line)
            }
            return lines.joined(separator: "\n")
        }
    }
}

/// `see wasm info|disasm`: WebAssembly modules (native decoder, no SLEIGH processor).
struct Wasm: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "wasm", abstract: "WebAssembly modules: sections, imports/exports, functions; native disassembly.",
        subcommands: [WasmInfo.self, WasmDisasm.self])
}

struct WasmInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Describe a module.")
    @Argument(help: ".wasm module.") var file: String
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        emit(await callTool(reg, "wasm_info", ["path": .string(file)]), format: format) { v in
            var lines: [String] = ["sections:"]
            for x in v["sections"]?.arrayValue ?? [] { lines.append("  \(pad(s(x["name"]), 12)) offset \(x["offset"]?.intValue ?? 0) size \(x["size"]?.intValue ?? 0)") }
            lines.append("imports:")
            for x in v["imports"]?.arrayValue ?? [] { lines.append("  \(pad(s(x["kind"]), 7)) \(s(x["module"])).\(s(x["name"])) \(s(x["detail"]))") }
            lines.append("exports:")
            for x in v["exports"]?.arrayValue ?? [] { lines.append("  \(pad(s(x["kind"]), 7)) \(s(x["name"])) = \(x["index"]?.intValue ?? 0)") }
            lines.append("functions:")
            for x in v["functions"]?.arrayValue ?? [] {
                lines.append("  \(pad("[\(x["index"]?.intValue ?? 0)]", 7)) \(pad(s(x["offset"]), 9)) \(s(x["name"])) \(s(x["signature"]))")
            }
            lines.append("data:")
            for x in v["data"]?.arrayValue ?? [] {
                lines.append("  [\(x["index"]?.intValue ?? 0)] \(s(x["mode"])) \(s(x["offset_expression"])) \(x["size"]?.intValue ?? 0) bytes \(s(x["name"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct WasmDisasm: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "disasm", abstract: "Disassemble one function (or all with --all).")
    @Argument(help: ".wasm module.") var file: String
    @Option(help: "Function name, funcN or index.") var function: String?
    @Flag(help: "Every defined function.") var all = false
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var names: [String] = []
        if all {
            let info = await callTool(reg, "wasm_info", ["path": .string(file), "limit": .int(20000)])
            names = (info.structured["functions"]?.arrayValue ?? []).map { "\($0["index"]?.intValue ?? 0)" }
        } else if let function { names = [function] } else {
            throw ValidationError("pass --function NAME or --all")
        }
        for n in names {
            emit(await callTool(reg, "wasm_disassemble", ["path": .string(file), "function": .string(n), "limit": .int(100000)]), format: format) { v in
                var lines = ["\(s(v["name"])) \(s(v["signature"]))"]
                for i in v["instructions"]?.arrayValue ?? [] {
                    lines.append("  \(pad(s(i["offset"]), 9)) \(String(repeating: "  ", count: Int(i["depth"]?.intValue ?? 0)))\(s(i["text"]))")
                }
                return lines.joined(separator: "\n") + "\n"
            }
        }
    }
}

/// `see detect-base FILE --language thumb`: rank load addresses for a raw firmware image.
struct DetectBase: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "detect-base",
        abstract: "Rank likely base addresses of a raw firmware blob (pointers to strings and prologues, Cortex-M vector tables).")
    @Argument(help: "Raw image.") var file: String
    @Option(help: "Processor: short name (thumb, mips, ppc, …) or SLEIGH language id. See `see languages`.") var language: String
    @Option(help: "Granularity of candidate bases (power of two, default 0x1000).") var alignment: String?
    @Option(help: "Maximum candidates.") var limit: Int = 10
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a: [String: JSONValue] = ["path": .string(file), "language": .string(language), "limit": .int(Int64(limit))]
        if let alignment { a["alignment"] = .string(alignment) }
        emit(await callTool(reg, "detect_base", a), format: format, listKey: "candidates") { v in
            var lines = ["\(v["strings"]?.intValue ?? 0) strings, \(v["prologues"]?.intValue ?? 0) prologues, \(v["pointers"]?.intValue ?? 0) pointer values; alignment \(s(v["alignment"]))"]
            for c in v["candidates"]?.arrayValue ?? [] {
                let notes = (c["notes"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: "; ")
                lines.append("\(pad(s(c["base"]), 20)) score \(pad("\(c["score"]?.intValue ?? 0)", 6)) \(notes)")
            }
            if let best = v["candidates"]?.arrayValue?.first { lines.append("open with: see analyze \(file) --language \(language) --base \(s(best["base"]))") }
            return lines.joined(separator: "\n")
        }
    }
}

/// `see pe-info`: resources, version info, load config (CFG/SEH), ARM64EC metadata, bound and
/// delay imports, TLS callbacks and the Rich header of a PE image.
struct PEInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "pe-info", abstract: "Decode PE metadata: resources, version info, load config, Rich header.")
    @Argument(help: "PE image (.exe, .dll, .sys).") var file: String
    @Option(help: "Maximum entries per list.") var limit: Int = 50
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        emit(await callTool(reg, "pe_info", ["path": .string(file), "limit": .int(Int64(limit))]), format: format) { v in
            var lines: [String] = ["characteristics: " + (v["dll_characteristics"]?.arrayValue ?? []).map { s($0) }.joined(separator: " ")]
            if let vi = v["version_info"] {
                lines.append("version: file \(s(vi["file_version"])) product \(s(vi["product_version"]))")
                for (k, x) in (vi["strings"]?.objectValue ?? [:]).sorted(by: { $0.key < $1.key }) { lines.append("  \(pad(k, 18)) \(s(x))") }
            }
            if let r = v["rich_header"] {
                lines.append("rich header (checksum \(r["checksum_valid"]?.boolValue == true ? "ok" : "mismatch")):")
                for e in r["entries"]?.arrayValue ?? [] {
                    lines.append("  \(pad(e["product"]?.stringValue ?? "id \(e["product_id"]?.intValue ?? 0)", 18)) build \(e["build"]?.intValue ?? 0) ×\(e["count"]?.intValue ?? 0)")
                }
            }
            if let lc = v["load_config"] {
                lines.append("load config: cookie \(s(lc["security_cookie"])), \(lc["guard_cf_function_count"]?.intValue ?? 0) CFG targets, flags " +
                             (lc["guard_flags"]?.arrayValue ?? []).map { s($0) }.joined(separator: " "))
            }
            if let h = v["hybrid"] {
                lines.append("\(s(h["kind"])) code ranges:")
                for r in h["code_ranges"]?.arrayValue ?? [] { lines.append("  \(s(r["start"]))-\(s(r["end"])) \(s(r["kind"]))") }
            }
            for b in v["bound_imports"]?.arrayValue ?? [] { lines.append("bound: \(s(b["dll"]))") }
            for d in v["delay_imports"]?.arrayValue ?? [] { lines.append("delay: \(s(d["dll"])) (\(d["count"]?.intValue ?? 0) functions)") }
            for t in v["tls_callbacks"]?.arrayValue ?? [] { lines.append("tls callback: \(s(t))") }
            lines.append("resources (\(v["resource_count"]?.intValue ?? 0)):")
            for r in v["resources"]?.arrayValue ?? [] {
                lines.append("  \(pad(s(r["type"]), 14)) \(pad(s(r["name"]), 12)) lang \(r["language"]?.intValue ?? 0) \(s(r["address"])) \(r["size"]?.intValue ?? 0) bytes")
            }
            if let m = v["manifest"]?.stringValue { lines.append("manifest:\n" + m) }
            return lines.joined(separator: "\n")
        }
    }
}
