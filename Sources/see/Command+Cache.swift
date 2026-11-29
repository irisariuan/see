import ArgumentParser
import Foundation
import Darwin
import SeeCore
import SeeTools

/// `see cache …`: browse a dyld shared cache and analyse one of its dylibs.
struct Cache: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "cache",
        abstract: "dyld shared cache: list images, describe the cache, analyse one dylib.",
        subcommands: [CacheList.self, CacheInfo.self, CacheAnalyze.self]
    )
}

struct CacheOptions: ParsableArguments {
    @Option(help: "dyld shared cache main file (default: this machine's system cache).") var cache: String?
    @Option(help: "Output format.") var format: OutputFormat = .text

    var args: [String: JSONValue] { cache.map { ["cache_path": .string($0)] } ?? [:] }
}

private func callTool(_ reg: ToolRegistry, _ name: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(name, arguments: args) } catch { Context.fail(error) }
}

/// Physical footprint of this process in MB (what Activity Monitor calls "Memory").
func footprintMB() -> Double {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
    }
    return kr == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : 0
}

struct CacheList: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List images in the cache.")
    @OptionGroup var opts: CacheOptions
    @Option(help: "Case-insensitive substring of the install name.") var filter: String?
    @Option(help: "Maximum results.") var limit: Int = 1000
    @Option(help: "Pagination cursor.") var cursor: String?
    @Flag(help: "Include symlink alias entries.") var aliases = false
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a = opts.args
        a["limit"] = .int(Int64(limit))
        a["include_aliases"] = .bool(aliases)
        if let filter { a["filter"] = .string(filter) }
        if let cursor { a["cursor"] = .string(cursor) }
        emit(await callTool(reg, "list_cache_images", a), format: opts.format, listKey: "images") { v in
            (v["images"]?.arrayValue ?? []).map { "\(pad(s($0["address"]), 13)) \(pad(s($0["subcache"]), 18)) \(s($0["path"]))" }.joined(separator: "\n")
        }
    }
}

struct CacheInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Describe the cache: header, subcaches and mappings.")
    @OptionGroup var opts: CacheOptions
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        emit(await callTool(reg, "shared_cache_info", opts.args), format: opts.format, listKey: "mappings") { v in
            var lines = [
                s(v["path"]),
                "  \(s(v["architecture"]))  uuid \(s(v["uuid"]))  \(s(v["platform"])) \(s(v["os_version"]))  format \(s(v["format_version"]))",
                "  base \(s(v["base_address"]))  \(s(v["unique_images"])) images (\(s(v["images"])) entries incl. aliases)",
                "  \(v["subcaches"]?.arrayValue?.count ?? 0) subcaches, slide info v\((v["slide_info_versions"]?.arrayValue ?? []).map { s($0) }.joined(separator: ",")), local symbols: \(s(v["local_symbols"]))",
                "",
                "  mappings:",
            ]
            for m in v["mappings"]?.arrayValue ?? [] {
                lines.append("    \(s(m["address"]))-\(pad(s(m["end"]), 12)) \(s(m["protection"])) \(pad(s(m["kind"]), 18)) \(pad(s(m["file"]), 26)) \(m["slide_info_version"].flatMap { $0.intValue.map { "slide v\($0)" } } ?? "")")
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct CacheAnalyze: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "analyze", abstract: "Open one cached dylib, auto-analyse it and print a summary.")
    @OptionGroup var opts: CacheOptions
    @Argument(help: "Install name or unique suffix (e.g. libsystem_c.dylib, AppKit).") var image: String
    @Option(help: "Also decompile this function (name or address).") var decompile: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Flag(help: "Do not load or save annotations.") var ephemeral = false
    func run() async throws {
        let ws = Workspace(projectsDirectory: ephemeral ? nil : Workspace.defaultProjectsDirectory)
        let reg = ToolRegistry(workspace: ws)
        var a = opts.args
        if let p = opts.cache { a["path"] = .string(p) }
        a.removeValue(forKey: "cache_path")
        a["cache_image"] = .string(image)
        let mem0 = footprintMB()
        let t0 = Date()
        let opened = await callTool(reg, "open_binary", a)
        let loadTime = Date().timeIntervalSince(t0)
        let memLoad = footprintMB()
        let id = s(opened.structured["binary_id"])
        guard let session = ws.session(id) else { Context.fail(.engine("open_binary returned no session")) }
        var lastPhase = ""
        while true {
            let st = session.program.status
            if st.phase.rawValue != lastPhase {
                FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(t0)))s] \(st.message)\n".utf8))
                lastPhase = st.phase.rawValue
            }
            if st.isComplete { break }
            if Date().timeIntervalSince(t0) > Double(timeout) { Context.fail(.timeout("analysis did not finish in \(timeout)s")) }
            try await Task.sleep(for: .milliseconds(20))
        }
        let total = Date().timeIntervalSince(t0)
        let memDone = footprintMB()
        var info = await callTool(reg, "binary_info", ["binary_id": .string(id)])
        if case .object(var o) = info.structured {
            o["load_seconds"] = .double((loadTime * 1000).rounded() / 1000)
            o["total_seconds"] = .double((total * 1000).rounded() / 1000)
            o["footprint_mb"] = .object(["before": .double(mem0.rounded()), "after_load": .double(memLoad.rounded()), "after_analysis": .double(memDone.rounded())])
            info.structured = .object(o)
        }
        emit(info, format: opts.format) { v in
            let an = v["analysis"]
            return """
            \(s(opened.structured["cache_image"]))  (from \(s(v["path"])))
              \(s(v["architecture"])) \(s(v["file_type"]))  uuid \(s(v["uuid"]))  \(s(v["platform"])) \(s(v["min_os"]))
              \(s(an?["message"]))
              \(s(v["symbols"])) symbols, \(s(v["imports"])) imports, \(s(v["objc_classes"])) ObjC classes, \(v["libraries"]?.arrayValue?.count ?? 0) libraries
              load \(String(format: "%.2f", loadTime))s, load+analysis \(String(format: "%.2f", total))s; footprint \(Int(mem0)) → \(Int(memLoad)) → \(Int(memDone)) MB
            """
        }
        if let fn = decompile {
            let out = await callTool(reg, "decompile", ["binary_id": .string(id), "address": .string(fn)])
            emit(out, format: opts.format) { v in s(v["code"]) }
        }
    }
}
