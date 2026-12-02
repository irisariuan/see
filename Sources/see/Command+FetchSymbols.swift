import ArgumentParser
import Foundation
import SeeCore
import SeeLoaders
import SeeTools

/// `see fetch-symbols <binary>` — download a PE's PDB (symsrv) or an ELF's debug info
/// (debuginfod) into the symbol cache and apply it. Wraps the fetch_symbols tool.
struct FetchSymbols: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "fetch-symbols",
        abstract: "Fetch a binary's PDB or ELF debug info from symbol servers and apply it.",
        discussion: """
        Servers come from --server, _NT_SYMBOL_PATH (PE) and DEBUGINFOD_URLS (ELF); nothing is \
        requested when none is set (only the cache is checked). Files are cached in \
        ~/Library/Caches/See/symbols (SEE_SYMBOL_CACHE or --cache to change it), where the pdb \
        and dwarf commands find them later.
        Examples:
          see fetch-symbols app.exe --server 'srv*~/symbols*https://msdl.microsoft.com/download/symbols'
          DEBUGINFOD_URLS=https://debuginfod.elfutils.org see fetch-symbols libfoo.so
        """
    )
    @Argument(help: "PE or ELF binary.") var file: String
    @Option(name: .customLong("server"), help: "Symbol server (_NT_SYMBOL_PATH entry for PE, debuginfod URL for ELF). Repeatable.")
    var servers: [String] = []
    @Flag(help: "Ignore _NT_SYMBOL_PATH and DEBUGINFOD_URLS.") var noEnvironment = false
    @Option(help: "Cache directory.") var cache: String?
    @Flag(help: "Only download; do not apply names.") var noApply = false
    @Option(help: "Seconds to wait for auto-analysis before applying.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        do { _ = try reg.workspace.open(path: file, options: LoadOptions(), analyze: !noApply) } catch { Context.fail(error) }
        if !noApply, let s = reg.workspace.session("b1") {
            let st = await reg.workspace.waitForAnalysis(s, timeout: TimeInterval(timeout))
            if !st.isComplete { Context.fail(.timeout("analysis of \(file) did not finish in \(timeout)s")) }
        }
        var a: [String: JSONValue] = ["binary_id": "b1", "use_environment": .bool(!noEnvironment), "apply": .bool(!noApply),
                                      "servers": .array(servers.map(JSONValue.string))]
        if let cache { a["cache_dir"] = .string(cache) }
        let out: ToolOutput
        do { out = try await reg.call("fetch_symbols", arguments: a) } catch { Context.fail(error) }
        emit(out, format: format, listKey: "attempts") { v in
            var lines = ["\(s(v["request"])): \(s(v["path"]))",
                         v["from_cache"]?.boolValue == true ? "source:  cache" : "source:  \(s(v["source"]))\(v["decompressed"]?.boolValue == true ? " (cabinet, extracted)" : "")"]
            if let f = v["functions_renamed"]?.intValue {
                lines.append("applied: renamed \(f) functions and \(v["globals_renamed"]?.intValue ?? 0) globals (\(v["already_named"]?.intValue ?? 0) already named)")
            }
            for t in v["attempts"]?.arrayValue ?? [] { lines.append("  \(s(t))") }
            return lines.joined(separator: "\n")
        }
    }
}
