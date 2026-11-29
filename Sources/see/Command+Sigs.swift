import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see sigs create|apply|info` — function signatures (FunctionID/FLIRT-style). Thin wrappers over
/// the signatures_* tools.
struct Sigs: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "sigs",
        abstract: "Create, apply and inspect function signature databases (.seesig).",
        subcommands: [SigsCreate.self, SigsApply.self, SigsInfo.self]
    )
}

/// Opens binaries in an ephemeral workspace and waits for analysis.
private func openAnalysed(_ files: [String], arch: String?, timeout: Int, persist: Bool = false) async -> (ToolRegistry, [String]) {
    let reg = ToolRegistry(workspace: persist ? Workspace() : Workspace(projectsDirectory: nil))
    var ids: [String] = []
    for f in files {
        var a: [String: JSONValue] = ["path": .string(f)]
        if let arch { a["arch"] = .string(arch) }
        do {
            let out = try await reg.call("open_binary", arguments: a)
            guard let id = out.structured["binary_id"]?.stringValue else { Context.fail(.engine("open_binary returned no binary_id")) }
            ids.append(id)
        } catch { Context.fail(error) }
    }
    let start = Date()
    for id in ids {
        guard let s = reg.workspace.session(id) else { continue }
        let st = await reg.workspace.waitForAnalysis(s, timeout: TimeInterval(timeout))
        if !st.isComplete { Context.fail(.timeout("analysis of \(s.path) did not finish in \(timeout)s")) }
        FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(start)))s] analysed \(s.path): \(st.functionCount) functions\n".utf8))
    }
    return (reg, ids)
}

private func call(_ reg: ToolRegistry, _ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(tool, arguments: args) } catch { Context.fail(error) }
}

struct SigsCreate: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "create", abstract: "Build or extend a .seesig database from binaries with symbols.")
    @Argument(help: "Binaries with real symbols.") var files: [String]
    @Option(name: [.short, .long], help: "Output .seesig path (extended if it exists).") var output: String
    @Option(help: "Library name recorded with each signature.") var library: String
    @Option(help: "Library version.") var version: String = ""
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Skip functions with fewer instructions.") var minInstructions: Int = 5
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let (reg, ids) = await openAnalysed(files, arch: arch, timeout: timeout)
        let out = await call(reg, "signatures_create", [
            "binary_ids": .array(ids.map { .string($0) }), "output": .string(output), "library": .string(library),
            "version": .string(version), "min_instructions": .int(Int64(minInstructions)),
        ])
        emit(out, format: format) { v in
            """
            \(s(v["path"]))
              functions \(v["functions"]?.intValue ?? 0)  hashed \(v["signatures"]?.intValue ?? 0)  added \(v["added"]?.intValue ?? 0)
              skipped: unnamed \(v["skipped_unnamed"]?.intValue ?? 0), small \(v["skipped_small"]?.intValue ?? 0)
              database: \(v["database_functions"]?.intValue ?? 0) signatures, \(v["ambiguous"]?.intValue ?? 0) ambiguous
            """
        }
    }
}

struct SigsApply: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "apply", abstract: "Name unnamed functions in a binary from a .seesig database.")
    @Argument(help: "Binary to identify functions in.") var file: String
    @Option(name: [.short, .long], help: "Signature database (.seesig).") var sigs: String
    @Flag(help: "Report matches without renaming.") var dryRun = false
    @Option(help: "Minimum confidence to apply (0…1).") var minConfidence: Double = 0.5
    @Flag(help: "Also match functions that already have names (verification).") var includeNamed = false
    @Flag(help: "Persist the renames to the binary's project annotations.") var save = false
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Maximum matches to print.") var limit: Int = 200
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        // --save opens in the default workspace so renames reach the project store.
        let (reg, ids) = await openAnalysed([file], arch: arch, timeout: timeout, persist: save)
        let id = ids[0]
        let out = await call(reg, "signatures_apply", [
            "binary_id": .string(id), "path": .string(sigs), "dry_run": .bool(dryRun),
            "min_confidence": .double(minConfidence), "include_named": .bool(includeNamed), "limit": .int(Int64(limit)),
        ])
        if save, let s = reg.workspace.session(id) { s.store?.flush() }
        emit(out, format: format, listKey: "matches") { v in
            var lines = ["\(v["dry_run"]?.boolValue == true ? "would rename" : "renamed") \(v["applied"]?.intValue ?? 0) of \(v["considered"]?.intValue ?? 0) functions"
                + "  (ambiguous \(v["ambiguous"]?.intValue ?? 0), below threshold \(v["below_threshold"]?.intValue ?? 0))"]
            for m in v["matches"]?.arrayValue ?? [] {
                let conf = String(format: "%.2f", { if case .double(let d)? = m["confidence"] { return d }; return 0 }())
                lines.append("  \(pad(s(m["address"]), 14)) \(conf) \(pad(s(m["status"]), 15)) \(s(m["previous_name"])) → \(s(m["name"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct SigsInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Show statistics for a .seesig database, optionally merging others into it.")
    @Argument(help: "Signature database (.seesig).") var path: String
    @Option(name: .long, help: "Merge this database into PATH first (repeatable).") var merge: [String] = []
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var out = await call(reg, "signatures_info", ["path": .string(path)].merging(merge.first.map { ["merge_from": .string($0)] } ?? [:]) { a, _ in a })
        for m in merge.dropFirst() { out = await call(reg, "signatures_info", ["path": .string(path), "merge_from": .string(m)]) }
        emit(out, format: format) { v in
            var lines = ["\(s(v["path"]))  format \(v["format_version"]?.intValue ?? 0)  \(v["file_size"]?.intValue ?? 0) bytes",
                         "  \(v["functions"]?.intValue ?? 0) signatures, \(v["unique_full_hashes"]?.intValue ?? 0) distinct full hashes, \(v["ambiguous"]?.intValue ?? 0) ambiguous"]
            for l in v["libraries"]?.arrayValue ?? [] {
                lines.append("  \(pad(s(l["name"]) + (s(l["version"]).isEmpty ? "" : " " + s(l["version"])), 30)) \(pad(s(l["architecture"]), 8)) \(l["functions"]?.intValue ?? 0)")
            }
            return lines.joined(separator: "\n")
        }
    }
}
