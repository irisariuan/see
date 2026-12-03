import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see import-analysis` / `see export-analysis`: interchange with Ghidra, IDA, Binary Ninja
/// and BinDiff (docs/interop.md). Thin wrappers over the import_analysis / export_analysis tools.
struct ImportAnalysis: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "import-analysis",
        abstract: "Import names, comments, bookmarks, types, prototypes and data from a Ghidra XML, IDC, .idb/.i64 or .bndb file.",
        discussion: "Imported annotations are saved to the binary's project (unless --ephemeral) as one undoable edit."
    )
    @OptionGroup var common: Common
    @Argument(help: "File to import (.xml, .idc, .idb, .i64, .bndb).") var input: String
    @Option(name: .customLong("as"), help: "Input format: \(InteropFormat.allCases.filter(\.canImport).map(\.rawValue).joined(separator: ", ")) (default: detected).")
    var inputFormat: String?
    @Option(help: "Image base the input's addresses are relative to (hex).") var sourceBase: String?
    @Flag(help: "Do not rebase addresses to this binary's image base.") var noRebase = false
    @Flag(help: "Keep existing user names, comments and prototypes.") var keepExisting = false
    @Option(help: "Only these categories (comma-separated): names, comments, bookmarks, types, prototypes, data, functions.") var include: String?
    @Flag(help: "Parse and report counts without changing anything.") var dryRun = false

    func run() async throws {
        let ctx = try await Context(common)
        var a: [String: JSONValue] = ["path": .string(input), "rebase": .bool(!noRebase), "overwrite": .bool(!keepExisting), "dry_run": .bool(dryRun)]
        if let inputFormat { a["format"] = .string(inputFormat) }
        if let sourceBase { a["source_base"] = .string(sourceBase) }
        if let include { a["include"] = .array(include.split(separator: ",").map { .string($0.trimmingCharacters(in: .whitespaces)) }) }
        let out = await ctx.call("import_analysis", a)
        ctx.session.store?.flush()
        emit(out, format: common.format) { v in
            var lines = [out.summary]
            if let d = v["rebase_delta"]?.intValue, d != 0 { lines.append("rebased by \(d >= 0 ? "+" : "-")0x\(String(d.magnitude, radix: 16))") }
            for w in v["warnings"]?.arrayValue ?? [] { lines.append("  ! \(s(w))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct ExportAnalysis: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "export-analysis",
        abstract: "Export the analysis as BinExport (BinDiff), Ghidra XML, an IDC script or an IDAPython script."
    )
    @OptionGroup var common: Common
    @Argument(help: "Output file (.BinExport, .xml, .idc, .py).") var output: String
    @Option(name: .customLong("as"), help: "Output format: \(InteropFormat.allCases.filter(\.canExport).map(\.rawValue).joined(separator: ", ")) (default: from the extension).")
    var outputFormat: String?
    @Flag(help: "Also export loader/analysis names of data addresses.") var allNames = false

    func run() async throws {
        let ctx = try await Context(common)
        var a: [String: JSONValue] = ["path": .string(output), "all_names": .bool(allNames)]
        if let outputFormat { a["format"] = .string(outputFormat) }
        let out = await ctx.call("export_analysis", a)
        emit(out, format: common.format) { _ in out.summary }
    }
}
