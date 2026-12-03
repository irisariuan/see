import ArgumentParser
import Foundation
import SeeCore
import SeeLoaders
import SeeTools

/// `see pdb info|symbols|types|apply|import-type` — PDB debug info for PE binaries. Thin
/// wrappers over the pdb_* tools.
struct Pdb: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "pdb",
        abstract: "Read a PE binary's PDB (found next to it or given with --pdb) and apply it to the analysis.",
        subcommands: [PdbInfo.self, PdbSymbols.self, PdbLine.self, PdbTypes.self, PdbApply.self, PdbImportType.self]
    )
}

struct PdbOptions: ParsableArguments {
    @Argument(help: "PE binary to read.") var file: String
    @Option(help: "PDB file (default: the CodeView file name or <binary>.pdb next to the binary).") var pdb: String?
    @Flag(help: "Accept a PDB whose GUID/age does not match the binary.") var allowMismatch = false
    @Option(help: "Load address (hex) to rebase the image to.") var base: String?
    @Option(help: "Output format.") var format: OutputFormat = .text

    var pdbArgs: [String: JSONValue] {
        var a: [String: JSONValue] = ["binary_id": "b1"]
        if let pdb { a["pdb_path"] = .string(pdb) }
        if allowMismatch { a["allow_mismatch"] = true }
        return a
    }

    /// Opens the binary in a fresh workspace (handle "b1"); waits for analysis when asked.
    func open(waitSeconds: Int? = nil, persist: Bool = false) async -> ToolRegistry {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: persist ? Workspace.defaultProjectsDirectory : nil))
        var options = LoadOptions()
        if let base {
            guard let b = AddressParser.parse(base) else { Context.fail(.invalidArgument(field: "base", message: "expected hex address")) }
            options.rawBase = b
        }
        do { _ = try reg.workspace.open(path: file, options: options, analyze: waitSeconds != nil) } catch { Context.fail(error) }
        if let waitSeconds, let s = reg.workspace.session("b1") {
            let start = Date()
            let st = await reg.workspace.waitForAnalysis(s, timeout: TimeInterval(waitSeconds))
            if !st.isComplete { Context.fail(.timeout("analysis of \(file) did not finish in \(waitSeconds)s")) }
            FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(start)))s] analysed: \(st.functionCount) functions\n".utf8))
        }
        return reg
    }
}

private func call(_ reg: ToolRegistry, _ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(tool, arguments: args) } catch { Context.fail(error) }
}

private func int(_ v: JSONValue?) -> Int { v?.intValue ?? 0 }

struct PdbInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "PDB location, GUID/age match, counts and modules.")
    @OptionGroup var opts: PdbOptions
    @Option(help: "Maximum modules to list.") var limit: Int = 50

    func run() async throws {
        let reg = await opts.open()
        var a = opts.pdbArgs
        a["limit"] = .int(Int64(limit))
        let out = await call(reg, "pdb_info", a)
        emit(out, format: opts.format, listKey: "modules") { v in
            let match: String
            switch v["matches"]?.boolValue {
            case true?: match = " (matches binary)"
            case false?: match = " (MISMATCH: binary \(s(v["binary_guid"])) age \(int(v["binary_age"])))"
            default: match = ""
            }
            var lines = ["pdb:      \(s(v["pdb_path"]))",
                         "guid:     \(s(v["guid"])) age \(int(v["age"]))\(match)",
                         "msf:      block size \(int(v["block_size"])), \(int(v["streams"])) streams, machine \(s(v["machine"]))",
                         "symbols:  \(int(v["functions"])) procedures, \(int(v["globals"])) data, \(int(v["publics"])) publics, \(int(v["types"])) types",
                         "modules:  \(int(v["module_count"]))"]
            for m in v["modules"]?.arrayValue ?? [] { lines.append("  \(pad(String(int(m["index"])), 5)) \(s(m["name"]))") }
            for d in v["diagnostics"]?.arrayValue ?? [] { lines.append("  ! \(s(d))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct PdbSymbols: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "symbols", abstract: "Procedures, data symbols or publics.")
    @OptionGroup var opts: PdbOptions
    @Option(help: "function, global, public, thunk, constant or udt.") var kind: String = "function"
    @Option(help: "Name substring filter.") var filter: String?
    @Option(help: "Exact name, looked up in the PDB's hash tables (any kind).") var name: String?
    @Option(help: "Only the procedure containing this address.") var address: String?
    @Option(help: "Maximum symbols.") var limit: Int = 200
    @Option(help: "Pagination cursor.") var cursor: String?

    func run() async throws {
        let reg = await opts.open()
        var a = opts.pdbArgs
        a["kind"] = .string(kind)
        a["limit"] = .int(Int64(limit))
        if let filter { a["filter"] = .string(filter) }
        if let address { a["address"] = .string(address) }
        if let cursor { a["cursor"] = .string(cursor) }
        if let name {
            a["name"] = .string(name)
            let out = await call(reg, "pdb_symbols", a)
            emit(out, format: opts.format) { v in
                (v["symbols"]?.arrayValue ?? []).map { x in
                    let sym = x["symbol"] ?? x
                    return "\(pad(s(x["kind"]), 9)) \(pad(s(sym["address"]), 14)) \(s(sym["name"]))"
                }.joined(separator: "\n")
            }
            return
        }
        let out = await call(reg, "pdb_symbols", a)
        emit(out, format: opts.format, listKey: "symbols") { v in
            var lines: [String] = []
            for x in v["symbols"]?.arrayValue ?? [] {
                switch s(v["kind"]) {
                case "function": lines.append("\(pad(s(x["address"]), 14)) \(pad(String(int(x["size"])), 6)) \(s(x["signature"]))")
                case "global": lines.append("\(pad(s(x["address"]), 14)) \(pad(s(x["type"]), 24)) \(s(x["name"]))")
                default: lines.append("\(pad(s(x["address"]), 14)) \(pad(s(x["undecorated"]), 32)) \(s(x["name"]))")
                }
            }
            lines.append("\(int(v["returned"])) of \(int(v["total"])) symbols")
            return lines.joined(separator: "\n")
        }
    }
}

struct PdbLine: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "line", abstract: "Source line of an address, or the addresses of file:line.")
    @OptionGroup var opts: PdbOptions
    @Argument(help: "An address (hex), or file:line (file is a path suffix).") var query: String

    func run() async throws {
        let reg = await opts.open()
        var a = opts.pdbArgs
        if let colon = query.lastIndex(of: ":"), let line = Int(query[query.index(after: colon)...]) {
            a["file"] = .string(String(query[..<colon]))
            a["line"] = .int(Int64(line))
        } else {
            a["address"] = .string(query)
        }
        let out = await call(reg, "pdb_line", a)
        emit(out, format: opts.format) { v in
            if let addrs = v["addresses"]?.arrayValue { return addrs.map { s($0) }.joined(separator: "\n") }
            return "\(s(v["file"])):\(int(v["line"])) \(s(v["function"]))"
        }
    }
}

struct PdbTypes: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "types", abstract: "List types, or dump one type's layout (--name / --id).")
    @OptionGroup var opts: PdbOptions
    @Option(help: "Name substring filter.") var filter: String?
    @Option(help: "Only this kind (structure, class, union, enumeration, pointer, ...).") var kind: String?
    @Option(help: "Dump the layout of the type with this exact name.") var name: String?
    @Option(help: "Dump the layout of the type with this index (0x1004).") var id: String?
    @Flag(help: "Include forward references and helper records.") var all = false
    @Option(help: "Maximum types.") var limit: Int = 200
    @Option(help: "Pagination cursor.") var cursor: String?

    func run() async throws {
        let reg = await opts.open()
        var a = opts.pdbArgs
        if let filter { a["filter"] = .string(filter) }
        if let kind { a["kind"] = .string(kind) }
        if let name { a["name"] = .string(name) }
        if let id { a["id"] = .string(id) }
        if all { a["all"] = true }
        a["limit"] = .int(Int64(limit))
        if let cursor { a["cursor"] = .string(cursor) }
        let out = await call(reg, "pdb_types", a)
        emit(out, format: opts.format, listKey: "types") { v in
            if let t = v["type"] { return s(t["layout"]) }
            var lines: [String] = []
            for t in v["types"]?.arrayValue ?? [] {
                let size = t["byte_size"].flatMap { $0 == .null ? nil : $0.intValue }.map { "size \($0)" } ?? ""
                lines.append("\(pad(s(t["id"]), 10)) \(pad(s(t["kind"]), 12)) \(pad(s(t["spelling"]), 40)) \(size)")
            }
            lines.append("\(int(v["returned"])) of \(int(v["total"])) types")
            return lines.joined(separator: "\n")
        }
    }
}

struct PdbImportType: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "import-type", abstract: "Save a PDB type and its dependencies to the project.")
    @OptionGroup var opts: PdbOptions
    @Argument(help: "Type index from see pdb types (0x1004), or a type name.") var id: String

    func run() async throws {
        let reg = await opts.open(persist: true)
        var args = opts.pdbArgs
        if id.lowercased().hasPrefix("0x") { args["id"] = .string(id) } else { args["name"] = .string(id) }
        let out = await call(reg, "pdb_import_type", args)
        reg.workspace.session("b1")?.store?.flush()
        emit(out, format: opts.format, listKey: "types") { value in
            (value["types"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: "\n")
        }
    }
}

struct PdbApply: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "apply", abstract: "Name unnamed functions and globals from the PDB.")
    @OptionGroup var opts: PdbOptions
    @Flag(help: "Report without renaming.") var dryRun = false
    @Flag(help: "Ignore S_PUB32 public names.") var noPublics = false
    @Flag(help: "Define functions at PDB procedures the analysis missed.") var defineFunctions = false
    @Flag(help: "Persist the renames to the binary's project annotations.") var save = false
    @Option(help: "Maximum items to print.") var limit: Int = 100
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600

    func run() async throws {
        let reg = await opts.open(waitSeconds: timeout, persist: save)
        var a = opts.pdbArgs
        a["dry_run"] = .bool(dryRun)
        a["publics"] = .bool(!noPublics)
        a["define_functions"] = .bool(defineFunctions)
        a["limit"] = .int(Int64(limit))
        let out = await call(reg, "pdb_apply", a)
        if save, let s = reg.workspace.session("b1") { s.store?.flush() }
        emit(out, format: opts.format, listKey: "items") { v in
            let verb = v["dry_run"]?.boolValue == true ? "would rename" : "renamed"
            var lines = ["PDB \(s(v["pdb_path"]))" + (v["matches"]?.boolValue == true ? " (GUID/age match)" : ""),
                         "functions: \(verb) \(int(v["functions_renamed"])) of \(int(v["functions_in_pdb"]))  (already named \(int(v["functions_already_named"])), name taken \(int(v["functions_name_taken"])), not in image \(int(v["functions_not_in_image"])), unknown to analysis \(int(v["functions_unknown_to_analysis"])), defined \(int(v["functions_defined"])))",
                         "globals:   \(verb) \(int(v["globals_renamed"])) of \(int(v["globals_in_pdb"]))  (already named \(int(v["globals_already_named"])), name taken \(int(v["globals_name_taken"])), not in image \(int(v["globals_not_in_image"])))"]
            for i in v["items"]?.arrayValue ?? [] where s(i["status"]) != "already_named" {
                lines.append("  \(pad(s(i["address"]), 14)) \(pad(s(i["kind"]), 8)) \(pad(s(i["source"]), 6)) \(pad(s(i["status"]), 13)) \(s(i["previous_name"])) → \(s(i["name"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}
