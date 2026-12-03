import ArgumentParser
import Foundation
import SeeCore
import SeeLoaders
import SeeTools

/// `see dwarf info|functions|types|line|apply` — DWARF debug info (embedded or dSYM). Thin
/// wrappers over the dwarf_* / source_line tools.
struct Dwarf: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "dwarf",
        abstract: "Read DWARF debug info (embedded or from a dSYM) and apply it to the analysis.",
        subcommands: [DwarfInfo.self, DwarfFunctions.self, DwarfTypes.self, DwarfLine.self, DwarfApply.self, DwarfImportType.self]
    )
}

struct DwarfOptions: ParsableArguments {
    @Argument(help: "Binary (or object file / DWARF file) to read.") var file: String
    @Option(help: "dSYM bundle or DWARF file (default: embedded DWARF, then <binary>.dSYM next to it).") var dsym: String?
    @Flag(help: "Accept a dSYM whose UUID does not match the binary.") var allowUuidMismatch = false
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Output format.") var format: OutputFormat = .text

    var dwarfArgs: [String: JSONValue] {
        var a: [String: JSONValue] = ["binary_id": "b1"]
        if let dsym { a["dsym_path"] = .string(dsym) }
        if allowUuidMismatch { a["allow_uuid_mismatch"] = true }
        return a
    }

    /// Opens the binary in a fresh workspace (handle "b1"); waits for analysis when asked.
    func open(waitSeconds: Int? = nil, persist: Bool = false) async -> ToolRegistry {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: persist ? Workspace.defaultProjectsDirectory : nil))
        var a: [String: JSONValue] = ["path": .string(file)]
        if let arch { a["arch"] = .string(arch) }
        if waitSeconds == nil {
            // Read-only commands need no auto-analysis.
            var options = LoadOptions()
            if let arch {
                guard let a = CPUArchitecture(rawValue: arch) else { Context.fail(.invalidArgument(field: "arch", message: "unknown architecture")) }
                options.architecture = a
            }
            do { _ = try reg.workspace.open(path: file, options: options, analyze: false) } catch { Context.fail(error) }
            return reg
        }
        do { _ = try await reg.call("open_binary", arguments: a) } catch { Context.fail(error) }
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

struct DwarfInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Debug info source, sections, compile units and counts.")
    @OptionGroup var opts: DwarfOptions
    @Flag(help: "Skip the full DIE parse (no function/type counts).") var noCounts = false
    @Option(help: "Maximum units to list.") var limit: Int = 50

    func run() async throws {
        let reg = await opts.open()
        var a = opts.dwarfArgs
        a["counts"] = .bool(!noCounts)
        a["limit"] = .int(Int64(limit))
        let out = await call(reg, "dwarf_info", a)
        emit(out, format: opts.format, listKey: "units") { v in
            var lines = ["source:   \(s(v["source"])) \(s(v["path"]))",
                         "uuid:     \(s(v["uuid"]))" + (v["uuid_match"].map { m in m == .null ? "" : (m.boolValue == true ? " (matches binary)" : " (MISMATCH: binary \(s(v["binary_uuid"])))") } ?? ""),
                         "units:    \(int(v["unit_count"]))  versions \((v["versions"]?.arrayValue ?? []).map(s).joined(separator: ","))  languages \((v["languages"]?.arrayValue ?? []).map(s).joined(separator: ", "))"]
            if v["functions"] != nil {
                lines.append("parsed:   \(int(v["functions"])) functions, \(int(v["globals"])) globals, \(int(v["types"])) types (\(int(v["canonical_types"])) distinct) in \(s(v["parse_seconds"]))s")
            }
            let secs = (v["sections"]?.objectValue ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key)=\(int($0.value))" }
            lines.append("sections: " + secs.joined(separator: " "))
            for u in v["units"]?.arrayValue ?? [] {
                lines.append("  \(pad(s(u["offset"]), 10)) v\(int(u["version"])) \(pad(s(u["language"]), 8)) \(s(u["name"]))  [\(s(u["producer"]))]")
            }
            for d in v["diagnostics"]?.arrayValue ?? [] { lines.append("  ! \(s(d["unit_offset"])): \(s(d["message"]))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct DwarfFunctions: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "functions", abstract: "Functions with parameters, locals and ranges.")
    @OptionGroup var opts: DwarfOptions
    @Option(help: "Name substring filter.") var filter: String?
    @Option(help: "Only the function containing this address.") var address: String?
    @Flag(help: "Omit parameters, locals and inlined calls.") var brief = false
    @Option(help: "Maximum functions.") var limit: Int = 100
    @Option(help: "Pagination cursor.") var cursor: String?

    func run() async throws {
        let reg = await opts.open()
        var a = opts.dwarfArgs
        a["details"] = .bool(!brief)
        a["limit"] = .int(Int64(limit))
        if let filter { a["filter"] = .string(filter) }
        if let address { a["address"] = .string(address) }
        if let cursor { a["cursor"] = .string(cursor) }
        let out = await call(reg, "dwarf_functions", a)
        emit(out, format: opts.format, listKey: "functions") { v in
            var lines: [String] = []
            for f in v["functions"]?.arrayValue ?? [] {
                let decl = s(f["decl_file"]).isEmpty ? "" : "  \((s(f["decl_file"]) as NSString).lastPathComponent):\(int(f["decl_line"]))"
                lines.append("\(pad(s(f["low_pc"]) + "-" + s(f["high_pc"]), 26)) \(s(f["signature"]))\(decl)")
                for p in f["parameters"]?.arrayValue ?? [] {
                    lines.append("    param \(pad(s(p["name"]), 16)) \(pad(s(p["type"]), 24)) \(s(p["location"]?["text"]))")
                }
                for l in f["locals"]?.arrayValue ?? [] {
                    lines.append("    local \(pad(s(l["name"]), 16)) \(pad(s(l["type"]), 24)) \(s(l["location"]?["text"]))")
                }
                for i in f["inlined_calls"]?.arrayValue ?? [] {
                    let indent = String(repeating: " ", count: max(0, int(i["depth"]) - 1) * 2)
                    lines.append("    inlined \(indent)\(s(i["name"]))  \((s(i["call_file"]) as NSString).lastPathComponent):\(int(i["call_line"]))")
                    for (kind, key) in [("param", "parameters"), ("local", "locals")] {
                        for v in i[key]?.arrayValue ?? [] {
                            lines.append("      \(indent)\(kind) \(pad(s(v["name"]), 14)) \(pad(s(v["type"]), 24)) \(s(v["location"]?["text"]))")
                        }
                    }
                }
            }
            lines.append("\(int(v["returned"])) of \(int(v["total"])) functions")
            return lines.joined(separator: "\n")
        }
    }
}

struct DwarfTypes: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "types", abstract: "List types, or dump one type's layout (--name / --id).")
    @OptionGroup var opts: DwarfOptions
    @Option(help: "Name substring filter.") var filter: String?
    @Option(help: "Only this kind (structure, union, enumeration, typedef, base, ...).") var kind: String?
    @Option(help: "Dump the layout of the type with this exact name.") var name: String?
    @Option(help: "Dump the layout of the type with this id (t0x…).") var id: String?
    @Flag(help: "Include per-unit duplicates and declarations.") var all = false
    @Option(help: "Maximum types.") var limit: Int = 200
    @Option(help: "Pagination cursor.") var cursor: String?

    func run() async throws {
        let reg = await opts.open()
        var a = opts.dwarfArgs
        if let filter { a["filter"] = .string(filter) }
        if let kind { a["kind"] = .string(kind) }
        if let name { a["name"] = .string(name) }
        if let id { a["id"] = .string(id) }
        if all { a["all"] = true }
        a["limit"] = .int(Int64(limit))
        if let cursor { a["cursor"] = .string(cursor) }
        let out = await call(reg, "dwarf_types", a)
        emit(out, format: opts.format, listKey: "types") { v in
            if let t = v["type"] { return s(t["layout"]) }
            var lines: [String] = []
            for t in v["types"]?.arrayValue ?? [] {
                let size = t["byte_size"].flatMap { $0 == .null ? nil : $0.intValue }.map { "size \($0)" } ?? ""
                lines.append("\(pad(s(t["id"]), 12)) \(pad(s(t["kind"]), 12)) \(pad(s(t["spelling"]), 40)) \(size)")
            }
            lines.append("\(int(v["returned"])) of \(int(v["total"])) types")
            return lines.joined(separator: "\n")
        }
    }
}

struct DwarfLine: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "line", abstract: "Address → file:line, or --file/--line → addresses.")
    @OptionGroup var opts: DwarfOptions
    @Argument(help: "Address (hex) or symbol.") var address: String?
    @Option(name: .customLong("source"), help: "Source file (path or suffix) for a reverse lookup.") var sourceFile: String?
    @Option(help: "Line number for a reverse lookup.") var line: Int?

    func run() async throws {
        let reg = await opts.open()
        var a = opts.dwarfArgs
        if let sourceFile {
            guard let line else { throw ValidationError("--source needs --line") }
            a["file"] = .string(sourceFile)
            a["line"] = .int(Int64(line))
        } else {
            guard let address else { throw ValidationError("pass an address, or --source and --line") }
            a["address"] = .string(address)
        }
        let out = await call(reg, "source_line", a)
        emit(out, format: opts.format, listKey: "addresses") { v in
            if let addrs = v["addresses"]?.arrayValue {
                return (["\(s(v["file"])):\(int(v["line"])) (\((v["matched_files"]?.arrayValue ?? []).map(s).joined(separator: ", ")))"]
                        + addrs.map { "  \(pad(s($0["address"]), 14)) \(s($0["function"]))" }).joined(separator: "\n")
            }
            if v["found"]?.boolValue != true { return "\(s(v["address"])): no line info" }
            return "\(s(v["address"])) \(s(v["file"])):\(int(v["line"])):\(int(v["column"]))" + (s(v["function"]).isEmpty ? "" : "  in \(s(v["function"]))")
        }
    }
}

struct DwarfImportType: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "import-type", abstract: "Save a DWARF type and its dependencies to the project.")
    @OptionGroup var opts: DwarfOptions
    @Argument(help: "Type ID from see dwarf types.") var id: String

    func run() async throws {
        let reg = await opts.open(persist: true)
        var args = opts.dwarfArgs
        args["id"] = .string(id)
        let out = await call(reg, "dwarf_import_type", args)
        reg.workspace.session("b1")?.store?.flush()
        emit(out, format: opts.format, listKey: "types") { value in
            (value["types"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: "\n")
        }
    }
}

struct DwarfApply: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "apply", abstract: "Name unnamed functions and globals from DWARF.")
    @OptionGroup var opts: DwarfOptions
    @Flag(help: "Report without renaming.") var dryRun = false
    @Flag(help: "Add file:line comments at function entries.") var lineComments = false
    @Flag(help: "Define functions at DWARF entries the analysis missed.") var defineFunctions = false
    @Flag(help: "Persist the renames to the binary's project annotations.") var save = false
    @Option(help: "Maximum items to print.") var limit: Int = 100
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600

    func run() async throws {
        let reg = await opts.open(waitSeconds: timeout, persist: save)
        var a = opts.dwarfArgs
        a["dry_run"] = .bool(dryRun)
        a["line_comments"] = .bool(lineComments)
        a["define_functions"] = .bool(defineFunctions)
        a["limit"] = .int(Int64(limit))
        let out = await call(reg, "dwarf_apply", a)
        if save, let s = reg.workspace.session("b1") { s.store?.flush() }
        emit(out, format: opts.format, listKey: "items") { v in
            let verb = v["dry_run"]?.boolValue == true ? "would rename" : "renamed"
            var lines = ["\(s(v["source"])) DWARF \(s(v["dwarf_path"]))" + (v["uuid_match"]?.boolValue == true ? " (UUID matches)" : ""),
                         "functions: \(verb) \(int(v["functions_renamed"])) of \(int(v["functions_in_dwarf"]))  (already named \(int(v["functions_already_named"])), name taken \(int(v["functions_name_taken"])), not in image \(int(v["functions_not_in_image"])), unknown to analysis \(int(v["functions_unknown_to_analysis"])), defined \(int(v["functions_defined"])))",
                         "globals:   \(verb) \(int(v["globals_renamed"])) of \(int(v["globals_in_dwarf"]))  (already named \(int(v["globals_already_named"])), name taken \(int(v["globals_name_taken"])), not in image \(int(v["globals_not_in_image"])))"]
            if int(v["comments_added"]) > 0 { lines.append("comments:  \(int(v["comments_added"]))") }
            for i in v["items"]?.arrayValue ?? [] where s(i["status"]) != "already_named" {
                lines.append("  \(pad(s(i["address"]), 14)) \(pad(s(i["kind"]), 8)) \(pad(s(i["status"]), 13)) \(s(i["previous_name"])) → \(s(i["name"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}
