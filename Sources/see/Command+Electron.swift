import ArgumentParser
import Foundation
import SeeCore
import SeeTools

private func callTool(_ reg: ToolRegistry, _ name: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(name, arguments: args) } catch { Context.fail(error) }
}

/// `see electron info|ls|extract`: Electron apps and ASAR archives (docs/electron.md).
struct Electron: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "electron", abstract: "Electron apps: versions, fuses, ASAR integrity, webPreferences, native addons; list and extract app.asar.",
        subcommands: [ElectronInfo.self, ElectronList.self, ElectronExtract.self])
}

struct ElectronInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Inspect an Electron app (.app, install folder, app.asar or app folder).")
    @Argument(help: "Electron app path.") var path: String
    @Flag(help: "Also scan JS under node_modules.") var nodeModules = false
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out = await callTool(reg, "electron_info", ["path": .string(path), "include_node_modules": .bool(nodeModules)])
        emit(out, format: format) { v in
            var lines: [String] = []
            let ver = v["versions"]
            lines.append("layout:    \(s(v["layout"]))  (\(v["file_count"]?.intValue ?? 0) files)")
            lines.append("electron:  \(s(ver?["electron"]))   chromium: \(s(ver?["chromium"]))   node: \(s(ver?["node"]))")
            if let p = v["package"] { lines.append("package:   \(s(p["name"])) \(s(p["version"]))  main: \(s(v["main_entry"]))  deps: \(p["dependencies"]?.objectValue?.count ?? 0)") }
            if let b = v["framework_binary"]?.stringValue { lines.append("binary:    \(b)") }
            if let f = v["fuses"] {
                lines.append("fuses (wire v\(f["version"]?.intValue ?? 0)):")
                for x in f["fuses"]?.arrayValue ?? [] { lines.append("  \(pad(s(x["name"]), 40)) \(s(x["state"]))") }
            } else {
                lines.append("fuses:     not found")
            }
            if let i = v["integrity"] {
                let m = i["matches"]?.boolValue.map { $0 ? "matches" : "MISMATCH" } ?? "no record"
                lines.append("integrity: \(m)  header sha256 \(s(i["actual"]))")
            }
            let scan = v["scan"]
            lines.append("js scan:   \(scan?["files_scanned"]?.intValue ?? 0) files, \(scan?["browser_windows"]?.arrayValue?.count ?? 0) BrowserWindow")
            for p in scan?["preloads"]?.arrayValue ?? [] { lines.append("  preload  \(s(p["expression"]))  (\(s(p["location"]?["file"])):\(p["location"]?["line"]?.intValue ?? 0))") }
            for p in scan?["web_preferences"]?.arrayValue ?? [] {
                lines.append("  \(pad(s(p["key"]), 28)) \(pad(s(p["value"]), 8)) \(s(p["location"]?["file"])):\(p["location"]?["line"]?.intValue ?? 0)")
            }
            if let apis = scan?["exposed_apis"]?.arrayValue, !apis.isEmpty { lines.append("  exposeInMainWorld: \(apis.map { s($0) }.joined(separator: ", "))") }
            let addons = v["native_addons"]?.arrayValue ?? []
            if !addons.isEmpty {
                lines.append("native addons:")
                for a in addons { lines.append("  \(pad(s(a["format"]), 7)) \(s(a["path"]))") }
            }
            lines.append("findings:")
            for f in v["findings"]?.arrayValue ?? [] {
                var line = "  [\(s(f["severity"]))] \(s(f["message"]))"
                if let l = f["location"] { line += "  (\(s(l["file"])):\(l["line"]?.intValue ?? 0))" }
                lines.append(line)
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct ElectronList: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "ls", abstract: "List the files of app.asar (or an Electron app's app.asar).")
    @Argument(help: ".asar file or Electron app.") var path: String
    @Option(help: "Substring filter.") var query: String?
    @Option(help: "Only entries under this directory.") var directory: String?
    @Option(help: "Maximum results.") var limit: Int = 20000
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a: [String: JSONValue] = ["path": .string(path), "limit": .int(Int64(limit))]
        if let query { a["query"] = .string(query) }
        if let directory { a["directory"] = .string(directory) }
        emit(await callTool(reg, "asar_list", a), format: format, listKey: "entries") { v in
            var lines = ["header sha256 \(s(v["header_hash"])), \(v["file_count"]?.intValue ?? 0) files (\(v["unpacked_count"]?.intValue ?? 0) unpacked)"]
            for e in v["entries"]?.arrayValue ?? [] {
                var flags = ""
                if e["unpacked"]?.boolValue == true { flags += "u" }
                if e["executable"]?.boolValue == true { flags += "x" }
                if e["integrity"]?.boolValue == true { flags += "i" }
                var line = "\(pad(flags, 4)) \(pad("\(e["size"]?.intValue ?? 0)", 10)) \(s(e["path"]))"
                if let f = e["format"]?.stringValue { line += "  [\(f)]" }
                if let l = e["link"]?.stringValue { line += " -> \(l)" }
                lines.append(line)
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct ElectronExtract: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "extract", abstract: "Print one file of app.asar, or extract files with --output.")
    @Argument(help: ".asar file or Electron app.") var path: String
    @Argument(help: "Archive paths (files or directories); none with --output means everything.") var files: [String] = []
    @Option(name: .shortAndLong, help: "Output directory.") var output: String?
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a: [String: JSONValue] = ["path": .string(path), "files": .array(files.map { .string($0) })]
        if let output { a["output_directory"] = .string(output) } else { a["max_bytes"] = .int(16 << 20) }
        emit(await callTool(reg, "asar_extract", a), format: format) { v in
            if let t = v["text"]?.stringValue { return t }
            if v["base64"] != nil { return "\(s(v["file"])): \(v["size"]?.intValue ?? 0) bytes of binary data (\(s(v["format"]))); use --output to write it" }
            let fails = v["integrity_failures"]?.arrayValue ?? []
            return "wrote \(v["written"]?.intValue ?? 0) files to \(s(v["output_directory"]))" + (fails.isEmpty ? "" : "\nintegrity failures:\n" + fails.map { "  " + s($0) }.joined(separator: "\n"))
        }
    }
}
