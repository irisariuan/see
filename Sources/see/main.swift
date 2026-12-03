import ArgumentParser
import Foundation
import SeeCore
import SeeLoaders
import SeeSleigh
import SeeAnalysis
import SeeDecompiler
import SeeTools
import SeeMCP

// Headless mode: every subcommand is a thin wrapper over the same tool registry that MCP and
// the GUI use. Records go to stdout; progress and diagnostics go to stderr.

enum OutputFormat: String, ExpressibleByArgument, CaseIterable { case text, json, ndjson }

enum ExitCodes {
    static func code(for e: SeeError) -> Int32 {
        switch e {
        case .timeout: 3
        case .notFound: 4
        case .invalidArgument: 2
        default: 1
        }
    }
}

struct Common: ParsableArguments {
    @Argument(help: "Binary to analyse.") var file: String
    @Option(help: "Architecture slice for universal binaries (arm64, arm64e, x86_64, …).") var arch: String?
    @Option(help: "Load address (hex): rebases PE images, relocates ELF PIE/shared objects, required for raw code.") var base: String?
    @Option(help: "Member of a container: archive member, or kernel collection / kernelcache entry (see `see members`).") var member: String?
    @Option(help: "SLEIGH language for raw code, or to override the loader's choice: id (MIPS:LE:32:default[:compiler]) or short name (mips, riscv64, …). See `see languages`.") var language: String?
    @Option(help: "Compiler spec for --language (gcc, windows, eabi, …).") var compiler: String?
    @Option(help: "Output format.") var format: OutputFormat = .text
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 300
    @Flag(help: "Skip auto-analysis (raw disassembly only).") var noAnalysis = false
    @Flag(help: "Do not load or save annotations.") var ephemeral = false
    @Option(help: ArgumentHelp("Run only these analyzers (comma-separated ids; `see analyzers` lists them).", valueName: "ids"))
    var analyzers: String?
    @Option(name: .customLong("disable-analyzer"), help: ArgumentHelp("Skip an analyzer (repeatable or comma-separated).", valueName: "id"))
    var disableAnalyzer: [String] = []
    @Option(name: .customLong("enable-analyzer"), help: ArgumentHelp("Also run an analyzer that is off by default (repeatable).", valueName: "id"))
    var enableAnalyzer: [String] = []
    @Option(name: .customLong("analysis-option"), help: ArgumentHelp("Set an analyzer option: analyzer.option=value (repeatable).", valueName: "assignment"))
    var analysisOption: [String] = []

    @Flag(help: "Do not apply type libraries (libc, WinAPI, …) to imports after analysis.") var noTypeLibraries = false

    /// `open_binary` arguments for the analysis flags.
    func analysisArguments() throws(SeeError) -> [String: JSONValue] {
        func list(_ items: [String]) -> JSONValue {
            .array(items.flatMap { $0.split(separator: ",") }.map { .string($0.trimmingCharacters(in: .whitespaces)) })
        }
        var a: [String: JSONValue] = [:]
        if let analyzers { a["analyzers"] = list([analyzers]) }
        if !disableAnalyzer.isEmpty { a["disable_analyzers"] = list(disableAnalyzer) }
        if !enableAnalyzer.isEmpty { a["enable_analyzers"] = list(enableAnalyzer) }
        if !analysisOption.isEmpty {
            var byAnalyzer: [String: [String: JSONValue]] = [:]
            for assignment in analysisOption {
                guard let eq = assignment.firstIndex(of: "="), let dot = assignment[..<eq].firstIndex(of: ".") else {
                    throw .invalidArgument(field: "analysis-option", message: "expected analyzer.option=value, got '\(assignment)'")
                }
                byAnalyzer[String(assignment[..<dot]), default: [:]][String(assignment[assignment.index(after: dot)..<eq])] =
                    .string(String(assignment[assignment.index(after: eq)...]))
            }
            a["analysis_options"] = .object(byAnalyzer.mapValues { .object($0) })
        }
        if noAnalysis { a["analyze"] = false }
        return a
    }
}

/// Opens the binary, waits for analysis, and exposes a registry bound to it as "b1".
struct Context {
    let registry: ToolRegistry
    let session: Session

    init(_ c: Common) async throws {
        let ws = Workspace(projectsDirectory: c.ephemeral ? nil : Workspace.defaultProjectsDirectory,
                           applyTypeLibraries: c.noTypeLibraries ? false : nil)
        registry = ToolRegistry(workspace: ws)
        var args: [String: JSONValue] = ["path": .string(c.file)]
        if let a = c.arch { args["arch"] = .string(a) }
        if let b = c.base { args["base"] = .string(b) }
        if let m = c.member { args["member"] = .string(m) }
        if let l = c.language { args["language"] = .string(l) }
        if let cs = c.compiler { args["compiler"] = .string(cs) }
        do {
            for (k, v) in try c.analysisArguments() { args[k] = v }
            _ = try await registry.call("open_binary", arguments: args)
        } catch { Context.fail(error) }
        session = ws.sessions()[0]
        if !c.noAnalysis {
            let start = Date()
            var lastPhase = ""
            while true {
                let st = session.program.status
                if st.phase.rawValue != lastPhase {
                    FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(start)))s] \(st.message)\n".utf8))
                    lastPhase = st.phase.rawValue
                }
                if st.isComplete { break }
                if Date().timeIntervalSince(start) > Double(c.timeout) { Context.fail(.timeout("analysis did not finish in \(c.timeout)s")) }
                try await Task.sleep(for: .milliseconds(20))
            }
        }
    }

    func call(_ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
        var a = args
        a["binary_id"] = .string(session.id)
        do { return try await registry.call(tool, arguments: a) } catch { Context.fail(error) }
    }

    static func fail(_ e: SeeError) -> Never {
        FileHandle.standardError.write(Data("error: \(e.code): \(e.message)\n".utf8))
        if let r = e.remediation { FileHandle.standardError.write(Data("hint: \(r)\n".utf8)) }
        Foundation.exit(ExitCodes.code(for: e))
    }
}

func emit(_ out: ToolOutput, format: OutputFormat, listKey: String? = nil, text: (JSONValue) -> String) {
    switch format {
    case .json:
        print(out.structured.jsonString(pretty: true))
    case .ndjson:
        if let k = listKey, let items = out.structured[k]?.arrayValue {
            for i in items { print(i.jsonString()) }
        } else {
            print(out.structured.jsonString())
        }
    case .text:
        print(text(out.structured))
        if let c = out.nextCursor { FileHandle.standardError.write(Data("… more results: --cursor \(c)\n".utf8)) }
    }
}

func s(_ v: JSONValue?) -> String { v?.stringValue ?? "" }
func pad(_ t: String, _ n: Int) -> String { t.count >= n ? t : t + String(repeating: " ", count: n - t.count) }

@main
struct See: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "see",
        abstract: "Native macOS disassembler and decompiler — headless mode and MCP server.",
        version: SeeMCPServer.version,
        subcommands: [Analyze.self, Analyzers.self, Info.self, Functions.self, Strings.self, Imports.self, Symbols.self, Disasm.self,
                      Decompile.self, XRefs.self, ObjC.self, Cpp.self, Call.self, Tools.self, MCP.self, Languages.self,
                      Emulate.self, Patch.self, Sigs.self, Sim.self, Server.self, Diff.self, VT.self, Debug.self, Script.self, Plugins.self, Cache.self,
                      TypesCmd.self, Til.self, Dwarf.self, Pdb.self, Members.self, DetectBase.self, Wasm.self, Electron.self, PEInfo.self, DotNet.self, MemoryMapCmd.self, Bench.self, BenchDecompile.self, JS.self,
                      Frame.self, FetchSymbols.self, Slice.self, Exceptions.self, Java.self, ImportAnalysis.self, ExportAnalysis.self, Yara.self, Crypto.self, Symbolic.self, ValueSet.self, Tags.self, Template.self, Templates.self, IL.self]
    )
}

struct Analyze: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "Load and auto-analyse a binary, then print a summary.")
    @OptionGroup var common: Common
    func run() async throws {
        let ctx = try await Context(common)
        let out = await ctx.call("binary_info", [:])
        emit(out, format: common.format) { v in
            let a = v["analysis"]
            return """
            \(s(v["path"]))
              \(s(v["architecture"])) \(s(v["file_type"]))  uuid \(s(v["uuid"]))  \(s(v["platform"])) \(s(v["min_os"]))
              \(s(a?["message"]))  (\(s(a?["elapsed_seconds"]))s)
              \(s(v["imports"])) imports, \(s(v["objc_classes"])) ObjC classes, \(v["libraries"]?.arrayValue?.count ?? 0) libraries
            """
        }
    }
}

struct Analyzers: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List auto-analysis analyzers, their options and defaults.")
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let registry = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let out: ToolOutput
        do { out = try await registry.call("list_analyzers", arguments: [:]) } catch { Context.fail(error) }
        emit(out, format: format, listKey: "analyzers") { v in
            (v["analyzers"]?.arrayValue ?? []).map { a in
                let on = a["default_enabled"]?.boolValue == true ? "on " : "off"
                var line = "\(pad(s(a["id"]), 22)) \(on) \(pad(s(a["stage"]), 12)) \(s(a["name"]))"
                for o in a["options"]?.arrayValue ?? [] {
                    line += "\n    \(s(a["id"])).\(s(o["key"]))=\(o["default"].map { $0.stringValue ?? $0.jsonString() } ?? "")  \(s(o["description"]))"
                }
                return line
            }.joined(separator: "\n")
        }
    }
}

struct Info: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "Segments and sections.")
    @OptionGroup var common: Common
    func run() async throws {
        var c = common; c.noAnalysis = true
        let ctx = try await Context(c)
        let out = await ctx.call("list_segments", [:])
        emit(out, format: common.format, listKey: "segments") { v in
            (v["segments"]?.arrayValue ?? []).map { seg in
                "\(pad(s(seg["name"]), 18)) \(s(seg["start"]))-\(s(seg["end"])) \(s(seg["protection"]))\n" +
                (seg["sections"]?.arrayValue ?? []).map { "    \(pad(s($0["name"]), 22)) \(s($0["start"])) \(pad(s($0["size"]), 10)) \(s($0["kind"]))" }.joined(separator: "\n")
            }.joined(separator: "\n")
        }
        // .NET assemblies: CLI metadata summary after the segments.
        if common.format == .text, let net = try? await ctx.registry.call("dotnet_info", arguments: ["binary_id": .string(ctx.session.id)]) {
            print(DotNet.summary(net.structured))
        }
    }
}

struct ListOptions: ParsableArguments {
    @Option(help: "Substring filter.") var query: String?
    @Option(help: "Maximum results.") var limit: Int = 200
    @Option(help: "Pagination cursor.") var cursor: String?
    var args: [String: JSONValue] {
        var a: [String: JSONValue] = ["limit": .int(Int64(limit))]
        if let query { a["query"] = .string(query) }
        if let cursor { a["cursor"] = .string(cursor) }
        return a
    }
}

struct Functions: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List functions.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    @Option(help: "Sort by address, size or name.") var sort: String = "address"
    @Flag(help: "Include import stubs.") var stubs = false
    func run() async throws {
        let ctx = try await Context(common)
        var a = list.args
        a["sort"] = .string(sort)
        a["include_stubs"] = .bool(stubs)
        emit(await ctx.call("list_functions", a), format: common.format, listKey: "functions") { v in
            (v["functions"]?.arrayValue ?? []).map { "\(pad(s($0["address"]), 14)) \(pad(s($0["size"]), 7)) \(s($0["name"]))" }.joined(separator: "\n")
        }
    }
}

struct Strings: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List strings.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    @Option(help: "Regular expression filter.") var regex: String?
    func run() async throws {
        let ctx = try await Context(common)
        var a = list.args
        if let regex { a["regex"] = .string(regex) }
        emit(await ctx.call("list_strings", a), format: common.format, listKey: "strings") { v in
            (v["strings"]?.arrayValue ?? []).map { "\(pad(s($0["address"]), 14)) \(pad(s($0["references"]), 4)) \(s($0["value"]).debugDescription)" }.joined(separator: "\n")
        }
    }
}

struct Imports: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List imported symbols.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    func run() async throws {
        var c = common; c.noAnalysis = true
        let ctx = try await Context(c)
        emit(await ctx.call("list_imports", list.args), format: common.format, listKey: "imports") { v in
            (v["imports"]?.arrayValue ?? []).map { "\(pad(s($0["address"]), 14)) \(pad(s($0["site"]), 8)) \(pad(s($0["display_name"]), 40)) \(s($0["library"]))" }.joined(separator: "\n")
        }
    }
}

struct Symbols: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List named addresses.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    func run() async throws {
        let ctx = try await Context(common)
        emit(await ctx.call("list_symbols", list.args), format: common.format, listKey: "symbols") { v in
            (v["symbols"]?.arrayValue ?? []).map { "\(pad(s($0["address"]), 14)) \(pad(s($0["kind"]), 9)) \(pad(s($0["source"]), 7)) \(s($0["display_name"]))" }.joined(separator: "\n")
        }
    }
}

struct Disasm: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "Disassemble a function or a linear range.")
    @OptionGroup var common: Common
    @Option(help: "Start address or symbol (linear run).") var at: String?
    @Option(help: "Function name or address (whole function).") var function: String?
    @Option(help: "Instruction count for --at.") var count: Int = 64
    func run() async throws {
        guard at != nil || function != nil else { throw ValidationError("pass --at or --function") }
        let ctx = try await Context(common)
        let args: [String: JSONValue] = function != nil
            ? ["address": .string(function!), "whole_function": true]
            : ["address": .string(at!), "whole_function": false, "count": .int(Int64(count))]
        var cursor: String? = nil
        repeat {
            var a = args
            if let cursor { a["cursor"] = .string(cursor) }
            let out = await ctx.call("disassemble", a)
            emit(out, format: common.format, listKey: "instructions") { v in
                (v["instructions"]?.arrayValue ?? []).map { i in
                    var line = ""
                    if let l = i["label"]?.stringValue { line += "\n\(l):\n" }
                    for e in i["exceptions"]?.arrayValue ?? [] { line += "  \(pad(s(i["address"]), 14)) ; \(s(e))\n" }
                    line += "  \(pad(s(i["address"]), 14)) \(pad(s(i["bytes"]), 18)) \(pad(s(i["mnemonic"]), 8)) \(s(i["operands"]))"
                    if let t = i["target_name"]?.stringValue { line += "    ; \(t)" }
                    if let c = i["comment"]?.stringValue { line += "    ; \(c)" }
                    return line
                }.joined(separator: "\n")
            }
            cursor = out.nextCursor
        } while cursor != nil
    }
}

struct Decompile: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "Decompile a function, or every function into a directory (resumable).")
    @OptionGroup var common: Common
    @Option(help: "Function name or address.") var function: String?
    @Flag(help: "Decompile every function.") var all = false
    @Option(help: "Output directory for --all.") var out: String?
    @Flag(help: "Include the decompiler's high p-code (SSA).") var ir = false
    @Option(help: "Decompiler backend: ghidra (default), native, or auto (native with Ghidra fallback).") var backend: String?
    @Option(help: "Deobfuscation passes (native/auto backends), comma-separated: mba, opaque_predicates, flattening, or all.") var deobfuscate: String?
    @Flag(help: "Decompile with every backend; print each output with its time (--all: a per-function timing table).") var compare = false
    @Option(name: .customLong("export-c"), help: "With --all: write one C file (and a header next to it) with types, globals and every function.") var exportC: String?
    func run() async throws {
        let ctx = try await Context(common)
        do { try ctx.session.decompiler.validateBackend(backend) } catch { Context.fail(error) }
        if compare { return try compareBackends(ctx) }
        if let exportC {
            guard all else { throw ValidationError("--export-c requires --all") }
            let a: [String: JSONValue] = backend.map { ["path": .string(exportC), "backend": .string($0)] } ?? ["path": .string(exportC)]
            let out = await ctx.call("export_c", a)
            emit(out, format: common.format) { v in
                "wrote \(s(v["path"])) and \(s(v["header"])): \(v["functions"]?.intValue ?? 0) functions, \(v["failed"]?.intValue ?? 0) failed, \(v["types"]?.intValue ?? 0) types, \(v["globals"]?.intValue ?? 0) globals"
            }
            return
        }
        if all {
            guard let out else { throw ValidationError("--all requires --out DIR") }
            let dir = URL(fileURLWithPath: out)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let p = ctx.session.program
            let fns = p.functions().filter { $0.kind == .normal }
            var manifest: [[String: String]] = []
            let todo = fns.filter { !FileManager.default.fileExists(atPath: dir.appendingPathComponent(fileName(p, $0.address)).path) }
            FileHandle.standardError.write(Data("decompiling \(todo.count) of \(fns.count) functions (\(fns.count - todo.count) already done)\n".utf8))
            let start = Date()
            // Results stream in as each function finishes (largest functions start first), so
            // no batch waits for its slowest member; files are written as results arrive.
            let stream = ctx.session.decompiler.decompileStream(todo.map(\.address), options: .init(priority: .background), backend: backend)
            var done = 0
            for await (a, r) in stream {
                let name = fileName(p, a)
                switch r {
                case .success(let d):
                    try d.text.write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8)
                    manifest.append(["address": a.hex, "name": d.name, "file": name, "status": "ok"])
                case .failure(let e):
                    manifest.append(["address": a.hex, "file": name, "status": "error", "error": e.message])
                }
                done += 1
                if done % 1000 == 0 { FileHandle.standardError.write(Data("  \(done)/\(todo.count)\n".utf8)) }
            }
            func key(_ m: [String: String]) -> UInt64 { UInt64((m["address"] ?? "").dropFirst(2), radix: 16) ?? 0 }
            manifest.sort { key($0) < key($1) }
            let data = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: dir.appendingPathComponent("manifest.json"))
            let failed = manifest.filter { $0["status"] != "ok" }.count
            print("decompiled \(todo.count - failed) functions in \(String(format: "%.2f", Date().timeIntervalSince(start)))s; \(failed) failed; manifest: \(dir.appendingPathComponent("manifest.json").path)")
            return
        }
        guard let function else { throw ValidationError("pass --function NAME or --all") }
        var cursor: String?
        repeat {
            var a: [String: JSONValue] = ["address": .string(function), "include_ir": .bool(ir)]
            if let backend { a["backend"] = .string(backend) }
            if let deobfuscate { a["deobfuscate"] = .string(deobfuscate) }
            if let cursor { a["cursor"] = .string(cursor) }
            let out = await ctx.call("decompile", a)
            emit(out, format: common.format) { v in
                var t = s(v["code"])
                if cursor == nil, let d = v["deobfuscation"], let changes = d["changes"]?.arrayValue {
                    let notes = changes.map { "  " + s($0["pass"]) + " @ " + s($0["address"]) + ": " + s($0["detail"]) }
                    t = "/* deobfuscation (" + (d["passes"]?.arrayValue?.compactMap(\.stringValue).joined(separator: ", ") ?? "") + ")"
                        + (notes.isEmpty ? ": no changes" : "\n" + notes.joined(separator: "\n")) + "\n */\n" + t
                }
                if let i = v["ir"]?.stringValue { t += "\n\n/* high p-code */\n" + i }
                return t
            }
            cursor = out.nextCursor
        } while cursor != nil
    }

    /// `--compare`: every registered backend on one function (outputs one after another) or,
    /// with `--all`, on every normal function (per-function timing table and totals).
    func compareBackends(_ ctx: Context) throws {
        let dec = ctx.session.decompiler
        let p = ctx.session.program
        let backends = dec.availableBackends
        func ms(_ t: Double) -> String { String(format: "%.2f", t * 1000) }
        func timed(_ a: Address, _ b: String) -> (Double, Result<DecompiledFunction, SeeError>) {
            let t0 = DispatchTime.now().uptimeNanoseconds
            let r: Result<DecompiledFunction, SeeError>
            do throws(SeeError) { r = .success(try dec.decompile(a, options: .init(includeIR: ir), backend: b)) } catch { r = .failure(error) }
            return (Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9, r)
        }
        if all {
            let fns = p.functions().filter { $0.kind == .normal }
            var totals = [String: Double](), failures = [String: Int]()
            print(pad("address", 14) + " " + backends.map { pad($0 + " ms", 12) }.joined(separator: " ") + " name")
            for f in fns {
                var cols: [String] = []
                for b in backends {
                    let (t, r) = timed(f.address, b)
                    totals[b, default: 0] += t
                    if case .failure = r { failures[b, default: 0] += 1; cols.append(pad("err", 12)) } else { cols.append(pad(ms(t), 12)) }
                }
                print(pad(f.address.hex, 14) + " " + cols.joined(separator: " ") + " " + (p.name(at: f.address) ?? ""))
            }
            for b in backends {
                print("\(b): \(fns.count) functions in \(ms(totals[b] ?? 0)) ms, \(failures[b] ?? 0) failed")
            }
            return
        }
        guard let function else { throw ValidationError("pass --function NAME or --all") }
        guard var a = p.resolve(function) else { Context.fail(.notFound("unresolved name or address '\(function)'")) }
        if p.function(at: a) == nil, let f = p.function(containing: a) { a = f.address }
        for (i, b) in backends.enumerated() {
            let (t, r) = timed(a, b)
            if i > 0 { print("") }
            switch r {
            case .success(let d):
                print("/* ===== \(b): \(ms(t)) ms, \(d.lines.count) lines ===== */")
                print(d.text)
                if let ir = d.ir { print("\n/* high p-code */\n" + ir) }
            case .failure(let e):
                print("/* ===== \(b): failed after \(ms(t)) ms: \(e.message) ===== */")
            }
        }
    }

    func fileName(_ p: Program, _ a: Address) -> String {
        let n = (p.name(at: a) ?? "sub").map { $0.isLetter || $0.isNumber || $0 == "_" ? $0 : "_" }
        return String(String(n).prefix(80)) + "_" + String(a, radix: 16) + ".c"
    }
}

struct XRefs: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "xrefs", abstract: "Cross references to an address or symbol.")
    @OptionGroup var common: Common
    @Option(help: "Target address or symbol.") var to: String
    @OptionGroup var list: ListOptions
    func run() async throws {
        let ctx = try await Context(common)
        var a = list.args
        a.removeValue(forKey: "query")
        a["address"] = .string(to)
        emit(await ctx.call("xrefs_to", a), format: common.format, listKey: "xrefs") { v in
            (v["xrefs"]?.arrayValue ?? []).map { "\(pad(s($0["from"]), 14)) \(pad(s($0["kind"]), 10)) \(s($0["from_label"]))" }.joined(separator: "\n")
        }
    }
}

struct ObjC: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "objc", abstract: "Objective-C classes, or one class's methods.")
    @OptionGroup var common: Common
    @Option(help: "Class name to show.") var `class`: String?
    func run() async throws {
        var c = common; c.noAnalysis = true
        let ctx = try await Context(c)
        if let cls = `class` {
            emit(await ctx.call("objc_class", ["name": .string(cls)]), format: common.format, listKey: "methods") { v in
                (v["methods"]?.arrayValue ?? []).map { "\(pad(s($0["implementation"]), 14)) \(s($0["name"]))" }.joined(separator: "\n")
            }
        } else {
            emit(await ctx.call("objc_classes", ["limit": 1000]), format: common.format, listKey: "classes") { v in
                (v["classes"]?.arrayValue ?? []).map { c in
                    // Swift classes show their demangled names; `--class` accepts either form.
                    let name = c["swift_name"]?.stringValue ?? s(c["name"])
                    let sup = c["superclass_swift_name"]?.stringValue ?? s(c["superclass"])
                    return "\(pad(s(c["address"]), 14)) \(pad(s(c["methods"]), 5)) \(name) : \(sup)"
                }.joined(separator: "\n")
            }
        }
    }
}

struct Call: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "Invoke any tool by name with JSON arguments (binary_id is filled in).")
    @OptionGroup var common: Common
    @Argument(help: "Tool name (see `see tools`).") var tool: String
    @Option(help: "Tool arguments as a JSON object.") var args: String = "{}"
    func run() async throws {
        guard case .object(let a)? = try? JSONValue.parse(args) else { throw ValidationError("--args must be a JSON object") }
        let ctx = try await Context(common)
        let plugins = PluginHost.loadInstalled(into: ctx.registry)  // so plugin tools can be called
        defer { withExtendedLifetime(plugins) {} }
        let out = await ctx.call(tool, a)
        print(out.structured.jsonString(pretty: common.format != .ndjson))
    }
}

struct Tools: AsyncParsableCommand {
    static let configuration = CommandConfiguration(abstract: "List the tool catalogue shared by the CLI and MCP.")
    @Flag(help: "Emit JSON schemas.") var json = false
    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let plugins = PluginHost.loadInstalled(into: reg)  // plugin tools are listed too
        defer { withExtendedLifetime(plugins) {} }
        if json {
            let list: [JSONValue] = reg.tools.map {
                ["name": .string($0.name), "description": .string($0.description), "input_schema": $0.inputSchema,
                 "read_only": .bool($0.annotations.readOnly), "destructive": .bool($0.annotations.destructive)]
            }
            print(JSONValue.array(list).jsonString(pretty: true))
        } else {
            for t in reg.tools { print("\(pad(t.name, 20)) \(t.annotations.readOnly ? "  " : "✎ ")\(t.description.prefix(110))") }
        }
    }
}

struct MCP: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "mcp",
        abstract: "Run the MCP server on stdio (headless), or attach to the running See app.",
        discussion: "Configure your agent with: {\"command\": \"see\", \"args\": [\"mcp\"]}. Use --attach to share the GUI's open documents, cursor and undo stack.")
    @Flag(help: "Proxy to the running See app instead of running a headless engine.") var attach = false
    @Flag(help: "Do not load or save annotations.") var ephemeral = false
    func run() async throws {
        if attach {
            do { try AttachSocket.proxyStdio() } catch { Context.fail(error) }
        }
        let ws = Workspace(projectsDirectory: ephemeral ? nil : Workspace.defaultProjectsDirectory)
        let registry = ToolRegistry(workspace: ws)
        let plugins = PluginHost.loadInstalled(into: registry)  // tools from enabled, trusted plugins
        defer { withExtendedLifetime(plugins) {} }
        try await SeeMCPServer.runStdio(registry: registry)
    }
}

struct Languages: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "List the bundled processor languages (for --language).",
        discussion: "Words in the query must all match the id, processor or description, e.g. `see languages mips little`.")
    @Argument(help: "Words to match.") var query: [String] = []
    @Option(help: "Output format.") var format: OutputFormat = .text
    func run() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let registry = ToolRegistry(workspace: ws)
        let out: ToolOutput
        do {
            out = try await registry.call("list_languages", arguments: ["query": .string(query.joined(separator: " ")), "limit": .int(1000)])
        } catch { Context.fail(error) }
        emit(out, format: format) { v in
            (v["languages"]?.arrayValue ?? []).map { l in
                let short = l["short_name"]?.stringValue.map { " [\($0)]" } ?? ""
                let comps = (l["compilers"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: ",")
                return "\(s(l["id"]))\(short)  compilers: \(comps)  — \(s(l["description"]))"
            }.joined(separator: "\n")
        }
    }
}
