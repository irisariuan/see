import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see dotnet info|types|methods|disasm|strings|xrefs`: .NET assemblies (managed side).
struct DotNet: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "dotnet", abstract: ".NET assemblies: CLI metadata, types, methods, CIL disassembly, user strings, managed xrefs.",
        subcommands: [DotNetInfo.self, DotNetTypes.self, DotNetMethods.self, DotNetDisasm.self, DotNetStrings.self, DotNetXRefs.self])

    static func text(_ j: JSONValue?) -> String { j?.stringValue ?? j?.intValue.map(String.init) ?? j?.boolValue.map(String.init) ?? "" }

    /// Text summary of a dotnet_info result (also appended to `see info`).
    static func summary(_ v: JSONValue) -> String {
        var lines = [".NET assembly: \(text(v["assembly"]).isEmpty ? text(v["module"]) : text(v["assembly"]))",
                     "  runtime \(text(v["runtime_version"])), metadata \(text(v["metadata_version"])), flags \((v["flags"]?.arrayValue ?? []).map(text).joined(separator: " "))\(v["mixed_mode"]?.boolValue == true ? ", mixed-mode" : "")",
                     "  \(text(v["types"])) types, \(text(v["methods"])) methods (\(text(v["il_methods"])) IL, \(text(v["native_methods"])) native, \(text(v["pinvoke_methods"])) P/Invoke), \(text(v["fields"])) fields, \(text(v["user_strings"])) user strings"]
        if let e = v["entry_point"]?.stringValue { lines.append("  entry point \(e)") }
        for r in v["assembly_references"]?.arrayValue ?? [] { lines.append("  references \(text(r))") }
        for r in v["module_references"]?.arrayValue ?? [] { lines.append("  imports module \(text(r))") }
        for a in v["assembly_attributes"]?.arrayValue ?? [] { lines.append("  \(text(a["target"]).hasPrefix("module") ? "module" : "assembly") attribute \(text(a["text"]))") }
        for r in v["resources"]?.arrayValue ?? [] {
            let where_ = r["embedded"]?.boolValue == true ? "embedded, \(text(r["size"])) bytes at \(text(r["address"]))" : text(r["location"])
            lines.append("  resource \(text(r["name"])) (\(text(r["visibility"])), \(where_))")
        }
        return lines.joined(separator: "\n")
    }
}

private func noAnalysis(_ c: Common) -> Common { var c = c; c.noAnalysis = true; return c }

struct DotNetInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "CLI header, assembly identity, references, metadata streams and tables.")
    @OptionGroup var common: Common
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        emit(await ctx.call("dotnet_info", [:]), format: common.format) { v in
            var out = DotNet.summary(v)
            out += "\n  streams: " + (v["streams"]?.arrayValue ?? []).map { "\(DotNet.text($0["name"])) (\(DotNet.text($0["size"])) bytes)" }.joined(separator: ", ")
            out += "\n  tables: " + (v["tables"]?.objectValue ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key) \(DotNet.text($0.value))" }.joined(separator: ", ")
            return out
        }
    }
}

struct DotNetTypes: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "types", abstract: "List TypeDefs.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        emit(await ctx.call("dotnet_types", list.args), format: common.format, listKey: "types") { v in
            (v["types"]?.arrayValue ?? []).map {
                "\(s($0["token"])) \(pad(s($0["kind"]), 9)) \(pad(s($0["full_name"]), 40)) \(DotNet.text($0["methods"])) methods, \(DotNet.text($0["fields"])) fields, \(DotNet.text($0["properties"])) properties, \(DotNet.text($0["events"])) events" +
                ($0["extends"]?.stringValue.map { "  : \($0)" } ?? "") +
                ($0["generic_parameters"]?.arrayValue ?? []).map { g in
                    let c = (g["constraints"]?.arrayValue ?? []).map(DotNet.text)
                    return "  <\(DotNet.text(g["name"]))>" + (c.isEmpty ? "" : " where \(DotNet.text(g["name"])) : " + c.joined(separator: ", "))
                }.joined() +
                ($0["attributes"]?.arrayValue ?? []).map { "  " + DotNet.text($0) }.joined()
            }.joined(separator: "\n")
        }
    }
}

struct DotNetMethods: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "methods", abstract: "List MethodDefs (Namespace.Type::Method(params)); with --type also the type's properties and events.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    @Option(help: "Only this type's methods (full name).") var type: String?
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        var a = list.args
        if let type { a["type"] = .string(type) }
        emit(await ctx.call("dotnet_methods", a), format: common.format, listKey: "methods") { v in
            var lines = (v["methods"]?.arrayValue ?? []).map {
                "\(s($0["token"])) \(pad(s($0["address"]), 12)) \(pad(s($0["code_type"]), 8)) \(pad(DotNet.text($0["code_size"]), 6)) \(s($0["return_type"])) \(s($0["full_name"]))" +
                ($0["pinvoke"]?.stringValue.map { "  -> \($0)" } ?? "") +
                ($0["attributes"]?.arrayValue ?? []).map { "  " + DotNet.text($0) }.joined()
            }
            for p in v["properties"]?.arrayValue ?? [] {
                let acc = [p["getter"]?.stringValue.map { _ in "get" }, p["setter"]?.stringValue.map { _ in "set" }].compactMap { $0 }
                lines.append("\(s(p["token"])) property \(s(p["type"])) \(s(p["name"])) { \(acc.map { $0 + ";" }.joined(separator: " ")) }")
            }
            for e in v["events"]?.arrayValue ?? [] { lines.append("\(s(e["token"])) event \(s(e["type"])) \(s(e["name"]))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct DotNetDisasm: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "disasm", abstract: "Disassemble managed methods to CIL (all of them without --method).")
    @OptionGroup var common: Common
    @Option(help: "Method token, Namespace.Type::Method[(params)] or address.") var method: String?
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        var targets: [String] = []
        if let method { targets = [method] } else {
            var cursor: String?
            repeat {
                var a: [String: JSONValue] = ["limit": .int(1000)]
                if let cursor { a["cursor"] = .string(cursor) }
                let out = await ctx.call("dotnet_methods", a)
                targets += (out.structured["methods"]?.arrayValue ?? []).filter { $0["code_type"]?.stringValue == "il" }.compactMap { $0["token"]?.stringValue }
                cursor = out.nextCursor
            } while cursor != nil
        }
        for (n, t) in targets.enumerated() {
            if n > 0, common.format == .text { print("") }
            emit(await ctx.call("dotnet_disassemble", ["method": .string(t)]), format: common.format) { v in s(v["listing"]) }
        }
    }
}

struct DotNetStrings: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "strings", abstract: "List user strings (#US heap) and the methods loading them.")
    @OptionGroup var common: Common
    @OptionGroup var list: ListOptions
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        emit(await ctx.call("dotnet_strings", list.args), format: common.format, listKey: "strings") { v in
            (v["strings"]?.arrayValue ?? []).map {
                "\(s($0["token"])) \(s($0["value"]).debugDescription)" +
                (($0["referenced_by"]?.arrayValue ?? []).isEmpty ? "" : "  <- " + ($0["referenced_by"]?.arrayValue ?? []).map(DotNet.text).joined(separator: ", "))
            }.joined(separator: "\n")
        }
    }
}

struct DotNetXRefs: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "xrefs", abstract: "Managed cross-references to a method, field, type, token or string (or --from a method).")
    @OptionGroup var common: Common
    @Argument(help: "Target: token, Namespace.Type::Member[(params)], type name or string text.") var target: String
    @Flag(help: "List what the target method refers to instead.") var from = false
    @Option(help: "Maximum results.") var limit: Int = 1000
    func run() async throws {
        let ctx = try await Context(noAnalysis(common))
        emit(await ctx.call("dotnet_xrefs", ["target": .string(target), "direction": .string(from ? "from" : "to"), "limit": .int(Int64(limit))]),
             format: common.format, listKey: "references") { v in
            (v["references"]?.arrayValue ?? []).map {
                "\(pad(s($0["address"]), 12)) \(pad(s($0["from"]), 40)) \(s($0["il_offset"])) \(pad(s($0["instruction"]), 9)) \(s($0["target"]))"
            }.joined(separator: "\n")
        }
    }
}
