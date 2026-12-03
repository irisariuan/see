import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see eh`: native exception-handling data (the `exception_info` tool).
struct Exceptions: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "eh",
        abstract: "Exception handling: try regions, landing pads, catch types and cleanups (C++ / SEH).",
        discussion: """
        Examples:
          see eh bin                 functions with exception data
          see eh bin --function main try regions and handlers of main
        """
    )
    @OptionGroup var common: Common
    @Option(help: "Function (name or address), or an address inside it.") var function: String?

    func run() async throws {
        let ctx = try await Context(common)
        var args: [String: JSONValue] = [:]
        if let function { args["address"] = .string(function) }
        let out = await ctx.call("exception_info", args)
        if function != nil {
            emit(out, format: common.format, listKey: "regions") { v in
                var lines = ["\(s(v["name"])) \(s(v["function"]))–\(s(v["end"]))  \(s(v["scheme"])) via \(s(v["source"]))"
                             + (v["personality_name"]?.stringValue.map { "  personality \($0)" } ?? "")
                             + (v["lsda"]?.stringValue.map { "  data \($0)" } ?? "")]
                if let parent = v["parent_name"]?.stringValue { lines.append("  funclet of \(parent)") }
                for r in v["regions"]?.arrayValue ?? [] {
                    lines.append("  try \(s(r["start"]))–\(s(r["end"]))" + (r["landing_pad"]?.stringValue.map { "  landing pad \($0)" } ?? "")
                                 + (r["states"]?.stringValue.map { "  states \($0)" } ?? ""))
                    for h in r["handlers"]?.arrayValue ?? [] {
                        lines.append("    \(s(h["text"]))" + (r["landing_pad"] == nil ? (h["address"]?.stringValue.map { " → \($0)" } ?? "") : "")
                                     + (h["clause_name"]?.stringValue.map { "  clause \($0)" } ?? ""))
                    }
                }
                return lines.joined(separator: "\n")
            }
        } else {
            emit(out, format: common.format, listKey: "functions") { v in
                var lines: [String] = []
                for f in v["functions"]?.arrayValue ?? [] {
                    lines.append("\(pad(s(f["function"]), 14)) \(pad(s(f["scheme"]), 13)) \(pad(String(f["region_count"]?.intValue ?? 0), 4)) \(s(f["name"]))"
                                 + (f["parent_name"]?.stringValue.map { "  (funclet of \($0))" } ?? ""))
                }
                if lines.isEmpty { lines.append("no exception-handling data") }
                return lines.joined(separator: "\n")
            }
        }
    }
}
