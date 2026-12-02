import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see slice`: data-flow slice of a pseudocode variable (the `slice` tool); `--taint-*` runs the
/// `taint` tool instead.
struct Slice: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "slice",
        abstract: "Backward/forward data-flow slice of a decompiled variable, or forward taint to sink calls.",
        discussion: """
        Examples:
          see slice bin --function main --variable iVar1
          see slice bin --function main --line 12 --direction forward --depth 2
          see slice bin --taint-call recv --sink memcpy --sink system
          see slice bin --function handler --taint-argument 0
        """
    )
    @OptionGroup var common: Common
    @Option(help: "Function (name or address), or an instruction inside it.") var function: String?
    @Option(help: "Variable name to slice from.") var variable: String?
    @Option(help: "1-based pseudocode line to slice from.") var line: Int?
    @Option(help: "Token on --line (text or 0-based index).") var token: String?
    @Option(help: "backward, forward or def-use.") var direction = "backward"
    @Option(help: "Interprocedural depth.") var depth: Int?
    @Option(help: "Taint: callee whose return value (or --taint-argument buffer) is the source.") var taintCall: String?
    @Option(help: "Taint: 0-based argument of --function (or of --taint-call) that is the source.") var taintArgument: Int?
    @Option(help: "Taint: report only calls to this function (repeatable).") var sink: [String] = []

    func run() async throws {
        let ctx = try await Context(common)
        if taintCall != nil || taintArgument != nil {
            var args: [String: JSONValue] = [:]
            if let taintCall { args["source_call"] = .string(taintCall) } else if let function { args["source_function"] = .string(function) }
            if let taintArgument { args["argument"] = .int(Int64(taintArgument)) }
            if !sink.isEmpty { args["sinks"] = .array(sink.map { .string($0) }) }
            if let depth { args["depth"] = .int(Int64(depth)) }
            let out = await ctx.call("taint", args)
            emit(out, format: common.format, listKey: "sinks") { v in
                var lines = ["taint from \(s(v["source"]))"]
                for k in v["sinks"]?.arrayValue ?? [] {
                    let argsText = (k["arguments"]?.arrayValue ?? []).compactMap(\.intValue).map(String.init).joined(separator: ",")
                    lines.append("  \(s(k["call_site"]))  \(s(k["function_name"])) -> \(s(k["callee"]))(arg \(argsText))"
                                 + "  via " + (k["path"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: " > "))
                }
                if lines.count == 1 { lines.append("  no sink calls reached") }
                return lines.joined(separator: "\n")
            }
            return
        }
        guard let function else { throw ValidationError("--function is required") }
        var args: [String: JSONValue] = ["address": .string(function), "direction": .string(direction)]
        if let variable { args["variable"] = .string(variable) }
        if let line { args["line"] = .int(Int64(line)) }
        if let token { args["token"] = .string(token) }
        if let depth { args["depth"] = .int(Int64(depth)) }
        let out = await ctx.call("slice", args)
        emit(out, format: common.format, listKey: "functions") { v in
            var lines = ["\(s(v["direction"])) slice of \(s(v["seed"]))"]
            for f in v["functions"]?.arrayValue ?? [] {
                lines.append("\(s(f["name"])) @ \(s(f["function"]))" + ((f["depth"]?.intValue ?? 0) > 0 ? "  [\(s(f["via"]))]" : ""))
                for l in f["lines"]?.arrayValue ?? [] {
                    let mark = l["definition"]?.boolValue == true ? "D" : " "
                    lines.append("  \(mark) \(pad(String(l["line"]?.intValue ?? 0), 4)) \(s(l["text"]))")
                }
                lines.append("  addresses: " + (f["addresses"]?.arrayValue ?? []).compactMap(\.stringValue).joined(separator: " "))
            }
            return lines.joined(separator: "\n")
        }
    }
}
