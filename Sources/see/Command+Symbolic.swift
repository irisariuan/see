import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// Options shared by `see symbolic reach` and `see symbolic solve`.
struct SymbolicSearchOptions: ParsableArguments {
    @Option(help: "Start function or address (default: the function containing the target).") var start: String?
    @Option(help: "dfs or bfs.") var strategy: String?
    @Option(help: "Executions of one instruction per path.") var loopBound: Int?
    @Option(help: "Total instructions over all paths.") var maxSteps: Int?
    @Option(help: "Calls stepped into.") var maxCallDepth: Int?
    @Option(help: "Drop paths reaching this address (repeatable).") var avoid: [String] = []
    @Option(help: "Concrete register value NAME=VALUE (repeatable).") var reg: [String] = []
    @Option(help: "Symbolic buffer ADDR:SIZE[:NAME] (repeatable).") var symbolicMem: [String] = []
    @Option(help: "Skip calls to this target (repeatable).") var skip: [String] = []
    @Option(help: "Search time limit in milliseconds.") var searchTimeout: Int?

    func apply(_ args: inout [String: JSONValue]) throws {
        if let start { args["address"] = .string(start) }
        if let strategy { args["strategy"] = .string(strategy) }
        if let loopBound { args["loop_bound"] = .int(Int64(loopBound)) }
        if let maxSteps { args["max_steps"] = .int(Int64(maxSteps)) }
        if let maxCallDepth { args["max_call_depth"] = .int(Int64(maxCallDepth)) }
        if let searchTimeout { args["timeout_ms"] = .int(Int64(searchTimeout)) }
        if !avoid.isEmpty { args["avoid"] = .array(avoid.map { .string($0) }) }
        if !skip.isEmpty { args["skip_calls"] = .array(skip.map { .string($0) }) }
        if !reg.isEmpty {
            var m: [String: JSONValue] = [:]
            for r in reg {
                let parts = r.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { throw ValidationError("--reg expects NAME=VALUE") }
                m[String(parts[0])] = .string(String(parts[1]))
            }
            args["registers"] = .object(m)
        }
        if !symbolicMem.isEmpty {
            args["symbolic_memory"] = .array(try symbolicMem.map { spec in
                let parts = spec.split(separator: ":")
                guard parts.count >= 2, let n = Int(parts[1]) else { throw ValidationError("--symbolic-mem expects ADDR:SIZE[:NAME]") }
                var o: [String: JSONValue] = ["address": .string(String(parts[0])), "size": .int(Int64(n))]
                if parts.count > 2 { o["name"] = .string(String(parts[2])) }
                return .object(o)
            })
        }
    }
}

/// `see symbolic`: symbolic execution queries (the symbolic_reach / symbolic_solve tools).
struct Symbolic: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "symbolic",
        abstract: "Symbolic execution: inputs that reach an address, branch feasibility, possible register values.",
        subcommands: [Reach.self, Solve.self]
    )

    struct Reach: AsyncParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Find inputs that make execution reach an address.",
            discussion: """
            Examples:
              see symbolic reach bin --target 0x100003f40
              see symbolic reach bin --start _check --target 0x100003f40 --symbolic-mem 0x200000:16:key
            """
        )
        @OptionGroup var common: Common
        @Option(help: "Address or name to reach.") var target: String
        @Option(help: "Paths to report.") var solutions: Int?
        @OptionGroup var search: SymbolicSearchOptions

        func run() async throws {
            let ctx = try await Context(common)
            var args: [String: JSONValue] = ["target": .string(target)]
            if let solutions { args["max_solutions"] = .int(Int64(solutions)) }
            try search.apply(&args)
            let out = await ctx.call("symbolic_reach", args)
            emit(out, format: common.format, listKey: "paths") { v in
                var lines: [String] = []
                guard v["found"]?.boolValue == true else {
                    let st = v["stats"]
                    let why = st?["exhaustive"]?.boolValue == true ? "unreachable within the bounds" : "not found (\(s(st?["stopped_by"]).isEmpty ? "loop bound" : s(st?["stopped_by"])))"
                    return "\(s(v["target"])): \(why)"
                }
                for (i, p) in (v["paths"]?.arrayValue ?? []).enumerated() {
                    lines.append("path \(i + 1) → \(s(v["target"])) (\(p["steps"]?.intValue ?? 0) steps)")
                    for inp in p["inputs"]?.arrayValue ?? [] {
                        lines.append("  \(inp["constrained"]?.boolValue == true ? "*" : " ") \(pad(s(inp["name"]), 16)) \(s(inp["value"]))")
                    }
                    for d in p["decisions"]?.arrayValue ?? [] {
                        lines.append("    \(s(d["address"])) → \(s(d["target"]))  [\(s(d["kind"]))]")
                    }
                }
                lines.append("(* = constrained by the path condition)")
                return lines.joined(separator: "\n")
            }
        }
    }

    struct Solve: AsyncParsableCommand {
        static let configuration = CommandConfiguration(
            abstract: "Possible values of a register at an address, or the feasibility of a branch.",
            discussion: """
            Examples:
              see symbolic solve bin --at 0x100003f40 --register x0
              see symbolic solve bin --at 0x100003f38 --branch
            """
        )
        @OptionGroup var common: Common
        @Option(help: "Instruction address or name.") var at: String
        @Option(help: "Register whose values to list.") var register: String?
        @Flag(help: "Report whether the conditional branch at --at can be taken / fall through.") var branch = false
        @Option(help: "Values to enumerate.") var maxValues: Int?
        @OptionGroup var search: SymbolicSearchOptions

        func run() async throws {
            let ctx = try await Context(common)
            var args: [String: JSONValue] = ["at": .string(at), "query": .string(branch ? "branch" : "values")]
            if let register { args["register"] = .string(register) }
            if let maxValues { args["max_values"] = .int(Int64(maxValues)) }
            try search.apply(&args)
            let out = await ctx.call("symbolic_solve", args)
            emit(out, format: common.format) { v in
                if v["reachable"]?.boolValue != true { return "\(s(v["at"])) is not reached" }
                if branch {
                    return """
                    branch at \(s(v["at"])): taken → \(s(v["taken_target"])) \(v["taken_feasible"]?.boolValue == true ? "feasible" : "infeasible"), \
                    fall-through → \(s(v["fallthrough_target"])) \(v["fallthrough_feasible"]?.boolValue == true ? "feasible" : "infeasible")
                    """
                }
                let vals = (v["values"]?.arrayValue ?? []).compactMap(\.stringValue)
                var t = "\(s(v["location"])) at \(s(v["at"])): "
                t += v["complete"]?.boolValue == true ? "{\(vals.joined(separator: ", "))}" : "\(vals.count)+ values in [\(s(v["min"])), \(s(v["max"]))]"
                for p in v["paths"]?.arrayValue ?? [] { t += "\n  = \(s(p["expression"]))" }
                return t
            }
        }
    }
}

/// `see value-set`: value-set analysis of a function (the value_set tool).
struct ValueSet: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "value-set",
        abstract: "Value-set analysis: resolve indirect jumps/calls and bound register values in a function.",
        discussion: """
        Examples:
          see value-set bin --function _dispatch
          see value-set bin --function _dispatch --register x8 --at 0x100003f40
        """
    )
    @OptionGroup var common: Common
    @Option(help: "Function (name or address).") var function: String
    @Option(help: "Register (or stack[+0xN]) to report.") var register: String?
    @Option(help: "Instruction address for --register.") var at: String?
    @Flag(help: "Print every block's abstract entry state.") var states = false
    @Flag(help: "Commit the recovered CFG, references and new functions to the project.") var apply = false
    @Flag(help: "Do not disassemble resolved jump targets the CFG lacks.") var noRecover = false

    func run() async throws {
        let ctx = try await Context(common)
        var args: [String: JSONValue] = ["address": .string(function), "include_states": .bool(states),
                                         "apply": .bool(apply), "recover": .bool(!noRecover)]
        if let register { args["register"] = .string(register) }
        if let at { args["at"] = .string(at) }
        let out = await ctx.call("value_set", args)
        emit(out, format: common.format, listKey: "indirect") { v in
            var lines = ["\(s(v["name"])) @ \(s(v["function"]))  \(v["converged"]?.boolValue == true ? "" : "(did not converge)")"]
            for i in v["indirect"]?.arrayValue ?? [] {
                let ts = ((i["targets"]?.arrayValue ?? []).map { "\(s($0["address"]))" } + (i["imports"]?.arrayValue ?? []).map { s($0) }).joined(separator: " ")
                lines.append("  \(s(i["site"])) \(pad(s(i["kind"]), 5)) \(i["resolved"]?.boolValue == true ? "→ \(ts)" : "unresolved \(s(i["value"]))")")
            }
            let added = (v["added_blocks"]?.arrayValue ?? []).map { s($0) }
            if !added.isEmpty { lines.append("  recovered blocks: \(added.joined(separator: " "))") }
            if let val = v["value"] { lines.append("  \(s(val["location"])) at \(s(val["at"])) = \(s(val["value"]))") }
            for st in v["states"]?.arrayValue ?? [] {
                lines.append("  block \(s(st["block"]))")
                if case .object(let m)? = st["values"] { for k in m.keys.sorted() { lines.append("    \(pad(k, 18)) \(s(m[k]))") } }
            }
            return lines.joined(separator: "\n")
        }
    }
}
