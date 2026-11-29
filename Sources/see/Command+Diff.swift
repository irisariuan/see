import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see diff <a> <b>`: BinDiff-style function matching, or one function's block/instruction diff.
struct Diff: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "diff",
        abstract: "Diff two binaries (function matching), or one function with --function.",
        discussion: """
        Examples:
          see diff old/app new/app                       summary + most-changed matches
          see diff old/app new/app --filter unmatched    functions only in one side
          see diff old/app new/app --function _parse     block + instruction + pseudocode diff
          see diff /bin/ls /bin/ls --arch-a arm64e --arch-b x86_64
        """
    )

    @Argument(help: "Old/primary binary.") var a: String
    @Argument(help: "New/secondary binary.") var b: String
    @Option(name: .customLong("arch-a"), help: "Slice of the first binary (arm64, arm64e, x86_64, …).") var archA: String?
    @Option(name: .customLong("arch-b"), help: "Slice of the second binary.") var archB: String?
    @Option(help: "Diff one function (name or address in the first binary; matched automatically in the second).") var function: String?
    @Option(help: "Function in the second binary (default: the matched one).") var functionB: String?
    @Option(help: "Rows: all, changed, identical, unmatched, unmatched_a, unmatched_b.") var filter: String = "changed"
    @Option(help: "Only matches with similarity ≥ this (0–1).") var minSimilarity: Double?
    @Option(help: "Maximum rows / edit operations.") var limit: Int = 50
    @Option(help: "Pagination cursor.") var cursor: String?
    @Option(help: "Output format.") var format: OutputFormat = .text
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 300
    @Flag(help: "Skip the fuzzy matching pass.") var noFuzzy = false
    @Flag(help: "With --function: also print unchanged instructions.") var all = false
    @Flag(help: "With --function: skip the pseudocode diff.") var noPseudocode = false
    @Flag(help: "Do not load or save annotations.") var ephemeral = false

    func run() async throws {
        let ws = Workspace(projectsDirectory: ephemeral ? nil : Workspace.defaultProjectsDirectory)
        let registry = ToolRegistry(workspace: ws)
        func call(_ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
            do { return try await registry.call(tool, arguments: args) } catch { Context.fail(error) }
        }
        func open(_ path: String, _ arch: String?) async -> String {
            var args: [String: JSONValue] = ["path": .string(path)]
            if let arch { args["arch"] = .string(arch) }
            return s(await call("open_binary", args).structured["binary_id"])
        }
        let ida = await open(a, archA), idb = await open(b, archB)
        let start = Date()
        for id in Set([ida, idb]) {
            guard let session = ws.session(id) else { continue }
            var last = ""
            while true {
                let st = session.program.status
                if st.message != last, st.phase.rawValue != last {
                    FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(start)))s] \(id): \(st.message)\n".utf8))
                    last = st.phase.rawValue
                }
                if st.isComplete { break }
                if Date().timeIntervalSince(start) > Double(timeout) { Context.fail(.timeout("analysis did not finish in \(timeout)s")) }
                try await Task.sleep(for: .milliseconds(20))
            }
        }

        if let function {
            var args: [String: JSONValue] = ["binary_a": .string(ida), "binary_b": .string(idb), "address_a": .string(function),
                                             "include_equal": .bool(all), "include_pseudocode": .bool(!noPseudocode),
                                             "limit": .int(Int64(min(max(limit, 1), 2000)))]
            if let functionB { args["address_b"] = .string(functionB) }
            if let cursor { args["cursor"] = .string(cursor) }
            let out = await call("diff_function", args)
            emit(out, format: format) { v in Self.renderFunction(v) }
            return
        }

        var args: [String: JSONValue] = ["binary_a": .string(ida), "binary_b": .string(idb), "filter": .string(filter),
                                         "fuzzy": .bool(!noFuzzy), "limit": .int(Int64(min(max(limit, 1), 1000)))]
        if let minSimilarity { args["min_similarity"] = .double(minSimilarity) }
        if let cursor { args["cursor"] = .string(cursor) }
        let out = await call("diff_binaries", args)
        emit(out, format: format, listKey: filter.hasPrefix("unmatched") ? "unmatched" : "matches") { v in Self.renderBinaries(v, a: a, b: b) }
    }

    static func num(_ v: JSONValue?) -> Double {
        switch v {
        case .double(let d)?: d
        case .int(let i)?: Double(i)
        default: 0
        }
    }

    static func renderBinaries(_ v: JSONValue, a: String, b: String) -> String {
        let sm = v["summary"]
        let passes = (sm?["passes"]?.objectValue ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key) \(s($0.value))" }.joined(separator: ", ")
        var lines = [
            "A: \(a)  (\(s(sm?["functions_a"])) functions)",
            "B: \(b)  (\(s(sm?["functions_b"])) functions)",
            "matched \(s(sm?["matched"])): \(s(sm?["identical"])) identical, \(s(sm?["changed"])) changed; only in A \(s(sm?["unmatched_a"])), only in B \(s(sm?["unmatched_b"]))",
            "similarity \(s(sm?["similarity"]))   passes: \(passes)   (\(s(sm?["elapsed_ms"])) ms)",
            "",
        ]
        if let rows = v["matches"]?.arrayValue {
            lines.append("\(s(v["filter"])) matches: \(s(v["total"]))")
            lines.append("  sim    conf   pass         address A        name A  →  address B        name B")
            for m in rows {
                let sim = String(format: "%.3f", num(m["similarity"])), conf = String(format: "%.2f", num(m["confidence"]))
                let nb = s(m["name_b"]) == s(m["name_a"]) ? "" : "  " + s(m["name_b"])
                lines.append("  \(sim)  \(conf)   \(pad(s(m["pass"]), 11))  \(pad(s(m["address_a"]), 16)) \(s(m["name_a"]))  →  \(s(m["address_b"]))\(nb)")
            }
        } else if let rows = v["unmatched"]?.arrayValue {
            lines.append("unmatched: \(s(v["total"]))")
            for u in rows {
                lines.append("  \(s(u["side"]).uppercased())  \(pad(s(u["address"]), 16)) \(pad(s(u["instructions"]), 6)) insns  \(s(u["name"]))")
            }
        }
        return lines.joined(separator: "\n")
    }

    static func renderFunction(_ v: JSONValue) -> String {
        let st = v["stats"]
        var lines = [
            "\(s(v["name_a"])) @ \(s(v["address_a"]))  ↔  \(s(v["name_b"])) @ \(s(v["address_b"]))",
            v["identical"]?.boolValue == true
                ? "identical (\(s(st?["equal"])) instructions)"
                : "similarity \(s(v["similarity"]))   equal \(s(st?["equal"]))  +\(s(st?["inserted"]))  −\(s(st?["deleted"]))  ~\(s(st?["changed"]))",
            "blocks: \(v["blocks"]?.arrayValue?.count ?? 0) matched, \(v["unmatched_blocks_a"]?.arrayValue?.count ?? 0) only in A, \(v["unmatched_blocks_b"]?.arrayValue?.count ?? 0) only in B",
            "",
        ]
        for o in v["operations"]?.arrayValue ?? [] {
            switch s(o["op"]) {
            case "equal": lines.append("  \(pad(s(o["address_a"]), 14))  \(s(o["text_a"]))")
            case "delete": lines.append("- \(pad(s(o["address_a"]), 14))  \(s(o["text_a"]))")
            case "insert": lines.append("+ \(pad(s(o["address_b"]), 14))  \(s(o["text_b"]))")
            default: lines.append("~ \(pad(s(o["address_a"]), 14))  \(pad(s(o["text_a"]), 34)) →  \(s(o["text_b"]))   [\(s(o["address_b"]))]")
            }
        }
        if let p = v["pseudocode_diff"]?.stringValue, !p.isEmpty { lines += ["", p] }
        if let e = v["pseudocode_error"]?.stringValue { lines += ["", "(pseudocode diff unavailable: \(e))"] }
        return lines.joined(separator: "\n")
    }
}
