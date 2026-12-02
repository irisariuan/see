import ArgumentParser
import Foundation
import SeeCore
import SeeTools

struct Emulate: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "emulate",
        abstract: "Run code with the p-code emulator and print the resulting registers, memory writes and calls.",
        discussion: """
        Examples:
          see emulate /bin/ls --start 0x100004b6c --arg 5 --arg 7
          see emulate code.bin --arch arm64 --base 0x1000 --reg x0=3 --max-steps 100 --trace
          see emulate app --start _decrypt --mem 0x200000=deadbeef --arg 0x200000 --read-mem 0x200000:16
          see emulate fw.bin --arch mips --base 0x80000000 --arg 2 --arg 3
          see emulate tool.exe --start 0x140001000 --calling-convention win64 --arg 1
          see emulate app --list-calling-conventions
        """
    )

    @Argument(help: "Binary to load.") var file: String
    @Option(help: "Architecture (universal slice, or required for raw code: a short name such as arm64, x86_64, mips, ppc, riscv32, msp430, or a SLEIGH language id).") var arch: String?
    @Option(help: "Load address for raw code (hex).") var base: String?
    @Option(help: "Start address or function name (default: first entry point).") var start: String?
    @Option(name: .customLong("arg"), help: "Integer argument in ABI order (repeatable).") var args: [String] = []
    @Option(name: [.customLong("calling-convention"), .customLong("cc")],
            help: "Calling convention: a compiler-spec prototype (__cdecl, __fastcall, MSABI, …), compiler:prototype, a compiler id, or win64/sysv (default: the compiler spec's default).")
    var callingConvention: String?
    @Flag(help: "List the binary's calling conventions and exit.") var listCallingConventions = false
    @Option(name: .customLong("reg"), help: "Initial register value NAME=VALUE (repeatable).") var regs: [String] = []
    @Option(name: .customLong("mem"), help: "Initial memory ADDRESS=HEXBYTES (repeatable).") var mems: [String] = []
    @Option(help: "Maximum instructions.") var maxSteps: Int = 100_000
    @Option(name: .customLong("stop-at"), help: "Stop before this address or name (repeatable).") var stopAt: [String] = []
    @Option(help: "Call policy: skip_imports, skip_all, step_into.") var callPolicy: String = "skip_imports"
    @Option(help: "Return value of skipped calls.") var returnValue: String = "0"
    @Option(name: .customLong("skip"), help: "Skip calls to TARGET[=RETURN_VALUE] (repeatable).") var skips: [String] = []
    @Option(name: .customLong("step-into"), help: "Always execute calls to this target (repeatable).") var stepInto: [String] = []
    @Option(help: "CALLOTHER policy: skip or stop.") var callother: String = "skip"
    @Option(help: "Unimplemented-instruction policy: stop or skip.") var unimplemented: String = "stop"
    @Flag(help: "Treat unmapped memory as zero-filled.") var lenientMemory = false
    @Option(name: .customLong("read-reg"), help: "Report this register's final value (repeatable).") var readRegs: [String] = []
    @Option(name: .customLong("read-mem"), help: "Read ADDRESS:SIZE after the run (repeatable).") var readMems: [String] = []
    @Flag(help: "Include an instruction trace page.") var trace = false
    @Option(help: "Trace entries per page.") var limit: Int = 200
    @Option(help: "Trace page cursor (from a previous run).") var cursor: String?
    @Option(help: "Output format: text or json.") var format: OutputFormat = .text
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 300
    @Flag(help: "Skip auto-analysis (calls to imports are still recognised from the loader).") var noAnalysis = false

    func split(_ s: String, _ sep: Character, _ what: String) throws -> (String, String) {
        guard let i = s.firstIndex(of: sep) else { throw ValidationError("\(what): expected '\(sep)' in '\(s)'") }
        return (String(s[..<i]), String(s[s.index(after: i)...]))
    }

    func run() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let registry = ToolRegistry(workspace: ws)
        var open: [String: JSONValue] = ["path": .string(file)]
        if let arch { open["arch"] = .string(arch) }
        if let base { open["base"] = .string(base) }
        do { _ = try await registry.call("open_binary", arguments: open) } catch { Context.fail(error) }
        let session = ws.sessions()[0]
        if !noAnalysis {
            let t0 = Date()
            while !session.program.status.isComplete {
                if Date().timeIntervalSince(t0) > Double(timeout) { Context.fail(.timeout("analysis did not finish in \(timeout)s")) }
                try await Task.sleep(for: .milliseconds(20))
            }
        }

        if listCallingConventions {
            let out: ToolOutput
            do { out = try await registry.call("list_calling_conventions", arguments: ["binary_id": .string(session.id)]) } catch { Context.fail(error) }
            emit(out, format: format == .ndjson ? .json : format) { v in Emulate.conventionsText(v) }
            return
        }

        var a: [String: JSONValue] = ["binary_id": .string(session.id), "max_steps": .int(Int64(maxSteps)),
                                      "call_policy": .string(callPolicy), "return_value": .string(returnValue),
                                      "callother": .string(callother), "unimplemented": .string(unimplemented),
                                      "lenient_memory": .bool(lenientMemory)]
        a["address"] = .string(start ?? session.image.entryPoints.first?.address.hex ?? session.image.imageBase.hex)
        if !args.isEmpty { a["arguments"] = .array(args.map { .string($0) }) }
        if let callingConvention { a["calling_convention"] = .string(callingConvention) }
        if !regs.isEmpty {
            var m: [String: JSONValue] = [:]
            for r in regs { let (k, v) = try split(r, "=", "--reg"); m[k] = .string(v) }
            a["registers"] = .object(m)
        }
        if !mems.isEmpty {
            a["memory"] = .array(try mems.map { m in let (k, v) = try split(m, "=", "--mem"); return ["address": .string(k), "hex": .string(v)] })
        }
        if !stopAt.isEmpty { a["stop_at"] = .array(stopAt.map { .string($0) }) }
        var hooks: [JSONValue] = []
        for sk in skips {
            if sk.contains("=") {
                let (k, v) = try split(sk, "=", "--skip")
                hooks.append(["address": .string(k), "action": "skip", "return_value": .string(v)])
            } else {
                hooks.append(["address": .string(sk), "action": "skip"])
            }
        }
        for t in stepInto { hooks.append(["address": .string(t), "action": "step_into"]) }
        if !hooks.isEmpty { a["call_hooks"] = .array(hooks) }
        if !readRegs.isEmpty { a["read_registers"] = .array(readRegs.map { .string($0) }) }
        if !readMems.isEmpty {
            a["read_memory"] = .array(try readMems.map { m in
                let (k, v) = try split(m, ":", "--read-mem")
                guard let n = Int(v) ?? Int(v.replacingOccurrences(of: "0x", with: ""), radix: 16) else { throw ValidationError("--read-mem: bad size '\(v)'") }
                return ["address": .string(k), "size": .int(Int64(n))]
            })
        }
        if trace {
            a["include_trace"] = true
            a["limit"] = .int(Int64(limit))
            if let cursor { a["cursor"] = .string(cursor) }
        }

        let out: ToolOutput
        do { out = try await registry.call("emulate", arguments: a) } catch { Context.fail(error) }
        emit(out, format: format == .ndjson ? .json : format) { v in Emulate.text(v) }
    }

    static func conventionsText(_ v: JSONValue) -> String {
        var lines = ["\(s(v["language"])):"]
        for c in v["conventions"]?.arrayValue ?? [] {
            let regs = (c["input_registers"]?.arrayValue ?? []).map { s($0) }.joined(separator: ",")
            let outs = (c["output_registers"]?.arrayValue ?? []).map { s($0) }.joined(separator: ",")
            let stack = c["stack_offset"].flatMap { $0 == .null ? nil : "stack+\(s($0))" } ?? "no stack"
            let def = c["default"]?.boolValue == true ? " (default)" : ""
            lines.append("  \(pad(s(c["name"]) + def, 28)) in: \(regs.isEmpty ? "-" : regs); \(stack)  out: \(outs.isEmpty ? "-" : outs)  ra: \(s(c["return_address"]))")
        }
        return lines.joined(separator: "\n")
    }

    static func text(_ v: JSONValue) -> String {
        var lines: [String] = []
        let st = v["stop_reason"]
        lines.append("stop: \(s(st?["code"])) — \(s(st?["message"]))")
        lines.append("steps: \(s(v["steps"])) (\(s(v["pcode_ops"])) p-code ops, \(s(v["elapsed_ms"])) ms)  start \(s(v["start"]))  final pc \(s(v["final_pc"])) [\(s(v["final_location"]))]")
        if let r = v["return_value"], r != .null { lines.append("return: \(s(r["register"])) = \(s(r["value"]))") }
        if let c = v["calling_convention"], c != .null { lines.append("convention: \(s(c))") }
        let changed = v["changed_registers"]?.arrayValue ?? []
        if !changed.isEmpty {
            lines.append("registers:")
            for c in changed { lines.append("  \(pad(s(c["name"]), 8)) \(s(c["before"])) -> \(s(c["after"]))") }
        }
        if case .object(let m)? = v["registers"] {
            lines.append("requested registers:")
            for (k, x) in m.sorted(by: { $0.key < $1.key }) { lines.append("  \(pad(k, 8)) \(s(x))") }
        }
        let writes = v["memory_writes"]?.arrayValue ?? []
        if !writes.isEmpty {
            lines.append("memory writes (\(s(v["memory_write_bytes"])) bytes):")
            for w in writes {
                let h = s(w["hex"])
                lines.append("  \(s(w["address"])) [\(s(w["size"]))] \(s(w["region"])): \(h.prefix(96))\(w["truncated"]?.boolValue == true || h.count > 96 ? "…" : "")")
            }
        }
        for r in v["memory_reads"]?.arrayValue ?? [] {
            lines.append("read \(s(r["address"])): \(r["hex"] == .null ? "unmapped" : s(r["hex"]))")
        }
        let calls = v["calls"]?.arrayValue ?? []
        if !calls.isEmpty {
            lines.append("calls (\(s(v["call_count"]))):")
            for c in calls {
                let what = c["skipped"]?.boolValue == true ? "skipped -> \(s(c["return_value"]))" : "stepped in"
                lines.append("  #\(s(c["step"])) \(s(c["site"])) -> \(s(c["target"])) \(s(c["name"]))\(c["tail_call"]?.boolValue == true ? " (tail)" : "") \(what)")
            }
        }
        if case .object(let m)? = v["skipped_ops"], !m.isEmpty {
            lines.append("skipped: " + m.sorted { $0.key < $1.key }.map { "\($0.key) ×\(s($0.value))" }.joined(separator: ", "))
        }
        if let t = v["trace"] {
            lines.append("trace (\(s(t["offset"]))+\(s(t["returned"])) of \(s(t["total"]))):")
            for e in t["entries"]?.arrayValue ?? [] {
                var line = "  \(pad(s(e["step"]), 6)) \(s(e["address"]))  \(pad(s(e["instruction"]), 36))"
                if case .object(let w)? = e["writes"], !w.isEmpty {
                    line += " ; " + w.sorted { $0.key < $1.key }.map { "\($0.key)=\(s($0.value))" }.joined(separator: " ")
                }
                lines.append(line)
            }
            if let c = t["next_cursor"], c != .null { lines.append("  … more: --cursor \(s(c))") }
        }
        return lines.joined(separator: "\n")
    }
}
