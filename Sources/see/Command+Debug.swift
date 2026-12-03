import ArgumentParser
import Foundation
import SeeCore
import SeeTools
import SeeDebugger

/// `see debug` — a small non-interactive LLDB driver (plus a line REPL) over the debug_* tools.
struct Debug: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "debug",
        abstract: "Debug a binary with LLDB (runs the target's code).",
        subcommands: [DebugRun.self, DebugREPL.self]
    )
}

struct DebugTargetOptions: ParsableArguments {
    @Option(name: .customLong("break"), help: "Breakpoint: See static address (0x…), See name, or LLDB symbol. Repeatable.") var breaks: [String] = []
    @Option(name: .customLong("arg"), help: "Argument passed to the target. Repeatable.") var args: [String] = []
    @Option(name: .customLong("env"), help: "Environment variable KEY=VALUE. Repeatable.") var env: [String] = []
    @Option(help: "Working directory of the target.") var cwd: String?
    @Flag(help: "Stop at the first instruction.") var stopAtEntry = false
    @Flag(help: "Disable ASLR.") var disableAslr = false
    @Option(help: "Seconds to wait for each stop.") var stopTimeout: Int = 30
    @Option(name: .customLong("logpoint"), help: "Logpoint ADDR=MESSAGE: log MESSAGE ({expr} evaluated in the frame) at ADDR without stopping. Repeatable.") var logpoints: [String] = []

    func launchArguments(binaryID: String) throws -> [String: JSONValue] {
        var e: [String: JSONValue] = [:]
        for kv in env {
            guard let eq = kv.firstIndex(of: "=") else { throw ValidationError("--env expects KEY=VALUE, got '\(kv)'") }
            e[String(kv[..<eq])] = .string(String(kv[kv.index(after: eq)...]))
        }
        var a: [String: JSONValue] = [
            "binary_id": .string(binaryID),
            "args": .array(args.map { .string($0) }),
            "env": .object(e),
            "stop_at_entry": .bool(stopAtEntry),
            "disable_aslr": .bool(disableAslr),
            "break": .array(breaks.map { .string($0) }),
            "timeout": .int(Int64(stopTimeout)),
        ]
        var lps: [JSONValue] = []
        for spec in logpoints {
            guard let eq = spec.firstIndex(of: "=") else { throw ValidationError("--logpoint expects ADDR=MESSAGE, got '\(spec)'") }
            lps.append(["address": .string(String(spec[..<eq])), "log": .string(String(spec[spec.index(after: eq)...]))])
        }
        if !lps.isEmpty { a["logpoints"] = .array(lps) }
        if let cwd { a["cwd"] = .string(cwd) }
        return a
    }
}

/// Shared plumbing for the debug subcommands.
struct DebugDriver {
    let ctx: Context
    let format: OutputFormat

    func call(_ tool: String, _ args: [String: JSONValue]) async throws(SeeError) -> ToolOutput {
        try await ctx.registry.call(tool, arguments: args)
    }

    func fail(_ e: SeeError) async -> Never {
        await DebuggerManager.shared.shutdownAll()
        Context.fail(e)
    }

    var registerNames: [String] {
        switch ctx.session.image.architecture {
        case .x86_64, .x86: ["rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9"]
        default: ["pc", "sp", "fp", "lr", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
        }
    }

    static func frameText(_ f: JSONValue) -> String {
        var t = "#\(s(f["index"])) \(pad(s(f["pc"]), 18)) "
        if let st = f["static_address"]?.stringValue { t += "[\(st)] " }
        t += f["label"]?.stringValue ?? f["function"]?.stringValue ?? "?"
        if let m = f["module"]?.stringValue { t += "  (\(m))" }
        if let file = f["file"]?.stringValue { t += "  \((file as NSString).lastPathComponent):\(s(f["line"]))" }
        return t
    }

    static func stateText(_ v: JSONValue) -> String {
        var t = "\(s(v["debug_id"])) \(s(v["state"]))"
        if let stop = v["stop"] {
            t += " — \(s(stop["reason"]))"
            if let d = stop["description"]?.stringValue { t += " (\(d))" }
            if let f = stop["frame"] { t += "\n  " + frameText(f) }
        }
        if s(v["state"]) == "exited" { t += " — exit status \(v["exit_status"]?.intValue.map(String.init) ?? "?")" }
        if let w = v["stop"]?["watchpoint_ids"]?.arrayValue, !w.isEmpty {
            t += " — watchpoint \(w.compactMap { $0.intValue.map(String.init) }.joined(separator: ","))"
        }
        if let note = v["note"]?.stringValue { t += "\n  note: \(note)" }
        for l in v["log"]?.arrayValue ?? [] {
            let bp = l["breakpoint_id"]?.intValue.map { "#\($0)" } ?? ""
            t += "\n  log\(bp) \(l["label"]?.stringValue ?? s(l["pc"])): \(s(l["message"]))"
        }
        if v["timed_out"]?.boolValue == true { t += " — timed out, still running" }
        if let slide = v["slide"]?.intValue { t += "\n  slide \(slide >= 0 ? "+" : "-")0x\(String(slide.magnitude, radix: 16))" }
        return t
    }

    /// State + registers + backtrace at a stop.
    func snapshot(_ debugID: String, _ st: JSONValue) async throws(SeeError) -> JSONValue {
        var rec: [String: JSONValue] = ["state": st]
        let isStopped = ["stopped", "crashed", "suspended"].contains(s(st["state"]))
        if isStopped {
            let regs = try await call("debug_registers", ["debug_id": .string(debugID), "names": .array(registerNames.map { .string($0) })])
            rec["registers"] = regs.structured["registers"] ?? .null
            let bt = try await call("debug_backtrace", ["debug_id": .string(debugID), "limit": 32])
            rec["backtrace"] = bt.structured["frames"] ?? .null
        }
        return .object(rec)
    }

    func print(_ rec: JSONValue) {
        switch format {
        case .ndjson: Swift.print(rec.jsonString())
        case .json: break
        case .text:
            Swift.print(Self.stateText(rec["state"] ?? .null))
            if let regs = rec["registers"]?.arrayValue {
                let line = regs.compactMap { r -> String? in
                    guard let v = r["u64"]?.stringValue ?? r["value"]?.stringValue else { return nil }
                    return "\(s(r["name"]))=\(v)" + (r["label"]?.stringValue.map { "<\($0)>" } ?? "")
                }
                Swift.print("  regs: " + line.joined(separator: " "))
            }
            if let frames = rec["backtrace"]?.arrayValue {
                for f in frames { Swift.print("  " + Self.frameText(f)) }
            }
        }
    }
}

struct DebugRun: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "run",
        abstract: "Launch under LLDB, print state, registers and backtrace at every stop.",
        discussion: "Example: see debug run ./a.out --break main --until-exit --format json"
    )
    @OptionGroup var common: Common
    @OptionGroup var target: DebugTargetOptions
    @Flag(help: "Keep continuing after each stop until the process exits.") var untilExit = false
    @Option(help: "Stop after this many stops (then kill the process).") var maxStops: Int = 100
    @Option(name: .customLong("watch"), help: "Watchpoint ADDR[:SIZE[:KIND]] set at the first stop (KIND read, write, read_write, modify; ADDR a See name or static hex). Repeatable.") var watches: [String] = []
    @Flag(help: "After the first stop, trace every function entry of the binary until the process exits.") var traceFunctions = false
    @Flag(help: "After the first stop, trace every basic block of the binary (breakpoints at block starts) until the process exits.") var traceBlocks = false
    @Flag(help: "With --trace-blocks or --trace-functions: drop each breakpoint after its first hit (coverage without hit counts, near native speed).") var traceOnce = false
    @Option(help: "After the first stop, single-step and trace up to N instructions.") var traceInstructions: Int?
    @Option(help: "Write the trace coverage to this file.") var coverageOut: String?
    @Option(help: "Coverage file format: addresses, modoff, csv, json.") var coverageFormat: String = "modoff"

    func run() async throws {
        let ctx = try await Context(common)
        let d = DebugDriver(ctx: ctx, format: common.format)
        var records: [JSONValue] = []
        let launchArgs = try target.launchArguments(binaryID: ctx.session.id)
        do throws(SeeError) {
            let launched = try await d.call("debug_launch", launchArgs)
            let id = s(launched.structured["debug_id"])
            var st = launched.structured
            var stops = 0
            let isStopped = { (v: JSONValue) in ["stopped", "crashed", "suspended"].contains(s(v["state"])) }
            if isStopped(st) {
                for w in watches {
                    let parts = w.split(separator: ":").map(String.init)
                    var a: [String: JSONValue] = ["debug_id": .string(id), "action": "set", "address": .string(parts[0]), "address_space": "static"]
                    if parts.count > 1, let n = Int64(parts[1]) { a["size"] = .int(n) }
                    if parts.count > 2 { a["kind"] = .string(parts[2]) }
                    let out = try await d.call("debug_watchpoint", a)
                    if common.format == .text { Swift.print(out.summary) }
                }
                var traced: ToolOutput?
                if traceBlocks {
                    traced = try await d.call("debug_trace", ["debug_id": .string(id), "action": "run", "mode": "blocks", "once": .bool(traceOnce),
                                                              "timeout": .int(Int64(max(target.stopTimeout, 30)))])
                } else if traceFunctions {
                    traced = try await d.call("debug_trace", ["debug_id": .string(id), "action": "run", "mode": "functions", "once": .bool(traceOnce),
                                                              "timeout": .int(Int64(max(target.stopTimeout, 30)))])
                } else if let n = traceInstructions {
                    traced = try await d.call("debug_trace", ["debug_id": .string(id), "action": "run", "max_steps": .int(Int64(n)),
                                                              "timeout": .int(Int64(max(target.stopTimeout, 30)))])
                }
                if let traced {
                    if common.format == .text { Swift.print(traced.summary) }
                    records.append(["trace": traced.structured])
                    let cov = try await d.call("debug_trace", ["debug_id": .string(id), "action": "coverage"])
                    records.append(["coverage": cov.structured])
                    if common.format == .text {
                        Swift.print(cov.summary)
                        for fn in (cov.structured["functions"]?.arrayValue ?? []).prefix(40) {
                            Swift.print("  \(pad(s(fn["address"]), 14)) \(pad(s(fn["name"]), 32)) \(fn["instructions_hit"]?.intValue ?? 0)/\(fn["instructions"]?.intValue ?? 0) insns, \(fn["hits"]?.intValue ?? 0) hits")
                        }
                    }
                    st = traced.structured["state"] ?? st
                }
                if let path = coverageOut {
                    let out = try await d.call("debug_trace", ["debug_id": .string(id), "action": "export", "format": .string(coverageFormat), "output_path": .string(path)])
                    if common.format == .text { Swift.print(out.summary) }
                }
            }
            while true {
                let rec = try await d.snapshot(id, st)
                records.append(rec)
                d.print(rec)
                let state = s(st["state"])
                if state == "exited" || state == "detached" { break }
                stops += 1
                if !untilExit || stops >= maxStops { break }
                st = try await d.call("debug_continue", ["debug_id": .string(id), "timeout": .int(Int64(target.stopTimeout))]).structured
            }
            if !["exited", "detached"].contains(s(st["state"])) {
                let k = try await d.call("debug_kill", ["debug_id": .string(id)])
                if common.format == .text { Swift.print("killed: \(k.summary)") }
                records.append(["killed": k.structured])
            }
            if common.format == .json {
                Swift.print(JSONValue.object(["stops": .array(records), "final": st]).jsonString(pretty: true))
            }
            await DebuggerManager.shared.shutdownAll()
            if s(st["state"]) == "exited", let code = st["exit_status"]?.intValue, common.format == .text {
                FileHandle.standardError.write(Data("process exited with status \(code)\n".utf8))
            }
        } catch {
            await d.fail(error)
        }
    }
}

struct DebugREPL: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "repl",
        abstract: "Line-oriented debugger prompt (type `help`).",
        discussion: DebugREPL.help
    )
    @OptionGroup var common: Common
    @OptionGroup var target: DebugTargetOptions

    static let help = """
    c | s [KIND] | n | si | ni | finish        continue / step (into, over, out, instruction, instruction_over)
    back [N]                                   step back N recorded instructions (needs `rec on`)
    b ADDR | bl | bd ID                        set / list / delete breakpoints
    bi ID N | bc ID [COND] | ben ID | bdis ID  ignore count / condition / enable / disable
    lp ADDR MESSAGE...                         logpoint: log MESSAGE ({expr} evaluated) without stopping
    bcmd ID [--continue] CMD...                add an LLDB command run on each hit
    log                                        logpoint and command output
    w ADDR [SIZE] [read|write|read_write|modify] | wl | wd ID   watchpoints (ADDR runtime hex or See name)
    p EXPR                                     evaluate an expression in the frame
    trace [N] | trace fn NAME | tracef         trace N instructions / one function / every function entry
    cov [export PATH [FORMAT]]                 coverage summary or export (addresses, modoff, csv, json)
    rec on|off | rl                            record for step back / list recorded steps
    regs [NAMES|all] | x ADDR [N] | bt | threads | state | kill | q
    """

    func run() async throws {
        let ctx = try await Context(common)
        let d = DebugDriver(ctx: ctx, format: common.format)
        var launch = try target.launchArguments(binaryID: ctx.session.id)
        if target.breaks.isEmpty && !target.stopAtEntry { launch["stop_at_entry"] = true }
        let id: String
        do throws(SeeError) {
            let out = try await d.call("debug_launch", launch)
            id = s(out.structured["debug_id"])
            show(out, d)
        } catch { await d.fail(error) }
        let did: JSONValue = .string(id)
        while true {
            FileHandle.standardError.write(Data("(see) ".utf8))
            guard let line = readLine() else { break }
            let w = line.split(separator: " ").map(String.init)
            guard let cmd = w.first else { continue }
            let rest = Array(w.dropFirst())
            let t: Int64 = Int64(target.stopTimeout)
            do throws(SeeError) {
                switch cmd {
                case "c", "continue": show(try await d.call("debug_continue", ["debug_id": did, "timeout": .int(t)]), d)
                case "s", "step": show(try await d.call("debug_step", ["debug_id": did, "kind": .string(rest.first ?? "into"), "timeout": .int(t)]), d)
                case "n", "next": show(try await d.call("debug_step", ["debug_id": did, "kind": "over", "timeout": .int(t)]), d)
                case "si": show(try await d.call("debug_step", ["debug_id": did, "kind": "instruction", "timeout": .int(t)]), d)
                case "ni": show(try await d.call("debug_step", ["debug_id": did, "kind": "instruction_over", "timeout": .int(t)]), d)
                case "finish": show(try await d.call("debug_step", ["debug_id": did, "kind": "out", "timeout": .int(t)]), d)
                case "b", "break":
                    guard let a = rest.first else { print("usage: b ADDR|NAME"); continue }
                    show(try await d.call("debug_breakpoint", ["debug_id": did, "action": "set", "address": .string(a)]), d)
                case "bl": show(try await d.call("debug_breakpoint", ["debug_id": did, "action": "list"]), d)
                case "bd":
                    guard let n = rest.first.flatMap({ Int64($0) }) else { print("usage: bd ID"); continue }
                    show(try await d.call("debug_breakpoint", ["debug_id": did, "action": "remove", "id": .int(n)]), d)
                case "regs", "r":
                    var a: [String: JSONValue] = ["debug_id": did]
                    if rest == ["all"] { a["all"] = true } else if !rest.isEmpty { a["names"] = .array(rest.map { .string($0) }) }
                    let out = try await d.call("debug_registers", a)
                    if common.format == .text {
                        for r in out.structured["registers"]?.arrayValue ?? [] {
                            print("  \(pad(s(r["name"]), 6)) \(s(r["value"]))" + (r["label"]?.stringValue.map { "  <\($0)>" } ?? ""))
                        }
                    } else { print(out.structured.jsonString()) }
                case "x":
                    guard let a = rest.first else { print("usage: x ADDR [N]"); continue }
                    let n = Int64(rest.dropFirst().first ?? "64") ?? 64
                    let out = try await d.call("debug_read_memory", ["debug_id": did, "address": .string(a), "size": .int(n)])
                    if common.format == .text { print(hexdump(out.structured)) } else { print(out.structured.jsonString()) }
                case "bt":
                    let out = try await d.call("debug_backtrace", ["debug_id": did])
                    if common.format == .text {
                        for f in out.structured["frames"]?.arrayValue ?? [] { print("  " + DebugDriver.frameText(f)) }
                    } else { print(out.structured.jsonString()) }
                case "back": show(try await d.call("debug_step", ["debug_id": did, "kind": "back", "count": .int(Int64(rest.first ?? "1") ?? 1)]), d)
                case "bi", "bc", "ben", "bdis":
                    guard let n = rest.first.flatMap({ Int64($0) }) else { print("usage: \(cmd) ID ..."); continue }
                    var a: [String: JSONValue] = ["debug_id": did, "action": "modify", "id": .int(n)]
                    switch cmd {
                    case "bi": a["ignore_count"] = .int(Int64(rest.dropFirst().first ?? "0") ?? 0)
                    case "bc": a["condition"] = .string(rest.dropFirst().joined(separator: " "))
                    case "ben": a["enabled"] = true
                    default: a["enabled"] = false
                    }
                    show(try await d.call("debug_breakpoint", a), d)
                case "lp":
                    guard rest.count >= 2 else { print("usage: lp ADDR MESSAGE..."); continue }
                    show(try await d.call("debug_breakpoint", ["debug_id": did, "action": "set", "address": .string(rest[0]),
                                                                "log": .string(rest.dropFirst().joined(separator: " "))]), d)
                case "bcmd":
                    guard let n = rest.first.flatMap({ Int64($0) }) else { print("usage: bcmd ID [--continue] CMD..."); continue }
                    var words = Array(rest.dropFirst())
                    let cont = words.first == "--continue"
                    if cont { words.removeFirst() }
                    let list = try await d.call("debug_breakpoint", ["debug_id": did, "action": "list"])
                    let old = list.structured["breakpoints"]?.arrayValue?.first { $0["id"]?.intValue == Int(n) }?["commands"]?.arrayValue ?? []
                    var a: [String: JSONValue] = ["debug_id": did, "action": "modify", "id": .int(n),
                                                  "commands": .array(old + (words.isEmpty ? [] : [.string(words.joined(separator: " "))]))]
                    if cont { a["auto_continue"] = true }
                    show(try await d.call("debug_breakpoint", a), d)
                case "log":
                    let out = try await d.call("debug_breakpoint", ["debug_id": did, "action": "log", "limit": 10000])
                    if common.format == .text {
                        for l in out.structured["log"]?.arrayValue ?? [] {
                            print("  [\(l["seq"]?.intValue ?? 0)] #\(l["breakpoint_id"]?.intValue ?? 0) \(l["label"]?.stringValue ?? s(l["pc"])): \(s(l["message"]))")
                        }
                    } else { print(out.structured.jsonString()) }
                case "w":
                    guard let a = rest.first else { print("usage: w ADDR [SIZE] [KIND]"); continue }
                    var args: [String: JSONValue] = ["debug_id": did, "action": "set", "address": .string(a)]
                    if rest.count > 1, let n = Int64(rest[1]) { args["size"] = .int(n) }
                    if rest.count > 2 { args["kind"] = .string(rest[2]) }
                    show(try await d.call("debug_watchpoint", args), d)
                case "wl":
                    let out = try await d.call("debug_watchpoint", ["debug_id": did, "action": "list"])
                    if common.format == .text {
                        for w in out.structured["watchpoints"]?.arrayValue ?? [] {
                            print("  \(w["id"]?.intValue ?? 0): \(s(w["kind"])) \(w["size"]?.intValue ?? 0) bytes at \(w["label"]?.stringValue ?? s(w["address"])), \(w["hit_count"]?.intValue ?? 0) hits\(w["enabled"]?.boolValue == false ? " (disabled)" : "")")
                        }
                    } else { print(out.structured.jsonString()) }
                case "wd":
                    guard let n = rest.first.flatMap({ Int64($0) }) else { print("usage: wd ID"); continue }
                    show(try await d.call("debug_watchpoint", ["debug_id": did, "action": "remove", "id": .int(n)]), d)
                case "p", "print":
                    guard !rest.isEmpty else { print("usage: p EXPR"); continue }
                    let out = try await d.call("debug_evaluate", ["debug_id": did, "expression": .string(rest.joined(separator: " "))])
                    if common.format == .text {
                        print("  " + out.summary)
                        for c in out.structured["children"]?.arrayValue ?? [] {
                            print("    \(s(c["name"])) = \(c["value"]?.stringValue ?? c["summary"]?.stringValue ?? "")")
                        }
                    } else { print(out.structured.jsonString()) }
                case "trace":
                    var a: [String: JSONValue] = ["debug_id": did, "action": "run", "timeout": .int(max(t, 120))]
                    if rest.first == "fn", rest.count > 1 { a["start"] = .string(rest[1]) }
                    else if let n = rest.first.flatMap({ Int64($0) }) { a["max_steps"] = .int(n) }
                    show(try await d.call("debug_trace", a), d)
                case "tracef":
                    show(try await d.call("debug_trace", ["debug_id": did, "action": "run", "mode": "functions", "timeout": .int(max(t, 120))]), d)
                case "cov":
                    if rest.first == "export", rest.count > 1 {
                        show(try await d.call("debug_trace", ["debug_id": did, "action": "export", "output_path": .string(rest[1]),
                                                               "format": .string(rest.count > 2 ? rest[2] : "modoff")]), d)
                    } else {
                        let out = try await d.call("debug_trace", ["debug_id": did, "action": "coverage"])
                        if common.format == .text {
                            print(out.summary)
                            for fn in out.structured["functions"]?.arrayValue ?? [] {
                                print("  \(pad(s(fn["address"]), 14)) \(pad(s(fn["name"]), 32)) \(fn["instructions_hit"]?.intValue ?? 0)/\(fn["instructions"]?.intValue ?? 0) insns, \(fn["hits"]?.intValue ?? 0) hits")
                            }
                        } else { print(out.structured.jsonString()) }
                    }
                case "rec":
                    show(try await d.call("debug_record", ["debug_id": did, "action": rest.first == "off" ? "stop" : "start"]), d)
                case "rl":
                    let out = try await d.call("debug_record", ["debug_id": did, "action": "list", "limit": 10000])
                    if common.format == .text {
                        for r in out.structured["records"]?.arrayValue ?? [] {
                            let regs = (r["registers"]?.arrayValue ?? []).map { "\(s($0["name"]))=\(s($0["after"]))" }.joined(separator: " ")
                            let mem = (r["memory"]?.arrayValue ?? []).map { "[\(s($0["address"]))] \(s($0["old"]))→\(s($0["new"]))" }.joined(separator: " ")
                            print("  \(r["index"]?.intValue ?? 0) \(pad(r["label"]?.stringValue ?? s(r["pc"]), 20)) \(pad(s(r["text"]), 34)) \(regs) \(mem)")
                        }
                    } else { print(out.structured.jsonString()) }
                case "help", "?": print(Self.help)
                case "threads": show(try await d.call("debug_threads", ["debug_id": did]), d)
                case "state": show(try await d.call("debug_state", ["debug_id": did]), d)
                case "kill": show(try await d.call("debug_kill", ["debug_id": did]), d); await DebuggerManager.shared.shutdownAll(); return
                case "q", "quit", "exit": await DebuggerManager.shared.shutdownAll(); return
                default: print("unknown command '\(cmd)'")
                }
            } catch {
                FileHandle.standardError.write(Data("error: \(error.code): \(error.message)\n".utf8))
            }
        }
        await DebuggerManager.shared.shutdownAll()
    }

    func show(_ out: ToolOutput, _ d: DebugDriver) {
        if common.format == .text {
            if out.structured["state"] != nil { print(DebugDriver.stateText(out.structured)) } else { print(out.summary) }
        } else {
            print(out.structured.jsonString(pretty: common.format == .json))
        }
    }

    func hexdump(_ v: JSONValue) -> String {
        let hex = Array(s(v["hex"]).utf8)
        guard let base = UInt64(s(v["address"]).dropFirst(2), radix: 16) else { return s(v["hex"]) }
        var bytes: [UInt8] = []
        var i = 0
        while i + 1 < hex.count { bytes.append(UInt8(String(decoding: hex[i...i + 1], as: UTF8.self), radix: 16) ?? 0); i += 2 }
        var lines: [String] = []
        for off in stride(from: 0, to: bytes.count, by: 16) {
            let row = bytes[off..<min(off + 16, bytes.count)]
            let h = row.map { String(format: "%02x", $0) }.joined(separator: " ")
            let a = String(row.map { (0x20...0x7e).contains($0) ? Character(UnicodeScalar($0)) : "." })
            lines.append("  0x\(String(base + UInt64(off), radix: 16))  \(pad(h, 48)) \(a)")
        }
        return lines.joined(separator: "\n")
    }
}
