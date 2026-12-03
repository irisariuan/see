import SeeCore
import SeeAnalysis
import SeeDebugger
import Foundation

/// Watchpoints, expression evaluation, instruction/function tracing with coverage, and
/// record / step-back (docs/debugger.md, "Pro features").
enum DebuggerProTools {
    typealias T = DebuggerTools

    static func hexArg(_ args: ToolArguments, _ key: String) throws(SeeError) -> UInt64? {
        guard let t = args.optionalString(key)?.trimmingCharacters(in: .whitespaces) else { return nil }
        guard t.hasPrefix("0x") || t.hasPrefix("0X"), let v = UInt64(t.dropFirst(2), radix: 16) else {
            throw .invalidArgument(field: key, message: "expected a hex address, got '\(t)'")
        }
        return v
    }

    /// Resolve `text` (hex in `space`, or a See name) to a runtime address.
    static func runtime(_ text: String, space: String, _ d: DebugSession, field: String) async throws(SeeError) -> UInt64 {
        let t = text.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("0x") || t.hasPrefix("0X") {
            guard let v = UInt64(t.dropFirst(2), radix: 16) else { throw .invalidArgument(field: field, message: "bad hex '\(t)'") }
            return space == "static" ? try await d.toRuntime(v) : v
        }
        guard let b = await d.binding, let a = b.program.resolve(t) else {
            throw .invalidArgument(field: field, message: "'\(t)' is not hex and not a name in the linked binary")
        }
        return try await d.toRuntime(a)
    }

    /// debug_trace load / archives: with or without a live session.
    static func archiveAction(_ action: String, _ args: ToolArguments) async throws(SeeError) -> ToolOutput {
        let d: DebugSession? = args.optionalString("debug_id") != nil ? try T.session(args) : nil
        var store: ProjectStore?
        var program: Program?
        if let d {
            store = await DebuggerArchiveTools.store(for: d, in: args.workspace)
            program = await d.binding?.program
        }
        if let bid = args.optionalString("binary_id") {
            guard let s = args.workspace.session(bid) else { throw .notFound("no opened binary \(bid)") }
            store = s.store
            program = s.program
        }
        if action == "archives" {
            guard let store else { throw .invalidArgument(field: "binary_id", message: "give binary_id, or a debug_id linked to an opened binary with a project") }
            if args.bool("delete", default: false) {
                let n = try args.string("name")
                DebuggerArchiveTools.delete(n, from: store)
                return ToolOutput(["deleted": .string(n)], summary: "deleted debug archive \(n)")
            }
            let names = DebuggerArchiveTools.names(in: store)
            return ToolOutput(["archives": .array(names.map { .string($0) }), "project": .string(store.url.path)],
                              summary: "\(names.count) debug archives in the project")
        }
        let a: DebugArchive
        if let p = args.optionalString("path") {
            a = try DebugArchive.read(from: URL(fileURLWithPath: (p as NSString).expandingTildeInPath))
        } else {
            guard let store else { throw .invalidArgument(field: "path", message: "give path, or name with a binary_id / linked debug_id") }
            a = try DebuggerArchiveTools.load(try args.string("name"), from: store)
        }
        let limit = try args.int("limit", default: 200, min: 1, max: 100_000)
        var out = DebuggerArchiveTools.summary(a, program: program, events: limit, records: limit)
        var text = "archive of \(a.debugId): \(a.coverage.count) addresses, \(a.events.count) events, \(a.records.count) step records, \(a.log.count) log lines"
        if let d {
            let (n, e) = await d.importArchive(a)
            if case .object(var o) = out {
                o["imported"] = ["new_addresses": .int(Int64(n)), "events": .int(Int64(e))]
                out = .object(o)
            }
            text += "; merged into \(d.id) (\(n) new addresses)"
        }
        return ToolOutput(out, summary: text, untrusted: true)
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "debug_watchpoint", title: "Debug: watchpoints",
            description: "Data watchpoints: stop when memory is read and/or written. action=set takes `address` (runtime hex by default; address_space=static or a See name for a global in the opened binary) or `variable` (an LLDB variable path in the frame, e.g. \"x\" or \"p->count\"), plus size, kind read / write / read_write / modify, optional condition and ignore_count. The stop reason is \"watchpoint\" with stop.watchpoint_ids. Every watchpoint reports hit_count. method=hardware (default) uses the CPU's debug registers: fast, but only 4 on Apple silicon and x86-64, at most 8 bytes, aligned. Software watchpoints have no count or size limit but are SLOW (the result carries a warning): method=step single-steps every instruction while enabled (about 400–500 instructions per second; write/modify only), method=page write-protects (or, for reads, unmaps) the watched pages with mprotect and handles the faults (every access to those pages costs two calls into the target; system calls touching them fail with EFAULT instead of stopping).",
            inputSchema: Schema.object([
                "debug_id": T.debugID,
                "action": Schema.enumeration("What to do.", ["set", "modify", "remove", "list"]),
                "address": Schema.string("For set: address (hex) or See name."),
                "address_space": Schema.enumeration("How to read a hex address (default runtime).", ["static", "runtime"]),
                "variable": Schema.string("For set: LLDB variable path in the frame instead of an address."),
                "size": Schema.integer("For set: bytes to watch (hardware: up to 8, aligned; software: up to 1 MiB).", min: 1, max: 1 << 20, default: 8),
                "kind": Schema.enumeration("For set: access that triggers.", WatchKind.allCases.map(\.rawValue)),
                "method": Schema.enumeration("For set: hardware (default), step or page (software, slow).", WatchMethod.allCases.map(\.rawValue)),
                "condition": Schema.string("For set/modify: LLDB condition expression (empty string clears it)."),
                "ignore_count": Schema.integer("For set/modify: hits to skip before stopping.", min: 0),
                "enabled": Schema.boolean("For modify: enable or disable."),
                "id": Schema.integer("For modify/remove: watchpoint id.", min: 1),
                "thread_id": T.threadID,
                "frame": Schema.integer("For variable: frame index.", min: 0, default: 0),
            ], required: ["debug_id", "action"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let d = try T.session(args)
            switch try args.string("action") {
            case "set":
                var r = WatchpointRequest(size: try args.int("size", default: 8, min: 1, max: 1 << 20))
                if let k = args.optionalString("kind") {
                    guard let kind = WatchKind(rawValue: k) else { throw .invalidArgument(field: "kind", message: "read, write, read_write or modify") }
                    r.kind = kind
                }
                if let m = args.optionalString("method") {
                    guard let method = WatchMethod(rawValue: m) else { throw .invalidArgument(field: "method", message: "hardware, step or page") }
                    r.method = method
                }
                if r.method == .hardware, r.size > 64 {
                    throw .invalidArgument(field: "size", message: "hardware watchpoints cover at most 8 bytes; use method=step or page")
                }
                if let v = args.optionalString("variable") {
                    r.variable = v
                } else {
                    r.runtimeAddress = try await runtime(try args.string("address"), space: args.optionalString("address_space") ?? "runtime", d, field: "address")
                }
                r.condition = args.optionalString("condition")
                r.ignoreCount = try args.optionalInt("ignore_count")
                r.threadID = try T.threadArg(args)
                r.frame = try args.int("frame", default: 0, min: 0)
                let w = try await d.setWatchpoint(r)
                var text = "watchpoint \(w.id): \(w.kind ?? "?") \(w.size) bytes at \(w.label ?? w.address?.description ?? "?")"
                if let warn = w.warning { text += " — WARNING: \(warn)" }
                return ToolOutput(JSONValue.from(w), summary: text, untrusted: true)
            case "modify":
                let id = try args.int("id", default: 0, min: 1)
                let w = try await d.modifyWatchpoint(id, WatchpointChange(enabled: args.raw["enabled"]?.boolValue,
                                                                         condition: args.raw["condition"]?.stringValue,
                                                                         ignoreCount: try args.optionalInt("ignore_count")))
                return ToolOutput(JSONValue.from(w), summary: "watchpoint \(w.id): \(w.enabled ? "enabled" : "disabled"), \(w.hitCount) hits", untrusted: true)
            case "remove":
                let id = try args.int("id", default: 0, min: 1)
                try await d.removeWatchpoint(id)
                return ToolOutput(["removed": .int(Int64(id))], summary: "removed watchpoint \(id)")
            case "list":
                let ws = try await d.watchpoints()
                return ToolOutput(["watchpoints": JSONValue.from(ws)], summary: "\(ws.count) watchpoints", untrusted: true)
            case let other:
                throw .invalidArgument(field: "action", message: "'\(other)' is not set, modify, remove or list")
            }
        },
        ToolSpec(
            name: "debug_evaluate", title: "Debug: evaluate",
            description: "Evaluate an expression in a stopped frame (LLDB expression evaluator: C/C++/Objective-C/Swift syntax, variables, registers as $x0/$rax, casts, member access). Returns type, value, summary, u64 (with See's static_address/label when it points into the opened binary) and up to max_children children per level. WITH run_code=true (the default) THE EXPRESSION CAN CALL FUNCTIONS IN THE TARGET and change its state; run_code=false allows only variable paths and expressions LLDB can interpret without running target code." + T.untrustedNote,
            inputSchema: Schema.object([
                "debug_id": T.debugID,
                "expression": Schema.string("Expression, e.g. \"argc\", \"argv[1]\", \"*(int *)$sp\", \"greeting\"."),
                "thread_id": T.threadID,
                "frame": Schema.integer("Frame index (0 = innermost).", min: 0, default: 0),
                "language": Schema.string("LLDB language (c, c++, objective-c, swift). Default: the frame's."),
                "run_code": Schema.boolean("Allow running code in the target.", default: true),
                "timeout": Schema.integer("Seconds to allow.", min: 1, max: 120, default: 5),
                "depth": Schema.integer("Child levels to expand.", min: 0, max: 4, default: 1),
                "max_children": Schema.integer("Children per level.", min: 0, max: 256, default: 32),
            ], required: ["debug_id", "expression"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let d = try T.session(args)
            let v = try await d.evaluate(EvaluateRequest(
                try args.string("expression"), threadID: try T.threadArg(args), frame: try args.int("frame", default: 0, min: 0),
                language: args.optionalString("language"), runCode: args.bool("run_code", default: true),
                timeout: Double(try args.int("timeout", default: 5, min: 1, max: 120)),
                depth: try args.int("depth", default: 1, min: 0, max: 4), maxChildren: try args.int("max_children", default: 32, min: 0, max: 256)))
            if let e = v.error { throw .invalidArgument(field: "expression", message: e) }
            var text = "\(v.type ?? "?") \(v.value ?? "")"
            if let s = v.summary { text += " \(s)" }
            if let l = v.label { text += " <\(l)>" }
            return ToolOutput(JSONValue.from(v), summary: text.trimmingCharacters(in: .whitespaces), untrusted: true)
        },
        ToolSpec(
            name: "debug_trace", title: "Debug: trace and coverage",
            description: "Record what the target executes into a bounded trace buffer and a coverage map, then read, summarise, export or save it. action=run: mode=blocks (fastest for coverage) puts auto-continuing breakpoints on every basic-block start of the range (`start`/`end`, a function name as `start` alone = its body, ending when it returns) or of the whole opened binary, runs natively, and single-steps only indirect jumps to learn their targets; once=true disables each breakpoint after its first hit. mode=instructions single-steps up to max_steps instructions (slow: about 400–500 per second), recording every address executed and every call; `start`/`end` limit recording to a range (calls out of it run natively until they return, or out_of_range=stop/follow), `until` ends at an address. mode=functions puts auto-continuing breakpoints on function entries (every function of the opened binary, `functions`, and `symbols` in any module such as \"malloc\" or \"libsystem_c.dylib`puts\") and on their return addresses, recording entries, returns and call edges (action=call_graph), until the process stops, exits or timeout passes (the process is then interrupted). There is no breakpoint cap; they are created in batches (setup_seconds). action=events pages the buffered events, coverage summarises hit addresses per function, export writes addresses / modoff (Lighthouse module+offset) / csv / json to output_path, clear empties the buffer, configure sets buffer_size. action=save writes everything the session recorded (events, coverage, call graph, step records, log) into the linked binary's project (or output_path); action=load reads an archive (`path`, or `name` from action=archives) and, with debug_id, merges its coverage, events and call edges into the session. Sessions released by debug_kill/debug_detach are archived automatically. Runs target code." + T.untrustedNote,
            inputSchema: Schema.object([
                "debug_id": T.debugID,
                "action": Schema.enumeration("What to do.", ["run", "events", "coverage", "call_graph", "export", "save", "load", "archives", "clear", "configure"]),
                "mode": Schema.enumeration("For run.", TraceMode.allCases.map(\.rawValue)),
                "max_steps": Schema.integer("For run (instructions): instructions to execute at most.", min: 1, max: 1_000_000, default: 10_000),
                "start": Schema.string("For run (instructions): range start (hex or See name)."),
                "end": Schema.string("For run (instructions): range end (exclusive). A function name as `start` alone means its whole body."),
                "address_space": Schema.enumeration("How to read hex addresses (default static).", ["static", "runtime"]),
                "until": Schema.array("For run: addresses that end the trace.", items: Schema.string("Address or See name."), maxItems: 64),
                "out_of_range": Schema.enumeration("For run with a range: what to do when execution leaves it.", TraceOutOfRange.allCases.map(\.rawValue)),
                "step_over_calls": Schema.boolean("For run (instructions): step over calls instead of into them.", default: false),
                "stop_at_breakpoints": Schema.boolean("For run (instructions): end at enabled breakpoints.", default: true),
                "functions": Schema.array("For run (functions): functions to trace (See names or static hex); default every function of the opened binary (unless `symbols` is given).", items: Schema.string("Function."), maxItems: 1_000_000),
                "symbols": Schema.array("For run (functions): symbols in any module, \"name\" or \"module`name\" (resolved by LLDB, also in libraries loaded later).", items: Schema.string("Symbol."), maxItems: 10_000),
                "returns": Schema.boolean("For run (functions): also record returns and call edges.", default: true),
                "once": Schema.boolean("For run (functions/blocks): disable each breakpoint after its first hit (coverage only, fastest).", default: false),
                "name": Schema.string("For save/load: archive name in the project (save: default <module>-<debug id>-<time>.seetrace.json)."),
                "path": Schema.string("For load: archive file to read."),
                "binary_id": Schema.string("For load/archives without debug_id: opened binary whose project holds the archives."),
                "delete": Schema.boolean("For archives: delete the archive `name` from the project.", default: false),
                "thread_id": T.threadID,
                "timeout": T.timeout,
                "kind": Schema.enumeration("For events: only this kind.", TraceEvent.Kind.allCases.map(\.rawValue)),
                "offset": Schema.integer("For events: first event.", min: 0, default: 0),
                "limit": Schema.integer("For events/coverage: maximum entries.", min: 1, max: 100_000, default: 200),
                "entries": Schema.boolean("For coverage: include every covered address.", default: false),
                "format": Schema.enumeration("For export.", CoverageFormat.allCases.map(\.rawValue)),
                "output_path": Schema.string("For export: file to write (without it the text is returned)."),
                "buffer_size": Schema.integer("For configure: events kept (oldest are dropped).", min: 1, max: 5_000_000),
            ], required: ["action"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let action = try args.string("action")
            if action == "load" || action == "archives" { return try await archiveAction(action, args) }
            let d = try T.session(args)
            switch action {
            case "run":
                guard let mode = TraceMode(rawValue: args.optionalString("mode") ?? "instructions") else {
                    throw .invalidArgument(field: "mode", message: TraceMode.allCases.map(\.rawValue).joined(separator: ", "))
                }
                var r = TraceRequest(mode: mode, timeout: try T.timeoutArg(args))
                r.threadID = try T.threadArg(args)
                let space = args.optionalString("address_space") ?? "static"
                r.once = args.bool("once", default: false)
                switch mode {
                case .instructions, .blocks:
                    r.maxSteps = try args.int("max_steps", default: 10_000, min: 1, max: 1_000_000)
                    if let s = args.optionalString("start") {
                        let lo = try await runtime(s, space: space, d, field: "start")
                        var hi: UInt64?
                        if let e = args.optionalString("end") {
                            hi = try await runtime(e, space: space, d, field: "end")
                        } else if let b = await d.binding, let st = await d.toStatic(lo), let f = b.program.function(containing: st) {
                            hi = lo &+ (f.highAddress &- st)
                        }
                        guard let hi else { throw .invalidArgument(field: "end", message: "give `end`, or a `start` inside a function of the opened binary") }
                        r.rangeStart = lo
                        r.rangeEnd = hi
                    }
                    for u in try T.stringList(args, "until") { r.until.append(try await runtime(u, space: space, d, field: "until")) }
                    if let o = args.optionalString("out_of_range") {
                        guard let v = TraceOutOfRange(rawValue: o) else { throw .invalidArgument(field: "out_of_range", message: "step_out, stop or follow") }
                        r.outOfRange = v
                    }
                    r.stepOverCalls = args.bool("step_over_calls", default: false)
                    r.stopAtBreakpoints = args.bool("stop_at_breakpoints", default: true)
                case .functions:
                    r.symbols = try T.stringList(args, "symbols")
                    r.returns = args.bool("returns", default: true)
                    let names = try T.stringList(args, "functions")
                    if !names.isEmpty {
                        var statics: [UInt64] = []
                        var runtimes: [UInt64] = []
                        let b = await d.binding
                        for n in names {
                            let t = n.trimmingCharacters(in: .whitespaces)
                            if t.hasPrefix("0x") || t.hasPrefix("0X"), let v = UInt64(t.dropFirst(2), radix: 16) {
                                if space == "runtime" { runtimes.append(v) } else { statics.append(v) }
                            } else if let a = b?.program.resolve(t) {
                                statics.append(a)
                            } else {
                                throw .invalidArgument(field: "functions", message: "'\(t)' is not a function of the opened binary")
                            }
                        }
                        r.functions = statics
                        r.runtimeFunctions = runtimes
                    } else if !r.symbols.isEmpty {
                        r.functions = []
                    }
                }
                let res = try await d.trace(r)
                var text = "\(res.mode) trace: \(res.steps) \(mode == .instructions ? "steps" : "hits") (\(res.reason)), \(res.newAddresses) new / \(res.uniqueAddresses) addresses covered"
                if res.calls > 0 { text += ", \(res.calls) calls" }
                if let n = res.returns { text += ", \(n) returns, \(res.callEdges ?? 0) call edges" }
                if let n = res.blocks { text += ", \(n) block breakpoints" }
                if let n = res.indirect, n > 0 { text += ", \(n) indirect jumps resolved" }
                if res.dropped > 0 { text += ", \(res.dropped) events dropped" }
                text += "; " + T.stateSummary(res.state)
                return ToolOutput(JSONValue.from(res), summary: text, untrusted: true)
            case "events":
                let kind = try args.optionalString("kind").map { k throws(SeeError) -> TraceEvent.Kind in
                    guard let v = TraceEvent.Kind(rawValue: k) else { throw .invalidArgument(field: "kind", message: TraceEvent.Kind.allCases.map(\.rawValue).joined(separator: ", ")) }
                    return v
                }
                let (events, total) = await d.traceEvents(offset: try args.int("offset", default: 0, min: 0),
                                                          limit: try args.int("limit", default: 200, min: 1, max: 100_000), kind: kind)
                let cov = await d.coverage()
                return ToolOutput(["events": JSONValue.from(events), "total": .int(Int64(total)), "dropped": .int(Int64(cov.droppedEvents))],
                                  summary: "\(events.count) of \(total) buffered events", untrusted: true)
            case "coverage":
                let c = await d.coverage(includeEntries: args.bool("entries", default: false), limit: try args.int("limit", default: 200, min: 1, max: 100_000))
                let top = c.functions.sorted { $0.hits > $1.hits }.prefix(3).map(\.name).joined(separator: ", ")
                return ToolOutput(JSONValue.from(c), summary: "\(c.uniqueAddresses) addresses covered (\(c.mappedAddresses) in the binary) in \(c.functions.count) functions" + (top.isEmpty ? "" : "; hottest: \(top)"), untrusted: true)
            case "export":
                let f = args.optionalString("format") ?? "addresses"
                guard let format = CoverageFormat(rawValue: f) else { throw .invalidArgument(field: "format", message: CoverageFormat.allCases.map(\.rawValue).joined(separator: ", ")) }
                let text = await d.exportCoverage(format)
                let lines = text.split(separator: "\n").count
                if let path = args.optionalString("output_path") {
                    let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
                    do { try Data(text.utf8).write(to: url, options: .atomic) }
                    catch { throw .io("cannot write \(url.path): \(error.localizedDescription)") }
                    return ToolOutput(["output_path": .string(url.path), "format": .string(f), "lines": .int(Int64(lines))],
                                      summary: "wrote \(f) coverage to \(url.lastPathComponent)")
                }
                return ToolOutput(["format": .string(f), "text": .string(text)], summary: "\(f) coverage, \(lines) lines", untrusted: true)
            case "clear":
                await d.clearTrace()
                return ToolOutput(["cleared": true], summary: "trace buffer and coverage cleared")
            case "configure":
                let n = try args.int("buffer_size", default: await d.traceCapacity, min: 1, max: 5_000_000)
                try await d.setTraceCapacity(n)
                return ToolOutput(["buffer_size": .int(Int64(n))], summary: "trace buffer keeps \(n) events")
            case "call_graph":
                let edges = await d.callGraph(limit: try args.int("limit", default: 200, min: 1, max: 100_000))
                let top = edges.prefix(3).map { "\($0.caller)→\($0.callee)" }.joined(separator: ", ")
                return ToolOutput(["edges": JSONValue.from(edges)], summary: "\(edges.count) call edges" + (top.isEmpty ? "" : "; most calls: \(top)"), untrusted: true)
            case "save":
                let a = await d.makeArchive()
                if let path = args.optionalString("output_path") {
                    let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
                    try a.write(to: url)
                    return ToolOutput(["path": .string(url.path), "events": .int(Int64(a.events.count)), "addresses": .int(Int64(a.coverage.count)),
                                       "records": .int(Int64(a.records.count)), "log": .int(Int64(a.log.count))],
                                      summary: "saved the session's trace data to \(url.lastPathComponent)")
                }
                guard let store = await DebuggerArchiveTools.store(for: d, in: args.workspace) else {
                    throw .invalidArgument(field: "output_path", message: "the session has no linked binary with a project; give output_path")
                }
                let name = try DebuggerArchiveTools.save(a, name: args.optionalString("name"), in: store)
                return ToolOutput(["project": .string(store.url.path), "name": .string(name), "events": .int(Int64(a.events.count)),
                                   "addresses": .int(Int64(a.coverage.count)), "records": .int(Int64(a.records.count)), "log": .int(Int64(a.log.count))],
                                  summary: "saved the session's trace data in the project as \(name)")
            case let other:
                throw .invalidArgument(field: "action", message: "'\(other)' is not run, events, coverage, call_graph, export, save, load, archives, clear or configure")
            }
        },
        ToolSpec(
            name: "debug_record", title: "Debug: record / step back",
            description: "Lightweight record and replay. action=start makes every later debug_step and debug_continue single-step instructions and save, per instruction, the registers it changed and the bytes of memory it wrote (store addresses are decoded for arm64 and x86-64), so debug_step kind=back can undo them. Continuing while recording is slow and stops after max_steps instructions. list/get show the recorded steps without changing the process; stop ends recording (records are kept for step back unless clear). Step back restores registers and memory only: system calls, file and network I/O, other threads and other processes are not undone.",
            inputSchema: Schema.object([
                "debug_id": T.debugID,
                "action": Schema.enumeration("What to do.", ["start", "stop", "status", "list", "get", "clear"]),
                "capacity": Schema.integer("For start: records kept (oldest dropped).", min: 1, max: 1_000_000, default: 10_000),
                "max_steps": Schema.integer("For start: instructions one step/continue may record.", min: 1, max: 10_000_000, default: 100_000),
                "clear": Schema.boolean("For stop: also discard the records.", default: false),
                "index": Schema.integer("For get: record index.", min: 1),
                "offset": Schema.integer("For list.", min: 0, default: 0),
                "limit": Schema.integer("For list.", min: 1, max: 10_000, default: 100),
            ], required: ["debug_id", "action"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let d = try T.session(args)
            func status(_ s: DebugRecordStatus) -> ToolOutput {
                ToolOutput(JSONValue.from(s), summary: "recording \(s.recording ? "on" : "off"), \(s.records) steps recorded" + (s.dropped > 0 ? ", \(s.dropped) dropped" : ""))
            }
            switch try args.string("action") {
            case "start":
                return status(try await d.startRecording(capacity: try args.optionalInt("capacity"), maxStepsPerRequest: try args.optionalInt("max_steps")))
            case "stop":
                return status(await d.stopRecording(clear: args.bool("clear", default: false)))
            case "status":
                return status(await d.recordStatus)
            case "clear":
                await d.clearRecords()
                return status(await d.recordStatus)
            case "list":
                let recs = await d.stepRecords(offset: try args.int("offset", default: 0, min: 0), limit: try args.int("limit", default: 100, min: 1, max: 10_000))
                return ToolOutput(["records": JSONValue.from(recs), "status": JSONValue.from(await d.recordStatus)], summary: "\(recs.count) recorded steps", untrusted: true)
            case "get":
                let i = try args.int("index", default: 0, min: 1)
                guard let r = await d.stepRecord(index: i) else { throw .notFound("no recorded step \(i)") }
                return ToolOutput(JSONValue.from(r), summary: "step \(r.index) at \(r.label ?? r.pc.description): \(r.text)", untrusted: true)
            case let other:
                throw .invalidArgument(field: "action", message: "'\(other)' is not start, stop, status, list, get or clear")
            }
        },
    ]
}
