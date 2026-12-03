import SeeCore
import SeeAnalysis
import SeeEmulator
import SeeSymbolic
import Foundation

/// Symbolic execution and value-set analysis (SeeSymbolic, docs/symbolic.md).
enum SymbolicTools {
    static let maxConstraintsShown = 32

    static func hex(_ v: UInt128) -> String { "0x" + String(v, radix: 16) }

    /// Exploration options shared by symbolic_reach and symbolic_solve.
    static let explorationSchema: [String: JSONValue] = [
        "strategy": Schema.enumeration("Path search order: dfs (default; reaches deep targets fast) or bfs (shortest paths first).", SearchStrategy.allCases.map(\.rawValue)),
        "loop_bound": Schema.integer("Times one instruction may execute on a path before the path is dropped.", min: 1, max: 1000, default: 8),
        "max_steps": Schema.integer("Total instructions over all paths.", min: 1, max: 10_000_000, default: 200_000),
        "max_states": Schema.integer("Total paths created.", min: 1, max: 1_000_000, default: 4096),
        "max_call_depth": Schema.integer("Calls stepped into before deeper calls are skipped.", min: 0, max: 64, default: 4),
        "call_policy": Schema.enumeration("skip_imports (default: step into local functions, skip imports), skip_all, step_into.", CallPolicy.allCases.map(\.rawValue)),
        "skip_calls": Schema.array("Call targets (address or name) never stepped into: their return value becomes a fresh symbol, or `return_value` when given as {address, return_value}.",
                                   items: ["oneOf": [Schema.string("Address or name."), Schema.object(["address": Schema.string("Address or name."), "return_value": EmulatorTools.valueSchema], required: ["address"])]], maxItems: 256),
        "avoid": Schema.array("Addresses (or names) whose paths are dropped.", items: Schema.string("Address or name."), maxItems: 256),
        "registers": ["type": "object", "description": "Registers with concrete starting values (others are symbols named after the register, e.g. x0, rdi).",
                      "additionalProperties": EmulatorTools.valueSchema],
        "memory": Schema.array("Concrete bytes placed in memory.", items: Schema.object([
            "address": Schema.string("Address or symbol."), "hex": Schema.string("Bytes as hex."), "text": Schema.string("UTF-8 text (NUL appended).")
        ], required: ["address"]), maxItems: 256),
        "symbolic_memory": Schema.array("Symbolic input buffers: every byte is a symbol name[i].", items: Schema.object([
            "address": Schema.string("Address or symbol."), "size": Schema.integer("Bytes.", min: 1, max: 4096), "name": Schema.string("Buffer name (default buf<N>).")
        ], required: ["address", "size"]), maxItems: 32),
        "calling_convention": Schema.string("Calling convention for argument registers and the return address (see list_calling_conventions)."),
        "timeout_ms": Schema.integer("Wall-clock limit.", min: 100, max: 600_000, default: 30_000),
    ]

    static func resolveAddress(_ text: String, _ s: Session, field: String) throws(SeeError) -> Address {
        if let a = s.program.resolve(text) { return a }
        if let imp = s.image.imports.first(where: { $0.site == .stub && ($0.name == text || $0.name == "_" + text) }) { return imp.address }
        throw .invalidArgument(field: field, message: "'\(text)' is neither an address nor a known symbol")
    }

    static func options(_ args: ToolArguments, _ s: Session) throws(SeeError) -> SymbolicOptions {
        var o = SymbolicOptions()
        if let st = args.optionalString("strategy") {
            guard let v = SearchStrategy(rawValue: st) else { throw .invalidArgument(field: "strategy", message: "dfs or bfs") }
            o.strategy = v
        }
        o.loopBound = try args.int("loop_bound", default: 8, min: 1, max: 1000)
        o.maxSteps = try args.int("max_steps", default: 200_000, min: 1, max: 10_000_000)
        o.maxStates = try args.int("max_states", default: 4096, min: 1, max: 1_000_000)
        o.maxCallDepth = try args.int("max_call_depth", default: 4, min: 0, max: 64)
        o.timeout = Double(try args.int("timeout_ms", default: 30_000, min: 100, max: 600_000)) / 1000
        if let cp = args.optionalString("call_policy") {
            guard let v = CallPolicy(rawValue: cp) else { throw .invalidArgument(field: "call_policy", message: "one of \(CallPolicy.allCases.map(\.rawValue))") }
            o.callPolicy = v
        }
        for v in args.raw["skip_calls"]?.arrayValue ?? [] {
            if let t = v.stringValue { o.callHooks[try resolveAddress(t, s, field: "skip_calls")] = .skip(returnValue: nil) }
            else if let t = v["address"]?.stringValue {
                let rv = v["return_value"] == nil ? nil : try EmulatorTools.parseValue(v["return_value"], field: "skip_calls.return_value")
                o.callHooks[try resolveAddress(t, s, field: "skip_calls")] = .skip(returnValue: rv)
            } else { throw .invalidArgument(field: "skip_calls", message: "strings or {address, return_value}") }
        }
        for v in args.raw["avoid"]?.arrayValue ?? [] {
            guard let t = v.stringValue else { throw .invalidArgument(field: "avoid", message: "expected strings") }
            o.avoid.insert(try resolveAddress(t, s, field: "avoid"))
        }
        if let regs = args.raw["registers"] {
            guard case .object(let m) = regs else { throw .invalidArgument(field: "registers", message: "expected an object of name → value") }
            for (k, v) in m { o.registers[k] = try EmulatorTools.parseValue(v, field: "registers.\(k)") }
        }
        for m in args.raw["memory"]?.arrayValue ?? [] {
            guard let at = m["address"]?.stringValue else { throw .invalidArgument(field: "memory", message: "each entry needs an address") }
            let a = try resolveAddress(at, s, field: "memory")
            if let h = m["hex"]?.stringValue { o.memory.append((a, try EmulatorTools.parseHexBytes(h, field: "memory.hex"))) }
            else if let t = m["text"]?.stringValue { o.memory.append((a, Array(t.utf8) + [0])) }
            else { throw .invalidArgument(field: "memory", message: "each entry needs hex or text") }
        }
        for (i, m) in (args.raw["symbolic_memory"]?.arrayValue ?? []).enumerated() {
            guard let at = m["address"]?.stringValue, let n = m["size"]?.intValue, n > 0, n <= 4096 else {
                throw .invalidArgument(field: "symbolic_memory", message: "each entry needs address and size (1–4096)")
            }
            o.symbolicMemory.append((try resolveAddress(at, s, field: "symbolic_memory"), n, m["name"]?.stringValue ?? "buf\(i)"))
        }
        o.callingConvention = args.optionalString("calling_convention")
        return o
    }

    /// Start address: `address`, else the function containing `target`.
    static func start(_ args: ToolArguments, _ s: Session, target: Address) throws(SeeError) -> Address {
        if let a = try args.optionalAddress("address", in: s) { return a }
        guard let f = s.program.function(containing: target) else {
            throw .invalidArgument(field: "address", message: "\(target.hex) is not inside a known function; pass address (the start)")
        }
        return f.address
    }

    static func statsJSON(_ st: ExplorationStats) -> JSONValue {
        [
            "paths": .int(Int64(st.states)), "steps": .int(Int64(st.steps)), "solver_calls": .int(Int64(st.solverCalls)),
            "path_ends": .object(st.ends.mapValues { .int(Int64($0)) }), "exhaustive": .bool(st.exhaustive),
            "stopped_by": st.stoppedBy.map { .string($0) } ?? .null,
            "elapsed_ms": .double((st.elapsed * 100_000).rounded() / 100),
        ]
    }

    static func pathJSON(_ e: SymbolicEngine, _ st: SymState, _ p: Program, traceLimit: Int) -> JSONValue {
        let inputs: [JSONValue] = e.inputs(of: st).map { ["name": .string($0.name), "value": .string($0.value), "constrained": .bool($0.constrained)] }
        return [
            "inputs": .array(inputs),
            "decisions": .array(st.decisions.map {
                ["address": .string($0.address.hex), "target": .string($0.target.hex), "taken": .bool($0.taken), "kind": .string($0.kind)]
            }),
            "constraints": .array(st.constraints.prefix(maxConstraintsShown).map { .string($0.render(maxDepth: 10)) }),
            "constraint_count": .int(Int64(st.constraints.count)),
            "steps": .int(Int64(st.steps)),
            "trace": .array(st.trace.prefix(traceLimit).map { .string($0.hex) }),
        ]
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "symbolic_reach", title: "Find Path (Symbolic)",
            description: """
            Symbolic execution: find concrete inputs that make execution reach `target`. Runs the start function's p-code with registers and stack as bit-vector symbols (e.g. x0, rdi, stack[+0x8]) and memory as the image plus a symbolic overlay; at every branch both feasible sides are explored (DFS or BFS, `loop_bound` per instruction) and feasibility is decided by See's built-in bit-vector SAT solver. Returns, per reaching path, the inputs (argument registers, `symbolic_memory` buffers and every symbol in the path condition, from a satisfying assignment), the branch decisions, the path condition and an instruction trace. found=false with stats.exhaustive=true means no path within the bounds reaches the target; exhaustive=false means a budget (stats.stopped_by) or a loop bound cut the search.
            Calls: local functions are stepped into (max_call_depth), imports are skipped and return a fresh symbol (`skip_calls` overrides). Floating-point results, syscalls and stores through symbolic pointers (concretised to one address) are approximations. Nothing in the database changes.
            """,
            inputSchema: Schema.object(explorationSchema.merging([
                "binary_id": Schema.binaryID,
                "target": Schema.string("Address (or name) to reach."),
                "address": Schema.string("Start address or function name (default: the function containing target)."),
                "max_solutions": Schema.integer("Reaching paths to return.", min: 1, max: 32, default: 1),
                "trace_limit": Schema.integer("Trace addresses per path.", min: 0, max: 4096, default: 256),
            ]) { a, _ in a }, required: ["binary_id", "target"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let target = try resolveAddress(try args.string("target"), s, field: "target")
            let start = try start(args, s, target: target)
            var o = try options(args, s)
            o.maxSolutions = try args.int("max_solutions", default: 1, min: 1, max: 32)
            let traceLimit = try args.int("trace_limit", default: 256, min: 0, max: 4096)
            let p = s.program
            return try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) -> ToolOutput in
                let r = try e.explore(from: start, target: target)
                let paths = r.reached.map { pathJSON(e, $0, p, traceLimit: traceLimit) }
                let out: JSONValue = [
                    "start": .string(start.hex), "target": .string(target.hex), "target_label": .string(p.label(for: target)),
                    "found": .bool(!r.reached.isEmpty), "paths": .array(paths), "stats": statsJSON(r.stats),
                    "argument_registers": .array(e.argumentRegisterNames.map { .string($0) }),
                ]
                let summary: String
                if let first = r.reached.first {
                    let ins = e.inputs(of: first).filter(\.constrained).prefix(4).map { "\($0.name)=\($0.value)" }.joined(separator: " ")
                    summary = "reached \(target.hex) after \(first.steps) steps" + (ins.isEmpty ? " (any input)" : ": \(ins)")
                } else {
                    summary = r.stats.exhaustive ? "\(target.hex) is unreachable within the bounds" : "no path found (\(r.stats.stoppedBy ?? "loop bound"))"
                }
                return ToolOutput(out, summary: summary)
            }
        },
        ToolSpec(
            name: "symbolic_solve", title: "Solve At Address (Symbolic)",
            description: """
            Symbolic queries at an instruction, over every path from the start function that reaches it (up to max_paths). query=values: the values `register` (or `memory` {address,size}) can hold just before `at` executes: an exact list when there are at most max_values, otherwise the unsigned min/max, per path and combined, with the symbolic expression. query=branch: whether the conditional branch at `at` can be taken and can fall through, with example inputs for each side. Solving uses See's built-in bit-vector SAT solver; exploration options are those of symbolic_reach.
            """,
            inputSchema: Schema.object(explorationSchema.merging([
                "binary_id": Schema.binaryID,
                "at": Schema.string("Instruction address (or name) the query is about."),
                "address": Schema.string("Start address or function name (default: the function containing `at`)."),
                "query": Schema.enumeration("values (default) or branch.", ["values", "branch"]),
                "register": Schema.string("Register for query=values."),
                "memory_address": Schema.string("Memory for query=values instead of a register: address or symbol (with memory_size)."),
                "memory_size": Schema.integer("Bytes of memory_address (1–16).", min: 1, max: 16, default: 8),
                "max_values": Schema.integer("Values enumerated per path before switching to min/max.", min: 1, max: 4096, default: 64),
                "max_paths": Schema.integer("Paths reaching `at` that are examined.", min: 1, max: 256, default: 16),
            ]) { a, _ in a }, required: ["binary_id", "at"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let at = try resolveAddress(try args.string("at"), s, field: "at")
            let start = try start(args, s, target: at)
            var o = try options(args, s)
            o.maxSolutions = try args.int("max_paths", default: 16, min: 1, max: 256)
            let query = args.optionalString("query") ?? "values"
            let maxValues = try args.int("max_values", default: 64, min: 1, max: 4096)
            let register = args.optionalString("register")
            let memAddr = try args.optionalString("memory_address").map { t throws(SeeError) in try resolveAddress(t, s, field: "memory_address") }
            let memSize = try args.int("memory_size", default: 8, min: 1, max: 16)
            guard query == "values" || query == "branch" else { throw .invalidArgument(field: "query", message: "values or branch") }
            if query == "values" && register == nil && memAddr == nil {
                throw .invalidArgument(field: "register", message: "query=values needs register or memory_address")
            }
            let p = s.program
            return try SymbolicEngine.with(program: p, options: o) { e throws(SeeError) -> ToolOutput in
                let r = try e.explore(from: start, target: at)
                var out: [String: JSONValue] = ["start": .string(start.hex), "at": .string(at.hex), "query": .string(query),
                                                "paths_reaching": .int(Int64(r.reached.count)), "stats": statsJSON(r.stats)]
                if r.reached.isEmpty {
                    out["reachable"] = .bool(false)
                    return ToolOutput(.object(out), summary: r.stats.exhaustive ? "\(at.hex) is unreachable within the bounds" : "no path reached \(at.hex) (\(r.stats.stoppedBy ?? "loop bound"))")
                }
                out["reachable"] = .bool(true)
                if query == "branch" {
                    var taken = false, fall = false
                    var takenExample: JSONValue = .null, fallExample: JSONValue = .null
                    var targets: (Address?, Address)?
                    var perPath: [JSONValue] = []
                    for st in r.reached {
                        guard let br = e.branchCondition(in: st) else { continue }
                        targets = (br.taken, br.fallthrough)
                        var row: [String: JSONValue] = ["condition": .string(br.cond.render(maxDepth: 10))]
                        for side in [true, false] {
                            let c = side ? br.cond : Expr.not(br.cond)
                            let res = e.solver.check(assuming: st.constraints + [c])
                            row[side ? "taken" : "fallthrough"] = .string(res == .sat ? "feasible" : res == .unsat ? "infeasible" : "unknown")
                            if res == .sat {
                                let model = e.solver.model()
                                let ex: JSONValue = .object(Dictionary(model.filter { k, _ in st.constraints.contains { $0.symbols[k] != nil } || c.symbols[k] != nil }
                                    .map { ($0.key, JSONValue.string(hex($0.value))) }, uniquingKeysWith: { a, _ in a }))
                                if side { taken = true; if takenExample == .null { takenExample = ex } }
                                else { fall = true; if fallExample == .null { fallExample = ex } }
                            }
                        }
                        perPath.append(.object(row))
                    }
                    guard let targets else { throw .invalidArgument(field: "at", message: "\(at.hex) is not a conditional branch") }
                    out["taken_target"] = targets.0.map { .string($0.hex) } ?? .null
                    out["fallthrough_target"] = .string(targets.1.hex)
                    out["taken_feasible"] = .bool(taken)
                    out["fallthrough_feasible"] = .bool(fall)
                    out["taken_example"] = takenExample
                    out["fallthrough_example"] = fallExample
                    out["paths"] = .array(perPath)
                    let verdict = taken && fall ? "both sides feasible" : taken ? "always taken" : fall ? "never taken" : "neither side feasible"
                    return ToolOutput(.object(out), summary: "branch at \(at.hex): \(verdict) over \(r.reached.count) path(s)")
                }
                var all = Set<UInt128>()
                var complete = true
                var lo: UInt128?, hi: UInt128?
                var perPath: [JSONValue] = []
                for st in r.reached {
                    let ex: Expr
                    if let register { ex = try e.register(register, in: st) } else { ex = e.memory(memAddr!, size: memSize, in: st) }
                    let f = e.facts(ex, in: st, limit: maxValues)
                    complete = complete && f.complete
                    all.formUnion(f.values)
                    if let m = f.minimum { lo = min(lo ?? m, m) }
                    if let m = f.maximum { hi = max(hi ?? m, m) }
                    perPath.append([
                        "expression": .string(ex.render(maxDepth: 10)), "values": .array(f.values.map { .string(hex($0)) }),
                        "complete": .bool(f.complete), "min": f.minimum.map { .string(hex($0)) } ?? .null, "max": f.maximum.map { .string(hex($0)) } ?? .null,
                    ])
                }
                let sorted = all.sorted()
                out["location"] = .string(register ?? "[\(memAddr!.hex):\(memSize)]")
                out["values"] = .array(sorted.prefix(maxValues).map { .string(hex($0)) })
                out["complete"] = .bool(complete && sorted.count <= maxValues)
                out["min"] = lo.map { .string(hex($0)) } ?? .null
                out["max"] = hi.map { .string(hex($0)) } ?? .null
                out["paths"] = .array(perPath)
                let what = register ?? memAddr!.hex
                let summary = complete && sorted.count <= 8
                    ? "\(what) at \(at.hex) ∈ {\(sorted.map(hex).joined(separator: ", "))}"
                    : "\(what) at \(at.hex): \(sorted.count)\(complete ? "" : "+") values in [\(lo.map(hex) ?? "?"), \(hi.map(hex) ?? "?")]"
                return ToolOutput(.object(out), summary: summary)
            }
        },
        ToolSpec(
            name: "value_set", title: "Value-Set Analysis",
            description: """
            Value-set analysis of a function: abstract interpretation of its p-code over the CFG where every register and stack slot holds a small exact set or a strided interval of integers (or entry-SP + offsets). Branch conditions bound values on each edge, loads through a bounded set of addresses in read-only memory read the table entries, so the targets of indirect jumps (switch tables) and indirect calls (function-pointer tables) come out as finite sets. Returns each indirect jump/call site with its targets (resolved=true when every possible value is executable code). With `register` and `at`, also the abstract value of that register (or stack slot `stack[+0x10]`) just before `at`. Stores to globals and to heap allocation sites are tracked as abstract locations (a-locs), callees get return-value summaries, and signed as well as unsigned comparisons bound values. With recover=true (default) resolved jump targets that the CFG lacks are disassembled, blocks entered mid-way are split and the analysis runs again on the larger CFG. With apply=true the grown CFG replaces the function's blocks, resolved targets are added as jump/call references (visible in xrefs_to / the references view), and new indirect-call targets become functions.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "address": Schema.string("Function (name or address), or an instruction inside it."),
                "register": Schema.string("Register (or stack[±0xN] slot) to report, with `at`."),
                "at": Schema.string("Instruction address for `register` (default: the function entry)."),
                "apply": Schema.boolean("Commit the recovered CFG, add resolved targets as references, define functions at new call targets.", default: false),
                "recover": Schema.boolean("Disassemble resolved jump targets the CFG lacks and re-analyse.", default: true),
                "include_states": Schema.boolean("Include the abstract entry state of every block.", default: false),
                "calling_convention": Schema.string("Calling convention (see list_calling_conventions)."),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address("address", in: s)
            let p = s.program
            guard let f = p.function(at: a) ?? p.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
            let apply = args.bool("apply", default: false)
            let recover = args.bool("recover", default: true)
            let includeStates = args.bool("include_states", default: false)
            let regName = args.optionalString("register")
            let at = try args.optionalAddress("at", in: s) ?? f.address
            return try ValueSetAnalysis.with(program: p, callingConvention: args.optionalString("calling_convention")) { vsa throws(SeeError) -> ToolOutput in
                let rec = recover ? vsa.analyzeRecovering(f) : nil
                let r = rec?.result ?? vsa.analyze(f)
                let fn = rec?.function ?? f
                var out: [String: JSONValue] = [
                    "function": .string(f.address.hex), "name": .string(p.label(for: f.address)),
                    "converged": .bool(r.converged), "block_visits": .int(Int64(r.blockVisits)),
                    "blocks_reached": .int(Int64(r.blockStates.count)), "blocks": .int(Int64(fn.blocks.count)),
                    "added_blocks": .array((rec?.addedBlocks ?? []).map { .string($0.hex) }),
                    "new_functions": .array((rec?.newFunctions ?? []).map { .string($0.hex) }),
                    "rounds": .int(Int64(rec?.rounds ?? 1)),
                    "return_value": .string(r.returnValue?.description ?? "none"),
                    "indirect": .array(r.resolutions.map { res in
                        ["site": .string(res.site.hex), "kind": .string(res.kind.rawValue), "resolved": .bool(res.resolved),
                         "value": .string(res.value), "imports": .array(res.imports.map { .string($0) }), "targets": .array(res.targets.map { t in
                            ["address": .string(t.hex), "label": .string(p.label(for: t))] })]
                    }),
                ]
                if let regName {
                    let loc: VSALocation
                    if regName.lowercased().hasPrefix("stack[") {
                        let body = regName.dropFirst(6).dropLast(regName.hasSuffix("]") ? 1 : 0)
                        let parts = body.split(separator: ":")
                        let t = String(parts[0]).replacingOccurrences(of: " ", with: "")
                        let neg = t.hasPrefix("-")
                        let digits = t.trimmingCharacters(in: CharacterSet(charactersIn: "+-")).replacingOccurrences(of: "0x", with: "")
                        guard let mag = Int64(digits, radix: 16) else { throw .invalidArgument(field: "register", message: "stack slot like stack[+0x10] or stack[-0x8:4]") }
                        let size = parts.count > 1 ? Int(parts[1]) ?? 8 : 8
                        loc = .stack(offset: neg ? -mag : mag, size: size)
                    } else {
                        loc = try vsa.registerLocation(regName)
                    }
                    let v = vsa.value(of: loc, at: at, in: r, function: fn)
                    out["value"] = ["location": .string(regName), "at": .string(at.hex), "value": .string(v?.description ?? "unreachable")]
                }
                if includeStates {
                    out["states"] = .array(r.blockStates.keys.sorted().map { b in
                        let st = r.blockStates[b]!
                        return ["block": .string(b.hex), "values": .object(Dictionary(st.keys.sorted().map { (vsa.registerName($0), JSONValue.string(st[$0]!.description)) },
                                                                                       uniquingKeysWith: { a, _ in a }))]
                    })
                }
                var added = 0
                if apply {
                    let refs = ValueSetAnalysis.references(r)
                    let before = Set(refs.filter { ref in p.xrefs(from: ref.from).contains(ref) })
                    if let rec { ValueSetAnalysis.commit(rec, to: p) } else { p.addXRefs(refs) }
                    added = refs.count - before.count
                    out["references_added"] = .int(Int64(added))
                }
                let resolved = r.resolutions.filter(\.resolved).count
                var summary = "\(r.resolutions.count) indirect site(s), \(resolved) resolved"
                if let rec, !rec.addedBlocks.isEmpty { summary += "; \(rec.addedBlocks.count) block(s) recovered" }
                if apply { summary += "; \(added) reference(s) added" }
                if let v = out["value"]?["value"]?.stringValue { summary += "; \(regName!) = \(v)" }
                return ToolOutput(.object(out), summary: summary)
            }
        },
    ]
}
