import SeeCore
import SeeLoaders
import SeeSleigh
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import Foundation

struct InstructionDTO: Encodable {
    var address: String
    var bytes: String
    var mnemonic: String
    var operands: String
    var flow: String?
    var target: String?
    var targetName: String?
    var label: String?
    var comment: String?
    /// Exception-handling annotations at this instruction (try starts/ends, landing pads).
    var exceptions: [String]?

    init(_ i: Instruction, _ p: Program) {
        address = i.address.hex
        bytes = p.image.bytes(at: i.address, count: i.length).map { $0.map { String(format: "%02x", $0) }.joined() } ?? ""
        mnemonic = i.mnemonic
        // Stack displacements show frame member names (`[sp, #var_28]`), then operand annotations apply.
        var shown = i
        if let text = StackFrames.forProgram(p).displayOperands(i) { shown.operands = text }
        operands = ListingAnnotationEditor.renderedOperands(p, shown)
        flow = i.flow == .fallthrough ? nil : i.flow.rawValue.description
        flow = i.flow == .fallthrough ? nil : "\(i.flow)"
        target = i.target?.hex
        targetName = i.target.flatMap { p.name(at: $0) }
        label = p.symbol(at: i.address)?.displayName
        comment = p.comment(at: i.address)
        let eh = p.exceptionNotes(at: i.address)
        exceptions = eh.isEmpty ? nil : eh
    }
}

/// Text results are bounded: long outputs are split into pages by line and continue via next_cursor.
let textLineBudget = 400

enum CodeTools {
    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "disassemble", title: "Disassemble",
            description: "Disassemble instructions. Pass a function address/name to get the whole function (paged), or any address with count for a linear run.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "count": Schema.integer("Instructions for a linear run (ignored when address is a function start and whole_function is true).", min: 1, max: 2000, default: 64),
                "whole_function": Schema.boolean("Disassemble the entire function containing address.", default: true),
                "cursor": Schema.cursor,
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            // .NET: managed (CIL) methods by name, token or an address in their IL body.
            if let text = args.optionalString("address"), let out = managedDisassembly(s, text) { return out }
            let p = s.program
            let a = try args.address(in: s)
            let (off, _) = try args.page()
            var insns: [Instruction]
            var fnName: String?
            if args.bool("whole_function", default: true), let f = p.function(at: a) ?? p.function(containing: a) {
                insns = p.disassemble(function: f)
                fnName = p.name(at: f.address)
            } else {
                let count = try args.int("count", default: 64, min: 1, max: 2000)
                insns = []
                var cur = a
                for _ in 0..<count {
                    guard let i = p.instruction(at: cur) else { break }
                    insns.append(i)
                    cur += UInt64(i.length)
                }
            }
            guard !insns.isEmpty else { throw .notFound("no decodable instruction at \(a.hex)") }
            let items = insns.map { InstructionDTO($0, p) }
            let (v, next) = paginate(items, offset: off, limit: textLineBudget, key: "instructions",
                                     extra: ["function": fnName.map { .string($0) } ?? .null])
            return ToolOutput(v, summary: "\(items.count) instructions" + (fnName.map { " in \($0)" } ?? ""), nextCursor: next)
        },
        ToolSpec(
            name: "decompile", title: "Decompile",
            description: "Decompile a function to C pseudocode (managed .NET methods: C#-like pseudocode from the \"cil\" backend, used for them automatically). Backends: \"ghidra\" (vendored Ghidra decompiler, the default) \"native\" (See's Swift decompiler: faster, lighter, less mature) and \"auto\" (native, falling back to Ghidra where native output would be incomplete; the result's `backend` says which ran); pick one with `backend`. Output is paged by line; tokens carry instruction addresses for cross-linking. Results are cached and invalidated on renames.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "include_ir": Schema.boolean("Also return the high-level p-code (SSA) the decompiler produced.", default: false),
                "include_tokens": Schema.boolean("Return per-line tokens with addresses (larger output).", default: false),
                "backend": Schema.string("Decompiler backend: \"ghidra\", \"native\" or \"auto\" (default: the session's current backend, normally ghidra). Unknown names are rejected with the available list."),
                "deobfuscate": deobfuscateSchema,
                "cursor": Schema.cursor,
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            var a: Address
            if let text = args.optionalString("address"), let managed = managedDecompileTarget(s, text) { a = try managed.get() } else {
                a = try args.address(in: s)
                if p.function(at: a) == nil, let f = p.function(containing: a) { a = f.address }
            }
            let backend = args.optionalString("backend")
            try s.decompiler.validateBackend(backend)
            let r = try s.decompiler.decompile(a, options: .init(includeIR: args.bool("include_ir", default: false),
                                                                 deobfuscation: try args.deobfuscation()), backend: backend)
            let (off, _) = try args.page()
            let lines = r.lines
            let end = min(lines.count, off + textLineBudget)
            let pageLines = off < lines.count ? Array(lines[off..<end]) : []
            var obj: [String: JSONValue] = [
                "address": .string(r.address.hex), "name": .string(r.name), "backend": .string(r.backend),
                "code": .string(pageLines.map(\.text).joined(separator: "\n")),
                "total_lines": .int(Int64(lines.count)), "offset": .int(Int64(off)),
                "warnings": .from(r.warnings), "elapsed_ms": .int(Int64(r.elapsed * 1000)),
            ]
            if args.bool("include_tokens", default: false) { obj["lines"] = .from(pageLines) }
            if let ir = r.ir, off == 0 { obj["ir"] = .string(ir) }
            if let d = r.deobfuscation { obj["deobfuscation"] = deobfuscationJSON(d) }
            let next = end < lines.count ? String(end) : nil
            obj["next_cursor"] = next.map { .string($0) } ?? .null
            return ToolOutput(.object(obj), summary: "\(r.name): \(lines.count) lines", nextCursor: next)
        },
        ToolSpec(
            name: "decompile_many", title: "Decompile many",
            description: "Decompile up to 32 functions in one call, in parallel. Each entry reports ok/error independently. Optional `backend` (\"ghidra\", \"native\" or \"auto\") as for decompile.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "addresses": Schema.array("Function addresses or names.", items: Schema.string("address"), maxItems: 32),
                "max_lines": Schema.integer("Truncate each function's code to this many lines.", min: 10, max: 2000, default: 200),
                "backend": Schema.string("Decompiler backend: \"ghidra\", \"native\" or \"auto\" (default: the session's current backend)."),
                "deobfuscate": deobfuscateSchema,
            ], required: ["binary_id", "addresses"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let raw = try args.array("addresses").compactMap(\.stringValue)
            guard raw.count <= 32 else { throw .invalidArgument(field: "addresses", message: "at most 32 per call") }
            let maxLines = try args.int("max_lines", default: 200, min: 10, max: 2000)
            let backend = args.optionalString("backend")
            try s.decompiler.validateBackend(backend)
            let deobfuscation = try args.deobfuscation()
            var addrs: [Address] = []
            var results: [JSONValue] = []
            for t in raw {
                if let managed = managedDecompileTarget(s, t) {
                    switch managed {
                    case .success(let a): addrs.append(a)
                    case .failure(let e): results.append(["input": .string(t), "status": "error", "error": .string(e.description)])
                    }
                }
                else if let a = s.program.resolve(t) { addrs.append(a) }
                else { results.append(["input": .string(t), "status": "error", "error": "unresolved name or address"]) }
            }
            for (a, r) in await s.decompiler.decompileManyAsync(addrs, options: .init(deobfuscation: deobfuscation), backend: backend) {
                switch r {
                case .success(let d):
                    let truncated = d.lines.count > maxLines
                    var entry: JSONValue = ["address": .string(a.hex), "name": .string(d.name), "status": "ok", "backend": .string(d.backend),
                                            "code": .string(d.lines.prefix(maxLines).map(\.text).joined(separator: "\n")),
                                            "truncated": .bool(truncated), "total_lines": .int(Int64(d.lines.count))]
                    if let dr = d.deobfuscation, case .object(var o) = entry { o["deobfuscation"] = deobfuscationJSON(dr); entry = .object(o) }
                    results.append(entry)
                case .failure(let e):
                    results.append(["address": .string(a.hex), "status": "error", "error": .string(e.description)])
                }
            }
            let ok = results.filter { $0["status"] == "ok" }.count
            return ToolOutput(["results": .array(results)], summary: "\(ok)/\(raw.count) decompiled")
        },
        ToolSpec(
            name: "annotate_deobfuscation", title: "Annotate deobfuscated control flow",
            description: "Run the native deobfuscation passes on a function and write the recovered control flow back to the listing: a post comment at each branch whose real successor was recovered (flattening) or that never goes one way (opaque predicate), and jump cross references from each recovered branch to its real successor. Comments are saved with the project and undoable; the references live in this session's reference index (run again after reopening). The binary is not patched.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "deobfuscate": deobfuscateSchema,
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            var a = try args.address(in: s)
            if s.program.function(at: a) == nil, let f = s.program.function(containing: a) { a = f.address }
            var passes = try args.deobfuscation()
            if passes.isEmpty { passes = .all }
            let r = try s.decompiler.decompile(a, options: .init(deobfuscation: passes), backend: "native")
            let d = r.deobfuscation ?? DeobfuscationReport()
            let (comments, refs) = annotateDeobfuscation(s, d)
            return ToolOutput(["function": .string(r.address.hex), "comments_written": .int(Int64(comments)),
                               "references_added": .int(Int64(refs)), "deobfuscation": deobfuscationJSON(d)],
                              summary: "\(r.name): \(comments) comments, \(refs) references (\(d.summary))")
        },
        ToolSpec(
            name: "get_pcode", title: "Get p-code",
            description: "Raw p-code (Ghidra IR) for instructions starting at an address. For the decompiler's high-level SSA p-code use decompile with include_ir.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "count": Schema.integer("Instructions.", min: 1, max: 200, default: 16)], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let p = s.program
            var cur = try args.address(in: s)
            let count = try args.int("count", default: 16, min: 1, max: 200)
            var out: [JSONValue] = []
            do {
                try p.engines.withEngine { e in
                    for _ in 0..<count {
                        guard let i = e.decode(at: cur) else { break }
                        out.append(["address": .string(cur.hex), "instruction": .string(i.text),
                                    "pcode": .array(i.pcode.map { .string(e.describe($0)) })])
                        cur += UInt64(i.length)
                    }
                }
            } catch { throw .engine("\(error)") }
            return ToolOutput(["instructions": .array(out)], summary: "\(out.count) instructions")
        },
        ToolSpec(
            name: "cfg", title: "Control-flow graph",
            description: "Basic blocks of a function with successor edges (for graph layout or path reasoning).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address], required: ["binary_id", "address"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let a = try args.address(in: s)
            guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function contains \(a.hex)") }
            let blocks: [JSONValue] = f.blocks.sorted { $0.start < $1.start }.map {
                ["start": .string($0.start.hex), "end": .string($0.end.hex), "instructions": .int(Int64($0.instructionCount)),
                 "successors": .array($0.successors.map { .string($0.hex) })]
            }
            return ToolOutput(["function": .string(f.address.hex), "blocks": .array(blocks)], summary: "\(blocks.count) blocks")
        },
    ]
}

/// The `deobfuscate` argument of the decompile tools.
let deobfuscateSchema = Schema.array(
    "Deobfuscation passes for the native decompiler (native and auto backends; off by default): \"mba\" (Mixed Boolean-Arithmetic simplification), \"opaque_predicates\" (fold branches whose condition is constant), \"flattening\" (control-flow flattening recovery), or \"all\". The result's `deobfuscation` reports what each pass changed.",
    items: Schema.string("pass"))

extension ToolArguments {
    /// `deobfuscate`: an array of pass names or one comma-separated string.
    func deobfuscation() throws(SeeError) -> DeobfuscationOptions {
        guard let v = raw["deobfuscate"] else { return [] }
        if let s = v.stringValue { return try DeobfuscationOptions.parse(s.split(separator: ",").map(String.init)) }
        guard let a = v.arrayValue else { throw .invalidArgument(field: "deobfuscate", message: "expected an array of pass names") }
        return try DeobfuscationOptions.parse(a.compactMap(\.stringValue))
    }
}

/// A deobfuscation report for tool output (addresses as hex strings).
func deobfuscationJSON(_ d: DeobfuscationReport) -> JSONValue {
    [
        "passes": .from(d.passes), "summary": .string(d.summary),
        "mba_simplified": .int(Int64(d.mbaSimplified)), "opaque_predicates_removed": .int(Int64(d.opaquePredicatesRemoved)),
        "dispatchers_removed": .int(Int64(d.dispatchersRemoved)), "state_transitions_recovered": .int(Int64(d.stateTransitionsRecovered)),
        "blocks_removed": .int(Int64(d.blocksRemoved)),
        "changes": .array(d.changes.map { ["pass": .string($0.pass), "address": .string($0.address.hex), "detail": .string($0.detail)] }),
        "edges": .array((d.edges ?? []).map {
            ["pass": .string($0.pass), "kind": .string($0.kind.rawValue), "from": .string($0.from.hex), "to": .string($0.to.hex)]
        }),
    ]
}

/// Writes what the deobfuscation passes found back to the listing: a post comment at every
/// changed branch, and jump references for recovered edges (to the in-memory reference index,
/// so cross references show the real successors). Returns the comments and references added.
func annotateDeobfuscation(_ s: Session, _ d: DeobfuscationReport) -> (comments: Int, references: Int) {
    let p = s.program
    var lines: [Address: [String]] = [:]
    var refs: [XRef] = []
    for e in d.edges ?? [] {
        let target = p.name(at: e.to).map { "\($0) (\(e.to.hex))" } ?? e.to.hex
        switch e.kind {
        case .recovered:
            lines[e.from, default: []].append("deobf: continues at \(target) (flattening dispatcher skipped)")
            refs.append(XRef(from: e.from, to: e.to, kind: .jump))
        case .neverTaken:
            lines[e.from, default: []].append("deobf: never branches to \(target) (opaque predicate)")
        }
    }
    var written = 0
    for (a, new) in lines {
        let old = ListingAnnotations.forProgram(p).comment(at: a, kind: .post) ?? ""
        let missing = new.filter { !old.contains($0) }
        guard !missing.isEmpty else { continue }
        ListingAnnotationEditor.setComment(p, at: a, kind: .post, text: (old.isEmpty ? [] : [old]).joined() + (old.isEmpty ? "" : "\n") + missing.joined(separator: "\n"))
        written += 1
    }
    let fresh = refs.filter { r in !p.xrefs(from: r.from).contains(r) }
    p.addXRefs(fresh)
    return (written, fresh.count)
}
