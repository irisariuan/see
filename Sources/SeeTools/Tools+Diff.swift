import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeDiff
import Foundation

/// Binary diffing (BinDiff-style): function matching between two open binaries and
/// block/instruction/pseudocode diffs of one matched pair.
enum DiffTools {
    static let filters = ["all", "changed", "identical", "unmatched", "unmatched_a", "unmatched_b", "sections"]

    static func number(_ desc: String, min: Double, max: Double, default d: Double) -> JSONValue {
        ["type": "number", "description": .string(desc), "minimum": .double(min), "maximum": .double(max), "default": .double(d)]
    }

    static func session(_ args: ToolArguments, _ key: String) throws(SeeError) -> Session {
        let id = try args.string(key)
        guard let s = args.workspace.session(id) else {
            let open = args.workspace.sessions().map(\.id)
            throw .invalidArgument(field: key, message: "unknown binary_id '\(id)'" + (open.isEmpty ? "; call open_binary first" : " (open: \(open.joined(separator: ", ")))"))
        }
        return s
    }

    static func ready(_ s: Session, _ args: ToolArguments) async throws(SeeError) {
        let wait = try args.int("wait_seconds", default: 120, min: 0, max: 600)
        let st = s.program.status.isComplete ? s.program.status : await args.workspace.waitForAnalysis(s, timeout: TimeInterval(wait))
        guard st.isComplete else { throw .analysisPending("analysis of \(s.id) is \(st.phase.rawValue) (\(Int(st.fraction * 100))%)") }
    }

    static func double(_ args: ToolArguments, _ key: String, default d: Double) throws(SeeError) -> Double {
        guard let v = args.raw[key] else { return d }
        let x: Double
        switch v {
        case .double(let y): x = y
        case .int(let i): x = Double(i)
        case .string(let t): guard let y = Double(t) else { throw .invalidArgument(field: key, message: "expected number") }; x = y
        default: throw .invalidArgument(field: key, message: "expected number")
        }
        guard x >= 0, x <= 1 else { throw .invalidArgument(field: key, message: "must be between 0 and 1") }
        return x
    }

    static func round3(_ x: Double) -> JSONValue { .double((x * 1000).rounded() / 1000) }

    static func json(_ m: FunctionMatch) -> JSONValue {
        ["address_a": .string(m.addressA.hex), "address_b": .string(m.addressB.hex), "name_a": .string(m.nameA), "name_b": .string(m.nameB),
         "similarity": round3(m.similarity), "confidence": round3(m.confidence), "pass": .string(m.pass.rawValue),
         "identical": .bool(m.identical), "instructions_a": .int(Int64(m.instructionsA)), "instructions_b": .int(Int64(m.instructionsB)),
         "blocks_a": .int(Int64(m.blocksA)), "blocks_b": .int(Int64(m.blocksB))]
    }

    static func json(_ r: FunctionRef, side: String) -> JSONValue {
        ["side": .string(side), "address": .string(r.address.hex), "name": .string(r.name),
         "instructions": .int(Int64(r.instructions)), "blocks": .int(Int64(r.blocks))]
    }

    static func json(_ d: SectionDiff) -> JSONValue {
        let changes: [JSONValue] = d.changes.map { c in
            ["kind": .string(c.kind.rawValue), "address_a": c.addressA.map { .string($0.hex) } ?? .null, "size_a": .int(Int64(c.sizeA)),
             "address_b": c.addressB.map { .string($0.hex) } ?? .null, "size_b": .int(Int64(c.sizeB))]
        }
        return ["name": .string(d.name), "kind": .string(d.kind.rawValue), "address_a": .string(d.addressA.hex), "size_a": .int(Int64(d.sizeA)),
                "address_b": .string(d.addressB.hex), "size_b": .int(Int64(d.sizeB)), "similarity": round3(d.similarity),
                "identical": .bool(d.identical), "changes": .array(changes)]
    }

    static func json(_ s: DiffSummary) -> JSONValue {
        ["functions_a": .int(Int64(s.functionsA)), "functions_b": .int(Int64(s.functionsB)), "matched": .int(Int64(s.matched)),
         "identical": .int(Int64(s.identical)), "changed": .int(Int64(s.changed)), "unmatched_a": .int(Int64(s.unmatchedA)),
         "unmatched_b": .int(Int64(s.unmatchedB)), "similarity": round3(s.similarity),
         "passes": .object(s.passes.mapValues { .int(Int64($0)) }), "elapsed_ms": .int(Int64(s.elapsedSeconds * 1000))]
    }

    static func function(_ s: Session, _ a: Address) throws(SeeError) -> FunctionInfo {
        guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else {
            throw .notFound("no function at \(a.hex) in \(s.id)")
        }
        return f
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "diff_binaries", title: "Diff binaries",
            description: """
            Match functions between two open binaries (BinDiff-style passes: symbol name, masked-byte hash, CFG structure, call-graph \
            propagation, string references, fuzzy similarity). Returns a summary plus a page of matches (similarity 0–1, confidence, \
            pass, identical) or of unmatched functions. Default order puts the most-changed matches first. Results are cached per pair; \
            follow up with diff_function for block and instruction detail.
            """,
            inputSchema: Schema.object([
                "binary_a": Schema.string("Handle of the old/primary binary (from open_binary)."),
                "binary_b": Schema.string("Handle of the new/secondary binary (from open_binary)."),
                "filter": Schema.enumeration("Which rows to return: matches (all/changed/identical) or unmatched functions (unmatched = both sides), or sections: byte diffs of data sections and of code no function owns (relocated pointers masked).", filters),
                "min_similarity": number("Only matches with similarity ≥ this.", min: 0, max: 1, default: 0),
                "max_similarity": number("Only matches with similarity ≤ this.", min: 0, max: 1, default: 1),
                "pass": Schema.enumeration("Only matches found by this pass.", MatchPass.allCases.map(\.rawValue)),
                "sort": Schema.enumeration("Order of matches: similarity (ascending, most changed first) or address (of binary_a).", ["similarity", "address"]),
                "fuzzy": Schema.boolean("Run the fuzzy similarity pass for leftovers.", default: true),
                "wait_seconds": Schema.integer("Wait this long for either binary's analysis to finish.", min: 0, max: 600, default: 120),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["binary_a", "binary_b"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let sa = try session(args, "binary_a"), sb = try session(args, "binary_b")
            try await ready(sa, args)
            try await ready(sb, args)
            let filter = args.optionalString("filter") ?? "all"
            guard filters.contains(filter) else { throw .invalidArgument(field: "filter", message: "one of \(filters.joined(separator: ", "))") }
            let minSim = try double(args, "min_similarity", default: 0), maxSim = try double(args, "max_similarity", default: 1)
            var pass: MatchPass?
            if let p = args.optionalString("pass") {
                guard let mp = MatchPass(rawValue: p) else { throw .invalidArgument(field: "pass", message: "one of \(MatchPass.allCases.map(\.rawValue).joined(separator: ", "))") }
                pass = mp
            }
            let sort = args.optionalString("sort") ?? "similarity"
            let (off, limit) = try args.page()
            let r = BinaryDiffer.diff(sa.program, sb.program, options: .init(fuzzy: args.bool("fuzzy", default: true)))

            var rows: [JSONValue]
            let key: String
            if filter == "sections" {
                key = "sections"
                rows = SectionDiffer.diff(sa.program, sb.program).map(json)
            } else if filter.hasPrefix("unmatched") {
                key = "unmatched"
                rows = []
                if filter != "unmatched_b" { rows += r.unmatchedA.map { json($0, side: "a") } }
                if filter != "unmatched_a" { rows += r.unmatchedB.map { json($0, side: "b") } }
            } else {
                key = "matches"
                var ms = r.matches.filter { m in
                    (filter == "all" || (filter == "changed") == !m.identical) && m.similarity >= minSim && m.similarity <= maxSim
                        && (pass == nil || m.pass == pass)
                }
                if sort == "similarity" {
                    ms.sort { $0.similarity != $1.similarity ? $0.similarity < $1.similarity : $0.addressA < $1.addressA }
                }
                rows = ms.map(json)
            }
            let slice = off < rows.count ? Array(rows[off..<min(rows.count, off + limit)]) : []
            let next = off + slice.count < rows.count ? String(off + slice.count) : nil
            let obj: [String: JSONValue] = [
                "binary_a": .string(sa.id), "binary_b": .string(sb.id), "summary": json(r.summary), "filter": .string(filter),
                key: .array(slice), "total": .int(Int64(rows.count)), "offset": .int(Int64(off)), "returned": .int(Int64(slice.count)),
                "next_cursor": next.map { .string($0) } ?? .null,
            ]
            let s = r.summary
            return ToolOutput(.object(obj),
                              summary: "\(s.matched) matched (\(s.identical) identical, \(s.changed) changed), \(s.unmatchedA) only in \(sa.id), \(s.unmatchedB) only in \(sb.id); similarity \(String(format: "%.3f", s.similarity))",
                              nextCursor: next)
        },
        ToolSpec(
            name: "diff_function", title: "Diff function",
            description: """
            Diff one function of binary_a against its counterpart in binary_b: matched basic blocks, unmatched blocks, and an \
            instruction-level edit script (equal/insert/delete/change) with disassembly text, plus a unified pseudocode diff when \
            cheap. Omit address_b to use the match from diff_binaries (or the same symbol name in binary_b).
            """,
            inputSchema: Schema.object([
                "binary_a": Schema.string("Handle of the old/primary binary."),
                "address_a": Schema.string("Function in binary_a (address or name)."),
                "binary_b": Schema.string("Handle of the new/secondary binary."),
                "address_b": Schema.string("Function in binary_b (address or name). Default: the matched function."),
                "include_equal": Schema.boolean("Include unchanged instructions in the edit script.", default: false),
                "include_pseudocode": Schema.boolean("Also return a unified diff of the decompiled pseudocode (skipped for very large functions).", default: true),
                "wait_seconds": Schema.integer("Wait this long for either binary's analysis to finish.", min: 0, max: 600, default: 120),
                "limit": Schema.integer("Maximum edit operations to return.", min: 1, max: 2000, default: 400),
                "cursor": Schema.cursor,
            ], required: ["binary_a", "address_a", "binary_b"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let sa = try session(args, "binary_a"), sb = try session(args, "binary_b")
            try await ready(sa, args)
            try await ready(sb, args)
            let fa = try function(sa, try args.address("address_a", in: sa))
            let fb: FunctionInfo
            var matchInfo: JSONValue = .null
            if args.optionalString("address_b") != nil {
                fb = try function(sb, try args.address("address_b", in: sb))
            } else {
                let r = BinaryDiffer.diff(sa.program, sb.program)
                if let m = r.match(forA: fa.address), let f = sb.program.function(at: m.addressB) {
                    fb = f
                    matchInfo = json(m)
                } else if let n = sa.program.symbol(at: fa.address), n.source != .auto, let a = sb.program.resolve(n.name), let f = sb.program.function(at: a) {
                    fb = f
                } else {
                    throw .notFound("\(sa.program.label(for: fa.address)) has no match in \(sb.id); pass address_b explicitly")
                }
            }
            let (off, limit) = try args.page(defaultLimit: 400, maxLimit: 2000)
            let d = FunctionDiffer.diff(sa.program, fa, sb.program, fb)
            let includeEqual = args.bool("include_equal", default: false)
            let ops = includeEqual ? d.operations : d.operations.filter { $0.kind != .equal }
            let slice = off < ops.count ? Array(ops[off..<min(ops.count, off + limit)]) : []
            let next = off + slice.count < ops.count ? String(off + slice.count) : nil
            let opsJSON: [JSONValue] = slice.map { o in
                var v: [String: JSONValue] = ["op": .string(o.kind.rawValue)]
                if let a = o.addressA { v["address_a"] = .string(a.hex) }
                if let b = o.addressB { v["address_b"] = .string(b.hex) }
                if let t = o.textA { v["text_a"] = .string(t) }
                if let t = o.textB { v["text_b"] = .string(t) }
                return .object(v)
            }
            var obj: [String: JSONValue] = [
                "binary_a": .string(sa.id), "binary_b": .string(sb.id),
                "address_a": .string(d.addressA.hex), "address_b": .string(d.addressB.hex),
                "name_a": .string(d.nameA), "name_b": .string(d.nameB),
                "similarity": round3(d.similarity), "identical": .bool(d.identical),
                "stats": ["equal": .int(Int64(d.equal)), "inserted": .int(Int64(d.inserted)), "deleted": .int(Int64(d.deleted)), "changed": .int(Int64(d.changed))],
                "blocks": .array(d.blocks.map { b in
                    ["start_a": .string(b.startA.hex), "start_b": .string(b.startB.hex), "instructions_a": .int(Int64(b.instructionsA)),
                     "instructions_b": .int(Int64(b.instructionsB)), "similarity": round3(b.similarity), "identical": .bool(b.identical)]
                }),
                "unmatched_blocks_a": .array(d.unmatchedBlocksA.map { .string($0.hex) }),
                "unmatched_blocks_b": .array(d.unmatchedBlocksB.map { .string($0.hex) }),
                "operations": .array(opsJSON), "total_operations": .int(Int64(ops.count)), "offset": .int(Int64(off)),
                "next_cursor": next.map { .string($0) } ?? .null,
                "match": matchInfo,
            ]
            if off == 0, args.bool("include_pseudocode", default: true), !d.identical {
                if fa.instructionCount + fb.instructionCount > 8000 {
                    obj["pseudocode_skipped"] = "function too large for an inline pseudocode diff; use decompile on each side"
                } else {
                    do throws(SeeError) {
                        let ca = try sa.decompiler.decompile(fa.address), cb = try sb.decompiler.decompile(fb.address)
                        obj["pseudocode_diff"] = .string(SequenceDiff.unified(ca.lines.map(\.text), cb.lines.map(\.text),
                                                                              labelA: "\(sa.id):\(ca.name)", labelB: "\(sb.id):\(cb.name)",
                                                                              normalize: SequenceDiff.normalizeAddresses))
                    } catch {
                        obj["pseudocode_error"] = .string(error.message)
                    }
                }
            }
            let summary = d.identical
                ? "\(d.nameA) ↔ \(d.nameB): identical (\(d.equal) instructions)"
                : "\(d.nameA) ↔ \(d.nameB): similarity \(String(format: "%.3f", d.similarity)); +\(d.inserted) −\(d.deleted) ~\(d.changed); \(d.blocks.count) blocks matched, \(d.unmatchedBlocksA.count)/\(d.unmatchedBlocksB.count) unmatched"
            return ToolOutput(.object(obj), summary: summary, nextCursor: next)
        },
    ]
}
