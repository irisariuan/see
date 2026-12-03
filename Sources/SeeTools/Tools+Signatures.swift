import SeeCore
import SeeAnalysis
import SeeSignatures
import Foundation

/// Function signature tools (FunctionID/FLIRT-style identification). See docs/signatures.md.
enum SignatureTools {
    static let analysisTimeout: TimeInterval = 900

    static func databaseURL(_ path: String) -> URL {
        URL(fileURLWithPath: (path as NSString).expandingTildeInPath).standardizedFileURL
    }

    /// Wait for auto-analysis: hashes over a half-analysed program would be wrong.
    static func analysed(_ s: Session, _ ws: Workspace) async throws(SeeError) {
        let st = await ws.waitForAnalysis(s, timeout: analysisTimeout)
        guard st.isComplete else { throw .analysisPending("analysis of \(s.id) is still running (\(st.message))") }
    }

    static func number(_ v: JSONValue?) -> Double? {
        switch v {
        case .double(let d)?: d
        case .int(let i)?: Double(i)
        case .string(let t)?: Double(t)
        default: nil
        }
    }

    static func matchJSON(_ m: SignatureMatch) -> JSONValue {
        ["address": .string(m.address.hex), "previous_name": .string(m.previousName), "name": .string(m.name),
         "symbol": .string(m.symbol), "library": .string(m.library), "version": .string(m.version), "confidence": .double(m.confidence),
         "specific_match": .bool(m.specificMatch), "callee_score": .double(m.calleeScore), "caller_score": .double(m.callerScore),
         "string_score": .double(m.stringScore), "kind": .string(m.kind.rawValue), "similarity": .double(m.similarity), "status": .string(m.status.rawValue),
         "reason": .string(m.reason), "alternatives": .array(m.alternatives.map { .string($0) })]
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "signatures_create", title: "Create signature database",
            description: "Build or extend a .seesig function signature database from one or more open, analysed binaries that still have real symbols. Each named function (not sub_*, not import stubs, at least min_instructions long) is reduced to relocation-independent hashes plus size, instruction count and callee names. Existing databases are extended; identical hashes stored under different names are marked ambiguous.",
            inputSchema: Schema.object([
                "binary_ids": Schema.array("Handles of open binaries to take signatures from.", items: Schema.string("binary_id"), maxItems: 64),
                "output": Schema.string("Path of the .seesig database to create or extend."),
                "library": Schema.string("Library name recorded with every signature (e.g. \"libz\")."),
                "version": Schema.string("Library version (optional)."),
                "min_instructions": Schema.integer("Skip functions with fewer instructions.", min: 1, max: 1000, default: 5),
            ], required: ["binary_ids", "output", "library"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            var sessions: [Session] = []
            for v in try args.array("binary_ids") {
                guard let id = v.stringValue, let s = args.workspace.session(id) else {
                    throw .invalidArgument(field: "binary_ids", message: "unknown binary_id \(v.stringValue ?? "?")")
                }
                sessions.append(s)
            }
            guard !sessions.isEmpty else { throw .invalidArgument(field: "binary_ids", message: "at least one binary_id") }
            for s in sessions { try await analysed(s, args.workspace) }
            var path = try args.string("output")
            if !path.hasSuffix("." + SeeSignaturesModule.fileExtension) { path += "." + SeeSignaturesModule.fileExtension }
            let db = try SignatureDatabase(url: databaseURL(path), create: true)
            let opts = SignatureCreateOptions(library: try args.string("library"), version: args.optionalString("version") ?? "",
                                              minInstructions: try args.int("min_instructions", default: 5, min: 1, max: 1000))
            let r = SignatureCreator.create(programs: sessions.map(\.program), database: db, options: opts)
            var out = JSONValue.from(r)
            if case .object(var o) = out { o["path"] = .string(db.url.path); out = .object(o) }
            return ToolOutput(out, summary: "\(r.added) new signatures (\(r.signatures) hashed from \(r.functions) functions); database has \(r.databaseFunctions), \(r.ambiguous) ambiguous")
        },
        ToolSpec(
            name: "signatures_apply", title: "Apply signatures",
            description: "Identify unnamed functions (sub_*) in a binary with a .seesig database: full hash first, then specific hash; with fuzzy, a register-tolerant hash and then MinHash (BSim-style) neighbours for code built with other compiler flags. Callee names, caller names/hashes and referenced strings break ties, including between functions with identical code. Each match has a kind (exact/loose/fuzzy) and a confidence in 0…1. Matches at or above min_confidence get the name under the `signature` symbol source (one undoable edit each; as_user_names applies user renames instead) unless dry_run is true. Ambiguous matches are reported, never applied. Returns up to `limit` matches, best first.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("Path of the .seesig database."),
                "dry_run": Schema.boolean("Report matches without renaming.", default: false),
                "min_confidence": ["type": "number", "description": "Minimum confidence to apply (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.5)],
                "include_named": Schema.boolean("Also match functions that already have a real name (to verify a database).", default: false),
                "fuzzy": Schema.boolean("When no full hash matches, try the register-tolerant hash and MinHash neighbours.", default: true),
                "as_user_names": Schema.boolean("Apply names as user renames instead of the signature symbol source.", default: false),
                "limit": Schema.integer("Maximum matches listed in the result.", min: 1, max: 5000, default: 200),
            ], required: ["binary_id", "path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await analysed(s, args.workspace)
            let db = try SignatureDatabase(url: databaseURL(try args.string("path")))
            let minConf = number(args.raw["min_confidence"]) ?? 0.5
            guard (0...1).contains(minConf) else { throw .invalidArgument(field: "min_confidence", message: "must be between 0 and 1") }
            let dry = args.bool("dry_run", default: false)
            var opts = SignatureMatchOptions(minConfidence: minConf, onlyUnnamed: !args.bool("include_named", default: false), dryRun: dry,
                                             fuzzy: args.bool("fuzzy", default: true))
            opts.asUserNames = args.bool("as_user_names", default: false)
            let r = SignatureMatcher.apply(program: s.program, database: db, options: opts)
            let limit = try args.int("limit", default: 200, min: 1, max: 5000)
            let ordered = r.matches.sorted { $0.confidence != $1.confidence ? $0.confidence > $1.confidence : $0.address < $1.address }
            let out: JSONValue = [
                "database": .string(r.database), "architecture": .string(r.architecture), "dry_run": .bool(r.dryRun),
                "considered": .int(Int64(r.considered)), "hashed": .int(Int64(r.hashed)), "matched": .int(Int64(r.matched)),
                "applied": .int(Int64(r.applied)), "ambiguous": .int(Int64(r.ambiguous)), "below_threshold": .int(Int64(r.belowThreshold)),
                "elapsed_seconds": .double((r.elapsed * 1000).rounded() / 1000),
                "matches": .array(ordered.prefix(limit).map(matchJSON)), "total_matches": .int(Int64(r.matches.count)),
            ]
            return ToolOutput(out, summary: "\(r.applied) \(dry ? "would be renamed" : "renamed"), \(r.ambiguous) ambiguous, \(r.belowThreshold) below \(minConf) of \(r.considered) unnamed functions")
        },
        ToolSpec(
            name: "signatures_match", title: "Match one function",
            description: "Hash one function and list candidate names from a .seesig database with confidence, whether the specific hash matched and the callee-name agreement. Read-only.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "path": Schema.string("Path of the .seesig database."),
            ], required: ["binary_id", "address", "path"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await analysed(s, args.workspace)
            let a = try args.address(in: s)
            guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
            let db = try SignatureDatabase(url: databaseURL(try args.string("path")))
            var names = FunctionHasher.knownNames(s.program)
            names.removeValue(forKey: f.address)
            // Hash the function with its callees so their hashes count as evidence.
            let callees = f.callees.compactMap { s.program.function(at: $0) }.filter { $0.kind != .importStub }
            let hashed = FunctionHasher.hashAll(s.program, functions: [f] + callees, names: names)
            guard let h = hashed.first(where: { $0.address == f.address }) else { throw .engine("cannot hash function at \(f.address.hex)") }
            let calleeHashes = Dictionary(hashed.map { ($0.address, $0.fullHash) }, uniquingKeysWith: { a, _ in a })
            let arch = SignatureArchitecture.family(s.image.architecture)
            let index = SignatureIndex(architecture: arch, signatures: db.lookup(fullHash: h.fullHash, architecture: arch))
            let cands = SignatureMatcher.candidates(for: h, index: index, names: names, hashes: calleeHashes)
            let list: [JSONValue] = cands.map {
                ["name": .string($0.name), "library": .string($0.library), "version": .string($0.version),
                 "confidence": .double(($0.confidence * 1000).rounded() / 1000), "specific_match": .bool($0.specificMatch),
                 "callee_score": .double(($0.calleeScore * 1000).rounded() / 1000), "ambiguous": .bool($0.ambiguous)]
            }
            let out: JSONValue = [
                "function": .string(f.address.hex), "name": .string(s.program.name(at: f.address) ?? f.address.hex),
                "full_hash": .string(h.fullHashHex), "specific_hash": .string(h.specificHashHex),
                "size": .int(Int64(h.size)), "instructions": .int(Int64(h.instructionCount)),
                "callees": .array(h.calleeNames.map { .string($0) }), "candidates": .array(list),
            ]
            return ToolOutput(out, summary: cands.first.map { "\(f.address.hex): \($0.name) (\(String(format: "%.2f", $0.confidence)))" + (cands.count > 1 ? " +\(cands.count - 1) more" : "") }
                              ?? "\(f.address.hex): no candidates")
        },
        ToolSpec(
            name: "signatures_info", title: "Signature database info",
            description: "Statistics for a .seesig database: function count, ambiguous entries, distinct hashes, architectures and libraries (name, version, function count). Pass merge_from to first merge another database into this one.",
            inputSchema: Schema.object([
                "path": Schema.string("Path of the .seesig database."),
                "merge_from": Schema.string("Optional path of another .seesig database to merge into `path` first."),
            ], required: ["path"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let url = databaseURL(try args.string("path"))
            var merged: Int?
            let db: SignatureDatabase
            if let other = args.optionalString("merge_from") {
                db = try SignatureDatabase(url: url, create: true)
                merged = try db.merge(from: databaseURL(other))
            } else {
                db = try SignatureDatabase(url: url)
            }
            let info = db.info()
            var out = JSONValue.from(info)
            if let merged, case .object(var o) = out { o["merged"] = .int(Int64(merged)); out = .object(o) }
            return ToolOutput(out, summary: "\(info.functions) signatures in \(info.libraries.count) libraries (\(info.ambiguous) ambiguous)" + (merged.map { "; merged \($0)" } ?? ""))
        },
    ]
}
