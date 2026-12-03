public import SeeCore
public import SeeAnalysis
public import SeeSimilarity
import SeeTypes
import SeeDWARF
import SeePDB
import SeeLoaders
import Foundation

/// Applies similarity matches to a program: names, prototypes and comments, each one undoable
/// edit. Shared by the `similarity_apply` tool and the app's Similarity panel.
public enum SimilarityApplication {
    public struct Options: Sendable, Hashable {
        public var minConfidence: Double = 0.6
        public var names = true
        public var prototypes = true
        public var comments = true
        public var dryRun = false
        /// Rename functions that already have a real name.
        public var overwriteNames = false

        public init(minConfidence: Double = 0.6, names: Bool = true, prototypes: Bool = true, comments: Bool = true,
                    dryRun: Bool = false, overwriteNames: Bool = false) {
            self.minConfidence = minConfidence
            self.names = names
            self.prototypes = prototypes
            self.comments = comments
            self.dryRun = dryRun
            self.overwriteNames = overwriteNames
        }
    }

    public enum Status: String, Sendable, Codable {
        case applied, wouldApply = "would_apply", belowThreshold = "below_threshold", nameInUse = "name_in_use",
             unchanged, noMatch = "no_match"
    }

    public struct Outcome: Sendable, Hashable, Codable, Identifiable {
        public var id: Address { address }
        public var address: Address
        public var previousName: String
        public var name: String?
        public var binary: String?
        public var similarity: Double
        public var confidence: Double
        public var status: Status
        public var renamed: Bool
        public var prototype: String?
        public var prototypeApplied: Bool
        public var commentApplied: Bool
        public var notes: [String]
    }

    /// Prototype text of every function that has one: the program's type archive first, then
    /// the binary's own debug info (DWARF in the file or its dSYM, or the PDB of a PE), so
    /// indexing a debug build captures prototypes without applying debug info first.
    public static func prototypes(_ program: Program, debugInfo: Bool = true) -> [Address: String] {
        let archive = TypeArchive.forProgram(program)
        var out = debugInfo ? debugPrototypes(program) : [:]
        for (a, p) in archive.signatures() {
            out[a] = CRender.prototype(p, name: program.name(at: a) ?? a.hex, resolver: archive)
        }
        return out
    }

    /// Prototypes straight from DWARF or PDB, keyed by function entry (functions analysis knows).
    public static func debugPrototypes(_ program: Program) -> [Address: String] {
        var out: [Address: String] = [:]
        let image = program.image
        if image.format == .pe {
            guard let pdb = try? PDBDebugInfo.load(for: image, binaryURL: program.url) else { return [:] }
            for f in pdb.functions where f.typeIndex != 0 && program.function(at: f.address) != nil {
                let name = program.name(at: f.address) ?? PDBNames.undecorate(f.name)
                let text = pdb.types.signature(of: f.typeIndex, named: name)
                if !text.isEmpty, text.contains("(") { out[f.address] = text }
            }
            return out
        }
        guard let dwarf = try? DWARFDebugInfo.load(for: image, binaryURL: program.url) else { return [:] }
        let g = dwarf.typeGraph
        for f in dwarf.functions where !f.isArtificial {
            guard let entry = f.entry ?? f.lowPC, program.function(at: entry) != nil else { continue }
            let name = program.name(at: entry) ?? f.displayName ?? entry.hex
            let ret = f.returnType == nil ? "void" : g.name(of: f.returnType)
            let params = f.parameters.filter { !$0.isArtificial || $0.name == "this" }
                .map { g.declaration(of: $0.type, named: $0.name ?? "") }
            out[entry] = "\(ret) \(name)(\(params.isEmpty ? "void" : params.joined(separator: ", ")))"
        }
        return out
    }

    /// Apply the best match of each result. Names taken earlier in the same run are not reused.
    public static func apply(_ results: [SimilarityQueryResult], to program: Program, options: Options) -> [Outcome] {
        var used = Set<String>()
        return results.map { r in
            guard let m = r.best else {
                return Outcome(address: r.address, previousName: r.name, name: nil, binary: nil, similarity: 0, confidence: 0,
                               status: .noMatch, renamed: false, prototype: nil, prototypeApplied: false, commentApplied: false, notes: [])
            }
            return apply(m, at: r.address, to: program, options: options, used: &used)
        }
    }

    /// Apply one chosen match to the function at `address`.
    public static func apply(_ m: SimilarityMatch, at address: Address, to program: Program, options: Options) -> Outcome {
        var used = Set<String>()
        return apply(m, at: address, to: program, options: options, used: &used)
    }

    static func apply(_ m: SimilarityMatch, at address: Address, to program: Program, options: Options, used: inout Set<String>) -> Outcome {
        let previous = program.name(at: address) ?? address.hex
        let name = m.function.name
        var o = Outcome(address: address, previousName: previous, name: name, binary: m.binary.name, similarity: m.similarity,
                        confidence: m.confidence, status: .unchanged, renamed: false, prototype: m.function.prototype,
                        prototypeApplied: false, commentApplied: false, notes: [])
        guard m.confidence >= options.minConfidence else { o.status = .belowThreshold; return o }
        let dry = options.dryRun
        var changed = false

        if options.names {
            let hasRealName = SimilarityFeatures.realName(program, address) != nil
            if previous == name {
                o.notes.append("same name")
            } else if hasRealName && !options.overwriteNames {
                o.notes.append("already named")
            } else if let existing = program.resolve(name), existing != address, AddressParser.parse(name) == nil {
                o.status = .nameInUse
                o.notes.append("\(name) already labels \(existing.hex)")
                return o
            } else if used.contains(name) {
                o.status = .nameInUse
                o.notes.append("\(name) was taken earlier in this run")
                return o
            } else {
                used.insert(name)
                if !dry { program.apply(.rename(address, name)) }
                o.renamed = true
                changed = true
            }
        }
        if options.prototypes, let text = m.function.prototype {
            let archive = TypeArchive.forProgram(program)
            if archive.signatures()[address] != nil {
                o.notes.append("already has a prototype")
            } else {
                do throws(SeeError) {
                    var proto = try archive.parsePrototype(text)
                    proto.name = nil
                    if !dry { try archive.setSignature(proto, at: address) }
                    o.prototypeApplied = true
                    changed = true
                } catch {
                    o.notes.append("prototype not applied: \(error.description)")
                }
            }
        }
        if options.comments, let c = m.function.comment, !c.isEmpty {
            if let existing = program.comment(at: address), !existing.isEmpty {
                o.notes.append("already has a comment")
            } else {
                if !dry { program.apply(.comment(address, c)) }
                o.commentApplied = true
                changed = true
            }
        }
        o.status = changed ? (dry ? .wouldApply : .applied) : .unchanged
        return o
    }
}

/// Function similarity search over a local corpus (BSim/Lumina-style). See docs/similarity.md.
enum SimilarityTools {
    static func corpus(_ args: ToolArguments, create: Bool = true) throws(SeeError) -> SimilarityCorpus {
        let url = args.optionalString("corpus").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath).standardizedFileURL }
            ?? SimilarityCorpus.defaultURL
        return try SimilarityCorpus(url: url, create: create)
    }

    static let corpusSchema = Schema.string("Path of the corpus database (default: ~/Library/Application Support/See/Similarity/corpus.seecorpus, or $SEE_SIMILARITY_CORPUS).")

    static func round(_ d: Double) -> Double { (d * 1000).rounded() / 1000 }

    static func matchJSON(_ m: SimilarityMatch) -> JSONValue {
        var o: [String: JSONValue] = [
            "name": .string(m.function.name), "similarity": .double(round(m.similarity)), "confidence": .double(round(m.confidence)),
            "exact": .bool(m.exact), "binary": .string(m.binary.name), "binary_id": .int(m.binary.id),
            "corpus_function_id": .int(m.function.id), "address": .string(m.function.address.hex),
            "instructions": .int(Int64(m.function.instructions)),
        ]
        if let s = m.function.symbol, s != m.function.name { o["symbol"] = .string(s) }
        if let p = m.function.prototype { o["prototype"] = .string(p) }
        if let c = m.function.comment { o["comment"] = .string(c) }
        return .object(o)
    }

    static func outcomeJSON(_ o: SimilarityApplication.Outcome) -> JSONValue {
        var v: [String: JSONValue] = [
            "address": .string(o.address.hex), "previous_name": .string(o.previousName), "status": .string(o.status.rawValue),
            "similarity": .double(round(o.similarity)), "confidence": .double(round(o.confidence)),
            "renamed": .bool(o.renamed), "prototype_applied": .bool(o.prototypeApplied), "comment_applied": .bool(o.commentApplied),
        ]
        if let n = o.name { v["name"] = .string(n) }
        if let b = o.binary { v["binary"] = .string(b) }
        if let p = o.prototype { v["prototype"] = .string(p) }
        if !o.notes.isEmpty { v["notes"] = .array(o.notes.map { .string($0) }) }
        return .object(v)
    }

    static func queryOptions(_ args: ToolArguments, session s: Session) throws(SeeError) -> SimilarityQueryOptions {
        let minSim = SignatureTools.number(args.raw["min_similarity"]) ?? 0.5
        guard (0...1).contains(minSim) else { throw .invalidArgument(field: "min_similarity", message: "must be between 0 and 1") }
        return SimilarityQueryOptions(topK: try args.int("top_k", default: 5, min: 1, max: 50), minSimilarity: minSim,
                                      crossArchitecture: args.bool("cross_architecture", default: false),
                                      excludeSHA256: args.bool("include_self", default: false) ? nil : s.image.file.sha256())
    }

    /// Features of the function at `address`, or of every unnamed function.
    static func targets(_ args: ToolArguments, _ s: Session) throws(SeeError) -> [FunctionFeatures] {
        if args.optionalString("address") != nil {
            let a = try args.address(in: s)
            guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
            guard let x = SimilarityFeatures.extract(s.program, function: f, highLevel: args.bool("high_level", default: false)) else { throw .engine("cannot extract features of \(f.address.hex)") }
            return [x]
        }
        let minInsns = try args.int("min_instructions", default: SimilarityFeatures.defaultMinInstructions, min: 1, max: 10_000)
        return SimilarityFeatures.extract(s.program, functions: SimilarityIndexer.unnamedFunctions(s.program, minInstructions: minInsns),
                                          minInstructions: minInsns, highLevel: args.bool("high_level", default: false))
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "similarity_index", title: "Index binary for similarity search",
            description: "Add a binary's named functions to the local similarity corpus: register- and address-independent p-code features (data-flow triples, opcode n-grams, CFG graphlets, imported calls, strings, constants) hashed into an LSH index, plus each function's name, prototype and comment. Pass binary_id (an open binary, with its renames, comments and prototypes) or path (opened, analysed and indexed). Re-indexing the same file replaces its earlier entry. Set remove to a binary id, SHA-256 prefix, name or path to remove instead.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "path": Schema.string("A binary to open, analyse and index (instead of binary_id)."),
                "arch": Schema.string("Architecture slice when path is a universal binary."),
                "corpus": corpusSchema,
                "name": Schema.string("Name recorded for the binary (default: file name)."),
                "min_instructions": Schema.integer("Skip smaller functions.", min: 1, max: 10_000, default: SimilarityFeatures.defaultMinInstructions),
                "include_unnamed": Schema.boolean("Also index functions with automatic names.", default: false),
                "high_level": Schema.boolean("Also store decompiler high-IL features (slower; helps match across optimisation levels).", default: false),
                "remove": Schema.string("Remove the corpus binary with this id, SHA-256 prefix, name or path instead of indexing."),
            ]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let corpus = try corpus(args)
            if let key = args.optionalString("remove") {
                let hits = corpus.binaries(matching: key)
                guard !hits.isEmpty else { throw .notFound("no corpus binary matches '\(key)'") }
                guard hits.count == 1 else { throw .invalidArgument(field: "remove", message: "'\(key)' matches \(hits.count) binaries; pass an id: \(hits.map { "\($0.id)=\($0.name)" }.joined(separator: ", "))") }
                corpus.remove(binaryID: hits[0].id)
                return ToolOutput(["removed": JSONValue.from(hits[0]), "corpus": .string(corpus.url.path)],
                                  summary: "removed \(hits[0].name) (\(hits[0].functions) functions)")
            }
            let session: Session
            var opened = false
            if args.optionalString("binary_id") != nil {
                session = try args.session()
            } else {
                let path = (try args.string("path") as NSString).expandingTildeInPath
                var opts = LoadOptions()
                if let a = args.optionalString("arch") {
                    guard let arch = CPUArchitecture(rawValue: a) else { throw .invalidArgument(field: "arch", message: "unknown architecture \(a)") }
                    opts.architecture = arch
                }
                let before = Set(args.workspace.sessions().map(\.id))
                session = try args.workspace.open(path: path, options: opts)
                opened = !before.contains(session.id)
            }
            try await SignatureTools.analysed(session, args.workspace)
            let opts = SimilarityIndexOptions(minInstructions: try args.int("min_instructions", default: SimilarityFeatures.defaultMinInstructions, min: 1, max: 10_000),
                                              includeUnnamed: args.bool("include_unnamed", default: false), name: args.optionalString("name"),
                                              highLevel: args.bool("high_level", default: false))
            let protos = SimilarityApplication.prototypes(session.program)
            let r = try SimilarityIndexer.index(session.program, into: corpus, options: opts) { protos[$0] }
            if opened { try? args.workspace.close(session.id) }
            var out = JSONValue.from(r)
            if case .object(var o) = out { o["corpus"] = .string(corpus.url.path); out = .object(o) }
            return ToolOutput(out, summary: "\(r.replaced ? "re-indexed" : "indexed") \(r.indexed) functions of \(r.binary.name) (\(r.withPrototype) prototypes, \(r.withComment) comments; \(r.skippedUnnamed) unnamed and \(r.skippedSmall) small skipped) in \(String(format: "%.2f", r.elapsed)) s")
        },
        ToolSpec(
            name: "similarity_query", title: "Find similar functions",
            description: "Find corpus functions similar to one function (address) or to every unnamed function of the binary (no address). Each match has a similarity (0…1, feature cosine), a confidence (0…1: similarity, size, margin over the next different name, agreement between corpus copies), the corpus binary, and the name, prototype and comment that similarity_apply would use. Read-only.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "corpus": corpusSchema,
                "top_k": Schema.integer("Matches per function.", min: 1, max: 50, default: 5),
                "min_similarity": ["type": "number", "description": "Drop matches below this similarity (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.5)],
                "min_instructions": Schema.integer("Batch mode: skip smaller unnamed functions.", min: 1, max: 10_000, default: SimilarityFeatures.defaultMinInstructions),
                "cross_architecture": Schema.boolean("Also match binaries of other instruction sets (unreliable).", default: false),
                "include_self": Schema.boolean("Allow matches from a corpus copy of this same file.", default: false),
                "high_level": Schema.boolean("Also compute decompiler high-IL features for the queried functions (used when the corpus has them).", default: false),
                "limit": Schema.integer("Batch mode: functions per page (functions with matches, best first).", min: 1, max: 1000, default: 100),
                "cursor": Schema.cursor,
            ], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await SignatureTools.analysed(s, args.workspace)
            let corpus = try corpus(args, create: false)
            let opts = try queryOptions(args, session: s)
            let start = Date()
            let feats = try targets(args, s)
            let results = SimilaritySearch.query(feats, corpus: corpus, architecture: s.image.architecture, options: opts)
            let elapsed = Date().timeIntervalSince(start)
            func resultJSON(_ r: SimilarityQueryResult) -> JSONValue {
                ["address": .string(r.address.hex), "name": .string(r.name), "instructions": .int(Int64(r.instructions)),
                 "matches": .array(r.matches.map(matchJSON))]
            }
            if args.optionalString("address") != nil, let r = results.first {
                let summary = r.best.map { "\(r.address.hex): \($0.function.name) in \($0.binary.name) (similarity \(String(format: "%.2f", $0.similarity)), confidence \(String(format: "%.2f", $0.confidence)))" + (r.matches.count > 1 ? " +\(r.matches.count - 1) more" : "") }
                    ?? "\(r.address.hex): no similar functions"
                return ToolOutput(resultJSON(r), summary: summary)
            }
            let hits = results.filter { !$0.matches.isEmpty }
                .sorted { ($0.best?.confidence ?? 0) != ($1.best?.confidence ?? 0) ? ($0.best?.confidence ?? 0) > ($1.best?.confidence ?? 0) : $0.address < $1.address }
            let (offset, limit) = try args.page(defaultLimit: 100, maxLimit: 1000)
            let page = offset < hits.count ? Array(hits[offset..<min(hits.count, offset + limit)]) : []
            let next = offset + page.count < hits.count ? String(offset + page.count) : nil
            let out: JSONValue = [
                "queried": .int(Int64(feats.count)), "with_matches": .int(Int64(hits.count)),
                "elapsed_seconds": .double(round(elapsed)), "results": .array(page.map(resultJSON)),
                "total": .int(Int64(hits.count)), "next_cursor": next.map { .string($0) } ?? .null,
            ]
            return ToolOutput(out, summary: "\(hits.count) of \(feats.count) unnamed functions have similar corpus functions (\(String(format: "%.2f", elapsed)) s)", nextCursor: next)
        },
        ToolSpec(
            name: "similarity_apply", title: "Apply similarity matches",
            description: "Apply names, prototypes and comments from the best corpus match of one function (address; corpus_function_id picks a specific match) or of every unnamed function (no address). Only matches at or above min_confidence are applied; each rename, prototype and comment is one undoable edit. Names already used elsewhere are skipped (name_in_use). dry_run reports without editing.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address, "corpus": corpusSchema,
                "corpus_function_id": Schema.integer("With address: apply this corpus function (from similarity_query) instead of the best match."),
                "min_confidence": ["type": "number", "description": "Minimum confidence to apply (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.6)],
                "min_similarity": ["type": "number", "description": "Drop candidates below this similarity (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.5)],
                "min_instructions": Schema.integer("Batch mode: skip smaller unnamed functions.", min: 1, max: 10_000, default: SimilarityFeatures.defaultMinInstructions),
                "names": Schema.boolean("Apply names.", default: true),
                "prototypes": Schema.boolean("Apply prototypes (when the function has none).", default: true),
                "comments": Schema.boolean("Apply comments (when the function has none).", default: true),
                "overwrite_names": Schema.boolean("Also rename functions that already have a real name.", default: false),
                "cross_architecture": Schema.boolean("Also match binaries of other instruction sets (unreliable).", default: false),
                "include_self": Schema.boolean("Allow matches from a corpus copy of this same file.", default: false),
                "high_level": Schema.boolean("Also compute decompiler high-IL features for the queried functions (used when the corpus has them).", default: false),
                "dry_run": Schema.boolean("Report what would change without editing.", default: false),
                "limit": Schema.integer("Outcomes listed in the result.", min: 1, max: 5000, default: 200),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await SignatureTools.analysed(s, args.workspace)
            let corpus = try corpus(args, create: false)
            let minConf = SignatureTools.number(args.raw["min_confidence"]) ?? 0.6
            guard (0...1).contains(minConf) else { throw .invalidArgument(field: "min_confidence", message: "must be between 0 and 1") }
            let opts = SimilarityApplication.Options(minConfidence: minConf, names: args.bool("names", default: true),
                                                     prototypes: args.bool("prototypes", default: true), comments: args.bool("comments", default: true),
                                                     dryRun: args.bool("dry_run", default: false),
                                                     overwriteNames: args.bool("overwrite_names", default: false) || args.optionalString("address") != nil)
            var qopts = try queryOptions(args, session: s)
            let feats = try targets(args, s)
            var results: [SimilarityQueryResult]
            if let pick = args.raw["corpus_function_id"]?.intValue {
                guard args.optionalString("address") != nil else { throw .invalidArgument(field: "corpus_function_id", message: "requires address") }
                qopts.topK = 50
                qopts.minSimilarity = 0
                results = SimilaritySearch.query(feats, corpus: corpus, architecture: s.image.architecture, options: qopts)
                guard var r = results.first, let m = r.matches.first(where: { $0.function.id == Int64(pick) }) else {
                    throw .notFound("corpus function \(pick) is not a candidate for this function; run similarity_query first")
                }
                r.matches = [m]
                results = [r]
            } else {
                results = SimilaritySearch.query(feats, corpus: corpus, architecture: s.image.architecture, options: qopts)
            }
            let outcomes = SimilarityApplication.apply(results, to: s.program, options: opts)
            let limit = try args.int("limit", default: 200, min: 1, max: 5000)
            let count = { (st: SimilarityApplication.Status) in outcomes.filter { $0.status == st }.count }
            let applied = count(opts.dryRun ? .wouldApply : .applied)
            let listed = outcomes.filter { $0.status != .noMatch }.sorted { $0.confidence != $1.confidence ? $0.confidence > $1.confidence : $0.address < $1.address }
            let renamed = outcomes.filter(\.renamed).count
            let protoCount = outcomes.filter(\.prototypeApplied).count
            let commentCount = outcomes.filter(\.commentApplied).count
            var o: [String: JSONValue] = [:]
            o["dry_run"] = .bool(opts.dryRun)
            o["considered"] = .int(Int64(outcomes.count))
            o["applied"] = .int(Int64(applied))
            o["renamed"] = .int(Int64(renamed))
            o["prototypes"] = .int(Int64(protoCount))
            o["comments"] = .int(Int64(commentCount))
            o["below_threshold"] = .int(Int64(count(.belowThreshold)))
            o["name_in_use"] = .int(Int64(count(.nameInUse)))
            o["no_match"] = .int(Int64(count(.noMatch)))
            o["outcomes"] = .array(listed.prefix(limit).map(outcomeJSON))
            o["total_outcomes"] = .int(Int64(listed.count))
            let out = JSONValue.object(o)
            return ToolOutput(out, summary: "\(applied) of \(outcomes.count) functions \(opts.dryRun ? "would change" : "changed") (\(renamed) names, \(protoCount) prototypes, \(commentCount) comments); \(count(.belowThreshold)) below \(minConf)")
        },
        ToolSpec(
            name: "similarity_corpus_info", title: "Similarity corpus info",
            description: "Statistics for the similarity corpus: indexed binaries (id, name, path, architecture, function count), total functions, distinct names, functions with prototypes and comments, LSH parameters and file size.",
            inputSchema: Schema.object([
                "corpus": corpusSchema,
                "vacuum": Schema.boolean("Compact the database file first.", default: false),
            ]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let corpus = try corpus(args)
            if args.bool("vacuum", default: false) { corpus.vacuum() }
            let info = corpus.info()
            return ToolOutput(JSONValue.from(info), summary: "\(info.functions) functions from \(info.binaries.count) binaries (\(info.distinctNames) names, \(info.withPrototype) prototypes, \(info.withComment) comments)")
        },
    ]
}
