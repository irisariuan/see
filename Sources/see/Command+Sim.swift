import ArgumentParser
import Foundation
import SeeCore
import SeeTools
import SeeSimilarity

/// `see sim index|query|apply|info|eval` — function similarity corpus (BSim/Lumina-style). Thin
/// wrappers over the similarity_* tools; `eval` measures name-recovery precision and recall.
struct Sim: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "sim",
        abstract: "Index binaries into a local function-similarity corpus and recover names from it.",
        subcommands: [SimIndex.self, SimQuery.self, SimApply.self, SimInfo.self, SimEval.self, SimPush.self, SimPull.self]
    )
}

private func simOpen(_ files: [String], arch: String?, timeout: Int, persist: Bool = false) async -> (ToolRegistry, [String]) {
    let reg = ToolRegistry(workspace: persist ? Workspace() : Workspace(projectsDirectory: nil))
    var ids: [String] = []
    for f in files {
        var a: [String: JSONValue] = ["path": .string(f)]
        if let arch { a["arch"] = .string(arch) }
        do {
            let out = try await reg.call("open_binary", arguments: a)
            guard let id = out.structured["binary_id"]?.stringValue else { Context.fail(.engine("open_binary returned no binary_id")) }
            ids.append(id)
        } catch { Context.fail(error) }
    }
    let start = Date()
    for id in ids {
        guard let s = reg.workspace.session(id) else { continue }
        let st = await reg.workspace.waitForAnalysis(s, timeout: TimeInterval(timeout))
        if !st.isComplete { Context.fail(.timeout("analysis of \(s.path) did not finish in \(timeout)s")) }
        FileHandle.standardError.write(Data("[\(String(format: "%.2f", Date().timeIntervalSince(start)))s] analysed \(s.path): \(st.functionCount) functions\n".utf8))
    }
    return (reg, ids)
}

private func simCall(_ reg: ToolRegistry, _ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
    do { return try await reg.call(tool, arguments: args) } catch { Context.fail(error) }
}

private func num(_ v: JSONValue?) -> Double {
    switch v { case .double(let d)?: d; case .int(let i)?: Double(i); default: 0 }
}

private func f2(_ d: Double) -> String { String(format: "%.2f", d) }

struct SimIndex: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "index", abstract: "Add binaries' named functions to the corpus (or remove one with --remove).")
    @Argument(help: "Binaries to index (they should have symbols).") var files: [String] = []
    @Option(help: "Corpus database path.") var corpus: String?
    @Option(help: "Name recorded for the binary (single file only).") var name: String?
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Skip smaller functions.") var minInstructions: Int = SimilarityFeatures.defaultMinInstructions
    @Flag(help: "Also index functions with automatic names.") var includeUnnamed = false
    @Option(help: "Remove the corpus binary with this id, SHA-256 prefix, name or path.") var remove: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        var base: [String: JSONValue] = [:]
        if let corpus { base["corpus"] = .string(corpus) }
        if let remove {
            let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
            let out = await simCall(reg, "similarity_index", base.merging(["remove": .string(remove)]) { a, _ in a })
            emit(out, format: format) { _ in out.summary }
            return
        }
        guard !files.isEmpty else { Context.fail(.invalidArgument(field: "files", message: "give binaries to index, or --remove")) }
        let (reg, ids) = await simOpen(files, arch: arch, timeout: timeout)
        for id in ids {
            var a = base
            a["binary_id"] = .string(id)
            a["min_instructions"] = .int(Int64(minInstructions))
            a["include_unnamed"] = .bool(includeUnnamed)
            if let name, ids.count == 1 { a["name"] = .string(name) }
            let out = await simCall(reg, "similarity_index", a)
            emit(out, format: format) { _ in out.summary }
        }
    }
}

struct SimQuery: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "query", abstract: "Find corpus functions similar to one function, or to every unnamed function.")
    @Argument(help: "Binary to query.") var file: String
    @Option(help: "Function name or address (default: all unnamed functions).") var function: String?
    @Option(help: "Corpus database path.") var corpus: String?
    @Option(help: "Matches per function.") var topK: Int = 5
    @Option(help: "Drop matches below this similarity.") var minSimilarity: Double = 0.5
    @Flag(help: "Allow matches from a corpus copy of this file.") var includeSelf = false
    @Option(help: "Functions to print in batch mode.") var limit: Int = 100
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let (reg, ids) = await simOpen([file], arch: arch, timeout: timeout)
        var a: [String: JSONValue] = ["binary_id": .string(ids[0]), "top_k": .int(Int64(topK)), "min_similarity": .double(minSimilarity),
                                      "include_self": .bool(includeSelf), "limit": .int(Int64(limit))]
        if let corpus { a["corpus"] = .string(corpus) }
        if let function { a["address"] = .string(function) }
        let out = await simCall(reg, "similarity_query", a)
        func rows(_ r: JSONValue) -> [String] {
            var lines = ["\(s(r["address"])) \(s(r["name"])) (\(r["instructions"]?.intValue ?? 0) instructions)"]
            for m in r["matches"]?.arrayValue ?? [] {
                lines.append("  \(f2(num(m["similarity"]))) sim  \(f2(num(m["confidence"]))) conf  \(s(m["name"]))  [\(s(m["binary"])) \(s(m["address"]))]"
                    + (m["exact"]?.boolValue == true ? " exact" : ""))
                if let p = m["prototype"]?.stringValue { lines.append("      \(p)") }
            }
            return lines
        }
        emit(out, format: format, listKey: function == nil ? "results" : nil) { v in
            if function != nil { return rows(v).joined(separator: "\n") }
            return ([out.summary] + (v["results"]?.arrayValue ?? []).flatMap(rows)).joined(separator: "\n")
        }
    }
}

struct SimApply: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "apply", abstract: "Apply names, prototypes and comments from the best corpus matches.")
    @Argument(help: "Binary to annotate.") var file: String
    @Option(help: "Only this function (name or address).") var function: String?
    @Option(help: "Corpus database path.") var corpus: String?
    @Option(help: "Minimum confidence to apply (0…1).") var minConfidence: Double = 0.6
    @Flag(help: "Report without editing.") var dryRun = false
    @Flag(help: "Do not apply prototypes.") var noPrototypes = false
    @Flag(help: "Do not apply comments.") var noComments = false
    @Flag(help: "Persist the edits to the binary's project annotations.") var save = false
    @Option(help: "Outcomes to print.") var limit: Int = 200
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let (reg, ids) = await simOpen([file], arch: arch, timeout: timeout, persist: save)
        var a: [String: JSONValue] = ["binary_id": .string(ids[0]), "min_confidence": .double(minConfidence), "dry_run": .bool(dryRun),
                                      "prototypes": .bool(!noPrototypes), "comments": .bool(!noComments), "limit": .int(Int64(limit))]
        if let corpus { a["corpus"] = .string(corpus) }
        if let function { a["address"] = .string(function) }
        let out = await simCall(reg, "similarity_apply", a)
        if save, let s = reg.workspace.session(ids[0]) { s.store?.flush() }
        emit(out, format: format, listKey: "outcomes") { v in
            var lines = [out.summary]
            for o in v["outcomes"]?.arrayValue ?? [] {
                lines.append("  \(pad(s(o["address"]), 14)) \(f2(num(o["confidence"]))) \(pad(s(o["status"]), 15)) \(s(o["previous_name"])) → \(s(o["name"]))"
                    + (o["prototype_applied"]?.boolValue == true ? " +prototype" : "") + (o["comment_applied"]?.boolValue == true ? " +comment" : ""))
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct SimInfo: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "info", abstract: "Show the corpus's binaries and statistics.")
    @Option(help: "Corpus database path.") var corpus: String?
    @Flag(help: "Compact the database first.") var vacuum = false
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        var a: [String: JSONValue] = ["vacuum": .bool(vacuum)]
        if let corpus { a["corpus"] = .string(corpus) }
        let out = await simCall(reg, "similarity_corpus_info", a)
        emit(out, format: format) { v in
            var lines = ["\(s(v["path"]))  \(v["file_size"]?.intValue ?? 0) bytes  LSH \(v["bands"]?.intValue ?? 0)×\(v["bits_per_band"]?.intValue ?? 0)",
                         "  " + out.summary]
            for b in v["binaries"]?.arrayValue ?? [] {
                lines.append("  \(pad(String(b["id"]?.intValue ?? 0), 4)) \(pad(s(b["name"]), 28)) \(pad(s(b["architecture"]), 7)) \(pad(String(b["functions"]?.intValue ?? 0), 7)) \(s(b["path"]))")
            }
            return lines.joined(separator: "\n")
        }
    }
}

struct SimEval: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "eval",
        abstract: "Measure name recovery: query every named function of a binary as if stripped and score the answers.")
    @Argument(help: "Binary with symbols (its own corpus copy, if any, is ignored).") var file: String
    @Option(help: "Corpus database path.") var corpus: String?
    @Option(help: "Skip smaller functions.") var minInstructions: Int = SimilarityFeatures.defaultMinInstructions
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let (reg, ids) = await simOpen([file], arch: arch, timeout: timeout)
        guard let s = reg.workspace.session(ids[0]) else { return }
        let url = corpus.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) } ?? SimilarityCorpus.defaultURL
        let c: SimilarityCorpus
        do throws(SeeError) { c = try SimilarityCorpus(url: url, create: false) } catch { Context.fail(error) }
        let e = SimilarityEvaluation.run(s.program, corpus: c, minInstructions: minInstructions)
        let out = ToolOutput(JSONValue.from(e), summary: "\(e.functions) functions, \(e.relevant) with their name in the corpus; top-1 \(f2(e.top1)), top-5 \(f2(e.top5))")
        emit(out, format: format) { _ in
            var lines = [out.summary + "  (\(f2(e.elapsed)) s)", "  min conf  predicted  correct  precision  recall  precision(relevant)"]
            for p in e.points {
                lines.append("  \(pad(f2(p.minConfidence), 9)) \(pad(String(p.predicted), 10)) \(pad(String(p.correct), 8)) \(pad(f2(p.precision), 10)) \(pad(f2(p.recall), 7)) \(f2(p.precisionRelevant))")
            }
            if !e.falsePositives.isEmpty { lines.append("  most confident misses:"); lines += e.falsePositives.prefix(10).map { "    " + ($0.count > 200 ? String($0.prefix(200)) + "…" : $0) } }
            return lines.joined(separator: "\n")
        }
    }
}

struct SimPush: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "push", abstract: "Push functions' names, prototypes, comments and types to the configured team server.")
    @Argument(help: "Binary whose functions to push.") var file: String
    @Option(help: "Only this function (name or address).") var function: String?
    @Flag(help: "Only functions renamed, commented or typed in this binary's project.") var onlyUserEdits = false
    @Flag(help: "List what would be pushed; send nothing.") var dryRun = false
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        // Persisted workspace: the project's renames and comments are what gets pushed.
        let (reg, ids) = await simOpen([file], arch: arch, timeout: timeout, persist: true)
        var a: [String: JSONValue] = ["binary_id": .string(ids[0]), "only_user_edits": .bool(onlyUserEdits), "dry_run": .bool(dryRun)]
        if let function { a["address"] = .string(function) }
        let out = await simCall(reg, "similarity_push", a)
        emit(out, format: format) { v in
            var lines = [out.summary]
            for r in v["replaced"]?.arrayValue ?? [] {
                lines.append("  replaced \(s(r["previous"]?["name"])) by \(s(r["previous"]?["user"])) at \(s(r["address"])) with \(s(r["name"]))")
            }
            for r in v["listed"]?.arrayValue ?? [] { lines.append("  \(pad(s(r["address"]), 14)) \(s(r["name"]))") }
            for r in v["rejected"]?.arrayValue ?? [] { lines.append("  rejected: \(s(r))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct SimPull: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "pull", abstract: "Fetch function metadata from the configured team server and optionally apply it.")
    @Argument(help: "Binary to annotate.") var file: String
    @Option(help: "Only this function (name or address).") var function: String?
    @Option(help: "Minimum match confidence (0…1).") var minConfidence: Double = 0.6
    @Flag(help: "Apply the candidates (conflicting local values are kept unless --overwrite).") var apply = false
    @Flag(help: "With --apply: replace local names, prototypes and comments that differ.") var overwrite = false
    @Option(help: "Candidates to print.") var limit: Int = 200
    @Option(help: "Architecture slice for universal binaries.") var arch: String?
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 600
    @Option(help: "Output format.") var format: OutputFormat = .text

    func run() async throws {
        let (reg, ids) = await simOpen([file], arch: arch, timeout: timeout, persist: apply)
        var a: [String: JSONValue] = ["binary_id": .string(ids[0]), "min_confidence": .double(minConfidence), "apply": .bool(apply),
                                      "overwrite": .bool(overwrite), "limit": .int(Int64(limit))]
        if let function { a["address"] = .string(function) }
        let out = await simCall(reg, "similarity_pull", a)
        if apply, let s = reg.workspace.session(ids[0]) { s.store?.flush() }
        emit(out, format: format, listKey: "listed") { v in
            var lines = [out.summary]
            for c in v["listed"]?.arrayValue ?? [] {
                let conflicts = c["conflicts"]?.arrayValue?.compactMap(\.stringValue) ?? []
                lines.append("  \(pad(s(c["address"]), 14)) \(f2(num(c["confidence"]))) \(s(c["local_name"])) → \(s(c["remote"]?["name"]))  [\(s(c["remote"]?["user"]))]"
                    + (conflicts.isEmpty ? "" : "  conflict: " + conflicts.joined(separator: ",")))
            }
            return lines.joined(separator: "\n")
        }
    }
}
