import ArgumentParser
import Foundation
import SeeCore
import SeeTools

/// `see vt …`: headless Version Tracking — correlate an annotated build with a new build and
/// port its names, signatures, comments and types. Every subcommand wraps the vt_* tools.
struct VT: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "vt",
        abstract: "Version tracking: carry annotations from an annotated build to a new build.",
        discussion: """
        Sources and destinations are binaries or .seeproj project files. Markup applied to a destination is saved in its
        project (the .seeproj it was opened from, or its automatic project); --save-project also writes a .seeproj copy.

        Examples:
          see vt port old.seeproj new/app --save-project new.seeproj     everything in one step
          see vt create old.seeproj new/app -o app.seevt                   step by step:
          see vt correlate app.seevt
          see vt accept app.seevt --auto --min-confidence 0.9
          see vt correlate app.seevt --correlator reference_propagation
          see vt matches app.seevt --status available
          see vt matches app.seevt --match 12                              markup preview of one match
          see vt apply app.seevt --dry-run
          see vt apply app.seevt
        """,
        subcommands: [VTCreate.self, VTCorrelate.self, VTMatches.self, VTAccept.self, VTApply.self, VTPort.self]
    )
}

struct VTOptions: ParsableArguments {
    @Option(help: "Output format.") var format: OutputFormat = .text
    @Option(help: "Seconds to wait for auto-analysis.") var timeout: Int = 300
}

/// A workspace with the session's binaries open and analysed.
struct VTContext {
    let workspace: Workspace
    let registry: ToolRegistry
    var vtID = ""

    init() {
        workspace = Workspace()
        registry = ToolRegistry(workspace: workspace)
    }

    func call(_ tool: String, _ args: [String: JSONValue]) async -> ToolOutput {
        do { return try await registry.call(tool, arguments: args) } catch { Context.fail(error) }
    }

    func waitForAnalysis(timeout: Int) async {
        let start = Date()
        for session in workspace.sessions() {
            if session.program.status.isComplete { continue }
            FileHandle.standardError.write(Data("analysing \(session.program.url.lastPathComponent)…\n".utf8))
            let st = await workspace.waitForAnalysis(session, timeout: max(1, Double(timeout) - Date().timeIntervalSince(start)))
            if !st.isComplete { Context.fail(.timeout("analysis of \(session.program.url.lastPathComponent) did not finish in \(timeout)s")) }
        }
    }

    /// Resume a .seevt file.
    static func open(_ file: String, timeout: Int) async -> VTContext {
        var c = VTContext()
        let out = await c.call("vt_create", ["session_file": .string(file)])
        c.vtID = s(out.structured["vt_id"])
        await c.waitForAnalysis(timeout: timeout)
        return c
    }

    /// Flush the destination's annotations (and the session) before exiting.
    func close(saveProject: String? = nil) {
        if let saveProject, let h = workspace.versionTrackingSession(vtID) {
            do { try workspace.saveProject(h.destinationID, to: URL(fileURLWithPath: (saveProject as NSString).expandingTildeInPath)) }
            catch { Context.fail(error) }
            FileHandle.standardError.write(Data("saved destination project \(saveProject)\n".utf8))
        }
        for session in workspace.sessions() { try? workspace.close(session.id) }
    }
}

enum VTRender {
    static func num(_ v: JSONValue?) -> Double { Diff.num(v) }

    static func summary(_ v: JSONValue) -> String {
        let sm = v["summary"]
        return "\(s(v["vt_id"])) \(s(v["name"])): \(s(sm?["matches"])) matches (\(s(sm?["function_matches"])) functions, \(s(sm?["data_matches"])) data) — \(s(sm?["accepted"])) accepted, \(s(sm?["available"])) available, \(s(sm?["blocked"])) blocked, \(s(sm?["rejected"])) rejected, \(s(sm?["conflicted"])) in conflict; \(s(sm?["markup_applied"])) markup items applied"
    }

    static func matches(_ v: JSONValue) -> String {
        var lines = [summary(v), ""]
        lines.append("    id  status     kind  score  conf  sim    source             name  →  destination        name   [correlators]")
        for m in v["matches"]?.arrayValue ?? [] {
            let c = (m["conflicts"]?.arrayValue?.isEmpty == false) ? " !" : "  "
            lines.append("\(pad(String(repeating: " ", count: max(0, 6 - s(m["id"]).count)) + s(m["id"]), 6))\(c)\(pad(s(m["status"]), 10)) \(pad(s(m["kind"]), 5)) "
                + String(format: "%.3f  %.2f  %.3f  ", num(m["score"]), num(m["confidence"]), num(m["similarity"]))
                + "\(pad(s(m["source"]), 18)) \(s(m["source_name"]))  →  \(pad(s(m["destination"]), 18)) \(s(m["destination_name"]))   [\((m["correlators"]?.arrayValue ?? []).map(s).joined(separator: ","))]")
        }
        lines.append("\(s(v["total"])) matches")
        return lines.joined(separator: "\n")
    }

    static func markupItem(_ it: JSONValue) -> String {
        let key = s(it["key"]).isEmpty ? "" : " \(s(it["key"]))"
        let dv = it["destination_value"]?.stringValue.map { "  (destination: \(oneLine($0)))" } ?? ""
        return "  \(pad(s(it["status"]), 9)) \(pad(s(it["kind"]) + key, 26)) \(pad(s(it["source_address"]), 14)) → \(pad(s(it["destination_address"]).isEmpty ? "—" : s(it["destination_address"]), 14)) \(oneLine(s(it["source_value"])))\(dv)"
    }

    static func oneLine(_ t: String) -> String {
        let one = t.replacingOccurrences(of: "\n", with: "⏎ ")
        return one.count > 90 ? String(one.prefix(89)) + "…" : one
    }

    static func match(_ v: JSONValue) -> String {
        let m = v["match"]
        var lines = [
            "match \(s(m?["id"])) [\(s(m?["status"]))] \(s(m?["kind"])): \(s(m?["source_name"])) @ \(s(m?["source"]))  →  \(s(m?["destination_name"])) @ \(s(m?["destination"]))",
            String(format: "score %.3f  confidence %.2f  similarity %.3f  ", num(m?["score"]), num(m?["confidence"]), num(m?["similarity"]))
                + "correlators: \((m?["correlators"]?.arrayValue ?? []).map(s).joined(separator: ", "))",
        ]
        if let cf = m?["conflicts"]?.arrayValue, !cf.isEmpty { lines.append("conflicts with: \(cf.map(s).joined(separator: ", "))") }
        let items = v["markup"]?.arrayValue ?? []
        lines.append("")
        lines.append(items.isEmpty ? "no markup" : "markup (\(items.count)):")
        lines += items.map(markupItem)
        return lines.joined(separator: "\n")
    }

    static func applied(_ v: JSONValue) -> String {
        let dry = v["dry_run"]?.boolValue == true
        var lines = ["\(dry ? "would apply" : "applied") \(s(v["applied_count"])) markup items, skipped \(s(v["skipped_count"]))"]
        for it in v["applied"]?.arrayValue ?? [] { lines.append(markupItem(it)) }
        let skipped = v["skipped"]?.arrayValue ?? []
        if !skipped.isEmpty {
            lines.append("not applied (conflict: pass --overwrite; unmapped: code changed there):")
            for it in skipped { lines.append(markupItem(it)) }
        }
        return lines.joined(separator: "\n")
    }
}

struct VTCreate: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "create", abstract: "Create a session file from a source and a destination.")
    @Argument(help: "Annotated source: .seeproj or binary.") var source: String
    @Argument(help: "Destination: binary or .seeproj.") var destination: String
    @Option(name: .shortAndLong, help: "Session file to write (.seevt).") var output: String
    @Option(help: "Slice of the source binary.") var archSource: String?
    @Option(help: "Slice of the destination binary.") var archDestination: String?
    @Option(help: "Session name.") var name: String?
    @Flag(help: "Also run every correlator.") var correlate = false
    @OptionGroup var options: VTOptions

    func run() async throws {
        var c = VTContext()
        let src: Session, dst: Session
        do throws(SeeError) {
            src = try c.workspace.openVTPath(source, architecture: archSource)
            dst = try c.workspace.openVTPath(destination, architecture: archDestination ?? src.image.architecture.rawValue)
        } catch { Context.fail(error) }
        var args: [String: JSONValue] = ["source": .string(src.id), "destination": .string(dst.id), "path": .string(output)]
        if let name { args["name"] = .string(name) }
        var out = await c.call("vt_create", args)
        c.vtID = s(out.structured["vt_id"])
        if correlate {
            await c.waitForAnalysis(timeout: options.timeout)
            out = await c.call("vt_correlate", ["vt_id": .string(c.vtID)])
        }
        c.close()
        emit(out, format: options.format) { VTRender.summary($0) + "\nsaved \(output)" }
    }
}

struct VTCorrelate: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "correlate", abstract: "Run correlators and add their matches.")
    @Argument(help: "Session file (.seevt).") var session: String
    @Option(name: .customLong("correlator"), help: "Correlator to run (repeatable): exact_bytes, exact_instructions, symbol_name, data_match, see_diff, reference_propagation. Default: all.")
    var correlators: [String] = []
    @OptionGroup var options: VTOptions

    func run() async throws {
        let c = await VTContext.open(session, timeout: options.timeout)
        var args: [String: JSONValue] = ["vt_id": .string(c.vtID)]
        if !correlators.isEmpty { args["correlators"] = .array(correlators.map { .string($0) }) }
        let out = await c.call("vt_correlate", args)
        c.close()
        emit(out, format: options.format) { v in
            let p = (v["proposed"]?.objectValue ?? [:]).sorted { $0.key < $1.key }.map { "\($0.key) \(s($0.value))" }.joined(separator: ", ")
            return "\(s(v["added"])) new matches (proposed: \(p))\n" + VTRender.summary(v)
        }
    }
}

struct VTMatches: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "matches", abstract: "List matches, or one match's markup with --match.")
    @Argument(help: "Session file (.seevt).") var session: String
    @Option(name: .customLong("match"), help: "Show this match and its markup items.") var matchID: Int?
    @Option(help: "available, accepted, rejected or blocked.") var status: String?
    @Option(help: "function or data.") var kind: String?
    @Option(help: "Only matches from this correlator.") var correlator: String?
    @Option(help: "Only matches whose names contain this.") var query: String?
    @Option(help: "Only matches with score ≥ this (0–1).") var minScore: Double?
    @Option(help: "score, address or confidence.") var sort: String?
    @Flag(help: "Only matches in conflict.") var conflicts = false
    @Option(help: "Maximum rows.") var limit: Int = 100
    @Option(help: "Pagination cursor.") var cursor: String?
    @OptionGroup var options: VTOptions

    func run() async throws {
        let c = await VTContext.open(session, timeout: options.timeout)
        var args: [String: JSONValue] = ["vt_id": .string(c.vtID), "limit": .int(Int64(min(max(limit, 1), 1000)))]
        if let matchID { args["match_id"] = .int(Int64(matchID)) }
        if let status { args["status"] = .string(status) }
        if let kind { args["kind"] = .string(kind) }
        if let correlator { args["correlator"] = .string(correlator) }
        if let query { args["query"] = .string(query) }
        if let minScore { args["min_score"] = .double(minScore) }
        if let sort { args["sort"] = .string(sort) }
        if conflicts { args["conflicts_only"] = .bool(true) }
        if let cursor { args["cursor"] = .string(cursor) }
        let out = await c.call("vt_matches", args)
        c.close()
        emit(out, format: options.format, listKey: matchID == nil ? "matches" : "markup") { matchID == nil ? VTRender.matches($0) : VTRender.match($0) }
    }
}

struct VTAccept: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "accept", abstract: "Accept (or --reject/--clear) matches by id, or --auto.")
    @Argument(help: "Session file (.seevt).") var session: String
    @Argument(help: "Match ids.") var ids: [Int] = []
    @Flag(help: "Reject the matches instead.") var reject = false
    @Flag(help: "Return the matches to available.") var clear = false
    @Flag(help: "Accept the best available matches automatically.") var auto = false
    @Option(help: "--auto: minimum confidence.") var minConfidence: Double = 0.9
    @Option(help: "--auto: minimum similarity.") var minSimilarity: Double = 0
    @Flag(help: "--auto: skip matches in conflict.") var uniqueOnly = false
    @OptionGroup var options: VTOptions

    func run() async throws {
        let c = await VTContext.open(session, timeout: options.timeout)
        var args: [String: JSONValue] = ["vt_id": .string(c.vtID)]
        if auto {
            args["auto"] = .bool(true)
            args["min_confidence"] = .double(minConfidence)
            args["min_similarity"] = .double(minSimilarity)
            args["unique_only"] = .bool(uniqueOnly)
        } else {
            guard !ids.isEmpty else { Context.fail(.invalidArgument(field: "ids", message: "pass match ids or --auto")) }
            args["match_ids"] = .array(ids.map { .int(Int64($0)) })
            args["action"] = .string(reject ? "reject" : clear ? "clear" : "accept")
        }
        let out = await c.call("vt_accept", args)
        c.close()
        emit(out, format: options.format) { v in
            var lines = [out.summary]
            for (id, why) in (v["refused"]?.objectValue ?? [:]).sorted(by: { $0.key < $1.key }) { lines.append("  \(id): \(s(why))") }
            return lines.joined(separator: "\n")
        }
    }
}

struct VTApply: AsyncParsableCommand {
    static let configuration = CommandConfiguration(commandName: "apply", abstract: "Apply markup of accepted matches to the destination.")
    @Argument(help: "Session file (.seevt).") var session: String
    @Option(name: .customLong("match"), help: "Only this match (repeatable). Default: every accepted match.") var matches: [Int] = []
    @Option(name: .customLong("kind"), help: "Only this markup kind (repeatable): function_name, signature, local_name, local_type, comment, inline_comment, bookmark, label, data_type, struct_type.")
    var kinds: [String] = []
    @Flag(help: "Replace different destination values.") var overwrite = false
    @Flag(help: "Only show what would be applied.") var dryRun = false
    @Option(help: "Also write the destination's annotations to this .seeproj.") var saveProject: String?
    @Option(help: "Maximum items listed.") var limit: Int = 200
    @OptionGroup var options: VTOptions

    func run() async throws {
        let c = await VTContext.open(session, timeout: options.timeout)
        var args: [String: JSONValue] = ["vt_id": .string(c.vtID), "overwrite": .bool(overwrite), "dry_run": .bool(dryRun),
                                         "limit": .int(Int64(min(max(limit, 0), 5000)))]
        if !matches.isEmpty { args["match_ids"] = .array(matches.map { .int(Int64($0)) }) }
        if !kinds.isEmpty { args["kinds"] = .array(kinds.map { .string($0) }) }
        let out = await c.call("vt_apply_markup", args)
        c.close(saveProject: dryRun ? nil : saveProject)
        emit(out, format: options.format, listKey: "applied") { VTRender.applied($0) }
    }
}

/// Create, correlate, accept and apply in one go, with reference propagation rounds.
struct VTPort: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "port",
        abstract: "Port a whole project to a new build: correlate, auto-accept, propagate, apply.",
        discussion: """
        Runs every correlator, accepts matches with confidence ≥ --min-confidence, then repeats reference propagation
        (accepting what it finds) up to --rounds times, and finally applies all markup of the accepted matches as one undo step.
        """
    )
    @Argument(help: "Annotated source: .seeproj or binary.") var source: String
    @Argument(help: "Destination: binary or .seeproj.") var destination: String
    @Option(name: .shortAndLong, help: "Also keep the session in this .seevt file.") var output: String?
    @Option(help: "Write the destination's annotations to this .seeproj.") var saveProject: String?
    @Option(help: "Slice of the source binary.") var archSource: String?
    @Option(help: "Slice of the destination binary.") var archDestination: String?
    @Option(help: "Minimum confidence to accept a match.") var minConfidence: Double = 0.9
    @Option(help: "Minimum confidence for matches found by reference propagation.") var minPropagatedConfidence: Double = 0.6
    @Option(help: "Reference propagation rounds.") var rounds: Int = 3
    @Flag(help: "Replace different destination values.") var overwrite = false
    @Flag(help: "Correlate and accept, but only show what would be applied.") var dryRun = false
    @OptionGroup var options: VTOptions

    func run() async throws {
        var c = VTContext()
        let src: Session, dst: Session
        do throws(SeeError) {
            src = try c.workspace.openVTPath(source, architecture: archSource)
            dst = try c.workspace.openVTPath(destination, architecture: archDestination ?? src.image.architecture.rawValue)
        } catch { Context.fail(error) }
        var args: [String: JSONValue] = ["source": .string(src.id), "destination": .string(dst.id)]
        if let output { args["path"] = .string(output) }
        c.vtID = s(await c.call("vt_create", args).structured["vt_id"])
        await c.waitForAnalysis(timeout: options.timeout)
        let id = JSONValue.string(c.vtID)
        let first = await c.call("vt_correlate", ["vt_id": id])
        FileHandle.standardError.write(Data("correlate: \(first.summary)\n".utf8))
        let acc = await c.call("vt_accept", ["vt_id": id, "auto": true, "min_confidence": .double(minConfidence), "unique_only": false])
        FileHandle.standardError.write(Data("accept: \(acc.summary)\n".utf8))
        for round in 1...max(1, rounds) {
            let p = await c.call("vt_correlate", ["vt_id": id, "correlators": ["reference_propagation"]])
            let a = await c.call("vt_accept", ["vt_id": id, "auto": true, "min_confidence": .double(minPropagatedConfidence), "unique_only": true])
            let n = a.structured["accepted"]?.arrayValue?.count ?? 0
            FileHandle.standardError.write(Data("propagation round \(round): \(s(p.structured["added"])) new matches, \(n) accepted\n".utf8))
            if n == 0 { break }
        }
        let out = await c.call("vt_apply_markup", ["vt_id": id, "overwrite": .bool(overwrite), "dry_run": .bool(dryRun), "limit": 200])
        c.close(saveProject: dryRun ? nil : saveProject)
        emit(out, format: options.format, listKey: "applied") { VTRender.summary($0) + "\n" + VTRender.applied($0) }
    }
}
