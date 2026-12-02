public import SeeCore
import SeeAnalysis
import SeeLoaders
public import SeeVT
public import Foundation
import Synchronization

/// One open Version Tracking session of a workspace ("vt1", …).
public final class VTHandle: Sendable {
    public let id: String
    public let session: VTSession
    public let sourceID: String
    public let destinationID: String
    /// The `.seevt` file the session is saved to after every change (nil: in memory only).
    public let file: URL?

    init(id: String, session: VTSession, sourceID: String, destinationID: String, file: URL?) {
        self.id = id
        self.session = session
        self.sourceID = sourceID
        self.destinationID = destinationID
        self.file = file
    }

    /// Save to `file` (no-op for an in-memory session).
    public func autosave() throws(SeeError) { if let file { try session.save(to: file) } }
}

extension Workspace {
    private static let vtSessions = Mutex<[ObjectIdentifier: (counter: Int, handles: [String: VTHandle])]>([:])

    public func versionTrackingSessions() -> [VTHandle] {
        Self.vtSessions.withLock { $0[ObjectIdentifier(self)]?.handles.values.sorted { $0.id < $1.id } ?? [] }
    }

    public func versionTrackingSession(_ id: String) -> VTHandle? {
        Self.vtSessions.withLock { $0[ObjectIdentifier(self)]?.handles[id] }
    }

    func registerVT(_ make: (String) -> VTHandle) -> VTHandle {
        Self.vtSessions.withLock { all in
            var entry = all[ObjectIdentifier(self)] ?? (0, [:])
            entry.counter += 1
            let h = make("vt\(entry.counter)")
            entry.handles[h.id] = h
            all[ObjectIdentifier(self)] = entry
            return h
        }
    }

    /// The reference a `.seevt` file records for one side.
    public static func vtReference(_ s: Session) -> VTProgramReference {
        VTProgramReference(path: s.program.url.path, projectFile: s.projectFile?.path, architecture: s.image.architecture.rawValue)
    }

    /// Open a side of a session: its `.seeproj` when recorded, else the binary (and its
    /// automatic project).
    public func openVTSide(_ ref: VTProgramReference) throws(SeeError) -> Session {
        if let p = ref.projectFile, FileManager.default.fileExists(atPath: p) { return try openProject(at: p) }
        var options = LoadOptions()
        if let a = ref.architecture { options.architecture = CPUArchitecture(rawValue: a) }
        return try open(path: ref.path, options: options)
    }

    /// Open a source or destination given as a path: `.seeproj` opens the project, anything
    /// else the binary.
    public func openVTPath(_ path: String, architecture: String? = nil) throws(SeeError) -> Session {
        if path.lowercased().hasSuffix(".seeproj") { return try openProject(at: path) }
        var options = LoadOptions()
        if let a = architecture { options.architecture = CPUArchitecture(rawValue: a) }
        return try open(path: path, options: options)
    }

    /// Create (or resume, with `file` pointing at an existing `.seevt`) a session between two
    /// open binaries.
    public func createVersionTracking(source: Session, destination: Session, file: URL?, name: String? = nil,
                                      state: VTSessionState? = nil) throws(SeeError) -> VTHandle {
        let vt: VTSession
        if let state { vt = VTSession(source: source.program, destination: destination.program, state: state) }
        else { vt = VTSession(source: source.program, destination: destination.program, name: name) }
        vt.setReferences(source: Self.vtReference(source), destination: Self.vtReference(destination))
        let h = registerVT { VTHandle(id: $0, session: vt, sourceID: source.id, destinationID: destination.id, file: file) }
        try h.autosave()
        return h
    }

    /// Resume a `.seevt` file: open both sides (projects or binaries) and the session.
    public func openVersionTracking(file: URL) throws(SeeError) -> VTHandle {
        let std = file.standardizedFileURL
        if let h = versionTrackingSessions().first(where: { $0.file?.standardizedFileURL == std }) { return h }
        let st = try VTSession.loadState(from: std)
        let s = try openVTSide(st.source), d = try openVTSide(st.destination)
        return try createVersionTracking(source: s, destination: d, file: std, state: st)
    }
}

/// Version Tracking (Ghidra-style): correlate an annotated source binary with a destination
/// build, accept matches, and carry markup (names, signatures, locals, comments, bookmarks,
/// labels, types) over to the destination.
enum VersionTrackingTools {
    static func handle(_ args: ToolArguments) throws(SeeError) -> VTHandle {
        let id = try args.string("vt_id")
        guard let h = args.workspace.versionTrackingSession(id) else {
            let open = args.workspace.versionTrackingSessions().map(\.id)
            throw .invalidArgument(field: "vt_id", message: "unknown vt_id '\(id)'" + (open.isEmpty ? "; call vt_create first" : " (open: \(open.joined(separator: ", ")))"))
        }
        return h
    }

    static func ready(_ h: VTHandle, _ args: ToolArguments) async throws(SeeError) {
        for id in [h.sourceID, h.destinationID] {
            guard let s = args.workspace.session(id) else { throw .notFound("binary \(id) of \(h.id) was closed") }
            try await DiffTools.ready(s, args)
        }
    }

    static func ints(_ args: ToolArguments, _ key: String) throws(SeeError) -> [Int]? {
        guard let a = args.raw[key]?.arrayValue else { return nil }
        var out: [Int] = []
        for v in a {
            guard let i = v.intValue else { throw .invalidArgument(field: key, message: "expected an array of match ids") }
            out.append(i)
        }
        return out
    }

    static func strings(_ args: ToolArguments, _ key: String) -> [String]? {
        args.raw[key]?.arrayValue?.compactMap(\.stringValue)
    }

    static func enums<E: RawRepresentable & CaseIterable>(_ args: ToolArguments, _ key: String, _: E.Type) throws(SeeError) -> [E]? where E.RawValue == String {
        guard let names = strings(args, key) else { return nil }
        var out: [E] = []
        for n in names {
            guard let e = E(rawValue: n) else { throw .invalidArgument(field: key, message: "'\(n)' is not one of \(E.allCases.map(\.rawValue).joined(separator: ", "))") }
            out.append(e)
        }
        return out
    }

    static func json(_ m: VTMatch, status: VTMatchStatus, conflicts: [Int]?) -> JSONValue {
        var o: [String: JSONValue] = [
            "id": .int(Int64(m.id)), "kind": .string(m.kind.rawValue),
            "source": .string(m.source.hex), "destination": .string(m.destination.hex),
            "source_name": .string(m.sourceName), "destination_name": .string(m.destinationName),
            "correlators": .array(m.correlators.map { .string($0.rawValue) }),
            "similarity": DiffTools.round3(m.similarity), "confidence": DiffTools.round3(m.confidence), "score": DiffTools.round3(m.score),
            "status": .string(status.rawValue), "source_length": .int(Int64(m.sourceLength)), "destination_length": .int(Int64(m.destinationLength)),
            "markup_applied": .int(Int64(m.applied.count)),
        ]
        if let conflicts { o["conflicts"] = .array(conflicts.map { .int(Int64($0)) }) }
        return .object(o)
    }

    static func json(_ it: VTMarkupItem) -> JSONValue {
        ["id": .string(it.id), "match_id": .int(Int64(it.matchID)), "kind": .string(it.kind.rawValue),
         "source_address": .string(it.sourceAddress.hex), "destination_address": it.destinationAddress.map { .string($0.hex) } ?? .null,
         "key": .string(it.key), "source_value": .string(it.sourceValue), "destination_value": it.destinationValue.map { .string($0) } ?? .null,
         "status": .string(it.status.rawValue)]
    }

    static func json(_ s: VTSummary) -> JSONValue { JSONValue.from(s) }

    static func header(_ h: VTHandle) -> [String: JSONValue] {
        let st = h.session.snapshot
        return ["vt_id": .string(h.id), "name": .string(st.name), "source": .string(h.sourceID), "destination": .string(h.destinationID),
                "file": h.file.map { .string($0.path) } ?? .null, "summary": json(h.session.summary()),
                "correlators_run": .array(st.correlatorsRun.map { .string($0.rawValue) })]
    }

    static func summaryLine(_ s: VTSummary) -> String {
        "\(s.matches) matches (\(s.functionMatches) functions, \(s.dataMatches) data): \(s.accepted) accepted, \(s.available) available, \(s.blocked) blocked, \(s.rejected) rejected; \(s.conflicted) in conflict; \(s.markupApplied) markup items applied"
    }

    static let statusNames = VTMatchStatus.allCases.map(\.rawValue)

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "vt_create", title: "Create version tracking session",
            description: """
            Start a Version Tracking session from an annotated source binary (e.g. opened from a .seeproj) to a destination binary \
            (usually a newer build), both from open_binary. Pass session_file alone to resume a saved .seevt session (both sides \
            are reopened from it); pass path to save the session there after every change. Then run vt_correlate.
            """,
            inputSchema: Schema.object([
                "source": Schema.string("binary_id of the annotated source (old build)."),
                "destination": Schema.string("binary_id of the destination (new build) that receives markup."),
                "path": Schema.string("Save the session to this .seevt file (and after every change)."),
                "session_file": Schema.string("Resume this .seevt file instead (source/destination are reopened from it)."),
                "name": Schema.string("Session name (default: \"<source> → <destination>\")."),
            ]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let h: VTHandle
            if let file = args.optionalString("session_file") {
                h = try args.workspace.openVersionTracking(file: URL(fileURLWithPath: (file as NSString).expandingTildeInPath))
            } else {
                let s = try DiffTools.session(args, "source"), d = try DiffTools.session(args, "destination")
                guard s !== d else { throw .invalidArgument(field: "destination", message: "source and destination must be different binaries") }
                let file = args.optionalString("path").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
                h = try args.workspace.createVersionTracking(source: s, destination: d, file: file, name: args.optionalString("name"))
            }
            return ToolOutput(.object(header(h)), summary: "\(h.id): \(h.session.name) — \(summaryLine(h.session.summary()))")
        },
        ToolSpec(
            name: "vt_correlate", title: "Run version tracking correlators",
            description: """
            Run correlators on a session and merge their proposals into its match table: exact_bytes (byte-identical functions), \
            exact_instructions (identical after masking relocations), symbol_name (same non-automatic name, functions and data), \
            data_match (same string literal), see_diff (the BinDiff-style matcher), reference_propagation (callees and referrers of \
            ACCEPTED matches — run again after vt_accept to grow the table). Matches proposed by several correlators gain confidence.
            """,
            inputSchema: Schema.object([
                "vt_id": Schema.string("Session handle from vt_create."),
                "correlators": Schema.array("Correlators to run (default: all).", items: Schema.enumeration("Correlator", VTCorrelator.allCases.map(\.rawValue))),
                "wait_seconds": Schema.integer("Wait this long for either binary's analysis to finish.", min: 0, max: 600, default: 120),
            ], required: ["vt_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let h = try handle(args)
            try await ready(h, args)
            let cs = try enums(args, "correlators", VTCorrelator.self) ?? VTCorrelator.defaults
            let session = h.session
            let (added, proposed) = await Task.detached { session.correlate(cs) }.value
            try h.autosave()
            var o = header(h)
            o["added"] = .int(Int64(added))
            o["proposed"] = .object(Dictionary(uniqueKeysWithValues: proposed.map { ($0.key.rawValue, JSONValue.int(Int64($0.value))) }))
            return ToolOutput(.object(o), summary: "\(added) new matches; \(summaryLine(h.session.summary()))")
        },
        ToolSpec(
            name: "vt_matches", title: "List version tracking matches",
            description: """
            List a session's matches (id, kind, source/destination addresses and names, correlators, similarity, confidence, score, \
            status available/accepted/rejected/blocked, conflicts = other matches sharing the source or destination). Pass match_id \
            to get one match with its markup items (function name, signature, local names/types, comments, bookmarks, labels, data \
            and struct types) and each item's status: new, conflict (destination has a different value), same, applied, unmapped.
            """,
            inputSchema: Schema.object([
                "vt_id": Schema.string("Session handle."),
                "match_id": Schema.integer("Return this match and its markup items."),
                "status": Schema.enumeration("Only matches with this status.", statusNames),
                "kind": Schema.enumeration("Only function or data matches.", VTMatchKind.allCases.map(\.rawValue)),
                "correlator": Schema.enumeration("Only matches proposed by this correlator.", VTCorrelator.allCases.map(\.rawValue)),
                "conflicts_only": Schema.boolean("Only matches in conflict with another match.", default: false),
                "min_score": DiffTools.number("Only matches with score ≥ this.", min: 0, max: 1, default: 0),
                "query": Schema.string("Only matches whose source or destination name contains this (case-insensitive)."),
                "sort": Schema.enumeration("Order: score (descending), source address, or confidence (ascending, weakest first).", ["score", "address", "confidence"]),
                "limit": Schema.limit, "cursor": Schema.cursor,
            ], required: ["vt_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let h = try handle(args)
            let vt = h.session
            let st = vt.statuses(), cf = vt.conflicts()
            if let id = try? args.int("match_id", default: -1), id >= 0 {
                guard let m = vt.match(id) else { throw .notFound("\(h.id) has no match \(id)") }
                let items = await Task.detached { vt.markup(for: id) }.value
                var o = header(h)
                o["match"] = json(m, status: st[id] ?? m.stored, conflicts: cf[id] ?? [])
                o["markup"] = .array(items.map(json))
                let open = items.filter(\.canApply).count
                return ToolOutput(.object(o), summary: "match \(id) \(m.sourceName) → \(m.destinationName) [\((st[id] ?? m.stored).rawValue)]: \(items.count) markup items, \(open) applicable")
            }
            var ms = vt.matches
            if let s = args.optionalString("status") {
                guard let want = VTMatchStatus(rawValue: s) else { throw .invalidArgument(field: "status", message: "one of \(statusNames.joined(separator: ", "))") }
                ms = ms.filter { (st[$0.id] ?? $0.stored) == want }
            }
            if let k = args.optionalString("kind") { ms = ms.filter { $0.kind.rawValue == k } }
            if let c = args.optionalString("correlator") { ms = ms.filter { $0.correlators.contains { $0.rawValue == c } } }
            if args.bool("conflicts_only", default: false) { ms = ms.filter { cf[$0.id] != nil } }
            let minScore = try DiffTools.double(args, "min_score", default: 0)
            ms = ms.filter { $0.score >= minScore }
            if let q = args.optionalString("query")?.lowercased() {
                ms = ms.filter { $0.sourceName.lowercased().contains(q) || $0.destinationName.lowercased().contains(q) }
            }
            switch args.optionalString("sort") ?? "score" {
            case "address": ms.sort { ($0.source, $0.id) < ($1.source, $1.id) }
            case "confidence": ms.sort { ($0.confidence, $0.id) < ($1.confidence, $1.id) }
            default: ms.sort { ($0.score, -$0.id) > ($1.score, -$1.id) }
            }
            let (off, limit) = try args.page()
            let slice = off < ms.count ? Array(ms[off..<min(ms.count, off + limit)]) : []
            let next = off + slice.count < ms.count ? String(off + slice.count) : nil
            var o = header(h)
            o["matches"] = .array(slice.map { json($0, status: st[$0.id] ?? $0.stored, conflicts: cf[$0.id]) })
            o["total"] = .int(Int64(ms.count))
            o["offset"] = .int(Int64(off))
            o["returned"] = .int(Int64(slice.count))
            o["next_cursor"] = next.map { .string($0) } ?? .null
            return ToolOutput(.object(o), summary: "\(ms.count) matches; \(summaryLine(vt.summary()))", nextCursor: next)
        },
        ToolSpec(
            name: "vt_accept", title: "Accept or reject version tracking matches",
            description: """
            Accept, reject or clear (back to available) matches by id. A match that shares its source or destination with an \
            accepted match is blocked and cannot be accepted until that one is cleared. With auto=true (and no match_ids) accepts \
            available matches greedily by confidence: those with confidence ≥ min_confidence and similarity ≥ min_similarity, \
            skipping blocked ones (and any with a conflict when unique_only). Accepted matches seed reference_propagation.
            """,
            inputSchema: Schema.object([
                "vt_id": Schema.string("Session handle."),
                "match_ids": Schema.array("Match ids.", items: ["type": "integer"]),
                "action": Schema.enumeration("What to do with match_ids.", VTSession.Decision.allCases.map(\.rawValue)),
                "auto": Schema.boolean("Accept the best available matches automatically.", default: false),
                "min_confidence": DiffTools.number("auto: minimum confidence.", min: 0, max: 1, default: 0.9),
                "min_similarity": DiffTools.number("auto: minimum similarity.", min: 0, max: 1, default: 0),
                "unique_only": Schema.boolean("auto: skip matches in conflict with any other match.", default: false),
                "kind": Schema.enumeration("auto: only function or data matches.", VTMatchKind.allCases.map(\.rawValue)),
            ], required: ["vt_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let h = try handle(args)
            var o = header(h)
            if args.bool("auto", default: false) {
                var kinds = Set(VTMatchKind.allCases)
                if let k = args.optionalString("kind"), let kk = VTMatchKind(rawValue: k) { kinds = [kk] }
                let ids = h.session.autoAccept(minConfidence: try DiffTools.double(args, "min_confidence", default: 0.9),
                                               minSimilarity: try DiffTools.double(args, "min_similarity", default: 0),
                                               uniqueOnly: args.bool("unique_only", default: false), kinds: kinds)
                try h.autosave()
                o = header(h)
                o["accepted"] = .array(ids.map { .int(Int64($0)) })
                return ToolOutput(.object(o), summary: "accepted \(ids.count) matches; \(summaryLine(h.session.summary()))")
            }
            guard let ids = try ints(args, "match_ids"), !ids.isEmpty else { throw .invalidArgument(field: "match_ids", message: "pass match ids, or auto=true") }
            let actionName = args.optionalString("action") ?? "accept"
            guard let action = VTSession.Decision(rawValue: actionName) else { throw .invalidArgument(field: "action", message: "accept, reject or clear") }
            let (changed, refused) = h.session.decide(ids, action)
            try h.autosave()
            o = header(h)
            o["changed"] = .array(changed.map { .int(Int64($0)) })
            o["refused"] = .object(Dictionary(uniqueKeysWithValues: refused.map { (String($0.key), JSONValue.string($0.value)) }))
            return ToolOutput(.object(o), summary: "\(actionName): \(changed.count) changed, \(refused.count) refused; \(summaryLine(h.session.summary()))")
        },
        ToolSpec(
            name: "vt_apply_markup", title: "Apply version tracking markup",
            description: """
            Carry markup of ACCEPTED matches from the source to the destination: function names, signatures, local variable names \
            and types, comments, inline comments, bookmarks, labels, data types and the struct/union/enum types they use. Everything \
            applied in one call is a single undo step on the destination (use undo with the destination's binary_id to revert). \
            Items whose destination already has a different value are skipped unless overwrite=true. dry_run previews the items.
            """,
            inputSchema: Schema.object([
                "vt_id": Schema.string("Session handle."),
                "match_ids": Schema.array("Matches to apply (default: every accepted match).", items: ["type": "integer"]),
                "kinds": Schema.array("Markup kinds to apply (default: all).", items: Schema.enumeration("Markup kind", VTMarkupKind.allCases.map(\.rawValue))),
                "item_ids": Schema.array("Only these markup item ids (from vt_matches with match_id).", items: ["type": "string"]),
                "overwrite": Schema.boolean("Replace different destination values (items with status conflict).", default: false),
                "dry_run": Schema.boolean("Only report what would be applied.", default: false),
                "limit": Schema.integer("Maximum applied/skipped items listed in the result.", min: 0, max: 5000, default: 200),
            ], required: ["vt_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let h = try handle(args)
            let vt = h.session
            let ids = try ints(args, "match_ids") ?? vt.matches.filter { $0.stored == .accepted }.map(\.id)
            let kinds = Set(try enums(args, "kinds", VTMarkupKind.self) ?? VTMarkupKind.allCases)
            let itemIDs = strings(args, "item_ids").map(Set.init)
            let overwrite = args.bool("overwrite", default: false), dry = args.bool("dry_run", default: false)
            let r = await Task.detached { vt.applyMarkup(matchIDs: ids, kinds: kinds, itemIDs: itemIDs, overwrite: overwrite, dryRun: dry) }.value
            if !dry { try h.autosave() }
            let limit = try args.int("limit", default: 200, min: 0, max: 5000)
            var o = header(h)
            o["dry_run"] = .bool(dry)
            o["applied_count"] = .int(Int64(r.applied.count))
            o["skipped_count"] = .int(Int64(r.skipped.count))
            o["applied"] = .array(r.applied.prefix(limit).map(json))
            o["skipped"] = .array(r.skipped.filter { $0.status != .same && $0.status != .applied }.prefix(limit).map(json))
            var byKind: [String: Int] = [:]
            for it in r.applied { byKind[it.kind.rawValue, default: 0] += 1 }
            o["applied_by_kind"] = .object(byKind.mapValues { .int(Int64($0)) })
            let verb = dry ? "would apply" : "applied"
            return ToolOutput(.object(o), summary: "\(verb) \(r.applied.count) markup items to \(h.destinationID) (\(byKind.sorted { $0.key < $1.key }.map { "\($0.value) \($0.key)" }.joined(separator: ", "))); \(r.skipped.count) skipped" + (dry || r.applied.isEmpty ? "" : "; one undo step"))
        },
    ]
}
