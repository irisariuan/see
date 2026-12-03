import SeeCore
import SeeAnalysis
import SeeSimilarity
import Foundation

/// Team function-metadata server client tools (docs/team-server.md). Every tool needs a
/// configured server (`see server login`, the app's Settings, or SEE_TEAM_SERVER); without one
/// they fail and send nothing.
enum TeamServerTools {
    static func round(_ d: Double) -> Double { (d * 1000).rounded() / 1000 }

    static func recordJSON(_ r: TeamFunctionRecord) -> JSONValue {
        var o: [String: JSONValue] = [
            "name": .string(r.name), "address": .string(r.address.hex), "binary_sha256": .string(r.binarySha256),
            "architecture": .string(r.architecture), "instructions": .int(Int64(r.instructions)),
        ]
        if let b = r.binaryName { o["binary"] = .string(b) }
        if let p = r.prototype { o["prototype"] = .string(p) }
        if let c = r.comment { o["comment"] = .string(c) }
        if let t = r.types { o["types"] = .string(t) }
        if let u = r.user { o["user"] = .string(u) }
        if let u = r.updated { o["updated"] = .string(u) }
        return .object(o)
    }

    static func candidateJSON(_ c: TeamSync.PullCandidate) -> JSONValue {
        var o: [String: JSONValue] = [
            "address": .string(c.address.hex), "local_name": .string(c.localName), "remote": recordJSON(c.match.record),
            "similarity": .double(round(c.match.similarity)), "confidence": .double(round(c.match.confidence)),
            "exact": .bool(c.match.exact), "same_function": .bool(c.match.sameFunction),
            "changes": .array(c.changes.names.map { .string($0) }), "conflicts": .array(c.conflicts.names.map { .string($0) }),
        ]
        if let p = c.localPrototype { o["local_prototype"] = .string(p) }
        if let cm = c.localComment { o["local_comment"] = .string(cm) }
        return .object(o)
    }

    static func eventJSON(_ e: TeamEvent) -> JSONValue {
        var o: [String: JSONValue] = ["seq": .int(e.seq), "kind": .string(e.kind.rawValue), "address": .string(e.address.hex),
                                      "user": .string(e.user), "time": .string(e.time)]
        if let n = e.name { o["name"] = .string(n) }
        o["value"] = e.value.map { .string($0) } ?? .null
        return .object(o)
    }

    static func conflictJSON(_ c: TeamProjectSync.Conflict) -> JSONValue {
        var o: [String: JSONValue] = ["kind": .string(c.kind.rawValue), "address": .string(c.address.hex), "remote_user": .string(c.remoteUser),
                                      "kept": .string("local")]
        if let n = c.name { o["name"] = .string(n) }
        o["local"] = c.local.map { .string($0) } ?? .null
        o["remote"] = c.remote.map { .string($0) } ?? .null
        return .object(o)
    }

    static func fields(_ args: ToolArguments) -> TeamSync.Field {
        var f: TeamSync.Field = []
        if args.bool("names", default: true) { f.insert(.name) }
        if args.bool("prototypes", default: true) { f.insert(.prototype) }
        if args.bool("comments", default: true) { f.insert(.comment) }
        if args.bool("types", default: true) { f.insert(.types) }
        return f
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "similarity_push", title: "Push function metadata to the team server",
            description: "Send functions' names, prototypes, comments and the user types those prototypes use, with their similarity features, to the configured team server, attributed to your token's user. Default: every function with a real name, prototype or comment; address pushes one function; only_user_edits pushes only what was renamed, commented or typed in this project. The server keeps the last pushed version (earlier ones go to its history) and reports records that replaced another user's different metadata. dry_run lists what would be sent without contacting the server. Fails when no team server is configured.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "only_user_edits": Schema.boolean("Only functions renamed, commented or typed in this project (not symbols from the file).", default: false),
                "min_instructions": Schema.integer("Skip smaller functions.", min: 1, max: 10_000, default: SimilarityFeatures.defaultMinInstructions),
                "dry_run": Schema.boolean("List what would be pushed; send nothing.", default: false),
                "limit": Schema.integer("Records listed in the result.", min: 0, max: 5000, default: 50),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true, openWorld: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await SignatureTools.analysed(s, args.workspace)
            var opts = TeamSync.PushOptions(onlyUserEdits: args.bool("only_user_edits", default: false),
                                            minInstructions: try args.int("min_instructions", default: SimilarityFeatures.defaultMinInstructions, min: 1, max: 10_000))
            if args.optionalString("address") != nil {
                let a = try args.address(in: s)
                guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
                opts.addresses = [f.address]
            }
            let dry = args.bool("dry_run", default: false)
            let client: TeamClient? = dry ? nil : try TeamClient.configured()
            let records = TeamSync.pushRecords(s.program, options: opts)
            let limit = try args.int("limit", default: 50, min: 0, max: 5000)
            var o: [String: JSONValue] = ["dry_run": .bool(dry), "records": .int(Int64(records.count)),
                                          "listed": .array(records.prefix(limit).map(recordJSON))]
            guard let client else {
                return ToolOutput(.object(o), summary: "would push \(records.count) functions")
            }
            let r = try await client.push(records)
            o["server"] = .string(client.configuration.url)
            o["created"] = .int(Int64(r.created)); o["updated"] = .int(Int64(r.updated)); o["unchanged"] = .int(Int64(r.unchanged))
            o["rejected"] = .array(r.rejected.map { .string($0) })
            o["replaced"] = .array(r.replaced.map { rep in
                ["address": .string(rep.previous.address.hex), "name": .string(rep.name), "previous": recordJSON(rep.previous)]
            })
            o.removeValue(forKey: "listed")
            return ToolOutput(.object(o), summary: "pushed \(records.count) functions: \(r.created) new, \(r.updated) updated, \(r.unchanged) unchanged"
                              + (r.replaced.isEmpty ? "" : ", \(r.replaced.count) replaced other users' metadata")
                              + (r.rejected.isEmpty ? "" : ", \(r.rejected.count) rejected"))
        },
        ToolSpec(
            name: "similarity_pull", title: "Pull function metadata from the team server",
            description: "Query the configured team server for the functions of a binary (or one address): the same function of the same file first, then exact and similar code from other files. Returns candidates whose name, prototype, comment or types differ from the local function, with the remote user and time, and which fields conflict with local user values. With apply, applies the candidates at or above min_confidence (each change one undoable edit); conflicting fields are kept local unless overwrite is set. Fails when no team server is configured.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "min_confidence": ["type": "number", "description": "Minimum match confidence (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.6)],
                "min_similarity": ["type": "number", "description": "Server-side similarity cutoff (0…1).", "minimum": 0, "maximum": 1, "default": .double(0.5)],
                "min_instructions": Schema.integer("Skip smaller functions.", min: 1, max: 10_000, default: SimilarityFeatures.defaultMinInstructions),
                "cross_architecture": Schema.boolean("Also match other instruction sets (unreliable).", default: false),
                "apply": Schema.boolean("Apply the candidates.", default: false),
                "overwrite": Schema.boolean("With apply: also replace local names, prototypes and comments that differ.", default: false),
                "names": Schema.boolean("Apply names.", default: true),
                "prototypes": Schema.boolean("Apply prototypes.", default: true),
                "comments": Schema.boolean("Apply comments.", default: true),
                "types": Schema.boolean("Apply the user types prototypes need.", default: true),
                "limit": Schema.integer("Candidates listed in the result.", min: 1, max: 5000, default: 200),
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true, openWorld: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            try await SignatureTools.analysed(s, args.workspace)
            let client = try TeamClient.configured()
            let minConf = SignatureTools.number(args.raw["min_confidence"]) ?? 0.6
            let minSim = SignatureTools.number(args.raw["min_similarity"]) ?? 0.5
            guard (0...1).contains(minConf), (0...1).contains(minSim) else { throw .invalidArgument(field: "min_confidence", message: "must be between 0 and 1") }
            var addresses: [Address]?
            if args.optionalString("address") != nil {
                let a = try args.address(in: s)
                guard let f = s.program.function(at: a) ?? s.program.function(containing: a) else { throw .notFound("no function at \(a.hex)") }
                addresses = [f.address]
            }
            let qs = TeamSync.queries(s.program, addresses: addresses,
                                      minInstructions: try args.int("min_instructions", default: SimilarityFeatures.defaultMinInstructions, min: 1, max: 10_000))
            let response = try await client.query(TeamQueryRequest(functions: qs, topK: 5, minSimilarity: minSim,
                                                                   crossArchitecture: args.bool("cross_architecture", default: false)))
            let cands = TeamSync.candidates(s.program, response: response, minConfidence: minConf)
            let limit = try args.int("limit", default: 200, min: 1, max: 5000)
            var o: [String: JSONValue] = ["server": .string(client.configuration.url), "queried": .int(Int64(qs.count)),
                                          "candidates": .int(Int64(cands.count)), "conflicts": .int(Int64(cands.filter(\.isConflict).count)),
                                          "listed": .array(cands.prefix(limit).map(candidateJSON))]
            guard args.bool("apply", default: false) else {
                return ToolOutput(.object(o), summary: "\(cands.count) of \(qs.count) functions have different metadata on the server (\(cands.filter(\.isConflict).count) conflict with local edits)")
            }
            let outcomes = TeamSync.apply(cands, fields: fields(args), overwrite: args.bool("overwrite", default: false), to: s.program)
            let changed = outcomes.filter { !$0.applied.isEmpty }
            o["applied"] = .int(Int64(changed.count))
            o["outcomes"] = .array(outcomes.prefix(limit).map { oc in
                ["address": .string(oc.address.hex), "applied": .array(oc.applied.map { .string($0) }), "notes": .array(oc.notes.map { .string($0) })]
            })
            return ToolOutput(.object(o), summary: "applied server metadata to \(changed.count) of \(cands.count) candidate functions")
        },
        ToolSpec(
            name: "team_server_status", title: "Team server status",
            description: "Show whether a team server is configured (URL, project sharing; never the token) and, if so, the server's status: your user name, record and user counts, protocol version.",
            inputSchema: Schema.object([:]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true, openWorld: true),
            returnsTargetContent: false
        ) { _ throws(SeeError) in
            guard let cfg = TeamServerConfiguration.load() else {
                return ToolOutput(["configured": .bool(false), "config_file": .string(TeamServerConfiguration.fileURL.path)],
                                  summary: "no team server configured (network use is off)")
            }
            let st = try await TeamClient(cfg).status()
            return ToolOutput(["configured": .bool(true), "url": .string(cfg.url), "project_sharing": .bool(cfg.projectSharing),
                               "user": .string(st.user), "functions": .int(Int64(st.functions)), "binaries": .int(Int64(st.binaries)),
                               "users": .int(Int64(st.users)), "protocol_version": .int(Int64(st.protocolVersion))],
                              summary: "\(cfg.url): signed in as \(st.user); \(st.functions) functions from \(st.binaries) binaries")
        },
        ToolSpec(
            name: "team_project_sync", title: "Share project edits through the team server",
            description: "Project sharing for an open binary: renames, comments (function and listing), prototypes, user types, local variable names and types, stack frame members, data definitions, bookmarks and function tags made by anyone on the same file (same SHA-256) reach everyone. Every local edit is journaled as it happens and published as its own event, in order. action start begins sharing (earlier local edits are not published) and syncs once; sync publishes the journaled edits and applies remote ones (wait long-polls up to that many seconds for remote edits); link maps a rebuilt binary's functions (other_sha256, whose records must be on the server) to this one and from then on applies its edits through that map; stop ends sharing; status reports the last sequence number, links and conflicts. When both sides changed the same thing between syncs, the local change is published last and wins everywhere (last writer wins); the overwritten remote value is reported as a conflict.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "action": ["type": "string", "enum": ["start", "sync", "link", "stop", "status"], "description": "What to do.", "default": "sync"],
                "wait": Schema.integer("sync: seconds to wait for remote edits when there is nothing to publish.", min: 0, max: 60, default: 0),
                "other_sha256": ["type": "string", "description": "link: SHA-256 of the rebuilt binary (omit to link every rebuild the server records)."],
            ], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: false, openWorld: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let action = args.optionalString("action") ?? "sync"
            func report(_ sync: TeamProjectSync, _ r: TeamProjectSync.TickReport?, _ verb: String) -> ToolOutput {
                var o: [String: JSONValue] = ["sharing": .bool(true), "binary_sha256": .string(sync.identity.sha256),
                                              "last_sequence": .int(sync.lastSequence)]
                if let r {
                    o["published"] = .int(Int64(r.published))
                    o["applied"] = .array(r.applied.map(eventJSON))
                    o["conflicts"] = .array(r.conflicts.map(conflictJSON))
                } else {
                    o["conflicts"] = .array(sync.conflicts.map(conflictJSON))
                }
                o["links"] = .object(sync.links.mapValues { .int(Int64($0.functions.count)) })
                let summary = r.map { "\(verb): published \($0.published), applied \($0.applied.count) remote edits, \($0.conflicts.count) conflicts" }
                    ?? "sharing at sequence \(sync.lastSequence); \(sync.conflicts.count) conflicts so far"
                return ToolOutput(.object(o), summary: summary)
            }
            switch action {
            case "start":
                let sync: TeamProjectSync
                if let existing = TeamProjectSync.active(s.id) { sync = existing } else {
                    sync = TeamProjectSync(program: s.program, client: try TeamClient.configured())
                }
                TeamProjectSync.register(sync, for: s.id)
                return report(sync, try await sync.tick(), "started sharing")
            case "sync":
                guard let sync = TeamProjectSync.active(s.id) else { throw .invalidArgument(field: "action", message: "sharing is not started for \(s.id); use action start") }
                return report(sync, try await sync.tick(wait: Double(try args.int("wait", default: 0, min: 0, max: 60))), "synced")
            case "link":
                guard let sync = TeamProjectSync.active(s.id) else { throw .invalidArgument(field: "action", message: "sharing is not started for \(s.id); use action start") }
                let mapped: [String: Int]
                if let other = args.optionalString("other_sha256") { mapped = [other.lowercased(): try await sync.link(to: other)] } else { mapped = try await sync.linkRecorded() }
                let text = mapped.isEmpty ? "no rebuilds recorded on the server" : mapped.map { "\($0.key.prefix(12))…: \($0.value) functions mapped" }.sorted().joined(separator: "; ")
                return ToolOutput(["links": .object(mapped.mapValues { .int(Int64($0)) })], summary: "linked " + text)
            case "stop":
                let was = TeamProjectSync.unregister(s.id)
                return ToolOutput(["sharing": .bool(false), "was_sharing": .bool(was)], summary: was ? "stopped sharing" : "was not sharing")
            case "status":
                guard let sync = TeamProjectSync.active(s.id) else { return ToolOutput(["sharing": .bool(false)], summary: "not sharing") }
                return report(sync, nil, "status")
            default:
                throw .invalidArgument(field: "action", message: "unknown action \(action)")
            }
        },
    ]
}
