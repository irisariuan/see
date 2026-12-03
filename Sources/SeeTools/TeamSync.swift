public import SeeCore
public import SeeAnalysis
public import SeeSimilarity
import SeeTypes
import SeeLoaders
public import Foundation
import Synchronization

/// Client side of the team server (docs/team-server.md): turns a program's functions into
/// pushable records, turns query results into reviewable pull candidates, applies the accepted
/// ones, and syncs project edits. Shared by the tools, the CLI and the app.
public enum TeamSync {
    public struct Identity: Sendable, Hashable {
        public var sha256: String
        public var architecture: String
        public var name: String
    }

    public static func identity(_ program: Program) -> Identity {
        Identity(sha256: program.image.file.sha256(), architecture: program.image.architecture.rawValue, name: program.url.lastPathComponent)
    }

    /// C definitions (dependencies first) of the user types `prototype` refers to; nil when none.
    static func userTypes(_ prototype: FunctionPrototype, archive: TypeArchive) -> String? {
        let user = Set(archive.userTypes().map(\.name))
        let names = archive.closure(of: prototype.referencedNames).intersection(user)
        guard !names.isEmpty else { return nil }
        return CExport.orderTypes(names, archive: archive).map { CRender.definition($0, resolver: archive) }.joined(separator: "\n\n")
    }

    // MARK: Push

    public struct PushOptions: Sendable, Hashable {
        /// Only these functions (default: every function with a real name, prototype or comment).
        public var addresses: [Address]?
        /// Only functions the user renamed, commented or typed in this project (not symbols).
        public var onlyUserEdits = false
        public var minInstructions = SimilarityFeatures.defaultMinInstructions
        public init(addresses: [Address]? = nil, onlyUserEdits: Bool = false, minInstructions: Int = SimilarityFeatures.defaultMinInstructions) {
            self.addresses = addresses
            self.onlyUserEdits = onlyUserEdits
            self.minInstructions = minInstructions
        }
    }

    /// Records for the functions of `program` that carry shareable metadata.
    public static func pushRecords(_ program: Program, options: PushOptions = .init()) -> [TeamFunctionRecord] {
        let id = identity(program)
        let archive = TypeArchive.forProgram(program)
        let signatures = archive.signatures()
        let comments = program.comments()
        let userNames = program.userNames()
        let wanted = options.addresses.map(Set.init)
        let fns = program.functions().filter { f in
            guard f.kind != .importStub else { return false }
            if let wanted { return wanted.contains(f.address) }
            guard f.instructionCount >= options.minInstructions else { return false }
            if options.onlyUserEdits { return userNames[f.address] != nil || comments[f.address] != nil || signatures[f.address] != nil }
            return SimilarityFeatures.realName(program, f.address) != nil || comments[f.address] != nil || signatures[f.address] != nil
        }
        let feats = SimilarityFeatures.extract(program, functions: fns, minInstructions: wanted == nil ? options.minInstructions : 1)
        return feats.map { f in
            let proto = signatures[f.address]
            return TeamFunctionRecord(binarySha256: id.sha256, binaryName: id.name, architecture: id.architecture, features: f,
                                      name: program.name(at: f.address) ?? f.name,
                                      prototype: proto.map { CRender.prototype($0, name: program.name(at: f.address) ?? f.address.hex, resolver: archive) },
                                      comment: comments[f.address], types: proto.flatMap { userTypes($0, archive: archive) })
        }
    }

    // MARK: Pull

    /// Which fields of a pulled record differ from the local function.
    public struct Field: OptionSet, Sendable, Hashable, Codable {
        public let rawValue: Int
        public init(rawValue: Int) { self.rawValue = rawValue }
        public static let name = Field(rawValue: 1)
        public static let prototype = Field(rawValue: 2)
        public static let comment = Field(rawValue: 4)
        public static let types = Field(rawValue: 8)
        public static let all: Field = [.name, .prototype, .comment, .types]

        public var names: [String] {
            [(Field.name, "name"), (.prototype, "prototype"), (.comment, "comment"), (.types, "types")].filter { contains($0.0) }.map(\.1)
        }
    }

    /// One remote record proposed for a local function, with what it would change.
    public struct PullCandidate: Sendable, Hashable, Identifiable {
        public var id: Address { address }
        public var address: Address
        public var localName: String
        public var localPrototype: String?
        public var localComment: String?
        public var match: TeamMatch
        /// Fields the remote record would set to a different value.
        public var changes: Field
        /// Fields where the local function already has a different user value (overwriting loses it).
        public var conflicts: Field
        public var isConflict: Bool { !conflicts.isEmpty }
    }

    /// Feature queries for the functions at `addresses` (default: every function).
    public static func queries(_ program: Program, addresses: [Address]? = nil,
                               minInstructions: Int = SimilarityFeatures.defaultMinInstructions) -> [TeamQueryFunction] {
        let id = identity(program)
        let wanted = addresses.map(Set.init)
        let fns = program.functions().filter { $0.kind == .normal && (wanted?.contains($0.address) ?? ($0.instructionCount >= minInstructions)) }
        return SimilarityFeatures.extract(program, functions: fns, minInstructions: wanted == nil ? minInstructions : 1).map {
            TeamQueryFunction(key: $0.address.hex, binarySha256: id.sha256, architecture: id.architecture, features: $0)
        }
    }

    /// Candidates from a query response: the best match per function at or above `minConfidence`
    /// whose metadata differs from the local function's.
    public static func candidates(_ program: Program, response: TeamQueryResponse, minConfidence: Double = 0.6) -> [PullCandidate] {
        let archive = TypeArchive.forProgram(program)
        let signatures = archive.signatures()
        let comments = program.comments()
        var out: [PullCandidate] = []
        for r in response.results {
            guard let a = AddressParser.parse(r.key), let m = r.matches.first(where: { $0.confidence >= minConfidence }) else { continue }
            let name = program.name(at: a) ?? a.hex
            let proto = signatures[a].map { CRender.prototype($0, name: name, resolver: archive) }
            let comment = comments[a]
            let hasRealName = SimilarityFeatures.realName(program, a) != nil
            var changes: Field = [], conflicts: Field = []
            if m.record.name != name {
                changes.insert(.name)
                if hasRealName { conflicts.insert(.name) }
            }
            if let p = m.record.prototype, normalise(p) != proto.map(normalise) {
                changes.insert(.prototype)
                if proto != nil { conflicts.insert(.prototype) }
            }
            if let c = m.record.comment, !c.isEmpty, c != comment {
                changes.insert(.comment)
                if comment?.isEmpty == false { conflicts.insert(.comment) }
            }
            if let t = m.record.types, !t.isEmpty, changes.contains(.prototype) { changes.insert(.types) }
            guard !changes.isEmpty else { continue }
            out.append(PullCandidate(address: a, localName: name, localPrototype: proto, localComment: comment, match: m,
                                     changes: changes, conflicts: conflicts))
        }
        return out.sorted { $0.address < $1.address }
    }

    /// Prototype text compared without the function name (names are compared separately).
    static func normalise(_ p: String) -> String {
        guard let paren = p.firstIndex(of: "(") else { return p }
        let head = p[..<paren].trimmingCharacters(in: .whitespaces)
        let ret = head.split(separator: " ").dropLast().joined(separator: " ")
        return ret + String(p[paren...]).replacingOccurrences(of: " ", with: "")
    }

    public struct ApplyOutcome: Sendable, Hashable, Codable {
        public var address: Address
        public var applied: [String]
        public var notes: [String]
    }

    /// Apply the chosen fields of candidates. A field in `conflicts` is applied only when
    /// `overwrite` is set (the review sheet sets it for what the user ticked). Each change is one
    /// undoable edit.
    public static func apply(_ candidates: [PullCandidate], fields: Field = .all, overwrite: Bool = false, to program: Program) -> [ApplyOutcome] {
        let archive = TypeArchive.forProgram(program)
        return candidates.map { c in
            var o = ApplyOutcome(address: c.address, applied: [], notes: [])
            let r = c.match.record
            let take = c.changes.intersection(fields).subtracting(overwrite ? [] : c.conflicts)
            for f in c.changes.intersection(fields).subtracting(take).names { o.notes.append("kept local \(f)") }
            if take.contains(.types), let t = r.types {
                do throws(SeeError) { try archive.define(cSource: t, applyPrototypes: false); o.applied.append("types") } catch {
                    o.notes.append("types not applied: \(error.description)")
                }
            }
            if take.contains(.name) {
                if let existing = program.resolve(r.name), existing != c.address, AddressParser.parse(r.name) == nil {
                    o.notes.append("\(r.name) already labels \(existing.hex)")
                } else {
                    program.apply(.rename(c.address, r.name))
                    o.applied.append("name")
                }
            }
            if take.contains(.prototype), let p = r.prototype {
                do throws(SeeError) {
                    var proto = try archive.parsePrototype(p)
                    proto.name = nil
                    try archive.setSignature(proto, at: c.address)
                    o.applied.append("prototype")
                } catch {
                    o.notes.append("prototype not applied: \(error.description)")
                }
            }
            if take.contains(.comment), let cm = r.comment {
                program.apply(.comment(c.address, cm))
                o.applied.append("comment")
            }
            return o
        }
    }
}

// MARK: - Project sharing

/// Syncs renames, comments, prototypes and user types of one open binary with everyone else
/// sharing the same file (same SHA-256) on the team server.
///
/// Each `tick` diffs the program against the state at the last tick, fetches remote events,
/// applies the remote changes that do not collide with local ones, and publishes the local
/// changes. When both sides changed the same thing since the last tick, the local change is
/// published after the remote one, so it wins on every client (last writer wins), and the
/// collision is reported as a `Conflict`. Edits made before sharing starts are not published.
public final class TeamProjectSync: @unchecked Sendable {
    public struct Key: Hashable, Sendable {
        public var kind: TeamEventKind
        public var address: Address
        public var name: String?
    }

    public struct Conflict: Sendable, Hashable, Identifiable {
        public var id: String { "\(seq)" }
        public var seq: Int64
        public var kind: TeamEventKind
        public var address: Address
        public var name: String?
        public var local: String?
        public var remote: String?
        public var remoteUser: String
    }

    public struct TickReport: Sendable {
        public var published: Int
        public var applied: [TeamEvent]
        public var conflicts: [Conflict]
        public var latest: Int64
    }

    public let program: Program
    public let client: TeamClient
    public let identity: TeamSync.Identity
    public let clientID = UUID().uuidString
    private struct State {
        var snapshot: [Key: String] = [:]
        var lastSeq: Int64 = 0
        var conflicts: [Conflict] = []
        var running = false
    }
    private let state = Mutex(State())

    public init(program: Program, client: TeamClient) {
        self.program = program
        self.client = client
        identity = TeamSync.identity(program)
        let snap = capture()
        state.withLock { $0.snapshot = snap }
    }

    public var lastSequence: Int64 { state.withLock { $0.lastSeq } }
    /// Every conflict seen since sharing started, newest last.
    public var conflicts: [Conflict] { state.withLock { $0.conflicts } }
    public func clearConflicts() { state.withLock { $0.conflicts.removeAll() } }

    /// Current shareable state of the program.
    func capture() -> [Key: String] {
        var out: [Key: String] = [:]
        for (a, n) in program.userNames() { out[Key(kind: .rename, address: a)] = n }
        for (a, c) in program.comments() { out[Key(kind: .comment, address: a)] = c }
        let archive = TypeArchive.forProgram(program)
        for (a, p) in archive.signatures() {
            // A fixed name: renaming a function must not look like a prototype change.
            out[Key(kind: .prototype, address: a)] = CRender.prototype(p, name: "f", resolver: archive)
        }
        for d in archive.userTypes() { out[Key(kind: .types, address: 0, name: d.name)] = CRender.definition(d, resolver: archive) }
        return out
    }

    private func applyRemote(_ e: TeamEvent) { Self.applyValue(e.kind, address: e.address, name: e.name, value: e.value, to: program) }

    /// Set one shared value in `program` (one undoable edit).
    public static func applyValue(_ kind: TeamEventKind, address: Address, name: String?, value: String?, to program: Program) {
        let archive = TypeArchive.forProgram(program)
        switch kind {
        case .rename: program.apply(.rename(address, value))
        case .comment: program.apply(.comment(address, value))
        case .prototype:
            if let v = value, var p = try? archive.parsePrototype(v) {
                p.name = nil
                try? archive.setSignature(p, at: address)
            } else if value == nil {
                try? archive.setSignature(nil, at: address)
            }
        case .types:
            if let v = value { _ = try? archive.define(cSource: v, applyPrototypes: false) } else if let n = name { try? archive.deleteType(n) }
        }
    }

    /// One sync round. `wait` > 0 long-polls for remote events when there is nothing to publish.
    @discardableResult
    public func tick(wait: Double = 0) async throws(SeeError) -> TickReport {
        guard state.withLock({ s -> Bool in if s.running { return false }; s.running = true; return true }) else {
            return TickReport(published: 0, applied: [], conflicts: [], latest: lastSequence)
        }
        defer { state.withLock { $0.running = false } }
        let (snapshot, since) = state.withLock { ($0.snapshot, $0.lastSeq) }
        var current = capture()
        var local: [Key: String?] = [:]
        for (k, v) in current where snapshot[k] != v { local[k] = v }
        for k in snapshot.keys where current[k] == nil { local[k] = .some(nil) }

        let response = try await client.events(binarySha256: identity.sha256, since: since, wait: local.isEmpty ? wait : 0)
        // Latest remote value per key, ignoring this client's own echoes.
        var remote: [Key: TeamEvent] = [:]
        for e in response.events where e.client != clientID {
            remote[Key(kind: e.kind, address: e.address, name: e.kind == .types ? e.name : nil)] = e
        }
        var applied: [TeamEvent] = [], conflicts: [Conflict] = []
        // Types first so prototypes that use them parse.
        for (k, e) in remote.sorted(by: { ($0.value.kind == .types ? 0 : 1, $0.value.seq) < ($1.value.kind == .types ? 0 : 1, $1.value.seq) }) {
            if let mine = local[k] {
                if mine == e.value { local[k] = nil; continue }
                conflicts.append(Conflict(seq: e.seq, kind: e.kind, address: e.address, name: e.name, local: mine, remote: e.value, remoteUser: e.user))
                continue
            }
            applyRemote(e)
            applied.append(e)
        }
        if !applied.isEmpty {
            current = capture()
            let after = current
            // Record what was applied before publishing, so a failed publish does not echo it back.
            state.withLock { s in
                for e in applied {
                    let k = Key(kind: e.kind, address: e.address, name: e.kind == .types ? e.name : nil)
                    s.snapshot[k] = after[k]
                }
                s.lastSeq = max(s.lastSeq, response.latest)
            }
        }
        let inputs = local.sorted { ($0.key.kind == .types ? 0 : 1, $0.key.address) < ($1.key.kind == .types ? 0 : 1, $1.key.address) }
            .map { TeamEventInput(kind: $0.key.kind, address: $0.key.address, name: $0.key.name, value: $0.value) }
        let published = try await client.publish(binarySha256: identity.sha256, client: clientID, events: inputs)
        let latest = max(response.latest, published.map(\.seq).max() ?? 0)
        state.withLock { s in
            // Remote applications and our own publications are now the shared state.
            s.snapshot = current
            s.lastSeq = max(s.lastSeq, latest)
            s.conflicts += conflicts
        }
        return TickReport(published: published.count, applied: applied, conflicts: conflicts, latest: latest)
    }

    // MARK: Registry (one sync per tool session)

    private static let registry = Mutex([String: TeamProjectSync]())

    public static func active(_ sessionID: String) -> TeamProjectSync? { registry.withLock { $0[sessionID] } }

    public static func register(_ sync: TeamProjectSync, for sessionID: String) { registry.withLock { $0[sessionID] = sync } }

    @discardableResult
    public static func unregister(_ sessionID: String) -> Bool { registry.withLock { $0.removeValue(forKey: sessionID) != nil } }
}
