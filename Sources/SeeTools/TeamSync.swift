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
    /// Share locals, stack frames, data definitions, bookmarks, tags and listing comments too
    /// (servers older than these kinds drop them; see `TeamEventKind.original`).
    public let extended: Bool

    /// One local edit, in the order it was made.
    public struct JournalEntry: Sendable, Hashable {
        public var key: Key
        public var value: String?
    }

    /// How addresses of a rebuilt binary map to this one.
    public struct LinkMap: Sendable, Hashable {
        /// Remote function entry → local function entry.
        public var functions: [Address: Address]
        /// Remote functions whose exact hash matched (offsets inside them translate too).
        public var exact: Set<Address>
        /// Remote function starts, sorted (to find the function containing an address).
        public var starts: [Address]
        public var lastSeq: Int64 = 0

        /// The local address for a remote one, or nil when it cannot be translated.
        public func translate(_ a: Address, kind: TeamEventKind) -> Address? {
            if kind == .types { return a }
            if let f = functions[a] { return f }
            var lo = 0, hi = starts.count
            while lo < hi { let mid = (lo + hi) / 2; if starts[mid] <= a { lo = mid + 1 } else { hi = mid } }
            guard lo > 0 else { return nil }
            let start = starts[lo - 1]
            guard exact.contains(start), let local = functions[start] else { return nil }
            return local + (a - start)
        }
    }

    private struct State {
        /// Last known state: local edits already journaled plus remote values applied.
        var base: [Key: String] = [:]
        /// Local edits not yet published, oldest first.
        var journal: [JournalEntry] = []
        var lastSeq: Int64 = 0
        var conflicts: [Conflict] = []
        var running = false
        var links: [String: LinkMap] = [:]
    }
    private let state = Mutex(State())
    /// > 0 while remote edits are being applied (the journal ignores those changes).
    private let applyingRemote = Mutex(0)
    private var observer: UUID?
    private let journalQueue = DispatchQueue(label: "see.team-sync.journal")

    public init(program: Program, client: TeamClient, extended: Bool = true) {
        self.program = program
        self.client = client
        self.extended = extended
        identity = TeamSync.identity(program)
        let snap = capture()
        state.withLock { $0.base = snap }
        // Per-edit journal: each annotation change is diffed against the last known state right
        // after it happens. The capture runs on a serial queue, outside the editor's locks.
        observer = program.observe { [weak self] change in
            guard let self, case .annotations = change, self.applyingRemote.withLock({ $0 == 0 }) else { return }
            self.journalQueue.async { self.recordLocalEdits() }
        }
    }

    deinit { if let observer { program.removeObserver(observer) } }

    /// Append every difference between the program and the last known state to the journal.
    @discardableResult
    func recordLocalEdits() -> Int {
        guard applyingRemote.withLock({ $0 == 0 }) else { return 0 }
        let current = capture()
        return state.withLock { s in
            var n = 0
            for (k, v) in current.sorted(by: { Self.order($0.key, $1.key) }) where s.base[k] != v { s.journal.append(.init(key: k, value: v)); n += 1 }
            for k in s.base.keys.sorted(by: Self.order) where current[k] == nil { s.journal.append(.init(key: k, value: nil)); n += 1 }
            s.base = current
            return n
        }
    }

    /// Types first (prototypes and locals use them), then by address.
    static func order(_ a: Key, _ b: Key) -> Bool {
        (a.kind == .types ? 0 : 1, a.address, a.kind.rawValue, a.name ?? "") < (b.kind == .types ? 0 : 1, b.address, b.kind.rawValue, b.name ?? "")
    }

    /// Unpublished local edits, oldest first.
    public var journal: [JournalEntry] { state.withLock { $0.journal } }
    public var links: [String: LinkMap] { state.withLock { $0.links } }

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
        guard extended else { return out }
        func text(_ t: TypeRef) -> String { CRender.declaration(t, name: "", resolver: archive).trimmingCharacters(in: .whitespaces) }
        for (f, names) in program.allLocalNames() { for (o, n) in names { out[Key(kind: .local, address: f, name: o)] = n } }
        for (f, types) in archive.allLocalTypes() { for (o, t) in types { out[Key(kind: .localType, address: f, name: o)] = text(t) } }
        for (f, members) in StackFrames.forProgram(program).snapshot.members {
            for (offset, ov) in members {
                let v = Self.StackValue(name: ov.name, type: ov.type.map(text), size: ov.type == nil ? ov.size : nil, comment: ov.comment,
                                        deleted: ov.deleted ? true : nil)
                out[Key(kind: .stackVar, address: f, name: String(offset))] = Self.json(v)
            }
        }
        for item in DataItems.forProgram(program).items() {
            var v = Self.DataValue(type: "byte", count: nil)
            switch item.type {
            case .string(let enc, let length):
                v.type = enc == .utf16 ? "utf16" : (enc == .pascal ? "pascal" : "string"); v.count = length
            case .value(let t):
                if case .array(let e, let n) = t.unqualified { v.type = InteropCollector.typeName(e, archive); v.count = n }
                else { v.type = InteropCollector.typeName(t, archive) }
            }
            out[Key(kind: .data, address: item.address)] = Self.json(v)
        }
        for b in program.bookmarks() { out[Key(kind: .bookmark, address: b.address)] = Self.json(BookmarkEntry(note: b.note, tags: b.tags)) }
        for (a, tags) in FunctionTags.forProgram(program).all() where !tags.isEmpty { out[Key(kind: .tag, address: a)] = tags.joined(separator: ",") }
        let listing = ListingAnnotations.forProgram(program)
        for k in [CommentKind.inline, .repeatable, .pre, .post, .plate] {
            for (a, t) in listing.comments(kind: k) { out[Key(kind: .listingComment, address: a, name: k.rawValue)] = t }
        }
        return out
    }

    /// Value of a `stack_var` event.
    struct StackValue: Codable, Hashable {
        var name: String?, type: String?, size: Int?, comment: String?, deleted: Bool?
    }

    /// Value of a `data` event.
    struct DataValue: Codable, Hashable {
        var type: String, count: Int?
    }

    static func json(_ v: some Encodable) -> String {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return (try? e.encode(v)).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
    }

    static func decode<T: Decodable>(_ t: T.Type, _ s: String?) -> T? { s.flatMap { try? JSONDecoder().decode(t, from: Data($0.utf8)) } }

    /// Kinds whose `name` is part of the key.
    static func keyedByName(_ k: TeamEventKind) -> Bool { [.types, .local, .localType, .stackVar, .listingComment].contains(k) }

    static func key(_ e: TeamEvent) -> Key { Key(kind: e.kind, address: e.address, name: keyedByName(e.kind) ? e.name : nil) }

    private func applyRemote(_ e: TeamEvent, address: Address? = nil) {
        applyingRemote.withLock { $0 += 1 }
        defer { applyingRemote.withLock { $0 -= 1 } }
        Self.applyValue(e.kind, address: address ?? e.address, name: e.name, value: e.value, to: program)
    }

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
        case .local:
            guard let n = name else { return }
            program.apply(.renameLocal(function: address, original: n, name: value))
        case .localType:
            guard let n = name else { return }
            try? archive.setLocalType(value.flatMap { try? archive.parseType($0) }, function: address, variable: n)
        case .stackVar:
            guard let offset = name.flatMap({ Int64($0) }) else { return }
            let frames = StackFrames.forProgram(program)
            guard let v = decode(StackValue.self, value) else { try? frames.deleteMember(function: address, offset: offset, reset: true); return }
            if v.deleted == true { try? frames.deleteMember(function: address, offset: offset); return }
            let type = v.type.flatMap { try? archive.parseType($0) }
            try? frames.setMember(function: address, offset: offset, name: v.name, type: type, clearType: type == nil,
                                  size: type == nil ? v.size : nil, comment: v.comment)
        case .data:
            let items = DataItems.forProgram(program)
            guard let v = decode(DataValue.self, value) else {
                if let item = items.item(containing: address), item.address == address { _ = items.undefine(address..<address + UInt64(max(1, item.size))) }
                return
            }
            guard program.function(containing: address) == nil, let t = try? items.parse(v.type, count: v.count.flatMap { $0 > 1 ? $0 : nil }, at: address) else { return }
            _ = try? items.define(t, at: address)
        case .bookmark:
            program.apply(.bookmark(address, decode(BookmarkEntry.self, value)))
        case .tag:
            let tags = (value ?? "").split(separator: ",").map(String.init)
            FunctionTags.forProgram(program).set(FunctionTags.normalize(tags), on: address)
        case .listingComment:
            guard let kind = name.flatMap(CommentKind.init(rawValue:)) else { return }
            ListingAnnotationEditor.setComment(program, at: address, kind: kind, text: value)
        }
    }

    /// One sync round. `wait` > 0 long-polls for remote events when there is nothing to publish.
    @discardableResult
    public func tick(wait: Double = 0) async throws(SeeError) -> TickReport {
        guard state.withLock({ s -> Bool in if s.running { return false }; s.running = true; return true }) else {
            return TickReport(published: 0, applied: [], conflicts: [], latest: lastSequence)
        }
        defer { state.withLock { $0.running = false } }
        // Edits the observer has not seen yet (or that bypass it) join the journal now.
        journalQueue.sync { _ = recordLocalEdits() }
        let (journal, since, links) = state.withLock { s in
            let j = s.journal
            s.journal.removeAll()
            return (j, s.lastSeq, s.links)
        }
        // The newest local value per key (for conflict checks).
        var local: [Key: String?] = [:]
        for e in journal { local[e.key] = e.value }
        let kinds: Set<TeamEventKind> = extended ? Set(TeamEventKind.allCases) : TeamEventKind.original

        let response: TeamEventsResponse
        do {
            response = try await client.events(binarySha256: identity.sha256, since: since, wait: journal.isEmpty && links.isEmpty ? wait : 0, kinds: kinds)
        } catch {
            state.withLock { $0.journal.insert(contentsOf: journal, at: 0) }
            throw error
        }
        // Remote events in server order with the local address, ignoring this client's echoes.
        var incoming: [(event: TeamEvent, address: Address)] = []
        for e in response.events where e.client != clientID { incoming.append((e, e.address)) }
        // Rebuilt binaries: their events, translated through the address map.
        var linkLatest: [String: Int64] = [:]
        for (sha, map) in links {
            guard let r = try? await client.events(binarySha256: sha, since: map.lastSeq, kinds: kinds) else { continue }
            linkLatest[sha] = r.latest
            for e in r.events where e.client != clientID {
                if let a = map.translate(e.address, kind: e.kind) { incoming.append((e, a)) }
            }
        }
        // Latest value per key.
        var remote: [Key: (event: TeamEvent, address: Address)] = [:]
        for x in incoming {
            let k = Key(kind: x.event.kind, address: x.address, name: Self.keyedByName(x.event.kind) ? x.event.name : nil)
            remote[k] = x
        }
        var applied: [TeamEvent] = [], conflicts: [Conflict] = []
        for (k, x) in remote.sorted(by: { Self.order($0.key, $1.key) }) {
            let e = x.event
            if let mine = local[k] {
                if mine == e.value { local[k] = nil; continue }
                conflicts.append(Conflict(seq: e.seq, kind: e.kind, address: x.address, name: e.name, local: mine, remote: e.value, remoteUser: e.user))
                continue
            }
            applyRemote(e, address: x.address)
            applied.append(e)
        }
        if !applied.isEmpty {
            // Applied values become the known state, so they are not journaled as local edits.
            let after = capture()
            state.withLock { s in
                for (k, _) in remote where local[k] == nil { s.base[k] = after[k] }
            }
        }
        state.withLock { s in
            s.lastSeq = max(s.lastSeq, response.latest)
            for (sha, l) in linkLatest { if let old = s.links[sha]?.lastSeq { s.links[sha]?.lastSeq = max(old, l) } }
        }
        // Every journaled edit is its own event, in the order it was made; an edit that is
        // undone again before publishing still travels, so others see the same history.
        let inputs = journal.filter { local[$0.key] != nil || remote[$0.key] == nil }
            .map { TeamEventInput(kind: $0.key.kind, address: $0.key.address, name: $0.key.name, value: $0.value) }
        let published: [TeamEvent]
        do {
            published = try await client.publish(binarySha256: identity.sha256, client: clientID, events: inputs)
        } catch {
            state.withLock { $0.journal.insert(contentsOf: journal, at: 0) }
            throw error
        }
        let latest = max(response.latest, published.map(\.seq).max() ?? 0)
        state.withLock { s in
            s.lastSeq = max(s.lastSeq, latest)
            s.conflicts += conflicts
        }
        return TickReport(published: published.count, applied: applied, conflicts: conflicts, latest: latest)
    }

    // MARK: Rebuilt binaries

    /// Share edits with `other`, a rebuild of this file: map its functions to this file's
    /// (exact hash first, then mutual best similarity of at least `minSimilarity`), record the
    /// link on the server, and from then on apply its events through the map. Returns the number
    /// of mapped functions.
    @discardableResult
    public func link(to other: String, minSimilarity: Double = 0.85) async throws(SeeError) -> Int {
        let other = other.lowercased()
        guard other != identity.sha256 else { throw .invalidArgument(field: "sha256", message: "that is this file") }
        let records = try await client.records(binarySha256: other).filter { $0.architecture == identity.architecture }
        guard !records.isEmpty else { throw .notFound("the server has no records of \(other) for \(identity.architecture); push that build first") }
        let fns = program.functions().filter { $0.kind == .normal }
        let local = SimilarityFeatures.extract(program, functions: fns, minInstructions: 1)
        let map = Self.linkMap(remote: records, local: local, minSimilarity: minSimilarity)
        try await client.link(binarySha256: identity.sha256, to: other)
        let latest = (try? await client.status().latestEvent) ?? 0
        var m = map
        m.lastSeq = latest  // Only edits made from now on travel; earlier ones are in the records.
        state.withLock { $0.links[other] = m }
        return map.functions.count
    }

    /// Link to every rebuild the server records for this file.
    @discardableResult
    public func linkRecorded(minSimilarity: Double = 0.85) async throws(SeeError) -> [String: Int] {
        var out: [String: Int] = [:]
        for sha in try await client.links(binarySha256: identity.sha256) where state.withLock({ $0.links[sha] == nil }) {
            out[sha] = (try? await link(to: sha, minSimilarity: minSimilarity)) ?? 0
        }
        return out
    }

    public func unlink(_ other: String) { state.withLock { _ = $0.links.removeValue(forKey: other.lowercased()) } }

    static func linkMap(remote: [TeamFunctionRecord], local: [FunctionFeatures], minSimilarity: Double) -> LinkMap {
        var functions: [Address: Address] = [:], exact = Set<Address>()
        var remoteByHash: [UInt64: [TeamFunctionRecord]] = [:], localByHash: [UInt64: [FunctionFeatures]] = [:]
        for r in remote { remoteByHash[r.exactHashValue, default: []].append(r) }
        for f in local { localByHash[f.exactHash, default: []].append(f) }
        for (h, rs) in remoteByHash {
            guard rs.count == 1, let ls = localByHash[h], ls.count == 1, rs[0].instructions == ls[0].instructions else { continue }
            functions[rs[0].address] = ls[0].address
            exact.insert(rs[0].address)
        }
        let usedLocal = Set(functions.values)
        let restR = remote.filter { functions[$0.address] == nil }
        let restL = local.filter { !usedLocal.contains($0.address) }
        // Mutual best match; skipped when the pair count would be too slow.
        if !restR.isEmpty, !restL.isEmpty, restR.count * restL.count <= 25_000_000 {
            let rv = restR.map(\.vector.sparse)
            var bestForR: [Int: (Int, Double)] = [:], bestForL: [Int: (Int, Double)] = [:]
            for (i, r) in restR.enumerated() {
                for (j, l) in restL.enumerated() {
                    let s = SimilaritySearch.similarity(rv[i], r.instructions, l.vector, l.instructions)
                    guard s >= minSimilarity else { continue }
                    if s > (bestForR[i]?.1 ?? 0) { bestForR[i] = (j, s) }
                    if s > (bestForL[j]?.1 ?? 0) { bestForL[j] = (i, s) }
                }
            }
            for (i, (j, _)) in bestForR where bestForL[j]?.0 == i { functions[restR[i].address] = restL[j].address }
        }
        return LinkMap(functions: functions, exact: exact, starts: remote.map(\.address).sorted())
    }

    // MARK: Registry (one sync per tool session)

    private static let registry = Mutex([String: TeamProjectSync]())

    public static func active(_ sessionID: String) -> TeamProjectSync? { registry.withLock { $0[sessionID] } }

    public static func register(_ sync: TeamProjectSync, for sessionID: String) { registry.withLock { $0[sessionID] = sync } }

    @discardableResult
    public static func unregister(_ sessionID: String) -> Bool { registry.withLock { $0.removeValue(forKey: sessionID) != nil } }
}
