import SeeCore
import SeeAnalysis
import SeeDebugger
import Foundation

/// Saving and loading debug archives (trace buffer, coverage, call graph, step records, log):
/// into the linked binary's project database, or into a file.
enum DebuggerArchiveTools {
    static let indexKey = "debug_archives"
    static let keyPrefix = "debug_archive/"

    /// Project store of the binary a session is linked to.
    static func store(for d: DebugSession, in ws: Workspace) async -> ProjectStore? {
        guard let id = await d.binding?.binaryID else { return nil }
        return ws.session(id)?.store
    }

    static func names(in store: ProjectStore) -> [String] {
        guard let t = store.meta(indexKey), let a = try? JSONDecoder().decode([String].self, from: Data(t.utf8)) else { return [] }
        return a
    }

    /// Store an archive in the project under `name`; returns the name.
    static func save(_ a: DebugArchive, name: String? = nil, in store: ProjectStore) throws(SeeError) -> String {
        let n = name ?? a.suggestedFileName
        store.setMeta(keyPrefix + n, String(decoding: try a.encoded(), as: UTF8.self))
        var all = names(in: store).filter { $0 != n }
        all.append(n)
        if let data = try? JSONEncoder().encode(all) { store.setMeta(indexKey, String(decoding: data, as: UTF8.self)) }
        return n
    }

    static func load(_ name: String, from store: ProjectStore) throws(SeeError) -> DebugArchive {
        guard let t = store.meta(keyPrefix + name) else { throw .notFound("no debug archive '\(name)' in the project") }
        return try DebugArchive.decode(Data(t.utf8))
    }

    static func delete(_ name: String, from store: ProjectStore) {
        store.setMeta(keyPrefix + name, nil)
        let all = names(in: store).filter { $0 != name }
        if let data = try? JSONEncoder().encode(all) { store.setMeta(indexKey, String(decoding: data, as: UTF8.self)) }
    }

    /// Keep what a session recorded before it is released: in the project when the session is
    /// linked to a binary with one, else as a file in the default archive directory (not for a
    /// workspace with persistence turned off). Returns where it went, or nil when nothing was kept.
    static func autoArchive(_ d: DebugSession, in ws: Workspace) async -> JSONValue? {
        guard await d.hasRecordedData else { return nil }
        let a = await d.makeArchive()
        if let store = await store(for: d, in: ws), let name = try? save(a, in: store) {
            return ["project": .string(store.url.path), "name": .string(name)]
        }
        guard ws.projectsDirectory != nil else { return nil }
        let url = DebugArchive.defaultDirectory.appendingPathComponent(a.suggestedFileName)
        guard (try? a.write(to: url)) != nil else { return nil }
        return ["path": .string(url.path)]
    }

    /// Add an `archive` field to a release result.
    static func withArchive(_ out: ToolOutput, _ archive: JSONValue?) -> ToolOutput {
        guard let archive, case .object(var o) = out.structured else { return out }
        var out = out
        o["archive"] = archive
        out.structured = .object(o)
        out.summary += "; trace data archived"
        return out
    }

    /// Summary of an archive without a session (coverage per function recomputed against the
    /// opened binary when one is given).
    static func summary(_ a: DebugArchive, program: Program?, events: Int, records: Int) -> JSONValue {
        let functions = program.map { a.functionCoverage(in: $0) } ?? a.functions
        return [
            "debug_id": .string(a.debugId), "created": .double(a.created),
            "binary_id": a.binaryId.map { .string($0) } ?? .null, "module": a.module.map { .string($0) } ?? .null,
            "target_path": a.targetPath.map { .string($0) } ?? .null,
            "unique_addresses": .int(Int64(a.coverage.count)), "total_hits": .int(Int64(a.coverage.reduce(0) { $0 + $1.hits })),
            "functions": JSONValue.from(functions),
            "call_graph": JSONValue.from(Array(a.callGraph.prefix(200))),
            "events": JSONValue.from(Array(a.events.prefix(events))), "event_count": .int(Int64(a.events.count)),
            "dropped_events": .int(Int64(a.droppedEvents)),
            "records": JSONValue.from(Array(a.records.prefix(records))), "record_count": .int(Int64(a.records.count)),
            "log": JSONValue.from(Array(a.log.suffix(200))), "log_count": .int(Int64(a.log.count)),
        ]
    }
}
