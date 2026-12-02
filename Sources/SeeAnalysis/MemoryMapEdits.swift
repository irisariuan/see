public import SeeCore
public import SeeLoaders
public import Foundation
import SeeSleigh

// MARK: - Undoable memory map edits

/// Payload of a memory map edit: the map to install, and analysis deltas to apply after it
/// (the inverse of the clean-up a previous application did).
struct MemoryMapEditPayload: Codable {
    var map: MemoryMap
    var deltas: [Data] = []
}

enum MemoryMapEdits {
    static let domain = "memory-map"

    static let registered: Void = {
        Program.registerExternalEditHandler(domain: domain) { program, payload in
            guard let p = try? JSONDecoder().decode(MemoryMapEditPayload.self, from: payload) else { return payload }
            let old = program.image.memoryMap
            do { try program.image.setMemoryMap(p.map) } catch {
                return (try? JSONEncoder().encode(MemoryMapEditPayload(map: old))) ?? payload
            }
            program.memoryDidChange()
            let applied = p.deltas.compactMap { AnalysisDelta.decode($0) }.map { program.apply($0) }
            let cleanup = program.dropAnalysisOutsideMemory()
            var inverse = MemoryMapEditPayload(map: old)
            if let c = cleanup?.payload() { inverse.deltas.append(c) }
            inverse.deltas += applied.reversed().compactMap { $0.payload() }
            return (try? JSONEncoder().encode(inverse)) ?? payload
        }
    }()
}

extension Program {
    /// Install a new memory map as one undo step. Engines, the decompiler, the listing and the
    /// navigation band see the new memory at once; functions, strings and references in memory
    /// that is no longer mapped are dropped (undo brings them back). Analysis of new memory is
    /// not started: run `Session.reanalyze(scope:)` over `changedRanges(from:to:)`.
    @discardableResult
    public func setMemoryMap(_ map: MemoryMap, recordUndo: Bool = true) throws(SeeError) -> Edit {
        _ = MemoryMapEdits.registered
        try image.validate(map)
        let known = Set(image.memoryMap.blocks.map { "\($0.context)" })
        for b in map.blocks where !b.context.isEmpty && !known.contains("\(b.context)") { try validateContext(b.context) }
        let anchor = Self.changedRanges(from: image.memoryMap, to: map).first?.lowerBound ?? map.blocks.first?.start ?? 0
        guard let payload = try? JSONEncoder().encode(MemoryMapEditPayload(map: map)) else { throw .engine("cannot encode the memory map") }
        return apply(.external(domain: MemoryMapEdits.domain, address: anchor, payload: payload), recordUndo: recordUndo)
    }

    /// Install a persisted map without touching undo history (project load, before analysis).
    public func restoreMemoryMap(_ map: MemoryMap) throws(SeeError) {
        _ = MemoryMapEdits.registered
        var map = map
        // A context variable the language lacks would stop every engine from being created.
        for i in map.blocks.indices where !map.blocks[i].context.isEmpty && (try? validateContext(map.blocks[i].context)) == nil {
            map.blocks[i].context = [:]
        }
        try image.setMemoryMap(map)
        memoryDidChange()
        _ = dropAnalysisOutsideMemory()
        notify(.functions)
    }

    /// Check that the language has these SLEIGH context variables (`TMode`, `ISA_MODE`, …).
    public func validateContext(_ context: [String: UInt32]) throws(SeeError) {
        // The probe changes a pooled engine's context: retire it afterwards.
        defer { EnginePool.resetPools(owner: image) }
        do {
            try engines.withEngine { e in
                for (name, value) in context {
                    // Probe on an address far from anything mapped; the pools reset after a map edit.
                    do { try e.setContext([ContextRegion(name: name, start: 0, end: 1, value: value)]) } catch {
                        throw SeeError.invalidArgument(field: "context", message: "\(image.languageID) has no context variable \(name) (or \(value) does not fit it)")
                    }
                }
            }
        } catch let e as SeeError { throw e } catch { throw .engine("\(error)") }
    }

    /// Address ranges whose blocks differ between two maps (added, removed, moved or edited),
    /// merged and sorted: what to re-analyse after an edit.
    public static func changedRanges(from old: MemoryMap, to new: MemoryMap) -> [Range<Address>] {
        let a = Set(old.blocks), b = Set(new.blocks)
        let ranges = a.symmetricDifference(b).map(\.range).sorted { $0.lowerBound < $1.lowerBound }
        var out: [Range<Address>] = []
        for r in ranges {
            if let last = out.last, r.lowerBound <= last.upperBound { out[out.count - 1] = last.lowerBound..<max(last.upperBound, r.upperBound) }
            else { out.append(r) }
        }
        return out
    }

    /// Point every engine pool of this image at the current memory and drop decoded state.
    func memoryDidChange() {
        let regions = image.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }
        EnginePool.setMemory(owner: image, regions: regions, volatile: image.volatileRanges)
        // The decompiler drops its cache, the listing and navigation band rebuild.
        notify(.functions)
    }

    /// Remove functions, references and strings whose address is no longer mapped. Returns the
    /// delta that restores them (nil when nothing was removed).
    func dropAnalysisOutsideMemory() -> AnalysisDelta? {
        let image = self.image
        let before = analysisSnapshot()
        let deadFunctions = Set(before.functions.keys.filter { !image.isMapped($0) })
        let deadSites = Set(before.xrefsFrom.keys.filter { !image.isMapped($0) })
        let deadStrings = before.strings.filter { !image.isMapped($0.address) }
        guard !deadFunctions.isEmpty || !deadSites.isEmpty || !deadStrings.isEmpty else { return nil }
        removeFunctions(deadFunctions)
        if !deadSites.isEmpty { replaceXRefs(from: deadSites, with: []) }
        if !deadStrings.isEmpty { commitStrings(before.strings.filter { image.isMapped($0.address) }) }
        let delta = AnalysisDelta(restoring: before, from: analysisSnapshot())
        return delta.isEmpty ? nil : delta
    }

    /// Merge the undo entries recorded since `count` into one step (for multi-part operations
    /// such as an SVD import: blocks, types, data items and labels undo together).
    public func coalesceUndo(since count: Int, anchor: Address) {
        state.withLock { s in
            guard s.undo.count > count + 1 else { return }
            let entries = Array(s.undo[count...])
            s.undo.removeSubrange(count...)
            // The undo stack holds inverses; undoing the group applies them newest first.
            guard let payload = try? JSONEncoder().encode(Array(entries.reversed())) else { s.undo += entries; return }
            s.undo.append(.external(domain: Program.batchEditDomain, address: anchor, payload: payload))
            s.historyRevision += 1
        }
    }

    /// Number of undo steps recorded so far (see `coalesceUndo`).
    public var undoCount: Int { state.withLock { $0.undo.count } }
}

// MARK: - Block operations

/// Memory map operations producing a new map from the current one (pure; apply the result
/// with `Program.setMemoryMap`).
public enum MemoryMapOps {
    /// Where an added block's initialised bytes come from.
    public enum Source: Sendable {
        case uninitialized
        case fill(UInt8)
        /// Bytes of the loaded file at a slice-relative offset.
        case imageRange(offset: UInt64)
        /// Bytes already registered with the image (`LoadedImage.registerBytesBacking`).
        case backing(MemoryBacking, offset: UInt64)
    }

    public static func add(to map: MemoryMap, image: LoadedImage, name: String, start: Address, size: UInt64, permissions: Protection,
                           source: Source, isVolatile: Bool = false, overlay: Bool = false,
                           context: [String: UInt32] = [:], comment: String? = nil) throws(SeeError) -> (MemoryMap, MemoryBlock) {
        guard size > 0 else { throw .invalidArgument(field: "size", message: "size must be positive") }
        var m = map
        var block = MemoryBlock(name: name, start: start, size: size, permissions: permissions, isVolatile: isVolatile,
                                context: context, comment: comment)
        if overlay {
            block.overlay = start
            block.start = image.freeWindow(size: size, in: m)
        }
        switch source {
        case .uninitialized: break
        case .fill(let v):
            let b = image.fillBacking(v, length: size)
            m.backings.append(b)
            block.backing = b.id
            block.initializedSize = size
        case .imageRange(let off):
            guard off < UInt64(image.sliceSize) else { throw .invalidArgument(field: "file_offset", message: "\(off.hex) is past the end of the file (\(image.sliceSize) bytes)") }
            block.backing = MemoryBacking.imageID
            block.backingOffset = off
            block.initializedSize = min(size, UInt64(image.sliceSize) - off)
        case .backing(let b, let off):
            guard off < b.length else { throw .invalidArgument(field: "file_offset", message: "\(off.hex) is past the end of \(b.origin ?? b.id)") }
            if !m.backings.contains(where: { $0.id == b.id }) { m.backings.append(b) }
            block.backing = b.id
            block.backingOffset = off
            block.initializedSize = min(size, b.length - off)
        }
        m.blocks.append(block)
        m.blocks.sort { $0.start < $1.start }
        return (m, block)
    }

    /// Split `block` at `address` (which must be strictly inside it). The second half gets
    /// `name` (default "<name>.split").
    public static func split(_ map: MemoryMap, block id: String, at address: Address, name: String? = nil) throws(SeeError) -> MemoryMap {
        guard let i = map.blocks.firstIndex(where: { $0.id == id }) else { throw .notFound("no block \(id)") }
        let b = map.blocks[i]
        guard address > b.start, address < b.end else {
            throw .invalidArgument(field: "address", message: "\(address.hex) is not strictly inside \(b.name) (\(b.start.hex)–\(b.end.hex))")
        }
        let cut = address - b.start
        var first = b, second = b
        first.size = cut
        first.initializedSize = min(b.initializedSize, cut)
        second.id = UUID().uuidString
        second.name = name ?? uniqueName("\(b.name).split", in: map)
        second.start = address
        second.size = b.size - cut
        second.backingOffset = b.backingOffset + cut
        second.initializedSize = b.initializedSize > cut ? b.initializedSize - cut : 0
        if second.initializedSize == 0, b.backing != nil, b.initializedSize <= cut { second.backing = nil }
        if let o = b.overlay { second.overlay = o + cut }
        if let la = b.loaderAddress { second.loaderAddress = la + cut }
        var m = map
        m.blocks[i] = first
        m.blocks.insert(second, at: i + 1)
        return m
    }

    /// Merge adjacent blocks (in address order, no gaps) into the first. Bytes that do not
    /// continue one backing are copied into a new backing kept with the project.
    public static func merge(_ map: MemoryMap, image: LoadedImage, blocks ids: [String]) throws(SeeError) -> MemoryMap {
        let parts = map.blocks.filter { ids.contains($0.id) }.sorted { $0.start < $1.start }
        guard parts.count >= 2, parts.count == Set(ids).count else { throw .invalidArgument(field: "blocks", message: "name at least two existing blocks") }
        for (a, b) in zip(parts, parts.dropFirst()) where a.end != b.start {
            throw .invalidArgument(field: "blocks", message: "\(a.name) ends at \(a.end.hex) but \(b.name) starts at \(b.start.hex); only adjacent blocks merge")
        }
        guard Set(parts.map(\.isOverlay)).count == 1 else { throw .invalidArgument(field: "blocks", message: "cannot merge overlay and non-overlay blocks") }
        var merged = parts[0]
        merged.size = parts.reduce(0) { $0 + $1.size }
        merged.comment = parts.compactMap(\.comment).joined(separator: "\n").nilIfEmpty
        for p in parts.dropFirst() { merged.context.merge(p.context) { a, _ in a } }
        merged.isVolatile = parts.contains { $0.isVolatile }
        merged.permissions = parts.dropFirst().reduce(parts[0].permissions) { $0.union($1.permissions) }
        // One backing continued without gaps keeps it; anything else becomes new bytes.
        let continuous = parts.allSatisfy { $0.backing == parts[0].backing } && parts[0].backing != nil
            && zip(parts, parts.dropFirst()).allSatisfy { a, b in a.initializedSize == a.size && b.backingOffset == a.backingOffset + a.size }
        let allUninitialized = parts.allSatisfy { !$0.isInitialized }
        var m = map
        if allUninitialized {
            merged.backing = nil
            merged.initializedSize = 0
        } else if continuous {
            merged.initializedSize = parts.dropLast().reduce(0) { $0 + $1.size } + parts.last!.initializedSize
        } else {
            var data = Data(count: Int(merged.size))
            var initialized = 0
            for p in parts {
                let off = Int(p.start - merged.start)
                if let bytes = image.bytes(at: p.start, count: Int(min(p.initializedSize, p.size))), bytes.count > 0 {
                    data.replaceSubrange(off..<(off + bytes.count), with: bytes)
                    initialized = off + bytes.count
                }
            }
            data.count = initialized
            let backing = image.registerBytesBacking(data, origin: "merge of " + parts.map(\.name).joined(separator: " + "))
            if !m.backings.contains(where: { $0.id == backing.id }) { m.backings.append(backing) }
            merged.backing = backing.id
            merged.backingOffset = 0
            merged.initializedSize = UInt64(initialized)
            merged.loaderAddress = nil
        }
        m.blocks.removeAll { ids.contains($0.id) }
        m.blocks.append(merged)
        m.blocks.sort { $0.start < $1.start }
        m.pruneBackings()
        return m
    }

    public static func uniqueName(_ base: String, in map: MemoryMap) -> String {
        var name = base, n = 2
        while map.block(named: name) != nil { name = "\(base)\(n)"; n += 1 }
        return name
    }
}

extension String {
    fileprivate var nilIfEmpty: String? { isEmpty ? nil : self }
}
