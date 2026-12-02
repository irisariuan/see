import SeeCore
import SeeAnalysis
import SeeLoaders
import Foundation

/// Memory map persistence: the edited map as JSON (`memory_map`), and the bytes of every
/// `.bytes` backing (files loaded into the address space, merged blocks) under
/// `memory_backing:<id>`, listed in `memory_backing_ids`. Backings are kept even when no block
/// uses them any more, so undo history that brings a block back still has its bytes.
extension ProjectStore {
    static let memoryMapKey = "memory_map"
    static let memoryBackingIDsKey = "memory_backing_ids"

    func loadMemoryMap(into program: Program) {
        let ids = meta(Self.memoryBackingIDsKey).flatMap { try? JSONDecoder().decode([String].self, from: Data($0.utf8)) } ?? []
        for id in ids {
            if let b64 = meta("memory_backing:" + id), let data = Data(base64Encoded: b64) { program.image.restoreBackingPayload(id, data) }
        }
        guard let json = meta(Self.memoryMapKey), let map = MemoryMap.decode(json) else { return }
        do { try program.restoreMemoryMap(map) } catch {
            FileHandle.standardError.write(Data("see: memory map not restored: \(error.message)\n".utf8))
        }
    }

    func attachMemoryMap(to program: Program) {
        let image = program.image
        program.image.observeMemoryMap { [weak self] map in
            guard let self else { return }
            var ids = Set(self.meta(Self.memoryBackingIDsKey).flatMap { try? JSONDecoder().decode([String].self, from: Data($0.utf8)) } ?? [])
            for b in map.backings where b.kind == .bytes && !ids.contains(b.id) {
                guard let data = image.backingPayload(b.id) else { continue }
                self.setMeta("memory_backing:" + b.id, data.base64EncodedString())
                ids.insert(b.id)
            }
            if let encoded = try? JSONEncoder().encode(ids.sorted()) { self.setMeta(Self.memoryBackingIDsKey, String(decoding: encoded, as: UTF8.self)) }
            self.setMeta(Self.memoryMapKey, image.isMemoryMapEdited ? map.json() : nil)
        }
    }
}
