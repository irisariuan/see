public import SeeCore
public import Foundation
import CryptoKit
import Synchronization

// MARK: - Model

/// Where a memory block's initialised bytes come from. Backings are immutable and shared:
/// splitting or moving a block keeps pointing into the same backing, so patches and engine
/// pointers stay valid. Blocks without a backing are uninitialised (BSS, RAM, MMIO).
public struct MemoryBacking: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable {
        /// The loaded file (offsets are relative to the image's slice).
        case image
        /// Bytes kept in the project (an extra file loaded at an address, a merged block).
        case bytes
        /// Every byte is `fill`.
        case fill
    }
    public var id: String
    public var kind: Kind
    public var length: UInt64
    public var fill: UInt8 = 0
    /// Where the bytes came from (a file path, "merge of A + B"), for display.
    public var origin: String?

    public init(id: String, kind: Kind, length: UInt64, fill: UInt8 = 0, origin: String? = nil) {
        self.id = id
        self.kind = kind
        self.length = length
        self.fill = fill
        self.origin = origin
    }

    public static let imageID = "image"
}

/// One block of the memory map (Ghidra's memory block, IDA's segment).
public struct MemoryBlock: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var name: String
    /// First address. For an overlay this is the address of its window (see `overlay`).
    public var start: Address
    public var size: UInt64
    public var permissions: Protection
    /// Memory-mapped I/O: reads and writes have side effects (the decompiler keeps every access).
    public var isVolatile: Bool = false
    /// Set for an overlay block: the address the block occupies in its own address space
    /// (a bank that shares addresses with other memory). The block's bytes are placed in a
    /// window of free address space starting at `start`.
    public var overlay: Address?
    /// Backing id (`MemoryMap.backings`); nil = uninitialised.
    public var backing: String?
    public var backingOffset: UInt64 = 0
    /// Bytes from the start that come from the backing; the rest is uninitialised (zero-fill).
    public var initializedSize: UInt64 = 0
    /// SLEIGH context variables set over the block (`TMode` = 1 for a Thumb region, `ISA_MODE`
    /// for MIPS16/microMIPS, `vle` on PowerPC VLE, …).
    public var context: [String: UInt32] = [:]
    /// The block's first address when the loader created it (nil for added blocks): loader
    /// sections inside it follow it when it moves.
    public var loaderAddress: Address?
    public var comment: String?

    public init(id: String = UUID().uuidString, name: String, start: Address, size: UInt64, permissions: Protection,
                isVolatile: Bool = false, overlay: Address? = nil, backing: String? = nil, backingOffset: UInt64 = 0,
                initializedSize: UInt64 = 0, context: [String: UInt32] = [:], loaderAddress: Address? = nil, comment: String? = nil) {
        self.id = id
        self.name = name
        self.start = start
        self.size = size
        self.permissions = permissions
        self.isVolatile = isVolatile
        self.overlay = overlay
        self.backing = backing
        self.backingOffset = backingOffset
        self.initializedSize = initializedSize
        self.context = context
        self.loaderAddress = loaderAddress
        self.comment = comment
    }

    public var end: Address { start &+ size }
    public var range: Range<Address> { start..<end }
    public var isInitialized: Bool { backing != nil && initializedSize > 0 }
    public var isOverlay: Bool { overlay != nil }

    /// "initialized", "uninitialized", "partial" (initialised then zero-fill).
    public var kindDescription: String {
        guard isInitialized else { return "uninitialized" }
        return initializedSize < size ? "partial" : "initialized"
    }
}

/// The whole memory map of a program: blocks in address order and the backings they use.
public struct MemoryMap: Sendable, Codable, Hashable {
    public var blocks: [MemoryBlock]
    public var backings: [MemoryBacking]

    public init(blocks: [MemoryBlock], backings: [MemoryBacking]) {
        self.blocks = blocks.sorted { $0.start < $1.start }
        self.backings = backings
    }

    public func backing(_ id: String?) -> MemoryBacking? { id.flatMap { i in backings.first { $0.id == i } } }
    public func block(id: String) -> MemoryBlock? { blocks.first { $0.id == id } }
    public func block(containing a: Address) -> MemoryBlock? { blocks.first { $0.range.contains(a) } }
    public func block(named name: String) -> MemoryBlock? { blocks.first { $0.name == name } }

    public func json() -> String { (try? String(decoding: JSONEncoder().encode(self), as: UTF8.self)) ?? "{}" }
    public static func decode(_ json: String) -> MemoryMap? { try? JSONDecoder().decode(MemoryMap.self, from: Data(json.utf8)) }

    /// Drop backings no block uses (the image backing is always kept).
    public mutating func pruneBackings() {
        let used = Set(blocks.compactMap(\.backing))
        backings.removeAll { $0.id != MemoryBacking.imageID && !used.contains($0.id) }
    }
}

// MARK: - Layout (internal)

/// One mapped block resolved to memory.
struct MappedBlock {
    var segment: Segment
    var data: UnsafeRawPointer?
    var dataSize: UInt64
    var isImage: Bool
    var isVolatile: Bool
    var backing: String?
    var backingOffset: UInt64
}

/// An immutable, resolved memory map. Layouts are never freed while the image lives, so the
/// pointers engines were created with stay valid after an edit.
final class MemoryMapLayout: @unchecked Sendable {
    let map: MemoryMap
    let isLoader: Bool
    let segments: [Segment]
    let sections: [Section]
    /// Mapped blocks in address order.
    let mapped: [MappedBlock]

    init(map: MemoryMap, isLoader: Bool, segments: [Segment], sections: [Section], mapped: [MappedBlock]) {
        self.map = map
        self.isLoader = isLoader
        self.segments = segments
        self.sections = sections
        self.mapped = mapped
    }

    func mapped(containing addr: Address) -> MappedBlock? {
        var lo = 0, hi = mapped.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if mapped[mid].segment.vmaddr &+ mapped[mid].segment.vmsize <= addr { lo = mid + 1 } else { hi = mid }
        }
        guard lo < mapped.count, mapped[lo].segment.range.contains(addr) else { return nil }
        return mapped[lo]
    }

    /// The loader's own layout: one block per mapped loader segment.
    static func loader(_ image: LoadedImage) -> MemoryMapLayout {
        let map = image.loaderMemoryMap
        let mapped = map.blocks.map { b in image.memoryState.resolve(b, map: map, image: image) }
        return MemoryMapLayout(map: map, isLoader: true, segments: image.loaderSegments, sections: image.loaderSections,
                            mapped: mapped.sorted { $0.segment.vmaddr < $1.segment.vmaddr })
    }
}

final class BackingBuffer: @unchecked Sendable {
    let pointer: UnsafeMutableRawPointer
    let count: Int
    init(count: Int) {
        self.count = count
        pointer = UnsafeMutableRawPointer.allocate(byteCount: max(1, count), alignment: 16)
    }
    deinit { pointer.deallocate() }
}

/// Per-image memory map state.
final class MemoryMapState: @unchecked Sendable {
    private let currentBits = Atomic<UInt>(0)
    let lock = NSLock()
    private var layouts: [MemoryMapLayout] = []
    private var buffers: [String: BackingBuffer] = [:]
    /// Bytes of `.bytes` backings (persisted with the project).
    private(set) var payloads: [String: Data] = [:]
    private(set) var generation = 0
    var observers: [UUID: @Sendable (MemoryMap) -> Void] = [:]

    var current: MemoryMapLayout {
        Unmanaged<MemoryMapLayout>.fromOpaque(UnsafeRawPointer(bitPattern: currentBits.load(ordering: .acquiring))!).takeUnretainedValue()
    }

    func install(_ layout: MemoryMapLayout) {
        lock.withLock {
            layouts.append(layout)
            generation += 1
        }
        currentBits.store(UInt(bitPattern: Unmanaged.passUnretained(layout).toOpaque()), ordering: .releasing)
    }

    func addPayload(_ id: String, _ data: Data) { lock.withLock { if payloads[id] == nil { payloads[id] = data } } }
    func payload(_ id: String) -> Data? { lock.withLock { payloads[id] } }

    /// Memory for a backing (nil when it has no bytes in memory, e.g. a `.bytes` backing whose
    /// payload is missing).
    func pointer(for backing: MemoryBacking, image: LoadedImage) -> UnsafeRawPointer? {
        switch backing.kind {
        case .image:
            return image.file.size > image.sliceOffset ? image.file.base.advanced(by: image.sliceOffset) : nil
        case .fill, .bytes:
            return lock.withLock { () -> UnsafeRawPointer? in
                if let b = buffers[backing.id] { return UnsafeRawPointer(b.pointer) }
                let n = Int(backing.length)
                if backing.kind == .bytes {
                    guard let data = payloads[backing.id] else { return nil }
                    let b = BackingBuffer(count: n)
                    b.pointer.initializeMemory(as: UInt8.self, repeating: 0, count: n)
                    data.prefix(n).withUnsafeBytes { src in b.pointer.copyMemory(from: src.baseAddress!, byteCount: src.count) }
                    buffers[backing.id] = b
                    return UnsafeRawPointer(b.pointer)
                }
                let b = BackingBuffer(count: n)
                b.pointer.initializeMemory(as: UInt8.self, repeating: backing.fill, count: n)
                buffers[backing.id] = b
                return UnsafeRawPointer(b.pointer)
            }
        }
    }

    func resolve(_ b: MemoryBlock, map: MemoryMap, image: LoadedImage) -> MappedBlock {
        var data: UnsafeRawPointer?
        var dataSize: UInt64 = 0
        let backing = map.backing(b.backing)
        if let backing, b.initializedSize > 0, let base = pointer(for: backing, image: image) {
            let limit = backing.kind == .image ? UInt64(max(0, image.sliceSize)) : backing.length
            if b.backingOffset < limit {
                dataSize = min(b.initializedSize, b.size, limit - b.backingOffset)
                data = base.advanced(by: Int(b.backingOffset))
            }
        }
        let seg = Segment(name: b.name, vmaddr: b.start, vmsize: b.size, fileOffset: b.backingOffset, fileSize: dataSize,
                          protection: b.permissions)
        return MappedBlock(segment: seg, data: data, dataSize: dataSize, isImage: backing?.kind == .image,
                           isVolatile: b.isVolatile, backing: b.backing, backingOffset: b.backingOffset)
    }
}

// MARK: - Image API

extension LoadedImage {
    /// The memory map the loader produced: one block per mapped segment, backed by the file.
    public var loaderMemoryMap: MemoryMap {
        var blocks: [MemoryBlock] = []
        for (i, seg) in loaderSegments.enumerated() where seg.vmsize > 0 && seg.name != "__PAGEZERO" {
            let avail = seg.fileOffset < UInt64(sliceSize) ? UInt64(sliceSize) - seg.fileOffset : 0
            let initialized = min(seg.fileSize, seg.vmsize, avail)
            blocks.append(MemoryBlock(id: "seg\(i)", name: seg.name.isEmpty ? "seg\(i)" : seg.name, start: seg.vmaddr, size: seg.vmsize,
                                      permissions: seg.protection, backing: initialized > 0 ? MemoryBacking.imageID : nil,
                                      backingOffset: seg.fileOffset, initializedSize: initialized, loaderAddress: seg.vmaddr))
        }
        return MemoryMap(blocks: blocks, backings: [MemoryBacking(id: MemoryBacking.imageID, kind: .image, length: UInt64(sliceSize),
                                                                  origin: file.url.lastPathComponent)])
    }

    /// The current memory map.
    public var memoryMap: MemoryMap { layout.map }
    /// True once the map differs from the loader's.
    public var isMemoryMapEdited: Bool { !layout.isLoader }
    /// Bumped on every memory map change.
    public var memoryMapGeneration: Int { memoryState.lock.withLock { memoryState.generation } }

    /// The block containing `addr`.
    public func memoryBlock(containing addr: Address) -> MemoryBlock? {
        guard let m = layout.mapped(containing: addr) else { return nil }
        return layout.map.blocks.first { $0.start == m.segment.vmaddr && $0.range.contains(addr) }
    }

    /// Address ranges of volatile (MMIO) blocks.
    public var volatileRanges: [Range<Address>] { layout.map.blocks.filter { $0.isVolatile }.map { $0.range } }

    /// Keep `data` in the image as a backing (content-addressed: the same bytes give the same id).
    public func registerBytesBacking(_ data: Data, origin: String?) -> MemoryBacking {
        let digest = SHA256.hash(data: data).prefix(12).map { String(format: "%02x", $0) }.joined()
        let id = "bytes:\(digest)"
        memoryState.addPayload(id, data)
        return MemoryBacking(id: id, kind: .bytes, length: UInt64(data.count), origin: origin)
    }

    /// A backing whose bytes are all `value`.
    public func fillBacking(_ value: UInt8, length: UInt64) -> MemoryBacking {
        MemoryBacking(id: "fill:\(String(value, radix: 16)):\(length):\(UUID().uuidString.prefix(8))", kind: .fill, length: length, fill: value,
                      origin: "fill 0x\(String(value, radix: 16))")
    }

    /// Bytes of a `.bytes` backing (for persistence).
    public func backingPayload(_ id: String) -> Data? { memoryState.payload(id) }
    /// Restore a `.bytes` backing's payload (project load) before `setMemoryMap`.
    public func restoreBackingPayload(_ id: String, _ data: Data) { memoryState.addPayload(id, data) }

    /// Called after every successful `setMemoryMap`.
    @discardableResult
    public func observeMemoryMap(_ body: @escaping @Sendable (MemoryMap) -> Void) -> UUID {
        let id = UUID()
        memoryState.lock.withLock { memoryState.observers[id] = body }
        return id
    }

    /// Check a map: sizes, backings, and no two blocks sharing an address (blocks equal to a
    /// loader block are exempt, so loaders that produce overlapping segments still edit).
    public func validate(_ map: MemoryMap) throws(SeeError) {
        let loader = Set(loaderMemoryMap.blocks)
        var names = Set<String>()
        for b in map.blocks {
            guard b.size > 0 else { throw .invalidArgument(field: "size", message: "block \(b.name) is empty") }
            guard b.start <= Address.max - (b.size - 1) else { throw .invalidArgument(field: "size", message: "block \(b.name) wraps past the end of the address space") }
            guard !b.name.isEmpty else { throw .invalidArgument(field: "name", message: "a block needs a name") }
            guard names.insert(b.name).inserted else { throw .invalidArgument(field: "name", message: "two blocks are named \(b.name)") }
            guard b.initializedSize <= b.size else { throw .invalidArgument(field: "initialized_size", message: "\(b.name): more initialised bytes than its size") }
            if let id = b.backing {
                guard let backing = map.backing(id) else { throw .invalidArgument(field: "backing", message: "\(b.name): unknown backing \(id)") }
                if backing.kind == .bytes, memoryState.payload(id) == nil {
                    throw .invalidArgument(field: "backing", message: "\(b.name): the bytes of \(backing.origin ?? id) are not loaded")
                }
                let limit = backing.kind == .image ? UInt64(sliceSize) : backing.length
                guard b.backingOffset <= limit, b.initializedSize <= limit - b.backingOffset || loader.contains(b) else {
                    throw .invalidArgument(field: "backing", message: "\(b.name): \(b.initializedSize) bytes at offset \(b.backingOffset.hex) run past the end of \(backing.origin ?? id)")
                }
            }
        }
        let sorted = map.blocks.sorted { $0.start < $1.start }
        for (a, b) in zip(sorted, sorted.dropFirst()) where a.end > b.start && !(loader.contains(a) && loader.contains(b)) {
            throw .invalidArgument(field: "address", message: "\(b.name) (\(b.start.hex)) overlaps \(a.name) (\(a.start.hex)–\(a.end.hex)); make one of them an overlay or move it")
        }
    }

    /// Replace the memory map. Validates it, keeps patched bytes with the backing bytes they
    /// patch, applies per-block SLEIGH context, and notifies observers. Engines and analysis
    /// must be refreshed by the caller (`Program.setMemoryMap` does both, undoably).
    public func setMemoryMap(_ map: MemoryMap) throws(SeeError) {
        try validate(map)
        let old = layout
        let new = buildLayout(map)
        remapPatches(from: old, to: new)
        memoryState.install(new)
        processorContext.setBlockOverrides(map.blocks.flatMap { b in
            b.context.keys.sorted().map { ContextRange(name: $0, start: b.start, end: b.end, value: b.context[$0]!) }
        })
        let observers = memoryState.lock.withLock { Array(memoryState.observers.values) }
        for o in observers { o(map) }
    }

    func buildLayout(_ input: MemoryMap) -> MemoryMapLayout {
        let loaderMap = loaderMemoryMap
        var map = input
        map.blocks.sort { $0.start < $1.start }
        let mapped = map.blocks.map { memoryState.resolve($0, map: map, image: self) }
        if map == loaderMap { return MemoryMapLayout(map: map, isLoader: true, segments: loaderSegments, sections: loaderSections, mapped: mapped) }
        let loaderMapped = loaderSegments.filter { $0.vmsize > 0 && $0.name != "__PAGEZERO" }
        var segments = loaderSegments.filter { !($0.vmsize > 0 && $0.name != "__PAGEZERO") }
        segments += mapped.map(\.segment)
        // Sections outside every loaded segment (not memory) pass through unchanged.
        var sections = loaderSections.filter { s in !loaderMapped.contains { $0.range.contains(s.address) } }
        for b in map.blocks {
            var own: [Section] = []
            if let la = b.loaderAddress {
                let loaderRange = la..<(la &+ b.size)
                let loaderProt = loaderMapped.first { $0.range.contains(la) }?.protection
                for s in loaderSections where s.size > 0 && s.address < loaderRange.upperBound && loaderRange.lowerBound < s.address + s.size
                    && loaderMapped.contains(where: { $0.range.contains(s.address) }) {
                    var c = s
                    let lo = max(s.address, loaderRange.lowerBound), hi = min(s.address + s.size, loaderRange.upperBound)
                    if c.fileOffset != 0 { c.fileOffset += lo - s.address }
                    c.address = lo &- la &+ b.start
                    c.size = hi - lo
                    if let p = loaderProt, p.contains(.execute) != b.permissions.contains(.execute) {
                        if b.permissions.contains(.execute), [.data, .constData, .other].contains(c.kind) { c.kind = .code }
                        if !b.permissions.contains(.execute), c.kind == .code { c.kind = .data }
                    }
                    if c.segment == loaderMapped.first(where: { $0.range.contains(la) })?.name { c.segment = b.name }
                    own.append(c)
                }
            }
            if own.isEmpty {
                let kind: Section.Kind = b.permissions.contains(.execute) && b.isInitialized ? .code : b.isInitialized ? .data : .zeroFill
                own.append(Section(segment: b.name, name: b.name, address: b.start, size: b.size, fileOffset: 0, kind: kind))
            }
            sections += own
        }
        return MemoryMapLayout(map: map, isLoader: false, segments: segments.sorted { $0.vmaddr < $1.vmaddr },
                            sections: sections.sorted { $0.address < $1.address }, mapped: mapped.sorted { $0.segment.vmaddr < $1.segment.vmaddr })
    }

    /// Patched bytes are tracked per address; follow them to wherever their backing bytes are
    /// mapped now (a moved or split block), and forget those no longer mapped.
    private func remapPatches(from old: MemoryMapLayout, to new: MemoryMapLayout) {
        let overlay = patchOverlay
        overlay.lock.lock(); defer { overlay.lock.unlock() }
        guard !overlay.originals.isEmpty else { return }
        var moved: [Address: UInt8] = [:]
        for (a, byte) in overlay.originals {
            guard let m = old.mapped(containing: a), let backing = m.backing else { continue }
            let off = m.backingOffset + (a - m.segment.vmaddr)
            for n in new.mapped where n.backing == backing && off >= n.backingOffset && off - n.backingOffset < n.dataSize {
                moved[n.segment.vmaddr + (off - n.backingOffset)] = byte
            }
        }
        overlay.originals = moved
        overlay.generation += 1
    }

    /// The highest free, aligned stretch of the address space that holds `size` bytes (overlay
    /// windows are placed there). Searches the space the pointer size spans (64-bit: below 2^48).
    public func freeWindow(size: UInt64, in map: MemoryMap? = nil, alignment: UInt64 = 0x1000) -> Address {
        let blocks = (map ?? memoryMap).blocks
        let top: UInt64 = architecture.pointerSize >= 8 ? 1 << 48 : 1 << UInt64(8 * architecture.pointerSize)
        let align = min(alignment, max(0x10, top >> 8))
        let used = blocks.map(\.range).sorted { $0.lowerBound > $1.lowerBound }
        var limit = top
        for r in used + [0..<0] {
            let gapStart = r.upperBound
            if limit > gapStart, limit - gapStart >= size {
                let candidate = (limit - size) / align * align
                if candidate >= gapStart { return candidate }
            }
            limit = min(limit, r.lowerBound)
        }
        // No room inside the space: place it right above the highest block.
        let highest = blocks.map(\.end).max() ?? 0
        return (highest + align - 1) / align * align
    }
}
