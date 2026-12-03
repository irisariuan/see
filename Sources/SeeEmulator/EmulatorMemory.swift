import SeeCore
import SeeLoaders

/// A growable, zero-initialised byte buffer addressed by varnode offset (register and unique
/// spaces). Capacity is grown at decode time, never in the execution loop.
final class FlatSpace {
    private(set) var base: UnsafeMutableRawPointer
    private(set) var capacity: Int
    /// Values are stored most-significant byte first (big-endian languages).
    var bigEndian = false

    init(capacity: Int) {
        self.capacity = max(64, capacity)
        base = .allocate(byteCount: self.capacity, alignment: 16)
        base.initializeMemory(as: UInt8.self, repeating: 0, count: self.capacity)
    }

    deinit { base.deallocate() }

    func ensure(_ end: UInt64) {
        guard end > UInt64(capacity) else { return }
        let n = Int(max(end, UInt64(capacity) * 2))
        let nb = UnsafeMutableRawPointer.allocate(byteCount: n, alignment: 16)
        nb.initializeMemory(as: UInt8.self, repeating: 0, count: n)
        nb.copyMemory(from: base, byteCount: capacity)
        base.deallocate()
        base = nb
        capacity = n
    }

    @inline(__always) func load(_ off: UInt64, _ size: Int) -> UInt128 {
        bigEndian ? loadBE(base + Int(off), size) : loadLE(base + Int(off), size)
    }
    @inline(__always) func store(_ off: UInt64, _ size: Int, _ v: UInt128) {
        if bigEndian { storeBE(base + Int(off), size, v) } else { storeLE(base + Int(off), size, v) }
    }

    func snapshot() -> [UInt8] { Array(UnsafeRawBufferPointer(start: base, count: capacity)) }

    /// Put back a `snapshot()` (bytes past its end, from later growth, are zeroed).
    func restore(_ s: [UInt8]) {
        let n = min(s.count, capacity)
        s.withUnsafeBytes { base.copyMemory(from: $0.baseAddress!, byteCount: n) }
        if n < capacity { (base + n).initializeMemory(as: UInt8.self, repeating: 0, count: capacity - n) }
    }

    /// Copy the contents into `buffer` (resized to fit), without allocating when it fits.
    func copy(into buffer: inout [UInt8]) {
        if buffer.count != capacity { buffer = [UInt8](repeating: 0, count: capacity) }
        buffer.withUnsafeMutableBytes { $0.baseAddress!.copyMemory(from: base, byteCount: capacity) }
    }
}

@inline(__always) func loadLE(_ p: UnsafeRawPointer, _ size: Int) -> UInt128 {
    switch size {
    case 1: return UInt128(p.load(as: UInt8.self))
    case 2: return UInt128(UInt16(littleEndian: p.loadUnaligned(as: UInt16.self)))
    case 4: return UInt128(UInt32(littleEndian: p.loadUnaligned(as: UInt32.self)))
    case 8: return UInt128(UInt64(littleEndian: p.loadUnaligned(as: UInt64.self)))
    case 16: return UInt128(littleEndian: p.loadUnaligned(as: UInt128.self))
    default:
        var r: UInt128 = 0
        withUnsafeMutableBytes(of: &r) { $0.baseAddress!.copyMemory(from: p, byteCount: min(size, 16)) }
        return UInt128(littleEndian: r)
    }
}

@inline(__always) func storeLE(_ p: UnsafeMutableRawPointer, _ size: Int, _ v: UInt128) {
    switch size {
    case 1: p.storeBytes(of: UInt8(truncatingIfNeeded: v), as: UInt8.self)
    case 2: p.storeBytes(of: UInt16(truncatingIfNeeded: v).littleEndian, as: UInt16.self)
    case 4: p.storeBytes(of: UInt32(truncatingIfNeeded: v).littleEndian, as: UInt32.self)
    case 8: p.storeBytes(of: UInt64(truncatingIfNeeded: v).littleEndian, as: UInt64.self)
    case 16: p.storeBytes(of: v.littleEndian, as: UInt128.self)
    default:
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { p.copyMemory(from: $0.baseAddress!, byteCount: min(size, 16)) }
    }
}

/// Byte-reverse the low `size` (≤ 16) bytes of `v`.
@inline(__always) func byteSwap(_ v: UInt128, _ size: Int) -> UInt128 {
    switch size {
    case 1: return v & 0xff
    case 2: return UInt128(UInt16(truncatingIfNeeded: v).byteSwapped)
    case 4: return UInt128(UInt32(truncatingIfNeeded: v).byteSwapped)
    case 8: return UInt128(UInt64(truncatingIfNeeded: v).byteSwapped)
    default:
        let n = min(size, 16)
        var r: UInt128 = 0
        for i in 0..<n { r |= ((v >> UInt128(8 * i)) & 0xff) << UInt128(8 * (n - 1 - i)) }
        return r
    }
}

@inline(__always) func loadBE(_ p: UnsafeRawPointer, _ size: Int) -> UInt128 { byteSwap(loadLE(p, size), size) }
@inline(__always) func storeBE(_ p: UnsafeMutableRawPointer, _ size: Int, _ v: UInt128) { storeLE(p, size, byteSwap(v, size)) }

/// Sparse paged RAM. Pages are materialised on first touch by copying the image bytes (with
/// dynamic-loader fixups applied), so the memory-mapped image itself is never modified.
/// Each page carries a dirty bitmap so the final report lists exactly the bytes written.
final class PagedMemory {
    static let pageBits = 12
    static let pageSize = 1 << pageBits
    static let pageMask = UInt64(pageSize - 1)

    final class Page {
        let data: UnsafeMutableRawPointer
        let dirty: UnsafeMutablePointer<UInt64>   // one bit per byte
        var anyDirty = false
        /// An instruction decoded from this page is cached (writes must drop it).
        var hasCode = false
        init() {
            data = .allocate(byteCount: PagedMemory.pageSize, alignment: 16)
            data.initializeMemory(as: UInt8.self, repeating: 0, count: PagedMemory.pageSize)
            dirty = .allocate(capacity: PagedMemory.pageSize / 64)
            dirty.initialize(repeating: 0, count: PagedMemory.pageSize / 64)
        }
        deinit { data.deallocate(); dirty.deallocate() }

        @inline(__always) func markDirty(_ off: Int, _ n: Int) {
            anyDirty = true
            var i = off
            let end = off + n
            while i < end {
                dirty[i >> 6] |= 1 << UInt64(i & 63)
                i += 1
            }
        }
    }

    let image: LoadedImage
    let pointerSize: Int
    /// Extra always-valid ranges (the stack).
    var extraRanges: [Range<UInt64>] = []
    /// Map unmapped pages as zeros instead of faulting.
    var lenient = false
    /// Multi-byte values are big-endian in memory.
    let bigEndian: Bool
    /// Synthetic address of import N (bound pointer slots read as `importBase + N * importStride`).
    let importBase: UInt64
    static let importStride: UInt64 = 16

    private(set) var pages: [UInt64: Page] = [:]
    /// Pages with cached instructions that were written since the last `takeCodeWrites`.
    private(set) var codeWrites: Set<UInt64> = []
    @inline(__always) private func noteWrite(_ p: Page, _ num: UInt64) { if p.hasCode { codeWrites.insert(num) } }

    /// Mark the pages of `addr..<addr+count` as holding cached instructions.
    func markCode(_ addr: UInt64, _ count: Int) {
        var n = addr >> UInt64(Self.pageBits)
        let last = (addr &+ UInt64(max(count, 1) - 1)) >> UInt64(Self.pageBits)
        while true {
            pages[n]?.hasCode = true
            if n == last { break }
            n &+= 1
        }
    }

    func takeCodeWrites() -> Set<UInt64> {
        let w = codeWrites
        codeWrites.removeAll(keepingCapacity: true)
        return w
    }

    /// Whether the byte at `addr` was written during the run.
    func isDirty(_ addr: UInt64) -> Bool {
        guard let p = pages[addr >> UInt64(Self.pageBits)], p.anyDirty else { return false }
        let off = Int(addr & Self.pageMask)
        return p.dirty[off >> 6] & (1 << UInt64(off & 63)) != 0
    }

    /// Read up to `count` bytes, stopping at the first unmapped page (empty when `addr` is unmapped).
    func readAvailable(_ addr: UInt64, count: Int) -> [UInt8] {
        var out: [UInt8] = []
        var done = 0
        while done < count {
            let a = addr &+ UInt64(done)
            let off = Int(a & Self.pageMask)
            let n = min(count - done, Self.pageSize - off)
            guard let p = page(a >> UInt64(Self.pageBits)) else { break }
            out.append(contentsOf: UnsafeRawBufferPointer(start: p.data + off, count: n))
            done += n
        }
        return out
    }
    private var lastNum: UInt64 = .max
    private var lastPage: Page?
    private lazy var sortedFixups: [(Address, Fixup)] = image.fixups.sorted { $0.key < $1.key }.map { ($0.key, $0.value) }

    init(image: LoadedImage, importBase: UInt64, bigEndian: Bool = false) {
        self.image = image
        pointerSize = image.architecture.pointerSize
        self.importBase = importBase
        self.bigEndian = bigEndian
    }

    /// Fault address of the most recent failed access.
    var faultAddress: UInt64 = 0

    @inline(__always) private func page(_ num: UInt64, create: Bool = false) -> Page? {
        if num == lastNum { return lastPage }
        if let p = pages[num] {
            lastNum = num; lastPage = p
            return p
        }
        guard let p = materialize(num, force: create) else { return nil }
        lastNum = num; lastPage = p
        return p
    }

    func isBacked(_ addr: UInt64) -> Bool {
        image.isMapped(addr) || extraRanges.contains { $0.contains(addr) }
    }

    private func materialize(_ num: UInt64, force: Bool) -> Page? {
        let start = num << UInt64(Self.pageBits)
        let end = start &+ UInt64(Self.pageSize)
        var backed = force || lenient || extraRanges.contains { $0.overlaps(start..<end) }
        let p = Page()
        for seg in image.segments where seg.vmsize > 0 && seg.name != "__PAGEZERO" {
            let lo = max(seg.vmaddr, start), hi = min(seg.vmaddr &+ seg.vmsize, end)
            guard lo < hi else { continue }
            backed = true
            let fileEnd = min(hi, seg.vmaddr &+ seg.fileSize)
            if lo < fileEnd, let b = image.bytes(at: lo, count: Int(fileEnd - lo)), let src = b.baseAddress {
                (p.data + Int(lo - start)).copyMemory(from: src, byteCount: b.count)
            }
        }
        guard backed else { return nil }
        // Apply fixups whose slot starts in this page.
        let fx = sortedFixups
        if !fx.isEmpty {
            var lo = 0, hi = fx.count
            while lo < hi { let m = (lo + hi) / 2; if fx[m].0 < start { lo = m + 1 } else { hi = m } }
            var i = lo
            while i < fx.count, fx[i].0 < end {
                let (a, f) = fx[i]
                let value: UInt64
                switch f {
                case .rebase(let t): value = t
                case .bind(let idx, _): value = importBase &+ UInt64(idx) &* Self.importStride
                }
                let off = Int(a - start)
                if off + pointerSize <= Self.pageSize {
                    if bigEndian { storeBE(p.data + off, pointerSize, UInt128(value)) } else { storeLE(p.data + off, pointerSize, UInt128(value)) }
                }
                i += 1
            }
        }
        pages[num] = p
        return p
    }

    /// Read `size` (≤ 16) bytes. Returns nil and sets `faultAddress` when unmapped.
    @inline(__always) func read(_ addr: UInt64, _ size: Int) -> UInt128? {
        let off = Int(addr & Self.pageMask)
        if off + size <= Self.pageSize {
            guard let p = page(addr >> UInt64(Self.pageBits)) else { faultAddress = addr; return nil }
            return bigEndian ? loadBE(p.data + off, size) : loadLE(p.data + off, size)
        }
        var tmp = (UInt64(0), UInt64(0))
        let ok = withUnsafeMutableBytes(of: &tmp) { readBytes(addr, into: $0.baseAddress!, count: size) }
        guard ok else { return nil }
        let le = loadLE(withUnsafeBytes(of: &tmp) { $0.baseAddress! }, size)
        return bigEndian ? byteSwap(le, size) : le
    }

    @inline(__always) func write(_ addr: UInt64, _ size: Int, _ v: UInt128) -> Bool {
        let off = Int(addr & Self.pageMask)
        if off + size <= Self.pageSize {
            guard let p = page(addr >> UInt64(Self.pageBits)) else { faultAddress = addr; return false }
            if bigEndian { storeBE(p.data + off, size, v) } else { storeLE(p.data + off, size, v) }
            p.markDirty(off, size)
            if p.hasCode { codeWrites.insert(addr >> UInt64(Self.pageBits)) }
            return true
        }
        var le = (bigEndian ? byteSwap(v, size) : v).littleEndian
        return withUnsafeBytes(of: &le) { writeBytes(addr, from: $0.baseAddress!, count: min(size, 16)) }
    }

    func readBytes(_ addr: UInt64, into dst: UnsafeMutableRawPointer, count: Int) -> Bool {
        var done = 0
        while done < count {
            let a = addr &+ UInt64(done)
            let off = Int(a & Self.pageMask)
            let n = min(count - done, Self.pageSize - off)
            guard let p = page(a >> UInt64(Self.pageBits)) else { faultAddress = a; return false }
            (dst + done).copyMemory(from: p.data + off, byteCount: n)
            done += n
        }
        return true
    }

    /// Write bytes; `map` creates zero pages for unbacked addresses (initial user writes).
    @discardableResult
    func writeBytes(_ addr: UInt64, from src: UnsafeRawPointer, count: Int, map: Bool = false, markDirty: Bool = true) -> Bool {
        var done = 0
        while done < count {
            let a = addr &+ UInt64(done)
            let off = Int(a & Self.pageMask)
            let n = min(count - done, Self.pageSize - off)
            guard let p = page(a >> UInt64(Self.pageBits), create: map) else { faultAddress = a; return false }
            (p.data + off).copyMemory(from: src + done, byteCount: n)
            if markDirty { p.markDirty(off, n) }
            noteWrite(p, a >> UInt64(Self.pageBits))
            done += n
        }
        return true
    }

    func readBytes(_ addr: UInt64, count: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: count)
        let ok = out.withUnsafeMutableBytes { readBytes(addr, into: $0.baseAddress!, count: count) }
        return ok ? out : nil
    }

    func clearDirty() {
        for p in pages.values where p.anyDirty {
            p.dirty.update(repeating: 0, count: Self.pageSize / 64)
            p.anyDirty = false
        }
    }

    /// Maximal runs of written bytes, address-ordered.
    func dirtyRanges() -> [Range<UInt64>] {
        var out: [Range<UInt64>] = []
        for num in pages.keys.sorted() {
            guard let p = pages[num], p.anyDirty else { continue }
            let base = num << UInt64(Self.pageBits)
            var i = 0
            while i < Self.pageSize {
                let w = p.dirty[i >> 6]
                if w == 0 { i = (i | 63) + 1; continue }
                if w & (1 << UInt64(i & 63)) == 0 { i += 1; continue }
                let s = i
                while i < Self.pageSize, p.dirty[i >> 6] & (1 << UInt64(i & 63)) != 0 { i += 1 }
                let r = (base + UInt64(s))..<(base + UInt64(i))
                if let last = out.last, last.upperBound == r.lowerBound { out[out.count - 1] = last.lowerBound..<r.upperBound }
                else { out.append(r) }
            }
        }
        return out
    }
}
