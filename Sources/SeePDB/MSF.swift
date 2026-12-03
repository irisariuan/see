public import SeeCore
import Foundation

/// An MSF multi-stream container, the file format of a PDB: MSF 7.0 ("Microsoft C/C++ MSF
/// 7.00", 32-bit block numbers) or the PDB 2.0 small MSF ("Microsoft C/C++ program database
/// 2.00", `JG`, 16-bit page numbers, VC++ 2.0 – 6.0).
///
/// The file is a sequence of fixed-size blocks. MSF 7.0: the superblock lists the blocks that
/// hold the stream directory's block list (one for ordinary PDBs; several in the big-MSF
/// layout, whose directory needs more than one block of block numbers); the directory gives each
/// stream's size and blocks. PDB 2.0: the header holds the directory's size and its page
/// numbers directly. Streams are read in place through the block map (nothing is copied),
/// except a record that straddles two non-adjacent blocks, which is assembled in a small
/// temporary buffer.
public struct MSFFile: Sendable {
    public let file: MappedFile
    public let blockSize: Int
    public let blockCount: Int
    /// Byte size of each stream; nil for an absent stream (size 0xFFFFFFFF in the directory).
    public let streamSizes: [Int?]
    let streamBlocks: [[UInt32]]
    /// True for a PDB 2.0 (`JG`) file: info stream without a GUID, pre-VC 7.0 DBI and TPI.
    public let isPDB20: Bool

    static let magic: [UInt8] = Array("Microsoft C/C++ MSF 7.00\r\n".utf8) + [0x1a, 0x44, 0x53, 0, 0, 0]
    static let magicV2 = Array("Microsoft C/C++ program database 2.00\r\n".utf8) + [0x1a, 0x4a, 0x47, 0, 0]

    public static func isMSF(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= magic.count && zip(buf.prefix(magic.count), magic).allSatisfy { $0 == $1 }
    }

    public static func isPDB20(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= magicV2.count && zip(buf.prefix(magicV2.count), magicV2).allSatisfy { $0 == $1 }
    }

    public init(file: MappedFile) throws(SeeError) {
        self.file = file
        let buf = file.bytes
        if Self.isPDB20(buf) {
            (blockSize, blockCount, streamSizes, streamBlocks) = try Self.parseSmallMSF(file)
            isPDB20 = true
            return
        }
        isPDB20 = false
        guard Self.isMSF(buf) else {
            throw .malformed("\(file.url.lastPathComponent) is not a PDB (no MSF 7.00 or PDB 2.00 signature)")
        }
        let r = ByteReader(buf)
        let bs = Int(try r.peek(UInt32.self, at: 32))
        let nblocks = Int(try r.peek(UInt32.self, at: 40))
        let dirBytes = Int(try r.peek(UInt32.self, at: 44))
        let blockMapAddr = Int(try r.peek(UInt32.self, at: 52))
        guard [512, 1024, 2048, 4096, 8192, 16384, 32768].contains(bs) else { throw .malformed("PDB block size \(bs) is not a power of two between 512 and 32768") }
        blockSize = bs
        // Truncated files: only blocks that lie fully inside the file are readable.
        blockCount = min(nblocks, buf.count / bs)
        guard dirBytes >= 4, dirBytes <= buf.count else { throw .malformed("PDB stream directory size \(dirBytes) is invalid") }
        let dirBlockCount = (dirBytes + bs - 1) / bs
        guard blockMapAddr < blockCount, dirBlockCount * 4 <= bs * max(1, blockCount - blockMapAddr) else {
            throw .malformed("PDB block map (block \(blockMapAddr)) lies outside the file")
        }
        // Blocks holding the directory's block numbers. A directory larger than
        // blockSize² / 4 bytes needs several (the big-MSF layout): their numbers follow the
        // first one in the superblock (offset 52 onwards). When those slots do not name valid
        // blocks, the list continues in the blocks after the first (older writers).
        let mapBlockCount = (dirBlockCount * 4 + bs - 1) / bs
        var mapBlocks: [Int] = [blockMapAddr]
        if mapBlockCount > 1 {
            let fromHeader = (1..<mapBlockCount).map { Int((try? r.peek(UInt32.self, at: 52 + $0 * 4)) ?? 0) }
            let total = blockCount
            let valid = 52 + mapBlockCount * 4 <= bs && fromHeader.allSatisfy { $0 > 0 && $0 < total }
            mapBlocks += valid ? fromHeader : (1..<mapBlockCount).map { blockMapAddr + $0 }
        }
        var dirBlocks: [UInt32] = []
        dirBlocks.reserveCapacity(dirBlockCount)
        for i in 0..<dirBlockCount {
            let mb = mapBlocks[(i * 4) / bs]
            let b = try r.peek(UInt32.self, at: mb * bs + (i * 4) % bs)
            guard Int(b) < blockCount else { throw .malformed("PDB stream directory block \(b) lies outside the file") }
            dirBlocks.append(b)
        }
        let dir = MSFStream(file: file, blocks: dirBlocks, blockSize: bs, size: dirBytes)
        guard let n = dir.u32(at: 0).map(Int.init), n <= (dirBytes - 4) / 4 else { throw .malformed("PDB stream directory has a bad stream count") }
        var sizes: [Int?] = []
        sizes.reserveCapacity(n)
        var cursor = 4 + n * 4
        var blocks: [[UInt32]] = []
        blocks.reserveCapacity(n)
        for i in 0..<n {
            guard let raw = dir.u32(at: 4 + i * 4) else { throw .malformed("PDB stream directory is truncated") }
            sizes.append(raw == 0xffff_ffff ? nil : Int(raw))
        }
        for i in 0..<n {
            let count = sizes[i].map { ($0 + bs - 1) / bs } ?? 0
            guard cursor + count * 4 <= dirBytes else { throw .malformed("PDB stream directory is truncated (stream \(i))") }
            var list: [UInt32] = []
            list.reserveCapacity(count)
            for j in 0..<count {
                guard let b = dir.u32(at: cursor + j * 4) else { throw .malformed("PDB stream directory is truncated (stream \(i))") }
                list.append(b)
            }
            cursor += count * 4
            blocks.append(list)
        }
        streamSizes = sizes
        streamBlocks = blocks
    }

    /// PDB 2.0 small MSF: header (magic, u32 page size, u16 free-page-map page, u16 page count,
    /// u32 directory size, u32 reserved, u16 directory pages[]); directory: u16 stream count,
    /// u16 reserved, {u32 size, u32 reserved} per stream, then each stream's u16 page numbers.
    static func parseSmallMSF(_ file: MappedFile) throws(SeeError) -> (Int, Int, [Int?], [[UInt32]]) {
        let buf = file.bytes
        let r = ByteReader(buf)
        let h = magicV2.count
        let bs = Int(try r.peek(UInt32.self, at: h))
        let pages = Int(try r.peek(UInt16.self, at: h + 6))
        let dirBytes = Int(try r.peek(UInt32.self, at: h + 8))
        guard [512, 1024, 2048, 4096].contains(bs) else { throw .malformed("PDB 2.0 page size \(bs) is not 512, 1024, 2048 or 4096") }
        let blockCount = min(pages == 0 ? buf.count / bs : pages, buf.count / bs)
        let dirPages = (dirBytes + bs - 1) / bs
        guard dirBytes >= 4, h + 16 + dirPages * 2 <= min(bs, buf.count) else { throw .malformed("PDB 2.0 stream directory size \(dirBytes) is invalid") }
        var dirBlocks: [UInt32] = []
        for i in 0..<dirPages {
            let p = try r.peek(UInt16.self, at: h + 16 + i * 2)
            guard Int(p) < blockCount else { throw .malformed("PDB 2.0 stream directory page \(p) lies outside the file") }
            dirBlocks.append(UInt32(p))
        }
        let dir = MSFStream(file: file, blocks: dirBlocks, blockSize: bs, size: dirBytes)
        guard let n16 = dir.u16(at: 0) else { throw .malformed("PDB 2.0 stream directory is truncated") }
        let n = Int(n16)
        guard 4 + n * 8 <= dirBytes else { throw .malformed("PDB 2.0 stream directory has a bad stream count") }
        var sizes: [Int?] = []
        for i in 0..<n {
            guard let raw = dir.u32(at: 4 + i * 8) else { throw .malformed("PDB 2.0 stream directory is truncated") }
            sizes.append(raw == 0xffff_ffff ? nil : Int(raw))
        }
        var cursor = 4 + n * 8
        var blocks: [[UInt32]] = []
        for i in 0..<n {
            let count = sizes[i].map { ($0 + bs - 1) / bs } ?? 0
            guard cursor + count * 2 <= dirBytes else { throw .malformed("PDB 2.0 stream directory is truncated (stream \(i))") }
            blocks.append((0..<count).map { UInt32(dir.u16(at: cursor + $0 * 2) ?? 0) })
            cursor += count * 2
        }
        return (bs, blockCount, sizes, blocks)
    }

    public var streamCount: Int { streamSizes.count }

    /// Stream `index`, or nil when it is absent or any of its blocks lies outside the file.
    public func stream(_ index: Int) -> MSFStream? {
        guard index >= 0, index < streamSizes.count, let size = streamSizes[index] else { return nil }
        let blocks = streamBlocks[index]
        guard blocks.allSatisfy({ Int($0) < blockCount }) else { return nil }
        return MSFStream(file: file, blocks: blocks, blockSize: blockSize, size: size)
    }
}

/// One stream of an MSF file, addressed by stream offset. All reads are bounds-checked and
/// return nil when out of range; nothing traps on corrupt input.
public struct MSFStream: Sendable {
    let file: MappedFile
    let blocks: [UInt32]
    let blockSize: Int
    public let size: Int
    /// File offset of byte 0 when all blocks are adjacent on disk (the common case for small streams).
    let contiguousBase: Int?

    init(file: MappedFile, blocks: [UInt32], blockSize: Int, size: Int) {
        self.file = file
        self.blocks = blocks
        self.blockSize = blockSize
        self.size = min(size, blocks.count * blockSize)
        var contiguous = !blocks.isEmpty
        for i in blocks.indices.dropFirst() where blocks[i] != blocks[i - 1] &+ 1 { contiguous = false; break }
        contiguousBase = contiguous ? Int(blocks[0]) * blockSize : nil
    }

    /// File offset of stream offset `off`.
    @inline(__always)
    func fileOffset(_ off: Int) -> Int {
        if let b = contiguousBase { return b + off }
        return Int(blocks[off / blockSize]) * blockSize + off % blockSize
    }

    /// Calls `body` with `count` bytes at `off`: a view into the mapping when the range lies in
    /// adjacent blocks, else a temporary copy. nil when out of range.
    public func withBytes<R>(at off: Int, count: Int, _ body: (UnsafeRawBufferPointer) -> R) -> R? {
        guard off >= 0, count >= 0, off <= size - count else { return nil }
        let buf = file.bytes
        if count == 0 { return body(UnsafeRawBufferPointer(rebasing: buf[0..<0])) }
        let start = fileOffset(off)
        if contiguousBase != nil || (off % blockSize) + count <= blockSize || adjacent(off, count) {
            guard start + count <= buf.count else { return nil }
            return body(UnsafeRawBufferPointer(rebasing: buf[start..<(start + count)]))
        }
        var tmp = [UInt8](repeating: 0, count: count)
        var done = 0
        while done < count {
            let o = fileOffset(off + done)
            let n = min(count - done, blockSize - (off + done) % blockSize)
            guard o + n <= buf.count else { return nil }
            for k in 0..<n { tmp[done + k] = buf[o + k] }
            done += n
        }
        return tmp.withUnsafeBytes(body)
    }

    private func adjacent(_ off: Int, _ count: Int) -> Bool {
        let first = off / blockSize, last = (off + count - 1) / blockSize
        guard last < blocks.count else { return false }
        for i in first..<last where blocks[i + 1] != blocks[i] &+ 1 { return false }
        return true
    }

    public func read<T: FixedWidthInteger>(_: T.Type, at off: Int) -> T? {
        let n = MemoryLayout<T>.size
        guard off >= 0, off <= size - n else { return nil }
        if contiguousBase != nil || off % blockSize + n <= blockSize {
            let o = fileOffset(off)
            guard o + n <= file.size else { return nil }
            return T(littleEndian: file.bytes.loadUnaligned(fromByteOffset: o, as: T.self))
        }
        return withBytes(at: off, count: n) { T(littleEndian: $0.loadUnaligned(as: T.self)) }
    }

    public func u8(at off: Int) -> UInt8? { read(UInt8.self, at: off) }
    public func u16(at off: Int) -> UInt16? { read(UInt16.self, at: off) }
    public func u32(at off: Int) -> UInt32? { read(UInt32.self, at: off) }
    public func i32(at off: Int) -> Int32? { read(Int32.self, at: off) }

    /// NUL-terminated string at `off` (at most `limit` bytes).
    public func cString(at off: Int, limit: Int = 4096) -> String? {
        guard off >= 0, off < size else { return nil }
        var end = off
        let stop = min(size, off + limit)
        while end < stop, let b = u8(at: end), b != 0 { end += 1 }
        return withBytes(at: off, count: end - off) { String(decoding: $0, as: UTF8.self) }
    }

    /// Walks CodeView records (`u16 length, u16 kind, data`) from `start` to `end`. `body` gets
    /// the record kind, its stream offset and a reader over the data after the kind; return
    /// false to stop. Stops at the first record whose length is impossible.
    public func forEachRecord(from start: Int, to end: Int, _ body: (_ kind: UInt16, _ offset: Int, _ data: RecordReader) -> Bool) {
        var off = start
        let end = min(end, size)
        var guardCount = 0
        while off + 4 <= end, guardCount < 50_000_000 {
            guardCount += 1
            guard let len = u16(at: off).map(Int.init), len >= 2, off + 2 + len <= end, let kind = u16(at: off + 2) else { return }
            let keepGoing = withBytes(at: off + 4, count: len - 2) { body(kind, off, RecordReader($0)) } ?? false
            guard keepGoing else { return }
            off += 2 + len
        }
    }
}

/// Bounds-checked cursor over one CodeView record or leaf. Reads past the end return nil (or
/// 0 / "" from the `…OrZero` helpers) instead of trapping.
public struct RecordReader {
    public let bytes: UnsafeRawBufferPointer
    public var offset = 0

    public init(_ bytes: UnsafeRawBufferPointer, offset: Int = 0) {
        self.bytes = bytes
        self.offset = offset
    }

    public var remaining: Int { max(0, bytes.count - offset) }
    public var atEnd: Bool { offset >= bytes.count }

    public mutating func read<T: FixedWidthInteger>(_: T.Type) -> T? {
        let n = MemoryLayout<T>.size
        guard offset >= 0, offset <= bytes.count - n else { offset = bytes.count; return nil }
        let v = T(littleEndian: bytes.loadUnaligned(fromByteOffset: offset, as: T.self))
        offset += n
        return v
    }

    public mutating func u8() -> UInt8 { read(UInt8.self) ?? 0 }
    public mutating func u16() -> UInt16 { read(UInt16.self) ?? 0 }
    public mutating func u32() -> UInt32 { read(UInt32.self) ?? 0 }
    public mutating func i32() -> Int32 { read(Int32.self) ?? 0 }

    public mutating func skip(_ n: Int) { offset = min(bytes.count, offset + max(0, n)) }

    /// NUL-terminated string (the rest of the record when unterminated).
    public mutating func cString() -> String {
        guard offset < bytes.count else { return "" }
        var end = offset
        while end < bytes.count, bytes[end] != 0 { end += 1 }
        let s = String(decoding: UnsafeRawBufferPointer(rebasing: bytes[offset..<end]), as: UTF8.self)
        offset = min(bytes.count, end + 1)
        return s
    }

    /// Length-prefixed (u8) string of the pre-VC 7.0 `_ST` / `_16t` records.
    public mutating func pascalString() -> String {
        guard offset < bytes.count else { return "" }
        let n = Int(bytes[offset])
        let end = min(bytes.count, offset + 1 + n)
        let s = String(decoding: UnsafeRawBufferPointer(rebasing: bytes[(offset + 1)..<end]), as: UTF8.self)
        offset = end
        return s
    }

    /// CodeView numeric leaf: a u16 below 0x8000 is the value itself; otherwise it names the
    /// width of the value that follows (LF_CHAR … LF_UQUADWORD). nil for unsupported encodings.
    public mutating func numeric() -> Int64? {
        guard let tag = read(UInt16.self) else { return nil }
        if tag < 0x8000 { return Int64(tag) }
        switch tag {
        case 0x8000: return read(Int8.self).map(Int64.init)
        case 0x8001: return read(Int16.self).map(Int64.init)
        case 0x8002: return read(UInt16.self).map(Int64.init)
        case 0x8003: return read(Int32.self).map(Int64.init)
        case 0x8004: return read(UInt32.self).map(Int64.init)
        case 0x8009: return read(Int64.self)
        case 0x800a: return read(UInt64.self).map { Int64(bitPattern: $0) }
        default: return nil
        }
    }
}
