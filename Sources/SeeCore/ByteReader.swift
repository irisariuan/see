/// Bounds-checked little/big-endian reader over a borrowed buffer. Zero-copy; values are loaded
/// unaligned straight from the mapping. Never traps: out-of-range reads throw `.malformed`.
public struct ByteReader {
    public let buffer: UnsafeRawBufferPointer
    public var offset: Int
    public var bigEndian: Bool

    public init(_ buffer: UnsafeRawBufferPointer, offset: Int = 0, bigEndian: Bool = false) {
        self.buffer = buffer
        self.offset = offset
        self.bigEndian = bigEndian
    }

    public var remaining: Int { buffer.count - offset }

    @inlinable
    public func peek<T: FixedWidthInteger>(_: T.Type, at off: Int) throws(SeeError) -> T {
        guard off >= 0, off <= buffer.count - MemoryLayout<T>.size else {
            throw .malformed("read of \(MemoryLayout<T>.size) bytes at offset \(off) beyond \(buffer.count)")
        }
        let v = buffer.loadUnaligned(fromByteOffset: off, as: T.self)
        return bigEndian ? T(bigEndian: v) : T(littleEndian: v)
    }

    @inlinable
    public mutating func read<T: FixedWidthInteger>(_ t: T.Type) throws(SeeError) -> T {
        let v = try peek(t, at: offset)
        offset += MemoryLayout<T>.size
        return v
    }

    public mutating func skip(_ n: Int) throws(SeeError) {
        guard n >= 0, offset + n <= buffer.count else { throw .malformed("skip beyond end") }
        offset += n
    }

    public mutating func uleb128() throws(SeeError) -> UInt64 {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while true {
            let b: UInt8 = try read(UInt8.self)
            if shift < 64 { result |= UInt64(b & 0x7f) << shift }
            if b & 0x80 == 0 { break }
            shift += 7
        }
        return result
    }

    public mutating func sleb128() throws(SeeError) -> Int64 {
        var result: Int64 = 0
        var shift: Int64 = 0
        var b: UInt8 = 0
        repeat {
            b = try read(UInt8.self)
            if shift < 64 { result |= Int64(b & 0x7f) << shift }
            shift += 7
        } while b & 0x80 != 0
        if shift < 64, b & 0x40 != 0 { result |= -(Int64(1) << shift) }
        return result
    }

    /// NUL-terminated string starting at `off` (bounded by `limit` bytes).
    public func cString(at off: Int, limit: Int = 4096) -> String? {
        guard off >= 0, off < buffer.count else { return nil }
        let end = min(buffer.count, off + limit)
        var i = off
        while i < end, buffer[i] != 0 { i += 1 }
        return String(decoding: UnsafeRawBufferPointer(rebasing: buffer[off..<i]), as: UTF8.self)
    }

    /// Fixed-size, NUL-padded string field (e.g. segment names).
    public func fixedString(at off: Int, length: Int) -> String {
        guard off >= 0, off + length <= buffer.count else { return "" }
        var end = off
        while end < off + length, buffer[end] != 0 { end += 1 }
        return String(decoding: UnsafeRawBufferPointer(rebasing: buffer[off..<end]), as: UTF8.self)
    }
}
