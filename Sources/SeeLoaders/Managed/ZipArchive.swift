public import SeeCore
import Compression
import Foundation

/// Minimal read-only ZIP reader for JARs and APKs: central directory, stored and deflated
/// entries. No encryption, no multi-disk archives. ZIP64 sizes are accepted when the extra field
/// carries them.
public struct ZipArchive: Sendable {
    public struct Entry: Sendable, Hashable {
        public var name: String
        public var method: UInt16
        public var compressedSize: Int
        public var uncompressedSize: Int
        public var localHeaderOffset: Int
        public var isDirectory: Bool { name.hasSuffix("/") }
    }

    public let entries: [Entry]
    private let data: [UInt8]

    public static func isZip(_ buf: UnsafeRawBufferPointer) -> Bool {
        buf.count >= 22 && buf[0] == 0x50 && buf[1] == 0x4b && (buf[2] == 3 || buf[2] == 5) && (buf[3] == 4 || buf[3] == 6)
    }

    public init(_ buf: UnsafeRawBufferPointer) throws(SeeError) {
        data = Array(buf)
        entries = try Self.readDirectory(data)
    }

    private static func u16(_ d: [UInt8], _ o: Int) -> Int { Int(d[o]) | Int(d[o + 1]) << 8 }
    private static func u32(_ d: [UInt8], _ o: Int) -> Int { u16(d, o) | u16(d, o + 2) << 16 }
    private static func u64(_ d: [UInt8], _ o: Int) -> Int { u32(d, o) | u32(d, o + 4) << 32 }

    private static func readDirectory(_ d: [UInt8]) throws(SeeError) -> [Entry] {
        // End of central directory: last 22..65557 bytes.
        guard d.count >= 22 else { throw .malformed("zip: file too small") }
        var eocd = -1
        var i = d.count - 22
        let floor = max(0, d.count - 22 - 0xffff)
        while i >= floor {
            if d[i] == 0x50, d[i + 1] == 0x4b, d[i + 2] == 5, d[i + 3] == 6 { eocd = i; break }
            i -= 1
        }
        guard eocd >= 0 else { throw .malformed("zip: no end-of-central-directory record") }
        var count = u16(d, eocd + 10)
        var dirOffset = u32(d, eocd + 16)
        // ZIP64 locator just before the EOCD.
        if (count == 0xffff || dirOffset == 0xffff_ffff), eocd >= 20, u32(d, eocd - 20) == 0x07064b50 {
            let rec = u64(d, eocd - 12)
            if rec + 56 <= d.count, u32(d, rec) == 0x06064b50 {
                count = u64(d, rec + 32)
                dirOffset = u64(d, rec + 48)
            }
        }
        var out: [Entry] = []
        out.reserveCapacity(count)
        var p = dirOffset
        for _ in 0..<count {
            guard p + 46 <= d.count, u32(d, p) == 0x02014b50 else { throw .malformed("zip: bad central directory entry at 0x\(String(p, radix: 16))") }
            let method = UInt16(u16(d, p + 10))
            var csize = u32(d, p + 20)
            var usize = u32(d, p + 24)
            let nlen = u16(d, p + 28), xlen = u16(d, p + 30), clen = u16(d, p + 32)
            var local = u32(d, p + 42)
            guard p + 46 + nlen + xlen <= d.count else { throw .malformed("zip: truncated central directory") }
            let name = String(decoding: d[(p + 46)..<(p + 46 + nlen)], as: UTF8.self)
            // ZIP64 extra field (id 1): sizes and offset that overflowed 32 bits, in that order.
            var x = p + 46 + nlen
            let xend = x + xlen
            while x + 4 <= xend {
                let id = u16(d, x), len = u16(d, x + 2)
                if id == 1 {
                    var q = x + 4
                    if usize == 0xffff_ffff, q + 8 <= x + 4 + len { usize = u64(d, q); q += 8 }
                    if csize == 0xffff_ffff, q + 8 <= x + 4 + len { csize = u64(d, q); q += 8 }
                    if local == 0xffff_ffff, q + 8 <= x + 4 + len { local = u64(d, q) }
                }
                x += 4 + len
            }
            out.append(Entry(name: name, method: method, compressedSize: csize, uncompressedSize: usize, localHeaderOffset: local))
            p += 46 + nlen + xlen + clen
        }
        return out
    }

    public func entry(named name: String) -> Entry? { entries.first { $0.name == name } }

    /// The uncompressed bytes of `entry`.
    public func contents(of entry: Entry) throws(SeeError) -> [UInt8] {
        let d = data
        let h = entry.localHeaderOffset
        guard h + 30 <= d.count, Self.u32(d, h) == 0x04034b50 else { throw .malformed("zip: bad local header for \(entry.name)") }
        let start = h + 30 + Self.u16(d, h + 26) + Self.u16(d, h + 28)
        guard start + entry.compressedSize <= d.count else { throw .malformed("zip: \(entry.name) runs past the end of the archive") }
        let raw = d[start..<(start + entry.compressedSize)]
        switch entry.method {
        case 0:
            return Array(raw)
        case 8:
            if entry.uncompressedSize == 0 { return [] }
            var out = [UInt8](repeating: 0, count: entry.uncompressedSize)
            let n = raw.withUnsafeBufferPointer { src in
                out.withUnsafeMutableBufferPointer { dst in
                    // COMPRESSION_ZLIB is raw DEFLATE (RFC 1951), which is what ZIP stores.
                    compression_decode_buffer(dst.baseAddress!, dst.count, src.baseAddress!, src.count, nil, COMPRESSION_ZLIB)
                }
            }
            guard n == entry.uncompressedSize else { throw .malformed("zip: could not inflate \(entry.name) (\(n) of \(entry.uncompressedSize) bytes)") }
            return out
        default:
            throw .unsupported("zip: \(entry.name) uses compression method \(entry.method); only stored and deflate are supported")
        }
    }
}
