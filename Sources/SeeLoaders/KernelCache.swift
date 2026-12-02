public import SeeCore
public import Foundation
import Compression

// Apple kernel caches: IMG4/IM4P containers (LZFSE or LZSS compressed payloads) and
// MH_FILESET kernel collections, whose entries (the kernel and each kext) are Mach-O images
// sharing one file, one __LINKEDIT and one set of chained fixups.

/// An IMG4 or bare IM4P container (`kernelcache`, `*.im4p`).
public struct IM4P: Sendable {
    /// Four-character payload type ("krnl", "rkrn", "dtre", …).
    public var type: String
    public var description: String
    /// Payload compression as stored: "lzfse", "lzss" or "none".
    public var compression: String
    public var encrypted: Bool
    public var payloadOffset: Int
    public var payloadSize: Int

    // MARK: DER

    struct DER {
        let buf: UnsafeRawBufferPointer
        /// (tag, content start, content length) at `off`.
        func element(at off: Int) -> (tag: UInt8, start: Int, length: Int)? {
            guard off + 2 <= buf.count else { return nil }
            let tag = buf[off]
            var len = Int(buf[off + 1])
            var p = off + 2
            if len & 0x80 != 0 {
                let n = len & 0x7f
                guard n >= 1, n <= 4, p + n <= buf.count else { return nil }
                len = 0
                for i in 0..<n { len = len << 8 | Int(buf[p + i]) }
                p += n
            }
            guard p + len <= buf.count else { return nil }
            return (tag, p, len)
        }
        func string(_ e: (tag: UInt8, start: Int, length: Int)) -> String {
            String(decoding: buf[e.start..<(e.start + e.length)], as: UTF8.self)
        }
    }

    public static func isContainer(_ buf: UnsafeRawBufferPointer) -> Bool { (try? parse(buf)) != nil }

    public static func parse(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> IM4P {
        let der = DER(buf: buf)
        guard let outer = der.element(at: 0), outer.tag == 0x30,
              let first = der.element(at: outer.start), first.tag == 0x16 else { throw .malformed("not an IMG4/IM4P container") }
        var seq = outer
        if der.string(first) == "IMG4" {
            guard let inner = der.element(at: first.start + first.length), inner.tag == 0x30 else { throw .malformed("IMG4 without an IM4P payload") }
            seq = inner
        }
        guard let magic = der.element(at: seq.start), magic.tag == 0x16, der.string(magic) == "IM4P",
              let type = der.element(at: magic.start + magic.length), type.tag == 0x16,
              let desc = der.element(at: type.start + type.length), desc.tag == 0x16,
              let data = der.element(at: desc.start + desc.length), data.tag == 0x04 else {
            throw .malformed("malformed IM4P sequence")
        }
        var encrypted = false
        var next = data.start + data.length
        let end = seq.start + seq.length
        while next < end, let e = der.element(at: next) {
            if e.tag == 0x04 { encrypted = true } // KBAG
            next = e.start + e.length
        }
        let head = Array(buf[data.start..<min(data.start + 8, data.start + data.length)])
        let compression: String
        if head.starts(with: Array("bvx".utf8)) { compression = "lzfse" }
        else if head.starts(with: Array("complzss".utf8)) { compression = "lzss" }
        else { compression = "none" }
        return IM4P(type: der.string(type), description: der.string(desc), compression: compression,
                    encrypted: encrypted && compression == "none", payloadOffset: data.start, payloadSize: data.length)
    }

    /// The decompressed payload.
    public func payload(of buf: UnsafeRawBufferPointer) throws(SeeError) -> [UInt8] {
        let raw = UnsafeRawBufferPointer(rebasing: buf[payloadOffset..<(payloadOffset + payloadSize)])
        switch compression {
        case "lzfse": return try Self.lzfse(raw)
        case "lzss": return try Self.lzss(raw)
        default:
            if encrypted { throw .unsupported("the IM4P '\(type)' payload is encrypted (it has a KBAG); decrypt it first") }
            return Array(raw)
        }
    }

    static func lzfse(_ src: UnsafeRawBufferPointer) throws(SeeError) -> [UInt8] {
        var stream = compression_stream(dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!, dst_size: 0,
                                        src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!, src_size: 0, state: nil)
        guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_LZFSE) == COMPRESSION_STATUS_OK else {
            throw .engine("cannot initialise the LZFSE decoder")
        }
        defer { compression_stream_destroy(&stream) }
        var out: [UInt8] = []
        out.reserveCapacity(src.count * 3)
        let chunk = 1 << 20
        let tmp = UnsafeMutablePointer<UInt8>.allocate(capacity: chunk)
        defer { tmp.deallocate() }
        stream.src_ptr = src.baseAddress!.assumingMemoryBound(to: UInt8.self)
        stream.src_size = src.count
        while true {
            stream.dst_ptr = tmp
            stream.dst_size = chunk
            let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
            out.append(contentsOf: UnsafeBufferPointer(start: tmp, count: chunk - stream.dst_size))
            if status == COMPRESSION_STATUS_END { break }
            guard status == COMPRESSION_STATUS_OK else { throw .malformed("LZFSE payload is corrupt") }
            if stream.src_size == 0, stream.dst_size == chunk { break }
        }
        guard !out.isEmpty else { throw .malformed("LZFSE payload decompressed to nothing") }
        return out
    }

    /// Apple's `complzss` (LZSS with a 4 KB window, 18-byte matches, window preset to spaces).
    static func lzss(_ src: UnsafeRawBufferPointer) throws(SeeError) -> [UInt8] {
        guard src.count > 0x180 else { throw .malformed("LZSS payload is truncated") }
        let r = ByteReader(src, bigEndian: true)
        let outSize = Int(try r.peek(UInt32.self, at: 12))
        let inSize = Int(try r.peek(UInt32.self, at: 16))
        let n = 4096, f = 18, threshold = 2
        var window = [UInt8](repeating: 0x20, count: n + f - 1)
        var out: [UInt8] = []
        out.reserveCapacity(outSize)
        var w = n - f
        var i = 0x180
        let end = min(src.count, 0x180 + inSize)
        var flags = 0
        while i < end, out.count < outSize {
            flags >>= 1
            if flags & 0x100 == 0 {
                flags = Int(src[i]) | 0xff00
                i += 1
                guard i < end else { break }
            }
            if flags & 1 != 0 {
                let c = src[i]; i += 1
                out.append(c)
                window[w] = c
                w = (w + 1) & (n - 1)
            } else {
                guard i + 1 < end else { break }
                let lo = Int(src[i]), hi = Int(src[i + 1]); i += 2
                let pos = lo | (hi & 0xf0) << 4
                let len = (hi & 0x0f) + threshold
                for k in 0...len {
                    let c = window[(pos + k) & (n - 1)]
                    out.append(c)
                    window[w] = c
                    w = (w + 1) & (n - 1)
                }
            }
        }
        guard !out.isEmpty else { throw .malformed("LZSS payload decompressed to nothing") }
        return out
    }
}

/// An MH_FILESET kernel collection.
public enum Fileset {
    public struct Entry: Sendable, Hashable {
        public var id: String
        public var vmaddr: Address
        public var fileOffset: Int
    }

    static let MH_FILESET: UInt32 = 12
    static let LC_FILESET_ENTRY: UInt32 = 0x8000_0035

    public static func isFileset(_ buf: UnsafeRawBufferPointer) -> Bool {
        let r = ByteReader(buf)
        return (try? r.peek(UInt32.self, at: 0)) == 0xfeedfacf && (try? r.peek(UInt32.self, at: 12)) == MH_FILESET
    }

    public static func entries(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> [Entry] {
        guard isFileset(buf) else { throw .malformed("not an MH_FILESET Mach-O") }
        let r = ByteReader(buf)
        let ncmds = Int(try r.peek(UInt32.self, at: 16))
        var off = 32
        var out: [Entry] = []
        for _ in 0..<ncmds {
            let cmd = try r.peek(UInt32.self, at: off), size = Int(try r.peek(UInt32.self, at: off + 4))
            guard size >= 8 else { throw .malformed("bad load command in fileset header") }
            if cmd == LC_FILESET_ENTRY {
                let vm = try r.peek(UInt64.self, at: off + 8), fo = try r.peek(UInt64.self, at: off + 16)
                let nameOff = Int(try r.peek(UInt32.self, at: off + 24))
                out.append(Entry(id: r.cString(at: off + nameOff, limit: size - nameOff) ?? "?", vmaddr: vm, fileOffset: Int(fo)))
            }
            off += size
        }
        return out
    }

    public static func members(_ buf: UnsafeRawBufferPointer) throws(SeeError) -> [ContainerMember] {
        let list = try entries(buf)
        let sorted = list.map(\.fileOffset).sorted() + [buf.count]
        return list.map { e in
            let next = sorted.first { $0 > e.fileOffset } ?? buf.count
            return ContainerMember(name: e.id, kind: e.id == "com.apple.kernel" ? "kernel" : "kext", format: "mach-o",
                                   size: next - e.fileOffset, offset: e.fileOffset, address: e.vmaddr, loadable: true)
        }
    }

    /// Finds an entry by bundle id: exact, case-insensitive, or a unique suffix after a dot.
    public static func find(_ name: String, in list: [Entry]) throws(SeeError) -> Entry {
        if let e = list.first(where: { $0.id == name }) { return e }
        let l = name.lowercased()
        if let e = list.first(where: { $0.id.lowercased() == l }) { return e }
        let hits = list.filter { $0.id.lowercased().hasSuffix("." + l) || $0.id.lowercased().hasSuffix(l) }
        if hits.count == 1 { return hits[0] }
        if hits.isEmpty { throw .notFound("no fileset entry matches '\(name)' (\(list.count) entries; list them with list_members)") }
        throw .invalidArgument(field: "member", message: "'\(name)' matches \(hits.count) entries: \(hits.prefix(8).map(\.id).joined(separator: ", "))")
    }

    /// Loads one entry: its own load commands and symbols, with the collection's chained
    /// fixups (kernel-cache pointer formats) applied.
    static func load(file: MappedFile, entry: Entry) throws(SeeError) -> LoadedImage {
        let buf = file.bytes
        let r = ByteReader(buf)
        let cputype = try r.peek(UInt32.self, at: entry.fileOffset + 4), sub = try r.peek(UInt32.self, at: entry.fileOffset + 8)
        guard let arch = MachOLoader.arch(cputype: cputype, subtype: sub) else {
            throw .unsupported(String(format: "fileset entry CPU type 0x%x is not supported", cputype))
        }
        let fixups = collectionFixups(buf)
        let image = try MachOLoader.parse(file: file, slice: .init(offset: 0, size: file.size, arch: arch),
                                          headerOffset: entry.fileOffset, extraFixups: fixups)
        return image
    }

    /// Chained fixups declared by the collection's own header (they cover every entry).
    static func collectionFixups(_ buf: UnsafeRawBufferPointer) -> [Address: Fixup] {
        let r = ByteReader(buf)
        guard let ncmds: UInt32 = try? r.peek(UInt32.self, at: 16) else { return [:] }
        var segments: [Segment] = []
        var chained: (Int, Int)?
        var off = 32
        for _ in 0..<ncmds {
            guard let cmd: UInt32 = try? r.peek(UInt32.self, at: off), let size: UInt32 = try? r.peek(UInt32.self, at: off + 4), size >= 8 else { break }
            if cmd == MachOLoader.LC_SEGMENT_64,
               let vm: UInt64 = try? r.peek(UInt64.self, at: off + 24), let vs: UInt64 = try? r.peek(UInt64.self, at: off + 32),
               let fo: UInt64 = try? r.peek(UInt64.self, at: off + 40), let fs: UInt64 = try? r.peek(UInt64.self, at: off + 48) {
                segments.append(Segment(name: r.fixedString(at: off + 8, length: 16), vmaddr: vm, vmsize: vs, fileOffset: fo, fileSize: fs, protection: [.read]))
            } else if cmd == MachOLoader.LC_DYLD_CHAINED_FIXUPS,
                      let o: UInt32 = try? r.peek(UInt32.self, at: off + 8), let s: UInt32 = try? r.peek(UInt32.self, at: off + 12) {
                chained = (Int(o), Int(s))
            }
            off += Int(size)
        }
        guard let (o, s) = chained else { return [:] }
        let base = segments.first { $0.fileOffset == 0 && $0.fileSize > 0 }?.vmaddr ?? segments.first?.vmaddr ?? 0
        var fixups: [Address: Fixup] = [:]
        var importLibraries: [String: String] = [:]
        MachOLoader.parseChainedFixups(buf: buf, off: o, size: s, segments: segments, imageBase: base, libraries: [],
                                       intern: { _ in 0 }, importLibraries: &importLibraries, fixups: &fixups)
        return fixups
    }
}
