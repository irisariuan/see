public import SeeCore
import Foundation

/// Microsoft Cabinet (.cab) reader, enough for symbol-server `.pd_`/`.dl_` files: one cabinet,
/// uncompressed or MSZIP folders. Quantum and LZX folders are reported as unsupported.
public enum Cabinet {
    public struct File: Sendable, Hashable {
        public var name: String
        public var size: Int
        public var folder: Int
        public var offset: Int
    }

    public static func isCabinet(_ bytes: some Collection<UInt8>) -> Bool { bytes.starts(with: Array("MSCF".utf8)) }

    /// The files listed in the cabinet.
    public static func files(_ cab: [UInt8]) throws(SeeError) -> [File] { try parse(cab).files }

    /// Extracts the file named `name` (case-insensitive), or the first file when nil.
    public static func extract(_ cab: [UInt8], name: String? = nil) throws(SeeError) -> (name: String, data: [UInt8]) {
        let p = try parse(cab)
        guard let file = name.flatMap({ n in p.files.first { $0.name.lowercased() == n.lowercased() } }) ?? p.files.first else {
            throw .notFound("the cabinet holds no files")
        }
        guard file.folder < p.folders.count else { throw .malformed("cabinet file \(file.name) names folder \(file.folder) of \(p.folders.count)") }
        let data = try decompress(cab, folder: p.folders[file.folder], dataReserve: p.dataReserve, upTo: file.offset + file.size)
        guard file.offset + file.size <= data.count else { throw .malformed("cabinet folder is shorter than \(file.name)") }
        return (file.name, Array(data[file.offset..<(file.offset + file.size)]))
    }

    // MARK: Parsing

    struct Folder { var start: Int; var blocks: Int; var compression: Int }

    static func parse(_ b: [UInt8]) throws(SeeError) -> (folders: [Folder], files: [File], dataReserve: Int) {
        func u8(_ o: Int) throws(SeeError) -> Int {
            guard o >= 0, o < b.count else { throw .malformed("truncated cabinet") }
            return Int(b[o])
        }
        func u16(_ o: Int) throws(SeeError) -> Int { let lo = try u8(o), hi = try u8(o + 1); return lo | hi << 8 }
        func u32(_ o: Int) throws(SeeError) -> Int { let lo = try u16(o), hi = try u16(o + 2); return lo | hi << 16 }
        func cstr(_ o: inout Int) throws(SeeError) -> String {
            var bytes: [UInt8] = []
            while true {
                let c = try u8(o); o += 1
                if c == 0 { break }
                bytes.append(UInt8(c))
                if bytes.count > 1024 { throw .malformed("cabinet name too long") }
            }
            return String(decoding: bytes, as: UTF8.self)
        }
        guard isCabinet(b), b.count >= 36 else { throw .malformed("not a cabinet (no MSCF signature)") }
        let filesOffset = try u32(16)
        let nFolders = try u16(26), nFiles = try u16(28), flags = try u16(30)
        var o = 36
        var headerReserve = 0, folderReserve = 0, dataReserve = 0
        if flags & 4 != 0 {
            headerReserve = try u16(36); folderReserve = try u8(38); dataReserve = try u8(39)
            o = 40 + headerReserve
        }
        if flags & 1 != 0 { _ = try cstr(&o); _ = try cstr(&o) }
        if flags & 2 != 0 { _ = try cstr(&o); _ = try cstr(&o) }
        var folders: [Folder] = []
        for _ in 0..<nFolders {
            folders.append(Folder(start: try u32(o), blocks: try u16(o + 4), compression: try u16(o + 6)))
            o += 8 + folderReserve
        }
        var files: [File] = []
        o = filesOffset
        for _ in 0..<nFiles {
            let size = try u32(o), offset = try u32(o + 4), folder = try u16(o + 8)
            o += 16
            let name = try cstr(&o)
            // 0xFFFD/0xFFFE/0xFFFF continue from or into another cabinet: not supported.
            files.append(File(name: name, size: size, folder: folder >= 0xfffd ? Int.max : folder, offset: offset))
        }
        return (folders, files, dataReserve)
    }

    static func decompress(_ b: [UInt8], folder: Folder, dataReserve: Int, upTo limit: Int) throws(SeeError) -> [UInt8] {
        let kind = folder.compression & 0xf
        guard kind == 0 || kind == 1 else {
            throw .unsupported("cabinet uses \(kind == 2 ? "Quantum" : kind == 3 ? "LZX" : "type \(kind)") compression; only stored and MSZIP are supported")
        }
        var out: [UInt8] = []
        var o = folder.start
        for _ in 0..<folder.blocks {
            guard o + 8 + dataReserve <= b.count else { throw .malformed("truncated cabinet data block") }
            let cb = Int(b[o + 4]) | Int(b[o + 5]) << 8
            let uncompressed = Int(b[o + 6]) | Int(b[o + 7]) << 8
            let start = o + 8 + dataReserve
            guard start + cb <= b.count else { throw .malformed("truncated cabinet data block") }
            if kind == 0 {
                out.append(contentsOf: b[start..<(start + cb)])
            } else {
                guard cb >= 2, b[start] == 0x43, b[start + 1] == 0x4b else { throw .malformed("MSZIP block without CK signature") }
                let before = out.count
                // MSZIP: each block is a complete deflate stream whose back-references may reach
                // into the previous block's output (32 KiB window).
                try Inflate.inflate(b[(start + 2)..<(start + cb)], into: &out)
                guard out.count - before == uncompressed else { throw .malformed("MSZIP block inflated to \(out.count - before) bytes, expected \(uncompressed)") }
            }
            o = start + cb
            if out.count >= limit { break }
        }
        return out
    }
}

/// Raw DEFLATE (RFC 1951) decoder that appends to an output buffer and lets back-references
/// reach into what is already there (needed by MSZIP).
public enum Inflate {
    struct Huffman {
        var count = [Int](repeating: 0, count: 16)
        var symbol: [Int]
        init(_ lengths: [Int]) {
            symbol = [Int](repeating: 0, count: lengths.count)
            for l in lengths { count[l] += 1 }
            var offs = [Int](repeating: 0, count: 16)
            for len in 1..<15 { offs[len + 1] = offs[len] + count[len] }
            for (sym, l) in lengths.enumerated() where l != 0 {
                symbol[offs[l]] = sym
                offs[l] += 1
            }
        }
    }

    struct Bits {
        let input: ArraySlice<UInt8>
        var pos: Int
        var buf: UInt32 = 0
        var cnt = 0
        init(_ input: ArraySlice<UInt8>) { self.input = input; pos = input.startIndex }

        mutating func bits(_ need: Int) throws(SeeError) -> Int {
            var val = buf
            while cnt < need {
                guard pos < input.endIndex else { throw .malformed("deflate stream ends early") }
                val |= UInt32(input[pos]) << UInt32(cnt)
                pos += 1
                cnt += 8
            }
            buf = need == 32 ? 0 : val >> UInt32(need)
            cnt -= need
            return Int(val & ((1 << UInt32(need)) - 1))
        }

        mutating func decode(_ h: Huffman) throws(SeeError) -> Int {
            var code = 0, first = 0, index = 0
            for len in 1...15 {
                code |= try bits(1)
                let count = h.count[len]
                if code - count < first { return h.symbol[index + (code - first)] }
                index += count
                first += count
                first <<= 1
                code <<= 1
            }
            throw .malformed("invalid deflate Huffman code")
        }
    }

    static let lbase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
    static let lext = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
    static let dbase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
                        6145, 8193, 12289, 16385, 24577]
    static let dext = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
    static let fixedLength = Huffman((0..<288).map { $0 < 144 ? 8 : $0 < 256 ? 9 : $0 < 280 ? 7 : 8 })
    static let fixedDistance = Huffman([Int](repeating: 5, count: 30))
    static let order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]

    /// Inflates one complete raw deflate stream from `input`, appending to `out`.
    public static func inflate(_ input: ArraySlice<UInt8>, into out: inout [UInt8]) throws(SeeError) {
        var s = Bits(input)
        var last = 0
        repeat {
            last = try s.bits(1)
            switch try s.bits(2) {
            case 0:
                s.buf = 0; s.cnt = 0
                guard s.pos + 4 <= input.endIndex else { throw .malformed("deflate stored block ends early") }
                let len = Int(input[s.pos]) | Int(input[s.pos + 1]) << 8
                let nlen = Int(input[s.pos + 2]) | Int(input[s.pos + 3]) << 8
                guard len == (~nlen & 0xffff) else { throw .malformed("deflate stored block length check failed") }
                s.pos += 4
                guard s.pos + len <= input.endIndex else { throw .malformed("deflate stored block ends early") }
                out.append(contentsOf: input[s.pos..<(s.pos + len)])
                s.pos += len
            case 1:
                try codes(&s, fixedLength, fixedDistance, &out)
            case 2:
                let nlen = try s.bits(5) + 257, ndist = try s.bits(5) + 1, ncode = try s.bits(4) + 4
                guard nlen <= 286, ndist <= 30 else { throw .malformed("bad deflate code counts") }
                var lengths = [Int](repeating: 0, count: 19)
                for i in 0..<ncode { lengths[order[i]] = try s.bits(3) }
                let lencode = Huffman(lengths)
                var all: [Int] = []
                while all.count < nlen + ndist {
                    let sym = try s.decode(lencode)
                    if sym < 16 { all.append(sym); continue }
                    var value = 0, repeatCount: Int
                    if sym == 16 {
                        guard let prev = all.last else { throw .malformed("deflate repeat with no previous length") }
                        value = prev
                        repeatCount = 3 + (try s.bits(2))
                    } else if sym == 17 {
                        repeatCount = 3 + (try s.bits(3))
                    } else {
                        repeatCount = 11 + (try s.bits(7))
                    }
                    guard all.count + repeatCount <= nlen + ndist else { throw .malformed("deflate lengths overflow") }
                    all += [Int](repeating: value, count: repeatCount)
                }
                guard all[256] != 0 else { throw .malformed("deflate block has no end code") }
                try codes(&s, Huffman(Array(all[0..<nlen])), Huffman(Array(all[nlen...])), &out)
            default:
                throw .malformed("invalid deflate block type")
            }
        } while last == 0
    }

    static func codes(_ s: inout Bits, _ lencode: Huffman, _ distcode: Huffman, _ out: inout [UInt8]) throws(SeeError) {
        while true {
            var sym = try s.decode(lencode)
            if sym < 256 { out.append(UInt8(sym)); continue }
            if sym == 256 { return }
            sym -= 257
            guard sym < 29 else { throw .malformed("invalid deflate length symbol") }
            let len = lbase[sym] + (try s.bits(lext[sym]))
            let dsym = try s.decode(distcode)
            guard dsym < 30 else { throw .malformed("invalid deflate distance symbol") }
            let dist = dbase[dsym] + (try s.bits(dext[dsym]))
            guard dist <= out.count else { throw .malformed("deflate distance reaches before the output") }
            out.reserveCapacity(out.count + len)
            let from = out.count - dist
            for i in 0..<len { out.append(out[from + i]) }
        }
    }
}
