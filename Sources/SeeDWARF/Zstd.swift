// A Zstandard (RFC 8878) decoder for compressed debug sections (`SHF_COMPRESSED` with
// `ELFCOMPRESS_ZSTD`). Apple's Compression framework has no zstd, so this is a small,
// self-contained implementation: frames, raw/RLE/compressed blocks, Huffman literals and
// FSE-coded sequences with repeat offsets. Dictionaries are not supported (debug sections
// never use them). Every read is bounds-checked; malformed input throws.

enum ZstdError: Error { case malformed(String) }

enum Zstd {
    /// Decompresses every frame in `src`. `expectedSize` (when known) reserves capacity and
    /// bounds the output.
    static func decompress(_ src: [UInt8], expectedSize: Int? = nil) throws(ZstdError) -> [UInt8] {
        var out: [UInt8] = []
        if let n = expectedSize { out.reserveCapacity(n) }
        let limit = expectedSize ?? Int.max
        var pos = 0
        while pos + 4 <= src.count {
            let magic = UInt32(src[pos]) | UInt32(src[pos + 1]) << 8 | UInt32(src[pos + 2]) << 16 | UInt32(src[pos + 3]) << 24
            if magic & 0xffff_fff0 == 0x184d_2a50 { // skippable frame
                guard pos + 8 <= src.count else { throw .malformed("truncated skippable frame") }
                let n = Int(UInt32(src[pos + 4]) | UInt32(src[pos + 5]) << 8 | UInt32(src[pos + 6]) << 16 | UInt32(src[pos + 7]) << 24)
                pos += 8 + n
                continue
            }
            guard magic == 0xfd2f_b528 else { throw .malformed("bad zstd magic") }
            var frame = FrameDecoder(src: src, pos: pos + 4, limit: limit)
            try frame.run(into: &out)
            pos = frame.pos
        }
        return out
    }

    // MARK: Tables from RFC 8878

    static let llBase: [UInt32] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
                                   128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536]
    static let llBits: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
                                  13, 14, 15, 16]
    static let mlBase: [UInt32] = (0..<32).map { UInt32($0 + 3) } + [35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
                                                                    4099, 8195, 16387, 32771, 65539]
    static let mlBits: [UInt8] = [UInt8](repeating: 0, count: 32) + [1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    static let llDefault: [Int16] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
                                     -1, -1, -1, -1]
    static let mlDefault: [Int16] = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                     1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1]
    static let ofDefault: [Int16] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1]

    @inline(__always) static func highBit(_ v: UInt32) -> Int { 31 - v.leadingZeroBitCount }
}

/// Bits read from the end of a buffer towards its start (zstd's backward bitstream). Reading
/// past the start yields zero bits; `overflowed` tells when that happened.
struct ZstdBackwardBits {
    let src: [UInt8]
    let start: Int
    /// Bit position (from `start`) of the next unread bit plus one.
    var offset: Int

    init(_ src: [UInt8], start: Int, end: Int) throws(ZstdError) {
        guard end > start, end <= src.count else { throw .malformed("empty bitstream") }
        let last = src[end - 1]
        guard last != 0 else { throw .malformed("bitstream without end marker") }
        self.src = src
        self.start = start
        offset = (end - start - 1) * 8 + Zstd.highBit(UInt32(last))
    }

    var overflowed: Bool { offset < 0 }

    @inline(__always) mutating func read(_ n: Int) -> UInt64 {
        guard n > 0 else { return 0 }
        offset -= n
        var lo = offset, count = n
        var shiftIn = 0
        if lo < 0 { shiftIn = -lo; count += lo; lo = 0 }
        guard count > 0 else { return 0 }
        var v: UInt64 = 0
        var got = 0
        var bit = lo
        while got < count {
            let byte = src[start + bit >> 3]
            let inByte = bit & 7
            let take = min(8 - inByte, count - got)
            v |= UInt64((byte >> UInt8(inByte)) & UInt8((1 << take) - 1)) << UInt64(got)
            got += take
            bit += take
        }
        return v << UInt64(shiftIn)
    }
}

/// An FSE decoding table.
struct FSETable {
    var symbol: [UInt8] = []
    var nbBits: [UInt8] = []
    var baseline: [UInt16] = []
    var accuracyLog = 0

    static func build(_ counts: [Int16], accuracyLog al: Int) throws(ZstdError) -> FSETable {
        let size = 1 << al
        var t = FSETable(symbol: .init(repeating: 0, count: size), nbBits: .init(repeating: 0, count: size),
                         baseline: .init(repeating: 0, count: size), accuracyLog: al)
        var high = size - 1
        var next = [UInt32](repeating: 0, count: counts.count)
        for (s, c) in counts.enumerated() where c == -1 {
            t.symbol[high] = UInt8(s)
            high -= 1
            next[s] = 1
        }
        let step = (size >> 1) + (size >> 3) + 3
        let mask = size - 1
        var pos = 0
        for (s, c) in counts.enumerated() where c > 0 {
            next[s] = UInt32(c)
            for _ in 0..<Int(c) {
                t.symbol[pos] = UInt8(s)
                repeat { pos = (pos + step) & mask } while pos > high
            }
        }
        guard pos == 0 else { throw .malformed("FSE table spread did not close") }
        for u in 0..<size {
            let s = Int(t.symbol[u])
            let n = next[s]
            next[s] += 1
            let bits = al - Zstd.highBit(n)
            t.nbBits[u] = UInt8(bits)
            t.baseline[u] = UInt16((Int(n) << bits) - size)
        }
        return t
    }

    static func rle(_ symbol: UInt8) -> FSETable {
        FSETable(symbol: [symbol], nbBits: [0], baseline: [0], accuracyLog: 0)
    }

    /// Reads a table description (normalized counts) starting at `pos`; returns the table and
    /// the position after it.
    static func read(_ src: [UInt8], at pos: Int, end: Int, maxLog: Int, maxSymbol: Int) throws(ZstdError) -> (FSETable, Int) {
        var bitPos = pos * 8
        func bits(_ n: Int) throws(ZstdError) -> Int {
            var v = 0
            for i in 0..<n {
                let b = bitPos + i
                guard b >> 3 < end else { throw .malformed("truncated FSE table") }
                v |= Int((src[b >> 3] >> UInt8(b & 7)) & 1) << i
            }
            bitPos += n
            return v
        }
        let al = try bits(4) + 5
        guard al <= maxLog else { throw .malformed("FSE accuracy log \(al) too large") }
        var remaining = 1 << al
        var counts: [Int16] = []
        while remaining > 0 && counts.count <= maxSymbol {
            let nb = Zstd.highBit(UInt32(remaining + 1)) + 1
            var val = try bits(nb)
            let lowerMask = (1 << (nb - 1)) - 1
            let threshold = (1 << nb) - 1 - (remaining + 1)
            if val & lowerMask < threshold {
                bitPos -= 1
                val &= lowerMask
            } else if val > lowerMask {
                val -= threshold
            }
            let p = Int16(val - 1)
            remaining -= p < 0 ? -Int(p) : Int(p)
            counts.append(p)
            if p == 0 {
                var rep = try bits(2)
                while true {
                    for _ in 0..<rep where counts.count <= maxSymbol { counts.append(0) }
                    if rep == 3 { rep = try bits(2) } else { break }
                }
            }
        }
        guard remaining == 0, counts.count <= maxSymbol + 1 else { throw .malformed("bad FSE table description") }
        return (try build(counts, accuracyLog: al), (bitPos + 7) / 8)
    }

    @inline(__always) func initState(_ br: inout ZstdBackwardBits) -> Int { Int(br.read(accuracyLog)) }
    @inline(__always) func update(_ state: inout Int, _ br: inout ZstdBackwardBits) {
        state = Int(baseline[state]) + Int(br.read(Int(nbBits[state])))
    }
}

/// A Huffman decoding table for literals.
struct HuffmanTable {
    var symbols: [UInt8] = []
    var bits: [UInt8] = []
    var maxBits = 0

    static func fromWeights(_ w: [UInt8]) throws(ZstdError) -> HuffmanTable {
        guard !w.isEmpty, w.count < 256 else { throw .malformed("bad Huffman weight count") }
        var weights = w
        var sum: UInt32 = 0
        for x in weights {
            guard x <= 11 else { throw .malformed("Huffman weight too large") }
            if x > 0 { sum += 1 << (x - 1) }
        }
        guard sum > 0 else { throw .malformed("all Huffman weights zero") }
        let maxBits = Zstd.highBit(sum) + 1
        let leftover = (UInt32(1) << maxBits) - sum
        guard leftover & (leftover - 1) == 0 else { throw .malformed("Huffman weights do not sum to a power of two") }
        weights.append(UInt8(Zstd.highBit(leftover) + 1))
        guard maxBits <= 11 else { throw .malformed("Huffman code too long") }
        var nb = [Int](repeating: 0, count: weights.count)
        var rankCount = [Int](repeating: 0, count: maxBits + 2)
        for (i, x) in weights.enumerated() where x > 0 {
            nb[i] = maxBits + 1 - Int(x)
            rankCount[nb[i]] += 1
        }
        let size = 1 << maxBits
        var t = HuffmanTable(symbols: .init(repeating: 0, count: size), bits: .init(repeating: 0, count: size), maxBits: maxBits)
        var rankIdx = [Int](repeating: 0, count: maxBits + 2)
        rankIdx[maxBits] = 0
        var i = maxBits
        while i >= 1 {
            rankIdx[i - 1] = rankIdx[i] + rankCount[i] * (1 << (maxBits - i))
            guard rankIdx[i - 1] <= size else { throw .malformed("Huffman table overflow") }
            for k in rankIdx[i]..<rankIdx[i - 1] { t.bits[k] = UInt8(i) }
            i -= 1
        }
        for (s, b) in nb.enumerated() where b != 0 {
            let len = 1 << (maxBits - b)
            let code = rankIdx[b]
            guard code + len <= size else { throw .malformed("Huffman table overflow") }
            for k in code..<(code + len) { t.symbols[k] = UInt8(s) }
            rankIdx[b] += len
        }
        return t
    }

    /// Reads a tree description at `pos`; returns the table and the position after it.
    static func read(_ src: [UInt8], at pos: Int, end: Int) throws(ZstdError) -> (HuffmanTable, Int) {
        guard pos < end else { throw .malformed("truncated Huffman tree") }
        let header = Int(src[pos])
        var weights: [UInt8] = []
        if header >= 128 {
            let n = header - 127
            let bytes = (n + 1) / 2
            guard pos + 1 + bytes <= end else { throw .malformed("truncated Huffman weights") }
            for i in 0..<n {
                let b = src[pos + 1 + i / 2]
                weights.append(i % 2 == 0 ? b >> 4 : b & 0xf)
            }
            return (try fromWeights(weights), pos + 1 + bytes)
        }
        let cEnd = pos + 1 + header
        guard cEnd <= end, header > 0 else { throw .malformed("truncated Huffman weights") }
        let (fse, streamStart) = try FSETable.read(src, at: pos + 1, end: cEnd, maxLog: 6, maxSymbol: 255)
        var br = try ZstdBackwardBits(src, start: streamStart, end: cEnd)
        var s1 = fse.initState(&br), s2 = fse.initState(&br)
        while weights.count < 255 {
            weights.append(fse.symbol[s1])
            fse.update(&s1, &br)
            if br.overflowed { weights.append(fse.symbol[s2]); break }
            weights.append(fse.symbol[s2])
            fse.update(&s2, &br)
            if br.overflowed { weights.append(fse.symbol[s1]); break }
        }
        return (try fromWeights(weights), cEnd)
    }

    func decodeStream(_ src: [UInt8], start: Int, end: Int, count: Int, into out: inout [UInt8]) throws(ZstdError) {
        var br = try ZstdBackwardBits(src, start: start, end: end)
        let mask = (1 << maxBits) - 1
        var state = Int(br.read(maxBits))
        for _ in 0..<count {
            out.append(symbols[state])
            let b = Int(bits[state])
            state = ((state << b) + Int(br.read(b))) & mask
        }
        guard br.offset == -maxBits || br.offset >= -maxBits else { throw .malformed("Huffman stream overrun") }
    }
}

/// Decodes one frame.
struct FrameDecoder {
    let src: [UInt8]
    var pos: Int
    let limit: Int
    var huffman: HuffmanTable?
    var ll: FSETable?, of: FSETable?, ml: FSETable?
    var reps: (Int, Int, Int) = (1, 4, 8)
    var frameStart = 0

    init(src: [UInt8], pos: Int, limit: Int) {
        self.src = src
        self.pos = pos
        self.limit = limit
    }

    mutating func byte() throws(ZstdError) -> UInt8 {
        guard pos < src.count else { throw .malformed("truncated frame") }
        defer { pos += 1 }
        return src[pos]
    }

    mutating func run(into out: inout [UInt8]) throws(ZstdError) {
        frameStart = out.count
        let fhd = try byte()
        let fcsFlag = Int(fhd >> 6), single = fhd & 0x20 != 0, checksum = fhd & 4 != 0, dictFlag = Int(fhd & 3)
        guard fhd & 8 == 0 else { throw .malformed("reserved frame header bit set") }
        if !single { _ = try byte() } // window descriptor
        let dictBytes = [0, 1, 2, 4][dictFlag]
        var dictID = 0
        for i in 0..<dictBytes { dictID |= Int(try byte()) << (8 * i) }
        guard dictID == 0 else { throw .malformed("zstd dictionaries are not supported") }
        let fcsBytes = fcsFlag == 0 ? (single ? 1 : 0) : [0, 2, 4, 8][fcsFlag]
        pos += fcsBytes
        guard pos <= src.count else { throw .malformed("truncated frame header") }
        while true {
            guard pos + 3 <= src.count else { throw .malformed("truncated block header") }
            let h = Int(src[pos]) | Int(src[pos + 1]) << 8 | Int(src[pos + 2]) << 16
            pos += 3
            let last = h & 1 != 0, type = (h >> 1) & 3, size = h >> 3
            switch type {
            case 0:
                guard pos + size <= src.count, out.count + size <= limit else { throw .malformed("raw block overruns") }
                out.append(contentsOf: src[pos..<(pos + size)])
                pos += size
            case 1:
                guard pos < src.count, out.count + size <= limit else { throw .malformed("RLE block overruns") }
                out.append(contentsOf: repeatElement(src[pos], count: size))
                pos += 1
            case 2:
                guard pos + size <= src.count else { throw .malformed("compressed block overruns") }
                try block(end: pos + size, into: &out)
                pos += size
            default: throw .malformed("reserved block type")
            }
            if last { break }
        }
        if checksum { pos += 4 }
    }

    // MARK: Blocks

    mutating func block(end: Int, into out: inout [UInt8]) throws(ZstdError) {
        var p = pos
        let literals = try readLiterals(&p, end: end)
        try sequences(literals, at: p, end: end, into: &out)
    }

    mutating func readLiterals(_ p: inout Int, end: Int) throws(ZstdError) -> [UInt8] {
        guard p < end else { throw .malformed("truncated literals header") }
        let b0 = Int(src[p])
        let type = b0 & 3, sf = (b0 >> 2) & 3
        func at(_ i: Int) throws(ZstdError) -> Int {
            guard p + i < end else { throw .malformed("truncated literals header") }
            return Int(src[p + i])
        }
        if type == 0 || type == 1 {
            var regen: Int
            switch sf {
            case 0, 2: regen = b0 >> 3; p += 1
            case 1: regen = (b0 >> 4) + (try at(1) << 4); p += 2
            default: regen = (b0 >> 4) + (try at(1) << 4) + (try at(2) << 12); p += 3
            }
            if type == 0 {
                guard p + regen <= end else { throw .malformed("raw literals overrun") }
                defer { p += regen }
                return Array(src[p..<(p + regen)])
            }
            guard p < end else { throw .malformed("RLE literals overrun") }
            defer { p += 1 }
            return [UInt8](repeating: src[p], count: regen)
        }
        var regen: Int, comp: Int, streams = 4
        switch sf {
        case 0, 1:
            let h = b0 | (try at(1) << 8) | (try at(2) << 16)
            regen = (h >> 4) & 0x3ff; comp = (h >> 14) & 0x3ff; p += 3
            if sf == 0 { streams = 1 }
        case 2:
            let h = b0 | (try at(1) << 8) | (try at(2) << 16) | (try at(3) << 24)
            regen = (h >> 4) & 0x3fff; comp = (h >> 18) & 0x3fff; p += 4
        default:
            let h = b0 | (try at(1) << 8) | (try at(2) << 16) | (try at(3) << 24) | (try at(4) << 32)
            regen = (h >> 4) & 0x3ffff; comp = (h >> 22) & 0x3ffff; p += 5
        }
        let cEnd = p + comp
        guard cEnd <= end else { throw .malformed("compressed literals overrun") }
        var q = p
        if type == 2 {
            let (t, next) = try HuffmanTable.read(src, at: q, end: cEnd)
            huffman = t
            q = next
        }
        guard let h = huffman else { throw .malformed("treeless literals without a previous table") }
        var lit: [UInt8] = []
        lit.reserveCapacity(regen)
        if streams == 1 {
            try h.decodeStream(src, start: q, end: cEnd, count: regen, into: &lit)
        } else {
            guard q + 6 <= cEnd else { throw .malformed("truncated jump table") }
            let s1 = Int(src[q]) | Int(src[q + 1]) << 8, s2 = Int(src[q + 2]) | Int(src[q + 3]) << 8, s3 = Int(src[q + 4]) | Int(src[q + 5]) << 8
            let a = q + 6, b = a + s1, c = b + s2, d = c + s3
            guard d <= cEnd else { throw .malformed("bad jump table") }
            let each = (regen + 3) / 4
            guard regen >= 3 * each else { throw .malformed("bad literal stream sizes") }
            try h.decodeStream(src, start: a, end: b, count: each, into: &lit)
            try h.decodeStream(src, start: b, end: c, count: each, into: &lit)
            try h.decodeStream(src, start: c, end: d, count: each, into: &lit)
            try h.decodeStream(src, start: d, end: cEnd, count: regen - 3 * each, into: &lit)
        }
        p = cEnd
        return lit
    }

    mutating func table(mode: Int, _ p: inout Int, end: Int, defaults: [Int16], defaultLog: Int, maxLog: Int, maxSymbol: Int,
                        previous: FSETable?) throws(ZstdError) -> FSETable {
        switch mode {
        case 0: return try FSETable.build(defaults, accuracyLog: defaultLog)
        case 1:
            guard p < end else { throw .malformed("truncated RLE table") }
            defer { p += 1 }
            return FSETable.rle(src[p])
        case 2:
            let (t, next) = try FSETable.read(src, at: p, end: end, maxLog: maxLog, maxSymbol: maxSymbol)
            p = next
            return t
        default:
            guard let previous else { throw .malformed("repeat table without a previous one") }
            return previous
        }
    }

    mutating func sequences(_ literals: [UInt8], at start: Int, end: Int, into out: inout [UInt8]) throws(ZstdError) {
        var p = start
        guard p < end else { throw .malformed("truncated sequences header") }
        var nbSeq = Int(src[p]); p += 1
        if nbSeq >= 128 {
            guard p < end else { throw .malformed("truncated sequences header") }
            if nbSeq < 255 { nbSeq = ((nbSeq - 128) << 8) + Int(src[p]); p += 1 } else {
                guard p + 1 < end else { throw .malformed("truncated sequences header") }
                nbSeq = Int(src[p]) + (Int(src[p + 1]) << 8) + 0x7f00; p += 2
            }
        }
        if nbSeq == 0 {
            guard out.count + literals.count <= limit else { throw .malformed("output too large") }
            out.append(contentsOf: literals)
            return
        }
        guard p < end else { throw .malformed("truncated sequences header") }
        let modes = Int(src[p]); p += 1
        guard modes & 3 == 0 else { throw .malformed("reserved sequence mode bits") }
        ll = try table(mode: modes >> 6, &p, end: end, defaults: Zstd.llDefault, defaultLog: 6, maxLog: 9, maxSymbol: 35, previous: ll)
        of = try table(mode: (modes >> 4) & 3, &p, end: end, defaults: Zstd.ofDefault, defaultLog: 5, maxLog: 8, maxSymbol: 31, previous: of)
        ml = try table(mode: (modes >> 2) & 3, &p, end: end, defaults: Zstd.mlDefault, defaultLog: 6, maxLog: 9, maxSymbol: 52, previous: ml)
        guard let ll, let of, let ml else { throw .malformed("missing sequence tables") }
        var br = try ZstdBackwardBits(src, start: p, end: end)
        var sLL = ll.initState(&br), sOF = of.initState(&br), sML = ml.initState(&br)
        var litPos = 0
        for i in 0..<nbSeq {
            let ofCode = Int(of.symbol[sOF]), mlCode = Int(ml.symbol[sML]), llCode = Int(ll.symbol[sLL])
            guard ofCode <= 31, mlCode < Zstd.mlBase.count, llCode < Zstd.llBase.count else { throw .malformed("bad sequence code") }
            let ofValue = (1 << ofCode) + Int(br.read(ofCode))
            let matchLen = Int(Zstd.mlBase[mlCode]) + Int(br.read(Int(Zstd.mlBits[mlCode])))
            let litLen = Int(Zstd.llBase[llCode]) + Int(br.read(Int(Zstd.llBits[llCode])))
            var offset: Int
            if ofValue > 3 {
                offset = ofValue - 3
                reps = (offset, reps.0, reps.1)
            } else {
                let idx = litLen == 0 ? ofValue + 1 : ofValue
                switch idx {
                case 1: offset = reps.0
                case 2: offset = reps.1; reps = (offset, reps.0, reps.2)
                case 3: offset = reps.2; reps = (offset, reps.0, reps.1)
                default: offset = reps.0 - 1; reps = (offset, reps.0, reps.1)
                }
            }
            guard litPos + litLen <= literals.count else { throw .malformed("literal length overruns literals") }
            guard out.count + litLen + matchLen <= limit else { throw .malformed("output too large") }
            out.append(contentsOf: literals[litPos..<(litPos + litLen)])
            litPos += litLen
            guard offset > 0, offset <= out.count - frameStart else { throw .malformed("match offset out of range") }
            var from = out.count - offset
            for _ in 0..<matchLen { out.append(out[from]); from += 1 }
            if i + 1 < nbSeq {
                ll.update(&sLL, &br)
                ml.update(&sML, &br)
                of.update(&sOF, &br)
            }
        }
        guard out.count + literals.count - litPos <= limit else { throw .malformed("output too large") }
        out.append(contentsOf: literals[litPos...])
    }
}
