public import SeeCore
public import Foundation

/// Finds the load address of a raw firmware blob, which names none itself.
///
/// Absolute pointers in the image only make sense at the right base: at the true base many of
/// them land exactly on the first byte of a string or on a function prologue. Candidate bases
/// come from pairing every aligned pointer-sized word `v` with every string start (and
/// prologue) at file offset `s` whose low bits agree (`base = v − s` must be aligned), so the
/// work is about `words × targets / alignment` rather than `words × targets`. The best
/// candidates are then scored in full, and an ARM Cortex-M vector table (initial SP, then a
/// Thumb reset handler and exception handlers) adds its own candidate.
public enum BaseDetector {
    public struct Candidate: Sendable, Hashable, Codable {
        public var base: Address
        /// Weighted total: string hits + 2 × function hits + vector table bonus.
        public var score: Int
        /// Distinct pointer values that land on a string start at this base.
        public var stringHits: Int
        /// Distinct pointer values that land on a function prologue at this base.
        public var functionHits: Int
        /// The image starts with a Cortex-M vector table whose handlers fit this base.
        public var vectorTable: Bool
        /// Short reasons ("Cortex-M vector table: reset 0x08000135, SP 0x20005000").
        public var notes: [String]
    }

    public struct Result: Sendable, Codable {
        public var candidates: [Candidate]
        public var stringCount: Int
        public var functionCount: Int
        public var pointerCount: Int
        public var alignment: UInt64
        /// Best score divided by the runner-up's (∞ → 99); nil with fewer than two candidates.
        public var confidence: Double?
    }

    /// Ranks candidate bases for `bytes` as code for `architecture`. `alignment` (a power of two,
    /// default: 0x1000 for 32/64-bit, 0x100 for 16-bit pointers) is the granularity of the bases tried.
    public static func detect(_ bytes: UnsafeRawBufferPointer, architecture: CPUArchitecture,
                              alignment: UInt64? = nil, limit: Int = 10) -> Result {
        let ptrSize = min(8, max(2, architecture.pointerSize))
        let align = alignment.flatMap { $0 > 0 && $0 & ($0 - 1) == 0 ? $0 : nil } ?? (ptrSize <= 2 ? 0x100 : 0x1000)
        let n = bytes.count
        let big = architecture.isBigEndian
        let maxAddress: UInt64 = ptrSize >= 8 ? .max : (UInt64(1) << (UInt64(ptrSize) * 8)) - 1

        let strings = stringStarts(bytes)
        let functions = prologues(bytes, architecture: architecture)
        let thumb = architecture.processor == "ARM"
        let pointers = pointerValues(bytes, size: ptrSize, bigEndian: big, unaligned: architecture.processor == "x86" && n <= 8 << 20)
        // Thumb function pointers carry bit 0.
        let codeMask: UInt64 = thumb ? ~1 : ~0

        // Bucket targets by their low bits (offset mod alignment).
        let mask = align - 1
        var stringBuckets: [UInt64: [UInt64]] = [:]
        for s in strings { stringBuckets[UInt64(s) & mask, default: []].append(UInt64(s)) }
        var functionBuckets: [UInt64: [UInt64]] = [:]
        for f in functions { functionBuckets[UInt64(f) & mask, default: []].append(UInt64(f)) }

        // Votes per base. A bucket with very many entries (padding, tables of repeated
        // strings) is capped so one pointer cannot vote for thousands of bases.
        var votes: [UInt64: Int] = [:]
        let span = UInt64(n)
        func vote(_ v: UInt64, _ buckets: [UInt64: [UInt64]], weight: Int) {
            guard let list = buckets[v & mask] else { return }
            for s in list.prefix(64) where v >= s {
                let b = v - s
                guard maxAddress - b >= span - 1 || span == 0 else { continue }
                votes[b, default: 0] += weight
            }
        }
        for v in pointers {
            vote(v, stringBuckets, weight: 1)
            vote(v & codeMask, functionBuckets, weight: 2)
        }
        let vector = cortexMVectorTable(bytes, architecture: architecture, alignment: align)

        // Full scoring of the best voted bases.
        let stringSet = Set(strings.map(UInt64.init)), functionSet = Set(functions.map(UInt64.init))
        var top = votes.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }.prefix(max(limit * 4, 32)).map(\.key)
        if let vt = vector { top += vt.bases.filter { !top.contains($0) } }
        var out: [Candidate] = []
        for b in top {
            var sh = 0, fh = 0
            for v in pointers where v >= b && v - b < span {
                let o = v - b
                if stringSet.contains(o) { sh += 1 }
                if functionSet.contains(o & codeMask) { fh += 1 }
            }
            var c = Candidate(base: b, score: sh + 2 * fh, stringHits: sh, functionHits: fh, vectorTable: false, notes: [])
            if let vt = vector, vt.bases.contains(b) {
                c.vectorTable = true
                c.score += max(20, vt.handlers * 4)
                c.notes.append("Cortex-M vector table: reset \(vt.reset.hex), SP \(vt.stack.hex), \(vt.handlers) handlers")
            }
            if sh > 0 { c.notes.append("\(sh) pointers hit string starts") }
            if fh > 0 { c.notes.append("\(fh) pointers hit function prologues") }
            if c.score > 0 { out.append(c) }
        }
        out.sort { $0.score != $1.score ? $0.score > $1.score : $0.base < $1.base }
        let ranked = Array(out.prefix(max(1, limit)))
        var confidence: Double?
        if ranked.count >= 2 { confidence = ranked[1].score == 0 ? 99 : min(99, Double(ranked[0].score) / Double(ranked[1].score)) }
        else if ranked.count == 1 { confidence = 99 }
        return Result(candidates: ranked, stringCount: strings.count, functionCount: functions.count, pointerCount: pointers.count,
                      alignment: align, confidence: confidence)
    }

    public static func detect(url: URL, architecture: CPUArchitecture, alignment: UInt64? = nil, limit: Int = 10) throws(SeeError) -> Result {
        let file = try MappedFile(url: url)
        return detect(file.bytes, architecture: architecture, alignment: alignment, limit: limit)
    }

    // MARK: Targets

    /// File offsets of NUL-terminated printable ASCII strings of at least `minLength` characters
    /// that start the file or follow a NUL (or another non-printable byte).
    static func stringStarts(_ b: UnsafeRawBufferPointer, minLength: Int = 5) -> [Int] {
        var out: [Int] = []
        var start = -1
        for i in 0..<b.count {
            let c = b[i]
            let printable = (c >= 0x20 && c < 0x7f) || c == 0x09 || c == 0x0a || c == 0x0d
            if printable {
                if start < 0 { start = i }
            } else {
                if c == 0, start >= 0, i - start >= minLength { out.append(start) }
                start = -1
            }
            if out.count >= 1 << 20 { break }
        }
        return out
    }

    /// File offsets of common function prologues for the architecture's instruction set.
    static func prologues(_ b: UnsafeRawBufferPointer, architecture a: CPUArchitecture) -> [Int] {
        let n = b.count
        var out: [Int] = []
        let big = a.isBigEndian
        @inline(__always) func u16(_ i: Int) -> UInt16 {
            big ? UInt16(b[i]) << 8 | UInt16(b[i + 1]) : UInt16(b[i]) | UInt16(b[i + 1]) << 8
        }
        @inline(__always) func u32(_ i: Int) -> UInt32 {
            big ? UInt32(u16(i)) << 16 | UInt32(u16(i + 2)) : UInt32(u16(i)) | UInt32(u16(i + 2)) << 16
        }
        switch a.processor {
        case "ARM":
            var i = 0
            while i + 4 <= n {
                let h = u16(i)
                // Thumb: push {..., lr}; Thumb-2: push.w {..., lr} (e92d 4xxx)
                if h & 0xff00 == 0xb500 { out.append(i) }
                else if h == 0xe92d, u16(i + 2) & 0x4000 != 0 { out.append(i) }
                if i % 4 == 0 {
                    let w = u32(i)
                    if w & 0xffff_4000 == 0xe92d_4000 { out.append(i) } // ARM stmfd sp!, {..., lr}
                }
                i += 2
            }
        case "AARCH64":
            var i = 0
            while i + 4 <= n {
                let w = u32(i)
                // stp x29, x30, [sp, #-N]! / sub sp, sp, #N ; paciasp
                if w & 0xffc0_7fff == 0xa980_7bfd || w == 0xd503_233f { out.append(i) }
                i += 4
            }
        case "MIPS":
            var i = 0
            while i + 4 <= n {
                let w = u32(i)
                if w & 0xffff_8000 == 0x27bd_8000 { out.append(i) } // addiu sp, sp, -N
                i += 4
            }
        case "PowerPC":
            var i = 0
            while i + 4 <= n {
                let w = u32(i)
                if w & 0xffff_8000 == 0x9421_8000 || w & 0xffff_8000 == 0xf821_8000 { out.append(i) } // stwu/stdu r1, -N(r1)
                i += 4
            }
        case "RISCV":
            var i = 0
            while i + 4 <= n {
                let w = u32(i)
                if w & 0x800f_ffff == 0x8001_0113 { out.append(i) } // addi sp, sp, -N
                else if u16(i) & 0xef83 == 0x6101 && u16(i) & 0x1000 != 0 { out.append(i) } // c.addi16sp sp, -N
                i += 2
            }
        case "x86":
            var i = 0
            while i + 4 <= n {
                if b[i] == 0x55 {
                    if b[i + 1] == 0x89, b[i + 2] == 0xe5 { out.append(i) }                         // push ebp; mov ebp, esp
                    else if b[i + 1] == 0x8b, b[i + 2] == 0xec { out.append(i) }                    // push bp; mov bp, sp (MASM)
                    else if b[i + 1] == 0x48, b[i + 2] == 0x89, b[i + 3] == 0xe5 { out.append(i) }  // push rbp; mov rbp, rsp
                }
                i += 1
            }
        case "68000":
            var i = 0
            while i + 2 <= n {
                if u16(i) == 0x4e56 { out.append(i) } // link a6, #-N
                i += 2
            }
        case "Xtensa":
            var i = 0
            while i + 3 <= n {
                if b[i] == 0x36, b[i + 1] & 0x0f == 0x01 { out.append(i) } // entry a1, N
                i += 1
            }
        default:
            break
        }
        return out.count > 1 << 20 ? Array(out.prefix(1 << 20)) : out
    }

    /// Distinct non-zero pointer-sized values (aligned words; every offset for x86).
    static func pointerValues(_ b: UnsafeRawBufferPointer, size: Int, bigEndian: Bool, unaligned: Bool) -> [UInt64] {
        var seen = Set<UInt64>()
        let step = unaligned ? 1 : size
        var i = 0
        let limit = min(b.count, 64 << 20)
        while i + size <= limit {
            var v: UInt64 = 0
            for k in 0..<size {
                let byte = UInt64(b[i + k])
                v |= bigEndian ? byte << (UInt64(size - 1 - k) * 8) : byte << (UInt64(k) * 8)
            }
            if v != 0, v != (size >= 8 ? .max : (UInt64(1) << (UInt64(size) * 8)) - 1) { seen.insert(v) }
            i += step
        }
        return Array(seen)
    }

    // MARK: Cortex-M

    struct VectorTable { var stack: UInt64; var reset: UInt64; var handlers: Int; var bases: [UInt64] }

    /// An ARMv6-M/v7-M vector table at offset 0: word 0 an aligned RAM-looking stack pointer,
    /// word 1 a Thumb (odd) reset handler, words 2…15 Thumb handlers or 0. Every handler must
    /// lie inside the image, which bounds the base to `[max − size, min]`; the bases offered are
    /// the most aligned addresses in that window.
    static func cortexMVectorTable(_ b: UnsafeRawBufferPointer, architecture a: CPUArchitecture, alignment: UInt64) -> VectorTable? {
        guard a.processor == "ARM", !a.isBigEndian, b.count >= 64 else { return nil }
        func w(_ i: Int) -> UInt64 { UInt64(b.loadUnaligned(fromByteOffset: i * 4, as: UInt32.self).littleEndian) }
        let sp = w(0), reset = w(1)
        guard sp != 0, sp & 3 == 0, sp >= 0x1000, reset & 1 == 1 else { return nil }
        var handlers: [UInt64] = [reset & ~1]
        for i in 2..<16 {
            let v = w(i)
            if v == 0 { continue }
            guard v & 1 == 1 else { if i <= 6 { return nil } else { continue } } // 7…10, 13 are reserved
            handlers.append(v & ~1)
        }
        guard handlers.count >= 3 else { return nil }
        let lo = handlers.min()!, hi = handlers.max()!
        let size = UInt64(b.count)
        guard hi - lo < size else { return nil }
        let windowLow = hi >= size ? hi - size + 1 : 0
        let windowHigh = lo
        var bases: [UInt64] = []
        // Most aligned addresses in [windowLow, windowHigh], largest alignment first.
        var g: UInt64 = 1 << 31
        while g >= max(alignment, 0x100), bases.count < 3 {
            let cand = windowHigh / g * g
            if cand >= windowLow, !bases.contains(cand) { bases.append(cand) }
            g >>= 1
        }
        guard !bases.isEmpty else { return nil }
        return VectorTable(stack: sp, reset: reset, handlers: handlers.count, bases: bases)
    }
}
