public import SeeCore
public import SeeLoaders
import Foundation

/// One crypto constant or table found in the image.
public struct CryptoHit: Sendable, Hashable, Codable, Identifiable {
    public var id: String { "\(address.hex)/\(name)" }
    public var address: Address
    /// Offset in the loaded file (relative to the slice), when file-backed.
    public var fileOffset: Int?
    /// Signature label (`AES_Sbox`).
    public var name: String
    public var algorithm: String
    public var summary: String
    /// Bytes covered (for scattered code constants, the span between the first and last).
    public var size: Int
    /// `byte`, `little` or `big`.
    public var endianness: String
    /// `table` (data) or `code` (constants found in executable bytes).
    public var kind: String
    public var confidence: String
    public var section: String
    public var functionAddress: Address?
    public var functionName: String?
}

/// FindCrypt-style scanner: looks for the `CryptoSignatures` in every file-backed section.
public enum CryptoScanner {
    public struct Options: Sendable {
        /// Also look for constants loaded by code (scattered immediates / literal pools).
        public var codeConstants = true
        /// Include low-confidence single-constant signatures (TEA delta and similar).
        public var lowConfidence = false
        /// Cap per signature (scattered single constants can be common).
        public var maxHitsPerSignature = 64
        public init() {}
    }

    /// One concrete byte pattern derived from a signature.
    struct Needle {
        var signature: Int
        var bytes: [UInt8]
        var endianness: String
        /// Offset inside `bytes` of the 4-byte anchor used for the hash lookup.
        var anchor: Int
        var scattered: Bool
    }

    struct Index {
        var needles: [Needle] = []
        var table: [UInt32: [Int]] = [:]
        var filter = [UInt64](repeating: 0, count: 1024)  // 65536 bits on the anchor's low 16 bits

        mutating func add(_ n: Needle) {
            let i = needles.count
            needles.append(n)
            let key = load(n.bytes, n.anchor)
            table[key, default: []].append(i)
            let lo = Int(key & 0xffff)
            filter[lo >> 6] |= 1 << UInt64(lo & 63)
        }
        func load(_ b: [UInt8], _ o: Int) -> UInt32 {
            UInt32(b[o]) | UInt32(b[o + 1]) << 8 | UInt32(b[o + 2]) << 16 | UInt32(b[o + 3]) << 24
        }
    }

    static func le<T: FixedWidthInteger>(_ v: T) -> [UInt8] { withUnsafeBytes(of: v.littleEndian) { Array($0) } }
    static func be<T: FixedWidthInteger>(_ v: T) -> [UInt8] { withUnsafeBytes(of: v.bigEndian) { Array($0) } }

    /// First 4-byte window that is not all 0x00 or all 0xFF (zero-filled data would hit it constantly).
    static func anchor(_ b: [UInt8]) -> Int {
        guard b.count > 4 else { return 0 }
        for o in 0...(b.count - 4) {
            let w = b[o..<(o + 4)]
            if !w.allSatisfy({ $0 == 0 }) && !w.allSatisfy({ $0 == 0xff }) { return o }
        }
        return 0
    }

    static func buildIndex(_ sigs: [CryptoSignature], options: Options) -> Index {
        var idx = Index()
        func add(_ i: Int, _ bytes: [UInt8], _ e: String, scattered: Bool = false) {
            guard bytes.count >= 4 else { return }
            idx.add(Needle(signature: i, bytes: bytes, endianness: e, anchor: scattered ? 0 : anchor(bytes), scattered: scattered))
        }
        for (i, s) in sigs.enumerated() {
            if !options.lowConfidence && s.confidence == .low { continue }
            switch s.pattern {
            case .bytes(let b): add(i, b, "byte")
            case .words16(let w):
                add(i, w.flatMap(le), "little"); add(i, w.flatMap(be), "big")
            case .words32(let w):
                add(i, w.flatMap(le), "little"); add(i, w.flatMap(be), "big")
            case .words64(let w):
                add(i, w.flatMap(le), "little"); add(i, w.flatMap(be), "big")
            case .scattered32(let w, _):
                guard options.codeConstants else { continue }
                for v in Set(w) { add(i, le(v), "little", scattered: true) }
            }
        }
        return idx
    }

    /// A region to scan.
    public struct Region: @unchecked Sendable {
        public var address: Address
        public var bytes: UnsafeRawBufferPointer
        public var isCode: Bool
        public var section: String
        public init(address: Address, bytes: UnsafeRawBufferPointer, isCode: Bool, section: String) {
            self.address = address
            self.bytes = bytes
            self.isCode = isCode
            self.section = section
        }
    }

    /// Scan raw regions. `function` resolves the function containing a code address (optional).
    public static func scan(regions: [Region], signatures: [CryptoSignature] = CryptoSignatures.all, options: Options = Options(),
                            function: ((Address) -> (Address, String)?)? = nil) -> [CryptoHit] {
        let idx = buildIndex(signatures, options: options)
        var hits: [CryptoHit] = []
        var seen = Set<String>()
        // Scattered constant occurrences: signature → constant → addresses (code only).
        var occurrences: [Int: [UInt32: [Address]]] = [:]
        var regionOf: [Address: Int] = [:]

        for (ri, r) in regions.enumerated() {
            let n = r.bytes.count
            guard n >= 4, let base = r.bytes.baseAddress else { continue }
            let p = base.assumingMemoryBound(to: UInt8.self)
            var i = 0
            while i <= n - 4 {
                let key = UInt32(p[i]) | UInt32(p[i + 1]) << 8 | UInt32(p[i + 2]) << 16 | UInt32(p[i + 3]) << 24
                let lo = Int(key & 0xffff)
                if idx.filter[lo >> 6] & (1 << UInt64(lo & 63)) != 0, let list = idx.table[key] {
                    for ni in list {
                        let nd = idx.needles[ni]
                        if nd.scattered {
                            guard r.isCode else { continue }
                            occurrences[nd.signature, default: [:]][key, default: []].append(r.address + UInt64(i))
                            regionOf[r.address + UInt64(i)] = ri
                            continue
                        }
                        let start = i - nd.anchor
                        guard start >= 0, start + nd.bytes.count <= n else { continue }
                        var ok = true
                        nd.bytes.withUnsafeBufferPointer { b in
                            ok = memcmp(p + start, b.baseAddress!, b.count) == 0
                        }
                        guard ok else { continue }
                        let addr = r.address + UInt64(start)
                        let sig = signatures[nd.signature]
                        guard seen.insert("\(addr)/\(sig.name)").inserted else { continue }
                        var h = hit(sig, addr, nd.bytes.count, nd.endianness, r, kind: r.isCode ? "code" : "table")
                        if r.isCode, let f = function?(addr) { h.functionAddress = f.0; h.functionName = f.1 }
                        hits.append(h)
                    }
                }
                i += 1
            }
        }

        // Scattered constants: every value of the signature within `window` of an occurrence of the first.
        for (si, byValue) in occurrences.sorted(by: { $0.key < $1.key }) {
            let sig = signatures[si]
            guard case .scattered32(let values, let window) = sig.pattern, let firsts = byValue[values[0]] else { continue }
            var count = 0
            var functionsSeen = Set<Address>()
            for a in firsts.sorted() {
                guard count < options.maxHitsPerSignature else { break }
                var lo = a, hi = a + 4
                var ok = true
                for v in values.dropFirst() {
                    guard let near = byValue[v]?.filter({ $0 + UInt64(window) >= a && $0 <= a + UInt64(window) }).min(by: {
                        ($0 > a ? $0 - a : a - $0) < ($1 > a ? $1 - a : a - $1)
                    }) else { ok = false; break }
                    lo = min(lo, near); hi = max(hi, near + 4)
                }
                guard ok, let ri = regionOf[a] else { continue }
                let f = function?(lo)
                // One hit per function per signature.
                if let f { guard functionsSeen.insert(f.0).inserted else { continue } }
                var h = hit(sig, lo, Int(hi - lo), "little", regions[ri], kind: "code")
                h.functionAddress = f?.0
                h.functionName = f?.1
                guard seen.insert("\(lo)/\(sig.name)").inserted else { continue }
                hits.append(h)
                count += 1
            }
        }
        return hits.sorted { ($0.address, $0.name) < ($1.address, $1.name) }
    }

    static func hit(_ sig: CryptoSignature, _ addr: Address, _ size: Int, _ e: String, _ r: Region, kind: String) -> CryptoHit {
        CryptoHit(address: addr, fileOffset: nil, name: sig.name, algorithm: sig.algorithm, summary: sig.summary, size: size,
                  endianness: e, kind: kind, confidence: sig.confidence.rawValue, section: r.section)
    }

    /// Scan every file-backed section of an image (whole segments when it has no sections).
    public static func scan(image: LoadedImage, options: Options = Options(),
                            function: ((Address) -> (Address, String)?)? = nil) -> [CryptoHit] {
        var regions: [Region] = []
        var covered: [Range<Address>] = []
        let sections = image.sections.filter { $0.kind != .zeroFill && $0.size > 0 }.sorted { $0.address < $1.address }
        for s in sections {
            guard !covered.contains(where: { $0.overlaps(s.range) }) else { continue }
            // Shrink to the file-backed part.
            var size = Int(min(s.size, UInt64(Int.max)))
            var b = image.bytes(at: s.address, count: size)
            while b == nil, size > 0 {
                size = size > 4096 ? size / 2 : 0
                b = size > 0 ? image.bytes(at: s.address, count: size) : nil
            }
            guard let b else { continue }
            covered.append(s.range)
            regions.append(Region(address: s.address, bytes: b, isCode: s.kind == .code, section: s.fullName))
        }
        if regions.isEmpty {
            for seg in image.segments where seg.fileSize > 0 {
                guard let b = image.bytes(at: seg.vmaddr, count: Int(min(seg.fileSize, seg.vmsize))) else { continue }
                regions.append(Region(address: seg.vmaddr, bytes: b, isCode: seg.protection.contains(.execute), section: seg.name))
            }
        }
        var hits = scan(regions: regions, options: options, function: function)
        for i in hits.indices { hits[i].fileOffset = image.fileOffset(of: hits[i].address) }
        return hits
    }
}
