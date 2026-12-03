public import SeeCore
public import SeeLoaders
import Foundation

/// YARA scans of a loaded binary: the raw file (offsets are file offsets) or its sections
/// (offsets are virtual addresses). Hits carry both, plus section and containing function.
public enum YARAImageScan {
    public enum Mode: String, Sendable, Codable, CaseIterable {
        /// The file bytes (the loaded slice of a universal binary). Matches YARA run on the file.
        case file
        /// The memory map (or chosen sections); offsets and `uint32(...)` use virtual addresses.
        case sections
    }

    public struct Request: Sendable {
        public var mode: Mode = .file
        /// Sections mode: only these sections (name or `segment,name`); empty means all.
        public var sections: [String] = []
        /// File mode: only this range of file offsets.
        public var fileRange: Range<Int>?
        public var options = YARAScanner.Options()
        public init(mode: Mode = .file) { self.mode = mode }
    }

    public struct Hit: Sendable, Codable, Hashable, Identifiable {
        public var id: String { "\(namespace):\(rule):\(identifier):\(offset)" }
        public var rule: String
        public var namespace: String
        public var identifier: String
        public var offset: UInt64
        public var length: Int
        public var data: [UInt8]
        public var address: Address?
        public var fileOffset: Int?
        public var section: String?
        public var functionAddress: Address?
        public var functionName: String?
    }

    public struct Report: Sendable {
        public var mode: Mode
        public var matches: [YARARuleMatch]
        /// Every string hit of every matching rule, with addresses.
        public var hits: [Hit]
        public var warnings: [String]
        public var rulesEvaluated: Int
        public var bytesScanned: Int
    }

    public static func target(for image: LoadedImage, request: Request) -> YARAScanTarget {
        let slice = image.slice
        let moduleInput = YARAModuleInput(file: YARAByteSource(slice),
                                          imports: image.imports.map { ($0.library.map { ($0 as NSString).lastPathComponent } ?? "", $0.name) },
                                          exports: image.symbols.filter(\.isExported).map(\.name))
        let entry = image.entryPoints.first?.address
        switch request.mode {
        case .file:
            let r = (request.fileRange ?? 0..<slice.count).clamped(to: 0..<slice.count)
            let bytes = UnsafeRawBufferPointer(rebasing: slice[r])
            return YARAScanTarget(blocks: [.init(base: UInt64(r.lowerBound), bytes: bytes, name: "file")], filesize: slice.count,
                                  entryPoint: entry.flatMap { image.fileOffset(of: $0) }.map { UInt64($0) }, moduleInput: moduleInput) { [file = moduleInput.file] off, n in
                guard off <= UInt64(file.count), Int(off) + n <= file.count, let b = file.slice(Int(off), n) else { return nil }
                return Array(b)
            }
        case .sections:
            let blocks: [YARAScanTarget.Block]
            let owner: YARAOwnedBuffers
            (blocks, owner) = sectionBlocks(image, wanted: Set(request.sections))
            var t = YARAScanTarget(blocks: blocks, filesize: slice.count, entryPoint: entry, moduleInput: moduleInput) { off, n in
                image.bytes(at: off, count: n).map { Array($0) }
            }
            t.owner = owner
            return t
        }
    }

    /// Sections mode: the memory map's blocks (or the named sections), with zero-fill and
    /// uninitialised tails read as zeros and address-adjacent ranges joined into one block so a
    /// string can match across a section boundary.
    static func sectionBlocks(_ image: LoadedImage, wanted: Set<String>) -> ([YARAScanTarget.Block], YARAOwnedBuffers) {
        var ranges: [(range: Range<Address>, name: String)] = []
        if wanted.isEmpty {
            for b in image.memoryMap.blocks where !b.isOverlay && b.size > 0 { ranges.append((b.range, b.name)) }
        } else {
            for s in image.sections where s.size > 0 && (wanted.contains(s.name) || wanted.contains(s.fullName)) {
                ranges.append((s.range, s.fullName))
            }
        }
        ranges.sort { $0.range.lowerBound < $1.range.lowerBound }
        // Drop overlaps, then group address-adjacent ranges.
        var groups: [[(range: Range<Address>, name: String)]] = []
        for r in ranges {
            if let g = groups.last, let prev = g.last, r.range.lowerBound < prev.range.upperBound { continue }
            if let prev = groups.last?.last, r.range.lowerBound == prev.range.upperBound { groups[groups.count - 1].append(r) }
            else { groups.append([r]) }
        }
        let owner = YARAOwnedBuffers()
        var blocks: [YARAScanTarget.Block] = []
        let cap = UInt64(Int32.max)
        for g in groups {
            let lo = g[0].range.lowerBound
            let total = min(g.last!.range.upperBound - lo, cap)
            // One section that is fully file-backed: point at the mapped bytes, no copy.
            if g.count == 1, let b = image.bytes(at: lo, count: Int(total)) {
                blocks.append(.init(base: lo, bytes: b, name: g[0].name))
                continue
            }
            let buf = owner.allocate(Int(total))
            for r in g {
                let start = r.range.lowerBound - lo
                guard start < total else { break }
                let len = Int(min(r.range.upperBound - r.range.lowerBound, total - start))
                copyMapped(image, from: r.range.lowerBound, count: len, into: UnsafeMutableRawBufferPointer(rebasing: buf[Int(start)...]))
            }
            blocks.append(.init(base: lo, bytes: UnsafeRawBufferPointer(buf), name: g.map(\.name).joined(separator: "+")))
        }
        return (blocks, owner)
    }

    /// Copy the mapped bytes at the start of `[addr, addr+count)`. A memory block or section is
    /// initialised from its start and zero after that, so copying stops at the first unmapped byte.
    static func copyMapped(_ image: LoadedImage, from addr: Address, count: Int, into dst: UnsafeMutableRawBufferPointer) {
        var done = 0
        while done < count {
            var n = count - done
            var b = image.bytes(at: addr + UInt64(done), count: n)
            while b == nil, n > 1 { n = (n + 1) / 2; b = image.bytes(at: addr + UInt64(done), count: n) }
            guard let b else { return }
            UnsafeMutableRawBufferPointer(rebasing: dst[done..<(done + n)]).copyMemory(from: b)
            done += n
        }
    }

    public static func scan(_ rules: YARARules, image: LoadedImage, request: Request = Request(),
                            function: ((Address) -> (Address, String)?)? = nil) -> Report {
        let t = target(for: image, request: request)
        let r = YARAScanner.scan(rules, target: t, options: request.options)
        var hits: [Hit] = []
        for m in r.matches {
            for s in m.strings {
                var h = Hit(rule: m.rule, namespace: m.namespace, identifier: s.identifier, offset: s.offset, length: s.length, data: s.data)
                switch request.mode {
                case .file:
                    h.fileOffset = Int(s.offset)
                    h.address = image.address(ofFileOffset: Int(s.offset))
                case .sections:
                    h.address = s.offset
                    h.fileOffset = image.fileOffset(of: s.offset)
                }
                if let a = h.address {
                    h.section = image.section(containing: a)?.fullName
                    if let f = function?(a) { h.functionAddress = f.0; h.functionName = f.1 }
                }
                hits.append(h)
            }
        }
        return Report(mode: request.mode, matches: r.matches, hits: hits, warnings: r.warnings, rulesEvaluated: r.rulesEvaluated,
                      bytesScanned: t.blocks.reduce(0) { $0 + $1.bytes.count })
    }
}
