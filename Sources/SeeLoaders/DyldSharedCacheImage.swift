public import SeeCore
public import Foundation
import Darwin

/// Loading one cached dylib as a `LoadedImage`.
///
/// The image's segments live in different subcache files (text in `.01`, data in `.25.dylddata`,
/// linkedit in `.81.dyldlinkedit`, …) while `LoadedImage` reads everything through one
/// `MappedFile`. We therefore build a *synthetic mapping*: a sparse placeholder file is mmap'd
/// with the total size, and each piece (segment, stub island, shared GOT range) is re-mapped on
/// top of it with `MAP_FIXED` straight from its subcache file. No bytes are copied; pages fault in
/// lazily from the page cache. Data pieces are mapped private+writable and their slid pointers are
/// rewritten in place to unslid targets, so `pointer(at:)`, the SLEIGH engine and the decompiler
/// all see the addresses the process would see (minus the slide). Only dirtied data pages cost memory.
extension DyldSharedCache {
    public struct ImageLoadOptions: Sendable {
        /// Map the shared read-only range holding the image's selector/class-name strings (arm64e
        /// caches coalesce these outside the image) so string references resolve in listings.
        public var mapObjCStrings = true
        /// Upper bound for that range; larger spans are skipped.
        public var maxObjCStringSpan: UInt64 = 96 << 20
        /// Map C strings and CFString objects that the image's code (or its GOT slots) refers to
        /// in *other* images, as `__CACHE_CSTR*` / `__CACHE_CFSTR*` segments.
        public var mapForeignConstants = true
        /// Upper bound on the bytes mapped for those constants.
        public var maxForeignConstantBytes: UInt64 = 16 << 20
        public init() {}
    }

    /// Statistics from the last image load (exposed for tools/tests).
    public struct ImageLoadReport: Sendable {
        public var imagePath: String
        public var stubs = 0
        public var resolvedStubs = 0
        public var sharedGOTSlots = 0
        public var rebasedPointers = 0
        public var directCrossImageCalls = 0
        /// C strings and CFStrings from other images mapped into this one.
        public var foreignCStrings = 0
        public var foreignCFStrings = 0
        public var localSymbolsFromSymbolsFile = 0
        public var syntheticBytes = 0
    }

    /// Load an image by install name or unique suffix.
    public func loadImage(named query: String, options: ImageLoadOptions = .init()) throws(SeeError) -> LoadedImage {
        try loadImageWithReport(try findImage(query), options: options).image
    }

    public func loadImage(_ entry: ImageEntry, options: ImageLoadOptions = .init()) throws(SeeError) -> LoadedImage {
        try loadImageWithReport(entry, options: options).image
    }

    public func loadImageWithReport(_ entry: ImageEntry, options: ImageLoadOptions = .init()) throws(SeeError) -> (image: LoadedImage, report: ImageLoadReport) {
        try Trace.interval("dsc.loadImage") { () throws(SeeError) -> (image: LoadedImage, report: ImageLoadReport) in
            var b = CacheImageBuilder(cache: self, entry: entry, options: options)
            return try b.build()
        }
    }
}

private struct Piece {
    var name: String
    var vmaddr: Address
    var vmsize: UInt64
    var fileSize: UInt64
    var protection: Protection
    var decodePointers: Bool
}

private struct CacheImageBuilder {
    let cache: DyldSharedCache
    let entry: DyldSharedCache.ImageEntry
    let options: DyldSharedCache.ImageLoadOptions
    var report: DyldSharedCache.ImageLoadReport

    init(cache: DyldSharedCache, entry: DyldSharedCache.ImageEntry, options: DyldSharedCache.ImageLoadOptions) {
        self.cache = cache
        self.entry = entry
        self.options = options
        report = .init(imagePath: entry.path)
    }

    mutating func build() throws(SeeError) -> (image: LoadedImage, report: DyldSharedCache.ImageLoadReport) {
        guard let h = cache.header(entry.index) else { throw .malformed("cannot parse the mach header of \(entry.path)") }
        let arch = MachOLoader.arch(cputype: h.cputype, subtype: h.cpusubtype) ?? cache.architecture
        let ownSegs = h.segments.filter { $0.name != "__LINKEDIT" && $0.vmsize > 0 }.sorted { $0.vmaddr < $1.vmaddr }
        func inImage(_ a: Address) -> Bool {
            var lo = 0, hi = ownSegs.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if ownSegs[mid].vmaddr + ownSegs[mid].vmsize <= a { lo = mid + 1 } else { hi = mid }
            }
            return lo < ownSegs.count && ownSegs[lo].vmaddr <= a
        }
        let sections = h.sections.sorted { $0.address < $1.address }
        func sectionKind(_ a: Address) -> Section.Kind? {
            var lo = 0, hi = sections.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if sections[mid].address + sections[mid].size <= a { lo = mid + 1 } else { hi = mid }
            }
            return lo < sections.count && sections[lo].address <= a ? sections[lo].kind : nil
        }

        // MARK: Symbols (nlist in the shared linkedit, .symbols locals, exports trie)
        let nl = h.nlist(cache: cache)
        var symbols: [ImageSymbol] = []
        var seen = Set<String>()
        var undefinedNames = Set<String>()
        symbols.reserveCapacity(nl.count)
        func addSymbol(_ name: String, _ addr: Address, exported: Bool) {
            guard !name.isEmpty, name != "<redacted>", seen.insert(name).inserted else { return }
            symbols.append(ImageSymbol(name: name, address: addr, kind: sectionKind(addr) == .code ? .function : .data,
                                       isExported: exported, size: nil))
        }
        for s in nl {
            if s.isDefined { addSymbol(s.name, s.value, exported: s.isExternal) } else if s.isUndefined, !s.name.isEmpty { undefinedNames.insert(s.name) }
        }
        let locals = cache.localSymbols(forImageAt: h.address)
        for l in locals where inImage(l.value) { addSymbol(l.name, l.value, exported: false) }
        report.localSymbolsFromSymbolsFile = locals.count
        for (n, a) in h.exports(cache: cache) { addSymbol(n, a, exported: true) }

        // MARK: Function starts
        var functionStarts: [Address] = []
        if let fs = h.functionStarts, fs.size > 0, let a = h.linkeditAddress(fs.off), let b = cache.bytes(at: a, count: Int(fs.size)) {
            var fr = ByteReader(b)
            var addr = h.textBase
            while fr.remaining > 0 {
                guard let d = try? fr.uleb128(), d != 0 else { break }
                addr &+= d
                functionStarts.append(addr)
            }
        }

        // MARK: Imports: names table, own GOT slots via the indirect symbol table
        var importNames: [String] = []
        var importIndex: [String: Int] = [:]
        func intern(_ n: String) -> Int {
            if let i = importIndex[n] { return i }
            importNames.append(n)
            importIndex[n] = importNames.count - 1
            return importNames.count - 1
        }
        var imports: [ImportRef] = []
        var fixups: [Address: Fixup] = [:]
        if let d = h.dysymtab, d.nindirect > 0, let st = h.symtab, let indAddr = h.linkeditAddress(d.indirectOff),
           let ind = cache.bytes(at: indAddr, count: Int(d.nindirect) * 4) {
            let ir = ByteReader(ind)
            for sec in sections where sec.kind == .nonLazyPointers || sec.kind == .lazyPointers || sec.kind == .symbolStubs {
                let entry = sec.kind == .symbolStubs ? Int(sec.reserved2) : 8
                guard entry > 0, sec.size > 0 else { continue }
                for j in 0..<Int(sec.size) / entry {
                    guard let si = try? ir.peek(UInt32.self, at: (Int(sec.reserved1) + j) * 4), si & 0xc000_0000 == 0, si < st.nsyms,
                          let name = symbolName(h, index: Int(si)), !name.isEmpty else { continue }
                    let slot = sec.address + UInt64(j * entry)
                    let site: ImportRef.Site = sec.kind == .symbolStubs ? .stub : .pointer
                    imports.append(ImportRef(name: name, library: nil, address: slot, site: site))
                    if site == .pointer { fixups[slot] = .bind(importIndex: intern(name), addend: 0) } else { _ = intern(name) }
                }
            }
        }

        // MARK: Code scan: branches leaving the image (stub islands) and GOT loads outside it
        var branchTargets = Set<Address>()
        var gotSlots = Set<Address>()
        var dataRefs = Set<Address>()
        if arch == .arm64 || arch == .arm64e {
            for sec in sections where sec.kind == .code && sec.size >= 4 && inImage(sec.address) {
                guard let b = cache.bytes(at: sec.address, count: Int(sec.size)) else { continue }
                scanARM64(b, base: sec.address, inImage: inImage, branches: &branchTargets, slots: &gotSlots, refs: &dataRefs)
            }
        } else if arch == .x86_64 {
            for sec in sections where sec.kind == .code && sec.size >= 5 && inImage(sec.address) {
                guard let b = cache.bytes(at: sec.address, count: Int(sec.size)) else { continue }
                scanX86_64(b, base: sec.address, inImage: inImage, branches: &branchTargets, slots: &gotSlots, refs: &dataRefs)
            }
        }

        // Resolve stub-island entries (and direct cross-image calls) to target names.
        var stubAddrs: [Address] = []
        var directCalls: [Address] = []
        let stubSize: UInt64 = arch == .arm64e ? 16 : arch == .x86_64 ? 6 : 12
        for t in branchTargets.sorted() {
            guard let m = cache.mapping(containing: t), m.isExecutable else { continue }
            let owner = cache.imageIndex(containing: t)
            var target: Address?
            var isStub = false
            if owner == nil || m.isTextStubs {
                if let r = decodeStub(at: t) {
                    target = r
                    isStub = true
                }
            } else {
                target = t
            }
            guard let tg = target else { continue }
            let resolved = cache.symbolName(at: tg & 0x0000_7fff_ffff_ffff, preferring: undefinedNames)
            if isStub { report.stubs += 1 }
            guard let (name, img) = resolved else { continue }
            if isStub { report.resolvedStubs += 1 } else { report.directCrossImageCalls += 1 }
            _ = intern(name)
            imports.append(ImportRef(name: name, library: cache.images[img].path, address: t, site: .stub))
            if isStub { stubAddrs.append(t) } else { directCalls.append(t) }
        }

        // Shared GOT slots referenced by adrp+ldr outside the image.
        var gotAddrs: [Address] = []
        for slot in gotSlots.sorted() {
            guard let m = cache.mapping(containing: slot), !m.isExecutable, m.slide != nil, cache.imageIndex(containing: slot) == nil,
                  let p = cache.pointer(at: slot), p != 0,
                  let (name, img) = cache.symbolName(at: p & 0x0000_7fff_ffff_ffff, preferring: undefinedNames) else { continue }
            imports.append(ImportRef(name: name, library: cache.images[img].path, address: slot, site: .pointer))
            fixups[slot] = .bind(importIndex: intern(name), addend: 0)
            gotAddrs.append(slot)
        }
        report.sharedGOTSlots = gotAddrs.count

        // MARK: ObjC (read straight from the cache; selector strings are shared, not in the image)
        let (objc, objcStrings) = CacheObjCParser.parse(cache: cache, sections: sections, inImage: inImage)

        // MARK: Pieces → synthetic mapping
        var pieces: [Piece] = []
        for s in ownSegs {
            guard let m = cache.mapping(containing: s.vmaddr) else { continue }
            let fsz = min(s.fileSize, m.address + m.size - s.vmaddr)
            pieces.append(Piece(name: s.name, vmaddr: s.vmaddr, vmsize: s.vmsize, fileSize: fsz, protection: s.prot,
                                decodePointers: !s.prot.contains(.execute) && m.slide != nil))
        }
        var extraSections: [Section] = []
        for (i, r) in cluster(stubAddrs, size: stubSize, avoiding: ownSegs).enumerated() {
            let name = i == 0 ? "__CACHE_STUBS" : "__CACHE_STUBS\(i + 1)"
            pieces.append(Piece(name: name, vmaddr: r.lowerBound, vmsize: r.upperBound - r.lowerBound, fileSize: r.upperBound - r.lowerBound,
                                protection: [.read, .execute], decodePointers: false))
            extraSections.append(Section(segment: name, name: "__stubs", address: r.lowerBound, size: r.upperBound - r.lowerBound,
                                         fileOffset: 0, kind: .symbolStubs, reserved1: 0, reserved2: UInt32(stubSize)))
        }
        for (i, r) in cluster(directCalls, size: 4, avoiding: ownSegs).enumerated() {
            let name = i == 0 ? "__CACHE_XCALL" : "__CACHE_XCALL\(i + 1)"
            pieces.append(Piece(name: name, vmaddr: r.lowerBound, vmsize: r.upperBound - r.lowerBound, fileSize: r.upperBound - r.lowerBound,
                                protection: [.read, .execute], decodePointers: false))
            extraSections.append(Section(segment: name, name: "__targets", address: r.lowerBound, size: r.upperBound - r.lowerBound,
                                         fileOffset: 0, kind: .symbolStubs, reserved1: 0, reserved2: 4))
        }
        for (i, r) in cluster(gotAddrs, size: 8, avoiding: ownSegs).enumerated() {
            let name = i == 0 ? "__CACHE_GOT" : "__CACHE_GOT\(i + 1)"
            pieces.append(Piece(name: name, vmaddr: r.lowerBound, vmsize: r.upperBound - r.lowerBound, fileSize: r.upperBound - r.lowerBound,
                                protection: [.read], decodePointers: true))
            extraSections.append(Section(segment: name, name: "__got", address: r.lowerBound, size: r.upperBound - r.lowerBound,
                                         fileOffset: 0, kind: .nonLazyPointers))
        }
        if options.mapObjCStrings, let r = objcStrings, r.upperBound - r.lowerBound <= options.maxObjCStringSpan,
           let m = cache.mapping(containing: r.lowerBound), r.upperBound <= m.address + m.size,
           !ownSegs.contains(where: { $0.vmaddr < r.upperBound && $0.vmaddr + $0.vmsize > r.lowerBound }),
           !pieces.contains(where: { $0.vmaddr < r.upperBound && $0.vmaddr + $0.vmsize > r.lowerBound }) {
            pieces.append(Piece(name: "__CACHE_OBJC_RO", vmaddr: r.lowerBound, vmsize: r.upperBound - r.lowerBound,
                                fileSize: r.upperBound - r.lowerBound, protection: [.read], decodePointers: false))
        }
        if options.mapForeignConstants {
            let gotTargets = gotAddrs.compactMap { cache.pointer(at: $0).map { $0 & 0x0000_7fff_ffff_ffff } }
            let found = foreignConstants(refs: dataRefs.union(gotTargets), inImage: inImage)
            var budget = options.maxForeignConstantBytes
            for (kind, ranges) in [(Section.Kind.cfStrings, found.cfStrings), (.cstrings, found.cStrings), (.nonLazyPointers, found.variables)] {
                var n = 0
                for r in ranges {
                    let size = r.upperBound - r.lowerBound
                    guard size <= budget, !ownSegs.contains(where: { $0.vmaddr < r.upperBound && $0.vmaddr + $0.vmsize > r.lowerBound }),
                          !pieces.contains(where: { $0.vmaddr < r.upperBound && $0.vmaddr + $0.vmsize > r.lowerBound }) else { continue }
                    budget -= size
                    let (base, sect) = kind == .cfStrings ? ("__CACHE_CFSTR", "__cfstring") : kind == .cstrings ? ("__CACHE_CSTR", "__cstring")
                        : ("__CACHE_CONST", "__const")
                    let name = n == 0 ? base : "\(base)\(n + 1)"
                    n += 1
                    pieces.append(Piece(name: name, vmaddr: r.lowerBound, vmsize: size, fileSize: size, protection: [.read],
                                        decodePointers: kind != .cstrings && cache.mapping(containing: r.lowerBound)?.slide != nil))
                    extraSections.append(Section(segment: name, name: sect, address: r.lowerBound, size: size, fileOffset: 0,
                                                 kind: kind == .nonLazyPointers ? .constData : kind))
                    if kind == .nonLazyPointers {
                        for v in stride(from: r.lowerBound, to: r.upperBound, by: 8) {
                            if let (sym, _) = cache.symbolName(at: v, preferring: undefinedNames) { addSymbol(sym, v, exported: false) }
                        }
                        continue
                    }
                    if kind == .cfStrings { report.foreignCFStrings += found.counts[r.lowerBound] ?? 0 } else { report.foreignCStrings += found.counts[r.lowerBound] ?? 0 }
                }
            }
        }

        let (file, offsets, rebased) = try SyntheticMapping.build(cache: cache, pieces: pieces, label: (entry.path as NSString).lastPathComponent)
        report.rebasedPointers = rebased
        report.syntheticBytes = file.size
        var segments: [Segment] = []
        for (p, off) in zip(pieces, offsets) {
            segments.append(Segment(name: p.name, vmaddr: p.vmaddr, vmsize: p.vmsize, fileOffset: UInt64(off), fileSize: p.fileSize,
                                    protection: p.protection))
        }
        func fileOff(_ a: Address) -> UInt64 {
            for (p, off) in zip(pieces, offsets) where a >= p.vmaddr && a < p.vmaddr + max(p.fileSize, 1) {
                return UInt64(off) + (a - p.vmaddr)
            }
            return 0
        }
        let allSections = sections.map { s -> Section in
            var s = s
            s.fileOffset = s.kind == .zeroFill ? 0 : fileOff(s.address)
            return s
        } + extraSections.map { s -> Section in
            var s = s
            s.fileOffset = fileOff(s.address)
            return s
        }

        let libraries = h.libraries
        let image = LoadedImage(
            file: file, format: .machO, architecture: arch, sliceOffset: 0, sliceSize: file.size,
            fileType: MachOLoader.fileTypeName(h.fileType) + " (dyld shared cache)", segments: segments, sections: allSections,
            symbols: symbols, imports: imports, importNames: importNames, libraries: libraries, entryPoints: [],
            functionStarts: functionStarts, fixups: fixups, uuid: h.uuid, platform: h.platform, minOS: h.minOS,
            imageBase: h.textBase, objc: objc)
        return (image, report)
    }

    private func symbolName(_ h: CacheImageHeader, index: Int) -> String? {
        guard let st = h.symtab, let symBase = h.linkeditAddress(st.symoff), let strBase = h.linkeditAddress(st.stroff),
              let strx = cache.read(UInt32.self, at: symBase + UInt64(index * 16)), strx < st.strsize else { return nil }
        return cache.cString(at: strBase + UInt64(strx), limit: 4096)
    }

    /// Target of a stub-island entry: arm64e `adrp x17; add x17,x17,#; ldr x16,[x17]; braa x16,x17`,
    /// arm64 `adrp x16; ldr x16,[x16,#]; br x16`, or a direct `adrp x16; add x16,x16,#; br x16`.
    private func decodeStub(at t: Address) -> Address? {
        if cache.architecture == .x86_64 { // jmp qword [rip+disp32]
            guard cache.read(UInt8.self, at: t) == 0xff, cache.read(UInt8.self, at: t + 1) == 0x25,
                  let d = cache.read(UInt32.self, at: t + 2) else { return nil }
            return cache.pointer(at: Address(bitPattern: Int64(bitPattern: t + 6) &+ Int64(Int32(bitPattern: d))))
        }
        guard let w0 = cache.read(UInt32.self, at: t), let w1 = cache.read(UInt32.self, at: t + 4),
              let w2 = cache.read(UInt32.self, at: t + 8) else { return nil }
        guard let page = adrpTarget(w0, pc: t) else { return nil }
        let rd = w0 & 31
        if w1 & 0xffc0_0000 == 0x9100_0000, (w1 >> 5) & 31 == rd {
            let addr = page + UInt64((w1 >> 10) & 0xfff)
            if w2 & 0xffc0_0000 == 0xf940_0000, (w2 >> 5) & 31 == (w1 & 31) {
                return cache.pointer(at: addr + UInt64((w2 >> 10) & 0xfff) * 8)
            }
            if w2 & 0xffff_fc1f == 0xd61f_0000 { return addr } // br xN: direct island
            return nil
        }
        if w1 & 0xffc0_0000 == 0xf940_0000, (w1 >> 5) & 31 == rd {
            return cache.pointer(at: page + UInt64((w1 >> 10) & 0xfff) * 8)
        }
        return nil
    }

    /// C strings and CFStrings in other images among `refs`, grouped into ranges that stay inside
    /// one section of the owning image (so a range holds whole strings or whole 32-byte CFStrings).
    /// A CFString's character data is added as a C string reference. `counts` is keyed by range start.
    private func foreignConstants(refs: Set<Address>, inImage: (Address) -> Bool)
        -> (cfStrings: [Range<Address>], cStrings: [Range<Address>], variables: [Range<Address>], counts: [Address: Int]) {
        func owningSection(_ a: Address) -> Section? {
            guard let oi = cache.imageIndex(containing: a), let oh = cache.header(oi) else { return nil }
            return oh.sections.first { a >= $0.address && a < $0.address + $0.size }
        }
        var cf: [(Address, Address)] = [], cs: [(Address, Address)] = [], vars: [(Address, Address)] = [] // (address, section start)
        var csSeen = Set<Address>(), cfSeen = Set<Address>()
        func addCString(_ a: Address, _ s: Section) {
            if csSeen.insert(a).inserted { cs.append((a, s.address)) }
        }
        func strip(_ p: Address) -> Address { p & 0x0000_7fff_ffff_ffff }
        func add(_ a: Address, followVariable: Bool) {
            guard !inImage(a), let s = owningSection(a) else { return }
            switch s.kind {
            case .cstrings:
                addCString(a, s)
            case .cfStrings where (a - s.address) % 32 == 0 && cache.architecture.pointerSize == 8:
                guard cfSeen.insert(a).inserted else { return }
                cf.append((a, s.address))
                if let p = cache.pointer(at: a + 16).map(strip), !inImage(p), let ps = owningSection(p), ps.kind == .cstrings {
                    addCString(p, ps)
                }
            case .constData, .data where followVariable && a & 7 == 0:
                // An exported constant such as `NSString *const NSFileSize`: keep the variable when it
                // points at a string or CFString, and map that too.
                guard let p = cache.pointer(at: a).map(strip), p != 0, !inImage(p), let ps = owningSection(p),
                      ps.kind == .cfStrings || ps.kind == .cstrings else { return }
                vars.append((a, s.address))
                add(p, followVariable: false)
            default:
                break
            }
        }
        for a in refs { add(a, followVariable: true) }
        var counts: [Address: Int] = [:]
        func group(_ items: [(Address, Address)], end: (Address) -> Address?, stride: UInt64?) -> [Range<Address>] {
            var out: [Range<Address>] = []
            var cur: (range: Range<Address>, section: Address, count: Int)?
            for (a, sec) in items.sorted(by: { $0.0 < $1.0 }) {
                guard let e = end(a), e > a else { continue }
                if let c = cur, c.section == sec, a >= c.range.lowerBound, a <= c.range.upperBound + 16384,
                   stride.map({ (a - c.range.lowerBound) % $0 == 0 }) ?? true {
                    cur = (c.range.lowerBound..<max(c.range.upperBound, e), sec, c.count + 1)
                    continue
                }
                if let c = cur { out.append(c.range); counts[c.range.lowerBound] = c.count }
                cur = (a..<e, sec, 1)
            }
            if let c = cur { out.append(c.range); counts[c.range.lowerBound] = c.count }
            return out
        }
        let cfRanges = group(cf, end: { $0 + 32 }, stride: 32)
        let csRanges = group(cs, end: { a in cache.cString(at: a, limit: 4096).map { a + UInt64($0.utf8.count) + 1 } }, stride: nil)
        let varRanges = group(vars, end: { $0 + 8 }, stride: 8)
        return (cfRanges, csRanges, varRanges, counts)
    }

    /// Group sorted addresses into ranges that never span one of the image's own segments.
    private func cluster(_ addrs: [Address], size: UInt64, avoiding segs: [CacheImageHeader.Seg]) -> [Range<Address>] {
        var out: [Range<Address>] = []
        var cur: Range<Address>?
        for a in addrs {
            if let c = cur {
                let gap = a > c.upperBound ? a - c.upperBound : 0
                let crosses = segs.contains { $0.vmaddr >= c.upperBound && $0.vmaddr < a }
                let sameMapping = cache.mappingIndex(containing: a) == cache.mappingIndex(containing: c.lowerBound)
                if gap <= 256 << 10, !crosses, sameMapping {
                    cur = c.lowerBound..<max(c.upperBound, a + size)
                    continue
                }
                out.append(c)
            }
            cur = a..<(a + size)
        }
        if let c = cur { out.append(c) }
        return out
    }
}

@inline(__always)
func adrpTarget(_ w: UInt32, pc: Address) -> Address? {
    guard w & 0x9f00_0000 == 0x9000_0000 else { return nil }
    let immlo = UInt64((w >> 29) & 3), immhi = UInt64((w >> 5) & 0x7ffff)
    var imm = Int64((immhi << 2) | immlo)
    if imm & 0x10_0000 != 0 { imm -= 0x20_0000 }
    return Address(bitPattern: Int64(bitPattern: pc & ~0xfff) &+ (imm << 12))
}

/// One linear pass over arm64 code: B/BL targets outside the image, and `adrp`+`ldr`
/// (or `adrp`+`add`+`ldr [x,#0]`) loads from 8-byte slots outside the image (shared GOT).
private func scanARM64(_ b: UnsafeRawBufferPointer, base: Address, inImage: (Address) -> Bool,
                       branches: inout Set<Address>, slots: inout Set<Address>, refs: inout Set<Address>) {
    let n = b.count / 4
    var i = 0
    while i < n {
        let w = b.loadUnaligned(fromByteOffset: i * 4, as: UInt32.self)
        let pc = base + UInt64(i * 4)
        if w & 0x7c00_0000 == 0x1400_0000 { // B / BL
            var imm = Int64(w & 0x3ff_ffff)
            if imm & 0x200_0000 != 0 { imm -= 0x400_0000 }
            let t = Address(bitPattern: Int64(bitPattern: pc) &+ imm * 4)
            if !inImage(t) { branches.insert(t) }
        } else if let page = adrpTarget(w, pc: pc), !inImage(page) || !inImage(page + 0xfff) {
            let rd = w & 31
            var j = i + 1
            while j < min(n, i + 5) {
                let w2 = b.loadUnaligned(fromByteOffset: j * 4, as: UInt32.self)
                if w2 & 0xffc0_0000 == 0xf940_0000, (w2 >> 5) & 31 == rd { // ldr xT, [xD, #imm]
                    let slot = page + UInt64((w2 >> 10) & 0xfff) * 8
                    if !inImage(slot) { slots.insert(slot) }
                    break
                }
                if w2 & 0xffc0_0000 == 0x9100_0000, (w2 >> 5) & 31 == rd { // add xA, xD, #imm
                    let addr = page + UInt64((w2 >> 10) & 0xfff)
                    let ra = w2 & 31
                    if j + 1 < n {
                        let w3 = b.loadUnaligned(fromByteOffset: (j + 1) * 4, as: UInt32.self)
                        if w3 & 0xffff_fc00 == 0xf940_0000, (w3 >> 5) & 31 == ra, !inImage(addr), addr & 7 == 0 { slots.insert(addr) }
                        else if !inImage(addr) { refs.insert(addr) }
                    } else if !inImage(addr) { refs.insert(addr) }
                    break
                }
                if w2 & 31 == rd { break } // rd overwritten by something else
                j += 1
            }
        }
        i += 1
    }
}

/// One byte-wise pass over x86_64 code: `call/jmp rel32` targets outside the image, and
/// `call/jmp [rip+disp32]` or `mov r64, [rip+disp32]` slots outside it. The pass does not decode
/// instruction boundaries, so the caller keeps only targets that resolve to an exported name.
func scanX86_64(_ b: UnsafeRawBufferPointer, base: Address, inImage: (Address) -> Bool,
                branches: inout Set<Address>, slots: inout Set<Address>, refs: inout Set<Address>) {
    let n = b.count
    func disp(_ at: Int) -> Int64 { Int64(Int32(bitPattern: b.loadUnaligned(fromByteOffset: at, as: UInt32.self))) }
    func target(_ end: Int, _ at: Int) -> Address { Address(bitPattern: Int64(bitPattern: base) &+ Int64(end) &+ disp(at)) }
    var i = 0
    while i + 5 <= n {
        let op = b[i]
        if op == 0xe8 || op == 0xe9 {
            let t = target(i + 5, i + 1)
            if !inImage(t) { branches.insert(t) }
        } else if op == 0xff, i + 6 <= n, b[i + 1] == 0x15 || b[i + 1] == 0x25 {
            let s = target(i + 6, i + 2)
            if !inImage(s) { slots.insert(s) }
        } else if op & 0xfb == 0x48, i + 7 <= n, b[i + 1] == 0x8b, b[i + 2] & 0xc7 == 0x05 {
            let s = target(i + 7, i + 3)
            if !inImage(s), s & 7 == 0 { slots.insert(s) }
        } else if op & 0xfb == 0x48, i + 7 <= n, b[i + 1] == 0x8d, b[i + 2] & 0xc7 == 0x05 { // lea r64, [rip+disp32]
            let s = target(i + 7, i + 3)
            if !inImage(s) { refs.insert(s) }
        }
        i += 1
    }
}

// MARK: - Synthetic mapping

private enum SyntheticMapping {
    /// Map `pieces` contiguously (page-aligned, preserving each piece's in-page offset) into one
    /// `MappedFile`. Returns the file, each piece's byte offset inside it, and the number of
    /// pointers decoded in place.
    static func build(cache: DyldSharedCache, pieces: [Piece], label: String) throws(SeeError) -> (MappedFile, [Int], Int) {
        let page = Int(getpagesize())
        func roundUp(_ v: Int) -> Int { (v + page - 1) / page * page }
        var layout: [(start: Int, delta: Int, len: Int, fileIndex: Int, srcOff: Int)] = []
        var cursor = 0
        for p in pieces {
            guard let loc = cache.fileLocation(of: p.vmaddr) else {
                throw .malformed("\(p.name) at \(p.vmaddr.hex) is outside every cache mapping")
            }
            let delta = loc.offset % page
            let start = roundUp(cursor)
            let len = roundUp(delta + Int(max(p.fileSize, 1)))
            layout.append((start, delta, len, loc.fileIndex, loc.offset - delta))
            cursor = start + len
        }
        let total = max(roundUp(cursor), page)

        let safe = label.map { $0.isLetter || $0.isNumber ? $0 : "_" }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("see-dsc-\(String(safe.prefix(40)))-\(UUID().uuidString).map")
        let tfd = Darwin.open(tmp.path, O_CREAT | O_RDWR | O_EXCL, 0o600)
        guard tfd >= 0 else { throw .io("cannot create placeholder mapping \(tmp.path): \(String(cString: strerror(errno)))") }
        defer { unlink(tmp.path) }
        guard ftruncate(tfd, off_t(total)) == 0 else {
            close(tfd)
            throw .io("cannot size placeholder mapping: \(String(cString: strerror(errno)))")
        }
        close(tfd)
        let file = try MappedFile(url: tmp)

        var fds: [Int: Int32] = [:]
        defer { for fd in fds.values { close(fd) } }
        let base = UnsafeMutableRawPointer(mutating: file.base)
        var rebased = 0
        for (p, l) in zip(pieces, layout) {
            let fd: Int32
            if let f = fds[l.fileIndex] { fd = f } else {
                fd = Darwin.open(cache.files[l.fileIndex].url.path, O_RDONLY)
                guard fd >= 0 else { throw .io("cannot open \(cache.files[l.fileIndex].url.path)") }
                fds[l.fileIndex] = fd
            }
            let dst = base.advanced(by: l.start)
            let prot = PROT_READ | (p.decodePointers ? PROT_WRITE : 0)
            guard let r = mmap(dst, l.len, prot, MAP_FIXED | MAP_PRIVATE, fd, off_t(l.srcOff)), r == dst else {
                throw .io("mmap of \(p.name) from \(cache.files[l.fileIndex].url.lastPathComponent) failed: \(String(cString: strerror(errno)))")
            }
            if p.decodePointers {
                let origin = dst.advanced(by: l.delta)
                let end = p.vmaddr + p.fileSize
                let width = cache.architecture.pointerSize
                cache.forEachSlidPointer(in: p.vmaddr..<end) { slot, target in
                    let o = Int(slot - p.vmaddr)
                    guard o + width <= Int(p.fileSize) else { return }
                    if width == 4 {
                        origin.storeBytes(of: UInt32(truncatingIfNeeded: target).littleEndian, toByteOffset: o, as: UInt32.self)
                    } else {
                        origin.storeBytes(of: target.littleEndian, toByteOffset: o, as: UInt64.self)
                    }
                    rebased += 1
                }
                mprotect(dst, l.len, PROT_READ)
            }
        }
        return (file, layout.map { $0.start + $0.delta }, rebased)
    }
}
