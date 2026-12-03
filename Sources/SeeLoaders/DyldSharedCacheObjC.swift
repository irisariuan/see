public import SeeCore

/// Objective-C metadata for an image inside the dyld shared cache.
///
/// Differences from a standalone binary that this parser handles:
/// - pointers are slid cache pointers (decoded through slide info);
/// - selector, class-name and method-type strings are coalesced into shared read-only regions
///   outside the image (reads go through the cache, so they resolve anywhere);
/// - small (relative) method lists whose selectors are *direct* offsets from the cache-wide
///   relative-method-selector base (flag 0x40000000), not selector-reference offsets;
/// - `baseMethods` pointers tagged with bit 0 point to a list-of-lists (methods attached by the
///   cache builder, e.g. from categories), each entry a 48-bit relative offset plus image index;
/// - superclasses and category targets in other images (resolved by reading the other image's class_ro).
///
/// Method, protocol and property lists may each be a list-of-lists (bit 0 set). Gaps: Swift class
/// metadata beyond the ObjC view is not read; categories attached at runtime by libobjc are not merged.
enum CacheObjCParser {
    static func parse(cache: DyldSharedCache, sections: [Section], inImage: (Address) -> Bool) -> (ObjCMetadata, Range<Address>?) {
        guard cache.architecture.pointerSize == 8 else { return (ObjCMetadata(), nil) }
        var meta = ObjCMetadata()
        let selBase = cache.relativeMethodSelectorBase
        // Per-mapping span of referenced strings outside the image; the busiest mapping wins.
        var spans: [Int: (lo: Address, hi: Address, count: Int)] = [:]

        func strip(_ p: Address) -> Address { p & 0x0000_7fff_ffff_ffff }
        func ptr(_ a: Address) -> Address? { cache.pointer(at: a).map(strip).flatMap { $0 == 0 ? nil : $0 } }
        func str(_ a: Address?) -> String? {
            guard let a, let s = cache.cString(at: a, limit: 1024) else { return nil }
            if !inImage(a), let mi = cache.mappingIndex(containing: a) {
                let end = a + UInt64(s.utf8.count) + 1
                if let sp = spans[mi] { spans[mi] = (min(sp.lo, a), max(sp.hi, end), sp.count + 1) } else { spans[mi] = (a, end, 1) }
            }
            return s
        }
        func classRo(_ cls: Address) -> Address? { ptr(cls + 32).map { $0 & 0x0000_7fff_ffff_fff8 } }
        func className(_ cls: Address?) -> String? {
            guard let cls, let ro = classRo(cls) else { return nil }
            return str(ptr(ro + 24))
        }

        func methodList(_ list: Address, isClass: Bool, into out: inout [ObjCMethod]) {
            guard let header = cache.read(UInt32.self, at: list), let count = cache.read(UInt32.self, at: list + 4), count < 100_000 else { return }
            let relative = header & 0x8000_0000 != 0
            let directSelectors = header & 0x4000_0000 != 0
            let entsize = Int(header & 0xfffc)
            for i in 0..<Int(count) {
                if relative {
                    let e = list + 8 + UInt64(i * max(entsize, 12))
                    guard let nOff = cache.read(Int32.self, at: e), let tOff = cache.read(Int32.self, at: e + 4),
                          let iOff = cache.read(Int32.self, at: e + 8) else { continue }
                    let sel: String
                    if directSelectors, let base = selBase {
                        sel = str(Address(bitPattern: Int64(bitPattern: base) + Int64(nOff))) ?? "?"
                    } else {
                        sel = str(ptr(Address(bitPattern: Int64(bitPattern: e) + Int64(nOff)))) ?? "?"
                    }
                    let types = str(Address(bitPattern: Int64(bitPattern: e + 4) + Int64(tOff)))
                    let imp = Address(bitPattern: Int64(bitPattern: e + 8) + Int64(iOff))
                    out.append(ObjCMethod(selector: sel, types: types, implementation: imp, isClassMethod: isClass))
                } else {
                    let e = list + 8 + UInt64(i * max(entsize, 24))
                    guard let imp = ptr(e + 16) else { continue }
                    out.append(ObjCMethod(selector: str(ptr(e)) ?? "?", types: str(ptr(e + 8)), implementation: imp, isClassMethod: isClass))
                }
            }
        }
        /// The lists behind a method, protocol or property list pointer. Bit 0 marks a
        /// list-of-lists: entsize, count, then entries whose top 48 bits are a signed offset
        /// to one list (the low 16 bits are the image index).
        func lists(_ p: Address?) -> [Address] {
            guard let p else { return [] }
            guard p & 1 != 0 else { return [p] }
            let lol = p & ~1
            guard let entsize = cache.read(UInt32.self, at: lol), let count = cache.read(UInt32.self, at: lol + 4), count < 10_000 else { return [] }
            return (0..<Int(count)).compactMap { i in
                let e = lol + 8 + UInt64(i) * UInt64(max(entsize, 8))
                guard let raw = cache.read(UInt64.self, at: e) else { return nil }
                return Address(bitPattern: Int64(bitPattern: e) &+ (Int64(bitPattern: raw) >> 16))
            }
        }
        func methods(_ p: Address?, isClass: Bool) -> [ObjCMethod] {
            var out: [ObjCMethod] = []
            for l in lists(p) { methodList(l, isClass: isClass, into: &out) }
            return out
        }
        func properties(_ p: Address?, isClass: Bool) -> [ObjCProperty] {
            lists(p).flatMap { list -> [ObjCProperty] in
                guard let entsize = cache.read(UInt32.self, at: list), let count = cache.read(UInt32.self, at: list + 4), count < 100_000 else { return [] }
                return (0..<UInt64(count)).compactMap { i in
                    let e = list + 8 + i * UInt64(max(entsize, 16))
                    guard let name = str(ptr(e)) else { return nil }
                    return ObjCProperty(name: name, attributes: str(ptr(e + 8)) ?? "", isClassProperty: isClass)
                }
            }
        }
        func ivars(_ list: Address?) -> [String] {
            guard let list, let entsize = cache.read(UInt32.self, at: list), let count = cache.read(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            return (0..<Int(count)).compactMap { i in str(ptr(list + 8 + UInt64(i) * UInt64(max(entsize, 32)) + 8)) }
        }
        func protocols(_ p: Address?) -> [String] {
            lists(p).flatMap { l -> [String] in
                guard let count = cache.read(UInt64.self, at: l), count < 10_000 else { return [] }
                return (0..<Int(count)).compactMap { i in ptr(l + 8 + UInt64(i * 8)).flatMap { str(ptr($0 + 8)) } }
            }
        }

        for sec in sections {
            switch sec.kind {
            case .objcClassList:
                for i in 0..<Int(sec.size) / 8 {
                    guard let cls = ptr(sec.address + UInt64(i * 8)), let ro = classRo(cls), let name = str(ptr(ro + 24)) else { continue }
                    var ms = methods(ptr(ro + 32), isClass: false)
                    if let meta = ptr(cls), let mro = classRo(meta) { ms += methods(ptr(mro + 32), isClass: true) }
                    var c = ObjCClass(name: name, address: cls, superclass: className(ptr(cls + 8)), isCategory: false,
                                      methods: ms, ivars: ivars(ptr(ro + 48)), protocols: protocols(ptr(ro + 40)))
                    c.properties = properties(ptr(ro + 64), isClass: false)
                    if let meta = ptr(cls), let mro = classRo(meta) { c.classProperties = properties(ptr(mro + 64), isClass: true) }
                    meta.classes.append(c)
                }
            case .objcCategoryList:
                for i in 0..<Int(sec.size) / 8 {
                    guard let cat = ptr(sec.address + UInt64(i * 8)), let catName = str(ptr(cat)) else { continue }
                    let cls = className(ptr(cat + 8)) ?? "?"
                    let ms = methods(ptr(cat + 16), isClass: false) + methods(ptr(cat + 24), isClass: true)
                    var c = ObjCClass(name: "\(cls)(\(catName))", address: cat, superclass: nil, isCategory: true,
                                      methods: ms, ivars: [], protocols: protocols(ptr(cat + 32)))
                    c.categoryClass = cls
                    c.categoryName = catName
                    c.properties = properties(ptr(cat + 40), isClass: false)
                    c.classProperties = properties(ptr(cat + 48), isClass: true)
                    meta.classes.append(c)
                }
            case .objcSelRefs:
                for i in 0..<Int(sec.size) / 8 {
                    let slot = sec.address + UInt64(i * 8)
                    if let s = str(ptr(slot)) { meta.selectorRefs[slot] = s }
                }
            case .objcClassRefs:
                for i in 0..<Int(sec.size) / 8 {
                    let slot = sec.address + UInt64(i * 8)
                    if let n = className(ptr(slot)) { meta.classRefs[slot] = n }
                }
            default:
                break
            }
        }
        let best = spans.values.max { $0.count < $1.count }
        return (meta, best.map { $0.lo..<$0.hi })
    }
}

// MARK: - Preoptimised hash tables

/// The selector, class and protocol tables that the cache builder writes for libobjc
/// (`ObjCOptimizationHeader`: version, flags, then cache offsets of headerInfoRO, headerInfoRW,
/// selector table, class table, protocol table). Each table is a perfect hash: a fixed header,
/// 256 scramble words, `tab`, one check byte per slot and an int32 string offset per slot
/// (relative to the table). Class and protocol tables follow that with one 64-bit object entry
/// per slot (bit 0 duplicate flag, bits 1-47 cache offset, bits 48-63 objc image index) and a
/// duplicate list. See reads the tables by walking every slot, so it needs no hash function.
extension DyldSharedCache {
    struct ObjCHashTable {
        let address: Address
        let capacity: Int
        let sentinel: UInt32
        let offsetsAddress: Address
        var objectsAddress: Address { offsetsAddress + UInt64(capacity * 4) }
    }

    /// Cache offset field `field` of the ObjC optimisation header as a table.
    func objcHashTable(field: UInt64) -> ObjCHashTable? {
        guard let o = objcOptsAddress, let off = read(UInt64.self, at: o + field), off > 0 else { return nil }
        let t = baseAddress + off
        // version, capacity, occupied, shift, mask, sentinel target, salt (u64), scramble[256], tab[mask+1]
        guard let cap = read(UInt32.self, at: t + 4), cap > 0, cap < 1 << 24, let mask = read(UInt32.self, at: t + 16),
              let sentinel = read(UInt32.self, at: t + 20) else { return nil }
        let tab = UInt64(mask) + 1
        return ObjCHashTable(address: t, capacity: Int(cap), sentinel: sentinel, offsetsAddress: t + 1056 + tab + UInt64(cap))
    }

    /// Visit each occupied slot: (slot, name address).
    func forEachObjCHashSlot(_ t: ObjCHashTable, _ body: (Int, Address) -> Void) {
        guard let raw = bytes(at: t.offsetsAddress, count: t.capacity * 4) else { return }
        for i in 0..<t.capacity {
            let v = raw.loadUnaligned(fromByteOffset: i * 4, as: Int32.self)
            if v == 0 || UInt32(bitPattern: v) == t.sentinel { continue }
            body(i, Address(bitPattern: Int64(bitPattern: t.address) &+ Int64(v)))
        }
    }

    /// Mach header addresses of the images in ObjC order (headerInfoRO), indexed by objc image index.
    var objcHeaderOrder: [Address] {
        guard let o = objcOptsAddress, let off = read(UInt64.self, at: o + 8), off > 0 else { return [] }
        let h = baseAddress + off
        guard let count = read(UInt32.self, at: h), let entsize = read(UInt32.self, at: h + 4), count < 100_000, entsize >= 8 else { return [] }
        return (0..<UInt64(count)).compactMap { i in
            let e = h + 8 + i * UInt64(entsize)
            return read(Int64.self, at: e).map { Address(bitPattern: Int64(bitPattern: e) &+ $0) }
        }
    }

    /// Every selector string in the shared selector table, by name.
    public func objcPreoptimizedSelectors() -> [String: Address] {
        let m = cachedObjCIndex(0) {
            var out: [String: [Address]] = [:]
            guard let t = objcHashTable(field: 24) else { return out }
            forEachObjCHashSlot(t) { _, a in if let s = cString(at: a, limit: 1024) { out[s] = [a] } }
            return out
        }
        return m.compactMapValues(\.first)
    }

    /// Class objects named `name` from the preoptimised class table (several when the name is
    /// defined in more than one image), with the image that defines each.
    public func objcPreoptimizedClasses(named name: String) -> [(address: Address, image: Int?)] {
        objectIndex(key: 1, field: 32)[name, default: []].map { ($0, imageIndex(containing: $0)) }
    }

    /// Canonical protocol objects named `name` from the preoptimised protocol table.
    public func objcPreoptimizedProtocols(named name: String) -> [(address: Address, image: Int?)] {
        objectIndex(key: 2, field: 40)[name, default: []].map { ($0, imageIndex(containing: $0)) }
    }

    /// Number of names in the class (`classes`) and protocol tables.
    public var objcPreoptimizedCounts: (selectors: Int, classes: Int, protocols: Int) {
        (objcPreoptimizedSelectors().count, objectIndex(key: 1, field: 32).count, objectIndex(key: 2, field: 40).count)
    }

    private func objectIndex(key: Int, field: UInt64) -> [String: [Address]] {
        cachedObjCIndex(key) {
            var out: [String: [Address]] = [:]
            guard let t = objcHashTable(field: field) else { return out }
            let dupBase = t.objectsAddress + UInt64(t.capacity * 8)
            let dupCount = read(UInt32.self, at: dupBase).map(Int.init) ?? 0
            func object(_ v: UInt64) -> Address? {
                let off = (v >> 1) & 0x7fff_ffff_ffff
                return off == 0 ? nil : baseAddress + off
            }
            forEachObjCHashSlot(t) { i, a in
                guard let name = cString(at: a, limit: 1024), let v = read(UInt64.self, at: t.objectsAddress + UInt64(i * 8)) else { return }
                if v & 1 == 0 {
                    if let obj = object(v) { out[name, default: []].append(obj) }
                } else {
                    let index = Int((v >> 1) & 0x7fff_ffff_ffff), count = Int(v >> 48)
                    for j in index..<min(index + count, dupCount) {
                        // uint32 count, then packed (unaligned) 64-bit entries
                        if let d = read(UInt64.self, at: dupBase + 4 + UInt64(j * 8)), let obj = object(d),
                           out[name]?.contains(obj) != true { out[name, default: []].append(obj) }
                    }
                }
            }
            return out
        }
    }
}
