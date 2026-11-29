import SeeCore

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
/// Gaps: preoptimised protocol/class hash tables, Swift class metadata beyond the ObjC view and
/// class properties are not read; categories attached at runtime by libobjc are not merged.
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
        func methods(_ p: Address?, isClass: Bool) -> [ObjCMethod] {
            guard let p else { return [] }
            var out: [ObjCMethod] = []
            if p & 1 != 0 {
                let lol = p & ~1
                guard let entsize = cache.read(UInt32.self, at: lol), let count = cache.read(UInt32.self, at: lol + 4), count < 10_000 else { return [] }
                for i in 0..<Int(count) {
                    let e = lol + 8 + UInt64(i) * UInt64(max(entsize, 8))
                    guard let raw = cache.read(UInt64.self, at: e) else { continue }
                    let off = Int64(bitPattern: raw) >> 16
                    methodList(Address(bitPattern: Int64(bitPattern: e) &+ off), isClass: isClass, into: &out)
                }
            } else {
                methodList(p, isClass: isClass, into: &out)
            }
            return out
        }
        func ivars(_ list: Address?) -> [String] {
            guard let list, let entsize = cache.read(UInt32.self, at: list), let count = cache.read(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            return (0..<Int(count)).compactMap { i in str(ptr(list + 8 + UInt64(i) * UInt64(max(entsize, 32)) + 8)) }
        }
        func protocols(_ p: Address?) -> [String] {
            guard let p else { return [] }
            if p & 1 != 0 { return [] } // list-of-lists of protocols: not decoded
            guard let count = cache.read(UInt64.self, at: p), count < 10_000 else { return [] }
            return (0..<Int(count)).compactMap { i in ptr(p + 8 + UInt64(i * 8)).flatMap { str(ptr($0 + 8)) } }
        }

        for sec in sections {
            switch sec.kind {
            case .objcClassList:
                for i in 0..<Int(sec.size) / 8 {
                    guard let cls = ptr(sec.address + UInt64(i * 8)), let ro = classRo(cls), let name = str(ptr(ro + 24)) else { continue }
                    var ms = methods(ptr(ro + 32), isClass: false)
                    if let meta = ptr(cls), let mro = classRo(meta) { ms += methods(ptr(mro + 32), isClass: true) }
                    meta.classes.append(ObjCClass(name: name, address: cls, superclass: className(ptr(cls + 8)), isCategory: false,
                                                  methods: ms, ivars: ivars(ptr(ro + 48)), protocols: protocols(ptr(ro + 40))))
                }
            case .objcCategoryList:
                for i in 0..<Int(sec.size) / 8 {
                    guard let cat = ptr(sec.address + UInt64(i * 8)), let catName = str(ptr(cat)) else { continue }
                    let cls = className(ptr(cat + 8)) ?? "?"
                    let ms = methods(ptr(cat + 16), isClass: false) + methods(ptr(cat + 24), isClass: true)
                    meta.classes.append(ObjCClass(name: "\(cls)(\(catName))", address: cat, superclass: nil, isCategory: true,
                                                  methods: ms, ivars: [], protocols: protocols(ptr(cat + 32))))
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
