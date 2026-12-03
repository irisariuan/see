import SeeCore
import SeeLoaders

/// Itanium C++ ABI run-time type information (Mach-O and ELF):
///
/// - typeinfo objects: `{vptr → __cxxabiv1::__class_type_info vtable + 2, name}`, plus one base
///   pointer for `__si_class_type_info`, or flags, a base count and `{base, offset_flags}` pairs
///   for `__vmi_class_type_info`. Found by symbol (`_ZTI…`) and, on stripped images, by the
///   loader fixup that points their vptr at one of the three runtime vtables.
/// - vtables: `[vcall/vbase offsets…][offset-to-top][typeinfo*][slots…]`; the address point
///   is the first slot. Found as pointer slots holding a known typeinfo address, preceded by a
///   plausible offset-to-top and followed by code pointers. Offset 0 makes a primary vtable,
///   others are secondary vtables of the same group; `_ZTC` groups are construction vtables.
enum ItaniumRTTI {
    struct TypeInfo {
        var address: Address
        var kind: String
        var mangled: String
        var name: String
        var bases: [CXXBase]
        var flags: UInt32
        /// Bytes the object occupies (to keep its base pointers from looking like vtables).
        var size: Int
    }

    static let runtimeKinds: [(needle: String, kind: String)] = [
        ("17__class_type_infoE", "__class_type_info"),
        ("20__si_class_type_infoE", "__si_class_type_info"),
        ("21__vmi_class_type_infoE", "__vmi_class_type_info"),
    ]

    static func parse(_ image: LoadedImage) -> CXXMetadata {
        let ptr = image.architecture.pointerSize
        let p = UInt64(ptr)

        // Symbols of interest, by address and by kind.
        var symbolAt: [Address: String] = [:]
        var vtableSymbols: [(Address, String, UInt64?)] = []
        var typeinfoSymbols: [Address: String] = [:]
        for s in image.symbols {
            guard let m = CXXNames.itaniumSymbol(s.name) else { continue }
            if m.hasPrefix("_ZT") { symbolAt[s.address] = m }
            if m.hasPrefix("_ZTI") { typeinfoSymbols[s.address] = m }
            if m.hasPrefix("_ZTV") || m.hasPrefix("_ZTC") { vtableSymbols.append((s.address, m, s.size)) }
        }
        vtableSymbols.sort { $0.0 < $1.0 }
        // Weak definitions (template instantiations, inline key functions) are referenced through
        // binds that resolve back into this image: map those names to their local addresses.
        var localByName: [String: Address] = [:]
        for s in image.symbols where image.isMapped(s.address) && s.address != 0 { localByName[s.name] = s.address }
        func local(_ bound: String?) -> Address? { bound.flatMap { localByName[$0] ?? localByName[ELFSymbolVersion.baseName($0)] } }

        // Statically linked runtime vtables (libc++abi inside the image).
        var localRuntimeVTables: [Address: String] = [:]
        for (a, m) in symbolAt where m.hasPrefix("_ZTVN10__cxxabiv1") {
            for r in runtimeKinds where m.contains(r.needle) { localRuntimeVTables[a + 2 * p] = r.kind }
        }

        func runtimeKind(_ name: String) -> String? {
            guard name.contains("__cxxabiv1") || name.contains("10__cxxabiv1") else { return nil }
            return runtimeKinds.first { name.contains($0.needle) }?.kind
        }
        func typeInfoKind(at a: Address) -> String? {
            if let imp = image.boundImport(at: a) { return runtimeKind(imp) }
            if let t = image.pointer(at: a) { return localRuntimeVTables[t] }
            return nil
        }

        // 1. Candidate typeinfo objects.
        var candidates = Set<Address>()
        for (a, _) in typeinfoSymbols { candidates.insert(a) }
        for (slot, f) in image.fixups {
            switch f {
            case .bind(let idx, _):
                if idx < image.importNames.count, runtimeKind(image.importNames[idx]) != nil { candidates.insert(slot) }
            case .rebase(let t):
                if localRuntimeVTables[t] != nil { candidates.insert(slot) }
            }
        }
        if image.fixups.isEmpty, !localRuntimeVTables.isEmpty {
            forEachDataSlot(image) { slot in
                if let t = image.pointer(at: slot), localRuntimeVTables[t] != nil { candidates.insert(slot) }
            }
        }

        // 2. Parse them.
        var infos: [Address: TypeInfo] = [:]
        var warnings: [String] = []
        for a in candidates.sorted() {
            guard let kind = typeInfoKind(at: a) else { continue }
            var mangled = ""
            if let np = image.pointer(at: a + p), let s = image.cString(at: np, limit: 4096) { mangled = s }
            var name = CXXNames.demangleItaniumType(mangled)
            if name == nil, let sym = typeinfoSymbols[a] { name = Demangler.demangle(sym).map { strip($0, "typeinfo for ") } }
            if mangled.isEmpty, let sym = typeinfoSymbols[a] { mangled = String(sym.dropFirst(4)) }
            guard let className = name, !className.isEmpty else {
                warnings.append("typeinfo at \(a.hex) has no readable name")
                continue
            }
            var info = TypeInfo(address: a, kind: kind, mangled: mangled, name: className, bases: [], flags: 0, size: 2 * ptr)
            switch kind {
            case "__si_class_type_info":
                info.size = 3 * ptr
                if let b = baseRef(image, at: a + 2 * p, local: localByName) {
                    info.bases = [CXXBase(name: b.name ?? "", typeInfo: b.address, offset: 0, isVirtual: false, isPublic: true)]
                }
            case "__vmi_class_type_info":
                let flags = image.readInteger(UInt32.self, at: a + 2 * p) ?? 0
                let count = Int(image.readInteger(UInt32.self, at: a + 2 * p + 4) ?? 0)
                info.flags = flags
                guard count <= 4096 else { warnings.append("typeinfo for \(className): implausible base count \(count)"); break }
                info.size = 2 * ptr + 8 + count * 2 * ptr
                for k in 0..<count {
                    let e = a + 2 * p + 8 + UInt64(k) * 2 * p
                    let raw: Int64 = ptr == 8 ? (image.readInteger(Int64.self, at: e + p) ?? 0) : Int64(image.readInteger(Int32.self, at: e + p) ?? 0)
                    guard let b = baseRef(image, at: e, local: localByName) else { continue }
                    info.bases.append(CXXBase(name: b.name ?? "", typeInfo: b.address, offset: raw >> 8,
                                              isVirtual: raw & 1 != 0, isPublic: raw & 2 != 0))
                }
            default: break
            }
            infos[a] = info
        }
        // Resolve local base names.
        for (a, var info) in infos {
            for k in info.bases.indices where info.bases[k].name.isEmpty {
                if let t = info.bases[k].typeInfo { info.bases[k].name = infos[t]?.name ?? "typeinfo@\(t.hex)" }
            }
            infos[a] = info
        }
        guard !infos.isEmpty else { return CXXMetadata(warnings: warnings) }

        // 3. Vtables: slots holding a typeinfo address, outside typeinfo objects.
        var inTypeInfo = Set<Address>()
        for i in infos.values { var o = 0; while o < i.size { inTypeInfo.insert(i.address + UInt64(o)); o += ptr } }
        var typeinfoSlots: [Address] = []
        if !image.fixups.isEmpty {
            for (slot, f) in image.fixups where !inTypeInfo.contains(slot) {
                switch f {
                case .rebase(let t): if infos[t] != nil { typeinfoSlots.append(slot) }
                case .bind(let idx, _):
                    if idx < image.importNames.count, let t = local(image.importNames[idx]), infos[t] != nil { typeinfoSlots.append(slot) }
                }
            }
        }
        if image.fixups.isEmpty || typeinfoSlots.isEmpty {
            forEachDataSlot(image) { slot in
                if !inTypeInfo.contains(slot), image.fixups[slot] == nil, let t = image.pointer(at: slot), infos[t] != nil { typeinfoSlots.append(slot) }
            }
        }
        typeinfoSlots = Array(Set(typeinfoSlots)).sorted()
        let tiSlotSet = Set(typeinfoSlots)

        func signedWord(_ a: Address) -> Int64? {
            guard image.fixups[a] == nil else { return nil }
            return ptr == 8 ? image.readInteger(Int64.self, at: a) : image.readInteger(Int32.self, at: a).map(Int64.init)
        }

        var vtablesByClass: [Address: [CXXVTable]] = [:]
        var prevEnd: Address = 0
        for ti in typeinfoSlots {
            guard let tAddr = image.pointer(at: ti) ?? local(image.boundImport(at: ti)), let info = infos[tAddr],
                  let off = signedWord(ti - p), off <= 0, off > -(1 << 28), off % 4 == 0 else { continue }
            let ap = ti + p
            var slots: [CXXVTableSlot] = []
            var s = ap
            while slots.count < 8192 {
                if tiSlotSet.contains(s + p) || symbolAt[s] != nil && s != ap || inTypeInfo.contains(s) { break }
                if let imp = image.boundImport(at: s), let t = local(imp), image.isExecutable(t) {
                    slots.append(CXXVTableSlot(index: slots.count, slotAddress: s, target: t, importName: nil, isPure: false))
                } else if let imp = image.boundImport(at: s) {
                    let bare = imp.hasPrefix("_") ? String(imp.dropFirst()) : imp
                    if bare.hasPrefix("_ZT") || bare.hasPrefix("ZT") { break }
                    let pure = imp.contains("pure_virtual") || imp.contains("deleted_virtual")
                    slots.append(CXXVTableSlot(index: slots.count, slotAddress: s, target: nil, importName: imp, isPure: pure))
                } else if let t = image.pointer(at: s), t != 0, image.isExecutable(t) {
                    slots.append(CXXVTableSlot(index: slots.count, slotAddress: s, target: t, importName: nil, isPure: false))
                } else {
                    break
                }
                s += p
            }
            // Start: the offset-to-top, extended back over vcall/vbase offsets.
            var start = ti - p
            var back = start
            while back >= p, back - p >= prevEnd, symbolAt[back] == nil, !tiSlotSet.contains(back - p) {
                guard let v = signedWord(back - p), v > -(1 << 28), v < (1 << 28), !inTypeInfo.contains(back - p) else { break }
                back -= p
                if back < start - 64 * p { break }
            }
            // Only keep the extension when a vtable symbol confirms it or the offsets are non-zero.
            let group = vtableSymbols.last { $0.0 <= ti - p && (ti - p) - $0.0 < max($0.2 ?? 0, 1 << 16) }
            if let g = group, g.0 >= back { start = g.0 } else if back < start, (back..<start).contains(where: { (signedWord($0) ?? 0) != 0 }) { start = back }
            prevEnd = s
            var kind: CXXVTable.Kind = off == 0 ? .primary : .secondary
            var owner = info.name
            var baseName: String?
            if let g = group, g.1.hasPrefix("_ZTC") {
                kind = .construction
                if let d = Demangler.demangle(g.1), let r = d.range(of: "-in-") {
                    baseName = strip(String(d[..<r.lowerBound]), "construction vtable for ")
                    owner = String(d[r.upperBound...])
                }
            }
            var v = CXXVTable(addressPoint: ap, start: start, kind: kind, subobjectOffset: -off, className: owner, baseName: baseName,
                              completeObjectLocator: nil, symbol: group.map { $0.1 }, slots: slots)
            if kind == .secondary {
                v.baseName = info.bases.first { !$0.isVirtual && $0.offset == -off }?.name
            }
            let key = kind == .construction ? (infos.first { $0.value.name == owner }?.key ?? tAddr) : tAddr
            if v.kind == .primary, vtablesByClass[key]?.contains(where: { $0.kind == .primary }) == true { v.kind = .construction }
            vtablesByClass[key, default: []].append(v)
        }

        // 4. Classes, with methods attributed by symbol.
        var classes: [CXXClass] = []
        for info in infos.values.sorted(by: { $0.address < $1.address }) {
            classes.append(CXXClass(name: info.name, mangledName: info.mangled, typeInfo: info.address, typeInfoKind: info.kind,
                                    bases: info.bases, vtables: vtablesByClass[info.address] ?? [], hierarchyDescriptor: nil,
                                    flags: info.flags, structors: [], methods: []))
        }
        attachMethods(&classes, image: image, abi: .itanium)
        classes.sort { $0.name < $1.name }
        return CXXMetadata(abi: .itanium, classes: classes, warnings: warnings)
    }

    static func strip(_ s: String, _ prefix: String) -> String { s.hasPrefix(prefix) ? String(s.dropFirst(prefix.count)) : s }

    /// A base-class typeinfo reference: a local address, or an import (`_ZTISt9exception`).
    static func baseRef(_ image: LoadedImage, at a: Address, local: [String: Address]) -> (address: Address?, name: String?)? {
        if let imp = image.boundImport(at: a), let t = local[imp] { return (t, nil) }
        if let imp = image.boundImport(at: a) {
            let d = Demangler.demangle(imp).map { strip($0, "typeinfo for ") }
            return (nil, d ?? imp)
        }
        if let t = image.pointer(at: a), t != 0 { return (t, nil) }
        return nil
    }

    /// Every pointer-aligned slot in writable or constant data sections.
    static func forEachDataSlot(_ image: LoadedImage, _ body: (Address) -> Void) {
        let p = UInt64(image.architecture.pointerSize)
        for sec in image.sections where sec.kind == .data || sec.kind == .constData || sec.kind == .nonLazyPointers || sec.kind == .other && sec.name.hasPrefix(".data") {
            guard !image.isExecutable(sec.address), sec.size < 1 << 30 else { continue }
            var a = (sec.address + p - 1) & ~(p - 1)
            while a + p <= sec.address + sec.size {
                body(a)
                a += p
            }
        }
    }

    /// Attribute symbol-named functions (`Owner::member(…)`) to known classes; record structors
    /// and primary-vtable indices.
    static func attachMethods(_ classes: inout [CXXClass], image: LoadedImage, abi: CXXABI) {
        var index: [String: Int] = [:]
        for (i, c) in classes.enumerated() { index[c.name] = i }
        var seen = Set<Address>()
        for s in image.symbols where image.isExecutable(s.address) {
            let demangled: String?
            let kind: String?
            switch abi {
            case .itanium:
                guard CXXNames.itaniumSymbol(s.name) != nil else { continue }
                demangled = Demangler.demangle(s.name)
                kind = CXXNames.itaniumStructorKind(s.name)
            case .msvc:
                guard s.name.hasPrefix("?") else { continue }
                demangled = MSVCDemangler.shortName(s.name)
                kind = msvcStructorKind(s.name)
            }
            guard let d = demangled, let parts = CXXNames.split(d), let owner = parts.owner, let ci = index[owner] else { continue }
            guard seen.insert(s.address).inserted || classes[ci].methods.allSatisfy({ $0.address != s.address }) else { continue }
            let vi = classes[ci].primaryVTable?.slots.first { $0.target == s.address }?.index
            let m = CXXMethod(address: s.address, name: d, structorKind: kind, vtableIndex: vi)
            classes[ci].methods.append(m)
            if kind != nil { classes[ci].structors.append(m) }
        }
        for i in classes.indices {
            classes[i].methods.sort { $0.address < $1.address }
            classes[i].structors.sort { $0.address < $1.address }
        }
    }

    static func msvcStructorKind(_ name: String) -> String? {
        if name.hasPrefix("??0") { return "ctor" }
        if name.hasPrefix("??1") { return "dtor" }
        if name.hasPrefix("??_E") { return "vdtor" }
        if name.hasPrefix("??_G") { return "sdtor" }
        return nil
    }
}
