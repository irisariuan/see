import SeeCore
import SeeLoaders

/// Microsoft C++ ABI run-time type information (PE):
///
/// - RTTI Complete Object Locator (`??_R4`): `{signature, offset, cdOffset, TypeDescriptor,
///   ClassHierarchyDescriptor[, self]}`; signature 1 with image-relative references on x64,
///   0 with absolute pointers on x86.
/// - Type Descriptor (`??_R0`): `{type_info vftable, spare, ".?AVName@@"}`.
/// - Class Hierarchy Descriptor (`??_R3`): `{signature, attributes, numBaseClasses, BaseClassArray}`.
/// - Base Class Array (`??_R2`) of Base Class Descriptors (`??_R1`): `{TypeDescriptor,
///   numContainedBases, PMD{mdisp, pdisp, vdisp}, attributes[, CHD]}`. The array lists the class
///   itself and every base in pre-order; direct bases are found by skipping contained bases.
/// - vftable (`??_7`): the slot before it points at the COL; then code pointers.
enum MSVCRTTI {
    struct Locator {
        var address: Address
        var offset: Int64
        var typeDescriptor: Address
        var hierarchy: Address?
    }

    static func parse(_ image: LoadedImage) -> CXXMetadata {
        let ptr = image.architecture.pointerSize
        let p = UInt64(ptr)
        let is64 = ptr == 8
        let base = image.imageBase

        func u32(_ a: Address) -> UInt32? { image.readInteger(UInt32.self, at: a) }
        func i32(_ a: Address) -> Int32? { image.readInteger(Int32.self, at: a) }
        /// An image-relative reference (x64) or an absolute pointer (x86).
        func ref(_ a: Address) -> Address? {
            if is64 {
                guard let r = u32(a), r != 0 else { return nil }
                let t = base + Address(r)
                return image.isMapped(t) ? t : nil
            }
            guard let t = image.pointer(at: a), t != 0, image.isMapped(t) else { return nil }
            return t
        }
        var tdNames: [Address: String?] = [:]
        func typeDescriptorName(_ td: Address) -> String? {
            if let n = tdNames[td] { return n }
            var n: String?
            if let s = image.cString(at: td + 2 * p, limit: 4096), s.hasPrefix(".?A") { n = s }
            tdNames[td] = n
            return n
        }

        let rdata = image.sections.filter { !image.isExecutable($0.address) && ($0.kind == .constData || $0.kind == .data) && $0.size < 1 << 30 }

        // 1. Complete Object Locators.
        var locators: [Address: Locator] = [:]
        for sec in rdata {
            var a = (sec.address + 3) & ~3
            let end = sec.address + sec.size
            while a + (is64 ? 24 : 20) <= end {
                defer { a += 4 }
                guard let sig = u32(a), sig == (is64 ? 1 : 0) else { continue }
                if is64 {
                    guard u32(a + 20).map({ base + Address($0) }) == a else { continue }
                }
                guard let off = u32(a + 4), off < 1 << 24, let td = ref(a + 12), typeDescriptorName(td) != nil else { continue }
                locators[a] = Locator(address: a, offset: Int64(off), typeDescriptor: td, hierarchy: ref(a + 16))
            }
        }
        guard !locators.isEmpty else { return CXXMetadata() }

        // 2. vftables: pointer slots holding a COL address.
        var colSlots: [(slot: Address, col: Address)] = []
        if !image.fixups.isEmpty {
            for (slot, f) in image.fixups { if case .rebase(let t) = f, locators[t] != nil { colSlots.append((slot, t)) } }
        }
        if colSlots.isEmpty {
            for sec in rdata {
                var a = (sec.address + p - 1) & ~(p - 1)
                while a + p <= sec.address + sec.size {
                    if let t = image.pointer(at: a), locators[t] != nil { colSlots.append((a, t)) }
                    a += p
                }
            }
        }
        colSlots.sort { $0.slot < $1.slot }
        let colSlotSet = Set(colSlots.map(\.slot))

        // 3. Classes from type descriptors and hierarchy descriptors.
        var classByTD: [Address: CXXClass] = [:]
        func name(ofTD td: Address) -> (String, String) {
            let mangled = typeDescriptorName(td) ?? ""
            return (MSVCDemangler.typeDescriptorName(mangled) ?? mangled, mangled)
        }
        func classFor(td: Address, chd: Address?) -> CXXClass {
            if let c = classByTD[td] { return c }
            let (n, m) = name(ofTD: td)
            var c = CXXClass(name: n, mangledName: m, typeInfo: td, typeInfoKind: "TypeDescriptor", bases: [], vtables: [],
                             hierarchyDescriptor: chd, flags: 0, structors: [], methods: [])
            if let chd, let attrs = u32(chd + 4), let count = u32(chd + 8), count <= 4096, let bca = ref(chd + 12) {
                c.flags = attrs
                struct BCD { var td: Address; var contained: Int; var mdisp: Int64; var pdisp: Int64; var attrs: UInt32 }
                var bcds: [BCD] = []
                for k in 0..<Int(count) {
                    guard let d = ref(bca + UInt64(k) * 4), let btd = ref(d) else { break }
                    bcds.append(BCD(td: btd, contained: Int(u32(d + 4) ?? 0), mdisp: Int64(i32(d + 8) ?? 0),
                                    pdisp: Int64(i32(d + 12) ?? -1), attrs: u32(d + 20) ?? 0))
                }
                var k = 1
                while k < bcds.count {
                    let b = bcds[k]
                    c.bases.append(CXXBase(name: name(ofTD: b.td).0, typeInfo: b.td, offset: b.pdisp >= 0 ? b.pdisp : b.mdisp,
                                           isVirtual: b.pdisp >= 0, isPublic: b.attrs & 0x2 == 0 /* BCD_PRIVORPROTBASE */))
                    k += 1 + max(0, b.contained)
                }
            }
            classByTD[td] = c
            return c
        }
        for l in locators.values.sorted(by: { $0.address < $1.address }) { _ = classFor(td: l.typeDescriptor, chd: l.hierarchy) }

        // 4. vftable slots.
        for (slot, col) in colSlots {
            guard let l = locators[col] else { continue }
            let ap = slot + p
            var slots: [CXXVTableSlot] = []
            var s = ap
            while slots.count < 8192, !colSlotSet.contains(s), locators[s] == nil {
                if let imp = image.boundImport(at: s) {
                    slots.append(CXXVTableSlot(index: slots.count, slotAddress: s, target: nil, importName: imp, isPure: imp.contains("purecall")))
                } else if let t = image.pointer(at: s), t != 0, image.isExecutable(t) {
                    slots.append(CXXVTableSlot(index: slots.count, slotAddress: s, target: t, importName: nil, isPure: false))
                } else { break }
                s += p
            }
            var c = classFor(td: l.typeDescriptor, chd: l.hierarchy)
            let baseName = l.offset == 0 ? nil : c.bases.first { $0.offset == l.offset }?.name
            c.vtables.append(CXXVTable(addressPoint: ap, start: slot, kind: l.offset == 0 ? .primary : .secondary,
                                       subobjectOffset: l.offset, className: c.name, baseName: baseName,
                                       completeObjectLocator: col, symbol: nil, slots: slots))
            classByTD[l.typeDescriptor] = c
        }

        var classes = Array(classByTD.values)
        // Name the secondary vftables by the base they are "for" when the offset did not tell.
        for i in classes.indices {
            classes[i].vtables.sort { $0.subobjectOffset < $1.subobjectOffset }
            if classes[i].vtables.filter({ $0.kind == .primary }).count > 1 {
                for k in classes[i].vtables.indices.dropFirst() where classes[i].vtables[k].kind == .primary { classes[i].vtables[k].kind = .construction }
            }
        }
        ItaniumRTTI.attachMethods(&classes, image: image, abi: .msvc)
        classes.sort { $0.name < $1.name }
        return CXXMetadata(abi: .msvc, classes: classes)
    }
}
