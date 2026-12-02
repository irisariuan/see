public import SeeCore
public import SeeLoaders

/// Names and function seeds from C++ RTTI (see `CXXMetadata`). Called once by `Analyzer.run()`
/// during seeding, after the Swift/Objective-C metadata names. Symbol-table and metadata names
/// always win; this only fills addresses without one:
///
/// - typeinfo objects (`typeinfo for ns::Foo`), their name strings, vtables and the MSVC
///   descriptors (`ns::Foo::`vftable'`, `RTTI Complete Object Locator`, …);
/// - virtual functions without a symbol: `ns::Foo::vfunc_3` after the first class (bases first)
///   whose vtable has them in slot 3, so inherited slots keep the base's name. Secondary-vtable
///   slots (usually this-adjusting thunks) are named `ns::Foo::vfunc_<offset>_<slot>`.
public enum CXXNaming {
    static func seed(image: LoadedImage, names: inout [Address: NamedAddress], functionSeeds: inout Set<Address>) {
        let meta = CXXMetadata.of(image)
        guard !meta.isEmpty else { return }
        let msvc = meta.abi == .msvc
        func function(_ a: Address, _ name: String) {
            guard image.isExecutable(a) else { return }
            functionSeeds.insert(a)
            if names[a] != nil { return }
            names[a] = NamedAddress(address: a, name: name, displayName: name, source: .auto, isFunction: true)
        }
        func data(_ a: Address?, _ name: String) {
            guard let a, names[a] == nil else { return }
            names[a] = NamedAddress(address: a, name: name, displayName: name, source: .auto, isFunction: false)
        }
        for c in orderedBasesFirst(meta.classes) {
            if msvc {
                data(c.typeInfo, "\(c.name) `RTTI Type Descriptor'")
                data(c.hierarchyDescriptor, "\(c.name)::`RTTI Class Hierarchy Descriptor'")
            } else {
                data(c.typeInfo, "typeinfo for \(c.name)")
                let p = UInt64(image.architecture.pointerSize)
                if let np = image.pointer(at: c.typeInfo + p), image.isMapped(np) { data(np, "typeinfo name for \(c.name)") }
            }
            for v in c.vtables {
                let label = vtableLabel(v, msvc: msvc)
                if msvc {
                    data(v.addressPoint, label)  // `??_7` names the first slot; the COL pointer precedes it
                } else {
                    data(v.start, label)
                    if v.start != v.addressPoint { data(v.addressPoint, label + "+\(v.addressPoint - v.start)") }
                }
                data(v.completeObjectLocator, "\(c.name)::`RTTI Complete Object Locator'" + (v.subobjectOffset != 0 ? "{at \(v.subobjectOffset)}" : ""))
                for s in v.slots {
                    guard let t = s.target else { continue }
                    let n = v.kind == .primary ? "\(c.name)::vfunc_\(s.index)" : "\(c.name)::vfunc_\(v.subobjectOffset)_\(s.index)"
                    function(t, n)
                }
            }
        }
    }

    static func vtableLabel(_ v: CXXVTable, msvc: Bool) -> String {
        if msvc {
            return "\(v.className)::`vftable'" + (v.baseName.map { "{for `\($0)'}" } ?? "")
        }
        switch v.kind {
        case .primary: return "vtable for \(v.className)"
        case .secondary: return "vtable for \(v.className)" + (v.baseName.map { " (\($0) in \(v.className))" } ?? " (+\(v.subobjectOffset))")
        case .construction: return "construction vtable for \(v.baseName ?? "?")-in-\(v.className)"
        }
    }

    /// Classes ordered so every class comes after its (local) bases.
    public static func orderedBasesFirst(_ classes: [CXXClass]) -> [CXXClass] {
        var byName: [String: CXXClass] = [:]
        for c in classes { byName[c.name] = c }
        var out: [CXXClass] = []
        var done = Set<String>()
        func visit(_ c: CXXClass, depth: Int) {
            guard depth < 64, !done.contains(c.name) else { return }
            done.insert(c.name)
            for b in c.bases { if let bc = byName[b.name] { visit(bc, depth: depth + 1) } }
            out.append(c)
        }
        for c in classes { visit(c, depth: 0) }
        return out
    }

    /// For each virtual function, the class its `this` points to: the first class, bases first,
    /// whose primary vtable holds it; then secondary vtables (thunks, whose `this` is the base
    /// subobject); then structors.
    public static func thisClasses(_ meta: CXXMetadata) -> [Address: String] {
        var out: [Address: String] = [:]
        let ordered = orderedBasesFirst(meta.classes)
        for c in ordered { for v in c.vtables where v.kind == .primary { for s in v.slots { if let t = s.target, out[t] == nil, !s.isPure { out[t] = c.name } } } }
        for c in ordered { for v in c.vtables where v.kind == .secondary { for s in v.slots { if let t = s.target, out[t] == nil, let b = v.baseName { out[t] = b } } } }
        for c in ordered { for m in c.structors where out[m.address] == nil { out[m.address] = c.name } }
        return out
    }
}
