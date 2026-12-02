public import SeeCore
public import SeeLoaders
import Synchronization

/// Which C++ ABI the run-time type information follows.
public enum CXXABI: String, Sendable, Codable {
    /// Itanium C++ ABI (clang/gcc on Mach-O and ELF): `typeinfo` objects and vtables.
    case itanium
    /// Microsoft C++ ABI (PE): RTTI Complete Object Locators and vftables.
    case msvc
}

/// A base class of a recovered C++ class.
public struct CXXBase: Sendable, Codable, Hashable {
    /// Demangled class name.
    public var name: String
    /// Address of the base's typeinfo / type descriptor (nil when it lives in another image).
    public var typeInfo: Address?
    /// Offset of the base subobject inside the derived class (for virtual bases: the offset of
    /// the virtual-base offset in the vtable on Itanium, the vbtable displacement on MSVC).
    public var offset: Int64
    public var isVirtual: Bool
    public var isPublic: Bool
}

/// One slot of a vtable.
public struct CXXVTableSlot: Sendable, Codable, Hashable {
    public var index: Int
    /// Address of the slot itself.
    public var slotAddress: Address
    /// Code address stored in the slot (nil for imports such as `__cxa_pure_virtual`).
    public var target: Address?
    /// Import bound at the slot, when the slot is filled by the dynamic loader.
    public var importName: String?
    /// True for `__cxa_pure_virtual` / `_purecall` slots.
    public var isPure: Bool
}

/// A vtable (Itanium) or vftable (MSVC) of one class.
public struct CXXVTable: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable {
        /// The class's own primary vtable (offset 0).
        case primary
        /// A secondary vtable for a base subobject at a non-zero offset.
        case secondary
        /// An Itanium construction vtable (`_ZTC`), used while a base is constructed.
        case construction
    }
    /// The address point: what an object's vptr holds (the first virtual function slot).
    public var addressPoint: Address
    /// First byte of the vtable (Itanium: the offset-to-top or the vcall/vbase offsets before it;
    /// MSVC: the COL pointer slot).
    public var start: Address
    public var kind: Kind
    /// Offset of the subobject this vtable serves inside the complete object (positive; the
    /// Itanium offset-to-top negated, the MSVC COL `offset`).
    public var subobjectOffset: Int64
    /// The class the vtable belongs to.
    public var className: String
    /// For secondary vtables: the base class whose layout it follows, when known.
    public var baseName: String?
    /// MSVC: the Complete Object Locator.
    public var completeObjectLocator: Address?
    /// Symbol naming the vtable group, when there is one.
    public var symbol: String?
    public var slots: [CXXVTableSlot]
}

/// A C++ class recovered from run-time type information.
public struct CXXClass: Sendable, Codable, Hashable, Identifiable {
    public var id: String { name }
    /// Demangled, fully qualified name (`ns::Widget<int>`).
    public var name: String
    /// Mangled type name as stored in the binary (`N2ns6WidgetIiEE`, `.?AV?$Widget@H@ns@@`).
    public var mangledName: String
    /// Typeinfo object (Itanium) or Type Descriptor (MSVC).
    public var typeInfo: Address
    /// Itanium: `__class_type_info`, `__si_class_type_info` or `__vmi_class_type_info`.
    public var typeInfoKind: String
    /// Direct bases in declaration order.
    public var bases: [CXXBase]
    public var vtables: [CXXVTable]
    /// MSVC: Class Hierarchy Descriptor.
    public var hierarchyDescriptor: Address?
    /// MSVC CHD attributes / Itanium vmi flags (bit 0 non-diamond repeat, bit 1 diamond).
    public var flags: UInt32
    /// Constructors and destructors found by symbol (address, kind such as "C1", "D0").
    public var structors: [CXXMethod]
    /// Every method attributed to this class by symbol name (structors included).
    public var methods: [CXXMethod]

    public var primaryVTable: CXXVTable? { vtables.first { $0.kind == .primary } }
}

/// A function attributed to a class.
public struct CXXMethod: Sendable, Codable, Hashable {
    public var address: Address
    /// Demangled name (or `Class::vfunc_N` for unnamed slots).
    public var name: String
    /// "C1"/"C2"/"D0"/… for Itanium structors, "ctor"/"dtor" for MSVC; nil otherwise.
    public var structorKind: String?
    /// Index in the primary vtable, when the method is virtual.
    public var vtableIndex: Int?
}

/// Where an address sits in the C++ metadata (for the inspector and `cpp_vtable_at`).
public struct CXXAddressRole: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable {
        case typeInfo = "typeinfo", typeInfoName = "typeinfo_name", vtable, vtableSlot = "vtable_slot"
        case virtualFunction = "virtual_function", structor, method
        case completeObjectLocator = "complete_object_locator", hierarchyDescriptor = "class_hierarchy_descriptor"
    }
    public var kind: Kind
    public var className: String
    /// Address point of the vtable involved.
    public var vtable: Address?
    public var slot: Int?
    public var detail: String
}

/// Every C++ class found in one image.
public struct CXXMetadata: Sendable, Codable {
    public var abi: CXXABI?
    public var classes: [CXXClass]
    /// Typeinfo objects found that describe non-class types or classes without a name.
    public var warnings: [String]

    public init(abi: CXXABI? = nil, classes: [CXXClass] = [], warnings: [String] = []) {
        self.abi = abi
        self.classes = classes
        self.warnings = warnings
    }

    public var isEmpty: Bool { classes.isEmpty }

    public func classNamed(_ name: String) -> CXXClass? {
        classes.first { $0.name == name } ?? classes.first { $0.mangledName == name }
            ?? classes.first { $0.name.lowercased() == name.lowercased() }
    }

    /// Direct subclasses of `name`.
    public func subclasses(of name: String) -> [CXXClass] {
        classes.filter { $0.bases.contains { $0.name == name } }
    }

    /// The vtable whose bytes contain `address` (header or slots).
    public func vtable(containing address: Address, pointerSize: Int) -> (CXXClass, CXXVTable)? {
        for c in classes {
            for v in c.vtables {
                let end = v.addressPoint + UInt64(v.slots.count * pointerSize)
                if address >= v.start && address < max(end, v.addressPoint) { return (c, v) }
            }
        }
        return nil
    }

    /// The vtable whose address point is `address`.
    public func vtable(at address: Address) -> (CXXClass, CXXVTable)? {
        for c in classes { if let v = c.vtables.first(where: { $0.addressPoint == address }) { return (c, v) } }
        return nil
    }

    /// Every role `address` plays: typeinfo, vtable, slot, virtual function, structor.
    public func roles(at address: Address, pointerSize: Int) -> [CXXAddressRole] {
        var out: [CXXAddressRole] = []
        for c in classes {
            if c.typeInfo == address {
                out.append(CXXAddressRole(kind: .typeInfo, className: c.name, detail: c.typeInfoKind))
            }
            if c.hierarchyDescriptor == address {
                out.append(CXXAddressRole(kind: .hierarchyDescriptor, className: c.name, detail: "\(c.bases.count) direct bases"))
            }
            for v in c.vtables {
                if v.completeObjectLocator == address {
                    out.append(CXXAddressRole(kind: .completeObjectLocator, className: c.name, vtable: v.addressPoint, detail: "offset \(v.subobjectOffset)"))
                }
                let end = v.addressPoint + UInt64(v.slots.count * pointerSize)
                if address >= v.start && address < v.addressPoint {
                    out.append(CXXAddressRole(kind: .vtable, className: c.name, vtable: v.addressPoint, detail: Self.describe(v)))
                } else if address >= v.addressPoint && address < end {
                    let i = Int((address - v.addressPoint) / UInt64(pointerSize))
                    out.append(CXXAddressRole(kind: .vtableSlot, className: c.name, vtable: v.addressPoint, slot: i, detail: "\(Self.describe(v)), slot \(i)"))
                }
                for s in v.slots where s.target == address {
                    out.append(CXXAddressRole(kind: .virtualFunction, className: c.name, vtable: v.addressPoint, slot: s.index,
                                              detail: "\(Self.describe(v)), slot \(s.index)"))
                }
            }
            for m in c.methods where m.address == address && m.vtableIndex == nil {
                out.append(CXXAddressRole(kind: m.structorKind != nil ? .structor : .method, className: c.name,
                                          detail: m.structorKind.map { CXXNames.structorDescription($0) } ?? m.name))
            }
        }
        return out
    }

    static func describe(_ v: CXXVTable) -> String {
        switch v.kind {
        case .primary: "primary vtable"
        case .secondary: "secondary vtable at +\(v.subobjectOffset)" + (v.baseName.map { " (\($0))" } ?? "")
        case .construction: "construction vtable" + (v.baseName.map { " (\($0))" } ?? "")
        }
    }

    // MARK: Per-image cache

    private struct Entry: @unchecked Sendable {
        weak var image: LoadedImage?
        let metadata: CXXMetadata
    }
    private static let cache = Mutex<[ObjectIdentifier: Entry]>([:])

    /// The C++ metadata of `image`, parsed on first use (Itanium for Mach-O/ELF, MSVC for PE).
    public static func of(_ image: LoadedImage) -> CXXMetadata {
        let key = ObjectIdentifier(image)
        if let e = cache.withLock({ $0[key] }), e.image === image { return e.metadata }
        let m = Trace.interval("analysis.cxx") { parse(image) }
        cache.withLock { c in
            c = c.filter { $0.value.image != nil }
            c[key] = Entry(image: image, metadata: m)
        }
        return m
    }

    /// Parse without caching.
    public static func parse(_ image: LoadedImage) -> CXXMetadata {
        switch image.format {
        case .pe: MSVCRTTI.parse(image)
        default: ItaniumRTTI.parse(image)
        }
    }
}
