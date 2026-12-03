public import SeeCore
import Foundation
import Synchronization

// Swift reflection metadata model (the `__TEXT,__swift5_*` sections).
// Layouts follow swift/include/swift/ABI/Metadata.h, MetadataValues.h and
// swift/RemoteInspection/Records.h. Everything here is plain Sendable data; mangled type
// names have their symbolic references already resolved to textual manglings, and are
// demangled on demand (`typeName`, `superclass`, ...) so parsing stays cheap.

public enum SwiftContextKind: String, Sendable, Codable, CaseIterable {
    case module, `extension`, anonymous, `protocol`, opaqueType = "opaque_type"
    case `class`, `struct`, `enum`, unknown

    init(raw: UInt32) {
        switch raw {
        case 0: self = .module
        case 1: self = .extension
        case 2: self = .anonymous
        case 3: self = .protocol
        case 4: self = .opaqueType
        case 16: self = .class
        case 17: self = .struct
        case 18: self = .enum
        default: self = .unknown
        }
    }

    public var isNominalType: Bool { self == .class || self == .struct || self == .enum }
}

/// A requirement of a generic signature (`T: P`, `T == U`, `T: AnyObject`, ...).
public struct SwiftGenericRequirement: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case conformance, sameType = "same_type", baseClass = "base_class", sameConformance = "same_conformance", sameShape = "same_shape", invertedProtocols = "inverted_protocols", layout, unknown }
    public var kind: Kind
    /// Mangled subject (resolved), e.g. "x" or "q_".
    public var mangledParam: String
    /// Protocol name for `.conformance`; resolved mangled type for `.sameType` / `.baseClass`; layout name.
    public var rhs: String
    public var hasKeyArgument: Bool

    public var description: String {
        let p = SwiftDemangle.typeName(mangledParam)
        switch kind {
        case .conformance: return "\(p): \(rhs)"
        case .sameType: return "\(p) == \(SwiftDemangle.typeName(rhs))"
        case .baseClass: return "\(p): \(SwiftDemangle.typeName(rhs))"
        case .layout: return "\(p): \(rhs)"
        default: return "\(p) \(kind.rawValue) \(rhs)"
        }
    }
}

public struct SwiftGenericSignature: Sendable, Codable, Hashable {
    public var parameterCount: Int
    public var keyArgumentCount: Int
    public var requirements: [SwiftGenericRequirement]
    public var hasTypePacks: Bool
    public var hasValues: Bool
    /// "<A, B where A: P>"
    public var description: String {
        let letters = (0..<parameterCount).map { SwiftDemangle.genericParamName(depth: 0, index: $0) }
        let reqs = requirements.filter { $0.kind != .invertedProtocols }.map(\.description)
        return "<" + letters.joined(separator: ", ") + (reqs.isEmpty ? "" : " where " + reqs.joined(separator: ", ")) + ">"
    }
}

/// One stored property / enum case record from a field descriptor.
public struct SwiftField: Sendable, Codable, Hashable {
    public var name: String
    /// Resolved mangled type (empty for an enum case without payload).
    public var mangledTypeName: String
    public var flags: UInt32

    public var isVar: Bool { flags & 0x2 != 0 }
    public var isIndirectCase: Bool { flags & 0x1 != 0 }
    public var isArtificial: Bool { flags & 0x4 != 0 }
    /// Demangled type ("Swift.Int"), or "" when there is no type.
    public var typeName: String { mangledTypeName.isEmpty ? "" : SwiftDemangle.typeName(mangledTypeName) }
}

public struct SwiftEnumCase: Sendable, Codable, Hashable {
    public var name: String
    /// Demangled payload type, nil for a case without payload.
    public var payloadType: String?
    public var isIndirect: Bool
}

/// A class vtable entry (TargetMethodDescriptor).
public struct SwiftMethod: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case method, `init`, getter, setter, modify, read, modify2, read2, unknown }
    /// Index within this class's own vtable slice.
    public var index: Int
    /// Address of the method descriptor (what override tables and method-descriptor symbols point at).
    public var descriptor: Address
    public var flags: UInt32
    /// Code address of the implementation (async function pointers already followed), nil for none.
    public var implementation: Address?
    /// Heuristic name relative to the class, e.g. "name.getter", "method#3", "init#0".
    public var label: String

    public var kind: Kind {
        switch flags & 0xf {
        case 0: .method
        case 1: .`init`
        case 2: .getter
        case 3: .setter
        case 4: .modify
        case 5: .read
        case 6: .read2
        case 7: .modify2
        default: .unknown
        }
    }
    public var isInstance: Bool { flags & 0x10 != 0 }
    public var isDynamic: Bool { flags & 0x20 != 0 }
    public var isAsync: Bool { flags & 0x40 != 0 }
}

/// A class method override table entry (TargetMethodOverrideDescriptor).
public struct SwiftMethodOverride: Sendable, Codable, Hashable {
    /// Overridden class: qualified name (local or from an imported nominal type descriptor symbol).
    public var baseClass: String
    /// Local address of the overridden class's descriptor (nil when imported).
    public var baseClassDescriptor: Address?
    /// Overridden method: local descriptor address (nil when imported).
    public var baseMethodDescriptor: Address?
    /// Demangled method descriptor symbol of the overridden method when imported (e.g.
    /// "SwiftUI.View.body.getter : A.Body"), or the base class's heuristic label when local.
    public var baseMethod: String
    public var implementation: Address?
    /// Name for the implementation, e.g. "main.Dog.speak() -> Swift.String".
    public var label: String
}

/// A protocol requirement (TargetProtocolRequirement).
public struct SwiftProtocolRequirement: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable { case baseProtocol = "base_protocol", method, `init`, getter, setter, read, modify, associatedTypeAccessFunction = "associated_type_access_function", associatedConformanceAccessFunction = "associated_conformance_access_function", unknown }
    public var index: Int
    public var address: Address
    public var flags: UInt32
    public var defaultImplementation: Address?
    /// Requirement name from its method descriptor symbol when present, else "requirement#N.kind".
    public var label: String

    public var kind: Kind {
        switch flags & 0xf {
        case 0: .baseProtocol
        case 1: .method
        case 2: .`init`
        case 3: .getter
        case 4: .setter
        case 5: .read
        case 6: .modify
        case 7: .associatedTypeAccessFunction
        case 8: .associatedConformanceAccessFunction
        default: .unknown
        }
    }
    public var isInstance: Bool { flags & 0x10 != 0 }
    public var isAsync: Bool { flags & 0x20 != 0 }
    /// Witness table slot (slot 0 holds the conformance descriptor).
    public var witnessTableSlot: Int { index + 1 }
}

/// A nominal type, protocol or other context descriptor.
public struct SwiftType: Sendable, Codable, Hashable {
    public var address: Address
    public var kind: SwiftContextKind
    public var flags: UInt32
    /// Simple name ("Dog").
    public var name: String
    /// Qualified name ("main.Animal.Dog").
    public var fullName: String
    public var module: String
    /// Qualified name of the enclosing type or extension context (nil when the parent is the module).
    public var parent: String?
    /// Resolved mangled name of the type (e.g. "4main3DogC"); `"$s" + mangledName` demangles.
    public var mangledName: String
    public var generics: SwiftGenericSignature?
    public var accessFunction: Address?
    public var fieldDescriptor: Address?
    public var fields: [SwiftField] = []

    // Class
    public var superclassMangledName: String?
    public var vtableOffset: Int?
    public var vtable: [SwiftMethod] = []
    public var overrides: [SwiftMethodOverride] = []
    public var numImmediateMembers: Int?
    public var hasResilientSuperclass = false
    /// Name of the resilient superclass (a type descriptor, or an ObjC class name or object).
    public var resilientSuperclass: String?
    /// The ObjC resilient class stub (`...Ms`) that categories and class references use when the
    /// class has a resilient ancestry and is visible to ObjC.
    public var objcResilientClassStub: Address?
    // Struct / class
    public var numFields: Int?
    public var fieldOffsetVectorOffset: Int?
    // Enum
    public var numPayloadCases: Int?
    public var numEmptyCases: Int?
    // Protocol
    public var protocolRequirements: [SwiftProtocolRequirement] = []
    public var associatedTypeNames: [String] = []
    public var requirementSignature: [SwiftGenericRequirement] = []

    public var isGeneric: Bool { flags & 0x80 != 0 }
    public var isUnique: Bool { flags & 0x40 != 0 }
    public var kindSpecificFlags: UInt16 { UInt16(flags >> 16) }
    public var superclass: String? { superclassMangledName.map(SwiftDemangle.typeName) }

    /// Enum cases (payload cases come first in the field descriptor).
    public var enumCases: [SwiftEnumCase] {
        guard kind == .enum else { return [] }
        return fields.map { SwiftEnumCase(name: $0.name, payloadType: $0.mangledTypeName.isEmpty ? nil : $0.typeName, isIndirect: $0.isIndirectCase) }
    }

    /// Name shown in listings: full name plus generic parameters.
    public var displayName: String {
        guard let g = generics, g.parameterCount > 0 else { return fullName }
        return fullName + "<" + (0..<g.parameterCount).map { SwiftDemangle.genericParamName(depth: 0, index: $0) }.joined(separator: ", ") + ">"
    }
}

/// A protocol conformance record (TargetProtocolConformanceDescriptor).
public struct SwiftConformance: Sendable, Codable, Hashable {
    public enum TypeReference: String, Sendable, Codable { case directTypeDescriptor = "direct", indirectTypeDescriptor = "indirect", directObjCClassName = "objc_name", indirectObjCClass = "objc_class", unknown }
    public var address: Address
    public var typeName: String
    /// Local type descriptor, when the conforming type is defined in this image.
    public var typeDescriptor: Address?
    public var typeReference: TypeReference
    public var protocolName: String
    /// Local protocol descriptor, when the protocol is defined in this image.
    public var protocolDescriptor: Address?
    /// Witness table (pattern for generic conformances).
    public var witnessTable: Address?
    public var flags: UInt32
    /// Module that declared a retroactive conformance.
    public var retroactiveContext: String?
    public var conditionalRequirements: [SwiftGenericRequirement] = []
    /// Resilient witnesses: requirement description → implementation.
    public var resilientWitnesses: [SwiftWitness] = []

    public var isRetroactive: Bool { flags & 0x40 != 0 }
    public var isSynthesizedNonUnique: Bool { flags & 0x80 != 0 }
    public var hasResilientWitnesses: Bool { flags & 0x10000 != 0 }
    public var hasGenericWitnessTable: Bool { flags & 0x20000 != 0 }
}

public struct SwiftWitness: Sendable, Codable, Hashable {
    /// Requirement, e.g. "static Swift.Equatable.== infix(A, A) -> Swift.Bool" (from the method
    /// descriptor symbol) or "main.Shape requirement #2 (method)" for local protocols.
    public var requirement: String
    public var implementation: Address?
}

/// `__swift5_assocty`: associated type witnesses of one conformance.
public struct SwiftAssociatedTypes: Sendable, Codable, Hashable {
    public struct Entry: Sendable, Codable, Hashable {
        public var name: String
        public var mangledTypeName: String
        public var typeName: String { SwiftDemangle.typeName(mangledTypeName) }
    }
    public var address: Address
    public var mangledConformingType: String
    public var mangledProtocol: String
    public var entries: [Entry]
    public var conformingType: String { SwiftDemangle.typeName(mangledConformingType) }
    public var protocolName: String { SwiftDemangle.typeName(mangledProtocol) }
}

/// `__swift5_builtin`: layout of a builtin / imported type used in fields.
public struct SwiftBuiltinType: Sendable, Codable, Hashable {
    public var address: Address
    public var mangledTypeName: String
    public var size: UInt32
    public var alignment: UInt32
    public var stride: UInt32
    public var extraInhabitants: UInt32
    public var isBitwiseTakable: Bool
    public var typeName: String { SwiftDemangle.typeName(mangledTypeName) }
}

/// `__swift5_capture`: closure context layout.
public struct SwiftCaptureDescriptor: Sendable, Codable, Hashable {
    public var address: Address
    public var mangledCaptureTypes: [String]
    public var metadataSourceCount: Int
    public var bindingCount: Int
}

public struct SwiftMetadataSection: Sendable, Codable, Hashable {
    public var name: String
    public var address: Address
    public var size: UInt64
}

/// Everything parsed from the Swift metadata sections of one image.
public struct SwiftMetadata: Sendable {
    public var types: [SwiftType] = []
    public var conformances: [SwiftConformance] = []
    public var associatedTypes: [SwiftAssociatedTypes] = []
    public var builtinTypes: [SwiftBuiltinType] = []
    public var captures: [SwiftCaptureDescriptor] = []
    /// Mangled names of multi-payload enums with a spare-bit mask (`__swift5_mpenum`).
    public var multiPayloadEnums: [String] = []
    public var sections: [SwiftMetadataSection] = []
    /// Parse time in seconds.
    public var parseTime: Double = 0

    var byAddress: [Address: Int] = [:]
    var byName: [String: Int] = [:]
    var conformancesByType: [Address: [Int]] = [:]
    /// Conformances whose type is not a local descriptor (ObjC classes, imported types), by name.
    var conformancesByTypeName: [String: [Int]] = [:]
    var methodsByDescriptor: [Address: MethodRef] = [:]

    struct MethodRef: Sendable { var type: Int; var method: Int }

    public init() {}

    public var isEmpty: Bool { types.isEmpty && conformances.isEmpty }
    public var methodCount: Int { types.reduce(0) { $0 + $1.vtable.count } }

    /// Type whose descriptor is at `address`.
    public func type(at address: Address) -> SwiftType? { byAddress[address].map { types[$0] } }

    /// Lookup by qualified name ("main.Dog"), simple name ("Dog") or mangled name; case-insensitive fallback.
    public func type(named name: String) -> SwiftType? {
        if let i = byName[name] { return types[i] }
        let n = name.hasPrefix("$s") ? String(name.dropFirst(2)) : name
        if let t = types.first(where: { $0.mangledName == n || $0.displayName == name }) { return t }
        let l = name.lowercased()
        return types.first { $0.fullName.lowercased() == l } ?? types.first { $0.name.lowercased() == l }
    }

    public func conformances(of type: SwiftType) -> [SwiftConformance] {
        let idx = (conformancesByType[type.address] ?? []) + (conformancesByTypeName[type.fullName] ?? [])
        return idx.map { conformances[$0] }
    }

    /// Conformances of local or imported types to `protocolName`.
    public func conformers(of protocolName: String) -> [SwiftConformance] {
        conformances.filter { $0.protocolName == protocolName }
    }

    /// Class owning the vtable entry whose method descriptor is at `descriptor`.
    public func method(descriptor: Address) -> (type: SwiftType, method: SwiftMethod)? {
        guard let r = methodsByDescriptor[descriptor] else { return nil }
        return (types[r.type], types[r.type].vtable[r.method])
    }

    /// Associated type witnesses recorded for `type`'s conformance to `protocolName`.
    public func associatedTypes(of type: SwiftType) -> [SwiftAssociatedTypes] {
        associatedTypes.filter { $0.mangledConformingType == type.mangledName || $0.conformingType == type.fullName }
    }

    mutating func buildIndexes() {
        byAddress.reserveCapacity(types.count)
        for (i, t) in types.enumerated() {
            byAddress[t.address] = i
            if byName[t.fullName] == nil { byName[t.fullName] = i }
            for (j, m) in t.vtable.enumerated() { methodsByDescriptor[m.descriptor] = MethodRef(type: i, method: j) }
        }
        for (i, t) in types.enumerated() where byName[t.name] == nil { byName[t.name] = i }
        conformancesByType = [:]
        conformancesByTypeName = [:]
        for (i, c) in conformances.enumerated() {
            if let t = c.typeDescriptor { conformancesByType[t, default: []].append(i) } else { conformancesByTypeName[c.typeName, default: []].append(i) }
        }
    }
}

/// Parses `SwiftMetadata` once, on first access (held by `LoadedImage`).
public final class SwiftMetadataBox: Sendable {
    private let state = Mutex<SwiftMetadata?>(nil)
    public init() {}

    func value(for image: LoadedImage) -> SwiftMetadata {
        if let v = state.withLock({ $0 }) { return v }
        let parsed = SwiftMetadataParser.parse(image)
        return state.withLock { s in
            if let v = s { return v }
            s = parsed
            return parsed
        }
    }
}
