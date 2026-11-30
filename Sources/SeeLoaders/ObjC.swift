public import SeeCore

public struct ObjCMethod: Sendable, Codable, Hashable {
    public var selector: String
    public var types: String?
    public var implementation: Address
    public var isClassMethod: Bool
}

/// `@property` record: name plus the runtime attribute string (e.g. `T@"NSString",C,N,V_name`).
public struct ObjCProperty: Sendable, Codable, Hashable {
    public var name: String
    public var attributes: String
    public var isClassProperty: Bool = false

    /// Decoded attribute list: type encoding (`T`), backing ivar (`V`), flags.
    public var type: String? { attribute("T") }
    public var ivar: String? { attribute("V") }
    public var getter: String? { attribute("G") }
    public var setter: String? { attribute("S") }
    public var isReadOnly: Bool { flags.contains("R") }
    public var isCopy: Bool { flags.contains("C") }
    public var isRetain: Bool { flags.contains("&") }
    public var isNonatomic: Bool { flags.contains("N") }
    public var isWeak: Bool { flags.contains("W") }
    public var isDynamic: Bool { flags.contains("D") }

    private var parts: [Substring] { attributes.split(separator: ",") }
    private var flags: Set<Character> { Set(parts.filter { $0.count == 1 }.compactMap(\.first)) }
    private func attribute(_ code: Character) -> String? {
        // The type part may itself contain commas inside quotes/braces only rarely; take the first match.
        parts.first { $0.first == code && $0.count > 1 }.map { String($0.dropFirst()) }
    }
}

/// Instance variable: name, type encoding and the offset read from the ivar's offset slot.
public struct ObjCIvar: Sendable, Codable, Hashable {
    public var name: String
    public var type: String?
    public var offset: UInt32?
    public var size: UInt32
    public var alignment: UInt32
    /// Address of the global offset variable (what code loads to access the ivar).
    public var offsetAddress: Address?
}

public struct ObjCClass: Sendable, Codable, Hashable {
    public var name: String
    public var address: Address
    public var superclass: String?
    public var isCategory: Bool
    public var methods: [ObjCMethod]
    /// Ivar names (kept for compatibility; see `ivarList` for types and offsets).
    public var ivars: [String]
    public var protocols: [String]
    public var ivarList: [ObjCIvar] = []
    public var properties: [ObjCProperty] = []
    /// Class (metaclass) properties: `@property (class)`.
    public var classProperties: [ObjCProperty] = []
    /// Demangled name for Swift classes exposed to Objective-C (`_TtC4main7Greeter` → `main.Greeter`).
    public var swiftName: String? = nil
    /// The class has Swift metadata (class_t data bits FAST_IS_SWIFT_LEGACY/STABLE).
    public var isSwift: Bool = false
    /// Categories: extended class and category name (name is "Class(Category)").
    public var categoryClass: String? = nil
    public var categoryName: String? = nil
    public var instanceSize: UInt32? = nil
    /// class_ro_t flags (RO_META, RO_ROOT, RO_HAS_CXX_STRUCTORS, ...).
    public var roFlags: UInt32 = 0

    /// Display name for a method: -[Class sel] / +[Class sel]
    public func displayName(_ m: ObjCMethod) -> String { "\(m.isClassMethod ? "+" : "-")[\(name) \(m.selector)]" }

    public var instanceMethods: [ObjCMethod] { methods.filter { !$0.isClassMethod } }
    public var classMethods: [ObjCMethod] { methods.filter(\.isClassMethod) }
    /// `swiftName` when present, else `name`.
    public var readableName: String { swiftName ?? name }
}

/// Method declared by a protocol (no implementation).
public struct ObjCMethodDescription: Sendable, Codable, Hashable {
    public var selector: String
    public var types: String?
    public var isClassMethod: Bool
    public var isOptional: Bool
}

public struct ObjCProtocol: Sendable, Codable, Hashable {
    public var name: String
    public var address: Address
    /// Protocols this protocol adopts.
    public var protocols: [String]
    public var methods: [ObjCMethodDescription]
    public var properties: [ObjCProperty]
    /// Classes and categories in this image that adopt the protocol.
    public var adoptingClasses: [String] = []
    public var swiftName: String? = nil

    public var requiredMethods: [ObjCMethodDescription] { methods.filter { !$0.isOptional } }
    public var optionalMethods: [ObjCMethodDescription] { methods.filter(\.isOptional) }
}

public struct ObjCMetadata: Sendable {
    public var classes: [ObjCClass] = []
    /// Selector reference slot → selector name.
    public var selectorRefs: [Address: String] = [:]
    /// Class reference slot → class name.
    public var classRefs: [Address: String] = [:]
    /// Protocols defined in the image (`__objc_protolist`).
    public var protocols: [ObjCProtocol] = []
    /// Protocol reference slot (`__objc_protorefs`) → protocol name.
    public var protocolRefs: [Address: String] = [:]
    public init() {}

    public var methodCount: Int { classes.reduce(0) { $0 + $1.methods.count } }
    public var categories: [ObjCClass] { classes.filter(\.isCategory) }

    public func protocolNamed(_ name: String) -> ObjCProtocol? {
        protocols.first { $0.name == name } ?? protocols.first { $0.name.lowercased() == name.lowercased() || $0.swiftName == name }
    }

    /// Class or category by exact name, Swift name, or case-insensitive name.
    public func classNamed(_ name: String) -> ObjCClass? {
        classes.first { $0.name == name } ?? classes.first { $0.swiftName == name }
            ?? classes.first { $0.name.lowercased() == name.lowercased() || $0.swiftName?.lowercased() == name.lowercased() }
    }
}

/// Reads __objc_classlist / __objc_catlist / __objc_protolist / __objc_selrefs / __objc_classrefs /
/// __objc_protorefs (64-bit runtime). Pointers are resolved through the image's fixup map, so
/// arm64e chained pointers work.
enum ObjCParser {
    static func parse(_ image: LoadedImage) -> ObjCMetadata {
        guard image.architecture.pointerSize == 8 else { return ObjCMetadata() }
        var meta = ObjCMetadata()
        let ptr = 8
        func strip(_ p: Address) -> Address { p & 0x0000_7fff_ffff_ffff }
        func readPtr(_ a: Address) -> Address? { image.pointer(at: a).map(strip) }
        func string(_ a: Address?) -> String? { a.flatMap { $0 == 0 ? nil : image.cString(at: $0, limit: 1024) } }
        func swiftName(_ n: String) -> String? {
            guard n.hasPrefix("_Tt") || n.hasPrefix("$s") || n.hasPrefix("_$s") else { return nil }
            return SwiftDemangle.symbol(n)
        }

        func className(atClassPointerSlot slot: Address) -> String? {
            if let imp = image.boundImport(at: slot) {
                return imp.replacingOccurrences(of: "_OBJC_CLASS_$_", with: "").replacingOccurrences(of: "_OBJC_METACLASS_$_", with: "")
            }
            guard let cls = readPtr(slot) else { return nil }
            return classRoName(cls)
        }
        func rawClassData(_ cls: Address) -> UInt64? {
            if let f = image.fixups[cls + 32], case .rebase(let t) = f { return t }
            return image.readInteger(UInt64.self, at: cls + 32)
        }
        func classRo(_ cls: Address) -> Address? {
            guard let data = rawClassData(cls) else { return nil }
            return strip(data) & ~7
        }
        func classRoName(_ cls: Address) -> String? {
            guard let ro = classRo(cls) else { return nil }
            return string(readPtr(ro + 24))
        }
        /// Method list entries: (selector, types, imp or 0).
        func rawMethods(list: Address?) -> [(String, String?, Address)] {
            guard let list, list != 0, let header = image.readInteger(UInt32.self, at: list),
                  let count = image.readInteger(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            let relative = header & 0x8000_0000 != 0
            let entsize = Int(header & 0xfffc)
            var out: [(String, String?, Address)] = []
            out.reserveCapacity(Int(count))
            for i in 0..<Int(count) {
                let e = list + 8 + UInt64(i * (relative ? 12 : max(entsize, 24)))
                if relative {
                    guard let nOff = image.readInteger(Int32.self, at: e),
                          let tOff = image.readInteger(Int32.self, at: e + 4),
                          let iOff = image.readInteger(Int32.self, at: e + 8) else { continue }
                    let selRef = Address(bitPattern: Int64(e) + Int64(nOff))
                    let sel = string(readPtr(selRef)) ?? image.cString(at: selRef) ?? "?"
                    let types = string(Address(bitPattern: Int64(e + 4) + Int64(tOff)))
                    let imp = iOff == 0 ? 0 : Address(bitPattern: Int64(e + 8) + Int64(iOff))
                    out.append((sel, types, imp))
                } else {
                    let sel = string(readPtr(e)) ?? "?"
                    let types = string(readPtr(e + 8))
                    out.append((sel, types, readPtr(e + 16) ?? 0))
                }
            }
            return out
        }
        func methods(list: Address?, isClass: Bool) -> [ObjCMethod] {
            rawMethods(list: list).compactMap { sel, types, imp in
                imp == 0 ? nil : ObjCMethod(selector: sel, types: types, implementation: imp, isClassMethod: isClass)
            }
        }
        func ivars(list: Address?) -> [ObjCIvar] {
            guard let list, list != 0, let entsize = image.readInteger(UInt32.self, at: list),
                  let count = image.readInteger(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            let stride = UInt64(max(entsize, 32))
            return (0..<UInt64(count)).compactMap { i in
                let e = list + 8 + i * stride
                guard let name = string(readPtr(e + 8)) else { return nil }
                let offPtr = readPtr(e)
                return ObjCIvar(name: name, type: string(readPtr(e + 16)),
                                offset: offPtr.flatMap { $0 == 0 ? nil : image.readInteger(UInt32.self, at: $0) },
                                size: image.readInteger(UInt32.self, at: e + 28) ?? 0,
                                alignment: image.readInteger(UInt32.self, at: e + 24).map { $0 == UInt32.max ? 8 : 1 << $0 } ?? 0,
                                offsetAddress: offPtr.flatMap { $0 == 0 ? nil : $0 })
            }
        }
        func properties(list: Address?, isClass: Bool) -> [ObjCProperty] {
            guard let list, list != 0, let entsize = image.readInteger(UInt32.self, at: list),
                  let count = image.readInteger(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            let stride = UInt64(max(entsize, 16))
            return (0..<UInt64(count)).compactMap { i in
                let e = list + 8 + i * stride
                guard let name = string(readPtr(e)) else { return nil }
                return ObjCProperty(name: name, attributes: string(readPtr(e + 8)) ?? "", isClassProperty: isClass)
            }
        }
        func protocolName(_ proto: Address) -> String? { string(readPtr(proto + 8)) }
        func protocols(list: Address?) -> [String] {
            guard let list, list != 0, let count = image.readInteger(UInt64.self, at: list), count < 10_000 else { return [] }
            return (0..<Int(count)).compactMap { i in
                let slot = list + 8 + UInt64(i * ptr)
                if let imp = image.boundImport(at: slot) { return imp.replacingOccurrences(of: "__OBJC_PROTOCOL_$_", with: "").replacingOccurrences(of: "_OBJC_PROTOCOL_$_", with: "") }
                return readPtr(slot).flatMap(protocolName)
            }
        }
        func parseProtocol(_ p: Address) -> ObjCProtocol? {
            guard let name = protocolName(p) else { return nil }
            let size = image.readInteger(UInt32.self, at: p + 64) ?? 0
            var ms: [ObjCMethodDescription] = []
            for (off, isClass, optional) in [(UInt64(24), false, false), (32, true, false), (40, false, true), (48, true, true)] {
                for (sel, types, _) in rawMethods(list: readPtr(p + off)) {
                    ms.append(ObjCMethodDescription(selector: sel, types: types, isClassMethod: isClass, isOptional: optional))
                }
            }
            var props = properties(list: readPtr(p + 56), isClass: false)
            if size >= 96 { props += properties(list: readPtr(p + 88), isClass: true) }
            return ObjCProtocol(name: name, address: p, protocols: protocols(list: readPtr(p + 16)), methods: ms, properties: props,
                                swiftName: swiftName(name))
        }

        for sec in image.sections {
            switch sec.kind {
            case .objcClassList:
                for i in 0..<Int(sec.size) / ptr {
                    guard let cls = readPtr(sec.address + UInt64(i * ptr)), let ro = classRo(cls),
                          let name = string(readPtr(ro + 24)) else { continue }
                    var ms = methods(list: readPtr(ro + 32), isClass: false)
                    var classProps: [ObjCProperty] = []
                    if let metacls = readPtr(cls), let mro = classRo(metacls) {
                        ms += methods(list: readPtr(mro + 32), isClass: true)
                        classProps = properties(list: readPtr(mro + 64), isClass: true)
                    }
                    let iv = ivars(list: readPtr(ro + 48))
                    var c = ObjCClass(name: name, address: cls, superclass: className(atClassPointerSlot: cls + 8),
                                      isCategory: false, methods: ms, ivars: iv.map(\.name),
                                      protocols: protocols(list: readPtr(ro + 40)))
                    c.ivarList = iv
                    c.properties = properties(list: readPtr(ro + 64), isClass: false)
                    c.classProperties = classProps
                    c.swiftName = swiftName(name)
                    c.isSwift = (rawClassData(cls) ?? 0) & 3 != 0
                    c.instanceSize = image.readInteger(UInt32.self, at: ro + 8)
                    c.roFlags = image.readInteger(UInt32.self, at: ro) ?? 0
                    meta.classes.append(c)
                }
            case .objcCategoryList:
                for i in 0..<Int(sec.size) / ptr {
                    guard let cat = readPtr(sec.address + UInt64(i * ptr)), let catName = string(readPtr(cat)) else { continue }
                    let cls = className(atClassPointerSlot: cat + 8) ?? "?"
                    let ms = methods(list: readPtr(cat + 16), isClass: false) + methods(list: readPtr(cat + 24), isClass: true)
                    var c = ObjCClass(name: "\(cls)(\(catName))", address: cat, superclass: nil, isCategory: true,
                                      methods: ms, ivars: [], protocols: protocols(list: readPtr(cat + 32)))
                    c.properties = properties(list: readPtr(cat + 40), isClass: false)
                    c.classProperties = properties(list: readPtr(cat + 48), isClass: true)
                    c.categoryClass = cls
                    c.categoryName = catName
                    c.swiftName = swiftName(cls).map { "\($0)(\(catName))" }
                    meta.classes.append(c)
                }
            case .objcSelRefs:
                for i in 0..<Int(sec.size) / ptr {
                    let slot = sec.address + UInt64(i * ptr)
                    if let s = string(readPtr(slot)) { meta.selectorRefs[slot] = s }
                }
            case .objcClassRefs:
                for i in 0..<Int(sec.size) / ptr {
                    let slot = sec.address + UInt64(i * ptr)
                    if let n = className(atClassPointerSlot: slot) { meta.classRefs[slot] = n }
                }
            default:
                if sec.name == "__objc_protolist" {
                    var seen = Set<Address>()
                    for i in 0..<Int(sec.size) / ptr {
                        guard let p = readPtr(sec.address + UInt64(i * ptr)), seen.insert(p).inserted, let proto = parseProtocol(p) else { continue }
                        meta.protocols.append(proto)
                    }
                } else if sec.name == "__objc_protorefs" {
                    for i in 0..<Int(sec.size) / ptr {
                        let slot = sec.address + UInt64(i * ptr)
                        if let n = readPtr(slot).flatMap(protocolName) { meta.protocolRefs[slot] = n }
                    }
                }
            }
        }
        if !meta.protocols.isEmpty {
            var adopters: [String: [String]] = [:]
            for c in meta.classes { for p in c.protocols { adopters[p, default: []].append(c.name) } }
            for i in meta.protocols.indices { meta.protocols[i].adoptingClasses = adopters[meta.protocols[i].name] ?? [] }
        }
        return meta
    }
}

import Foundation
