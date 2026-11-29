public import SeeCore

public struct ObjCMethod: Sendable, Codable, Hashable {
    public var selector: String
    public var types: String?
    public var implementation: Address
    public var isClassMethod: Bool
}

public struct ObjCClass: Sendable, Codable, Hashable {
    public var name: String
    public var address: Address
    public var superclass: String?
    public var isCategory: Bool
    public var methods: [ObjCMethod]
    public var ivars: [String]
    public var protocols: [String]

    /// Display name for a method: -[Class sel] / +[Class sel]
    public func displayName(_ m: ObjCMethod) -> String { "\(m.isClassMethod ? "+" : "-")[\(name) \(m.selector)]" }
}

public struct ObjCMetadata: Sendable {
    public var classes: [ObjCClass] = []
    /// Selector reference slot → selector name.
    public var selectorRefs: [Address: String] = [:]
    /// Class reference slot → class name.
    public var classRefs: [Address: String] = [:]
    public init() {}

    public var methodCount: Int { classes.reduce(0) { $0 + $1.methods.count } }
}

/// Reads __objc_classlist / __objc_catlist / __objc_selrefs / __objc_classrefs (64-bit runtime).
/// Pointers are resolved through the image's fixup map, so arm64e chained pointers work.
enum ObjCParser {
    static func parse(_ image: LoadedImage) -> ObjCMetadata {
        guard image.architecture.pointerSize == 8 else { return ObjCMetadata() }
        var meta = ObjCMetadata()
        let ptr = 8
        func strip(_ p: Address) -> Address { p & 0x0000_7fff_ffff_ffff }
        func readPtr(_ a: Address) -> Address? { image.pointer(at: a).map(strip) }
        func string(_ a: Address?) -> String? { a.flatMap { image.cString(at: $0, limit: 1024) } }

        func className(atClassPointerSlot slot: Address) -> String? {
            if let imp = image.boundImport(at: slot) {
                return imp.replacingOccurrences(of: "_OBJC_CLASS_$_", with: "").replacingOccurrences(of: "_OBJC_METACLASS_$_", with: "")
            }
            guard let cls = readPtr(slot) else { return nil }
            return classRoName(cls)
        }
        func classRo(_ cls: Address) -> Address? {
            guard let data = image.readInteger(UInt64.self, at: cls + 32) else { return nil }
            if let f = image.fixups[cls + 32], case .rebase(let t) = f { return strip(t) & ~7 }
            return strip(data) & ~7
        }
        func classRoName(_ cls: Address) -> String? {
            guard let ro = classRo(cls) else { return nil }
            return string(readPtr(ro + 24))
        }
        func methods(list: Address?, isClass: Bool) -> [ObjCMethod] {
            guard let list, list != 0, let header = image.readInteger(UInt32.self, at: list),
                  let count = image.readInteger(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            let relative = header & 0x8000_0000 != 0
            let entsize = Int(header & 0xfffc)
            var out: [ObjCMethod] = []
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
                    let imp = Address(bitPattern: Int64(e + 8) + Int64(iOff))
                    out.append(ObjCMethod(selector: sel, types: types, implementation: imp, isClassMethod: isClass))
                } else {
                    let sel = string(readPtr(e)) ?? "?"
                    let types = string(readPtr(e + 8))
                    guard let imp = readPtr(e + 16) else { continue }
                    out.append(ObjCMethod(selector: sel, types: types, implementation: imp, isClassMethod: isClass))
                }
            }
            return out
        }
        func ivars(list: Address?) -> [String] {
            guard let list, list != 0, let entsize = image.readInteger(UInt32.self, at: list),
                  let count = image.readInteger(UInt32.self, at: list + 4), count < 100_000 else { return [] }
            return (0..<Int(count)).compactMap { i in string(readPtr(list + 8 + UInt64(i) * UInt64(max(entsize, 32)) + 8)) }
        }
        func protocols(list: Address?) -> [String] {
            guard let list, list != 0, let count = image.readInteger(UInt64.self, at: list), count < 10_000 else { return [] }
            return (0..<Int(count)).compactMap { i in readPtr(list + 8 + UInt64(i * ptr)).flatMap { string(readPtr($0 + 8)) } }
        }

        for sec in image.sections {
            switch sec.kind {
            case .objcClassList:
                for i in 0..<Int(sec.size) / ptr {
                    guard let cls = readPtr(sec.address + UInt64(i * ptr)), let ro = classRo(cls),
                          let name = string(readPtr(ro + 24)) else { continue }
                    var ms = methods(list: readPtr(ro + 32), isClass: false)
                    if let metacls = readPtr(cls), let mro = classRo(metacls) {
                        ms += methods(list: readPtr(mro + 32), isClass: true)
                    }
                    meta.classes.append(ObjCClass(name: name, address: cls, superclass: className(atClassPointerSlot: cls + 8),
                                                  isCategory: false, methods: ms, ivars: ivars(list: readPtr(ro + 48)),
                                                  protocols: protocols(list: readPtr(ro + 40))))
                }
            case .objcCategoryList:
                for i in 0..<Int(sec.size) / ptr {
                    guard let cat = readPtr(sec.address + UInt64(i * ptr)), let catName = string(readPtr(cat)) else { continue }
                    let cls = className(atClassPointerSlot: cat + 8) ?? "?"
                    let ms = methods(list: readPtr(cat + 16), isClass: false) + methods(list: readPtr(cat + 24), isClass: true)
                    meta.classes.append(ObjCClass(name: "\(cls)(\(catName))", address: cat, superclass: nil, isCategory: true,
                                                  methods: ms, ivars: [], protocols: protocols(list: readPtr(cat + 32))))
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
                break
            }
        }
        return meta
    }
}

import Foundation
