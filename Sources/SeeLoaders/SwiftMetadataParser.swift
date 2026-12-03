import SeeCore
import Foundation

/// Reads the Swift reflection sections of one image. One pass over each list section; context
/// descriptors (modules, parents, extensions) are memoised, so the whole parse is linear in the
/// size of the metadata. Relative pointers are resolved through `LoadedImage.pointer(at:)` and
/// `boundImport(at:)`, so chained fixups and binds to other images work.
final class SwiftMetadataParser {
    let image: LoadedImage

    private struct Ctx { var fullName: String; var module: String; var mangling: String }
    private var ctxCache: [Address: Ctx] = [:]
    private var inProgress = Set<Address>()
    private var mangledCache: [Address: String] = [:]
    /// Swift symbols by address, used to name accessor-function symbolic references.
    private lazy var accessorSymbols: [Address: String] = {
        var m: [Address: String] = [:]
        for s in image.symbols where s.name.hasPrefix("_$s") || s.name.hasPrefix("$s") { m[s.address] = s.name }
        return m
    }()
    /// Method descriptor symbols (`...Tq`) by address, when the image has a symbol table.
    private lazy var methodDescriptorSymbols: [Address: String] = {
        var m: [Address: String] = [:]
        for s in image.symbols where s.name.hasSuffix("Tq") && (s.name.hasPrefix("_$s") || s.name.hasPrefix("$s")) {
            m[s.address] = s.name
        }
        return m
    }()

    init(image: LoadedImage) { self.image = image }

    // MARK: Entry point

    static func parse(_ image: LoadedImage) -> SwiftMetadata {
        let start = Date()
        var meta = SwiftMetadata()
        let swiftSections = image.sections.filter { swiftKey($0.name) != nil }
        guard !swiftSections.isEmpty else { return meta }
        let p = SwiftMetadataParser(image: image)
        var typeAddrs: [Address] = []
        var protoAddrs: [Address] = []
        var conformanceAddrs: [Address] = []
        for sec in swiftSections {
            guard let key = swiftKey(sec.name) else { continue }
            meta.sections.append(SwiftMetadataSection(name: sec.name, address: sec.address, size: sec.size))
            let end = sec.address + sec.size
            switch key {
            case "types", "types2":
                var a = sec.address
                while a + 4 <= end {
                    defer { a += 4 }
                    guard let raw = p.i32(a), raw != 0 else { continue }
                    let target = a &+ Address(bitPattern: Int64(raw & ~3))
                    switch raw & 3 {
                    case 0: typeAddrs.append(target)
                    case 1: if image.boundImport(at: target) == nil, let d = image.pointer(at: target) { typeAddrs.append(d) }
                    default: break // ObjC class name / class object records carry no Swift descriptor
                    }
                }
            case "protos":
                var a = sec.address
                while a + 4 <= end {
                    if case .address(let d)? = p.relIndirectable(a) { protoAddrs.append(d) }
                    a += 4
                }
            case "proto":
                var a = sec.address
                while a + 4 <= end {
                    if let d = p.rel(a) { conformanceAddrs.append(d) }
                    a += 4
                }
            case "assocty": meta.associatedTypes = p.associatedTypes(sec)
            case "builtin": meta.builtinTypes = p.builtins(sec)
            case "capture": meta.captures = p.captures(sec)
            case "mpenum": meta.multiPayloadEnums = p.multiPayloadEnums(sec)
            default: break
            }
        }

        var seen = Set<Address>()
        meta.types.reserveCapacity(typeAddrs.count + protoAddrs.count)
        for a in protoAddrs + typeAddrs where seen.insert(a).inserted {
            if let t = p.parseType(a) { meta.types.append(t) }
        }
        meta.buildIndexes()

        // Local override targets: label = subclass name + the base vtable entry's label.
        for i in meta.types.indices where !meta.types[i].overrides.isEmpty {
            let owner = meta.types[i].fullName
            for j in meta.types[i].overrides.indices {
                guard let d = meta.types[i].overrides[j].baseMethodDescriptor, let base = meta.method(descriptor: d) else { continue }
                meta.types[i].overrides[j].baseMethod = base.type.fullName + "." + base.method.label
                meta.types[i].overrides[j].label = owner + "." + base.method.label
            }
        }

        // Conformances (need protocol requirement labels for resilient witnesses).
        var requirementLabels: [Address: String] = [:]
        for t in meta.types where t.kind == .protocol {
            for r in t.protocolRequirements { requirementLabels[r.address] = t.fullName + "." + r.label }
        }
        var seenConf = Set<Address>()
        meta.conformances.reserveCapacity(conformanceAddrs.count)
        for a in conformanceAddrs where seenConf.insert(a).inserted {
            if let c = p.conformance(at: a, requirementLabels: requirementLabels) { meta.conformances.append(c) }
        }
        meta.buildIndexes()
        meta.parseTime = Date().timeIntervalSince(start)
        return meta
    }

    /// "types" for "__swift5_types" (Mach-O) or "swift5_types" (ELF). COFF's ".sw5tyrf" names are not handled.
    static func swiftKey(_ sectionName: String) -> String? {
        var n = Substring(sectionName)
        while n.first == "_" || n.first == "." { n = n.dropFirst() }
        guard n.hasPrefix("swift5_") else { return nil }
        return String(n.dropFirst(7))
    }

    // MARK: Primitive reads

    func i32(_ a: Address) -> Int32? { image.readInteger(Int32.self, at: a) }
    func u32(_ a: Address) -> UInt32? { image.readInteger(UInt32.self, at: a) }
    func u16(_ a: Address) -> UInt16? { image.readInteger(UInt16.self, at: a) }

    /// RelativeDirectPointer: nil for a null offset.
    func rel(_ a: Address) -> Address? {
        guard let o = i32(a), o != 0 else { return nil }
        return a &+ Address(bitPattern: Int64(o))
    }

    enum Target { case address(Address), symbol(String) }

    /// RelativeIndirectablePointer: low bit set means the target is a pointer slot (possibly a bind).
    func relIndirectable(_ a: Address) -> Target? {
        guard let o = i32(a), o != 0 else { return nil }
        let t = a &+ Address(bitPattern: Int64(o & ~1))
        if o & 1 == 0 { return .address(t) }
        if let s = image.boundImport(at: t) { return .symbol(s) }
        if let p = image.pointer(at: t), p != 0 { return .address(p) }
        return nil
    }

    func cString(_ a: Address?) -> String? { a.flatMap { image.cString(at: $0, limit: 1024) } }

    /// Code address for a method implementation, following async/coroutine function pointers
    /// (a relative pointer to the code followed by a context size) when the target is data.
    func code(_ a: Address?) -> Address? {
        guard let a, a != 0 else { return nil }
        if image.isExecutable(a) { return a }
        if let f = rel(a), image.isExecutable(f) { return f }
        return nil
    }

    // MARK: Mangled names

    /// Mangled name with symbolic references (0x01-0x17 + 4-byte offset, 0x18-0x1f + pointer)
    /// rewritten into a self-contained textual mangling (see `SymbolicMangling`).
    func mangledName(at a: Address) -> String? {
        if let c = mangledCache[a] { return c }
        guard let seg = image.segment(containing: a), a - seg.vmaddr < seg.fileSize else { return nil }
        let avail = Int(min(4096, seg.fileSize - (a - seg.vmaddr)))
        guard let buf = image.bytes(at: a, count: avail) else { return nil }
        var pieces: [SymbolicMangling.Piece] = []
        pieces.reserveCapacity(32)
        var hasRefs = false
        var i = 0
        while i < avail {
            let b = buf[i]
            if b == 0 { break }
            if b <= 0x17 {
                guard i + 5 <= avail else { break }
                let off = Int32(littleEndian: buf.loadUnaligned(fromByteOffset: i + 1, as: Int32.self))
                let target = (a + UInt64(i + 1)) &+ Address(bitPattern: Int64(off))
                let r = symbolicReference(kind: b, target: target)
                pieces.append(.ref(name: r.name, suffix: r.suffix))
                hasRefs = true
                i += 5
            } else if b <= 0x1f {
                pieces.append(.ref(name: "_Unknown", suffix: "V"))
                hasRefs = true
                i += 1 + image.architecture.pointerSize
            } else {
                pieces.append(.char(b))
                i += 1
            }
        }
        let s: String
        if hasRefs {
            s = SymbolicMangling.rewrite(pieces)
        } else {
            s = String(decoding: pieces.map { if case .char(let c) = $0 { c } else { 0x3f } }, as: UTF8.self)
        }
        mangledCache[a] = s
        return s
    }

    /// Name and kind suffix (C/V/O/P) of the context a symbolic reference points at.
    private func symbolicReference(kind: UInt8, target: Address) -> (name: String, suffix: Character) {
        let unknown = (name: "_Unknown", suffix: Character("V"))
        switch kind {
        case 0x01:
            return placeholder(forContext: target) ?? unknown
        case 0x02:
            if let s = image.boundImport(at: target) {
                let core = Self.mangling(fromSymbol: s)
                guard let name = SwiftDemangle.entity(fromSymbol: s) else { return unknown }
                // Protocol descriptor symbols (`...Mp`) mangle the protocol without its `P`.
                let k: Character = s.hasSuffix("Mp") ? "P" : core.last.flatMap { "CVO".contains($0) ? $0 : nil } ?? "V"
                return (name, k)
            }
            if let d = image.pointer(at: target), d != 0 { return placeholder(forContext: d) ?? unknown }
            return unknown
        case 0x0c: // Objective-C protocol (protocol_t)
            if let n = cString(image.pointer(at: target + 8)) { return (n, "P") }
            return unknown
        case 0x09: // accessor function that produces the metadata (e.g. a type metadata accessor `...Ma`)
            guard let sym = accessorSymbols[target] else { return (target.hex, "V") }
            let core = Self.mangling(fromSymbol: sym)
            let k: Character = core.last.flatMap { "CVOP".contains($0) ? $0 : nil } ?? "V"
            let name = SwiftDemangle.typeName(core)
            return (name == core ? (SwiftDemangle.symbol(sym) ?? sym) : name, k)
        case 0x0a, 0x0b: // extended existential type shape (unique, or non-unique with a cache pointer first)
            let shape = kind == 0x0a ? target : target + 4
            guard let m = rel(shape + 4).flatMap({ mangledName(at: $0) }), !m.isEmpty else { return unknown }
            let name = SwiftDemangle.typeName(m)
            return (name.hasPrefix("any ") ? name : "any " + name, "P")
        default:
            if ProcessInfo.processInfo.environment["SEE_DEBUG_SYMREF"] != nil { print("DBG symref kind", kind, target.hex) }
            return unknown
        }
    }

    private func placeholder(forContext a: Address) -> (name: String, suffix: Character)? {
        guard let c = context(a), let flags = u32(a) else { return nil }
        switch SwiftContextKind(raw: flags & 0x1f) {
        case .protocol: return (c.fullName, "P")
        case .class: return (c.fullName, "C")
        case .enum: return (c.fullName, "O")
        case .struct: return (c.fullName, "V")
        default: return nil
        }
    }

    /// "_$s10Foundation4DateVMn" → "10Foundation4DateV"; "_OBJC_CLASS_$_NSView" → "So6NSViewC".
    static func mangling(fromSymbol s: String) -> String {
        if s.hasPrefix("_OBJC_CLASS_$_") { let n = s.dropFirst(14); return "So\(n.utf8.count)\(n)C" }
        var n = Substring(s)
        if n.hasPrefix("_") { n = n.dropFirst() }
        if n.hasPrefix("$s") { n = n.dropFirst(2) }
        for suffix in ["MXM", "MXE", "Mn", "Mp", "Ma"] where n.hasSuffix(suffix) { n = n.dropLast(suffix.count); break }
        return String(n)
    }

    /// A mangled identifier as the compiler writes it: `<len><name>`, or `00<len>[_]<punycode>`
    /// when the name has non-ASCII characters ("Café" → "007Caf_dma").
    static func identifier(_ name: String) -> String {
        guard name.unicodeScalars.contains(where: { !$0.isASCII }), let p = SwiftPunycode.encode(name) else { return "\(name.utf8.count)\(name)" }
        let pad = p.first.map { $0.isNumber || $0 == "_" } == true ? "_" : ""
        return "00\(p.utf8.count)\(pad)\(p)"
    }

    static func moduleMangling(_ name: String) -> String {
        switch name {
        case "Swift": "s"
        case "__C": "So"
        case "__C_Synthesized": "SC"
        default: identifier(name)
        }
    }

    // MARK: Contexts

    private func context(_ a: Address, depth: Int = 0) -> Ctx? {
        if let c = ctxCache[a] { return c }
        guard depth < 40, !inProgress.contains(a), let flags = u32(a) else { return nil }
        inProgress.insert(a)
        defer { inProgress.remove(a) }
        let kind = SwiftContextKind(raw: flags & 0x1f)
        var parent: Ctx?
        switch relIndirectable(a + 4) {
        case .address(let p)?: parent = context(p, depth: depth + 1)
        case .symbol(let s)?: parent = symbolContext(s)
        case nil: parent = nil
        }
        var result: Ctx?
        switch kind {
        case .module:
            let name = cString(rel(a + 8)) ?? "?"
            result = Ctx(fullName: name, module: name, mangling: Self.moduleMangling(name))
        case .extension:
            if let m = rel(a + 8).flatMap({ mangledName(at: $0) }), !m.isEmpty {
                result = Ctx(fullName: SwiftDemangle.typeName(m), module: parent?.module ?? "?", mangling: m)
            } else {
                result = parent
            }
        case .anonymous, .opaqueType:
            result = parent
        case .protocol, .class, .struct, .enum:
            let name = cString(rel(a + 8)) ?? "?"
            let suffix = kind == .protocol ? "P" : kind == .class ? "C" : kind == .struct ? "V" : "O"
            result = Ctx(fullName: parent.map { $0.fullName + "." + name } ?? name, module: parent?.module ?? "?",
                         mangling: (parent?.mangling ?? "") + Self.identifier(name) + suffix)
        case .unknown:
            result = nil
        }
        if let result { ctxCache[a] = result }
        return result
    }

    private func symbolContext(_ s: String) -> Ctx {
        let full = SwiftDemangle.entity(fromSymbol: s) ?? s
        return Ctx(fullName: full, module: String(full.prefix { $0 != "." }), mangling: Self.mangling(fromSymbol: s))
    }

    private func targetName(_ t: Target?) -> (name: String, local: Address?) {
        switch t {
        case .address(let a)?: return (context(a)?.fullName ?? a.hex, a)
        case .symbol(let s)?: return (SwiftDemangle.entity(fromSymbol: s) ?? Demangle.stripUnderscore(s), nil)
        case nil: return ("?", nil)
        }
    }

    /// ProtocolDescriptorRef behind a relative indirectable pointer (bit 0 of the target = ObjC protocol).
    private func protocolRef(_ field: Address) -> (name: String, local: Address?) {
        switch relIndirectable(field) {
        case .address(let p)?:
            if p & 1 != 0 { return (cString(image.pointer(at: (p & ~1) + 8)) ?? "?", nil) }
            return (context(p)?.fullName ?? p.hex, p)
        case .symbol(let s)?:
            if s.hasPrefix("_OBJC_PROTOCOL_$_") { return (String(s.dropFirst(17)), nil) }
            return (SwiftDemangle.entity(fromSymbol: s) ?? s, nil)
        case nil:
            return ("?", nil)
        }
    }

    func objcClassName(_ cls: Address) -> String? {
        guard let data = image.pointer(at: cls + 32) else { return nil }
        return cString(image.pointer(at: (data & ~7) + 24))
    }

    // MARK: Generic signatures

    private func requirement(at e: Address) -> SwiftGenericRequirement? {
        guard let flags = u32(e) else { return nil }
        let param = rel(e + 4).flatMap { mangledName(at: $0) } ?? "?"
        let hasKey = flags & 0x80 != 0
        switch flags & 0x1f {
        case 0: return SwiftGenericRequirement(kind: .conformance, mangledParam: param, rhs: protocolRef(e + 8).name, hasKeyArgument: hasKey)
        case 1: return SwiftGenericRequirement(kind: .sameType, mangledParam: param, rhs: rel(e + 8).flatMap { mangledName(at: $0) } ?? "?", hasKeyArgument: hasKey)
        case 2: return SwiftGenericRequirement(kind: .baseClass, mangledParam: param, rhs: rel(e + 8).flatMap { mangledName(at: $0) } ?? "?", hasKeyArgument: hasKey)
        case 3: return SwiftGenericRequirement(kind: .sameConformance, mangledParam: param, rhs: "", hasKeyArgument: hasKey)
        case 4: return SwiftGenericRequirement(kind: .sameShape, mangledParam: param, rhs: rel(e + 8).flatMap { mangledName(at: $0) } ?? "?", hasKeyArgument: hasKey)
        case 5: return SwiftGenericRequirement(kind: .invertedProtocols, mangledParam: param, rhs: "~Copyable/~Escapable", hasKeyArgument: hasKey)
        case 0x1f:
            let layout = u32(e + 8).map { $0 == 0 ? "AnyObject" : $0 == 1 ? "_NativeClass" : "layout(\($0))" } ?? "?"
            return SwiftGenericRequirement(kind: .layout, mangledParam: param, rhs: layout, hasKeyArgument: hasKey)
        default: return SwiftGenericRequirement(kind: .unknown, mangledParam: param, rhs: "", hasKeyArgument: hasKey)
        }
    }

    /// Generic context at `p` (TypeGenericContextDescriptorHeader when `typeHeader`, else
    /// GenericContextDescriptorHeader). Returns the signature and the address after it.
    private func generics(at p: Address, typeHeader: Bool) -> (SwiftGenericSignature, Address)? {
        var q = p + (typeHeader ? 8 : 0)
        guard let numParams = u16(q), let numReqs = u16(q + 2), let numKey = u16(q + 4), let gflags = u16(q + 6),
              numReqs < 4096 else { return nil }
        q += 8
        q += (UInt64(numParams) + 3) & ~3
        var reqs: [SwiftGenericRequirement] = []
        reqs.reserveCapacity(Int(numReqs))
        for i in 0..<UInt64(numReqs) { if let r = requirement(at: q + 12 * i) { reqs.append(r) } }
        q += 12 * UInt64(numReqs)
        if gflags & 0x1 != 0 { // HasTypePacks: GenericPackShapeHeader + descriptors
            let packs = UInt64(u16(q) ?? 0)
            q += 4 + 8 * packs
        }
        if gflags & 0x2 != 0 { // HasConditionalInvertedProtocols
            let set = u16(q) ?? 0
            let n = UInt64(set.nonzeroBitCount)
            var last: UInt64 = 0
            if n > 0 { last = UInt64(u16(q + 2 + 2 * (n - 1)) ?? 0) }
            q += 2 + 2 * n
            q = (q + 3) & ~3
            q += 12 * last
        }
        if gflags & 0x4 != 0 { // HasValues: GenericValueHeader + descriptors
            let n = UInt64(u32(q) ?? 0)
            q += 4 + 4 * n
        }
        let sig = SwiftGenericSignature(parameterCount: Int(numParams), keyArgumentCount: Int(numKey), requirements: reqs,
                                        hasTypePacks: gflags & 1 != 0, hasValues: gflags & 4 != 0)
        return (sig, q)
    }

    // MARK: Type descriptors

    func parseType(_ a: Address) -> SwiftType? {
        guard let flags = u32(a) else { return nil }
        let kind = SwiftContextKind(raw: flags & 0x1f)
        guard kind.isNominalType || kind == .protocol, let ctx = context(a) else { return nil }
        let name = cString(rel(a + 8)) ?? "?"
        var parentName: String?
        if case .address(let p)? = relIndirectable(a + 4), let pk = u32(p), pk & 0x1f != 0, let pc = context(p), pc.fullName != pc.module {
            parentName = pc.fullName
        }
        var t = SwiftType(address: a, kind: kind, flags: flags, name: name, fullName: ctx.fullName, module: ctx.module,
                          parent: parentName, mangledName: ctx.mangling)
        let isGeneric = flags & 0x80 != 0
        let ks = UInt32(flags >> 16)

        if kind == .protocol {
            guard let numSig = u32(a + 12), let numReq = u32(a + 16), numSig < 4096, numReq < 65536 else { return t }
            if let names = cString(rel(a + 20)) {
                t.associatedTypeNames = names.split(separator: " ").map(String.init)
            }
            var q = a + 24
            for _ in 0..<numSig {
                if let r = requirement(at: q) { t.requirementSignature.append(r) }
                q += 12
            }
            var kindCounts: [UInt32: Int] = [:]
            for i in 0..<Int(numReq) {
                let r = q + UInt64(8 * i)
                let rf = u32(r) ?? 0
                var req = SwiftProtocolRequirement(index: i, address: r, flags: rf, defaultImplementation: code(rel(r + 4)), label: "")
                let n = kindCounts[rf & 0xf, default: 0]
                kindCounts[rf & 0xf] = n + 1
                if let sym = methodDescriptorSymbols[r], let d = SwiftDemangle.entity(fromSymbol: sym) {
                    req.label = Self.dropQualifier(d, owner: t.fullName)
                } else {
                    req.label = "requirement#\(i).\(req.kind.rawValue)"
                }
                t.protocolRequirements.append(req)
            }
            return t
        }

        t.accessFunction = code(rel(a + 12))
        t.fieldDescriptor = rel(a + 16)
        var off: UInt64
        switch kind {
        case .class:
            t.superclassMangledName = rel(a + 20).flatMap { mangledName(at: $0) }.flatMap { $0.isEmpty ? nil : $0 }
            t.numImmediateMembers = u32(a + 32).map(Int.init)
            t.numFields = u32(a + 36).map(Int.init)
            t.fieldOffsetVectorOffset = u32(a + 40).map(Int.init)
            off = 44
        case .struct:
            t.numFields = u32(a + 20).map(Int.init)
            t.fieldOffsetVectorOffset = u32(a + 24).map(Int.init)
            off = 28
        default: // enum
            let payload = u32(a + 20) ?? 0
            t.numPayloadCases = Int(payload & 0x00ff_ffff)
            t.numEmptyCases = u32(a + 24).map(Int.init)
            off = 28
        }
        var q = a + off
        if isGeneric {
            guard let (sig, next) = generics(at: q, typeHeader: true) else { return t }
            t.generics = sig
            q = next
        }
        if let fd = t.fieldDescriptor { t.fields = fields(at: fd) }

        guard kind == .class else { return t }
        if ks & (1 << 13) != 0 {
            t.hasResilientSuperclass = true
            // TypeReferenceKind in bits 9-11: direct/indirect type descriptor, direct ObjC class
            // name, indirect ObjC class object.
            switch (ks >> 9) & 7 {
            case 0: t.resilientSuperclass = rel(q).flatMap { context($0)?.fullName }
            case 1: // a direct relative pointer to a slot that holds the descriptor
                if let slot = rel(q) {
                    if let s = image.boundImport(at: slot) { t.resilientSuperclass = targetName(.symbol(s)).name }
                    else if let p = image.pointer(at: slot), p != 0 { t.resilientSuperclass = targetName(.address(p)).name }
                }
            case 2: t.resilientSuperclass = cString(rel(q))
            case 3: t.resilientSuperclass = rel(q).flatMap { image.boundImport(at: $0).map(Self.objcClassSymbolName) ?? image.pointer(at: $0).flatMap(objcClassName) }
            default: break
            }
            q += 4
        }
        switch ks & 3 {
        case 1: q += 12 // SingletonMetadataInitialization
        case 2: q += 4  // ForeignMetadataInitialization
        default: break
        }
        if ks & (1 << 15) != 0, let vtOff = u32(q), let vtSize = u32(q + 4), vtSize < 100_000 {
            t.vtableOffset = Int(vtOff)
            q += 8
            t.vtable.reserveCapacity(Int(vtSize))
            for i in 0..<Int(vtSize) {
                let md = q + UInt64(8 * i)
                let mf = u32(md) ?? 0
                t.vtable.append(SwiftMethod(index: i, descriptor: md, flags: mf, implementation: code(rel(md + 4)), label: ""))
            }
            q += 8 * UInt64(vtSize)
            labelVTable(&t)
        }
        if ks & (1 << 14) != 0, let n = u32(q), n < 100_000 {
            q += 4
            for i in 0..<UInt64(n) {
                let e = q + 12 * i
                let (baseClass, baseClassLocal) = targetName(relIndirectable(e))
                var o = SwiftMethodOverride(baseClass: baseClass, baseClassDescriptor: baseClassLocal, baseMethodDescriptor: nil,
                                            baseMethod: "?", implementation: code(rel(e + 8)), label: t.fullName + ".override#\(i)")
                switch relIndirectable(e + 4) {
                case .address(let d)?:
                    o.baseMethodDescriptor = d
                    if let sym = methodDescriptorSymbols[d], let dm = SwiftDemangle.entity(fromSymbol: sym) {
                        o.baseMethod = dm
                        o.label = t.fullName + "." + Self.dropQualifier(dm, owner: baseClass)
                    }
                case .symbol(let s)?:
                    let dm = SwiftDemangle.entity(fromSymbol: s) ?? s
                    o.baseMethod = dm
                    o.label = t.fullName + "." + Self.dropQualifier(dm, owner: baseClass)
                case nil: break
                }
                t.overrides.append(o)
            }
            q += 12 * UInt64(n)
        }
        // ExtraClassDescriptorFlags (reusing the positive-size field when the superclass is
        // resilient), bit 0: an ObjC resilient class stub pointer follows the override table.
        if t.hasResilientSuperclass, let extra = u32(a + 28), extra & 1 != 0 {
            t.objcResilientClassStub = rel(q)
        }
        return t
    }

    /// "_OBJC_CLASS_$_NSView" → "NSView".
    static func objcClassSymbolName(_ s: String) -> String {
        for p in ["_OBJC_CLASS_$_", "OBJC_CLASS_$_"] where s.hasPrefix(p) { return String(s.dropFirst(p.count)) }
        return SwiftDemangle.entity(fromSymbol: s) ?? s
    }

    /// "main.Animal.speak() -> Swift.String" with owner "main.Animal" → "speak() -> Swift.String".
    static func dropQualifier(_ s: String, owner: String) -> String {
        for prefix in [owner + ".", "static " + owner + "."] where s.hasPrefix(prefix) {
            return (prefix.hasPrefix("static ") ? "static " : "") + String(s.dropFirst(prefix.count))
        }
        return s
    }

    /// Vtable labels: method descriptor symbols when present; otherwise accessors are matched to
    /// the class's own `var` fields (only when the getter count equals the var count), and other
    /// entries are numbered ("method#3", "init#0").
    private func labelVTable(_ t: inout SwiftType) {
        let vars = t.fields.filter { $0.isVar && !$0.isArtificial }.map(\.name)
        let getters = t.vtable.filter { $0.kind == .getter }.count
        let matchFields = getters > 0 && getters == vars.count
        var group = -1
        for i in t.vtable.indices {
            let m = t.vtable[i]
            if let sym = methodDescriptorSymbols[m.descriptor], let d = SwiftDemangle.entity(fromSymbol: sym) {
                if m.kind == .getter { group += 1 }
                t.vtable[i].label = Self.dropQualifier(d, owner: t.fullName)
                continue
            }
            func prop() -> String { group < 0 ? "property#?" : matchFields ? vars[group] : "property#\(group)" }
            switch m.kind {
            case .getter: group += 1; t.vtable[i].label = prop() + ".getter"
            case .setter: t.vtable[i].label = prop() + ".setter"
            case .modify, .modify2: t.vtable[i].label = prop() + ".modify"
            case .read, .read2: t.vtable[i].label = prop() + ".read"
            case .`init`: t.vtable[i].label = "init#\(i)"
            case .method, .unknown: t.vtable[i].label = "method#\(i)"
            }
        }
    }

    private func fields(at fd: Address) -> [SwiftField] {
        guard let recSize = u16(fd + 10), let num = u32(fd + 12), recSize >= 12, num < 100_000 else { return [] }
        var out: [SwiftField] = []
        out.reserveCapacity(Int(num))
        for i in 0..<UInt64(num) {
            let r = fd + 16 + i * UInt64(recSize)
            guard let flags = u32(r) else { break }
            out.append(SwiftField(name: cString(rel(r + 8)) ?? "", mangledTypeName: rel(r + 4).flatMap { mangledName(at: $0) } ?? "", flags: flags))
        }
        return out
    }

    // MARK: Conformances

    func conformance(at a: Address, requirementLabels: [Address: String]) -> SwiftConformance? {
        guard let flags = u32(a + 12) else { return nil }
        let (protoName, protoLocal) = protocolRef(a)
        var typeName = "?"
        var typeDesc: Address?
        var ref = SwiftConformance.TypeReference.unknown
        switch (flags >> 3) & 7 {
        case 0:
            ref = .directTypeDescriptor
            if let d = rel(a + 4) { typeDesc = d; typeName = context(d)?.fullName ?? d.hex }
        case 1:
            ref = .indirectTypeDescriptor
            if let slot = rel(a + 4) {
                if let s = image.boundImport(at: slot) { typeName = SwiftDemangle.entity(fromSymbol: s) ?? s }
                else if let d = image.pointer(at: slot) { typeDesc = d; typeName = context(d)?.fullName ?? d.hex }
            }
        case 2:
            ref = .directObjCClassName
            typeName = cString(rel(a + 4)) ?? "?"
        case 3:
            ref = .indirectObjCClass
            if let slot = rel(a + 4) {
                if let s = image.boundImport(at: slot) {
                    typeName = s.replacingOccurrences(of: "_OBJC_CLASS_$_", with: "")
                } else if let cls = image.pointer(at: slot) {
                    let n = objcClassName(cls) ?? cls.hex
                    typeName = SwiftDemangle.symbol(n) ?? n
                }
            }
        default: break
        }
        var c = SwiftConformance(address: a, typeName: typeName, typeDescriptor: typeDesc, typeReference: ref,
                                 protocolName: protoName, protocolDescriptor: protoLocal, witnessTable: rel(a + 8), flags: flags)
        var q = a + 16
        if flags & 0x40 != 0 {
            c.retroactiveContext = targetName(rel(q).map { .address($0) }).name
            q += 4
        }
        let numCond = UInt64((flags >> 8) & 0xff)
        for i in 0..<numCond { if let r = requirement(at: q + 12 * i) { c.conditionalRequirements.append(r) } }
        q += 12 * numCond
        if (flags >> 24) & 0xff != 0 { // GenericPackShapeHeader + descriptors
            let packs = UInt64(u16(q) ?? 0)
            q += 4 + 8 * packs
        }
        if flags & 0x10000 != 0, let n = u32(q), n < 65536 {
            q += 4
            for i in 0..<UInt64(n) {
                let e = q + 8 * i
                var req = "?"
                switch relIndirectable(e) {
                case .symbol(let s)?: req = SwiftDemangle.entity(fromSymbol: s) ?? s
                case .address(let r)?: req = requirementLabels[r] ?? methodDescriptorSymbols[r].flatMap { SwiftDemangle.entity(fromSymbol: $0) } ?? r.hex
                case nil: break
                }
                c.resilientWitnesses.append(SwiftWitness(requirement: req, implementation: code(rel(e + 4))))
            }
        }
        return c
    }

    // MARK: Other sections

    func associatedTypes(_ sec: Section) -> [SwiftAssociatedTypes] {
        var out: [SwiftAssociatedTypes] = []
        var p = sec.address
        let end = sec.address + sec.size
        while p + 16 <= end {
            guard let n = u32(p + 8), let recSize = u32(p + 12), recSize >= 8, n < 10_000 else { break }
            var entries: [SwiftAssociatedTypes.Entry] = []
            for i in 0..<UInt64(n) {
                let r = p + 16 + i * UInt64(recSize)
                entries.append(.init(name: cString(rel(r)) ?? "?", mangledTypeName: rel(r + 4).flatMap { mangledName(at: $0) } ?? ""))
            }
            out.append(SwiftAssociatedTypes(address: p, mangledConformingType: rel(p).flatMap { mangledName(at: $0) } ?? "",
                                            mangledProtocol: rel(p + 4).flatMap { mangledName(at: $0) } ?? "", entries: entries))
            p += 16 + UInt64(n) * UInt64(recSize)
        }
        return out
    }

    func builtins(_ sec: Section) -> [SwiftBuiltinType] {
        var out: [SwiftBuiltinType] = []
        var p = sec.address
        while p + 20 <= sec.address + sec.size {
            let af = u32(p + 8) ?? 0
            out.append(SwiftBuiltinType(address: p, mangledTypeName: rel(p).flatMap { mangledName(at: $0) } ?? "", size: u32(p + 4) ?? 0,
                                        alignment: af & 0xffff, stride: u32(p + 12) ?? 0, extraInhabitants: u32(p + 16) ?? 0,
                                        isBitwiseTakable: (af >> 16) & 1 != 0))
            p += 20
        }
        return out
    }

    func captures(_ sec: Section) -> [SwiftCaptureDescriptor] {
        var out: [SwiftCaptureDescriptor] = []
        var p = sec.address
        let end = sec.address + sec.size
        while p + 12 <= end {
            guard let nct = u32(p), let nms = u32(p + 4), let nb = u32(p + 8), nct < 10_000, nms < 10_000 else { break }
            let types = (0..<UInt64(nct)).map { rel(p + 12 + 4 * $0).flatMap { mangledName(at: $0) } ?? "" }
            out.append(SwiftCaptureDescriptor(address: p, mangledCaptureTypes: types, metadataSourceCount: Int(nms), bindingCount: Int(nb)))
            p += 12 + 4 * UInt64(nct) + 8 * UInt64(nms)
        }
        return out
    }

    func multiPayloadEnums(_ sec: Section) -> [String] {
        var out: [String] = []
        var p = sec.address
        let end = sec.address + sec.size
        while p + 8 <= end {
            guard let sizeFlags = u32(p + 4), sizeFlags >> 16 >= 1 else { break }
            out.append(rel(p).flatMap { mangledName(at: $0) } ?? "")
            p += 4 + 4 * UInt64(sizeFlags >> 16)
        }
        return out
    }
}

enum Demangle {
    static func stripUnderscore(_ s: String) -> String { s.hasPrefix("_") ? String(s.dropFirst()) : s }
}
