public import SeeCore
import SeeSleigh
public import Foundation
import Synchronization

/// Classes, methods and fields of a JVM (`.class`, `.jar`) or Android (`.dex`, `.apk`) program,
/// and where See placed them in the synthetic address space it analyses.
///
/// Layout: every method body is copied to `CODE` (16-byte aligned, so JVM switch padding stays
/// correct); string constants go to `STRINGS` (NUL-terminated UTF-8); every field gets an
/// 8-byte slot in `FIELDS`; methods and fields referenced but not defined get a slot in
/// `EXTERN`. Cross references use these addresses: calls go to method entries or `EXTERN`
/// slots, field accesses to `FIELDS`/`EXTERN`, `ldc`/`const-string` to `STRINGS`.
public final class ManagedMetadata: Sendable {
    public enum Kind: String, Sendable, Codable { case jvm, dex }

    /// One input file: a class file (JVM) or a DEX file.
    public struct Unit: Sendable {
        public var name: String
        public var classFile: JavaClassFile?
        public var dex: DexFile?
    }

    public struct Field: Sendable, Hashable {
        public var name: String
        /// Java type (`int`, `java.lang.String`).
        public var type: String
        public var access: UInt32
        public var isStatic: Bool
        public var address: Address
    }

    public struct Class: Sendable {
        /// Dotted name (`com.example.Hello`).
        public var name: String
        public var superName: String?
        public var interfaces: [String]
        public var access: UInt32
        public var unit: Int
        public var sourceFile: String?
        public var fields: [Field]
        /// Indices into `methods`.
        public var methods: [Int]
        /// DEX: index into `dex.classes`.
        public var dexClassDef: Int
        public var isInterface: Bool { access & 0x200 != 0 }
    }

    public struct Method: Sendable {
        public var classIndex: Int
        public var unit: Int
        public var name: String
        /// JVM descriptor `(…)R`.
        public var descriptor: String
        /// `pkg.Class.method(params)`.
        public var fullName: String
        public var access: UInt32
        /// Entry address; nil for abstract and native methods.
        public var address: Address?
        /// Code size in bytes.
        public var size: Int
        public var isStatic: Bool { access & 0x8 != 0 }
        /// JVM: index into `classFile.methods`. DEX: method_id index.
        public var memberIndex: Int
        /// DEX: index into the class def's `methods`.
        public var dexEncoded: Int
    }

    public struct External: Sendable, Hashable {
        public var name: String
        public var address: Address
        public var isField: Bool
    }

    public enum RefKind: String, Sendable { case call, read, write, string, type }

    /// One reference from an instruction.
    public struct Reference: Sendable, Hashable {
        public var from: Address
        public var to: Address
        public var kind: RefKind
    }

    public let kind: Kind
    public let units: [Unit]
    public let classes: [Class]
    public let methods: [Method]
    public let externals: [External]
    /// Method key (`owner.name(desc)`) → entry or EXTERN slot.
    let methodTargets: [String: Address]
    /// Field key (`owner.name`) → FIELDS or EXTERN slot.
    let fieldTargets: [String: Address]
    let stringTargets: [String: Address]
    let methodByAddress: [Address: Int]
    let classByName: [String: Int]
    /// Method ranges sorted by start: (start, end, method index).
    let ranges: [(start: Address, end: Address, method: Int)]

    /// Flow SLEIGH cannot see, by instruction address: Dalvik switch targets (`isBranch`) and,
    /// at method entries, exception handler entry points.
    public struct ExtraFlow: Sendable {
        public var targets: [Address]
        public var isBranch: Bool
    }
    public let extraFlow: [Address: ExtraFlow]
    private let textCache = Mutex<[Int: [Address: (mnemonic: String, operands: String)]]>([:])

    init(kind: Kind, units: [Unit], classes: [Class], methods: [Method], externals: [External], methodTargets: [String: Address],
         fieldTargets: [String: Address], stringTargets: [String: Address]) {
        self.kind = kind
        self.units = units
        self.classes = classes
        self.methods = methods
        self.externals = externals
        self.methodTargets = methodTargets
        self.fieldTargets = fieldTargets
        self.stringTargets = stringTargets
        var byAddr: [Address: Int] = [:]
        for (i, m) in methods.enumerated() { if let a = m.address { byAddr[a] = i } }
        methodByAddress = byAddr
        classByName = Dictionary(classes.enumerated().map { ($1.name, $0) }, uniquingKeysWith: { a, _ in a })
        ranges = methods.enumerated().compactMap { i, m in m.address.map { ($0, $0 &+ UInt64(m.size), i) } }.sorted { $0.start < $1.start }
        var extra: [Address: ExtraFlow] = [:]
        for m in methods {
            guard let base = m.address else { continue }
            if let code = units[m.unit].classFile?.methods[m.memberIndex].code {
                let h = code.handlers.map { base &+ UInt64($0.handlerPC) }
                if !h.isEmpty { extra[base] = ExtraFlow(targets: Array(Set(h)).sorted(), isBranch: false) }
            } else if let dex = units[m.unit].dex, let code = dex.classes[classes[m.classIndex].dexClassDef].methods[m.dexEncoded].code {
                let h = code.tries.flatMap { $0.handlers.map { base &+ UInt64($0.address * 2) } }
                if !h.isEmpty { extra[base] = ExtraFlow(targets: Array(Set(h)).sorted(), isBranch: false) }
                for i in DalvikBytecode.decode(code.insns) where (i.opcode == 0x2b || i.opcode == 0x2c) && i.payload == nil {
                    guard let t = i.target, let p = DalvikBytecode.decode(code.insns, at: t), p.payload != nil else { continue }
                    var targets = p.cases.map { base &+ UInt64((i.offset + $0.delta) * 2) }
                    targets.append(base &+ UInt64((i.offset + i.length) * 2)) // default: the next instruction
                    let at = base &+ UInt64(i.offset * 2)
                    var e = extra[at] ?? ExtraFlow(targets: [], isBranch: true)
                    e.targets += targets
                    extra[at] = e
                }
            }
        }
        extraFlow = extra
    }

    /// The method whose code contains `address`.
    public func methodIndex(containing address: Address) -> Int? {
        var lo = 0, hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if ranges[mid].start <= address { lo = mid + 1 } else { hi = mid }
        }
        guard lo > 0, address < ranges[lo - 1].end else { return nil }
        return ranges[lo - 1].method
    }

    /// Listing text for the instruction at `address`, with constant-pool and table indices
    /// resolved to names (`invokevirtual java.io.PrintStream.println(java.lang.String)`).
    public func instructionText(at address: Address) -> (mnemonic: String, operands: String)? {
        guard let mi = methodIndex(containing: address) else { return nil }
        if let hit = textCache.withLock({ $0[mi] }) { return hit[address] }
        let table = listing(of: methods[mi])
        textCache.withLock { $0[mi] = table }
        return table[address]
    }

    private func listing(of m: Method) -> [Address: (mnemonic: String, operands: String)] {
        guard let base = m.address else { return [:] }
        var out: [Address: (mnemonic: String, operands: String)] = [:]
        if let cf = units[m.unit].classFile, let code = jvmCode(m) {
            for i in JVMBytecode.decode(code.bytes) {
                out[base &+ UInt64(i.offset)] = (i.mnemonic, JVMBytecode.operands(i, in: cf, base: base))
                guard i.opcode == 0xaa || i.opcode == 0xab else { continue }
                let pad = (4 - (i.offset + 1) % 4) % 4
                let first = i.offset + 1 + pad + (i.opcode == 0xaa ? 12 : 8)
                let size = i.opcode == 0xaa ? 4 : 8
                for (k, c) in i.switchCases.enumerated() {
                    out[base &+ UInt64(first + k * size)] = ("case", String(format: "%d: 0x%llx", c.key, base &+ UInt64(c.target)))
                }
            }
        } else if let dex = units[m.unit].dex, let code = dexCode(m) {
            for i in DalvikBytecode.decode(code.insns) {
                out[base &+ UInt64(i.offset * 2)] = (i.mnemonic, DalvikBytecode.operands(i, in: dex, base: base))
            }
        }
        return out
    }

    public static func methodKey(owner: String, name: String, descriptor: String) -> String {
        "\(JavaDescriptor.dottedClass(owner)).\(name)\(descriptor)"
    }

    public static func fieldKey(owner: String, name: String) -> String { "\(JavaDescriptor.dottedClass(owner)).\(name)" }

    // MARK: Lookup

    public func method(at address: Address) -> Method? { methodByAddress[address].map { methods[$0] } }
    public func methodIndex(at address: Address) -> Int? { methodByAddress[address] }
    public func classInfo(named dotted: String) -> Class? { classByName[dotted].map { classes[$0] } }
    public func methodTarget(owner: String, name: String, descriptor: String) -> Address? {
        methodTargets[Self.methodKey(owner: owner, name: name, descriptor: descriptor)]
    }
    public func fieldAddress(owner: String, name: String) -> Address? { fieldTargets[Self.fieldKey(owner: owner, name: name)] }
    public func stringAddress(_ s: String) -> Address? { stringTargets[s] }

    public func jvmCode(_ m: Method) -> JavaClassFile.Code? { units[m.unit].classFile?.methods[m.memberIndex].code }

    public func dexCode(_ m: Method) -> DexFile.Code? {
        guard let dex = units[m.unit].dex else { return nil }
        return dex.classes[classes[m.classIndex].dexClassDef].methods[m.dexEncoded].code
    }

    /// Code-unit size in bytes of an instruction offset (JVM: bytes; DEX: 16-bit units).
    public var unitSize: Int { kind == .jvm ? 1 : 2 }

    /// References made by one method's instructions.
    public func references(of m: Method) -> [Reference] {
        guard let base = m.address else { return [] }
        var out: [Reference] = []
        if let cf = units[m.unit].classFile, let code = jvmCode(m) {
            for i in JVMBytecode.decode(code.bytes) {
                let at = base &+ UInt64(i.offset)
                switch i.opcode {
                case 0x12, 0x13:
                    if case .string(let u) = cf.constant(i.index), let s = cf.utf8(u), let t = stringTargets[s] { out.append(.init(from: at, to: t, kind: .string)) }
                case 0xb2...0xb5:
                    if let r = cf.memberRef(i.index), let t = fieldAddress(owner: r.owner, name: r.name) {
                        out.append(.init(from: at, to: t, kind: i.opcode == 0xb2 || i.opcode == 0xb4 ? .read : .write))
                    }
                case 0xb6...0xb9:
                    if let r = cf.memberRef(i.index), let t = methodTarget(owner: r.owner, name: r.name, descriptor: r.descriptor) {
                        out.append(.init(from: at, to: t, kind: .call))
                    }
                default: break
                }
            }
        } else if let dex = units[m.unit].dex, let code = dexCode(m) {
            for i in DalvikBytecode.decode(code.insns) where i.payload == nil {
                let at = base &+ UInt64(i.offset * 2)
                switch DalvikBytecode.indexKind(i.opcode) {
                case .string:
                    if i.index < dex.strings.count, let t = stringTargets[dex.strings[i.index]] { out.append(.init(from: at, to: t, kind: .string)) }
                case .field:
                    guard i.index < dex.fields.count else { continue }
                    let f = dex.fields[i.index]
                    if let t = fieldAddress(owner: f.owner, name: f.name) {
                        let isRead = (0x52...0x58).contains(i.opcode) || (0x60...0x66).contains(i.opcode)
                        out.append(.init(from: at, to: t, kind: isRead ? .read : .write))
                    }
                case .method:
                    guard i.index < dex.methods.count else { continue }
                    let mi = dex.methods[i.index]
                    if let t = methodTarget(owner: mi.owner, name: mi.name, descriptor: dex.methodDescriptor(i.index)) {
                        out.append(.init(from: at, to: t, kind: .call))
                    }
                default: break
                }
            }
        }
        return out
    }

    /// Exception handler entry points of a method (so analysis can disassemble catch blocks).
    public func handlerAddresses(of m: Method) -> [Address] {
        guard let base = m.address else { return [] }
        if let code = jvmCode(m) { return code.handlers.map { base &+ UInt64($0.handlerPC) } }
        if let code = dexCode(m) { return code.tries.flatMap { $0.handlers.map { base &+ UInt64($0.address * 2) } } }
        return []
    }
}

// MARK: Building images

public enum ManagedLoader {
    public static let codeBase: Address = 0x10000
    public static let jvmLanguage = "JVM:BE:32:default"
    public static let dalvikLanguage = "Dalvik:LE:32:DEX_Android12"

    /// "class", "jar", "dex", "apk", or nil when `buf` is none of these.
    public static func detect(_ buf: UnsafeRawBufferPointer) -> String? {
        if JavaClassFile.isClassFile(buf) { return "class" }
        if DexFile.isDex(buf) { return "dex" }
        if ZipArchive.isZip(buf), let zip = try? ZipArchive(buf) {
            if zip.entries.contains(where: { isDexEntry($0.name) }) { return "apk" }
            if zip.entries.contains(where: { $0.name.hasSuffix(".class") }) { return "jar" }
        }
        return nil
    }

    /// `classes.dex`, `classes2.dex`, … at the top level of an APK.
    static func isDexEntry(_ n: String) -> Bool {
        guard n.hasPrefix("classes"), n.hasSuffix(".dex"), !n.contains("/") else { return false }
        let mid = n.dropFirst("classes".count).dropLast(".dex".count)
        return mid.isEmpty || Int(mid) != nil
    }

    static func dexOrder(_ n: String) -> Int {
        let mid = n.dropFirst("classes".count).dropLast(".dex".count)
        return mid.isEmpty ? 1 : Int(mid) ?? 999
    }

    public static func load(file: MappedFile) throws(SeeError) -> LoadedImage? {
        let buf = file.bytes
        guard let what = detect(buf) else { return nil }
        var units: [ManagedMetadata.Unit] = []
        switch what {
        case "class":
            units.append(.init(name: file.url.lastPathComponent, classFile: try JavaClassFile(buf)))
        case "dex":
            units.append(.init(name: file.url.lastPathComponent, dex: try DexFile(buf)))
        case "jar":
            let zip = try ZipArchive(buf)
            for e in zip.entries where e.name.hasSuffix(".class") && !e.isDirectory && !e.name.hasPrefix("META-INF/versions/") {
                let bytes = try zip.contents(of: e)
                let cf = try parse(bytes) { (p) throws(SeeError) in try JavaClassFile(p) }
                units.append(.init(name: e.name, classFile: cf))
            }
            guard !units.isEmpty else { throw .malformed("\(file.url.lastPathComponent): the JAR holds no class files") }
        default: // apk
            let zip = try ZipArchive(buf)
            for e in zip.entries.filter({ isDexEntry($0.name) }).sorted(by: { dexOrder($0.name) < dexOrder($1.name) }) {
                let bytes = try zip.contents(of: e)
                let dex = try parse(bytes) { (p) throws(SeeError) in try DexFile(p) }
                units.append(.init(name: e.name, dex: dex))
            }
        }
        return try build(file: file, kind: what == "class" || what == "jar" ? .jvm : .dex, fileType: what, units: units)
    }

    static func parse<T>(_ bytes: [UInt8], _ body: (UnsafeRawBufferPointer) throws(SeeError) -> T) throws(SeeError) -> T {
        let r: Result<T, SeeError> = bytes.withUnsafeBytes { p in
            do throws(SeeError) { return .success(try body(p)) } catch { return .failure(error) }
        }
        return try r.get()
    }

    static func align(_ v: Int, _ a: Int) -> Int { (v + a - 1) & ~(a - 1) }

    static func build(file: MappedFile, kind: ManagedMetadata.Kind, fileType: String, units: [ManagedMetadata.Unit]) throws(SeeError) -> LoadedImage {
        var classes: [ManagedMetadata.Class] = []
        var methods: [ManagedMetadata.Method] = []
        var code: [UInt8] = []
        var methodTargets: [String: Address] = [:]
        var fieldTargets: [String: Address] = [:]
        var definedFields: [(key: String, cls: Int, field: Int)] = []
        var symbols: [ImageSymbol] = []
        var entries: [EntryPoint] = []
        var contexts: [ContextRange] = []

        func place(_ bytes: [UInt8]) -> Address {
            let off = align(code.count, 16)
            code += [UInt8](repeating: 0, count: off - code.count)
            code += bytes
            return codeBase &+ UInt64(off)
        }

        // Classes, fields and method bodies.
        for (u, unit) in units.enumerated() {
            if let cf = unit.classFile {
                let cname = JavaDescriptor.dottedClass(cf.thisClass)
                var c = ManagedMetadata.Class(name: cname, superName: cf.superClass.map(JavaDescriptor.dottedClass),
                                              interfaces: cf.interfaces.map(JavaDescriptor.dottedClass), access: UInt32(cf.access),
                                              unit: u, sourceFile: cf.sourceFile, fields: [], methods: [], dexClassDef: -1)
                for f in cf.fields {
                    c.fields.append(.init(name: f.name, type: JavaDescriptor.typeName(f.descriptor), access: UInt32(f.access),
                                          isStatic: f.access & 0x8 != 0, address: 0))
                    definedFields.append((ManagedMetadata.fieldKey(owner: cname, name: f.name), classes.count, c.fields.count - 1))
                }
                for (k, m) in cf.methods.enumerated() {
                    var mm = ManagedMetadata.Method(classIndex: classes.count, unit: u, name: m.name, descriptor: m.descriptor,
                                                    fullName: JavaDescriptor.methodName(owner: cname, name: m.name, descriptor: m.descriptor),
                                                    access: UInt32(m.access), address: nil, size: 0, memberIndex: k, dexEncoded: -1)
                    if let body = m.code, !body.bytes.isEmpty {
                        let a = place(body.bytes)
                        mm.address = a
                        mm.size = body.bytes.count
                        // tableswitch/lookupswitch padding is a SLEIGH context value (JVM.slaspec alignmentPad).
                        for i in JVMBytecode.decode(body.bytes) where i.opcode == 0xaa || i.opcode == 0xab {
                            let pad = (4 - (i.offset + 1) % 4) % 4
                            let at = a &+ UInt64(i.offset)
                            if pad != 0 {
                                contexts.append(ContextRange(name: "alignmentPad", start: at, end: at &+ 1, value: UInt32(pad)))
                            }
                            // Each table entry decodes as its own "case" instruction (patched
                            // JVM.slaspec): mark the table and give each entry its distance from
                            // the opcode, against which its offset resolves.
                            let isTable = i.opcode == 0xaa
                            let first = i.offset + 1 + pad + (isTable ? 12 : 8)
                            let size = isTable ? 4 : 8
                            let tableStart = a &+ UInt64(first), tableEnd = a &+ UInt64(i.offset + i.length)
                            if tableEnd > tableStart {
                                contexts.append(ContextRange(name: isTable ? "in_table_switch" : "in_lookup_switch", start: tableStart, end: tableEnd, value: 1))
                            }
                            for k in 0..<i.switchCases.count {
                                let e = first + k * size
                                contexts.append(ContextRange(name: "switch_low", start: a &+ UInt64(e), end: a &+ UInt64(e + size), value: UInt32(e - i.offset)))
                            }
                            _ = at
                        }
                        methodTargets[ManagedMetadata.methodKey(owner: cname, name: m.name, descriptor: m.descriptor)] = a
                        if m.name == "main", m.descriptor == "([Ljava/lang/String;)V", m.access & 0x9 == 0x9 {
                            entries.append(EntryPoint(name: mm.fullName, address: a))
                        }
                    }
                    c.methods.append(methods.count)
                    methods.append(mm)
                }
                classes.append(c)
            } else if let dex = unit.dex {
                for (ci, cd) in dex.classes.enumerated() {
                    let cname = JavaDescriptor.dottedClass(cd.type)
                    var c = ManagedMetadata.Class(name: cname, superName: cd.superclass.map(JavaDescriptor.dottedClass),
                                                  interfaces: cd.interfaces.map(JavaDescriptor.dottedClass), access: cd.access,
                                                  unit: u, sourceFile: cd.sourceFile, fields: [], methods: [], dexClassDef: ci)
                    for f in cd.fields where f.field < dex.fields.count {
                        let fid = dex.fields[f.field]
                        c.fields.append(.init(name: fid.name, type: JavaDescriptor.typeName(fid.type), access: f.access, isStatic: f.isStatic, address: 0))
                        definedFields.append((ManagedMetadata.fieldKey(owner: cname, name: fid.name), classes.count, c.fields.count - 1))
                    }
                    for (k, em) in cd.methods.enumerated() where em.method < dex.methods.count {
                        let mid = dex.methods[em.method]
                        let desc = dex.methodDescriptor(em.method)
                        var mm = ManagedMetadata.Method(classIndex: classes.count, unit: u, name: mid.name, descriptor: desc,
                                                        fullName: dex.methodName(em.method), access: em.access, address: nil, size: 0,
                                                        memberIndex: em.method, dexEncoded: k)
                        if let body = em.code, !body.insns.isEmpty {
                            var bytes = [UInt8](repeating: 0, count: body.insns.count * 2)
                            for (j, w) in body.insns.enumerated() { bytes[2 * j] = UInt8(w & 0xff); bytes[2 * j + 1] = UInt8(w >> 8) }
                            let a = place(bytes)
                            mm.address = a
                            mm.size = bytes.count
                            methodTargets[ManagedMetadata.methodKey(owner: cname, name: mid.name, descriptor: desc)] = a
                        }
                        c.methods.append(methods.count)
                        methods.append(mm)
                    }
                    classes.append(c)
                }
            }
        }
        guard !methods.isEmpty || !classes.isEmpty else { throw .malformed("\(file.url.lastPathComponent): no classes found") }
        if code.isEmpty { code = [0] }
        let codeSize = align(code.count, 16)

        // Strings, external methods and fields.
        var strings: [String] = []
        var stringSet = Set<String>()
        var externMethods: [String: String] = [:]   // key → display name
        var externFields: [String: String] = [:]
        func addString(_ s: String) { if stringSet.insert(s).inserted { strings.append(s) } }
        for unit in units {
            if let cf = unit.classFile {
                for (_, s) in cf.stringConstants { addString(s) }
                for i in cf.constants.indices {
                    switch cf.constant(i) {
                    case .methodRef, .interfaceMethodRef:
                        if let r = cf.memberRef(i) {
                            let key = ManagedMetadata.methodKey(owner: r.owner, name: r.name, descriptor: r.descriptor)
                            if methodTargets[key] == nil { externMethods[key] = JavaDescriptor.methodName(owner: r.owner, name: r.name, descriptor: r.descriptor) }
                        }
                    case .fieldRef:
                        if let r = cf.memberRef(i) {
                            let key = ManagedMetadata.fieldKey(owner: r.owner, name: r.name)
                            externFields[key] = key
                        }
                    default: break
                    }
                }
            } else if let dex = unit.dex {
                for cd in dex.classes {
                    for em in cd.methods {
                        guard let body = em.code else { continue }
                        for i in DalvikBytecode.decode(body.insns) where DalvikBytecode.indexKind(i.opcode) == .string && i.payload == nil {
                            if i.index < dex.strings.count { addString(dex.strings[i.index]) }
                        }
                    }
                }
                for (k, m) in dex.methods.enumerated() {
                    let key = ManagedMetadata.methodKey(owner: m.owner, name: m.name, descriptor: dex.methodDescriptor(k))
                    if methodTargets[key] == nil { externMethods[key] = dex.methodName(k) }
                }
                for f in dex.fields {
                    let key = ManagedMetadata.fieldKey(owner: f.owner, name: f.name)
                    externFields[key] = key
                }
            }
        }

        var stringBytes: [UInt8] = []
        var stringTargets: [String: Address] = [:]
        let stringBase = codeBase &+ UInt64(align(codeSize, 0x1000))
        for s in strings {
            stringTargets[s] = stringBase &+ UInt64(stringBytes.count)
            stringBytes += Array(s.utf8) + [0]
        }
        let stringsSize = max(stringBytes.count, 1)
        if stringBytes.isEmpty { stringBytes = [0] }

        // Fields: defined fields first, then fields only referenced.
        let fieldBase = stringBase &+ UInt64(align(stringsSize, 0x1000))
        var nextField = 0
        for (key, ci, fi) in definedFields where fieldTargets[key] == nil {
            let a = fieldBase &+ UInt64(8 * nextField)
            nextField += 1
            fieldTargets[key] = a
            classes[ci].fields[fi].address = a
            symbols.append(ImageSymbol(name: key, address: a, kind: .data, isExported: classes[ci].fields[fi].access & 1 != 0, size: 8))
        }
        for (ci, c) in classes.enumerated() {
            for (fi, f) in c.fields.enumerated() where f.address == 0 {
                classes[ci].fields[fi].address = fieldTargets[ManagedMetadata.fieldKey(owner: c.name, name: f.name)] ?? 0
            }
        }
        var externals: [ManagedMetadata.External] = []
        for key in externFields.keys.sorted() where fieldTargets[key] == nil {
            let a = fieldBase &+ UInt64(8 * nextField)
            nextField += 1
            fieldTargets[key] = a
            externals.append(.init(name: key, address: a, isField: true))
            symbols.append(ImageSymbol(name: key, address: a, kind: .data, isExported: false, size: 8))
        }
        let fieldsSize = max(8 * nextField, 8)
        let externBase = fieldBase &+ UInt64(align(fieldsSize, 0x1000))
        var nextExtern = 0
        for key in externMethods.keys.sorted() {
            let a = externBase &+ UInt64(8 * nextExtern)
            nextExtern += 1
            methodTargets[key] = a
            externals.append(.init(name: externMethods[key]!, address: a, isField: false))
            symbols.append(ImageSymbol(name: externMethods[key]!, address: a, kind: .function, isExported: false, size: 8))
        }
        let externSize = max(8 * nextExtern, 8)

        for m in methods {
            if let a = m.address { symbols.append(ImageSymbol(name: m.fullName, address: a, kind: .function, isExported: m.access & 1 != 0, size: UInt64(m.size))) }
        }

        // Synthetic file: CODE then STRINGS; FIELDS and EXTERN are zero-fill.
        var bytes = code + [UInt8](repeating: 0, count: codeSize - code.count)
        let stringsFileOffset = bytes.count
        bytes += stringBytes
        let mapped = try MappedFile(url: file.url, contents: bytes)

        let segments = [
            Segment(name: "CODE", vmaddr: codeBase, vmsize: UInt64(codeSize), fileOffset: 0, fileSize: UInt64(codeSize), protection: [.read, .execute]),
            Segment(name: "STRINGS", vmaddr: stringBase, vmsize: UInt64(stringsSize), fileOffset: UInt64(stringsFileOffset),
                    fileSize: UInt64(stringBytes.count), protection: [.read]),
            Segment(name: "FIELDS", vmaddr: fieldBase, vmsize: UInt64(fieldsSize), fileOffset: 0, fileSize: 0, protection: [.read, .write]),
            Segment(name: "EXTERN", vmaddr: externBase, vmsize: UInt64(externSize), fileOffset: 0, fileSize: 0, protection: [.read]),
        ]
        let sections = [
            Section(segment: "CODE", name: kind == .jvm ? "bytecode" : "dalvik", address: codeBase, size: UInt64(codeSize), fileOffset: 0, kind: .code),
            Section(segment: "STRINGS", name: "strings", address: stringBase, size: UInt64(stringsSize), fileOffset: UInt64(stringsFileOffset), kind: .cstrings),
            Section(segment: "FIELDS", name: "fields", address: fieldBase, size: UInt64(fieldsSize), fileOffset: 0, kind: .zeroFill),
            Section(segment: "EXTERN", name: "extern", address: externBase, size: UInt64(externSize), fileOffset: 0, kind: .zeroFill),
        ]
        let meta = ManagedMetadata(kind: kind, units: units, classes: classes, methods: methods, externals: externals,
                                   methodTargets: methodTargets, fieldTargets: fieldTargets, stringTargets: stringTargets)
        let lang = kind == .jvm ? jvmLanguage : dalvikLanguage
        var platform: String?
        var minOS: String?
        if kind == .jvm, let cf = units.first?.classFile {
            platform = "jvm"
            minOS = "class file \(cf.major).\(cf.minor)\(javaRelease(cf.major).map { " (Java \($0))" } ?? "")"
        } else if let dex = units.first?.dex {
            platform = "android"
            minOS = "dex \(dex.version)"
        }
        let image = LoadedImage(file: mapped, format: kind == .jvm ? .jvm : .dex, architecture: CPUArchitecture(rawValue: lang)!,
                           sliceOffset: 0, sliceSize: bytes.count, fileType: fileType, segments: segments, sections: sections,
                           symbols: symbols, imports: [], importNames: [], libraries: [], entryPoints: entries,
                           functionStarts: methods.compactMap(\.address).sorted(), fixups: [:], uuid: nil, platform: platform,
                           minOS: minOS, imageBase: codeBase, objc: ObjCMetadata(),
                           contextRanges: contexts, managed: meta)
        // Listings show resolved names instead of SLEIGH's raw pool indices.
        InstructionTextOverride.register(owner: image) { [meta] in meta.instructionText(at: $0) }
        return image
    }

    static func javaRelease(_ major: Int) -> String? {
        switch major {
        case 45: "1.1"
        case 46...48: "1.\(major - 44)"
        case 49...: String(major - 44)
        default: nil
        }
    }
}
