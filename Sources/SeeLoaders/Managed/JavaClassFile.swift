public import SeeCore
import Foundation

/// A parsed JVM `.class` file (JVMS §4): constant pool, class, field and method tables, and the
/// `Code` attributes (bytecode, exception table, line numbers, local variable names).
public struct JavaClassFile: Sendable {
    public enum Constant: Sendable, Hashable {
        case utf8(String)
        case integer(Int32)
        case float(Float)
        case long(Int64)
        case double(Double)
        case classRef(Int)
        case string(Int)
        case fieldRef(cls: Int, nat: Int)
        case methodRef(cls: Int, nat: Int)
        case interfaceMethodRef(cls: Int, nat: Int)
        case nameAndType(name: Int, descriptor: Int)
        case methodHandle(kind: Int, ref: Int)
        case methodType(Int)
        case dynamic(bootstrap: Int, nat: Int)
        case invokeDynamic(bootstrap: Int, nat: Int)
        case module(Int)
        case package(Int)
        /// The unusable slot after a long or double, and slot 0.
        case unused
    }

    public struct ExceptionHandler: Sendable, Hashable {
        public var startPC: Int, endPC: Int, handlerPC: Int
        /// Caught class (internal name), nil for `finally` (catch-all).
        public var catchType: String?
    }

    public struct LocalVariable: Sendable, Hashable {
        public var startPC: Int, length: Int, name: String, descriptor: String, index: Int
        /// Generic signature from LocalVariableTypeTable (`Ljava/util/List<Ljava/lang/String;>;`).
        public var signature: String? = nil
    }

    /// An InnerClasses entry: `inner` is a member of `outer` named `simpleName` (nil outer or
    /// name: local or anonymous class).
    public struct InnerClass: Sendable, Hashable {
        public var inner: String
        public var outer: String?
        public var simpleName: String?
        public var access: UInt16
    }

    /// A BootstrapMethods entry: the bootstrap method handle and its static arguments (pool indexes).
    public struct BootstrapMethod: Sendable, Hashable {
        public var handle: Int
        public var arguments: [Int]
    }

    public struct Code: Sendable {
        public var maxStack: Int
        public var maxLocals: Int
        /// File offset of the first bytecode byte.
        public var offset: Int
        public var bytes: [UInt8]
        public var handlers: [ExceptionHandler]
        public var lineNumbers: [(pc: Int, line: Int)]
        public var locals: [LocalVariable]
    }

    public struct Member: Sendable {
        public var access: UInt16
        public var name: String
        public var descriptor: String
        public var code: Code?
        /// `ConstantValue` of a static final field.
        public var constantValue: Int?
        /// Generic `Signature` attribute (`<T:Ljava/lang/Object;>(TT;)Ljava/util/List<TT;>;`).
        public var signature: String? = nil
    }

    public var minor: Int
    public var major: Int
    public var constants: [Constant]
    public var access: UInt16
    /// Internal names (`com/example/Foo`).
    public var thisClass: String
    public var superClass: String?
    public var interfaces: [String]
    public var fields: [Member]
    public var methods: [Member]
    public var sourceFile: String?
    /// Generic class signature, InnerClasses and BootstrapMethods attributes.
    public var signature: String?
    public var innerClasses: [InnerClass] = []
    public var bootstrapMethods: [BootstrapMethod] = []

    /// True when `buf` starts like a class file and not like a Mach-O universal binary (both use
    /// 0xCAFEBABE): a universal header has a small architecture count, a class file a major
    /// version of 45 (JDK 1.0) or later.
    public static func isClassFile(_ buf: UnsafeRawBufferPointer) -> Bool {
        guard buf.count >= 10, buf[0] == 0xca, buf[1] == 0xfe, buf[2] == 0xba, buf[3] == 0xbe else { return false }
        let major = Int(buf[6]) << 8 | Int(buf[7])
        let poolCount = Int(buf[8]) << 8 | Int(buf[9])
        return major >= 45 && major < 100 && poolCount > 0
    }

    public init(_ bytes: UnsafeRawBufferPointer) throws(SeeError) {
        var r = Reader(bytes)
        guard try r.u32() == 0xcafebabe else { throw .malformed("class file: bad magic") }
        minor = try r.u16()
        major = try r.u16()
        let count = try r.u16()
        var pool: [Constant] = [.unused]
        var i = 1
        while i < count {
            let tag = try r.u8()
            switch tag {
            case 1:
                let n = try r.u16()
                pool.append(.utf8(Self.modifiedUTF8(try r.bytes(n))))
            case 3: pool.append(.integer(Int32(bitPattern: UInt32(try r.u32()))))
            case 4: pool.append(.float(Float(bitPattern: UInt32(try r.u32()))))
            case 5:
                let hi = UInt64(try r.u32()), lo = UInt64(try r.u32())
                pool.append(.long(Int64(bitPattern: hi << 32 | lo))); pool.append(.unused); i += 1
            case 6:
                let hi = UInt64(try r.u32()), lo = UInt64(try r.u32())
                pool.append(.double(Double(bitPattern: hi << 32 | lo))); pool.append(.unused); i += 1
            case 7: pool.append(.classRef(try r.u16()))
            case 8: pool.append(.string(try r.u16()))
            case 9: pool.append(.fieldRef(cls: try r.u16(), nat: try r.u16()))
            case 10: pool.append(.methodRef(cls: try r.u16(), nat: try r.u16()))
            case 11: pool.append(.interfaceMethodRef(cls: try r.u16(), nat: try r.u16()))
            case 12: pool.append(.nameAndType(name: try r.u16(), descriptor: try r.u16()))
            case 15: pool.append(.methodHandle(kind: try r.u8(), ref: try r.u16()))
            case 16: pool.append(.methodType(try r.u16()))
            case 17: pool.append(.dynamic(bootstrap: try r.u16(), nat: try r.u16()))
            case 18: pool.append(.invokeDynamic(bootstrap: try r.u16(), nat: try r.u16()))
            case 19: pool.append(.module(try r.u16()))
            case 20: pool.append(.package(try r.u16()))
            default: throw .malformed("class file: unknown constant pool tag \(tag) at entry \(i)")
            }
            i += 1
        }
        constants = pool
        access = UInt16(try r.u16())
        let this = try r.u16(), sup = try r.u16()
        var ifaces: [Int] = []
        for _ in 0..<(try r.u16()) { ifaces.append(try r.u16()) }
        // Resolve after the pool is complete.
        thisClass = ""
        superClass = nil
        interfaces = []
        fields = []
        methods = []
        sourceFile = nil
        signature = nil
        thisClass = className(this) ?? "?"
        superClass = sup == 0 ? nil : className(sup)
        interfaces = ifaces.compactMap { className($0) }
        fields = try readMembers(&r)
        methods = try readMembers(&r)
        for _ in 0..<(try r.u16()) {
            let name = utf8(try r.u16()) ?? ""
            let len = try r.u32()
            let end = r.pos + len
            switch name {
            case "SourceFile" where len == 2: sourceFile = utf8(try r.u16())
            case "Signature" where len == 2: signature = utf8(try r.u16())
            case "InnerClasses":
                for _ in 0..<(try r.u16()) {
                    let i = try r.u16(), o = try r.u16(), n = try r.u16(), a = try r.u16()
                    innerClasses.append(InnerClass(inner: className(i) ?? "?", outer: o == 0 ? nil : className(o),
                                                   simpleName: n == 0 ? nil : utf8(n), access: UInt16(a)))
                }
            case "BootstrapMethods":
                for _ in 0..<(try r.u16()) {
                    let h = try r.u16()
                    var args: [Int] = []
                    for _ in 0..<(try r.u16()) { args.append(try r.u16()) }
                    bootstrapMethods.append(BootstrapMethod(handle: h, arguments: args))
                }
            default: break
            }
            r.pos = end
        }
    }

    private func readMembers(_ r: inout Reader) throws(SeeError) -> [Member] {
        var out: [Member] = []
        for _ in 0..<(try r.u16()) {
            let acc = UInt16(try r.u16())
            let name = utf8(try r.u16()) ?? "?"
            let desc = utf8(try r.u16()) ?? "?"
            var m = Member(access: acc, name: name, descriptor: desc, code: nil, constantValue: nil)
            for _ in 0..<(try r.u16()) {
                let aname = utf8(try r.u16()) ?? ""
                let len = try r.u32()
                let end = r.pos + len
                if aname == "Code" {
                    m.code = try readCode(&r, end: end)
                } else if aname == "ConstantValue", len == 2 {
                    m.constantValue = try r.u16()
                } else if aname == "Signature", len == 2 {
                    m.signature = utf8(try r.u16())
                }
                r.pos = end
            }
            out.append(m)
        }
        return out
    }

    private func readCode(_ r: inout Reader, end: Int) throws(SeeError) -> Code {
        let maxStack = try r.u16(), maxLocals = try r.u16()
        let len = try r.u32()
        let off = r.pos
        let code = try r.bytes(len)
        var handlers: [ExceptionHandler] = []
        for _ in 0..<(try r.u16()) {
            let s = try r.u16(), e = try r.u16(), h = try r.u16(), t = try r.u16()
            handlers.append(ExceptionHandler(startPC: s, endPC: e, handlerPC: h, catchType: t == 0 ? nil : className(t)))
        }
        var lines: [(pc: Int, line: Int)] = []
        var locals: [LocalVariable] = []
        var typeSigs: [(pc: Int, index: Int, sig: String?)] = []
        for _ in 0..<(try r.u16()) {
            let aname = utf8(try r.u16()) ?? ""
            let alen = try r.u32()
            let aend = r.pos + alen
            if aname == "LineNumberTable" {
                for _ in 0..<(try r.u16()) { lines.append((try r.u16(), try r.u16())) }
            } else if aname == "LocalVariableTable" {
                for _ in 0..<(try r.u16()) {
                    let s = try r.u16(), l = try r.u16(), n = try r.u16(), d = try r.u16(), idx = try r.u16()
                    locals.append(LocalVariable(startPC: s, length: l, name: utf8(n) ?? "?", descriptor: utf8(d) ?? "?", index: idx))
                }
            } else if aname == "LocalVariableTypeTable" {
                for _ in 0..<(try r.u16()) {
                    let s = try r.u16(), _ = try r.u16(), _ = try r.u16(), sig = try r.u16(), idx = try r.u16()
                    typeSigs.append((s, idx, utf8(sig)))
                }
            }
            r.pos = aend
        }
        for t in typeSigs {
            if let k = locals.firstIndex(where: { $0.startPC == t.pc && $0.index == t.index }) { locals[k].signature = t.sig }
        }
        guard r.pos <= end else { throw .malformed("class file: Code attribute overruns its length") }
        return Code(maxStack: maxStack, maxLocals: maxLocals, offset: off, bytes: code, handlers: handlers, lineNumbers: lines, locals: locals)
    }

    // MARK: Constant pool resolution

    public func constant(_ i: Int) -> Constant { i > 0 && i < constants.count ? constants[i] : .unused }
    public func utf8(_ i: Int) -> String? { if case .utf8(let s) = constant(i) { s } else { nil } }
    public func className(_ i: Int) -> String? { if case .classRef(let n) = constant(i) { utf8(n) } else { nil } }
    public func nameAndType(_ i: Int) -> (name: String, descriptor: String)? {
        if case .nameAndType(let n, let d) = constant(i), let ns = utf8(n), let ds = utf8(d) { return (ns, ds) }
        return nil
    }

    /// A field or method reference: owner class (internal name), member name and descriptor.
    public struct MemberRef: Sendable, Hashable {
        public var owner: String
        public var name: String
        public var descriptor: String
        public var isInterface: Bool
    }

    public func memberRef(_ i: Int) -> MemberRef? {
        switch constant(i) {
        case .fieldRef(let c, let n), .methodRef(let c, let n):
            guard let o = className(c), let nt = nameAndType(n) else { return nil }
            return MemberRef(owner: o, name: nt.name, descriptor: nt.descriptor, isInterface: false)
        case .interfaceMethodRef(let c, let n):
            guard let o = className(c), let nt = nameAndType(n) else { return nil }
            return MemberRef(owner: o, name: nt.name, descriptor: nt.descriptor, isInterface: true)
        case .invokeDynamic(_, let n), .dynamic(_, let n):
            guard let nt = nameAndType(n) else { return nil }
            return MemberRef(owner: "<invokedynamic>", name: nt.name, descriptor: nt.descriptor, isInterface: false)
        default: return nil
        }
    }

    /// String constants (`CONSTANT_String`), by pool index.
    public var stringConstants: [(index: Int, value: String)] {
        constants.indices.compactMap { i in
            if case .string(let u) = constants[i], let s = utf8(u) { return (i, s) }
            return nil
        }
    }

    // MARK: Reader

    struct Reader {
        let buf: UnsafeRawBufferPointer
        var pos = 0
        init(_ b: UnsafeRawBufferPointer) { buf = b }
        mutating func u8() throws(SeeError) -> Int {
            guard pos < buf.count else { throw .malformed("class file truncated at 0x\(String(pos, radix: 16))") }
            defer { pos += 1 }
            return Int(buf[pos])
        }
        mutating func u16() throws(SeeError) -> Int { let a = try u8(); return a << 8 | (try u8()) }
        mutating func u32() throws(SeeError) -> Int { let a = try u16(); return a << 16 | (try u16()) }
        mutating func bytes(_ n: Int) throws(SeeError) -> [UInt8] {
            guard n >= 0, pos + n <= buf.count else { throw .malformed("class file truncated at 0x\(String(pos, radix: 16))") }
            defer { pos += n }
            return Array(buf[pos..<(pos + n)])
        }
        mutating func skip(_ n: Int) throws(SeeError) {
            guard pos + n <= buf.count else { throw .malformed("class file truncated") }
            pos += n
        }
    }

    /// Java's modified UTF-8 (JVMS §4.4.7; also DEX MUTF-8): NUL as C0 80, supplementary
    /// characters as surrogate pairs.
    public static func modifiedUTF8(_ b: some Collection<UInt8>) -> String {
        let a = Array(b)
        var units: [UInt16] = []
        units.reserveCapacity(a.count)
        var i = 0
        while i < a.count {
            let c = a[i]
            if c < 0x80 { units.append(UInt16(c)); i += 1 }
            else if c & 0xe0 == 0xc0, i + 1 < a.count { units.append(UInt16(c & 0x1f) << 6 | UInt16(a[i + 1] & 0x3f)); i += 2 }
            else if c & 0xf0 == 0xe0, i + 2 < a.count {
                units.append(UInt16(c & 0x0f) << 12 | UInt16(a[i + 1] & 0x3f) << 6 | UInt16(a[i + 2] & 0x3f)); i += 3
            } else { units.append(0xfffd); i += 1 }
        }
        return String(decoding: units, as: UTF16.self)
    }
}

// MARK: Descriptors and names

/// JVM type descriptors and names (`Ljava/lang/String;` → `java.lang.String`).
public enum JavaDescriptor {
    /// `com/example/Foo` or `Lcom/example/Foo;` → `com.example.Foo`.
    public static func dottedClass(_ s: String) -> String {
        var t = Substring(s)
        if t.hasPrefix("L"), t.hasSuffix(";") { t = t.dropFirst().dropLast() }
        if t.hasPrefix("[") { return typeName(String(t)) }
        return t.replacingOccurrences(of: "/", with: ".")
    }

    /// One field descriptor → Java source type (`[I` → `int[]`).
    public static func typeName(_ d: String) -> String {
        var i = d.startIndex
        return parseOne(d, &i) ?? d
    }

    static func parseOne(_ d: String, _ i: inout String.Index) -> String? {
        guard i < d.endIndex else { return nil }
        let c = d[i]
        d.formIndex(after: &i)
        switch c {
        case "B": return "byte"
        case "C": return "char"
        case "D": return "double"
        case "F": return "float"
        case "I": return "int"
        case "J": return "long"
        case "S": return "short"
        case "Z": return "boolean"
        case "V": return "void"
        case "[":
            guard let inner = parseOne(d, &i) else { return nil }
            return inner + "[]"
        case "L":
            guard let semi = d[i...].firstIndex(of: ";") else { return nil }
            let name = String(d[i..<semi]).replacingOccurrences(of: "/", with: ".")
            i = d.index(after: semi)
            return name
        default: return nil
        }
    }

    /// Parameter descriptors and return descriptor of a method descriptor `(…)R`.
    public static func split(method d: String) -> (params: [String], ret: String) {
        guard d.hasPrefix("("), let close = d.firstIndex(of: ")") else { return ([], "V") }
        var params: [String] = []
        var i = d.index(after: d.startIndex)
        while i < close {
            let start = i
            while i < close, d[i] == "[" { d.formIndex(after: &i) }
            if i < close, d[i] == "L", let semi = d[i...].firstIndex(of: ";") { i = d.index(after: semi) } else if i < close { d.formIndex(after: &i) }
            params.append(String(d[start..<i]))
        }
        return (params, String(d[d.index(after: close)...]))
    }

    /// `(ILjava/lang/String;)V` → `(int, java.lang.String)`.
    public static func parameterList(_ d: String) -> String {
        "(" + split(method: d).params.map(typeName).joined(separator: ", ") + ")"
    }

    /// Long and double take two local / stack slots.
    public static func isWide(_ d: String) -> Bool { d == "J" || d == "D" }

    /// `pkg.Class.method(sig)` as See names methods.
    public static func methodName(owner: String, name: String, descriptor: String) -> String {
        "\(dottedClass(owner)).\(name)\(parameterList(descriptor))"
    }
}
