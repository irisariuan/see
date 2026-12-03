import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders

/// Swift metadata gaps closed in docs/metadata.md: ELF `swift5_*` sections, accessor-function
/// symbolic references, resilient superclasses and ObjC resilient class stubs, and punycode.
@Suite(.serialized) struct SwiftMetadataGapTests {
    typealias Fx = ELFObjectFixture

    /// One x86-64 relocatable object with a hand-written module, two structs (one named "Café"),
    /// a class with a resilient superclass and an ObjC class stub, and a field descriptor whose
    /// types use a plain mangling, an accessor-function reference (0x09) and a context reference (0x01).
    static func fixture() -> Fx {
        var r = [UInt8](repeating: 0, count: 0x180)
        func put32(_ o: Int, _ v: UInt32) { for i in 0..<4 { r[o + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt32(i))) } }
        func rel(_ at: Int, _ target: Int) { put32(at, UInt32(truncatingIfNeeded: target - at)) }
        var strings: [String: Int] = [:]
        var cursor = 0x120
        func str(_ s: String) -> Int {
            if let o = strings[s] { return o }
            let o = cursor
            for (i, b) in s.utf8.enumerated() { r[o + i] = b }
            cursor += s.utf8.count + 1
            strings[s] = o
            return o
        }
        // Module "test"
        rel(0x08, str("test"))
        // struct Foo
        put32(0x10, 0x51); rel(0x14, 0x00); rel(0x18, str("Foo")); rel(0x20, 0x90); put32(0x24, 3); put32(0x28, 2)
        // class Sub: resilient superclass given as an ObjC class name (kind 2), with a class stub
        put32(0x30, 0x50 | ((1 << 13 | 2 << 9) << 16)); rel(0x34, 0x00); rel(0x38, str("Sub"))
        put32(0x4c, 1) // ExtraClassDescriptorFlags: HasObjCResilientClassStub
        rel(0x5c, str("NSObject")); rel(0x60, 0x100)
        // struct Café
        put32(0x70, 0x51); rel(0x74, 0x00); rel(0x78, str("Café"))
        // Field descriptor of Foo: three fields, 12-byte records
        r[0x9a] = 12; put32(0x9c, 3)
        rel(0xa4, str("Si")); rel(0xa8, str("count"))
        let accessorRef = cursor; r[accessorRef] = 0x09; cursor += 6       // 0x09 + rel32 (relocated) + NUL
        rel(0xb0, accessorRef); rel(0xb4, str("bar"))
        let contextRef = cursor; r[contextRef] = 0x01; rel(contextRef + 1, 0x70); cursor += 6
        rel(0xbc, contextRef); rel(0xc0, str("cafe"))
        precondition(cursor <= r.count)

        var o = Fx(arch: .x86_64)
        o.text = [0xc3]
        o.symbols = [.init(name: "$s4test3BarVMa", section: ".text", value: 0, size: 1)]
        let types = [UInt8](repeating: 0, count: 12)
        o.extra = [
            (".rodata.swift", r, [Fx.Reloc(offset: UInt64(accessorRef + 1), type: 2, symbol: "$s4test3BarVMa")]),
            ("swift5_types", types, [0x10, 0x30, 0x70].enumerated().map { i, t in
                Fx.Reloc(offset: UInt64(i * 4), type: 2, symbol: ".rodata.swift", addend: Int64(t))
            }),
        ]
        o.extraFlags = [".rodata.swift": 2, "swift5_types": 2]
        return o
    }

    @Test func elfSwiftSectionsAndSymbolicReferences() throws {
        let img = try Loader.load(url: try GapFx.write("swift-meta.o", Self.fixture().build()))
        let meta = SwiftMetadataParser.parse(img)
        #expect(meta.sections.contains { $0.name == "swift5_types" })
        let foo = try #require(meta.types.first { $0.fullName == "test.Foo" })
        #expect(foo.kind == .struct)
        #expect(foo.fields.map(\.name) == ["count", "bar", "cafe"])
        #expect(foo.fields.map(\.typeName) == ["Swift.Int", "test.Bar", "test.Café"])

        let sub = try #require(meta.types.first { $0.fullName == "test.Sub" })
        #expect(sub.hasResilientSuperclass)
        #expect(sub.resilientSuperclass == "NSObject")
        let stub = try #require(sub.objcResilientClassStub)
        let rodata = try #require(img.sections.first { $0.name == ".rodata.swift" })
        #expect(stub == rodata.address + 0x100)

        let cafe = try #require(meta.types.first { $0.name == "Café" })
        #expect(cafe.mangledName == "4test007Caf_dmaV")
        #expect(SwiftDemangle.typeName(cafe.mangledName) == "test.Café")
    }

    @Test func punycode() {
        #expect(SwiftPunycode.encode("Café") == "Caf_dma")
        #expect(SwiftPunycode.encode("bücher") == "bcher_kva")
        #expect(SwiftMetadataParser.identifier("Foo") == "3Foo")
        #expect(SwiftMetadataParser.identifier("Café") == "007Caf_dma")
        // Every non-ASCII identifier round-trips through the runtime demangler.
        for name in ["Café", "naïve", "日本語", "Ünïcödé_Typ"] {
            let mangled = "4test" + SwiftMetadataParser.identifier(name) + "V"
            #expect(SwiftDemangle.typeName(mangled) == "test." + name)
        }
    }

    /// A class whose superclass lives in a library-evolution module and inherits from NSObject:
    /// the compiler emits a resilient superclass reference and an ObjC resilient class stub.
    @Test func compiledResilientSubclass() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-swift-resilient-\(ProcessInfo.processInfo.processIdentifier)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let lib = dir.appendingPathComponent("BaseKit.swift"), main = dir.appendingPathComponent("main.swift")
        try "import Foundation\nopen class Base: NSObject { open func hello() -> Int { 1 } }\n".write(to: lib, atomically: true, encoding: .utf8)
        try "import BaseKit\npublic class Sub: Base { public override func hello() -> Int { 2 } }\nprint(Sub().hello())\n"
            .write(to: main, atomically: true, encoding: .utf8)
        let libOut = dir.appendingPathComponent("libBaseKit.dylib").path, exe = dir.appendingPathComponent("app").path
        try MetadataTests.run(["swiftc", "-emit-library", "-enable-library-evolution", "-emit-module", "-module-name", "BaseKit",
                               "-emit-module-path", dir.appendingPathComponent("BaseKit.swiftmodule").path, lib.path, "-o", libOut])
        try MetadataTests.run(["swiftc", "-module-name", "main", "-I", dir.path, "-L", dir.path, "-lBaseKit", main.path, "-o", exe])
        let img = try Loader.load(url: URL(fileURLWithPath: exe))
        let meta = SwiftMetadataParser.parse(img)
        let sub = try #require(meta.types.first { $0.fullName == "main.Sub" })
        #expect(sub.hasResilientSuperclass)
        #expect(sub.resilientSuperclass == "BaseKit.Base")
        let stub = try #require(sub.objcResilientClassStub)
        #expect(img.isMapped(stub))
    }
}
