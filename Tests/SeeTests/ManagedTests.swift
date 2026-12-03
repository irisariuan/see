import Foundation
import Testing
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
import SeeCore

/// JVM class files / JARs and Android DEX / APKs. Fixtures live in Tests/Fixtures/managed:
/// Hello.class and hello.jar come from `javac --release 8 -g` on src/, classes*.dex and
/// hello.apk from make_dex.py (a small DEX assembler for the same two classes).
enum ManagedFixtures {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Fixtures/managed")
    static func url(_ name: String) -> URL { dir.appendingPathComponent(name) }
    static func load(_ name: String) throws -> LoadedImage { try Loader.load(url: url(name)) }
    static func program(_ name: String) throws -> Program {
        let img = try load(name)
        let p = Program(id: name, image: img, url: img.file.url)
        Analyzer(program: p).run()
        return p
    }
    static func decompile(_ p: Program, _ name: String) throws -> DecompiledFunction {
        let a = try #require(p.image.managed?.methods.first { $0.fullName == name }?.address, "no method \(name)")
        return try Decompiler(program: p).decompile(a)
    }
}

@Suite struct ManagedLoaderTests {
    @Test func detection() throws {
        func detect(_ d: Data) -> String? { d.withUnsafeBytes { ManagedLoader.detect($0) } }
        let read = { (n: String) in try Data(contentsOf: ManagedFixtures.url(n)) }
        #expect(detect(try read("Hello.class")) == "class")
        #expect(detect(try read("hello.jar")) == "jar")
        #expect(detect(try read("classes.dex")) == "dex")
        #expect(detect(try read("hello.apk")) == "apk")
        // A fat Mach-O shares 0xCAFEBABE; its "major version" (arch count) is tiny.
        var fat = Data([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2])
        fat.append(Data(count: 56))
        #expect(!fat.withUnsafeBytes { JavaClassFile.isClassFile($0) })
        #expect(detect(fat) == nil)
    }

    @Test func zipReader() throws {
        let apk = try Data(contentsOf: ManagedFixtures.url("hello.apk"))
        let zip = try apk.withUnsafeBytes { (b) throws(SeeError) in try ZipArchive(b) }
        let names = zip.entries.map(\.name)
        #expect(names.contains("classes.dex") && names.contains("classes2.dex") && names.contains("AndroidManifest.xml"))
        let entry = try #require(zip.entries.first { $0.name == "classes2.dex" })
        #expect(entry.method == 8)
        let dex = try zip.contents(of: entry)
        #expect(Data(dex) == (try Data(contentsOf: ManagedFixtures.url("classes2.dex"))))
    }

    @Test func classFile() throws {
        let img = try ManagedFixtures.load("Hello.class")
        #expect(img.format == .jvm)
        #expect(img.languageID.hasPrefix(ManagedLoader.jvmLanguage), "\(img.languageID)")
        let meta = try #require(img.managed)
        #expect(meta.kind == .jvm)
        let cls = try #require(meta.classInfo(named: "com.example.Hello"))
        #expect(cls.superName == "java.lang.Object")
        #expect(cls.sourceFile == "Hello.java")
        #expect(Set(cls.fields.map(\.name)) == ["counter", "name"])
        let names = Set(meta.methods.map(\.fullName))
        for n in ["com.example.Hello.<init>(java.lang.String)", "com.example.Hello.add(int, int)", "com.example.Hello.kind(int)",
                  "com.example.Hello.main(java.lang.String[])", "com.example.Hello.<clinit>()"] {
            #expect(names.contains(n), "\(n) missing from \(names)")
        }
        #expect(meta.methods.allSatisfy { $0.address.map { $0 % 16 == 0 } ?? true })
        // Calls into another class without a definition land in EXTERN.
        #expect(meta.externals.contains { $0.name == "com.example.extra.Util.twice(long)" })
    }

    @Test func jarResolvesBothClasses() throws {
        let meta = try #require(try ManagedFixtures.load("hello.jar").managed)
        #expect(meta.units.count == 2)
        #expect(meta.classInfo(named: "com.example.extra.Util") != nil)
        #expect(!meta.externals.contains { $0.name.hasPrefix("com.example.extra.Util.twice") })
    }

    @Test func dexAndMultidexAPK() throws {
        let dex = try ManagedFixtures.load("classes.dex")
        #expect(dex.format == .dex)
        #expect(dex.languageID.hasPrefix(ManagedLoader.dalvikLanguage), "\(dex.languageID)")
        #expect(dex.managed?.classes.map(\.name) == ["com.example.Hello"])

        let apk = try #require(try ManagedFixtures.load("hello.apk").managed)
        #expect(apk.units.map(\.name) == ["classes.dex", "classes2.dex"])
        #expect(apk.classes.map(\.name) == ["com.example.Hello", "com.example.extra.Util"])
        let twice = try #require(apk.methods.first { $0.fullName == "com.example.extra.Util.twice(long)" })
        #expect(twice.address != nil && twice.isStatic)
        #expect(apk.externals.allSatisfy { !$0.name.hasPrefix("com.example.") })
    }

    @Test func descriptors() {
        #expect(JavaDescriptor.typeName("[Ljava/lang/String;") == "java.lang.String[]")
        #expect(JavaDescriptor.methodName(owner: "a.B", name: "f", descriptor: "(IJ[B)V") == "a.B.f(int, long, byte[])")
        #expect(JavaDescriptor.isWide("J") && JavaDescriptor.isWide("D") && !JavaDescriptor.isWide("I"))
    }

    @Test func bytecodeDecoders() {
        // iload_0; tableswitch default/low=1/high=2 …; ireturn
        let tableswitch: [UInt8] = [0x1a, 0xaa, 0, 0, 0, 0, 0, 0x1c, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0x1b, 0, 0, 0, 0x1c, 0xac]
        let ins = JVMBytecode.decode(tableswitch)
        #expect(ins.map(\.mnemonic) == ["iload_0", "tableswitch", "ireturn"])
        #expect(ins[1].switchDefault == 1 + 0x1c)
        #expect(ins[1].switchCases.map(\.key) == [1, 2])
        // const/4 v0, 7; return v0
        let dal = DalvikBytecode.decode([0x7012, 0x000f])
        #expect(dal.map(\.opcode) == [0x12, 0x0f])
        #expect(dal[0].literal == 7 && dal[0].registers == [0])
    }
}

@Suite struct ManagedAnalysisTests {
    @Test(arguments: ["Hello.class", "hello.jar", "classes.dex", "hello.apk"])
    func functionsStringsAndXrefs(_ file: String) throws {
        let p = try ManagedFixtures.program(file)
        let meta = try #require(p.image.managed)
        let fnNames = Set(p.functions().compactMap { p.name(at: $0.address) })
        #expect(fnNames.contains("com.example.Hello.main(java.lang.String[])"))
        #expect(p.strings().contains { $0.value == "Hello, " })
        // main calls greet and reads/writes the static counter.
        let greet = try #require(meta.methods.first { $0.fullName == "com.example.Hello.greet()" }?.address)
        let main = try #require(meta.methods.first { $0.fullName == "com.example.Hello.main(java.lang.String[])" })
        #expect(p.xrefs(to: greet).contains { r in r.kind == .call && main.address.map { r.from >= $0 && r.from < $0 + UInt64(main.size) } == true })
        let counter = try #require(meta.classInfo(named: "com.example.Hello")?.fields.first { $0.name == "counter" }?.address)
        #expect(p.xrefs(to: counter).contains { $0.kind == .write })
        // All switch cases of kind() and the catch handler of parse() are disassembled.
        let kind = try #require(meta.methods.first { $0.fullName == "com.example.Hello.kind(int)" })
        let f = try #require(p.function(at: kind.address!))
        #expect(f.blocks.count >= 5, "kind() has \(f.blocks.count) blocks")
        let parse = try #require(meta.methods.first { $0.fullName == "com.example.Hello.parse(java.lang.String)" }?.address)
        let handler = try #require(meta.handlerAddresses(of: meta.methods.first { $0.address == parse }!).first)
        #expect(p.function(containing: handler)?.address == parse)
    }

    @Test func dalvikListingResolvesOperands() throws {
        let meta = try #require(try ManagedFixtures.load("classes.dex").managed)
        let greet = try #require(meta.methods.first { $0.fullName == "com.example.Hello.greet()" }?.address)
        var texts: [String] = []
        var a = greet
        while let t = meta.instructionText(at: a), texts.count < 12 {
            texts.append("\(t.mnemonic) \(t.operands)")
            a += 2
            while meta.instructionText(at: a) == nil && a < greet + 64 { a += 2 }
        }
        #expect(texts.contains { $0.hasPrefix("const-string") && $0.contains("\"Hello, \"") }, "\(texts)")
        #expect(texts.contains { $0.contains("java.lang.StringBuilder.append(java.lang.String)") }, "\(texts)")
    }
}

@Suite struct ManagedDecompilerTests {
    @Test func jvmPseudocode() throws {
        let p = try ManagedFixtures.program("Hello.class")
        #expect(Decompiler(program: p).backendIdentifier == ManagedBackend.id)
        let kind = try ManagedFixtures.decompile(p, "com.example.Hello.kind(int)").text
        #expect(kind.contains("static String kind(int k)"), "\(kind)")
        #expect(kind.contains("switch (k)") && kind.contains("case 3:") && kind.contains("return \"three\";"), "\(kind)")
        let main = try ManagedFixtures.decompile(p, "com.example.Hello.main(java.lang.String[])").text
        #expect(main.contains("h = new Hello(\"world\");"), "\(main)")
        #expect(main.contains("System.out.println(h.greet());"), "\(main)")
        #expect(main.contains("Util.twice((long)Hello.counter)"), "\(main)")
        let parse = try ManagedFixtures.decompile(p, "com.example.Hello.parse(java.lang.String)").text
        #expect(parse.contains("Integer.parseInt(s)") && parse.contains("catch (NumberFormatException"), "\(parse)")
        let sum = try ManagedFixtures.decompile(p, "com.example.Hello.sum(int)").text
        #expect(sum.contains("for (i = 0; i < n; i++) {") && sum.contains("total += i;") && sum.contains("total--;"), "\(sum)")
        let clinit = try ManagedFixtures.decompile(p, "com.example.Hello.<clinit>()").text
        #expect(clinit.contains("static {") && !clinit.contains("static static"), "\(clinit)")
    }

    @Test func dalvikPseudocode() throws {
        let p = try ManagedFixtures.program("hello.apk")
        let main = try ManagedFixtures.decompile(p, "com.example.Hello.main(java.lang.String[])").text
        // Registers used once are folded into the expression that uses them.
        #expect(main.contains("v0 = new Hello(\"world\");"), "\(main)")
        #expect(main.contains("v1.println(v0.greet());"), "\(main)")
        #expect(main.contains("Hello.counter = Hello.add(Hello.counter, v0.sum(10));"), "\(main)")
        #expect(main.contains("Util.twice((long)Hello.counter);"), "\(main)")
        let kind = try ManagedFixtures.decompile(p, "com.example.Hello.kind(int)").text
        #expect(kind.contains("switch (p0)") && kind.contains("case 2:") && kind.contains("return \"many\";"), "\(kind)")
        let parse = try ManagedFixtures.decompile(p, "com.example.Hello.parse(java.lang.String)").text
        #expect(parse.contains("return Integer.parseInt(p0);") && parse.contains("catch (NumberFormatException v0)"), "\(parse)")
        let twice = try ManagedFixtures.decompile(p, "com.example.extra.Util.twice(long)").text
        #expect(twice.contains("public static long twice(long p0)") && twice.contains("return p0 * 2L;"), "\(twice)")
        let sum = try ManagedFixtures.decompile(p, "com.example.Hello.sum(int)").text
        #expect(sum.contains("for (v1 = 0; v1 < p0; v1++) {") && sum.contains("v0 += v1;") && sum.contains("} else {"), "\(sum)")
    }
}

@Suite struct ManagedToolTests {
    @Test func toolsOnAPK() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let open = try await reg.call("open_binary", arguments: ["path": .string(ManagedFixtures.url("hello.apk").path), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let b: [String: JSONValue] = ["binary_id": .string(id)]
        let info = try await reg.call("java_info", arguments: b)
        #expect(info.structured["kind"]?.stringValue == "dex")
        #expect(info.structured["units"]?.arrayValue?.count == 2)
        let classes = try await reg.call("list_classes", arguments: b.merging(["query": "util", "members": true]) { a, _ in a })
        let list = try #require(classes.structured["classes"]?.arrayValue)
        #expect(list.count == 1 && list[0]["name"]?.stringValue == "com.example.extra.Util")
        #expect(list[0]["methods"]?.arrayValue?.contains { $0["name"]?.stringValue == "com.example.extra.Util.tag()" } == true)
        let dec = try await reg.call("decompile", arguments: b.merging(["address": "com.example.extra.Util.tag()"]) { a, _ in a })
        #expect(dec.structured.jsonString().contains("util-tag"), "\(dec.structured.jsonString())")
    }
}
