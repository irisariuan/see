import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler

/// The CIL decompiler (`cil` backend) and the member metadata it and the .NET tools use:
/// properties, events, custom attributes, generic parameter constraints, manifest resources.
/// Fixture: Fixtures/DotNet/SeeSample.dll (make_sample.py; the C# is in its docstring).
@Suite(.serialized) struct CILDecompilerTests {
    static func image() throws -> LoadedImage { try Loader.load(url: DotNetTests.fixture) }

    static func decompile(_ method: String) throws -> DecompiledFunction {
        let image = try image()
        let program = Program(id: "cil", image: image, url: DotNetTests.fixture)
        Analyzer(program: program).run()
        let m = try #require(image.managedMethod(method))
        let a = try #require(image.managedAddress(m))
        // The facade routes IL methods to the CIL backend whatever backend is selected.
        return try Decompiler(program: program).decompile(a, backend: "ghidra")
    }

    static func body(_ d: DecompiledFunction) -> String {
        d.lines.map(\.text).filter { !$0.hasPrefix("//") }.joined(separator: "\n")
    }

    // MARK: Metadata

    @Test func propertiesAndEvents() throws {
        let md = try #require(try Self.image().clr)
        let p = try #require(md.properties.first)
        #expect(p.name == "Total" && p.type == "int" && p.hasThis && p.owner == 4)
        #expect(p.getter.flatMap { md.method($0)?.name } == "get_Total" && p.setter.flatMap { md.method($0)?.name } == "set_Total")
        let e = try #require(md.events.first)
        #expect(e.name == "Changed" && e.type == "System.EventHandler" && e.owner == 4)
        #expect(e.adder.flatMap { md.method($0)?.name } == "add_Changed" && e.remover.flatMap { md.method($0)?.name } == "remove_Changed")
        #expect(md.properties(ofType: 2).isEmpty && md.events(ofType: 4).count == 1)
        #expect(md.itemName(p.token) == "Sample.Counter`1::Total")
    }

    @Test func customAttributes() throws {
        let md = try #require(try Self.image().clr)
        #expect(md.customAttributes.count == 3)
        let title = try #require(md.customAttributes(of: 0x2000_0001).first)
        #expect(title.type == "System.Reflection.AssemblyTitleAttribute" && title.arguments == ["\"See sample\""])
        #expect(md.customAttributes(of: 0x0200_0004).map(\.text) == ["[System.Serializable]"])
        let obsolete = try #require(md.customAttributes(of: 0x0600_000A).first)
        #expect(obsolete.arguments == ["\"use Sum2\"", "true"])
        #expect(obsolete.named == [.init(isField: false, name: "DiagnosticId", type: "string", value: "\"SEE001\"")])
        #expect(obsolete.error == nil && obsolete.constructor == 0x0A00_0007)
    }

    @Test func attributeBlobValues() {
        func decode(_ bytes: [UInt8], _ params: [String], enums: [String: String] = [:]) -> ([String], [CLIMetadata.NamedArgument], String?) {
            var r = AttributeBlob(bytes: bytes[...], enums: enums)
            return r.decode(parameters: params)
        }
        // int -1, typeof(System.String), int[] {1, 2}, enum (short-backed) 3, null string
        let blob: [UInt8] = [1, 0, 0xFF, 0xFF, 0xFF, 0xFF, 13] + Array("System.String".utf8) + [2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0xFF, 0, 0]
        let (args, named, err) = decode(blob, ["int", "System.Type", "int[]", "Sample.E", "string"], enums: ["Sample.E": "short"])
        #expect(args == ["-1", "typeof(System.String)", "new int[] { 1, 2 }", "(Sample.E)3", "null"])
        #expect(named.isEmpty && err == nil)
        // Named field of boxed object type holding a char; then a truncated blob.
        let (_, n2, e2) = decode([1, 0, 1, 0, 0x53, 0x51, 1, 0x41, 0x03, 0x41], [])
        #expect(n2.isEmpty && e2 == "value blob is truncated") // the boxed char needs 2 bytes
        let (_, n3, e3) = decode([1, 0, 1, 0, 0x53, 0x51, 1, 0x41, 0x03, 0x41, 0x00], [])
        #expect(n3 == [.init(isField: true, name: "A", type: "object", value: "'A'")] && e3 == nil)
        #expect(decode([1, 0, 5], ["int"]).2 == "value blob is truncated")
    }

    @Test func genericParametersAndResources() throws {
        let image = try Self.image()
        let md = try #require(image.clr)
        let t = try #require(md.genericParams(of: 0x0200_0004).first)
        #expect(t.name == "T" && t.number == 0 && t.variance == nil)
        #expect(t.constraints == ["System.IDisposable"] && t.allConstraints == ["class", "System.IDisposable", "new()"])
        #expect(md.manifestResources.map(\.name) == ["Sample.Data.txt", "Other.resources"])
        let embedded = md.manifestResources[0], linked = md.manifestResources[1]
        #expect(embedded.isEmbedded && embedded.isPublic && !linked.isEmbedded && !linked.isPublic)
        #expect(linked.implementation == "assembly System.Runtime")
        let data = try #require(image.manifestResourceData(embedded))
        #expect(data.size == 14)
        #expect(image.bytes(at: data.address, count: data.size).map { String(decoding: $0, as: UTF8.self) } == "hello resource")
        #expect(image.manifestResourceData(linked) == nil)
    }

    // MARK: Decompiler

    @Test func expressionsCallsAndTryCatch() throws {
        let greet = try Self.decompile("Sample.Greeter::Greet(string)")
        #expect(greet.backend == "cil" && greet.name == "Sample.Greeter::Greet(string)" && greet.warnings.isEmpty)
        #expect(Self.body(greet) == """
            public string Greet(string name) {
                string V_0;
                this.count = this.count + 1;
                V_0 = "Hello, " + name;
                try {
                    new List<int>().Add(42);
                } catch (Exception V_1) {
                    V_0 = V_1.Message;
                }
                return V_0;
            }
            """)
        let main = try Self.decompile("Sample.Greeter::Main()")
        #expect(Self.body(main).contains("Console.WriteLine(new Greeter().Greet(\"World\"));"))
        // Calls and strings are clickable: method tokens target the IL body, strings the #US entry.
        let image = try Self.image()
        let tokens = main.lines.flatMap(\.tokens)
        let greetCall = try #require(tokens.first { $0.text == "Greet" && $0.kind == .function })
        #expect(greetCall.target == image.managedAddress(image.clr!.methods[1]))
        let world = try #require(tokens.first { $0.text == "\"World\"" })
        #expect(world.target == image.userStringAddress(0x7000_0011) && world.target != nil)
        #expect(tokens.filter { $0.kind == .function && $0.text == "WriteLine" }.allSatisfy { $0.address != nil })
        #expect(main.dependencies.contains(image.managedAddress(image.clr!.methods[1])!))
        let ctor = try Self.decompile("Sample.Greeter::.ctor()")
        #expect(Self.body(ctor) == "public Greeter() {\n    base();\n}")
    }

    @Test func switchStatement() throws {
        #expect(Self.body(try Self.decompile("Sample.Greeter/Inner::Twice(int)")) == """
            public static int Twice(int x) {
                switch (x) {
                    case 0:
                        return 0;
                    case 1:
                        return 2;
                    default:
                        return x * 2;
                }
            }
            """)
    }

    @Test func loopsAndIfElse() throws {
        let sum = try Self.decompile("Sample.Counter`1::Sum(int)")
        #expect(sum.lines.contains { $0.text == "[Obsolete(\"use Sum2\", true, DiagnosticId = \"SEE001\")]" })
        #expect(Self.body(sum) == """
            public static int Sum(int n) {
                int V_0;
                int V_1;
                V_0 = 0;
                V_1 = 0;
                while (V_1 < n) {
                    if (V_1 % 2 == 0) {
                        V_0 = V_0 + V_1;
                    } else {
                        V_0 = V_0 - 1;
                    }
                    V_1 = V_1 + 1;
                }
                return V_0;
            }
            """.replacingOccurrences(of: "public static int Sum", with: "[Obsolete(\"use Sum2\", true, DiagnosticId = \"SEE001\")]\npublic static int Sum"))
        #expect(Self.body(try Self.decompile("Sample.Counter`1::Digits(int)")) == """
            public static int Digits(int n) {
                int V_0;
                V_0 = 0;
                do {
                    V_0 = V_0 + 1;
                    n = n / 10;
                } while (n != 0);
                return V_0;
            }
            """)
    }

    @Test func tryFinallyBreakAndProperties() throws {
        #expect(Self.body(try Self.decompile("Sample.Counter`1::Run()")) == """
            public void Run() {
                try {
                    while (this.Total < 10) {
                        this.Total = this.Total + 1;
                        if (this.Total == 5) {
                            break;
                        }
                    }
                } finally {
                    Console.WriteLine("done");
                }
            }
            """)
        #expect(Self.body(try Self.decompile("Sample.Counter`1::set_Total(int)")) == "public void set_Total(int value) {\n    this.total = value;\n}")
    }

    @Test func nonMethodAddressesAreNotRouted() throws {
        let image = try Self.image()
        let program = Program(id: "cil", image: image, url: DotNetTests.fixture)
        let greet = try #require(image.managedAddress(image.clr!.methods[1]))
        #expect(CILBackend.methodStart(image, containing: greet + 5) == greet)
        #expect(throws: SeeError.self) { _ = try Decompiler(program: program).decompile(greet + 5) }
        #expect(throws: SeeError.self) { _ = try CILBackend(program: program).decompile(function: greet + 5, options: .init()) }
        #expect(Decompiler(program: program).availableBackends.contains("cil"))
    }

    // MARK: Structuring helpers

    @Test func dominatorsAndElseIfCollapse() {
        // 0 -> 1, 2; 1 -> 3; 2 -> 3
        let idom = CILStructurer.dominators(count: 4, root: 0, succ: [[1, 2], [3], [3], []])
        #expect(idom == [0, 0, 0, 0])
        let unreachable = CILStructurer.dominators(count: 3, root: 0, succ: [[1], [], [1]])
        #expect(unreachable[2] == nil)
        func l(_ i: Int, _ t: String) -> CodeLine { CodeLine(indent: i * 4, tokens: [CodeToken(kind: .text, text: t)]) }
        let lines = [l(1, "if (a) {"), l(2, "x();"), l(1, "} else {"), l(2, "if (b) {"), l(3, "y();"), l(2, "}"), l(1, "}")]
        #expect(CILStructurer.collapseElseIf(lines).map(\.text) == ["    if (a) {", "        x();", "    } else if (b) {", "        y();", "    }"])
        let keep = [l(1, "if (a) {"), l(1, "} else {"), l(2, "if (b) {"), l(2, "}"), l(2, "z();"), l(1, "}")]
        #expect(CILStructurer.collapseElseIf(keep).count == keep.count)
    }

    @Test func csharpNames() {
        var n = CSharpNames()
        n.typeParams = ["T"]
        #expect(n.type("System.Collections.Generic.Dictionary<string, !0>") == "Dictionary<string, T>")
        #expect(n.type("Sample.Outer/Inner[]") == "Outer.Inner[]")
        #expect(n.type("System.Int32") == "int" && n.type("!!1") == "TM1" && n.type("Sample.List`1") == "List")
        #expect(CSharpNames.isReference("string") && !CSharpNames.isReference("int") && CSharpNames.isReference("System.Exception"))
    }
}
