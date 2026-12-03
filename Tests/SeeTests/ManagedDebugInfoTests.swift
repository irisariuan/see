import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler

/// .NET metadata variants and debug info: `#-` streams with FieldPtr/MethodPtr, Portable PDBs
/// (standalone and embedded) giving local names and sequence points, and the CIL decompiler's
/// typed stack temporaries. Fixtures come from Fixtures/DotNet/make_sample.py (`--enc`,
/// `--pdb`, `--embed-pdb`).
@Suite(.serialized) struct ManagedDebugInfoTests {
    static func fixture(_ name: String) -> URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures/DotNet/\(name)")
    }

    static func decompile(_ file: String, _ method: String) throws -> String {
        try decompileLines(file, method).filter { !$0.hasPrefix("//") }.joined(separator: "\n")
    }

    static func decompileLines(_ file: String, _ method: String) throws -> [String] {
        let url = fixture(file)
        let image = try Loader.load(url: url)
        let program = Program(id: "cil", image: image, url: url)
        Analyzer(program: program).run()
        let m = try #require(image.managedMethod(method))
        let d = try Decompiler(program: program).decompile(try #require(image.managedAddress(m)), backend: "cil")
        return d.lines.map(\.text)
    }

    // MARK: Ptr tables

    @Test func pointerTablesGiveLogicalOrder() throws {
        let md = try #require(try Loader.load(url: Self.fixture("SeeSampleEnc.dll")).clr)
        #expect(md.streams.contains { $0.name == "#-" } && md.rowCounts[0x03] == 2 && md.rowCounts[0x05] == 12)
        // Physical MethodDef rows are reversed; the types still own their methods in source order.
        #expect(md.methods.first?.name == "Run" && md.methods.last?.name == ".ctor")
        let greeter = try #require(md.typeDefs.first { $0.name == "Greeter" })
        #expect(greeter.methods == [12, 11, 10, 9])
        #expect(greeter.methods.compactMap { md.method($0)?.name } == [".ctor", "Greet", "Main", "MessageBoxW"])
        #expect(greeter.fields.compactMap { md.field($0)?.name } == ["count"])
        #expect(md.method(11).map(md.methodName) == "Sample.Greeter::Greet(string)")
        #expect(md.method(11)?.params.map(\.name) == ["name"])
        #expect(md.method(10)?.owner == 2 && md.method(12)?.owner == 2)
        #expect(md.properties.first?.getter.flatMap { md.method($0)?.name } == "get_Total")
        #expect(md.customAttributes(of: 0x0600_0003).first?.type == "System.ObsoleteAttribute")
        #expect(md.method(9)?.pinvoke == "user32.dll!MessageBoxW")
        // The IL tokens name physical rows, so the decompiled code matches the plain fixture.
        #expect(try Self.decompile("SeeSampleEnc.dll", "Sample.Greeter::Main()").contains("Console.WriteLine(new Greeter().Greet(\"World\"));"))
        #expect(try Self.decompile("SeeSampleEnc.dll", "Sample.Greeter::Greet(string)").contains("this.count = this.count + 1;"))
    }

    // MARK: Portable PDB

    static let greetWithPDB = """
        public string Greet(string name) {
            string s;
            this.count = this.count + 1;
            s = "Hello, " + name;
            try {
                new List<int>().Add(42);
            } catch (Exception e) {
                s = e.Message;
            }
            return s;
        }
        """

    @Test func standalonePortablePDB() throws {
        let image = try Loader.load(url: Self.fixture("SeeSamplePdb.dll"))
        let info = try #require(image.managedDebugInfo)
        #expect(info.source.hasPrefix("Portable PDB ") && info.source.hasSuffix("SeeSamplePdb.pdb"))
        #expect(info.documents == ["/src/Sample.cs"])
        let greet = try #require(info.sequencePoints[2])
        #expect(greet.map(\.ilOffset) == [0, 0x0E, 0x1A, 0x32])
        #expect(greet[0].startLine == 9 && greet[0].startColumn == 13 && greet[0].endLine == 9 && greet[0].endColumn == 39)
        #expect(greet[1].startLine == 10 && greet[1].endColumn == 43 && greet[2].isHidden && greet[3].startLine == 14)
        #expect(info.sequencePoint(method: 2, ilOffset: 0x10)?.startLine == 10)
        #expect(info.sequencePoint(method: 2, ilOffset: 0x20) == nil) // hidden
        let sum = try #require(info.sequencePoints[10])
        #expect(sum.map { [$0.ilOffset, $0.startLine, $0.startColumn, $0.endLine, $0.endColumn] }
                == [[0, 25, 13, 25, 23], [4, 26, 14, 27, 6], [0x1D, 24, 9, 24, 18]])
        #expect(info.localName(method: 2, index: 0) == "s" && info.localName(method: 2, index: 1) == "e")
        #expect(info.locals[2]?.last.map { [$0.scopeStart, $0.scopeEnd] } == [0x28, 0x32])
        #expect(info.localName(method: 10, index: 1) == "i" && info.localName(method: 3, index: 0) == nil)

        #expect(try Self.decompile("SeeSamplePdb.dll", "Sample.Greeter::Greet(string)") == Self.greetWithPDB)
        #expect(try Self.decompileLines("SeeSamplePdb.dll", "Sample.Greeter::Greet(string)").contains("// /src/Sample.cs:9"))
        let sumText = try Self.decompile("SeeSamplePdb.dll", "Sample.Counter`1::Sum(int)")
        #expect(sumText.contains("int s;\n    int i;") && sumText.contains("while (i < n) {") && sumText.contains("s = s + i;"))
        // Without a PDB the slots keep their V_n names.
        #expect(try Loader.load(url: DotNetTests.fixture).managedDebugInfo == nil)
    }

    @Test func embeddedPortablePDB() throws {
        let image = try Loader.load(url: Self.fixture("SeeSampleEmbedded.dll"))
        #expect(image.peDebugDirectory().map(\.type) == [17])
        let info = try #require(image.managedDebugInfo)
        #expect(info.source == "embedded Portable PDB" && info.documents == ["/src/Sample.cs"])
        #expect(info.localName(method: 10, index: 0) == "s")
        #expect(try Self.decompile("SeeSampleEmbedded.dll", "Sample.Greeter::Greet(string)") == Self.greetWithPDB)
        // A user-chosen PDB replaces it; nil drops it.
        image.setManagedDebugInfo(nil)
        #expect(image.managedDebugInfo == nil)
        image.setManagedDebugInfo(try ManagedDebugInfo.load(pdb: Self.fixture("SeeSamplePdb.pdb"), for: image))
        #expect(image.managedDebugInfo?.source.hasSuffix("SeeSamplePdb.pdb") == true)
    }

    @Test func compressedSignedIntegers() {
        func dec(_ b: [UInt8]) -> Int? { var o = 0; return ManagedDebugInfo.signedCompressed(b[...], &o) }
        #expect(dec([0x06]) == 3 && dec([0x7B]) == -3 && dec([0x01]) == -64 && dec([0x7E]) == 63)
        #expect(dec([0x80, 0x80]) == 64 && dec([0xBF, 0xFF]) == -1 && dec([0x80, 0x01]) == -8192)
        #expect(dec([0xC0, 0x00, 0x40, 0x00]) == 8192 && dec([0xDF, 0xFF, 0xFF, 0xFE]) == 0x0FFF_FFFF)
        #expect(dec([0xC0, 0x00, 0x00, 0x01]) == -0x1000_0000)
    }

    @Test func localNamesAreUniqueIdentifiers() throws {
        let md = try #require(try Loader.load(url: DotNetTests.fixture).clr)
        let sum = try #require(md.method(10))
        let info = ManagedDebugInfo(source: "test", locals: [10: [
            .init(index: 0, name: "i", isHidden: false, scopeStart: 0, scopeEnd: 10),
            .init(index: 1, name: "i", isHidden: false, scopeStart: 10, scopeEnd: 20),
            .init(index: 2, name: "n", isHidden: false, scopeStart: 0, scopeEnd: 20),
            .init(index: 3, name: "<>s__1", isHidden: true, scopeStart: 0, scopeEnd: 20),
        ]])
        #expect(CILPseudocode.localNames(count: 5, method: sum, debug: info) == ["i", "i_1", "n_2", "V_3", "V_4"])
        #expect(info.localName(method: 10, index: 1, ilOffset: 12) == "i")
    }

    // MARK: Typed stack temporaries

    @Test func stackTemporariesAreDeclaredWithInferredTypes() throws {
        #expect(CILPseudocode.mergeTypes(nil, "int") == "int" && CILPseudocode.mergeTypes("bool", "int") == "int")
        #expect(CILPseudocode.mergeTypes("int", "long") == "long" && CILPseudocode.mergeTypes("string", "int") == "object")
        #expect(CILPseudocode.mergeTypes("float", "double") == "double" && CILPseudocode.mergeTypes("string", "string") == "string")
        // Sum's signature with the body `return n != 0 ? 1 : 2;` (a value carried across blocks).
        let image = try Loader.load(url: DotNetTests.fixture)
        let md = try #require(image.clr)
        let sum = try #require(md.method(10))
        let code: [UInt8] = [0x02, 0x2D, 0x03, 0x17, 0x2B, 0x01, 0x18, 0x2A]
        let body = CILMethodBody(headerAddress: 0x1000, codeAddress: 0x1001, isTiny: true, maxStack: 8, localsToken: 0,
                                 initLocals: false, code: code, clauses: [], endAddress: 0x1009)
        var w = CILPseudocode(image: image, metadata: md, method: sum, body: body, address: 0x1000)
        let text = w.run().lines.map(\.text).filter { !$0.hasPrefix("//") && !$0.hasPrefix("[") }.joined(separator: "\n")
        #expect(text.contains("    int s0;"))
        #expect(text.contains("s0 = 1;") && text.contains("s0 = 2;") && text.contains("return s0;"))
    }
}
