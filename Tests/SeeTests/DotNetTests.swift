import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools
@testable import SeeUI

/// .NET assemblies: CLI header, metadata tables, signatures, CIL bodies and the tools.
/// Fixture: Fixtures/DotNet/SeeSample.dll, built by make_sample.py in the same folder (the C#
/// it corresponds to is in the script's docstring).
@Suite(.serialized) struct DotNetTests {
    static let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("Fixtures/DotNet/SeeSample.dll")

    static func image() throws -> LoadedImage { try Loader.load(url: fixture) }

    // MARK: Metadata

    @Test func cliHeaderAndAssemblyIdentity() throws {
        let image = try Self.image()
        #expect(image.format == .pe)
        #expect(image.fileType.contains(".NET"))
        #expect(image.isManaged)
        let md = try #require(image.clr)
        #expect(md.header.ilOnly)
        #expect(md.header.flagNames == ["ILONLY"])
        #expect(md.header.runtimeVersion == "2.5")
        #expect(md.header.entryPointToken == 0x0600_0003)
        #expect(md.versionString == "v4.0.30319")
        #expect(md.streams.map(\.name) == ["#~", "#Strings", "#US", "#GUID", "#Blob"])
        #expect(md.moduleName == "SeeSample.dll")
        #expect(md.mvid == "13121110-1514-1716-1819-1a1b1c1d1e1f")
        #expect(md.assembly?.displayName == "SeeSample, Version=1.2.3.4, Culture=neutral, PublicKeyToken=null")
        #expect(md.assemblyRefs.map(\.displayName) == ["System.Runtime, Version=8.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a"])
        #expect(md.moduleRefs == ["user32.dll"])
        #expect(md.rowCounts[0x06] == 12 && md.rowCounts[0x0A] == 9 && md.rowCounts[0x02] == 4)
    }

    @Test func typesMethodsFieldsAndSignatures() throws {
        let md = try #require(try Self.image().clr)
        #expect(md.typeDefs.map(\.fullName) == ["<Module>", "Sample.Greeter", "Sample.Greeter/Inner", "Sample.Counter`1"])
        let greeter = md.typeDefs[1], inner = md.typeDefs[2]
        #expect(greeter.extends == "System.Object" && greeter.kind == "class" && greeter.visibility == "public")
        #expect(inner.enclosing == 2 && inner.visibility == "nested public")
        #expect(greeter.methods == [1, 2, 3, 4] && inner.methods == [5])
        #expect(md.methods.map(md.methodName) == [
            "Sample.Greeter::.ctor()", "Sample.Greeter::Greet(string)", "Sample.Greeter::Main()",
            "Sample.Greeter::MessageBoxW(nint, string, string, uint)", "Sample.Greeter/Inner::Twice(int)",
            "Sample.Counter`1::get_Total()", "Sample.Counter`1::set_Total(int)", "Sample.Counter`1::add_Changed(System.EventHandler)",
            "Sample.Counter`1::remove_Changed(System.EventHandler)", "Sample.Counter`1::Sum(int)", "Sample.Counter`1::Digits(int)",
            "Sample.Counter`1::Run()",
        ])
        #expect(md.methods[1].signature.hasThis && md.methods[1].signature.returnType == "string")
        #expect(md.methods[1].params.map(\.name) == ["name"])
        #expect(md.methods[4].params.map(\.name) == ["x"])
        let pinvoke = md.methods[3]
        #expect(pinvoke.isPInvoke && pinvoke.rva == 0 && pinvoke.pinvoke == "user32.dll!MessageBoxW")
        #expect(md.fields.map { "\($0.type) \(md.fieldName($0))" } == ["int Sample.Greeter::count", "int Sample.Counter`1::total"])
        #expect(md.typeRefs.map(\.fullName) == ["System.Object", "System.Console", "System.String", "System.Exception",
                                                "System.Collections.Generic.List`1", "System.EventHandler", "System.IDisposable",
                                                "System.ObsoleteAttribute", "System.SerializableAttribute", "System.Reflection.AssemblyTitleAttribute"])
        #expect(md.typeRefs[0].scope == "System.Runtime")
        #expect(md.typeSpecs == ["System.Collections.Generic.List<int>"])
        #expect(md.tokenName(0x0A00_0005) == "void System.Collections.Generic.List<int>::Add(!0)")
        #expect(md.tokenName(0x0A00_0003) == "string System.String::Concat(string, string)")
        #expect(md.tokenName(0x0400_0001) == "int Sample.Greeter::count")
        #expect(md.memberName(0x0600_0002) == "Sample.Greeter::Greet(string)")
        #expect(md.standAloneSigs == ["locals(string, System.Exception)", "locals(int, int)", "locals(int)"])
        #expect(md.standAloneLocals[1] == ["int", "int"])
        #expect(md.tokenName(0x0900_0001).hasPrefix("<token"))
    }

    @Test func userStrings() throws {
        let md = try #require(try Self.image().clr)
        #expect(md.userStrings().map(\.value) == ["Hello, ", "World", "café ✓", "done"])
        #expect(md.tokenName(0x7000_0001) == "\"Hello, \"")
        #expect(CLIMetadata.quote("a\"b\n") == "\"a\\\"b\\n\"")
    }

    // MARK: Bodies and instructions

    @Test func tinyAndFatBodiesWithExceptionClauses() throws {
        let image = try Self.image()
        let md = try #require(image.clr)
        let ctor = try #require(image.cilBody(md.methods[0]))
        #expect(ctor.isTiny && ctor.maxStack == 8 && ctor.code.count == 7 && ctor.clauses.isEmpty)
        let greet = try #require(image.cilBody(md.methods[1]))
        #expect(!greet.isTiny && greet.maxStack == 3 && greet.initLocals && greet.localsToken == 0x1100_0001)
        #expect(greet.code.count == 0x34)
        #expect(greet.clauses == [.init(kind: "catch", tryStart: 0x1A, tryEnd: 0x28, handlerStart: 0x28, handlerEnd: 0x32,
                                        catchToken: 0x0100_0004, filterStart: nil)])
        #expect(image.cilBody(md.methods[3]) == nil) // P/Invoke: no body
        #expect(greet.endAddress == greet.headerAddress + 64 + 16)
    }

    @Test func disassemblesWithResolvedTokens() throws {
        let image = try Self.image()
        let md = try #require(image.clr)
        let greet = md.methods[1]
        let insns = CILDisassembler.decode(try #require(image.cilBody(greet)))
        #expect(insns.map(\.mnemonic) == ["ldarg.0", "ldarg.0", "ldfld", "ldc.i4.1", "add", "stfld", "ldstr", "ldarg.1", "call", "stloc.0",
                                          "newobj", "ldc.i4.s", "callvirt", "leave.s", "stloc.1", "ldloc.1", "callvirt", "stloc.0",
                                          "leave.s", "ldloc.0", "ret"])
        let text = insns.map { CILDisassembler.operandText($0, metadata: md, method: greet) }
        #expect(text[2] == "int Sample.Greeter::count")
        #expect(text[6] == "\"Hello, \"")
        #expect(text[7] == "") // ldarg.1 has no operand
        #expect(text[8] == "string System.String::Concat(string, string)")
        #expect(text[11] == "42")
        #expect(text[13] == "IL_0032")
        #expect(insns[13].branchTargets == [0x32])

        let twice = CILDisassembler.decode(try #require(image.cilBody(md.methods[4])))
        #expect(twice[1].mnemonic == "switch" && twice[1].branchTargets == [0x12, 0x14])
        #expect(CILDisassembler.operandText(twice[0], metadata: md, method: md.methods[4]) == "")

        let listing = CILDisassembler.listing(method: greet, metadata: md, body: image.cilBody(greet))
        #expect(listing.contains(".locals init (string, System.Exception)"))
        #expect(listing.contains(".try IL_001a to IL_0028 catch System.Exception handler IL_0028 to IL_0032"))
        #expect(listing.contains("IL_0021: callvirt void System.Collections.Generic.List<int>::Add(!0)"))
        #expect(CILDisassembler.listing(method: md.methods[3], metadata: md, body: nil).contains("P/Invoke user32.dll!MessageBoxW"))
    }

    @Test func decoderOperandKindsAndTruncation() {
        // ceq; ldftn 0x06000001; ldc.i8; ldc.r4 1.5; ldarg 0x0102; unknown 0xFE 0xFF; ldc.i4 (truncated)
        let code: [UInt8] = [0xFE, 0x01, 0xFE, 0x06, 1, 0, 0, 6, 0x21, 1, 0, 0, 0, 0, 0, 0, 0x80, 0x22, 0, 0, 0xC0, 0x3F,
                             0xFE, 0x09, 0x02, 0x01, 0xFE, 0xFF, 0x20, 0x01]
        let insns = CILDisassembler.decode(code: code, base: 0x1000)
        #expect(insns.map(\.mnemonic) == ["ceq", "ldftn", "ldc.i8", "ldc.r4", "ldarg", ".unknown 0xfeff", "ldc.i4 <truncated>"])
        #expect(insns[1].token == 0x0600_0001)
        #expect(insns[2].operand == .int(Int64(bitPattern: 0x8000_0000_0000_0001)))
        #expect(insns[3].operand == .float(1.5))
        #expect(insns[4].operand == .variable(0x0102))
        #expect(insns.map(\.address) == [0x1000, 0x1002, 0x1008, 0x1011, 0x1016, 0x101a, 0x101c])
        // Every one-byte opcode with an operand has a defined width (no table holes for 0x00…0xE0
        // other than the reserved ones).
        let reserved: Set<UInt8> = [0x24, 0x77, 0x78, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2,
                                    0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1, 0xC4, 0xC5, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD,
                                    0xCE, 0xCF]
        for op in UInt8(0)...0xE0 where !reserved.contains(op) { #expect(CILDisassembler.oneByte[op] != nil, "opcode \(op)") }
    }

    @Test func compressedIntegers() {
        func dec(_ b: [UInt8]) -> Int? { var o = 0; return CLIMetadata.compressed(b, &o) }
        #expect(dec([0x03]) == 3)
        #expect(dec([0x80, 0x80]) == 0x80)
        #expect(dec([0xBF, 0xFF]) == 0x3FFF)
        #expect(dec([0xC0, 0x00, 0x40, 0x00]) == 0x4000)
        #expect(dec([0xDF, 0xFF, 0xFF, 0xFF]) == 0x1FFF_FFFF)
        #expect(dec([0xC0]) == nil)
    }

    @Test func managedIndexAndProgramXRefs() throws {
        let image = try Self.image()
        let md = try #require(image.clr)
        let idx = try #require(image.managedIndex)
        #expect(idx.references(to: 0x0400_0001).map(\.mnemonic) == ["ldfld", "stfld"])
        #expect(idx.references(to: 0x0600_0002).map { md.methodName(md.method($0.fromMethod)!) } == ["Sample.Greeter::Main()"])
        #expect(idx.references(from: 3).map(\.kind) == [.call, .string, .call, .call])
        let greetAddr = try #require(image.managedAddress(md.methods[1]))
        #expect(idx.method(containing: greetAddr + 20) == 2)
        #expect(idx.method(containing: image.imageBase) == nil)
        #expect(image.managedMethod("Sample.Greeter::Greet")?.row == 2)
        #expect(image.managedMethod("Sample.Greeter::Greet(string)")?.row == 2)
        #expect(image.managedMethod("0x06000005")?.row == 5)
        #expect(image.managedMethod(String(format: "0x%llx", greetAddr + 4))?.row == 2)
        #expect(image.userStringAddress(0x7000_0001).flatMap { image.bytes(at: $0, count: 1)?.first } == 15)

        let program = Program(id: "dotnet", image: image, url: Self.fixture)
        Analyzer(program: program).run()
        #expect(program.name(at: greetAddr) == "Sample.Greeter::Greet(string)")
        #expect(program.function(at: greetAddr) == nil) // CIL is never decoded as native code
        let callers = program.xrefs(to: greetAddr)
        #expect(callers.count == 1 && callers.first?.kind == .call)
        #expect(program.xrefs(to: try #require(image.userStringAddress(0x7000_0011))).first?.kind == .read)
    }

    @Test func nativePEHasNoCLIHeader() throws {
        var bytes = [UInt8](try Data(contentsOf: Self.fixture))
        // Clear data directory 14 (PE32: optional header at 0x98, directories at +96).
        for i in 0..<8 { bytes[0x98 + 96 + 14 * 8 + i] = 0 }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-native-\(UUID().uuidString).dll")
        try Data(bytes).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let image = try Loader.load(url: url)
        #expect(!image.isManaged && image.clr == nil && image.clrError == nil)
    }

    @Test func corruptMetadataReportsAnError() throws {
        var bytes = [UInt8](try Data(contentsOf: Self.fixture))
        let image = try Self.image()
        let rva = try #require(image.clr?.header.metadataRVA)
        let off = try #require(image.fileOffset(of: image.imageBase + UInt64(rva)))
        bytes[off] = 0 // break the BSJB signature
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-badmd-\(UUID().uuidString).dll")
        try Data(bytes).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let bad = try Loader.load(url: url)
        #expect(bad.isManaged && bad.clr == nil)
        #expect(bad.clrError?.contains("BSJB") == true)
    }

    // MARK: Tools

    @Test func tools() async throws {
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let opened = try await reg.call("open_binary", arguments: ["path": .string(Self.fixture.path)])
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        func call(_ name: String, _ args: [String: JSONValue] = [:]) async throws -> JSONValue {
            var a = args
            a["binary_id"] = .string(id)
            return try await reg.call(name, arguments: a).structured
        }
        _ = try await call("wait_for_analysis")
        let image0 = try Self.image()

        let info = try await call("dotnet_info")
        #expect(info["assembly"]?.stringValue?.hasPrefix("SeeSample, Version=1.2.3.4") == true)
        #expect(info["entry_point"]?.stringValue == "Sample.Greeter::Main()")
        #expect(info["il_methods"]?.intValue == 11 && info["pinvoke_methods"]?.intValue == 1)
        #expect(info["mixed_mode"]?.boolValue == false)
        #expect(info["tables"]?["MethodDef"]?.intValue == 12)

        let types = try await call("dotnet_types", ["query": "inner"])
        #expect(types["types"]?.arrayValue?.map { $0["full_name"]?.stringValue } == ["Sample.Greeter/Inner"])

        let methods = try await call("dotnet_methods", ["type": "Sample.Greeter", "include_fields": true])
        #expect(methods["total"]?.intValue == 4)
        #expect(methods["fields"]?.arrayValue?.first?["type"]?.stringValue == "int")
        let rows = methods["methods"]?.arrayValue ?? []
        #expect(rows.map { $0["code_type"]?.stringValue } == ["il", "il", "il", "pinvoke"])
        #expect(rows[2]["references"]?.intValue == 4)

        let dis = try await call("dotnet_disassemble", ["method": "Sample.Greeter::Greet"])
        #expect(dis["header"]?.stringValue == "fat")
        #expect(dis["exception_clauses"]?.arrayValue?.first?["catch_type"]?.stringValue == "System.Exception")
        #expect(dis["instructions"]?.arrayValue?.count == 21)

        // The generic disassemble tool takes managed names and returns CIL.
        let generic = try await call("disassemble", ["address": "Sample.Greeter::Main()"])
        let insns = generic["instructions"]?.arrayValue ?? []
        #expect(generic["architecture"]?.stringValue == "cil")
        #expect(insns.map { $0["mnemonic"]?.stringValue } == ["newobj", "ldstr", "callvirt", "call", "ret"])
        #expect(insns[2]["target_name"]?.stringValue == "Sample.Greeter::Greet(string)")

        // decompile / decompile_many take managed methods and run the CIL backend.
        let dec = try await call("decompile", ["address": "Sample.Greeter::Main()"])
        #expect(dec["backend"]?.stringValue == "cil")
        #expect(dec["code"]?.stringValue?.contains("Console.WriteLine(new Greeter().Greet(\"World\"));") == true)
        let decTok = try await call("decompile", ["address": "0x06000003", "include_tokens": true])
        let tokens = (decTok["lines"]?.arrayValue ?? []).flatMap { $0["tokens"]?.arrayValue ?? [] }
        #expect(tokens.contains { $0["text"]?.stringValue == "Greet" && $0["target"]?.intValue.map { UInt64($0) } == image0.managedAddress(image0.clr!.methods[1]) })
        let many = try await call("decompile_many", ["addresses": ["Sample.Greeter::Main()", "Sample.Greeter/Inner::Twice", "Sample.Greeter::MessageBoxW"]])
        let results = many["results"]?.arrayValue ?? []
        #expect(results.filter { $0["status"]?.stringValue == "ok" }.count == 2)
        #expect(results.first { $0["status"]?.stringValue == "error" }?["error"]?.stringValue?.contains("no IL body") == true)
        let props = try await call("dotnet_methods", ["type": "Sample.Counter`1"])
        #expect(props["properties"]?.arrayValue?.first?["getter"]?.stringValue == "Sample.Counter`1::get_Total()")
        #expect(props["events"]?.arrayValue?.first?["add"]?.stringValue == "Sample.Counter`1::add_Changed(System.EventHandler)")
        #expect(props["methods"]?.arrayValue?.first { $0["name"]?.stringValue == "Sum" }?["attributes"]?.arrayValue?.first?.stringValue
                == "[System.Obsolete(\"use Sum2\", true, DiagnosticId = \"SEE001\")]")
        let counter = try await call("dotnet_types", ["query": "counter"])
        #expect(counter["types"]?.arrayValue?.first?["generic_parameters"]?.arrayValue?.first?["constraints"]?.arrayValue?.map(\.stringValue)
                == ["class", "System.IDisposable", "new()"])
        #expect(info["resources"]?.arrayValue?.first?["size"]?.intValue == 14)
        #expect(info["assembly_attributes"]?.arrayValue?.first?["text"]?.stringValue == "[System.Reflection.AssemblyTitle(\"See sample\")]")

        let toField = try await call("dotnet_xrefs", ["target": "Sample.Greeter::count"])
        #expect(toField["references"]?.arrayValue?.map { $0["instruction"]?.stringValue } == ["ldfld", "stfld"])
        let toString = try await call("dotnet_xrefs", ["target": "World"])
        #expect(toString["references"]?.arrayValue?.first?["from"]?.stringValue == "Sample.Greeter::Main()")
        let from = try await call("dotnet_xrefs", ["target": "Sample.Greeter::Main", "direction": "from"])
        #expect(from["references"]?.arrayValue?.map { $0["target"]?.stringValue } == [
            "Sample.Greeter::.ctor()", "\"World\"", "Sample.Greeter::Greet(string)", "System.Console::WriteLine(string)"])

        let strings = try await call("dotnet_strings", ["query": "hello"])
        #expect(strings["strings"]?.arrayValue?.first?["referenced_by"]?.arrayValue?.first?.stringValue == "Sample.Greeter::Greet(string)")

        let xr = try await call("xrefs_to", ["address": "Sample.Greeter::Greet(string)"])
        #expect(xr["xrefs"]?.arrayValue?.count == 1)
    }

    @Test func toolsRejectNativeImages() async throws {
        var bytes = [UInt8](try Data(contentsOf: Self.fixture))
        for i in 0..<8 { bytes[0x98 + 96 + 14 * 8 + i] = 0 }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("see-native-tool-\(UUID().uuidString).dll")
        try Data(bytes).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        let opened = try await reg.call("open_binary", arguments: ["path": .string(url.path)])
        let id = try #require(opened.structured["binary_id"]?.stringValue)
        await #expect(throws: SeeError.self) { _ = try await reg.call("dotnet_info", arguments: ["binary_id": .string(id)]) }
    }

    // MARK: UI

    @MainActor @Test func listingItemsAndNavigatorTree() throws {
        let image = try Self.image()
        let items = ManagedListing.items(image)
        #expect(items.count == 11)
        let greet = try #require(items.first { $0.lines.first?.value.hasPrefix("string") == true })
        #expect(greet.lines.first?.directive == ".method")
        #expect(greet.lines.dropFirst().first?.label == "IL_0000")
        #expect(greet.lines.contains { $0.directive == ".try" && $0.value.contains("catch System.Exception") })
        #expect(greet.lines.count == 1 + 21 + 1)
        // Ranges are sorted and disjoint so ListingIndex can lay them out.
        for (a, b) in zip(items, items.dropFirst()) { #expect(a.range.upperBound <= b.range.lowerBound) }
        let section = try #require(image.sections.first { $0.name == ".text" })
        let index = ListingIndex(sections: [section], functions: [], fixedWidth: false, items: items)
        let row = try #require(index.row(for: greet.lines[3].address))
        #expect(index[row].kind == .item && index[row].line?.directive == "ldfld")

        let tree = DotNetNavigator.tree(image, query: "")
        #expect(tree.roots.map(\.row.title) == ["(global)", "Sample"])
        let sample = tree.roots[1]
        #expect(sample.children.map(\.row.title) == ["Greeter", "Greeter/Inner", "Counter`1"])
        #expect(sample.children[0].children.first?.address == image.managedAddress(image.clr!.methods[0]))
        let filtered = DotNetNavigator.tree(image, query: "twice")
        #expect(filtered.roots.flatMap(\.children).flatMap(\.children).map(\.row.title) == ["Twice(int) : int"])
    }
}
