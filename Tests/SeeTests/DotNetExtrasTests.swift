import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders

/// Constant, FieldMarshal, DeclSecurity, File and ExportedType rows, and custom attribute enums
/// resolved from another assembly. Fixtures: SeeSampleExtras.dll (`make_sample.py --extras`)
/// referencing SeeSampleLib.dll (`--lib`), whose `Lib.Mode` enum is `short`-backed.
@Suite struct DotNetExtrasTests {
    static let extras = ManagedDebugInfoTests.fixture("SeeSampleExtras.dll")

    @Test func constantsMarshalSecurityFilesAndExportedTypes() throws {
        let md = try #require(try Loader.load(url: Self.extras).clr)
        #expect(md.constant(of: 0x0400_0001).map { [$0.type, $0.value] } == ["int", "-1"])
        let twice = try #require(md.method(5))
        let x = try #require(md.paramToken(method: twice, sequence: 1))
        #expect(x == 0x0800_0002 && md.constant(of: x)?.value == "\"hi\"")
        #expect(md.marshal(of: 0x0400_0001)?.text == "MarshalAs(UnmanagedType.ByValArray, SizeConst = 16, ArraySubType = UnmanagedType.I4)")
        #expect(md.marshal(of: x)?.text == "MarshalAs(UnmanagedType.LPWStr)")
        let sec = try #require(md.securityDeclarations(of: 0x0600_000C).first)
        #expect(sec.action == "Demand" && sec.permissions == ["[System.Security.Permissions.SecurityPermission(Flags = 2)]"])
        #expect(md.files == [.init(name: "data.bin", containsMetadata: false, hash: "deadbeef")])
        let et = try #require(md.exportedTypes.first)
        #expect(et.fullName == "Lib.Mode" && et.isForwarder && et.forwardedTo == "SeeSampleLib" && et.implementation == "assembly SeeSampleLib")
        // XML permission sets (pre-2.0) and other constant kinds.
        #expect(ExtraTables.permissionSet(Array("<P/>".utf16.flatMap { [UInt8($0 & 0xff), UInt8($0 >> 8)] })[...]) == ["<P/>"])
        #expect(ExtraTables.constantValue(0x12, [0, 0, 0, 0]).1 == "null" && ExtraTables.constantValue(0x0A, [1, 0, 0, 0, 0, 0, 0, 0]).1 == "1L")
        // The decompiler header shows parameter defaults, marshalling and security declarations.
        let twiceText = try ManagedDebugInfoTests.decompile("SeeSampleExtras.dll", "Sample.Greeter/Inner::Twice(int)")
        #expect(twiceText.hasPrefix("public static int Twice([MarshalAs(UnmanagedType.LPWStr)] int x = \"hi\") {"))
        let run = try ManagedDebugInfoTests.decompileLines("SeeSampleExtras.dll", "Sample.Counter`1::Run()")
        #expect(run.contains("// security Demand: [System.Security.Permissions.SecurityPermission(Flags = 2)]"))
        #expect(ExtraTables.marshalText([0x2A, 0x07, 0x02, 0x00][...]) == "MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.I4, SizeParamIndex = 2)")
    }

    @Test func attributeEnumsFromAnotherAssembly() throws {
        let image = try Loader.load(url: Self.extras)
        let md = try #require(image.clr)
        let attr = try #require(md.customAttributes(of: 0x0200_0002).first { $0.type == "Lib.ModeAttribute" })
        #expect(attr.arguments == ["(Lib.Mode)3", "7"] && attr.error == nil)
        // Without a resolver the short-backed enum is read as int and the blob misdecodes.
        let bytes = try #require(image.bytes(at: image.imageBase + UInt64(md.header.metadataRVA), count: Int(md.header.metadataSize)))
        let bare = try CLIMetadata(header: md.header, metadata: Array(bytes))
        #expect(bare.customAttributes(of: 0x0200_0002).first { $0.type == "Lib.ModeAttribute" }?.arguments != ["(Lib.Mode)3", "7"])
        // Type forwarders are followed: SeeSampleExtras forwards Lib.Mode to SeeSampleLib.
        let resolver = CLIAssemblyResolver(nextTo: Self.extras, extraDirectories: [])
        #expect(resolver.underlyingType("Lib.Mode", candidates: ["SeeSampleExtras"]) == "short")
        #expect(resolver.underlyingType("Lib.Missing", candidates: ["SeeSampleLib", "NotThere"]) == nil)
        #expect(CLIMetadata.load(assemblyAt: ManagedDebugInfoTests.fixture("SeeSampleLib.dll"))?.assembly?.name == "SeeSampleLib")
    }
}
