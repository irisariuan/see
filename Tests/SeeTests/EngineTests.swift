import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools

/// End-to-end tests against binaries that ship with macOS (no fixtures to maintain).
@Suite(.serialized) struct EngineTests {
    static let ls = "/bin/ls"

    static func analysed(_ path: String = ls, arch: CPUArchitecture? = .arm64e) throws -> Program {
        let img = try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: arch))
        let p = Program(id: "t", image: img, url: URL(fileURLWithPath: path))
        Analyzer(program: p).run()
        return p
    }

    @Test func loadsUniversalMachO() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: Self.ls))
        #expect(img.format == .machO)
        #expect(img.architecture == .arm64e)
        #expect(img.entryPoints.first?.name == "main")
        #expect(img.imports.contains { $0.name == "_getenv" && $0.site == .stub })
        #expect(img.functionStarts.count > 20)
        #expect(img.uuid != nil)
    }

    @Test func selectsX86Slice() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: Self.ls), options: .init(architecture: .x86_64))
        #expect(img.architecture == .x86_64)
        let e = try SleighEngine(languageID: img.architecture.languageID, regions: img.regions.map {
            MemoryRegion(vmaddr: $0.vmaddr, vmsize: $0.vmsize, data: $0.data, dataSize: $0.dataSize, writable: $0.writable)
        }, owner: img)
        let entry = try #require(img.entryPoints.first?.address)
        let insn = try #require(e.decode(at: entry))
        #expect(insn.mnemonic.uppercased() == "PUSH")
    }

    @Test func rejectsUnknownFormatsWithFacts() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("see-junk-\(UUID()).bin")
        try Data([0x01, 0x02, 0x03, 0x04, 0x05]).write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }
        #expect(throws: SeeError.self) { try Loader.load(url: tmp) }
    }

    @Test func analysisFindsFunctionsReferencesAndStrings() throws {
        let p = try Self.analysed()
        #expect(p.status.phase == .complete)
        #expect(p.functionCount > 100)
        let main = try #require(p.resolve("main"))
        #expect(p.function(at: main) != nil)
        let columns = try #require(p.strings().first { $0.value == "COLUMNS" })
        #expect(p.xrefs(to: columns.address).count >= 1, "ADRP+ADD string reference")
        let getenv = try #require(p.resolve("getenv"))
        #expect(p.callers(of: getenv).contains(main))
        #expect(p.functions().contains { $0.isNoReturn && $0.kind == .importStub })
    }

    @Test func editsAreUndoable() throws {
        let p = try Self.analysed()
        let main = try #require(p.resolve("main"))
        p.apply(.rename(main, "entry_main"))
        #expect(p.name(at: main) == "entry_main")
        #expect(p.resolve("entry_main") == main)
        p.undo()
        #expect(p.name(at: main) == "main")
        p.redo()
        #expect(p.name(at: main) == "entry_main")
    }

    @Test func decompilesAndTracksRenames() throws {
        let p = try Self.analysed()
        let d = Decompiler(program: p)
        let main = try #require(p.resolve("main"))
        let first = try d.decompile(main)
        #expect(first.text.contains("getenv(\"COLUMNS\")"))
        #expect(first.lines.contains { $0.tokens.contains { $0.address != nil } }, "tokens link back to instructions")
        let usage = try #require(p.functions().first { f in f.isNoReturn && f.kind == .normal && p.callers(of: f.address).contains(main) })
        p.apply(.rename(usage.address, "usage"))
        let second = try d.decompile(main)
        #expect(second.text.contains("usage();"))
    }

    @Test func decompilesInParallel() throws {
        let p = try Self.analysed()
        let d = Decompiler(program: p)
        let fns = p.functions().filter { $0.kind == .normal }.map(\.address)
        let results = d.decompileMany(fns)
        let ok = results.filter { if case .success = $0.1 { true } else { false } }.count
        #expect(ok == fns.count)
    }

    @Test func pluggableBackend() throws {
        struct Stub: DecompilerBackend {
            let identifier = "stub"
            let displayName = "Stub"
            func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
                DecompiledFunction(address: address, name: "f", backend: identifier,
                                   lines: [CodeLine(indent: 0, tokens: [CodeToken(kind: .comment, text: "// custom")])],
                                   ir: nil, warnings: [], dependencies: [address], elapsed: 0)
            }
        }
        let p = try Self.analysed()
        let d = Decompiler(program: p)
        d.register(Stub())
        let main = try #require(p.resolve("main"))
        let r = try d.decompile(main, backend: "stub")
        #expect(r.text == "// custom")
    }
}

@Suite struct ToolTests {
    func registry() -> ToolRegistry { ToolRegistry(workspace: Workspace(projectsDirectory: nil)) }

    @Test func catalogueIsConsistent() {
        let r = registry()
        #expect(r.tools.count >= 40)
        for t in r.tools {
            #expect(t.inputSchema["type"] == "object", "\(t.name) schema")
            #expect(!t.description.isEmpty)
            if t.annotations.destructive { #expect(!t.annotations.readOnly) }
        }
    }

    @Test func endToEndThroughRegistry() async throws {
        let r = registry()
        let open = try await r.call("open_binary", arguments: ["path": "/bin/ls", "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let fns = try await r.call("list_functions", arguments: ["binary_id": .string(id), "limit": 5])
        #expect(fns.structured["returned"] == 5)
        #expect(fns.nextCursor != nil)
        let dec = try await r.call("decompile", arguments: ["binary_id": .string(id), "address": "main"])
        #expect(dec.untrustedContent, "decompiler output is marked as target content")
        let conv = try await r.call("int_convert", arguments: ["value": "0xffffffff", "size": 4])
        #expect(conv.structured["signed"] == "-1")
    }

    @Test func errorsAreTypedAndActionable() async {
        let r = registry()
        do {
            _ = try await r.call("decompile", arguments: ["binary_id": "nope", "address": "main"])
            Issue.record("expected an error")
        } catch {
            #expect(error.code == "invalid_argument")
            if case .invalidArgument(let field, _) = error { #expect(field == "binary_id") }
        }
        do {
            _ = try await r.call("list_functions", arguments: ["bogus": 1])
            Issue.record("expected an error")
        } catch {
            #expect(error.code == "invalid_argument")
        }
    }
}
