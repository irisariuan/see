import Foundation
import Testing
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTools
@testable import SeeUI

/// View-model level checks for the M6 integration: the Swift navigator tree, readable names for
/// Swift classes in ObjC method names, inspector facts, debug info lookups and the shared
/// listing/hex selection.
@MainActor
@Suite(.serialized) struct M6IntegrationTests {
    static let calculator = "/System/Applications/Calculator.app/Contents/MacOS/Calculator"
    static let textEdit = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"

    static func session(_ path: String, analyze: Bool) async throws -> Session {
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: path, analyze: analyze)
        if analyze { _ = await ws.waitForAnalysis(s, timeout: 300) }
        return s
    }

    @Test func swiftNavigatorGroupsByModuleAndKind() async throws {
        let s = try await Self.session(Self.calculator, analyze: false)
        let meta = s.image.swift
        try #require(!meta.types.isEmpty, "Calculator has Swift metadata")
        let tree = SwiftNavigator.build(meta)
        #expect(!tree.isEmpty)
        // Modules are sorted and every group is one of the four kinds, in a fixed order.
        #expect(tree.map(\.title) == tree.map(\.title).sorted())
        let order = ["Classes", "Structures", "Enumerations", "Protocols"]
        for module in tree {
            let groups = try #require(module.children)
            let titles = groups.map(\.title)
            #expect(titles.allSatisfy(order.contains))
            #expect(titles == order.filter(titles.contains))
            for g in groups { #expect(g.detail == "\(g.children?.count ?? 0)") }
        }
        let calc = try #require(tree.first { $0.title == "Calculator" }, "modules: \(tree.map(\.title))")
        let types = (calc.children ?? []).flatMap { $0.children ?? [] }
        #expect(types.allSatisfy { $0.address != nil })
        // Some type exposes members (fields, vtable methods or conformances) as children.
        let members = types.flatMap { $0.children ?? [] }
        #expect(!members.isEmpty)
        #expect(members.contains { $0.symbol == "link" || $0.symbol == "function" || $0.symbol == "square.stack" })

        // Filtering keeps only matching types and drops empty modules.
        let some = try #require(types.first)
        let filtered = SwiftNavigator.build(meta, filter: some.title)
        let filteredTypes = filtered.flatMap { ($0.children ?? []).flatMap { $0.children ?? [] } }
        #expect(filteredTypes.contains { $0.id == some.id })
        #expect(filteredTypes.count <= types.count)
        #expect(SwiftNavigator.build(meta, filter: "zzz-no-such-type-zzz").isEmpty)
    }

    @Test func swiftClassNamesAreDemangledInObjCMethodNames() async throws {
        let s = try await Self.session(Self.calculator, analyze: true)
        let names = DisplayNames(objc: s.image.objc)
        let swiftClass = try #require(s.image.objc.classes.first { $0.swiftName != nil && $0.name.hasPrefix("_Tt") && !$0.methods.isEmpty })
        let readable = try #require(swiftClass.swiftName)
        let method = swiftClass.methods[0]
        #expect(names.pretty(swiftClass.displayName(method)) == "\(method.isClassMethod ? "+" : "-")[\(readable) \(method.selector)]")
        #expect(names.pretty("classRef_" + swiftClass.name) == "classRef_" + readable)
        #expect(names.pretty("_objc_msgSend") == "_objc_msgSend")
        // The program names the implementation with the raw runtime name; display rewrites it.
        let raw = try #require(s.program.name(at: method.implementation))
        #expect(raw.contains("_Tt"))
        #expect(!names.pretty(raw).contains("_Tt"))
        // No function list entry keeps a mangled Swift class name once rewritten.
        let shown = s.program.functions().compactMap { s.program.name(at: $0.address) }.map(names.pretty)
        #expect(!shown.contains { $0.hasPrefix("-[_Tt") || $0.hasPrefix("+[_Tt") })
    }

    @Test func inspectorFactsForAnObjCMethod() async throws {
        let s = try await Self.session(Self.textEdit, analyze: true)
        let image = s.image
        let index = M6Index(image: image, swift: image.swift)
        let cls = try #require(image.objc.classes.first { !$0.isCategory && $0.methods.contains { image.isExecutable($0.implementation) } })
        let method = try #require(cls.methods.first { image.isExecutable($0.implementation) })
        // An address inside the method resolves to the method that owns it.
        let fn = try #require(s.program.function(at: method.implementation))
        let inside = fn.blocks.first.map { $0.start + UInt64($0.lengths.first ?? 0) } ?? method.implementation
        let facts = AddressFacts.compute(program: s.program, index: index, address: inside)
        let owner = try #require(facts.objc)
        #expect(owner.selector == method.selector)
        #expect(owner.readableName == cls.readableName)
        #expect(owner.isClassMethod == method.isClassMethod)
        #expect(facts.binary.contains { $0.label == "Format" && $0.value.hasPrefix("Mach-O") })
        #expect(facts.binary.contains { $0.label == "Section" && $0.value.hasPrefix("__TEXT,__text") })
        #expect(facts.binary.contains { $0.label == "Segment" && $0.value.hasPrefix("__TEXT") })
        #expect(facts.dataType == nil)

        // An import stub reports the import it jumps to.
        if let stub = image.imports.first(where: { $0.site == .stub }) {
            let f = AddressFacts.compute(program: s.program, index: index, address: stub.address)
            #expect(f.binary.contains { $0.label == "Import Thunk" })
        }
        // No debug info ships with TextEdit.
        #expect(DebugInfoQueries.locate(s).isEmpty)
        #expect(DebugInfoQueries.summary(s) == nil)
    }

    @Test func swiftRolesForVTableImplementations() async throws {
        let s = try await Self.session(Self.calculator, analyze: false)
        let meta = s.image.swift
        let index = M6Index(image: s.image, swift: meta)
        let (type, method) = try #require(meta.types.lazy.compactMap { t in
            t.vtable.first { $0.implementation != nil }.map { (t, $0) }
        }.first)
        let roles = index.swiftByAddress[method.implementation!] ?? []
        #expect(roles.contains { $0.kind == .vtable && $0.owner == type.fullName && $0.detail.hasPrefix("vtable[\(method.index)]") })
        #expect(index.swiftByAddress[type.address]?.contains { $0.kind == .descriptor } == true)
    }

    @Test func debugInfoQueriesReadADSYM() async throws {
        let bin = try DWARFTests.program(name: "prog_m6")
        let s = try await Self.session(bin, analyze: true)
        let sources = DebugInfoQueries.locate(s)
        #expect(sources.contains { $0.kind == .dsym })
        let summary = try #require(DebugInfoQueries.summary(s))
        #expect(summary.source.kind == .dsym)
        #expect(summary.uuidMatch == true)
        #expect(summary.unitCount >= 3)
        let main = try #require(s.program.resolve("main"))
        let line = try #require(DebugInfoQueries.sourceLine(s, at: main))
        #expect(line.fileName == "main.c")
        let fn = try #require(DebugInfoQueries.function(s, containing: main))
        #expect(fn.name == "main")
        #expect(fn.declaration.contains("main("))
        let lines = DebugInfoQueries.sourceLines(s, at: [main, main + 4])
        #expect(lines[main]?.rowAddress == main)
    }

    @Test func variableDeclaredTypeComesFromThePseudocode() {
        let line = CodeLine(indent: 2, tokens: [CodeToken(kind: .type, text: "undefined8"), CodeToken(kind: .text, text: " "),
                                                CodeToken(kind: .variable, text: "uVar1"), CodeToken(kind: .text, text: ";")])
        let sig = CodeLine(indent: 0, tokens: [CodeToken(kind: .type, text: "int"), CodeToken(kind: .text, text: " "),
                                               CodeToken(kind: .function, text: "f"), CodeToken(kind: .text, text: "("),
                                               CodeToken(kind: .type, text: "char"), CodeToken(kind: .text, text: " "),
                                               CodeToken(kind: .text, text: "*"), CodeToken(kind: .parameter, text: "param_1"),
                                               CodeToken(kind: .text, text: ")")])
        let d = DecompiledFunction(address: 0x1000, name: "f", backend: "test", lines: [sig, line], ir: nil, warnings: [],
                                   dependencies: [], elapsed: 0)
        #expect(VariableSelection.declaredType(of: "uVar1", in: d) == "undefined8")
        #expect(VariableSelection.declaredType(of: "param_1", in: d) == "char *")
        #expect(VariableSelection.declaredType(of: "missing", in: d) == nil)
    }

    @Test func hexAndListingShareTheCursorAndSelection() async throws {
        UserDefaults.standard.set(false, forKey: "mcpAttachEnabled")
        let s = try await Self.session(Self.textEdit, analyze: true)
        let model = DocumentModel(session: s)
        #expect(model.formatBadge.hasPrefix("Mach-O · "))
        let fn = try #require(s.program.functions().first { $0.kind == .normal && $0.instructionCount > 4 })
        let start = fn.address

        // A listing row selects its bytes; the hex view picks up the whole range.
        model.selectBytes(start..<(start + 4))
        #expect(model.selection == start)
        let state = HexViewState()
        let hex = HexDocumentNSView(model: model, state: state)
        hex.sync()
        #expect(state.selection == start...(start + 3))

        // Selecting bytes in the hex view moves the shared cursor and range.
        let range = (start + 8)..<(start + 16)
        hex.select(range)
        #expect(model.m6.byteSelection == range)
        #expect(model.selection == range.lowerBound)

        // Moving the cursor elsewhere collapses the hex selection to that byte.
        let other = start + 32
        model.go(to: other)
        hex.sync()
        #expect(state.cursor == other)
        #expect(state.selection == other...other)

        // Show in Hex reuses or creates a hex pane and focuses it; Show in Disassembly goes back.
        model.revealInHex(start)
        #expect(model.activeLayout.focusedKind == .hex)
        #expect(model.selection == start)
        model.revealInListing(start + 4)
        #expect(model.activeLayout.focusedKind == .listing)
        #expect(model.selection == start + 4)

        // Every M6 action has a palette entry.
        let titles = Set(model.paletteCommands().map(\.title))
        for t in ["Show in Hex", "Show in Disassembly", "Show Swift Navigator", "Show Types Navigator", "Edit Type…",
                  "Retype Variable…", "Recover Structure", "Load Symbols…", "Apply Debug Info", "Import C Header…", "Type Editor"] {
            #expect(titles.contains(t), "missing palette command \(t)")
        }
    }
}
