import SwiftUI
import AppKit
import Observation
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import SeeTelemetry
import SeeTools

// MARK: - Display names

/// Readable names for Swift classes registered with the Objective-C runtime. Their runtime
/// names are mangled (`_TtC10Calculator14CalculatorView`), so ObjC method names built from them
/// (`-[_TtC10Calculator14CalculatorView viewDidLoad]`) are rewritten for display. The raw name
/// stays available in the inspector.
nonisolated struct DisplayNames: Sendable, Equatable {
    var classNames: [String: String] = [:]

    static let empty = DisplayNames()

    init() {}

    init(objc: ObjCMetadata) {
        for c in objc.classes {
            if let s = c.swiftName, s != c.name { classNames[c.name] = s }
        }
    }

    /// `name` with every mangled Swift class name replaced by its readable form.
    func pretty(_ name: String) -> String {
        guard !classNames.isEmpty, name.contains("_Tt") else { return name }
        var out = ""
        var rest = Substring(name)
        while let r = rest.range(of: "_Tt") {
            out += rest[..<r.lowerBound]
            var end = r.upperBound
            while end < rest.endIndex, rest[end].isLetter || rest[end].isNumber || rest[end] == "_" { end = rest.index(after: end) }
            let token = String(rest[r.lowerBound..<end])
            out += classNames[token] ?? token
            rest = rest[end...]
        }
        return out + rest
    }
}

// MARK: - File format badge

nonisolated enum FormatBadge {
    static func formatName(_ f: BinaryFormat) -> String {
        switch f {
        case .machO: "Mach-O"
        case .elf: "ELF"
        case .pe: "PE"
        case .coff: "COFF"
        case .raw: "Raw"
        case .jvm: "JVM"
        case .dex: "DEX"
        case .mz: "MZ"
        case .ne: "NE"
        case .omf: "OMF-51"
        }
    }

    /// "Mach-O · arm64e · executable": shown as the window subtitle.
    static func text(_ image: LoadedImage) -> String {
        var parts = [formatName(image.format), image.architecture.rawValue]
        if !image.fileType.isEmpty { parts.append(image.fileType) }
        return parts.joined(separator: " · ")
    }
}

// MARK: - Swift navigator

/// One row of the Swift navigator tree: module → kind → type → members.
nonisolated struct SwiftNavNode: Identifiable, Hashable, Sendable {
    var id: String
    var title: String
    var detail: String
    var symbol: String
    var address: Address?
    var children: [SwiftNavNode]?
}

nonisolated enum SwiftNavigator {
    static func kindTitle(_ k: SwiftContextKind) -> String {
        switch k {
        case .class: "Classes"
        case .struct: "Structures"
        case .enum: "Enumerations"
        case .protocol: "Protocols"
        default: k.rawValue.capitalized
        }
    }

    static func kindSymbol(_ k: SwiftContextKind) -> String {
        switch k {
        case .class: "c.square"
        case .struct: "s.square"
        case .enum: "e.square"
        default: "p.square"
        }
    }

    private static let kindOrder: [SwiftContextKind] = [.class, .struct, .enum, .protocol]

    /// Builds the tree. `name` resolves implementation addresses to their program names.
    /// `filter` matches type names and member names (case-insensitive).
    static func build(_ meta: SwiftMetadata, filter: String = "", name: (Address) -> String? = { _ in nil }) -> [SwiftNavNode] {
        let q = filter.lowercased()
        var byModule: [String: [SwiftContextKind: [SwiftNavNode]]] = [:]
        let conformances = Dictionary(grouping: meta.conformances) { $0.typeDescriptor ?? 0 }
        for t in meta.types where t.kind.isNominalType || t.kind == .protocol {
            let node = typeNode(t, conformances: conformances[t.address] ?? [], name: name)
            if !q.isEmpty {
                let hit = t.fullName.lowercased().contains(q) || (node.children ?? []).contains { $0.title.lowercased().contains(q) }
                if !hit { continue }
            }
            byModule[t.module.isEmpty ? "(no module)" : t.module, default: [:]][t.kind, default: []].append(node)
        }
        return byModule.keys.sorted().map { module in
            let kinds = byModule[module] ?? [:]
            let groups = kindOrder.compactMap { k -> SwiftNavNode? in
                guard let types = kinds[k], !types.isEmpty else { return nil }
                return SwiftNavNode(id: "\(module)/\(k.rawValue)", title: kindTitle(k), detail: "\(types.count)",
                                    symbol: kindSymbol(k), address: nil,
                                    children: types.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending })
            }
            let count = groups.reduce(0) { $0 + ($1.children?.count ?? 0) }
            return SwiftNavNode(id: module, title: module, detail: "\(count) type\(count == 1 ? "" : "s")",
                                symbol: "shippingbox", address: nil, children: groups)
        }
    }

    static func typeNode(_ t: SwiftType, conformances: [SwiftConformance], name: (Address) -> String?) -> SwiftNavNode {
        let id = t.address.hex
        var children: [SwiftNavNode] = []
        if t.kind == .enum {
            children += t.enumCases.map {
                SwiftNavNode(id: id + ".case." + $0.name, title: "case " + $0.name, detail: $0.payloadType ?? "",
                             symbol: "list.bullet", address: nil, children: nil)
            }
        } else if t.kind != .protocol {
            children += t.fields.map {
                SwiftNavNode(id: id + ".field." + $0.name, title: ($0.isVar ? "var " : "let ") + $0.name, detail: $0.typeName,
                             symbol: "square.stack", address: nil, children: nil)
            }
        }
        children += t.vtable.map { m in
            SwiftNavNode(id: id + ".vt.\(m.index)", title: m.label.isEmpty ? (m.implementation.flatMap(name) ?? "method \(m.index)") : m.label,
                         detail: "vtable[\(m.index)] · \(m.kind.rawValue)", symbol: "function", address: m.implementation, children: nil)
        }
        children += t.overrides.enumerated().map { i, o in
            SwiftNavNode(id: id + ".ov.\(i)", title: o.label, detail: "override of \(o.baseClass)", symbol: "arrow.uturn.up",
                         address: o.implementation, children: nil)
        }
        children += t.protocolRequirements.map { r in
            SwiftNavNode(id: id + ".req.\(r.index)", title: r.label, detail: r.kind.rawValue, symbol: "checklist",
                         address: r.defaultImplementation, children: nil)
        }
        children += conformances.map { c in
            SwiftNavNode(id: id + ".conf." + c.address.hex, title: ": " + c.protocolName, detail: "witness table", symbol: "link",
                         address: c.witnessTable, children: nil)
        }
        return SwiftNavNode(id: id, title: t.displayName, detail: t.superclass.map { ": " + $0 } ?? t.kind.rawValue,
                            symbol: kindSymbol(t.kind), address: t.address, children: children.isEmpty ? nil : children)
    }
}

// MARK: - Metadata index (built once per image, off the main actor)

/// Reverse maps from addresses to the metadata that describes them, so inspector lookups are
/// dictionary hits instead of scans over every class and type.
nonisolated final class M6Index: Sendable {
    struct ObjCOwner: Sendable, Hashable {
        var className: String
        var readableName: String
        var selector: String
        var isClassMethod: Bool
        var types: String?
        var category: String?
        var superclass: String?
        var displayName: String { "\(isClassMethod ? "+" : "-")[\(readableName) \(selector)]" }
    }

    struct SwiftRole: Sendable, Hashable {
        enum Kind: String, Sendable { case vtable, override, witness, defaultImplementation, accessor, descriptor, witnessTable, conformance }
        var kind: Kind
        /// Owning type (or "Type : Protocol" for conformances).
        var owner: String
        /// Short description: "vtable[3] · method", "witness for Equatable.==".
        var detail: String
        /// The type's full name, for revealing it in the navigator.
        var typeName: String
    }

    let objcByImplementation: [Address: ObjCOwner]
    let swiftByAddress: [Address: [SwiftRole]]
    let importsByAddress: [Address: ImportRef]
    let symbolsByAddress: [Address: ImageSymbol]
    let entryPoints: Set<Address>
    let format: BinaryFormat

    init(image: LoadedImage, swift: SwiftMetadata) {
        format = image.format
        var objc: [Address: ObjCOwner] = [:]
        for c in image.objc.classes {
            let cls = c.categoryClass ?? c.name
            for m in c.methods where objc[m.implementation] == nil {
                objc[m.implementation] = ObjCOwner(className: cls, readableName: c.swiftName ?? (c.isCategory ? (c.categoryClass ?? c.name) : c.name),
                                                    selector: m.selector, isClassMethod: m.isClassMethod, types: m.types,
                                                    category: c.isCategory ? c.categoryName : nil, superclass: c.superclass)
            }
        }
        objcByImplementation = objc

        var roles: [Address: [SwiftRole]] = [:]
        func add(_ a: Address?, _ role: SwiftRole) { if let a { roles[a, default: []].append(role) } }
        var requirementsByProtocol: [Address: [SwiftProtocolRequirement]] = [:]
        for t in swift.types {
            switch t.kind {
            case .protocol:
                requirementsByProtocol[t.address] = t.protocolRequirements
                add(t.address, SwiftRole(kind: .descriptor, owner: t.fullName, detail: "protocol descriptor", typeName: t.fullName))
                for r in t.protocolRequirements {
                    add(r.defaultImplementation, SwiftRole(kind: .defaultImplementation, owner: t.fullName,
                                                           detail: "default implementation of \(r.label)", typeName: t.fullName))
                }
            case .class, .struct, .enum:
                add(t.address, SwiftRole(kind: .descriptor, owner: t.fullName, detail: "nominal type descriptor (\(t.kind.rawValue))", typeName: t.fullName))
                add(t.accessFunction, SwiftRole(kind: .accessor, owner: t.fullName, detail: "type metadata accessor", typeName: t.fullName))
                for m in t.vtable {
                    add(m.implementation, SwiftRole(kind: .vtable, owner: t.fullName,
                                                    detail: "vtable[\(m.index)] · \(m.kind.rawValue)" + (m.label.isEmpty ? "" : " · \(m.label)"),
                                                    typeName: t.fullName))
                }
                for o in t.overrides {
                    add(o.implementation, SwiftRole(kind: .override, owner: t.fullName, detail: "overrides \(o.baseClass).\(o.baseMethod)",
                                                    typeName: t.fullName))
                }
            default:
                break
            }
        }
        let ptrSize = UInt64(image.architecture.pointerSize)
        for c in swift.conformances {
            let pair = "\(c.typeName) : \(c.protocolName)"
            add(c.address, SwiftRole(kind: .conformance, owner: pair, detail: "conformance descriptor", typeName: c.typeName))
            add(c.witnessTable, SwiftRole(kind: .witnessTable, owner: pair, detail: c.hasGenericWitnessTable ? "witness table pattern" : "witness table",
                                          typeName: c.typeName))
            for w in c.resilientWitnesses {
                add(w.implementation, SwiftRole(kind: .witness, owner: pair, detail: "witness for \(w.requirement)", typeName: c.typeName))
            }
            if c.resilientWitnesses.isEmpty, !c.hasGenericWitnessTable, let wt = c.witnessTable, let pd = c.protocolDescriptor,
               let reqs = requirementsByProtocol[pd] {
                for r in reqs where r.kind != .baseProtocol && r.kind != .associatedTypeAccessFunction && r.kind != .associatedConformanceAccessFunction {
                    add(image.pointer(at: wt + UInt64(r.witnessTableSlot) * ptrSize),
                        SwiftRole(kind: .witness, owner: pair, detail: "witness for \(c.protocolName).\(r.label) (slot \(r.witnessTableSlot))",
                                  typeName: c.typeName))
                }
            }
        }
        swiftByAddress = roles

        var imports: [Address: ImportRef] = [:]
        for i in image.imports where imports[i.address] == nil { imports[i.address] = i }
        importsByAddress = imports
        var symbols: [Address: ImageSymbol] = [:]
        for s in image.symbols where symbols[s.address] == nil || s.isExported { symbols[s.address] = s }
        symbolsByAddress = symbols
        entryPoints = Set(image.entryPoints.map(\.address))
    }
}

// MARK: - Inspector facts

/// Metadata and format facts about one address, computed off the main actor.
nonisolated struct AddressFacts: Sendable, Equatable {
    struct Fact: Sendable, Hashable, Identifiable {
        var label: String
        var value: String
        /// Navigates there when set.
        var link: Address?
        var id: String { label + "\u{1}" + value }
    }

    struct DataType: Sendable, Equatable {
        struct Field: Sendable, Hashable, Identifiable {
            var name: String
            var offset: Int
            var type: String
            var value: String?
            var id: Int { offset * 1000 + name.hashValue % 1000 }
        }
        var type: String
        /// Named struct/union/enum at the root of the type (for "Edit Type…").
        var definition: String?
        var fields: [Field]
    }

    var address: Address
    var objc: M6Index.ObjCOwner?
    var swift: [M6Index.SwiftRole] = []
    var binary: [Fact] = []
    var rawName: String?
    var dataType: DataType?

    static func compute(program: Program, index: M6Index, address: Address) -> AddressFacts {
        let image = program.image
        let function = program.function(containing: address) ?? program.function(at: address)
        let key = function?.address ?? address
        var f = AddressFacts(address: address)
        f.objc = index.objcByImplementation[key]
        f.swift = index.swiftByAddress[key] ?? []
        if key != address { f.swift += index.swiftByAddress[address] ?? [] }

        if let s = program.symbol(at: key), s.name != s.displayName { f.rawName = s.name }

        var facts: [Fact] = [Fact(label: "Format", value: FormatBadge.formatName(index.format) + " · " + image.architecture.rawValue)]
        if let seg = image.segment(containing: address) {
            facts.append(Fact(label: "Segment", value: "\(seg.name.isEmpty ? "(unnamed)" : seg.name) \(seg.protection.description)"))
        }
        if let sec = image.section(containing: address) {
            facts.append(Fact(label: "Section", value: "\(sec.fullName) · \(sec.kind.rawValue) · +\((address - sec.address).hex)"))
        }
        if let sym = index.symbolsByAddress[key] {
            facts.append(Fact(label: sym.isExported ? "Exported" : "Local Symbol", value: sym.name))
        }
        if index.entryPoints.contains(key) { facts.append(Fact(label: "Entry Point", value: "yes")) }
        if let imp = index.importsByAddress[key] ?? index.importsByAddress[address] {
            let lib = imp.library.map { ($0 as NSString).lastPathComponent } ?? "unknown library"
            facts.append(Fact(label: imp.site == .stub ? "Import Thunk" : "Import Pointer", value: "\(Demangler.displayName(imp.name)) · \(lib)"))
        } else if function?.kind == .importStub {
            facts.append(Fact(label: "Import Thunk", value: function?.importName.map(Demangler.displayName) ?? "stub"))
        }
        if let fix = image.fixups[address] {
            switch fix {
            case .rebase(let target):
                facts.append(Fact(label: "Relocation", value: "rebase → \(program.label(for: target))", link: target))
            case .bind(let i, let addend):
                let name = image.importNames.indices.contains(i) ? Demangler.displayName(image.importNames[i]) : "import #\(i)"
                facts.append(Fact(label: "Relocation", value: "bind → \(name)" + (addend != 0 ? " + \(addend)" : "")))
            }
        }
        f.binary = facts

        let archive = TypeArchive.forProgram(program)
        if let g = archive.globalType(at: address) {
            f.dataType = dataType(g.type, at: address, archive: archive, image: image)
        }
        return f
    }

    static func rootName(_ t: TypeRef) -> String? {
        switch t {
        case .named(let n): n
        case .pointer(let p), .array(let p, _): rootName(p)
        default: nil
        }
    }

    static func dataType(_ t: TypeRef, at address: Address, archive: TypeArchive, image: LoadedImage) -> DataType {
        var fields: [DataType.Field] = []
        let root = rootName(t)
        if case .named(let n) = t, let layout = archive.definition(named: n)?.layout {
            for m in layout.members.prefix(256) {
                var value: String?
                if let size = archive.sizeIfKnown(m.type), size > 0, size <= 8, !m.isBitfield,
                   let bytes = image.bytes(at: address + UInt64(m.offset), count: size) {
                    var v: UInt64 = 0
                    for (i, b) in bytes.enumerated() { v |= UInt64(b) << (8 * UInt64(i)) }
                    value = "0x" + String(v, radix: 16)
                }
                fields.append(.init(name: m.name, offset: m.offset, type: m.type.cName(archive), value: value))
            }
        }
        return DataType(type: t.cName(archive), definition: root.flatMap { archive.definition(named: $0) != nil ? $0 : nil }, fields: fields)
    }
}

// MARK: - Pseudocode variables

/// The decompiler local or parameter under the pseudocode caret.
nonisolated struct VariableSelection: Sendable, Equatable {
    var function: Address
    /// Key for local renames and types (the decompiler's own name).
    var name: String
    var displayName: String
    var isParameter: Bool

    /// The type the pseudocode declares for the variable (`undefined8`, `char *`): the type
    /// tokens directly before its first declaration.
    static func declaredType(of name: String, in d: DecompiledFunction) -> String? {
        for line in d.lines {
            let tokens = line.tokens.filter { !$0.text.trimmingCharacters(in: .whitespaces).isEmpty }
            guard let i = tokens.firstIndex(where: { ($0.kind == .variable || $0.kind == .parameter) && $0.baseName == name }) else { continue }
            var parts: [String] = []
            var j = i - 1
            while j >= 0, tokens[j].kind == .type || tokens[j].text == "*" || tokens[j].kind == .keyword && ["const", "struct", "union", "enum", "unsigned"].contains(tokens[j].text) {
                parts.insert(tokens[j].text, at: 0)
                j -= 1
            }
            if !parts.isEmpty { return parts.joined(separator: " ").replacingOccurrences(of: " *", with: " *") }
        }
        return nil
    }
}

/// What a Retype sheet edits.
enum RetypeTarget: Identifiable, Equatable {
    case local(function: Address, variable: String, display: String, current: String)
    case global(address: Address, current: String)

    var id: String {
        switch self {
        case .local(let f, let v, _, _): "local:\(f.hex):\(v)"
        case .global(let a, _): "global:\(a.hex)"
        }
    }
}

// MARK: - Per-document M6 state

@Observable
final class M6State {
    var displayNames = DisplayNames.empty
    var index: M6Index?
    var swift: SwiftMetadata?
    /// Debug info candidates found next to or inside the binary.
    var symbolSources: [DebugInfoQueries.SymbolSource] = []
    /// Loaded debug info (nil when none is available or it failed to load).
    var debugSummary: DebugInfoQueries.Summary?
    /// dSYM chosen with Load Symbols… (nil uses the automatic source).
    var debugPath: String?
    var showDebugBanner = false
    var applyingDebugInfo = false
    /// Byte range selected in the hex view or listing (shared so both show it).
    var byteSelection: Range<Address>?
    var selectedVariable: VariableSelection?
    var retypeTarget: RetypeTarget?
    @ObservationIgnored var started = false
    /// Startup indexing and debug-info loads (latest wins).
    @ObservationIgnored let startJob = LatestTask()
    @ObservationIgnored let debugJob = LatestTask()
    /// Symbol-server download in progress (nil when idle).
    var symbolFetch: SymbolFetchStatus?
    @ObservationIgnored let symbolJob = LatestTask()

    var hasDebugInfo: Bool { debugSummary != nil }
}

extension DocumentModel {
    /// Window subtitle: "Mach-O · arm64e · executable".
    var formatBadge: String { FormatBadge.text(program.image) }

    /// Display form of a program name (readable Swift class names inside ObjC method names).
    func prettyName(_ name: String) -> String { m6.displayNames.pretty(name) }

    /// Builds the metadata index and looks for debug info. Everything runs off the main actor;
    /// results are published back once.
    func startM6() {
        guard !m6.started else { return }
        m6.started = true
        let session = self.session
        let image = program.image
        m6.startJob.start(priority: .utility) { [weak self] isCurrent in
            let names = await Background.run("displayNames") { DisplayNames(objc: image.objc) }
            guard isCurrent(), let self else { return }
            self.m6.displayNames = names
            if !names.classNames.isEmpty { self.refreshFunctions() }
            let (swift, index, sources) = await Background.run("m6Index") { () -> (SwiftMetadata, M6Index, [DebugInfoQueries.SymbolSource]) in
                let swift = image.swift
                return (swift, M6Index(image: image, swift: swift), DebugInfoQueries.locate(session))
            }
            guard isCurrent() else { return }
            self.m6.swift = swift
            self.m6.index = index
            self.m6.symbolSources = sources
            self.autoFetchSymbols(localSources: sources)
            guard !sources.isEmpty else { return }
            let summary = await EngineAsync.debugSummary(session)
            guard isCurrent() else { return }
            self.m6.debugSummary = summary
            if let summary, summary.source.kind != .goPclntab, !UserDefaults.standard.bool(forKey: self.debugBannerKey) {
                self.m6.showDebugBanner = true
            }
        }
    }

    private var debugBannerKey: String { "debugInfoBanner." + (program.image.uuid ?? program.url.path) }

    func dismissDebugBanner() {
        m6.showDebugBanner = false
        UserDefaults.standard.set(true, forKey: debugBannerKey)
    }

    // MARK: Navigation helpers

    func showNavigator(_ tab: NavigatorTab) {
        filter = ""
        self.tab = tab
    }

    func revealSwiftType(_ name: String) {
        tab = .swift
        filter = name
    }

    /// Show `address` in a hex pane: reuse a visible one, else split one off.
    func revealInHex(_ address: Address) {
        go(to: address)
        let l = activeLayout
        if let pane = l.root.leaves.first(where: { $0.kind == .hex }) { l.focused = pane.id }
        else { l.split(l.focused, axis: .horizontal, kind: .hex) }
    }

    /// Share a byte range between the listing and the hex view, then move the cursor to it.
    func selectBytes(_ range: Range<Address>, origin: NavigationOrigin = .history) {
        m6.byteSelection = range
        go(to: range.lowerBound, origin: origin)
    }

    // MARK: Types

    func editDataType(at address: Address) {
        let program = self.program
        Task {
            let current = await Background.run("dataType") { () -> (String?, String) in
                let archive = TypeArchive.forProgram(program)
                guard let g = archive.globalType(at: address) else { return (nil, "") }
                return (AddressFacts.rootName(g.type).flatMap { archive.definition(named: $0) != nil ? $0 : nil }, g.type.cName(archive))
            }
            if let name = current.0 { inspectType(named: name) }
            else { m6.retypeTarget = .global(address: address, current: current.1) }
        }
    }

    func retypeVariable(_ v: VariableSelection, current: String) {
        m6.retypeTarget = .local(function: v.function, variable: v.name, display: v.displayName, current: current)
    }

    /// Parses `text` as a C type and applies it (one undoable edit). Returns an error message.
    func applyRetype(_ target: RetypeTarget, text: String) async -> String? {
        let program = self.program
        // An edit: applied on the document's edit queue, in order with the user's other edits.
        return await edits.perform("retype") { () -> String? in
            let archive = TypeArchive.forProgram(program)
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            let type: TypeRef?
            if trimmed.isEmpty { type = nil } else {
                do throws(SeeError) { type = try archive.parseType(trimmed) } catch { return error.message }
            }
            switch target {
            case .local(let f, let v, _, _):
                archive.perform([.setLocal(function: f, variable: v, type)], anchor: f)
            case .global(let a, _):
                DocumentModel.applyGlobalType(type, at: a, program: program)
            }
            return nil
        }
    }

    // MARK: Symbols

    /// Load Symbols…: a dSYM bundle or DWARF file today. PDB files and C headers are routed to
    /// `loadPDB(_:)` and `importCHeader(_:)` (hook points for those importers).
    func loadSymbols() {
        let panel = NSOpenPanel()
        panel.message = "Choose a dSYM bundle, a DWARF file, a PDB or a C header."
        panel.canChooseDirectories = true
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        switch url.pathExtension.lowercased() {
        case "pdb": loadPDB(url)
        case "h", "hpp", "hh", "hxx": importCHeader(url)
        default: loadDebugInfo(at: url.path)
        }
    }

    func loadDebugInfo(at path: String) {
        let session = self.session
        // Choosing another file supersedes a load still running.
        m6.debugJob.start(priority: .userInitiated) { [weak self] isCurrent in
            let result = await Background.run("validateDebugInfo") { () -> Result<DebugInfoQueries.Summary, SeeError> in
                do throws(SeeError) { return .success(try DebugInfoQueries.validate(session, dsymPath: path)) } catch { return .failure(error) }
            }
            guard isCurrent(), let self else { return }
            let m6 = self.m6
            switch result {
            case .success(let s):
                m6.debugPath = path
                m6.debugSummary = s
                m6.showDebugBanner = true
                self.log("Loaded debug info from \((path as NSString).lastPathComponent): \(s.unitCount) units")
            case .failure(let e):
                self.log("Could not load debug info: \(e.message)", isError: true)
                self.presentError("Could Not Load Symbols", e.message)
            }
        }
    }

    /// Loads a PDB and names unnamed functions and globals (undoable). A PDB whose GUID/age
    /// differs from the binary's CodeView record is offered with a warning.
    func loadPDB(_ url: URL, allowMismatch: Bool = false) {
        let session = self.session
        Task {
            // Renames: on the edit queue (undoable, ordered with the user's edits).
            let result = await edits.perform("loadPDB") { () -> Result<PDBQueries.Result, SeeError> in
                do throws(SeeError) { return .success(try PDBQueries.apply(session, pdbPath: url.path, allowMismatch: allowMismatch)) }
                catch { return .failure(error) }
            }
            switch result {
            case .success(let r):
                log("Loaded \(url.lastPathComponent)\(r.matches == false ? " (mismatched)" : ""): renamed \(r.functionsRenamed) functions and \(r.globalsRenamed) globals, \(r.alreadyNamed) already named")
            case .failure(let e):
                log("Could not load PDB: \(e.message)", isError: true)
                if !allowMismatch, case .invalidArgument = e {
                    let alert = NSAlert()
                    alert.messageText = L("PDB Does Not Match")
                    alert.informativeText = "\(e.message)\n\n" + L("Names from a mismatched PDB may be wrong.")
                    alert.addButton(withTitle: L("Cancel"))
                    alert.addButton(withTitle: L("Use Anyway"))
                    if alert.runModal() == .alertSecondButtonReturn { loadPDB(url, allowMismatch: true) }
                } else {
                    presentError("Could Not Load PDB", e.message)
                }
            }
        }
    }

    /// Imports the declarations of a C header into the type archive (one undoable edit).
    /// Runs the header through the C preprocessor (header folder, SDK, binary's target) first.
    func importCHeader(_ url: URL) {
        let program = self.program
        Task {
            // Read the file off the main actor, then define on the edit queue (one undoable edit;
            // preprocessing reads included headers there too).
            let source = await Background.run("readHeader") { try? String(contentsOf: url, encoding: .utf8) }
            let result = await edits.perform("importCHeader") { () -> Result<TypeArchive.DefineResult, SeeError> in
                guard let text = source else { return .failure(.notFound("cannot read \(url.path)")) }
                // Preprocess like a compiler would: quoted includes from the header's folder,
                // system includes from the active SDK, macros for the binary's target.
                let archive = TypeArchive.forProgram(program)
                var pp = archive.preprocessorOptions
                let dir = url.deletingLastPathComponent().path
                pp.includePaths.insert(dir, at: 0)
                pp.currentDirectory = dir
                pp.fileName = url.path
                pp.useSDK = true
                do throws(SeeError) { return .success(try archive.define(cSource: text, preprocessor: pp)) } catch { return .failure(error) }
            }
            switch result {
            case .success(let r):
                log("Imported \(r.defined.count + r.replaced.count) types from \(url.lastPathComponent)")
                if let first = (r.defined + r.replaced).first { inspectType(named: first) }
            case .failure(let e):
                presentError("Could Not Import Header", e.message)
            }
        }
    }

    func chooseCHeader() {
        let panel = NSOpenPanel()
        panel.message = "Choose a C header to import its types."
        panel.allowedContentTypes = [.cHeader, .plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        importCHeader(url)
    }

    /// Apply Debug Info: names unnamed functions and globals from the loaded debug info.
    func applyDebugInfo() {
        guard m6.hasDebugInfo else { loadSymbols(); return }
        guard !m6.applyingDebugInfo else { return }
        m6.applyingDebugInfo = true
        let session = self.session
        let path = m6.debugPath
        Task {
            let result = await edits.perform("applyDebugInfo") { () -> Result<DebugInfoQueries.ApplyResult, SeeError> in
                do throws(SeeError) { return .success(try DebugInfoQueries.apply(session, dsymPath: path)) } catch { return .failure(error) }
            }
            m6.applyingDebugInfo = false
            switch result {
            case .success(let r):
                log(r.summary)
                dismissDebugBanner()
            case .failure(let e):
                presentError("Could Not Apply Debug Info", e.message)
            }
        }
    }

    func presentError(_ title: String, _ message: String) {
        log(message, isError: true)
        // The title is a fixed string from See's code; the message may quote target content.
        Telemetry.warning("alert", detail: title)
        let alert = NSAlert()
        // Titles are catalog keys (Scripts/extract-strings.py collects presentError literals).
        alert.messageText = Bundle.main.localizedString(forKey: title, value: title, table: nil)
        alert.informativeText = message
        if let window = NSApp.keyWindow { alert.beginSheetModal(for: window) }
    }
}

// MARK: - Command palette

struct PaletteCommand: Identifiable {
    var id: String { title }
    var title: String
    var category: String
    var shortcut: String?
    var isEnabled = true
    var run: () -> Void
}

extension DocumentModel {
    /// Commands offered by the command palette (⌘K). Menu items with the same titles live in
    /// `SeeCommands`.
    func paletteCommands() -> [PaletteCommand] {
        let a = selection
        var out: [PaletteCommand] = []
        func add(_ title: String, _ category: String, _ shortcut: String? = nil, enabled: Bool = true, _ run: @escaping () -> Void) {
            out.append(PaletteCommand(title: title, category: category, shortcut: shortcut, isEnabled: enabled, run: run))
        }
        add("Go to Address or Symbol…", "Navigate", "⌘L") { [weak self] in self?.showGoTo = true }
        add("Show in Hex", "Navigate", "⇧⌘H", enabled: a != nil) { [weak self] in if let a { self?.revealInHex(a) } }
        add("Show in Disassembly", "Navigate", "⇧⌘L", enabled: a != nil) { [weak self] in if let a { self?.revealInListing(a) } }
        add("Show Proximity Browser", "Navigate", "⌥⇧⌘P", enabled: a != nil) { [weak self] in self?.showProximity() }
        add("Export Graph…", "Graph", "⌥⇧⌘E") { [weak self] in self?.exportGraph() }
        for t in NavigatorTab.allCases {
            add("Show \(t.title) Navigator", "View", t.shortcutText) { [weak self] in self?.showNavigator(t) }
        }
        let hasVariable = m6.selectedVariable != nil
        add("Edit Type…", "Types", enabled: a != nil) { [weak self] in if let a { self?.editDataType(at: a) } }
        add("Retype Variable…", "Types", "⇧⌘Y", enabled: hasVariable) { [weak self] in
            guard let self, let v = self.m6.selectedVariable else { return }
            self.retypeVariable(v, current: self.decompiled.flatMap { VariableSelection.declaredType(of: v.name, in: $0) } ?? "")
        }
        add("Recover Structure", "Types", enabled: hasVariable) { [weak self] in
            guard let self, let v = self.m6.selectedVariable else { return }
            self.recoverStructure(function: v.function, variable: v.name)
        }
        out += dataDefinitionCommands()
        out += stackFrameCommands()
        out += listingAnnotationCommands()
        add("Import C Header…", "Types") { [weak self] in self?.chooseCHeader() }
        let fn = currentFunction?.address
        add("Edit Function Signature…", "Decompiler", enabled: fn != nil) { [weak self] in if let fn { self?.editSignature(of: fn) } }
        add("Split Variable", "Decompiler", enabled: hasVariable) { [weak self] in
            guard let v = self?.m6.selectedVariable else { return }
            self?.splitVariable(function: v.function, name: v.name, at: nil)
        }
        add("Select Union Field…", "Decompiler", enabled: fn != nil && a != nil) { [weak self] in
            if let fn, let a { self?.selectUnionField(function: fn, at: a) }
        }
        add("Export C Source…", "File") { [weak self] in self?.exportCSource() }
        add("Type Editor", "Types", "⌥⌘T") { [weak self] in if let self { ToolWindows.showInDocument(.typeEditor, for: self) } }
        add("Load Symbols…", "Debug Info", "⌥⌘O") { [weak self] in self?.loadSymbols() }
        add("Apply Debug Info", "Debug Info", enabled: m6.hasDebugInfo) { [weak self] in self?.applyDebugInfo() }
        add("Debug Info Browser", "Debug Info", "⌥⌘U") { [weak self] in if let self { ToolWindows.showInDocument(.debugInfo, for: self) } }
        add(UserDefaults.standard.bool(forKey: "showSourceLines") ? "Hide Source Lines" : "Show Source Lines", "View") {
            UserDefaults.standard.set(!UserDefaults.standard.bool(forKey: "showSourceLines"), forKey: "showSourceLines")
        }
        for (i, m) in DetailMode.allCases.enumerated() {
            add("View as \(m.title)", "View", "⌘\(i + 1)") { [weak self] in self?.mode = m }
        }
        for tool in SeeTool.allCases where tool != .typeEditor && tool != .debugInfo {
            add(tool.title, "Tools", "⌥⌘\(String(tool.key.character).uppercased())") { [weak self] in
                if let self { ToolWindows.showInDocument(tool, for: self) }
            }
        }
        out += PluginsModel.shared.paletteCommands(for: self)
        return out
    }
}

extension NavigatorTab {
    /// ⌃⌘1… in View → Navigator.
    /// ⌃⌘1…⌃⌘9, then ⌃⌘0 for the tenth tab.
    var shortcutKey: KeyEquivalent { KeyEquivalent(Character("\(((NavigatorTab.allCases.firstIndex(of: self) ?? 0) + 1) % 10)")) }
    var shortcutText: String { "⌃⌘\(((NavigatorTab.allCases.firstIndex(of: self) ?? 0) + 1) % 10)" }
}
