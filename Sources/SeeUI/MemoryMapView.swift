import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeLoaders
import SeeAnalysis
import SeeTools

/// Memory Map tool (Tools ▸ Memory Map, ⌥⌘L): the program's memory blocks (Ghidra Memory Map,
/// IDA Segments) with add, edit, move, split, merge, delete, load-file and SVD import. Every
/// change is one undo step and is saved with the project; afterwards the panel offers to
/// re-analyse the changed range.
struct MemoryMapView: View {
    @Bindable var model: DocumentModel
    @State private var blocks: [MemoryBlock] = []
    @State private var map = MemoryMap(blocks: [], backings: [])
    @State private var selection = Set<MemoryBlock.ID>()
    @State private var form: BlockForm?
    @State private var splitText = ""
    @State private var showSplit = false
    @State private var message: String?
    @State private var isError = false
    @State private var pendingReanalysis: [Range<Address>] = []

    private var program: Program { model.session.program }
    private var selected: [MemoryBlock] { blocks.filter { selection.contains($0.id) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            toolbar
            Table(blocks, selection: $selection) {
                TableColumn("Name") { (b: MemoryBlock) in Text(b.name) }
                TableColumn("Start") { (b: MemoryBlock) in mono(b.start.hex) }
                TableColumn("End") { (b: MemoryBlock) in mono(b.end.hex) }
                TableColumn("Size") { (b: MemoryBlock) in mono(b.size.hex) }
                TableColumn("RWX") { (b: MemoryBlock) in mono(b.permissions.description) }
                TableColumn("Flags") { (b: MemoryBlock) in Text(flagsText(b)) }
                TableColumn("Kind") { (b: MemoryBlock) in Text(b.kindDescription) }
                TableColumn("Source") { (b: MemoryBlock) in Text(sourceText(b)) }
                TableColumn("Context") { (b: MemoryBlock) in mono(contextText(b.context)) }
                TableColumn("Comment") { (b: MemoryBlock) in Text(b.comment ?? "") }
            }
            .contextMenu(forSelectionType: MemoryBlock.ID.self) { ids in
                if let id = ids.first, let b = blocks.first(where: { $0.id == id }) {
                    Button("Go to Start") { model.go(to: b.start) }
                    Button("Edit…") { form = BlockForm(editing: b) }
                    Button("Re-analyze Block") { reanalyze([b.range]) }
                    Divider()
                    Button("Delete", role: .destructive) { delete(ids) }
                }
            } primaryAction: { ids in
                if let id = ids.first, let b = blocks.first(where: { $0.id == id }) { model.go(to: b.start) }
            }
            if !pendingReanalysis.isEmpty {
                HStack {
                    Image(systemName: "arrow.clockwise.circle")
                    Text("Memory changed at \(pendingReanalysis.map { "\($0.lowerBound.hex)–\($0.upperBound.hex)" }.joined(separator: ", ")).")
                    Spacer()
                    Button("Re-analyze") { reanalyze(pendingReanalysis) }.keyboardShortcut(.defaultAction)
                    Button("Not Now") { pendingReanalysis = [] }
                }
                .padding(8)
                .background(.quaternary, in: .rect(cornerRadius: 8))
            }
            if let message { Text(message).font(.caption).foregroundStyle(isError ? .red : .secondary).textSelection(.enabled) }
        }
        .padding()
        .onAppear(perform: refresh)
        .onChange(of: model.functionsRevision) { refresh() }
        .onChange(of: model.annotationRevision) { refresh() }
        .sheet(item: $form) { f in
            BlockFormView(form: f, language: program.image.languageID, onCancel: { form = nil }, onSave: { saved in
                form = nil
                save(saved)
            })
        }
        .alert("Split Block", isPresented: $showSplit) {
            TextField("Address", text: $splitText)
            Button("Split") { split() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The second block starts at this address.")
        }
    }

    private var toolbar: some View {
        ToolbarRow {
            Button("Add…", systemImage: "plus") { form = BlockForm(adding: model.selection ?? 0) }
            Button("Edit…", systemImage: "pencil") { if let b = selected.first { form = BlockForm(editing: b) } }.disabled(selected.count != 1)
            Button("Split…", systemImage: "scissors") {
                splitText = (model.selection.flatMap { a in selected.first.map { $0.range.contains(a) ? a : $0.start + $0.size / 2 } }
                             ?? selected.first.map { $0.start + $0.size / 2 } ?? 0).hex
                showSplit = true
            }.disabled(selected.count != 1)
            Button("Merge", systemImage: "arrow.triangle.merge") { merge() }.disabled(selected.count < 2)
            Button("Delete", systemImage: "trash") { delete(selection) }.disabled(selected.isEmpty)
            Divider().frame(height: 16)
            Button("Load File…", systemImage: "doc.badge.plus") { loadFile() }
            Button("Import SVD…", systemImage: "cpu") { importSVD() }
            Spacer()
            Text(program.image.isMemoryMapEdited ? "edited" : "as loaded").font(.caption).foregroundStyle(.secondary)
        }
        .labelStyle(.titleAndIcon)
        .buttonStyle(.borderless)
    }

    private func refresh() {
        map = program.image.memoryMap
        blocks = map.blocks
        selection = selection.filter { id in blocks.contains { $0.id == id } }
    }

    private func sourceText(_ b: MemoryBlock) -> String {
        guard let backing = map.backing(b.backing), b.initializedSize > 0 else { return "—" }
        switch backing.kind {
        case .image: return "file @\(b.backingOffset.hex)"
        case .fill: return "fill 0x\(String(backing.fill, radix: 16))"
        case .bytes: return "\((backing.origin as NSString?)?.lastPathComponent ?? "bytes") @\(b.backingOffset.hex)"
        }
    }

    private func mono(_ s: String) -> Text { Text(s).monospaced() }

    private func flagsText(_ b: MemoryBlock) -> String {
        var parts: [String] = []
        if b.isVolatile { parts.append("volatile") }
        if let o = b.overlay { parts.append("overlay @\(o.hex)") }
        return parts.joined(separator: ", ")
    }

    private func contextText(_ c: [String: UInt32]) -> String { c.keys.sorted().map { "\($0)=\(c[$0]!)" }.joined(separator: " ") }

    // MARK: Actions

    private func report(_ text: String, error: Bool = false) {
        message = text
        isError = error
        model.log(text, isError: error)
    }

    /// Apply a new map on the edit queue; on success offer re-analysis of what changed.
    private func commit(_ new: MemoryMap, _ what: String, offerReanalysis: Bool = true) {
        let p = program
        let old = p.image.memoryMap
        Task { @MainActor in
            let error: String? = await model.edits.perform("memory map") {
                do { try p.setMemoryMap(new); return nil } catch let e as SeeError { return e.message } catch { return "\(error)" }
            }
            if let error { report("\(what) failed: \(error)", error: true); return }
            report("\(what) (⌘Z undoes)")
            let changed = Program.changedRanges(from: old, to: new).filter { r in new.blocks.contains { $0.range.overlaps(r) } }
            if offerReanalysis, !changed.isEmpty { pendingReanalysis = changed }
            refresh()
        }
    }

    private func reanalyze(_ ranges: [Range<Address>]) {
        pendingReanalysis = []
        let task = model.session.reanalyze(scope: .ranges(ranges))
        report("Re-analyzing \(ranges.count) range\(ranges.count == 1 ? "" : "s")…")
        Task { @MainActor in
            let r = await task.value
            let c = r.changes
            report("Re-analysis \(r.cancelled ? "cancelled" : "done"): +\(c.functionsAdded) −\(c.functionsRemoved) functions, \(c.strings) strings")
            model.annotationRevision += 1
        }
    }

    private func save(_ f: BlockForm) {
        let image = program.image
        do {
            let perms: Protection = Protection(rawValue: (f.read ? 1 : 0) | (f.write ? 2 : 0) | (f.execute ? 4 : 0))
            guard let start = AddressParser.parse(f.startText) else { throw SeeError.invalidArgument(field: "start", message: "expected a hex address") }
            let context = try BlockForm.parseContext(f.contextText)
            if let id = f.editingID {
                var m = image.memoryMap
                guard let i = m.blocks.firstIndex(where: { $0.id == id }) else { return }
                var b = m.blocks[i]
                b.name = f.name
                b.permissions = perms
                b.isVolatile = f.isVolatile
                b.context = context
                b.comment = f.comment.isEmpty ? nil : f.comment
                if f.isOverlay, !b.isOverlay {
                    var others = m
                    others.blocks.remove(at: i)
                    b.overlay = start
                    b.start = image.freeWindow(size: b.size, in: others)
                } else if f.isOverlay { b.overlay = start }
                else { b.overlay = nil; b.start = start }
                m.blocks[i] = b
                commit(m, "Edited \(b.name)")
            } else {
                guard let size = AddressParser.parse(f.sizeText), size > 0 else { throw SeeError.invalidArgument(field: "size", message: "expected a positive hex size") }
                let source: MemoryMapOps.Source
                switch f.source {
                case .uninitialized: source = .uninitialized
                case .fill:
                    guard let v = AddressParser.parse(f.fillText), v <= 0xff else { throw SeeError.invalidArgument(field: "fill", message: "a byte, 0x00–0xff") }
                    source = .fill(UInt8(v))
                case .fileRange:
                    guard let off = AddressParser.parse(f.offsetText) else { throw SeeError.invalidArgument(field: "offset", message: "expected a hex offset") }
                    source = .imageRange(offset: off)
                }
                let (m, b) = try MemoryMapOps.add(to: image.memoryMap, image: image, name: f.name, start: start, size: size, permissions: perms,
                                                  source: source, isVolatile: f.isVolatile, overlay: f.isOverlay, context: context,
                                                  comment: f.comment.isEmpty ? nil : f.comment)
                commit(m, "Added \(b.name)", offerReanalysis: f.source != .uninitialized)
            }
        } catch let e as SeeError {
            report(e.message, error: true)
        } catch {
            report("\(error)", error: true)
        }
    }

    private func split() {
        guard let b = selected.first, let a = AddressParser.parse(splitText) else { report("Split: expected a hex address", error: true); return }
        do { commit(try MemoryMapOps.split(program.image.memoryMap, block: b.id, at: a), "Split \(b.name) at \(a.hex)", offerReanalysis: false) }
        catch { report(error.message, error: true) }
    }

    private func merge() {
        do { commit(try MemoryMapOps.merge(program.image.memoryMap, image: program.image, blocks: selected.map(\.id)), "Merged \(selected.count) blocks", offerReanalysis: false) }
        catch { report(error.message, error: true) }
    }

    private func delete(_ ids: Set<MemoryBlock.ID>) {
        var m = program.image.memoryMap
        let names = m.blocks.filter { ids.contains($0.id) }.map(\.name)
        guard !names.isEmpty else { return }
        m.blocks.removeAll { ids.contains($0.id) }
        m.pruneBackings()
        commit(m, "Deleted \(names.joined(separator: ", "))", offerReanalysis: false)
    }

    private func loadFile() {
        let panel = NSOpenPanel()
        panel.message = "Choose a file to load into the address space"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let alert = NSAlert()
        alert.messageText = L("Load “\(url.lastPathComponent)” at…")
        alert.informativeText = L("Its bytes become a new block (kept in the project).")
        let field = NSTextField(string: (model.selection ?? 0).hex)
        field.frame = NSRect(x: 0, y: 0, width: 220, height: 24)
        alert.accessoryView = field
        alert.addButton(withTitle: L("Load"))
        alert.addButton(withTitle: L("Cancel"))
        guard alert.runModal() == .alertFirstButtonReturn, let address = AddressParser.parse(field.stringValue) else { return }
        let image = program.image
        guard let data = try? Data(contentsOf: url), !data.isEmpty else { report("cannot read \(url.path)", error: true); return }
        let backing = image.registerBytesBacking(data, origin: url.path)
        do {
            let (m, b) = try MemoryMapOps.add(to: image.memoryMap, image: image, name: MemoryMapOps.uniqueName(url.lastPathComponent, in: image.memoryMap),
                                              start: address, size: backing.length, permissions: [.read, .execute],
                                              source: .backing(backing, offset: 0), comment: "loaded from \(url.path)")
            commit(m, "Loaded \(url.lastPathComponent) at \(b.start.hex)")
        } catch { report(error.message, error: true) }
    }

    private func importSVD() {
        let panel = NSOpenPanel()
        panel.message = "Choose a CMSIS-SVD peripheral description"
        panel.allowedContentTypes = [UTType(filenameExtension: "svd") ?? .xml, .xml]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let p = program
        Task { @MainActor in
            let result: Result<SVDImportReport, SeeError> = await model.edits.perform("import svd") {
                do {
                    guard let data = FileManager.default.contents(atPath: url.path) else { throw SeeError.notFound("cannot read \(url.path)") }
                    return .success(try SVDImport.apply(try SVDParser.parse(data), to: p))
                } catch let e as SeeError { return .failure(e) } catch { return .failure(.io("\(error)")) }
            }
            switch result {
            case .success(let r):
                report("SVD \(r.device): \(r.peripherals) peripherals, \(r.blocksCreated.count) blocks, \(r.types.count) types, \(r.labels) labels (⌘Z undoes)"
                       + (r.warnings.isEmpty ? "" : " — \(r.warnings.count) warnings: \(r.warnings.prefix(3).joined(separator: "; "))"))
            case .failure(let e): report("SVD import failed: \(e.message)", error: true)
            }
            refresh()
        }
    }
}

// MARK: - Add / edit form

struct BlockForm: Identifiable {
    enum Source: String, CaseIterable, Identifiable {
        case uninitialized = "Uninitialized", fill = "Fill", fileRange = "File Range"
        var id: String { rawValue }
    }
    let id = UUID()
    var editingID: String?
    var name = ""
    var startText = ""
    var sizeText = "0x1000"
    var source: Source = .uninitialized
    var fillText = "0x00"
    var offsetText = "0x0"
    var read = true, write = true, execute = false
    var isVolatile = false
    var isOverlay = false
    var contextText = ""
    var comment = ""

    init(adding at: Address) {
        startText = at.hex
        name = "block"
    }

    init(editing b: MemoryBlock) {
        editingID = b.id
        name = b.name
        startText = (b.overlay ?? b.start).hex
        sizeText = b.size.hex
        read = b.permissions.contains(.read)
        write = b.permissions.contains(.write)
        execute = b.permissions.contains(.execute)
        isVolatile = b.isVolatile
        isOverlay = b.isOverlay
        contextText = b.context.keys.sorted().map { "\($0)=\(b.context[$0]!)" }.joined(separator: ", ")
        comment = b.comment ?? ""
    }

    /// "TMode=1, ISA_MODE=0" → dictionary.
    static func parseContext(_ text: String) throws(SeeError) -> [String: UInt32] {
        var out: [String: UInt32] = [:]
        for part in text.split(whereSeparator: { $0 == "," || $0 == ";" || $0 == " " }) where !part.isEmpty {
            let kv = part.split(separator: "=", maxSplits: 1)
            guard kv.count == 2, let v = UInt32(kv[1].trimmingCharacters(in: .whitespaces)) ?? AddressParser.parse(String(kv[1])).flatMap({ UInt32(exactly: $0) }) else {
                throw .invalidArgument(field: "context", message: "use NAME=VALUE pairs, e.g. TMode=1")
            }
            out[kv[0].trimmingCharacters(in: .whitespaces)] = v
        }
        return out
    }
}

private struct BlockFormView: View {
    @State var form: BlockForm
    let language: String
    let onCancel: () -> Void
    let onSave: (BlockForm) -> Void

    /// Context presets for processors with a mode switch SLEIGH models as a context variable.
    private var presets: [(String, String)] {
        let processor = language.split(separator: ":").first.map(String.init) ?? ""
        switch processor {
        case "ARM": return [("ARM", "TMode=0"), ("Thumb", "TMode=1")]
        case "MIPS": return [("MIPS32/64", "ISA_MODE=0"), ("MIPS16 / microMIPS", "ISA_MODE=1")]
        default: return []
        }
    }

    var body: some View {
        Form {
            TextField("Name", text: $form.name)
            TextField(form.isOverlay ? "Overlay address" : "Start", text: $form.startText).monospaced()
            if form.editingID == nil {
                TextField("Size", text: $form.sizeText).monospaced()
                Picker("Contents", selection: $form.source) { ForEach(BlockForm.Source.allCases) { Text($0.rawValue).tag($0) } }
                if form.source == .fill { TextField("Fill byte", text: $form.fillText).monospaced() }
                if form.source == .fileRange { TextField("File offset", text: $form.offsetText).monospaced() }
            }
            HStack {
                Toggle("Read", isOn: $form.read)
                Toggle("Write", isOn: $form.write)
                Toggle("Execute", isOn: $form.execute)
            }
            Toggle("Volatile (memory-mapped I/O)", isOn: $form.isVolatile)
            Toggle("Overlay (own address space)", isOn: $form.isOverlay)
            HStack {
                TextField("Context", text: $form.contextText, prompt: Text("e.g. TMode=1")).monospaced()
                if !presets.isEmpty {
                    Menu("Mode") {
                        ForEach(presets, id: \.0) { p in Button(p.0) { form.contextText = p.1 } }
                        Button("Language default") { form.contextText = "" }
                    }
                    .fixedSize()
                }
            }
            TextField("Comment", text: $form.comment)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel).keyboardShortcut(.cancelAction)
                Button(form.editingID == nil ? "Add" : "Save") { onSave(form) }.keyboardShortcut(.defaultAction).disabled(form.name.isEmpty)
            }
        }
        .padding()
        .frame(minWidth: 420)
    }
}
