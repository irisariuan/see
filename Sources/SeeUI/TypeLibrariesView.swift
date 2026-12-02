import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeTools
import SeeTypes

/// Footer of the Types navigator: how many type libraries are loaded, and the sheet to manage them.
struct TypeLibrariesFooter: View {
    var model: DocumentModel
    @State private var showing = false
    @State private var loadedCount = 0

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "books.vertical").foregroundStyle(.secondary)
            Text(loadedCount == 0 ? "No type libraries" : "\(loadedCount) type librar\(loadedCount == 1 ? "y" : "ies")")
                .font(.callout)
            Spacer()
            Button("Libraries…") { showing = true }
                .controlSize(.small)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.bar)
        .task(id: model.annotationRevision) {
            loadedCount = TypeArchive.forProgram(model.program).libraryReferences.count
        }
        .sheet(isPresented: $showing) { TypeLibrariesSheet(model: model) }
    }
}

/// Add and remove type libraries for the open binary, and apply them to its imports.
struct TypeLibrariesSheet: View {
    var model: DocumentModel
    @Environment(\.dismiss) private var dismiss
    @State private var rows: [Row] = []
    @State private var busy: String?
    @State private var status: String?
    @State private var autoApplied = false

    struct Row: Identifiable, Sendable {
        var id: String { entry.name }
        var entry: TypeLibraryCatalog.Entry
        var loaded: Bool
        var fits: Bool
        var counts: String?
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Type Libraries").font(.headline)
            Text("Prototypes, types and constants for system APIs. Libraries that fit this binary were applied to its imports when it was analysed\(autoApplied ? "" : " (not yet)"); applying again keeps signatures you set.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Table(rows) {
                TableColumn("") { r in
                    Toggle("", isOn: Binding(get: { r.loaded }, set: { on in toggle(r, on) }))
                        .labelsHidden().disabled(busy != nil)
                }.width(24)
                TableColumn("Library") { r in
                    VStack(alignment: .leading, spacing: 1) {
                        Text(r.entry.name).fontWeight(r.fits ? .semibold : .regular)
                        Text(r.entry.title).font(.caption).foregroundStyle(.secondary)
                    }
                }
                TableColumn("Platform") { r in Text(r.entry.platform.rawValue).foregroundStyle(.secondary) }.width(70)
                TableColumn("Source") { r in Text(source(r.entry.kind)).foregroundStyle(.secondary) }.width(80)
                TableColumn("Contents") { r in Text(r.counts ?? (r.fits ? "fits this binary" : "")).font(.caption).foregroundStyle(.secondary) }
            }
            .frame(minHeight: 280)
            HStack {
                Button("Add .seetil File…") { addFile() }.disabled(busy != nil)
                if let busy { ProgressView().controlSize(.small); Text(busy).font(.caption).foregroundStyle(.secondary) }
                else if let status { Text(status).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
                Spacer()
                Button("Apply to Imports") { apply(rows.filter { $0.loaded || $0.fits }.map(\.entry)) }
                    .disabled(busy != nil)
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(minWidth: 620, minHeight: 420)
        .task { await reload() }
    }

    private func source(_ k: TypeLibraryCatalog.Kind) -> String {
        switch k {
        case .sdk: "macOS SDK"
        case .bundled: "See"
        case .file: ".seetil"
        }
    }

    private func reload() async {
        let program = model.program
        let image = model.session.image
        let result = await Background.run("m6View") { () -> ([Row], Bool) in
            let archive = TypeArchive.forProgram(program)
            let loaded = Dictionary(archive.loadedLibraries.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
            let refs = Set(archive.libraryReferences.map(\.name))
            let catalog = TypeLibraryCatalog.shared
            let fits = Set(catalog.select(for: image).map(\.name))
            let rows = catalog.entries().map { e in
                Row(entry: e, loaded: refs.contains(e.name), fits: fits.contains(e.name),
                    counts: loaded[e.name].map { "\($0.functions.count) functions, \($0.types.count) types, \($0.constants.count) constants" })
            }
            // Libraries for this binary's platform first.
            let platform = TypeLibraryCatalog.platform(of: image)
            return (rows.sorted { a, b in
                let pa = a.entry.platform == platform, pb = b.entry.platform == platform
                return pa != pb ? pa : false
            }, archive.libraryState.autoApplied)
        }
        rows = result.0
        autoApplied = result.1
    }

    private func toggle(_ r: Row, _ on: Bool) {
        let program = model.program
        let ref = TypeLibraryReference(name: r.entry.name, path: r.entry.kind == .file ? r.entry.path : nil)
        busy = on ? "Loading \(r.entry.name)…" : "Removing \(r.entry.name)…"
        Task {
            let result = await model.edits.perform("typeLibrary") { () -> Result<Void, SeeError> in
                let archive = TypeArchive.forProgram(program)
                do throws(SeeError) {
                    if on { try archive.loadLibraries([ref]) } else { try archive.unloadLibrary(ref.name) }
                    return .success(())
                } catch { return .failure(error) }
            }
            busy = nil
            if case .failure(let e) = result { status = e.message }
            await reload()
        }
    }

    private func apply(_ entries: [TypeLibraryCatalog.Entry]) {
        let program = model.program
        let refs = entries.map { TypeLibraryReference(name: $0.name, path: $0.kind == .file ? $0.path : nil) }
        busy = "Applying \(entries.count) librar\(entries.count == 1 ? "y" : "ies")…"
        Task {
            let result = await model.edits.perform("applyTypeLibraries") { () -> Result<String, SeeError> in
                do throws(SeeError) {
                    let r = try TypeArchive.forProgram(program).applyLibraries(refs)
                    return .success("\(r.signatures.count) signatures and \(r.globals.count) import pointers typed; \(r.skippedExisting) kept")
                } catch { return .failure(error) }
            }
            busy = nil
            switch result {
            case .success(let s): status = s; model.log("Type libraries: " + s)
            case .failure(let e): status = e.message
            }
            await reload()
        }
    }

    private func addFile() {
        let panel = NSOpenPanel()
        panel.message = "Choose a See type library (.seetil), e.g. one made with `see til build`."
        panel.allowedContentTypes = [UTType(filenameExtension: TypeLibraryFile.fileExtension) ?? .data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let e = try TypeLibraryCatalog.shared.register(file: url)
            toggle(Row(entry: e, loaded: false, fits: false), true)
        } catch let e as SeeError { status = e.message } catch { status = "\(error)" }
    }
}
