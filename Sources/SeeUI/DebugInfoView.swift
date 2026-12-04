import AppKit
import SwiftUI
import SeeCore
import SeeTools

/// Debug info browser for the current document, backed by the same registry as the CLI: DWARF
/// (`dwarf_*` tools) for Mach-O and ELF, the PDB (`pdb_*` tools) for PE binaries.
struct DebugInfoView: View {
    let model: DocumentModel

    private enum Tab: String, CaseIterable {
        case functions = "Functions", types = "Types"

        func tool(pdb: Bool) -> String {
            switch (self, pdb) {
            case (.functions, false): "dwarf_functions"
            case (.types, false): "dwarf_types"
            case (.functions, true): "pdb_symbols"
            case (.types, true): "pdb_types"
            }
        }
        func listKey(pdb: Bool) -> String { self == .functions ? (pdb ? "symbols" : "functions") : "types" }
    }

    /// PE binaries are described by a PDB rather than DWARF.
    private var isPDB: Bool { model.session.image.format == .pe }
    private var prefix: String { isPDB ? "pdb" : "dwarf" }

    private struct Request: Equatable {
        var path: String?
        var tab: Tab
        var filter: String
    }

    private struct SourceRequest: Equatable {
        var path: String?
        var address: Address?
    }

    private struct Row: Identifiable {
        var id: String
        var name: String
        var detail: String
        var address: Address?
    }

    @State private var dsymPath: String?
    @State private var tab: Tab = .functions
    @State private var filter = ""
    @State private var loadedRequest: Request?
    @State private var rows: [Row] = []
    @State private var selection: Row.ID?
    @State private var next: String?
    @State private var source = ""
    @State private var currentLocation: String?
    @State private var layout = ""
    @State private var error: String?
    @State private var feedback: String?
    @State private var busy = false

    private var request: Request { Request(path: dsymPath, tab: tab, filter: filter) }
    private var current: Bool { loadedRequest == request }

    var body: some View {
        VStack(spacing: 0) {
            ToolbarRow {
                Button(isPDB ? "Choose PDB…" : "Choose dSYM…", systemImage: "folder", action: chooseDSYM)
                if dsymPath != nil { Button("Use Automatic Source") { dsymPath = nil } }
                Spacer()
                Button("Apply Names") { apply("\(prefix)_apply", extra: ["limit": 0]) }
                    .disabled(source.isEmpty || busy || !model.status.isComplete)
            }
            .padding(8)
            if !source.isEmpty {
                Text(currentLocation ?? source).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 8)
                    .help(source)
            }
            HStack {
                Picker("Debug Info", selection: $tab) {
                    ForEach(Tab.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                TextField("Filter \(tab.rawValue.lowercased())", text: $filter)
                    .textFieldStyle(.roundedBorder)
            }
            .padding(8)
            Divider()
            if let error, current {
                ContentUnavailableView("Debug Info Unavailable", systemImage: "doc.text.magnifyingglass",
                                       description: Text(error))
            } else if !current {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if rows.isEmpty {
                ContentUnavailableView("No \(tab.rawValue) Found", systemImage: "magnifyingglass")
            } else {
                List(rows, selection: $selection) { row in
                    HStack {
                        Text(row.name).lineLimit(1)
                        Spacer()
                        Text(row.detail).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                    }
                    .tag(row.id)
                }
                if let next {
                    Button("Load More") {
                        let query = request
                        Task { await load(query, cursor: next) }
                    }
                    .disabled(busy).padding(6)
                }
                if tab == .types, let selection {
                    Divider()
                    ScrollView {
                        Text(layout).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(8)
                    }
                    .frame(minHeight: 90, idealHeight: 150, maxHeight: 220)
                    Button("Import Type") { apply("\(prefix)_import_type", extra: ["id": .string(selection)]) }
                        .disabled(busy || layout.isEmpty).padding(6)
                }
            }
            if let feedback {
                Divider()
                Text(feedback).font(.callout).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(8)
            }
        }
        .task(id: dsymPath) { await loadSource(dsymPath) }
        .task(id: SourceRequest(path: dsymPath, address: model.selection)) { await loadCurrentLocation() }
        .task(id: request) { await load(request) }
        .task(id: selection) { await selectRow() }
    }

    private func chooseDSYM() {
        let panel = NSOpenPanel()
        panel.message = isPDB ? "Choose the PDB file of this binary." : "Choose a dSYM bundle or the DWARF file inside it."
        panel.canChooseDirectories = !isPDB
        panel.treatsFilePackagesAsDirectories = false
        guard panel.runModal() == .OK else { return }
        dsymPath = panel.url?.path
    }

    private func call(_ tool: String, path: String?, extra: [String: JSONValue] = [:]) async throws(SeeError) -> ToolOutput {
        var args = extra
        args["binary_id"] = .string(model.session.id)
        if let path { args[isPDB ? "pdb_path" : "dsym_path"] = .string(path) }
        return try await AppModel.shared.registry.call(tool, arguments: args)
    }

    private func loadSource(_ path: String?) async {
        source = ""
        let extra: [String: JSONValue] = isPDB ? ["limit": 0] : ["counts": false, "limit": 0]
        guard let result = try? await call("\(prefix)_info", path: path, extra: extra),
              !Task.isCancelled, path == dsymPath else { return }
        source = result.structured[isPDB ? "pdb_path" : "path"]?.stringValue ?? result.summary
    }

    private func loadCurrentLocation() async {
        currentLocation = nil
        let path = dsymPath
        guard let address = model.selection else { return }
        try? await Task.sleep(for: .milliseconds(150))
        guard !Task.isCancelled,
              let result = try? await call(isPDB ? "pdb_line" : "source_line", path: path, extra: ["address": .string(address.hex)]),
              !Task.isCancelled, path == dsymPath, address == model.selection,
              isPDB || result.structured["found"]?.boolValue == true,
              let file = result.structured["file"]?.stringValue,
              let line = result.structured["line"]?.intValue else { return }
        currentLocation = "\((file as NSString).lastPathComponent):\(line) · \(address.hex)"
    }

    private func load(_ query: Request, cursor: String? = nil) async {
        if cursor == nil {
            selection = nil
            feedback = nil
            try? await Task.sleep(for: .milliseconds(150))
        }
        guard !Task.isCancelled, query == request else { return }
        var args: [String: JSONValue] = ["limit": 200]
        if !query.filter.isEmpty { args["filter"] = .string(query.filter) }
        let pdb = isPDB
        if query.tab == .functions { args["details"] = false }
        if pdb && query.tab == .functions { args["kind"] = "function" }
        if let cursor { args["cursor"] = .string(cursor); busy = true }
        defer { if cursor != nil { busy = false } }
        do {
            let result = try await call(query.tab.tool(pdb: pdb), path: query.path, extra: args)
            guard !Task.isCancelled, query == request else { return }
            let page = (result.structured[query.tab.listKey(pdb: pdb)]?.arrayValue ?? []).compactMap { value -> Row? in
                if query.tab == .types {
                    guard let id = value["id"]?.stringValue, let title = value["spelling"]?.stringValue else { return nil }
                    return Row(id: id, name: title, detail: value["kind"]?.stringValue ?? "")
                }
                if pdb {
                    guard let entry = value["address"]?.stringValue, let title = value["signature"]?.stringValue else { return nil }
                    return Row(id: entry, name: title, detail: value["module"]?.stringValue.map { ($0 as NSString).lastPathComponent } ?? entry,
                               address: UInt64(entry.dropFirst(2), radix: 16))
                }
                guard let id = value["die_offset"]?.stringValue, let title = value["signature"]?.stringValue else { return nil }
                let entry = value["entry"]?.stringValue
                let address = entry.flatMap { UInt64($0.dropFirst(2), radix: 16) }
                var detail = entry ?? ""
                if let file = value["decl_file"]?.stringValue, let line = value["decl_line"]?.intValue {
                    detail = "\((file as NSString).lastPathComponent):\(line)"
                }
                return Row(id: id, name: title, detail: detail, address: address)
            }
            rows = cursor == nil ? page : rows + page
            next = result.nextCursor
            error = nil
            loadedRequest = query
        } catch {
            guard !Task.isCancelled, query == request else { return }
            if cursor == nil {
                rows = []
                next = nil
                self.error = error.message
                loadedRequest = query
            } else {
                feedback = error.message
            }
        }
    }

    private func selectRow() async {
        layout = ""
        guard let selection, current, let row = rows.first(where: { $0.id == selection }) else { return }
        if tab == .functions {
            if let address = row.address { model.go(to: address) }
            return
        }
        let query = request
        do {
            let result = try await call("\(prefix)_types", path: query.path, extra: ["id": .string(selection)])
            guard !Task.isCancelled, query == request, self.selection == selection else { return }
            layout = result.structured["type"]?["layout"]?.stringValue ?? ""
        } catch {
            if !Task.isCancelled, query == request, self.selection == selection { feedback = error.message }
        }
    }

    private func apply(_ tool: String, extra: [String: JSONValue]) {
        let path = dsymPath
        busy = true
        feedback = nil
        Task {
            defer { busy = false }
            do throws(SeeError) {
                let result = try await call(tool, path: path, extra: extra)
                feedback = result.summary
            } catch {
                feedback = error.message
            }
        }
    }
}
