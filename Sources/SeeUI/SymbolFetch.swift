import SwiftUI
import SeeCore
import SeeLoaders
import SeePDB
import SeeTools
import Synchronization

/// Progress of a symbol-server download, shown in the debug-info banner.
struct SymbolFetchStatus: Equatable {
    var text: String
    var fraction: Double?
}

extension DocumentModel {
    /// Fetch Symbols from Servers: looks up the binary's PDB (PE) or debug info (ELF) in the
    /// cache and on the enabled servers, then applies it. `automatic` is the on-open fetch: it
    /// stays quiet when nothing is configured or the server has nothing.
    func fetchSymbols(automatic: Bool = false) {
        let settings = SymbolServerSettings.load()
        let session = self.session
        let program = self.program
        guard let request = SymbolRequest.forImage(program.image) else {
            if !automatic {
                presentError("No Symbols to Fetch", program.image.format == .pe || program.image.format == .elf
                             ? "\(program.url.lastPathComponent) has no \(program.image.format == .pe ? "CodeView record naming a PDB" : "GNU build id")."
                             : "Symbol servers serve PE (PDB) and ELF (debuginfod) binaries.")
            }
            return
        }
        let servers = SymbolFetchQueries.servers(for: request)
        if automatic && (!settings.fetchOnOpen || servers.isEmpty) { return }
        m6.symbolFetch = SymbolFetchStatus(text: "Looking for \(request)…", fraction: nil)
        m6.symbolJob.start(priority: .utility) { [weak self] isCurrent in
            let throttle = Mutex<Int64>(-1)
            guard let m6 = self?.m6 else { return }
            let result: Result<SymbolFetchResult, SeeError>
            do throws(SeeError) {
                result = .success(try await SymbolFetchQueries.fetch(session, servers: servers) { p in
                    // Report about every 1% (or 1 MiB without a known size).
                    let step = max(Int64(1 << 20), (p.total ?? 0) / 100)
                    let report = throttle.withLock { last -> Bool in
                        guard last < 0 || p.bytes - last >= step || p.bytes == p.total else { return false }
                        last = p.bytes
                        return true
                    }
                    guard report else { return }
                    let host = URL(string: p.url)?.host ?? "local store"
                    let text = "Downloading \(p.request) from \(host) — \(ByteCountFormatter.string(fromByteCount: p.bytes, countStyle: .file))"
                    Task { @MainActor in
                        guard isCurrent() else { return }
                        m6.symbolFetch = SymbolFetchStatus(text: text, fraction: p.fraction)
                    }
                })
            } catch {
                result = .failure(error)
            }
            guard isCurrent(), let self else { return }
            switch result {
            case .failure(let e):
                self.m6.symbolFetch = nil
                if automatic, case .notFound = e {
                    self.log("Symbol servers: \(e.message)")
                } else if automatic, case .capabilityUnavailable = e {
                    return
                } else {
                    self.presentError("Could Not Fetch Symbols", e.message)
                }
            case .success(let r):
                self.log(r.fromCache ? "Found \(request) in the symbol cache" : "Downloaded \(request) from \(r.source)")
                self.m6.symbolFetch = SymbolFetchStatus(text: "Waiting for analysis to apply \((r.path as NSString).lastPathComponent)…", fraction: nil)
                _ = await Workspace.waitForAnalysis(program, timeout: 3600)
                guard isCurrent() else { return }
                self.m6.symbolFetch = SymbolFetchStatus(text: "Applying \((r.path as NSString).lastPathComponent)…", fraction: nil)
                let applied = await self.edits.perform("applyFetchedSymbols") { () -> Result<SymbolFetchQueries.Applied, SeeError> in
                    do throws(SeeError) { return .success(try SymbolFetchQueries.apply(session, path: r.path)) } catch { return .failure(error) }
                }
                guard isCurrent() else { return }
                self.m6.symbolFetch = nil
                switch applied {
                case .success(let a):
                    self.log("Symbols: \(a.summary)")
                    if program.image.format == .elf {
                        self.m6.debugPath = r.path
                        self.m6.debugSummary = await EngineAsync.debugSummary(session, dsymPath: r.path)
                    }
                case .failure(let e):
                    self.presentError("Could Not Apply Fetched Symbols", e.message)
                }
            }
        }
    }

    /// The on-open fetch: only when a server is enabled and no matching symbols sit next to
    /// (or inside) the binary.
    func autoFetchSymbols(localSources: [DebugInfoQueries.SymbolSource]) {
        let settings = SymbolServerSettings.load()
        guard settings.isEnabled, settings.fetchOnOpen else { return }
        let image = program.image
        switch image.format {
        case .elf:
            guard localSources.isEmpty else { return }
        case .pe:
            let url = program.url
            let local = PDBLocator.candidates(for: url, codeView: PELoader.debugHeaders(file: image.file)?.codeView, symbolStores: [])
            guard !local.contains(where: { FileManager.default.fileExists(atPath: $0.path) }) else { return }
        default:
            return
        }
        fetchSymbols(automatic: true)
    }
}

/// Download progress row shown above the document while symbols are fetched.
struct SymbolFetchRow: View {
    var status: SymbolFetchStatus
    var cancel: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.down.circle").foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 3) {
                Text(status.text).font(.callout).lineLimit(1).truncationMode(.middle)
                if let f = status.fraction { ProgressView(value: f).controlSize(.small) }
            }
            if status.fraction == nil { ProgressView().controlSize(.small) }
            Spacer()
            Button("Cancel", action: cancel).buttonStyle(.glass)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Color(nsColor: .windowBackgroundColor))
        .overlay(alignment: .bottom) { Divider() }
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Settings ▸ Symbols

struct SymbolSettings: View {
    @State private var settings = SymbolServerSettings.load()
    @AppStorage(SymbolCache.directoryDefaultsKey) private var cacheDirectory = ""
    @State private var symbolPath = ""
    @State private var cacheSize: Int64?

    var body: some View {
        Form {
            Section {
                ForEach($settings.servers) { $server in
                    HStack {
                        Toggle("", isOn: $server.enabled).labelsHidden()
                        Picker("", selection: $server.kind) {
                            Text("Symbol server").tag(SymbolServer.Kind.symsrv)
                            Text("debuginfod").tag(SymbolServer.Kind.debuginfod)
                        }
                        .labelsHidden().fixedSize()
                        TextField("URL or directory", text: $server.url).textFieldStyle(.roundedBorder)
                        Button { settings.servers.removeAll { $0.id == server.id } } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless).help("Remove")
                    }
                }
                HStack {
                    Button("Add Symbol Server") { settings.servers.append(SymbolServer(kind: .symsrv, url: "", enabled: false)) }
                    Button("Add debuginfod Server") { settings.servers.append(SymbolServer(kind: .debuginfod, url: "", enabled: false)) }
                }
                HStack {
                    TextField("_NT_SYMBOL_PATH (srv*cache*url;…)", text: $symbolPath).textFieldStyle(.roundedBorder)
                    Button("Add") {
                        settings.servers += SymbolPath.parse(symbolPath).map { var s = $0; s.enabled = false; return s }
                        symbolPath = ""
                    }
                    .disabled(SymbolPath.parse(symbolPath).isEmpty)
                }
                Toggle("Fetch and apply symbols when opening a binary", isOn: $settings.fetchOnOpen)
            } header: {
                Text("Servers")
            } footer: {
                Text("Nothing is requested until you turn a server on. Requests name the PDB file and its GUID (PE) or the build id (ELF). Symbol servers serve PE binaries; debuginfod serves ELF.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Cache") {
                TextField("Cache folder", text: $cacheDirectory, prompt: Text(SymbolCache.defaultDirectory.path))
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Text(cacheSize.map { "Using \(ByteCountFormatter.string(fromByteCount: $0, countStyle: .file))" } ?? "Measuring…")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Clear Cache") {
                        try? SymbolCache.clear()
                        measure()
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onChange(of: settings) { _, s in s.save() }
        .onAppear { measure() }
        .onChange(of: cacheDirectory) { measure() }
    }

    private func measure() {
        cacheSize = nil
        Task {
            let size = await Background.run("symbolCacheSize") { SymbolCache.size() }
            cacheSize = size
        }
    }
}
