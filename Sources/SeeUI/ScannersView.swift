import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeAnalysis
import SeeTools

/// Scanners tool window (⌥⌘X): FindCrypt-style crypto constants and YARA rules. Scans run off
/// the main actor; clicking a hit navigates to it. See docs/yara.md and docs/analysis.md.
struct ScannersView: View {
    let model: DocumentModel
    @State private var tab: Tab = .crypto

    enum Tab: String, CaseIterable, Identifiable {
        case crypto = "Crypto Constants", yara = "YARA"
        var id: String { rawValue }
    }

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Scanner", selection: $tab) {
                ForEach(Tab.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(8)
            Divider()
            switch tab {
            case .crypto: CryptoScanPane(model: model)
            case .yara: YARAScanPane(model: model)
            }
        }
    }
}

// MARK: Crypto

struct CryptoScanPane: View {
    let model: DocumentModel
    @State private var hits: [CryptoHit] = []
    @State private var codeConstants = true
    @State private var lowConfidence = false
    @State private var busy = false
    @State private var scanned = false
    @State private var message = ""
    @State private var selection: CryptoHit.ID?

    var body: some View {
        VStack(spacing: 0) {
            ToolbarRow {
                Button("Scan", systemImage: "magnifyingglass") { scan() }.disabled(busy)
                Toggle("Constants in code", isOn: $codeConstants)
                Toggle("Low confidence", isOn: $lowConfidence)
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                Button("Label & Bookmark") { apply() }.disabled(hits.isEmpty || busy)
            }
            .padding(8)
            Table(hits, selection: $selection) {
                TableColumn("Address") { h in Text(h.address.hex).monospaced() }.width(min: 110, ideal: 130)
                TableColumn("Name") { h in Text(h.name) }.width(min: 110, ideal: 150)
                TableColumn("Algorithm") { h in Text(h.algorithm) }.width(min: 70, ideal: 100)
                TableColumn("Kind") { h in Text(h.kind) }.width(50)
                TableColumn("Endian") { h in Text(h.endianness) }.width(55)
                TableColumn("Section") { h in Text(h.section) }.width(min: 90, ideal: 130)
                TableColumn("Function") { h in Text(h.functionName ?? "") }
                TableColumn("Description") { h in Text(h.summary).foregroundStyle(h.confidence == "high" ? .primary : .secondary) }
            }
            .onChange(of: selection) { _, id in
                if let id, let h = hits.first(where: { $0.id == id }) { model.go(to: h.address) }
            }
            Divider()
            Text(message.isEmpty ? (scanned ? "No crypto constants found." : "Scan for AES, DES, SHA, MD5, CRC32, ChaCha, Blowfish, Base64 and zlib constants.") : message)
                .font(.callout).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading).padding(8)
        }
        .task { if !scanned { scan() } }
    }

    private func scan() {
        let program = model.session.program
        var opts = CryptoScanner.Options()
        opts.codeConstants = codeConstants
        opts.lowConfidence = lowConfidence
        busy = true
        Task {
            let found = await Self.run(program, opts)
            hits = found
            busy = false
            scanned = true
            let algos = Set(found.map(\.algorithm)).sorted().joined(separator: ", ")
            message = found.isEmpty ? "" : "\(found.count) hits: \(algos)"
        }
    }

    @concurrent nonisolated static func run(_ program: Program, _ opts: CryptoScanner.Options) async -> [CryptoHit] {
        CryptoAnalysis.scan(program, options: opts)
    }

    private func apply() {
        let r = CryptoAnalysis.apply(hits, to: model.session.program, recordUndo: true)
        message = "Added \(r.labels) labels and \(r.bookmarks) bookmarks tagged “\(CryptoAnalysis.bookmarkTag)” (one undo step)."
    }
}

// MARK: YARA

struct YARAScanPane: View {
    let model: DocumentModel
    @AppStorage("yaraRuleText") private var ruleText = """
    rule example
    {
        strings:
            $a = "http://" ascii wide nocase
            $b = { 55 48 89 E5 }
        condition:
            any of them
    }
    """
    @State private var ruleFiles: [URL] = []
    @State private var bundled: Set<String> = []
    @State private var mode: YARAImageScan.Mode = .file
    @State private var report: YARAImageScan.Report?
    @State private var busy = false
    @State private var message = ""
    @State private var selection: YARAImageScan.Hit.ID?

    private static let yarType = UTType(filenameExtension: "yar") ?? .plainText

    var body: some View {
        AdaptiveSplit(minFirst: CGSize(width: 340, height: 150), minSecond: CGSize(width: 380, height: 140),
                      across: 0.42, down: 0.5) {
            VStack(spacing: 0) {
                ToolbarRow {
                    Button("Open Rules…", systemImage: "folder") { openRules() }
                    if !ruleFiles.isEmpty {
                        Text(ruleFiles.map(\.lastPathComponent).joined(separator: ", ")).lineLimit(1).foregroundStyle(.secondary)
                        Button("Clear", systemImage: "xmark.circle") { ruleFiles = [] }.labelStyle(.iconOnly).buttonStyle(.borderless)
                    }
                    Menu("Bundled\(bundled.isEmpty ? "" : " (\(bundled.count))")") {
                        ForEach(YARABundledRules.sets) { set in
                            Toggle(isOn: Binding(get: { bundled.contains(set.name) },
                                                 set: { on in if on { bundled.insert(set.name) } else { bundled.remove(set.name) } })) {
                                Text("\(set.name) — \(set.summary)")
                            }
                        }
                    }
                    .fixedSize()
                    Spacer()
                    Picker("Scope", selection: $mode) {
                        Text("File").tag(YARAImageScan.Mode.file)
                        Text("Sections").tag(YARAImageScan.Mode.sections)
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                    .help("Scan the whole file, or each section separately")
                    if busy { ProgressView().controlSize(.small) }
                    Button("Scan") { scan() }.buttonStyle(.borderedProminent).disabled(busy).keyboardShortcut(.return, modifiers: .command)
                }
                .padding(8)
                TextEditor(text: $ruleText)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
            }
        } second: {
            VStack(spacing: 0) {
                Table(report?.hits ?? [], selection: $selection) {
                    TableColumn("Rule") { h in Text(h.rule) }.width(min: 100, ideal: 150)
                    TableColumn("String") { h in Text(h.identifier).monospaced() }.width(min: 50, ideal: 70)
                    TableColumn("Address") { h in Text(h.address?.hex ?? "—").monospaced() }.width(min: 100, ideal: 130)
                    TableColumn("File Offset") { h in Text(h.fileOffset.map { "0x" + String($0, radix: 16) } ?? "—").monospaced() }.width(min: 70, ideal: 90)
                    TableColumn("Section") { h in Text(h.section ?? "") }.width(min: 80, ideal: 120)
                    TableColumn("Function") { h in Text(h.functionName ?? "") }
                    TableColumn("Data") { h in Text(Self.preview(h.data)).monospaced().lineLimit(1) }
                }
                .onChange(of: selection) { _, id in
                    if let id, let a = report?.hits.first(where: { $0.id == id })?.address { model.go(to: a) }
                }
                Divider()
                Text(message).font(.callout).foregroundStyle(.secondary).lineLimit(3)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(8)
            }
        }
    }

    @concurrent nonisolated static func run(_ rules: YARARules, _ program: Program, _ request: YARAImageScan.Request) async -> YARAImageScan.Report {
        YARAImageScan.scan(rules, image: program.image, request: request) { a in
            guard let f = program.function(containing: a) else { return nil }
            return (f.address, program.name(at: f.address) ?? "sub_" + String(f.address, radix: 16))
        }
    }

    static func preview(_ b: [UInt8]) -> String {
        String(b.prefix(32).map { $0 >= 0x20 && $0 < 0x7f ? Character(UnicodeScalar($0)) : "·" })
    }

    private func openRules() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [Self.yarType, UTType(filenameExtension: "yara") ?? .plainText, .plainText]
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        ruleFiles = panel.urls
    }

    private func scan() {
        var sources: [(namespace: String, source: String)] = []
        var files: [String: URL] = [:]
        if !ruleText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { sources.append(("editor", ruleText)) }
        for url in ruleFiles {
            guard let s = try? String(contentsOf: url, encoding: .utf8) else { message = "Cannot read \(url.path)."; return }
            sources.append((url.deletingPathExtension().lastPathComponent, s))
            files[url.deletingPathExtension().lastPathComponent] = url
        }
        let rules: YARARules
        do throws(YARAError) {
            if !bundled.isEmpty { sources += try YARABundledRules.sources(bundled.sorted()) }
            guard !sources.isEmpty else { message = "Write rules, open a rule file or pick a bundled set."; return }
            rules = try YARARules.compile(sources, files: files)
        } catch {
            message = "Compile error: \(error.description)"
            return
        }
        let program = model.session.program
        let request = YARAImageScan.Request(mode: mode)
        busy = true
        Task {
            let r = await Self.run(rules, program, request)
            report = r
            busy = false
            let names = r.matches.map(\.rule)
            message = (names.isEmpty ? "No rule matched (\(r.rulesEvaluated) rules)." : "\(names.count) of \(r.rulesEvaluated) rules matched: \(names.joined(separator: ", ")).")
                + (r.warnings.isEmpty ? "" : " " + r.warnings.joined(separator: "; "))
        }
    }
}
