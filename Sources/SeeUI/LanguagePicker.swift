public import AppKit
public import SwiftUI
import SeeCore
import SeeLoaders
import SeeSleigh
import SeeTools

/// Choose the SLEIGH language (and compiler spec, base address) for a raw binary, or to
/// override the language a loader would pick (File ▸ Open As…).
struct LanguagePickerView: View {
    let fileName: String
    /// Extra explanation under the title (e.g. what the base means for this file).
    var note: String? = nil
    /// The raw file, when its base can be detected (raw blobs; not HEX/S-record, whose records carry addresses).
    var fileURL: URL? = nil
    let onCancel: () -> Void
    let onOpen: (CPUArchitecture, Address) -> Void

    @State private var query = ""
    @State private var selection: String?
    @State private var compiler = ""
    @State private var baseText = "0x0"
    @State private var error: String?
    @State private var detecting = false
    @State private var candidates: [BaseDetector.Candidate] = []
    @State private var detectNote: String?

    private var registry: LanguageRegistry { .shared }
    private var filtered: [LanguageInfo] { registry.search(query) }
    private var selected: LanguageInfo? { selection.flatMap { registry.language($0) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Open “\(fileName)” as…").font(.headline)
            if let note { Text(note).font(.callout).foregroundStyle(.secondary) }
            TextField("Search languages (e.g. mips little, riscv 64, msp430)", text: $query)
                .textFieldStyle(.roundedBorder)
            List(filtered, selection: $selection) { l in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(l.id).font(.body.monospaced())
                        if let short = shortName(l) { Text(short).font(.caption).foregroundStyle(.secondary) }
                    }
                    Text(l.description).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                .tag(l.id)
            }
            .frame(minHeight: 280)
            HStack {
                Picker("Compiler", selection: $compiler) {
                    ForEach(selected?.compilers ?? [], id: \.id) { c in Text("\(c.name) (\(c.id))").tag(c.id) }
                }
                .disabled(selected == nil)
                .frame(maxWidth: 280)
                Spacer()
                Text("Base")
                TextField("0x0", text: $baseText).frame(width: 140).font(.body.monospaced())
                if fileURL != nil {
                    if candidates.isEmpty {
                        Button(detecting ? "Detecting…" : "Detect", action: detectBase)
                            .disabled(selected == nil || detecting)
                            .help("Rank base addresses from pointers to strings and prologues, and Cortex-M vector tables")
                    } else {
                        Menu("Detected") {
                            ForEach(candidates, id: \.base) { c in
                                Button("\(c.base.hex)  score \(c.score)\(c.vectorTable ? "  (vector table)" : "")") { baseText = c.base.hex }
                            }
                        }
                        .frame(width: 110)
                    }
                }
            }
            if let detectNote { Text(detectNote).font(.caption).foregroundStyle(.secondary) }
            if let error { Text(error).foregroundStyle(.red).font(.caption) }
            HStack {
                Text("\(filtered.count) languages").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel).keyboardShortcut(.cancelAction)
                Button("Open", action: open).keyboardShortcut(.defaultAction).disabled(selection == nil)
            }
        }
        .padding(16)
        .frame(minWidth: 560, minHeight: 460)
        .onChange(of: selection) { _, _ in
            compiler = selected?.defaultCompiler ?? ""
            candidates = []
            detectNote = nil
        }
    }

    /// Ranks bases for the selected processor off the main thread and fills in the best one.
    private func detectBase() {
        guard let l = selected, let url = fileURL else { return }
        let arch = CPUArchitecture(language: l.id)
        detecting = true
        Task.detached {
            let r = try? BaseDetector.detect(url: url, architecture: arch, limit: 8)
            await MainActor.run {
                detecting = false
                candidates = r?.candidates ?? []
                if let best = candidates.first {
                    baseText = best.base.hex
                    detectNote = "Best base \(best.base.hex): " + best.notes.joined(separator: "; ")
                } else {
                    detectNote = "No base found: no pointer lands on a string or prologue for this processor."
                }
            }
        }
    }

    private func shortName(_ l: LanguageInfo) -> String? {
        let a = CPUArchitecture(language: l.id)
        return a.isLanguageID ? nil : a.rawValue
    }

    private func open() {
        guard let l = selected else { return }
        guard let base = AddressParser.parse(baseText.isEmpty ? "0" : baseText) else { error = "Base must be a hex address."; return }
        do {
            let arch = try LanguageSelection.architecture(language: l.id, compiler: compiler.isEmpty ? nil : compiler)
            onOpen(arch, base)
        } catch {
            self.error = error.message
        }
    }
}

/// Presents the language picker and opens the chosen file as a document with those options.
public enum LanguagePicker {
    private static var windows: [NSWindow] = []

    /// File ▸ Open As…: choose a file, then its language.
    public static func openAs() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose a binary to open with a specific processor language"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        present(for: url)
    }

    /// Show the picker for `url`; on Open, load it as a document with the chosen language.
    public static func present(for url: URL) {
        var window: NSWindow?
        let view = LanguagePickerView(
            fileName: url.lastPathComponent,
            fileURL: url,
            onCancel: { close(window) },
            onOpen: { arch, base in
                close(window)
                SeeDocument.setPendingOptions(LoadOptions(architecture: arch, rawBase: base), for: url)
                NSDocumentController.shared.openDocument(withContentsOf: url, display: true) { _, _, error in
                    if let error { NSApp.presentError(error) }
                }
            })
        let host = NSHostingController(rootView: view)
        let w = NSWindow(contentViewController: host)
        w.title = "Choose Processor Language"
        w.styleMask = [.titled, .closable, .resizable]
        w.isReleasedWhenClosed = false
        w.center()
        window = w
        windows.append(w)
        w.makeKeyAndOrderFront(nil)
    }

    /// Ask modally for a language and base (Intel HEX / S-record opening, memory map tools).
    /// Returns nil when cancelled.
    static func runModal(fileName: String, note: String? = nil, title: String = "Choose Processor Language") -> (CPUArchitecture, Address)? {
        var result: (CPUArchitecture, Address)?
        var window: NSWindow?
        let view = LanguagePickerView(fileName: fileName, note: note,
                                      onCancel: { NSApp.stopModal() },
                                      onOpen: { arch, base in result = (arch, base); NSApp.stopModal() })
        let w = NSWindow(contentViewController: NSHostingController(rootView: view))
        w.title = title
        w.styleMask = [.titled, .resizable]
        w.isReleasedWhenClosed = false
        w.center()
        window = w
        NSApp.runModal(for: w)
        window?.orderOut(nil)
        return result
    }

    private static func close(_ w: NSWindow?) {
        guard let w else { return }
        w.close()
        windows.removeAll { $0 === w }
    }
}

/// Offers "Choose Language…" when a raw file is opened without one (NSError recovery).
final class LanguageRecoveryAttempter: NSObject {
    nonisolated let url: URL
    nonisolated init(url: URL) { self.url = url }

    @objc nonisolated override func attemptRecovery(fromError error: any Error, optionIndex recoveryOptionIndex: Int) -> Bool {
        guard recoveryOptionIndex == 0 else { return false }
        let url = self.url
        DispatchQueue.main.async { LanguagePicker.present(for: url) }
        return true
    }
}
