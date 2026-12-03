import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeTools

/// File → Import Analysis… / Export Analysis… (docs/interop.md).
extension DocumentModel {
    func chooseAnalysisImport() {
        let panel = NSOpenPanel()
        panel.message = "Choose a Ghidra XML export, IDC script, IDA database (.idb/.i64) or Binary Ninja database (.bndb)."
        panel.prompt = "Import"
        panel.allowsOtherFileTypes = true
        panel.allowedContentTypes = ["xml", "idc", "idb", "i64", "bndb"].compactMap { UTType(filenameExtension: $0) }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        importAnalysis(from: url)
    }

    func importAnalysis(from url: URL) {
        let program = self.program
        log("Importing analysis from \(url.lastPathComponent)…")
        Task {
            let result = await edits.perform("importAnalysis") { () -> Result<InteropApplyResult, SeeError> in
                do throws(SeeError) { return .success(try Interop.importAnalysis(from: url, into: program)) } catch { return .failure(error) }
            }
            switch result {
            case .success(let r):
                log(r.summary)
                for w in r.warnings.prefix(20) { log(w, isError: true) }
                if r.functionsCreated > 0 { refreshFunctions() }
            case .failure(let e):
                presentError("Could Not Import Analysis", e.message)
            }
        }
    }

    func chooseAnalysisExport() {
        let panel = NSSavePanel()
        panel.message = "Export the analysis for another tool. The format follows the extension."
        panel.prompt = "Export"
        let formats = InteropFormat.allCases.filter(\.canExport)
        let popup = NSPopUpButton(frame: .zero, pullsDown: false)
        popup.addItems(withTitles: formats.map { "\($0.title) (.\($0.fileExtension))" })
        popup.sizeToFit()
        let base = program.url.deletingPathExtension().lastPathComponent
        panel.nameFieldStringValue = base + "." + formats[0].fileExtension
        panel.accessoryView = popup
        let handler = FormatPopupHandler(panel: panel, formats: formats, base: base)
        popup.target = handler
        popup.action = #selector(FormatPopupHandler.changed(_:))
        let response = withExtendedLifetime(handler) { panel.runModal() }
        guard response == .OK, let url = panel.url else { return }
        let format = InteropFormat.exportFormat(forExtension: url.pathExtension) ?? formats[popup.indexOfSelectedItem]
        let program = self.program
        log("Exporting \(format.title) to \(url.lastPathComponent)…")
        Task {
            let result = await Background.run("exportAnalysis") { () -> Result<[String: Int], SeeError> in
                do throws(SeeError) { return .success(try Interop.exportAnalysis(program, to: url, format: format)) } catch { return .failure(error) }
            }
            switch result {
            case .success(let counts):
                let detail = counts.sorted { $0.key < $1.key }.filter { $0.value > 0 }.map { "\($0.value) \($0.key.replacingOccurrences(of: "_", with: " "))" }
                log("Exported \(format.title) to \(url.path): \(detail.joined(separator: ", "))")
            case .failure(let e):
                presentError("Could Not Export Analysis", e.message)
            }
        }
    }
}

/// Keeps the save panel's file extension in step with the format popup.
private final class FormatPopupHandler: NSObject {
    weak var panel: NSSavePanel?
    let formats: [InteropFormat]
    let base: String
    init(panel: NSSavePanel, formats: [InteropFormat], base: String) {
        self.panel = panel; self.formats = formats; self.base = base
    }
    @objc func changed(_ sender: NSPopUpButton) {
        guard let panel, formats.indices.contains(sender.indexOfSelectedItem) else { return }
        let name = (panel.nameFieldStringValue as NSString).deletingPathExtension
        panel.nameFieldStringValue = (name.isEmpty ? base : name) + "." + formats[sender.indexOfSelectedItem].fileExtension
    }
}
