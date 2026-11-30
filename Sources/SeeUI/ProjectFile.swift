import AppKit
import UniformTypeIdentifiers
import SeeCore
import SeeTools

// MARK: Project files (.seeproj)

extension UTType {
    /// See project: annotations, patches, types and undo/redo history for one binary (SQLite).
    nonisolated static let seeProject = UTType(exportedAs: "dev.see.project", conformingTo: .data)
}

extension DocumentModel {
    /// File ▸ Save Project As…: writes a `.seeproj` with every annotation and the undo/redo
    /// history. Opening that file later restores both, and keeps saving into it.
    func saveProjectAs() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.seeProject]
        panel.canCreateDirectories = true
        panel.message = "The project keeps your names, comments, bookmarks, types, patches and undo history."
        let base = (session.projectFile ?? session.program.url).deletingPathExtension().lastPathComponent
        panel.nameFieldStringValue = base + ".seeproj"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let id = session.id
        Task {
            // Save after the edits already queued, so the file holds them too.
            await edits.drain()
            let result = await Background.run("saveProject") { () -> Result<Void, SeeError> in
                do throws(SeeError) { try AppModel.documentWorkspace.saveProject(id, to: url); return .success(()) }
                catch { return .failure(error) }
            }
            switch result {
            case .success:
                log("Saved project to \(url.lastPathComponent)")
                NSDocumentController.shared.noteNewRecentDocumentURL(url)
            case .failure(let e):
                log("Could not save project: \(e.message)", isError: true)
                presentError("Could Not Save Project", e.message)
            }
        }
    }
}
