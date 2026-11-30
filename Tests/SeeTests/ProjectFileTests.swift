import Testing
import Foundation
@testable import SeeCore
@testable import SeeAnalysis
@testable import SeeTools

/// `.seeproj` files: annotations plus undo/redo history, reopened in a fresh workspace.
@Suite(.serialized) struct ProjectFileTests {
    private func tempDir() -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-proj-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    @Test func saveAndReopenKeepsAnnotationsAndHistory() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let projectURL = dir.appendingPathComponent("ls.seeproj")

        let a = Address(0x1_0000_1000), b = Address(0x1_0000_2000)
        do {
            let ws = Workspace(projectsDirectory: dir.appendingPathComponent("auto"))
            let s = try ws.open(path: "/bin/ls", analyze: false)
            s.program.apply(.rename(a, "first"))
            s.program.apply(.comment(b, "note"))
            s.program.apply(.rename(b, "second"))
            s.program.undo()  // "second" moves to the redo stack
            try ws.saveProject(s.id, to: projectURL)
            try ws.close(s.id)
        }

        let ref = try ProjectStore.binaryReference(at: projectURL)
        #expect(ref.path == "/bin/ls")
        #expect(ref.key != nil)

        let ws = Workspace(projectsDirectory: dir.appendingPathComponent("auto2"))
        let s = try ws.openProject(at: projectURL.path, analyze: false)
        #expect(s.projectFile == projectURL.standardizedFileURL)
        #expect(s.program.userNames()[a] == "first")
        #expect(s.program.userNames()[b] == nil)
        #expect(s.program.comment(at: b) == "note")
        let h = s.program.history()
        #expect(h.undo.count == 2)
        #expect(h.redo.count == 1)

        // Redo and undo work on the restored stacks.
        s.program.redo()
        #expect(s.program.userNames()[b] == "second")
        s.program.undo(); s.program.undo()
        #expect(s.program.comment(at: b) == nil)
        #expect(s.program.userNames()[a] == "first")

        // Edits made after opening are saved into the project file itself.
        s.program.apply(.rename(a, "renamed"))
        try ws.close(s.id)
        let again = try Workspace(projectsDirectory: nil).openProject(at: projectURL.path, analyze: false)
        #expect(again.program.userNames()[a] == "renamed")
        #expect(again.program.history().undo.count == 2)  // "first" + "renamed"
        #expect(again.program.history().redo.isEmpty)
    }

    @Test func plainOpenIsSeparateFromProjectSession() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let ws = Workspace(projectsDirectory: dir.appendingPathComponent("auto"))
        let plain = try ws.open(path: "/bin/ls", analyze: false)
        let projectURL = dir.appendingPathComponent("ls.seeproj")
        try ws.saveProject(plain.id, to: projectURL)
        let project = try ws.openProject(at: projectURL.path, analyze: false)
        #expect(project !== plain)
        #expect(try ws.openProject(at: projectURL.path, analyze: false) === project)
        #expect(try ws.open(path: "/bin/ls", analyze: false) === plain)
    }

    @Test func projectWithoutBinaryReferenceIsRejected() throws {
        let dir = tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("empty.seeproj")
        _ = try ProjectStore(url: url)
        #expect(throws: SeeError.self) { _ = try Workspace(projectsDirectory: nil).openProject(at: url.path, analyze: false) }
    }
}
