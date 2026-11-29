public import Foundation
public import SeeCore

/// Finds dSYM companions for a binary.
public enum DSYMLocator {
    /// Candidate DWARF files for `binary`, most likely first:
    /// `<binary>.dSYM/Contents/Resources/DWARF/<name>` and, inside an app/framework bundle,
    /// `<Bundle>.app.dSYM/...` next to the bundle.
    public static func candidates(for binary: URL) -> [URL] {
        let name = binary.lastPathComponent
        let dir = binary.deletingLastPathComponent()
        var out = [dir.appendingPathComponent("\(name).dSYM/Contents/Resources/DWARF/\(name)")]
        // Foo.app/Contents/MacOS/Foo → Foo.app.dSYM; Foo.framework/Versions/A/Foo → Foo.framework.dSYM
        var cur = dir
        for _ in 0..<4 {
            let ext = cur.pathExtension
            if ["app", "framework", "appex", "bundle", "xpc", "kext", "plugin"].contains(ext) {
                out.append(cur.deletingLastPathComponent().appendingPathComponent("\(cur.lastPathComponent).dSYM/Contents/Resources/DWARF/\(name)"))
                break
            }
            cur = cur.deletingLastPathComponent()
        }
        return out
    }

    /// The DWARF file for a user-supplied path: a `.dSYM` bundle (its `Contents/Resources/DWARF`
    /// entry matching `binaryName`, or the only entry) or a DWARF/Mach-O file directly.
    public static func dwarfFile(in url: URL, binaryName: String) throws(SeeError) -> URL {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else { throw .notFound("no dSYM at \(url.path)") }
        guard isDir.boolValue else { return url }
        let dwarfDir = url.appendingPathComponent("Contents/Resources/DWARF")
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: dwarfDir.path), !entries.isEmpty else {
            throw .notFound("\(url.path) is a directory without Contents/Resources/DWARF")
        }
        if entries.contains(binaryName) { return dwarfDir.appendingPathComponent(binaryName) }
        if entries.count == 1 { return dwarfDir.appendingPathComponent(entries[0]) }
        throw .invalidArgument(field: "dsym_path", message: "\(url.path) holds several DWARF files (\(entries.sorted().joined(separator: ", "))); pass the one you want")
    }
}
