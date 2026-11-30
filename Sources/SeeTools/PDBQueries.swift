public import SeeCore
import SeePDB
import Foundation

/// Synchronous PDB facade for the app (mirrors `DebugInfoQueries`): calls skip the tool
/// registry so they do not show as agent activity. Run off the main actor.
public enum PDBQueries {
    public struct Result: Sendable {
        public var pdbPath: String
        public var matches: Bool?
        public var functionsRenamed: Int
        public var globalsRenamed: Int
        public var alreadyNamed: Int
        public var types: Int
    }

    /// Loads the PDB (`pdbPath`, or the one found next to the binary) and names unnamed
    /// functions and globals, each rename one undoable edit. Throws on a GUID/age mismatch
    /// unless `allowMismatch`.
    public static func apply(_ s: Session, pdbPath: String?, allowMismatch: Bool = false) throws(SeeError) -> Result {
        let info = try PDBTools.info(s, pdbPath: pdbPath, allowMismatch: allowMismatch)
        let r = PDBImporter(info: info).apply(to: s.program, options: .init(maxItems: 0))
        return Result(pdbPath: info.origin.path, matches: info.origin.matches,
                      functionsRenamed: r.functionsRenamed, globalsRenamed: r.globalsRenamed,
                      alreadyNamed: r.functionsAlreadyNamed + r.globalsAlreadyNamed, types: info.types.count)
    }
}
