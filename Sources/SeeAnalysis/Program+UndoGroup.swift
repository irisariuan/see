public import SeeCore
import Foundation

extension Program {
    /// Number of entries on the undo stack (pass it to `groupUndo(since:anchor:)`).
    public var undoDepth: Int { state.withLock { $0.undo.count } }

    /// Collapse every undo entry pushed since the stack held `depth` entries into one batch
    /// step, so a multi-part operation (an analysis import touching names, types and data
    /// items) is undone with a single Undo. Returns false when nothing was pushed.
    @discardableResult
    public func groupUndo(since depth: Int, anchor: Address) -> Bool {
        let rev: Int? = state.withLock { s in
            guard s.undo.count > depth + 1 else { return nil }
            let inverses = Array(s.undo[depth...])
            // Applying the batch undoes the newest step first.
            guard let payload = try? JSONEncoder().encode(Array(inverses.reversed())) else { return nil }
            s.undo.removeSubrange(depth...)
            s.undo.append(.external(domain: Program.batchEditDomain, address: anchor, payload: payload))
            s.historyRevision += 1
            s.annotationRevision += 1
            s.revision += 1
            return s.annotationRevision
        }
        guard let rev else { return false }
        // Lets the project store persist the regrouped history.
        notify(.annotations(revision: rev, addresses: []))
        return true
    }
}
