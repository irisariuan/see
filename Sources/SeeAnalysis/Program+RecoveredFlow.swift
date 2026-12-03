public import SeeCore

extension Program {
    /// Replace the blocks of the function at `entry` with `blocks` (a CFG grown from targets of
    /// indirect jumps that a later analysis resolved, e.g. SeeSymbolic's value-set analysis) and
    /// add `references`. Returns false when there is no function at `entry`. Like `addXRefs`,
    /// this is an analysis result, not an undoable user edit.
    @discardableResult
    public func replaceFunctionBlocks(_ entry: Address, blocks: [BasicBlock], references: [XRef]) -> Bool {
        guard var f = function(at: entry), !blocks.isEmpty else { return false }
        f.blocks = blocks.sorted { $0.start < $1.start }
        commitFunctions([f])
        addXRefs(references)
        return true
    }
}
