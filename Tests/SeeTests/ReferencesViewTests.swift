import Testing
import AppKit
import SeeCore
@testable import SeeAnalysis
@testable import SeeUI

/// The reference peek shows a window of instructions around the referencing one.
@Suite struct ReferencesViewTests {
    /// Two out-of-order blocks of 4-byte instructions: 0x1000..<0x1010 and 0x2000..<0x2008.
    static let function = FunctionInfo(
        address: 0x1000, kind: .normal,
        blocks: [BasicBlock(start: 0x2000, lengths: [4, 4], successors: []),
                 BasicBlock(start: 0x1000, lengths: [4, 4, 4, 4], successors: [0x2000])],
        callees: [], isNoReturn: false, hasIndirectJumps: false, importName: nil)

    @Test func centersOnReferencingInstruction() {
        let lines = ReferencePreview.contextAddresses(around: 0x100c, in: Self.function, radius: 1)
        #expect(lines == [0x1008, 0x100c, 0x2000])
    }

    @Test func addressInsideInstructionUsesItsStart() {
        let lines = ReferencePreview.contextAddresses(around: 0x1006, in: Self.function, radius: 1)
        #expect(lines == [0x1000, 0x1004, 0x1008])
    }

    @Test func clampsAtFunctionEdges() {
        #expect(ReferencePreview.contextAddresses(around: 0x1000, in: Self.function, radius: 2) == [0x1000, 0x1004, 0x1008])
        #expect(ReferencePreview.contextAddresses(around: 0x2004, in: Self.function, radius: 2) == [0x100c, 0x2000, 0x2004])
    }

    @Test func emptyFunctionHasNoLines() {
        var f = Self.function
        f.blocks = []
        #expect(ReferencePreview.contextAddresses(around: 0x1000, in: f, radius: 3).isEmpty)
    }

    @MainActor @Test func forceClickStageFiresOncePerPress() {
        var stage = ForceClick.Stage()
        // Stage sequence of two presses: light, deep, held deep, light, released, deep again.
        let fired = [1, 2, 2, 1, 0, 2].map { stage.isForceClick(stage: $0) }
        #expect(fired == [false, true, false, false, false, true])
    }
}
