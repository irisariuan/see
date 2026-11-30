import Testing
@testable import SeeAnalysis
@testable import SeeLoaders
@testable import SeeUI

@MainActor
@Suite struct ListingIndexTests {
    @Test func mapsLargeCodeRangesWithoutExpandingRows() {
        let section = Section(segment: "__TEXT", name: "__text", address: 0x1003,
                              size: 80 * 1024 * 1024, fileOffset: 0, kind: .code)
        let index = ListingIndex(sections: [section], functions: [], fixedWidth: true)
        #expect(index.count == 5_242_881)
        #expect(index[0].length == 13)
        #expect(index[1].address == 0x1010)
        #expect(index[index.count - 1].length == 3)
        #expect(index.row(for: section.range.upperBound - 1) == index.count - 1)
    }

    @Test(arguments: [false, true])
    func mapsAddressesAcrossInstructionsAndGaps(fixedWidth: Bool) throws {
        let section = Section(segment: "__TEXT", name: "__text", address: 0x1000,
                              size: 512, fileOffset: 0, kind: .code)
        let lengths: [UInt8] = (0..<68).map { fixedWidth ? 4 : UInt8($0 % 5 + 1) }
        let block = BasicBlock(start: 0x1020, lengths: lengths, successors: [])
        let f = FunctionInfo(address: block.start, kind: .normal, blocks: [block], callees: [],
                             isNoReturn: false, hasIndirectJumps: false, importName: nil)
        let index = ListingIndex(sections: [section], functions: [f], fixedWidth: fixedWidth)
        #expect(index[2].kind == .blank)
        #expect(index[3].kind == .header)
        var address = block.start
        for (i, length) in lengths.enumerated() {
            let row = try #require(index.row(for: address + UInt64(length) - 1))
            #expect(row == i + 4)
            #expect(index[row].address == address)
            #expect(index[row].length == UInt16(length))
            address += UInt64(length)
        }
        let data = try #require(index.row(for: address))
        #expect(index[data].address == address)
        #expect(index[data].kind == .data)
    }
}
