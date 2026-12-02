import Foundation
import Testing
import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeUI

/// The navigation band's buckets: gap-free span layout, section kinds, and function/string overlays.
@Suite struct NavigationBandTests {
    static func section(_ name: String, _ address: Address, _ size: UInt64, _ kind: Section.Kind) -> Section {
        Section(segment: "__SEG", name: name, address: address, size: size, fileOffset: 0, kind: kind)
    }

    static func function(_ start: Address, _ size: Int, kind: FunctionInfo.Kind = .normal) -> FunctionInfo {
        FunctionInfo(address: start, kind: kind,
                     blocks: [BasicBlock(start: start, lengths: Array(repeating: 4, count: size / 4), successors: [])],
                     callees: [], isNoReturn: false, hasIndirectJumps: false, importName: nil)
    }

    @Test func mergesSpansAndDropsGaps() {
        let spans = NavigationBandMap.mergedSpans([0x5000..<0x5100, 0x1000..<0x1100, 0x1080..<0x1200])
        #expect(spans == [.init(start: 0x1000, length: 0x200, offset: 0),
                          .init(start: 0x5000, length: 0x100, offset: 0x200)])
    }

    @Test func bucketsFollowSectionsAndOverlays() {
        // Two mapped ranges with a large gap: code 0x1000..<0x1400, data 0x9000..<0x9400.
        let sections = [Self.section("__text", 0x1000, 0x300, .code),
                        Self.section("__stubs", 0x1300, 0x100, .symbolStubs),
                        Self.section("__const", 0x9000, 0x200, .constData),
                        Self.section("__objc_classlist", 0x9200, 0x100, .objcClassList),
                        Self.section("__bss", 0x9300, 0x100, .zeroFill)]
        let functions = [Self.function(0x1000, 0x200)]
        let strings = [StringLiteral(address: 0x9100, length: 0x100, encoding: .utf8, value: "", section: "__const")]
        let map = NavigationBandMap.build(mapped: [0x1000..<0x1400, 0x9000..<0x9400], sections: sections,
                                          functions: functions, strings: strings, bucketCount: 8)
        #expect(map.total == 0x800)
        #expect(map.buckets == [.function, .function, .unexplored, .imports,
                                .data, .strings, .metadata, .zeroFill])
        #expect(map.spanBoundaries == [0.5])
    }

    @Test func objcAndSwiftSectionsAreMetadataEvenWithStrings() {
        let sections = [Self.section("__objc_methlist", 0x1000, 0x100, .other),
                        Self.section("__objc_methname", 0x1100, 0x100, .objcMethodNames),
                        Self.section("__swift5_types", 0x1200, 0x100, .constData),
                        Self.section("__const", 0x1300, 0x100, .constData)]
        let strings = [StringLiteral(address: 0x1100, length: 0x100, encoding: .utf8, value: "", section: "__objc_methname")]
        let map = NavigationBandMap.build(mapped: [0x1000..<0x1400], sections: sections,
                                          functions: [], strings: strings, bucketCount: 4)
        #expect(map.buckets == [.metadata, .metadata, .metadata, .data])
    }

    @Test func mapsAddressesToFractionsAndBack() {
        let map = NavigationBandMap.build(mapped: [0x1000..<0x1400, 0x9000..<0x9400],
                                          sections: [], functions: [], strings: [], bucketCount: 4)
        #expect(map.buckets.allSatisfy { $0 == .unmapped })
        #expect(map.fraction(of: 0x1000) == 0)
        #expect(map.fraction(of: 0x9200) == 0.75)
        #expect(map.fraction(of: 0x5000) == nil)
        #expect(map.address(atFraction: 0) == 0x1000)
        #expect(map.address(atFraction: 0.5) == 0x9000)
        #expect(map.address(atFraction: 1) == 0x93ff)
    }

    @Test func smallImagesUseOneBucketPerByte() {
        let map = NavigationBandMap.build(mapped: [0x10..<0x14], sections: [Self.section("__text", 0x10, 4, .code)],
                                          functions: [], strings: [], bucketCount: 4096)
        #expect(map.buckets == [.unexplored, .unexplored, .unexplored, .unexplored])
    }
}

/// The hover label's marquee: rest, scroll to the end, rest, scroll back.
struct MarqueeTextTests {
    @Test func scrollsBackAndForthWithPauses() {
        func p(_ t: Double) -> CGFloat { MarqueeText.position(elapsed: t, overflow: 80, speed: 40, pause: 1) }
        #expect(p(0) == 0 && p(0.9) == 0)          // resting at the start
        #expect(p(2) == 40)                          // halfway along
        #expect(p(3.5) == 80)                        // resting at the end
        #expect(p(5) == 40)                          // halfway back
        #expect(p(6) == 0 && p(8) == 40)             // next cycle
        #expect(MarqueeText.position(elapsed: 5, overflow: 0, speed: 40, pause: 1) == 0)  // fits: never moves
    }
}
