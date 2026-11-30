import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeTools

/// Pure logic behind the hex view: patterns, search, decoding, copy formats, row mapping.
@Suite struct HexTests {
    // MARK: Patterns

    @Test func hexPatternParsing() {
        #expect(HexPattern.hex("48 8b ?? 05") == HexPattern(bytes: [0x48, 0x8b, 0, 0x05], mask: [true, true, false, true]))
        #expect(HexPattern.hex("488B??05") == HexPattern(bytes: [0x48, 0x8b, 0, 0x05], mask: [true, true, false, true]))
        #expect(HexPattern.hex("0x48, 0x8b ? 5") == HexPattern(bytes: [0x48, 0x8b, 0, 0x05], mask: [true, true, false, true]))
        #expect(HexPattern.hex("hello") == nil)
        #expect(HexPattern.hex("abc") == nil)
        #expect(HexPattern.hex("?? ??") == nil, "all-wildcard patterns are rejected")
        #expect(HexPattern.hex("") == nil)
    }

    @Test func autoModeFallsBackToText() {
        #expect(HexPattern.parse("dead beef", mode: .auto) == HexPattern(bytes: [0xde, 0xad, 0xbe, 0xef]))
        #expect(HexPattern.parse("hello", mode: .auto) == HexPattern(bytes: Array("hello".utf8)))
        #expect(HexPattern.parse("cafe", mode: .text) == HexPattern(bytes: Array("cafe".utf8)))
        #expect(HexPattern.parse("zz", mode: .hex) == nil)
        #expect(HexPattern.text("Hi", utf16: true).bytes == [0x48, 0, 0x69, 0])
    }

    // MARK: Search

    @Test func searchWithWildcards() {
        let data: [UInt8] = [0x00, 0x48, 0x8b, 0x10, 0x05, 0x48, 0x8b, 0x20, 0x05, 0x48, 0x8b, 0x30]
        let p = HexPattern.hex("48 8b ?? 05")!
        let hits = data.withUnsafeBytes { HexSearch.find(p, in: $0) }
        #expect(hits == [1, 5])
        let limited = data.withUnsafeBytes { HexSearch.find(p, in: $0, limit: 1) }
        #expect(limited == [1])
        let lead = HexPattern(bytes: [0, 0x05], mask: [false, true])
        #expect(data.withUnsafeBytes { HexSearch.find(lead, in: $0) } == [3, 7])
        let none = HexPattern.hex("ff ff")!
        #expect(data.withUnsafeBytes { HexSearch.find(none, in: $0) }.isEmpty)
    }

    @Test func nextAndPreviousMatchWrap() {
        let m: [Address] = [0x10, 0x20, 0x30]
        #expect(HexSearch.next(in: m, from: 0x00, forward: true) == 0)
        #expect(HexSearch.next(in: m, from: 0x10, forward: true) == 1)
        #expect(HexSearch.next(in: m, from: 0x30, forward: true) == 0)
        #expect(HexSearch.next(in: m, from: 0x20, forward: false) == 0)
        #expect(HexSearch.next(in: m, from: 0x10, forward: false) == 2)
        #expect(HexSearch.next(in: m, from: 0x25, forward: false) == 1)
        #expect(HexSearch.next(in: [], from: 0, forward: true) == nil)
        #expect(HexSearch.isInMatch(0x23, matches: m, length: 4))
        #expect(!HexSearch.isInMatch(0x24, matches: m, length: 4))
        #expect(!HexSearch.isInMatch(0x0f, matches: m, length: 4))
    }

    // MARK: Decoding

    @Test func integerDecoding() {
        let b: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x88]
        #expect(HexDecode.integer(b, as: UInt16.self, bigEndian: false) == 0x0201)
        #expect(HexDecode.integer(b, as: UInt16.self, bigEndian: true) == 0x0102)
        #expect(HexDecode.integer(b, as: UInt32.self, bigEndian: false) == 0x0403_0201)
        #expect(HexDecode.integer(b, as: UInt64.self, bigEndian: false) == 0x8807_0605_0403_0201)
        #expect(HexDecode.integer(b, as: Int64.self, bigEndian: false)! < 0)
        #expect(HexDecode.integer([0xff], as: Int8.self, bigEndian: false) == -1)
        #expect(HexDecode.integer([0xff, 0xfe], as: Int16.self, bigEndian: true) == -2)
        #expect(HexDecode.integer([0x01, 0x02], as: UInt32.self, bigEndian: false) == nil)
        let rows = HexDecode.integerRows([0xff, 0xff])
        #expect(rows.count == 8)
        #expect(rows[0].title == "int8" && rows[0].little == "-1")
        #expect(rows[3].title == "uint16" && rows[3].big == "65535")
        #expect(rows[4].little == nil)
    }

    @Test func floatAndStringDecoding() {
        let one = withUnsafeBytes(of: Float(1.5).bitPattern.littleEndian, Array.init)
        #expect(HexDecode.float32(one, bigEndian: false) == 1.5)
        #expect(HexDecode.float32(one.reversed(), bigEndian: true) == 1.5)
        let pi = withUnsafeBytes(of: Double.pi.bitPattern.littleEndian, Array.init)
        #expect(HexDecode.float64(pi, bigEndian: false) == .pi)
        #expect(HexDecode.cString(Array("hi\n".utf8) + [0, 0x41]) == "hi\\n")
        #expect(HexDecode.cString([0, 0x41]) == nil)
        #expect(HexDecode.utf16String([0x48, 0, 0x69, 0, 0, 0]) == "Hi")
        #expect(HexDecode.utf16String([0, 0x48, 0, 0x69], bigEndian: true) == "Hi")
        #expect(HexDecode.utf16String([0x23, 0x7f, 0x03, 0xd5, 0xfc, 0x6f]) == nil, "binary is not shown as UTF-16")
        #expect(HexDecode.cString([0x41, 0xff, 0x42, 0]) == "A\\xffB")
    }

    @Test func copyFormats() {
        let b: [UInt8] = [0x48, 0x69, 0x00, 0xff]
        #expect(HexCopyFormat.hex.format(b) == "48 69 00 ff")
        #expect(HexCopyFormat.ascii.format(b) == "Hi..")
        #expect(HexCopyFormat.cArray.format(b) == "unsigned char bytes[4] = {\n    0x48, 0x69, 0x00, 0xff\n};")
        let long = HexCopyFormat.cArray.format(Array(repeating: 0, count: 13))
        #expect(long.split(separator: "\n").count == 4)
    }

    // MARK: Ranges and rows

    @Test func rangeSetMerges() {
        let s = HexRangeSet([10..<20, 5..<8, 18..<25, 30..<30, 8..<9])
        #expect(s.ranges == [5..<9, 10..<25])
        #expect(s.contains(5) && s.contains(24) && !s.contains(9) && !s.contains(25))
        #expect(s.overlaps(0..<6) && !s.overlaps(25..<30))
    }

    static func seg(_ name: String, _ addr: Address, _ size: UInt64, file: UInt64? = nil) -> Segment {
        Segment(name: name, vmaddr: addr, vmsize: size, fileOffset: 0, fileSize: file ?? size, protection: [.read])
    }

    static func sec(_ seg: String, _ name: String, _ addr: Address, _ size: UInt64) -> Section {
        Section(segment: seg, name: name, address: addr, size: size, fileOffset: 0, kind: .data)
    }

    @Test func rowMappingAcrossSegmentGaps() {
        // __PAGEZERO skipped; A = 0x1000..0x1040 with a section 0x1008..0x1018; gap; B = 0x2000..0x2020.
        let layout = HexLayout(
            segments: [Self.seg("__PAGEZERO", 0, 0x1000, file: 0), Self.seg("A", 0x1000, 0x40), Self.seg("B", 0x2000, 0x20)],
            sections: [Self.sec("A", "s", 0x1008, 0x10)])
        // Rows: [A] , bytes 0x1000..0x1008 (1), [s], bytes 0x1008..0x1018 (2 rows), bytes 0x1018..0x1040 (3 rows),
        //       [gap], [B], bytes 0x2000..0x2020 (2 rows)
        #expect(layout.rowCount == 1 + 1 + 1 + 2 + 3 + 1 + 1 + 2)
        #expect(layout.row(0)?.kind == .segment(0))
        #expect(layout.segments[0].name == "A")
        #expect(layout.row(1) == HexRowInfo(kind: .bytes, address: 0x1000, visible: 0x1000..<0x1008))
        #expect(layout.row(2)?.kind == .section(0))
        #expect(layout.row(3) == HexRowInfo(kind: .bytes, address: 0x1000, visible: 0x1008..<0x1010))
        #expect(layout.row(4) == HexRowInfo(kind: .bytes, address: 0x1010, visible: 0x1010..<0x1018))
        #expect(layout.row(5) == HexRowInfo(kind: .bytes, address: 0x1010, visible: 0x1018..<0x1020))
        #expect(layout.row(8)?.kind == .gap(0x1040..<0x2000))
        #expect(layout.row(9)?.kind == .segment(1))
        #expect(layout.row(10)?.visible == 0x2000..<0x2010)
        #expect(layout.row(12) == nil)

        #expect(layout.rowIndex(for: 0x1000) == 1)
        #expect(layout.rowIndex(for: 0x100c) == 3)
        #expect(layout.rowIndex(for: 0x1018) == 5)
        #expect(layout.rowIndex(for: 0x103f) == 7)
        #expect(layout.rowIndex(for: 0x1040) == nil)
        #expect(layout.rowIndex(for: 0x2015) == 11)
        #expect(layout.rowIndex(for: 0x10) == nil, "page zero is not shown")

        #expect(layout.nearestMapped(0x1800, forward: true) == 0x2000)
        #expect(layout.nearestMapped(0x1800, forward: false) == 0x103f)
        #expect(layout.address(0x103e, offsetBy: 3) == 0x2001)
        #expect(layout.address(0x2001, offsetBy: -3) == 0x103e)
        #expect(layout.address(0x2010, offsetBy: 100) == 0x201f)
        #expect(layout.firstAddress == 0x1000 && layout.lastAddress == 0x201f)
        #expect(layout.bytesRow(from: 8, step: 1) == 10)
        #expect(layout.bytesRow(from: 8, step: -1) == 7)
    }

    @Test func largeImageLayoutIsCompact() {
        // 512 MiB segment: rows are computed, not stored.
        let layout = HexLayout(segments: [Self.seg("BIG", 0x1_0000_0000, 512 << 20)], sections: [])
        #expect(layout.rowCount == 1 + (512 << 20) / 16)
        let last = layout.rowIndex(for: 0x1_0000_0000 + (512 << 20) - 1)
        #expect(last == layout.rowCount - 1)
        #expect(layout.row(last!)?.address == 0x1_0000_0000 + (512 << 20) - 16)
    }

    @Test func realImageRowsRoundTrip() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"))
        let layout = HexLayout(image: img)
        #expect(layout.rowCount > 100)
        for seg in layout.segments {
            let a = seg.vmaddr + seg.vmsize / 2
            let r = try #require(layout.rowIndex(for: a))
            let row = try #require(layout.row(r))
            #expect(row.visible.contains(a))
        }
        let p = try #require(HexPattern.hex("cf fa ed fe"))
        let hits = HexSearch.findAll(p, image: img, limit: 10)
        #expect(hits.first == img.segments.first { $0.fileOffset == 0 && $0.fileSize > 0 }?.vmaddr)
    }
}
