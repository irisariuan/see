import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis

/// Shared-cache gaps closed in docs/shared-cache.md. The system-cache tests are skipped when
/// this machine has no cache; the slide-info and x86_64 scan tests use synthetic bytes.
@Suite(.serialized) struct SharedCacheGapTests {
    static let cacheURL = DyldSharedCache.systemCacheURL

    @Test(.enabled(if: cacheURL != nil)) func preoptimizedObjCTables() throws {
        let c = try DyldSharedCache.open()
        let counts = c.objcPreoptimizedCounts
        #expect(counts.selectors > 10_000)
        #expect(counts.classes > 1_000)
        #expect(counts.protocols > 100)
        let sels = c.objcPreoptimizedSelectors()
        #expect(sels["alloc"] != nil)
        #expect(sels["initWithFrame:"] != nil)
        let ns = c.objcPreoptimizedClasses(named: "NSObject")
        #expect(ns.contains { $0.image.map { c.images[$0].path.hasSuffix("libobjc.A.dylib") } == true })
        let p = c.objcPreoptimizedProtocols(named: "NSCopying")
        #expect(!p.isEmpty)
        #expect(Set(p.map(\.address)).count == p.count) // duplicates are folded
    }

    @Test(.enabled(if: cacheURL != nil)) func foreignConstantsAndProperties() throws {
        let c = try DyldSharedCache.open()
        let (img, r) = try c.loadImageWithReport(try c.findImage("Foundation"))
        #expect(r.foreignCFStrings > 0)
        #expect(r.foreignCStrings > 0)
        #expect(img.objc.classes.contains { !$0.properties.isEmpty })
        let strings = StringFinder.find(in: img)
        let foreignCF = strings.filter { $0.section.hasPrefix("__CACHE_CFSTR") && $0.encoding == .cfstring }
        #expect(!foreignCF.isEmpty)
        #expect(foreignCF.contains { !$0.value.isEmpty })
        #expect(img.segments.contains { $0.name.hasPrefix("__CACHE_CONST") })
    }

    @Test func slideInfoV1AndV4() throws {
        // v1: version, toc_offset, toc_count, entries_offset, entries_count, entries_size; toc[0] = 0,
        // entry 0 marks words 1 and 3 (byte 0 bits 1 and 3).
        var v1 = [UInt8](repeating: 0, count: 0x100)
        func put32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) { for i in 0..<4 { b[o + i] = UInt8((v >> (8 * UInt32(i))) & 0xff) } }
        func put64(_ b: inout [UInt8], _ o: Int, _ v: UInt64) { for i in 0..<8 { b[o + i] = UInt8((v >> (8 * UInt64(i))) & 0xff) } }
        put32(&v1, 0, 1); put32(&v1, 4, 24); put32(&v1, 8, 1); put32(&v1, 12, 32); put32(&v1, 16, 1); put32(&v1, 20, 128)
        v1[32] = 0b1010
        // page data follows at 0x100 in the same file
        var page = [UInt8](repeating: 0, count: 4096)
        put32(&page, 4, 0x1234_5678); put32(&page, 12, 0x2000_0000)
        let url1 = FileManager.default.temporaryDirectory.appendingPathComponent("slide-v1-\(UUID().uuidString)")
        try Data(v1 + page).write(to: url1)
        defer { try? FileManager.default.removeItem(at: url1) }
        let f1 = try MappedFile(url: url1)
        let s1 = try #require(SlideInfo.parse(file: f1, offset: 0, size: 0x100))
        #expect(s1.version == 1)
        var hits: [(Int, UInt64)] = []
        s1.walkPage(file: f1, page: 0, pageFileOffset: 0x100, pointerSize: 4) { hits.append(($0, $1)) }
        #expect(hits.map(\.0) == [4, 12])
        #expect(hits.map(\.1) == [0x1234_5678, 0x2000_0000])

        // v4: version, page_size, page_starts_offset, page_starts_count, extras_offset, extras_count,
        // delta_mask, value_add. Chain at word 1: delta 2 words to word 3, which ends the chain.
        var v4 = [UInt8](repeating: 0, count: 0x40)
        put32(&v4, 0, 4); put32(&v4, 4, 4096); put32(&v4, 8, 40); put32(&v4, 12, 1); put32(&v4, 16, 42); put32(&v4, 20, 0)
        let mask: UInt64 = 0xC000_0000
        put64(&v4, 24, mask); put64(&v4, 32, 0x1_0000)
        v4[40] = 1; v4[41] = 0 // page start = word 1
        var page4 = [UInt8](repeating: 0, count: 4096)
        // delta field holds bytes >> 2 shifted to the mask: delta of 8 bytes → (8 >> 2) << 30
        put32(&page4, 4, UInt32((2 << 30) & 0xC000_0000) | 0x0002_0000)
        put32(&page4, 12, 0x0000_0042) // small positive integer: not a pointer
        let url4 = FileManager.default.temporaryDirectory.appendingPathComponent("slide-v4-\(UUID().uuidString)")
        try Data(v4 + page4).write(to: url4)
        defer { try? FileManager.default.removeItem(at: url4) }
        let f4 = try MappedFile(url: url4)
        let s4 = try #require(SlideInfo.parse(file: f4, offset: 0, size: 0x40))
        #expect(s4.version == 4)
        var hits4: [(Int, UInt64)] = []
        s4.walkPage(file: f4, page: 0, pageFileOffset: 0x40, pointerSize: 4) { hits4.append(($0, $1)) }
        #expect(hits4.map(\.0) == [4])
        #expect(hits4.first?.1 == 0x3_0000)
        #expect(s4.isV4Integer(0x42))
        #expect(s4.decode(0x3fff_fff0) == 0xffff_fff0) // small negative integer
    }

    @Test func x86_64CodeScan() {
        // call rel32 out of the image, jmp [rip+disp32], mov rax,[rip+disp32], lea rdi,[rip+disp32]
        let base: Address = 0x1000
        var code: [UInt8] = [0xe8] + le32(0x10_0000 - 5)          // call 0x101000
        code += [0xff, 0x25] + le32(0x20_0000 - 11)                // jmp [0x201000]
        code += [0x48, 0x8b, 0x05] + le32(0x30_0000 - 18)          // mov rax, [0x301000]
        code += [0x48, 0x8d, 0x3d] + le32(0x40_0000 - 25)          // lea rdi, [0x401000]
        var branches = Set<Address>(), slots = Set<Address>(), refs = Set<Address>()
        code.withUnsafeBytes { b in
            scanX86_64(b, base: base, inImage: { $0 >= base && $0 < base + 0x100 }, branches: &branches, slots: &slots, refs: &refs)
        }
        #expect(branches.contains(0x10_1000))
        #expect(slots.contains(0x20_1000))
        #expect(slots.contains(0x30_1000))
        #expect(refs.contains(0x40_1000))
    }

    private func le32(_ v: Int) -> [UInt8] {
        let u = UInt32(truncatingIfNeeded: v)
        return (0..<4).map { UInt8((u >> (8 * UInt32($0))) & 0xff) }
    }
}
