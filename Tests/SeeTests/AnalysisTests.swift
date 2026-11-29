import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis

@Suite struct ConstantTrackerTests {
    @Test func adrpAddProducesDataReference() throws {
        let img = try Loader.load(url: URL(fileURLWithPath: "/bin/ls"), options: .init(architecture: .arm64e))
        let p = Program(id: "t", image: img, url: URL(fileURLWithPath: "/bin/ls"))
        // Locate an ADRP/ADD pair feeding getenv in main.
        let main = try #require(img.entryPoints.first?.address)
        try p.engines.withEngine { e in
            var cp = ConstantTracker(engine: e, image: img)
            var refs: [XRef] = []
            var a = main
            for _ in 0..<80 {
                guard let i = e.decode(at: a, text: true, pcode: true) else { break }
                cp.process(i, refs: &refs)
                a += UInt64(i.length)
            }
            #expect(refs.contains { $0.kind == .addressOf || $0.kind == .read || $0.kind == .write })
        }
    }
}
