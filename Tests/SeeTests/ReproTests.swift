import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis
@testable import SeeDecompiler

@Suite struct ReproTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["SEE_REPRO"] != nil)) func sequentialDyld() throws {
        let path = "/usr/lib/dyld"
        let img = try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: .arm64e))
        let p = Program(id: "t", image: img, url: URL(fileURLWithPath: path))
        Analyzer(program: p).run()
        let backend = GhidraBackend(program: p, maxWorkers: 1)
        let only = ProcessInfo.processInfo.environment["SEE_REPRO"].flatMap { $0.isEmpty ? nil : $0 }
        var list = p.functions().filter { $0.kind == .normal }.map(\.address)
        if let only { list = only.split(separator: ",").compactMap { AddressParser.parse(String($0)) } }
        for a in list {
            FileHandle.standardError.write(Data("DEC \(a.hex)\n".utf8))
            _ = try? backend.decompile(function: a, options: .init())
        }
    }
}
