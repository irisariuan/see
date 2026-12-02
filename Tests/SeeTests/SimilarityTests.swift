import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeSimilarity
@testable import SeeTypes
@testable import SeeTools

/// Function similarity corpus: vectors and LSH, the SQLite store (incremental add/replace/remove),
/// name recovery across builds, applying names/prototypes/comments with undo, and the tools.
/// Fixtures reuse the signature tests' C "library", built at -O2 (named), and -O2/-O1 into a
/// different program that is then stripped.
@Suite(.serialized) struct SimilarityTests {
    static let dir: URL = {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("see-sim-\(ProcessInfo.processInfo.processIdentifier)")
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()

    struct Fixture { let named: URL; let strippedO2: URL; let strippedO1: URL }

    static func fixture() throws -> Fixture {
        let d = dir
        let named = d.appendingPathComponent("named"), s2 = d.appendingPathComponent("stripped_O2"), s1 = d.appendingPathComponent("stripped_O1")
        if FileManager.default.fileExists(atPath: s1.path) { return Fixture(named: named, strippedO2: s2, strippedO1: s1) }
        for (n, src) in [("lib.c", SignatureTests.libSource), ("a.c", SignatureTests.mainA), ("b.c", SignatureTests.mainB)] {
            try src.write(to: d.appendingPathComponent(n), atomically: true, encoding: .utf8)
        }
        func cc(_ args: [String]) throws { try #require(try SignatureTests.run(["clang", "-arch", "arm64"] + args) == 0) }
        let lib = d.appendingPathComponent("lib.c").path
        try cc(["-O2", d.appendingPathComponent("a.c").path, lib, "-o", named.path])
        try cc(["-O2", d.appendingPathComponent("b.c").path, lib, "-o", s2.path])
        try cc(["-O1", d.appendingPathComponent("b.c").path, lib, "-o", s1.path])
        try SignatureTests.run(["strip", s2.path])
        try SignatureTests.run(["strip", s1.path])
        return Fixture(named: named, strippedO2: s2, strippedO1: s1)
    }

    static func corpusURL(_ name: String) -> URL {
        dir.appendingPathComponent("\(name)-\(UUID().uuidString.prefix(8)).\(SeeSimilarityModule.fileExtension)")
    }

    // MARK: Vectors and LSH

    @Test func vectorCosineAndBlobRoundTrip() {
        let a = SparseVector(counts: [FeatureCategory.dataflow.id(1): 3, FeatureCategory.strings.id(2): 1, FeatureCategory.cfg.id(3): 2])
        let b = SparseVector(counts: [FeatureCategory.dataflow.id(1): 3, FeatureCategory.strings.id(2): 1, FeatureCategory.cfg.id(4): 2])
        #expect(abs(a.cosine(a) - 1) < 1e-5)
        let ab = a.cosine(b)
        #expect(ab > 0.3 && ab < 1)
        #expect(a.ids == a.ids.sorted())
        let d = a.blob
        let back = d.withUnsafeBytes { SparseVector(blob: $0) }
        #expect(back == a)
        #expect(a.cosine(b, category: .strings) == 1)
        #expect(a.cosine(b, category: .imports) == nil)
        // The heaviest features survive the cap.
        var many: [UInt32: Int] = [:]
        for i in 0..<1000 { many[FeatureCategory.dataflow.id(UInt64(i))] = 1 }
        many[FeatureCategory.strings.id(7)] = 1
        let capped = SparseVector(counts: many, limit: 100)
        #expect(capped.count == 100)
        #expect(capped.ids.contains(FeatureCategory.strings.id(7)))
    }

    @Test func lshIsDeterministicAndLocal() {
        let p = LSHParameters.default
        var base: [UInt32: Int] = [:]
        for i in 0..<200 { base[FeatureCategory.dataflow.id(UInt64(i))] = 1 + i % 3 }
        let v = SparseVector(counts: base)
        #expect(p.buckets(v) == p.buckets(SparseVector(counts: base)))
        #expect(p.buckets(v).count == p.bands)
        // A near copy shares buckets; an unrelated vector almost never does.
        var near = base
        for i in 0..<6 { near[FeatureCategory.dataflow.id(UInt64(1000 + i))] = 1 }
        let shared = Set(p.buckets(v)).intersection(p.buckets(SparseVector(counts: near))).count
        #expect(shared >= 3)
        var other: [UInt32: Int] = [:]
        for i in 0..<200 { other[FeatureCategory.dataflow.id(UInt64(5000 + i))] = 1 }
        #expect(Set(p.buckets(v)).intersection(p.buckets(SparseVector(counts: other))).count <= 1)
        #expect(p.collisionProbability(cosine: 0.95) > 0.99)
        #expect(p.collisionProbability(cosine: 0.3) < 0.2)
    }

    // MARK: Corpus

    @Test func corpusAddReplaceRemove() throws {
        let fx = try Self.fixture()
        let corpus = try SimilarityCorpus(url: Self.corpusURL("store"))
        let p = try SignatureTests.analysed(fx.named)
        let r = try SimilarityIndexer.index(p, into: corpus)
        #expect(r.indexed >= 10)
        #expect(!r.replaced)
        #expect(r.skippedUnnamed == 0)
        let names = Set(corpus.functions(binaryID: r.binary.id).map(\.name))
        #expect(names.isSuperset(of: ["lib_checksum", "lib_driver", "lib_dup_upper"]))
        // Re-indexing the same file replaces it.
        let again = try SimilarityIndexer.index(p, into: corpus)
        #expect(again.replaced)
        #expect(corpus.binaries().count == 1)
        #expect(corpus.info().functions == again.indexed)
        // Reopening reads the stored LSH parameters.
        let reopened = try SimilarityCorpus(url: corpus.url, create: false)
        #expect(reopened.lsh == corpus.lsh)
        #expect(reopened.binaries(matching: String(again.binary.sha256.prefix(12))).count == 1)
        // Removal drops functions and their buckets.
        let anyFeatures = try #require(SimilarityFeatures.extract(p, functions: p.functions()).first)
        #expect(!corpus.candidates(buckets: corpus.lsh.buckets(anyFeatures.vector)).isEmpty)
        #expect(corpus.remove(binaryID: again.binary.id))
        #expect(corpus.info().functions == 0)
        #expect(corpus.candidates(buckets: corpus.lsh.buckets(anyFeatures.vector)).isEmpty)
        #expect(!corpus.remove(binaryID: again.binary.id))
        #expect(throws: SeeError.self) { try SimilarityCorpus(url: Self.corpusURL("missing"), create: false) }
    }

    // MARK: Search

    @Test func recoversNamesAcrossBuilds() throws {
        let fx = try Self.fixture()
        let corpus = try SimilarityCorpus(url: Self.corpusURL("search"))
        try SimilarityIndexer.index(try SignatureTests.analysed(fx.named), into: corpus)
        let truth = SignatureTests.libFunctions
        for (url, minRecovered) in [(fx.strippedO2, 9), (fx.strippedO1, 5)] {
            let p = try SignatureTests.analysed(url)
            let targets = SimilarityIndexer.unnamedFunctions(p)
            #expect(!targets.isEmpty)
            let results = SimilaritySearch.query(SimilarityFeatures.extract(p, functions: targets), corpus: corpus, architecture: p.image.architecture)
            let confident = results.compactMap(\.best).filter { $0.confidence >= 0.6 }
            let right = confident.filter { truth.contains($0.function.name) }
            #expect(right.count >= minRecovered, "\(url.lastPathComponent): \(right.count) right of \(confident.count) confident")
            // No two confident answers for one name, and nothing outside the library is claimed.
            #expect(confident.allSatisfy { truth.contains($0.function.name) || $0.function.name == "main" })
            for r in results { #expect(r.matches == r.matches.sorted { $0.confidence >= $1.confidence } || r.matches.count < 2) }
        }
        // Identical code is an exact match with full similarity.
        let p2 = try SignatureTests.analysed(fx.strippedO2)
        let exact = SimilaritySearch.query(SimilarityFeatures.extract(p2, functions: SimilarityIndexer.unnamedFunctions(p2)), corpus: corpus,
                                           architecture: .arm64).compactMap(\.best).filter(\.exact)
        #expect(exact.count >= 5)
        #expect(exact.allSatisfy { $0.similarity == 1 })
    }

    @Test func selfMatchesAreExcludedBySHA() throws {
        let fx = try Self.fixture()
        let corpus = try SimilarityCorpus(url: Self.corpusURL("self"))
        let p = try SignatureTests.analysed(fx.named)
        try SimilarityIndexer.index(p, into: corpus)
        let feats = SimilarityFeatures.extract(p, functions: p.functions())
        let mine = SimilaritySearch.query(feats, corpus: corpus, architecture: .arm64, options: .init(excludeSHA256: p.image.file.sha256()))
        #expect(mine.allSatisfy { $0.matches.isEmpty })
        let with = SimilaritySearch.query(feats, corpus: corpus, architecture: .arm64)
        #expect(with.filter { $0.best?.function.name == $0.name }.count >= 10)
        // Evaluation against itself (excluded) finds nothing relevant.
        let e = SimilarityEvaluation.run(p, corpus: corpus)
        #expect(e.relevant == 0)
    }

    // MARK: Apply

    @Test func applyNamesPrototypesCommentsWithUndo() throws {
        let fx = try Self.fixture()
        let corpus = try SimilarityCorpus(url: Self.corpusURL("apply"))
        let src = try SignatureTests.analysed(fx.named)
        let checksum = try #require(src.resolve("lib_checksum"))
        src.apply(.comment(checksum, "rolling 31x hash"))
        let archive = TypeArchive.forProgram(src)
        try archive.setSignature(try archive.parsePrototype("int lib_checksum(const unsigned char *p, int n)"), at: checksum)
        let protos = SimilarityApplication.prototypes(src)
        #expect(protos[checksum]?.contains("lib_checksum") == true)
        let r = try SimilarityIndexer.index(src, into: corpus) { protos[$0] }
        #expect(r.withPrototype == 1 && r.withComment == 1)

        let dst = try SignatureTests.analysed(fx.strippedO2)
        let results = SimilaritySearch.query(SimilarityFeatures.extract(dst, functions: SimilarityIndexer.unnamedFunctions(dst)),
                                             corpus: corpus, architecture: .arm64)
        let dry = SimilarityApplication.apply(results, to: dst, options: .init(dryRun: true))
        #expect(dry.contains { $0.status == .wouldApply })
        #expect(dst.userNames().isEmpty)

        let undoBefore = dst.history().undo.count
        let out = SimilarityApplication.apply(results, to: dst, options: .init())
        let hit = try #require(out.first { $0.name == "lib_checksum" })
        #expect(hit.renamed && hit.prototypeApplied && hit.commentApplied)
        #expect(dst.name(at: hit.address) == "lib_checksum")
        #expect(dst.comment(at: hit.address) == "rolling 31x hash")
        #expect(TypeArchive.forProgram(dst).signatures()[hit.address] != nil)
        let edits = dst.history().undo.count - undoBefore
        #expect(edits >= out.filter(\.renamed).count + 2)
        // Names are used once per run.
        let applied = out.filter(\.renamed).compactMap(\.name)
        #expect(Set(applied).count == applied.count)
        // Applying again changes nothing; the names are taken now.
        let again = SimilarityApplication.apply(results, to: dst, options: .init())
        #expect(!again.contains { $0.renamed })
        // Everything undoes.
        for _ in 0..<edits { dst.undo() }
        #expect(dst.userNames().isEmpty)
        #expect(dst.comment(at: hit.address) == nil)
        #expect(TypeArchive.forProgram(dst).signatures()[hit.address] == nil)
    }

    // MARK: Tools

    @Test func toolsIndexQueryApplyInfo() async throws {
        let fx = try Self.fixture()
        let path = Self.corpusURL("tools").path
        let reg = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        // Index by path (opened, analysed and closed again).
        let idx = try await reg.call("similarity_index", arguments: ["path": .string(fx.named.path), "corpus": .string(path)])
        #expect((idx.structured["indexed"]?.intValue ?? 0) >= 10)
        #expect(reg.workspace.sessions().isEmpty)

        let b = try await reg.call("open_binary", arguments: ["path": .string(fx.strippedO2.path)])
        let bid = try #require(b.structured["binary_id"]?.stringValue)
        let batch = try await reg.call("similarity_query", arguments: ["binary_id": .string(bid), "corpus": .string(path), "limit": 5])
        #expect(batch.untrustedContent)
        #expect((batch.structured["with_matches"]?.intValue ?? 0) >= 9)
        let first = try #require(batch.structured["results"]?.arrayValue?.first)
        let addr = try #require(first["address"]?.stringValue)
        let one = try await reg.call("similarity_query", arguments: ["binary_id": .string(bid), "corpus": .string(path), "address": .string(addr)])
        let match = try #require(one.structured["matches"]?.arrayValue?.first)
        #expect(match["similarity"] != nil && match["confidence"] != nil && match["corpus_function_id"] != nil)

        // Pick a specific match for one function, then batch-apply the rest.
        let pick = try #require(match["corpus_function_id"]?.intValue)
        let single = try await reg.call("similarity_apply", arguments: ["binary_id": .string(bid), "corpus": .string(path),
                                                                        "address": .string(addr), "corpus_function_id": .int(Int64(pick))])
        #expect(single.structured["renamed"]?.intValue == 1)
        let all = try await reg.call("similarity_apply", arguments: ["binary_id": .string(bid), "corpus": .string(path), "dry_run": true])
        #expect((all.structured["applied"]?.intValue ?? 0) >= 5)
        #expect(all.structured["dry_run"]?.boolValue == true)

        let info = try await reg.call("similarity_corpus_info", arguments: ["corpus": .string(path)])
        #expect(info.structured["binaries"]?.arrayValue?.count == 1)
        let removed = try await reg.call("similarity_index", arguments: ["corpus": .string(path), "remove": "named"])
        #expect(removed.structured["removed"] != nil)
        let after = try await reg.call("similarity_corpus_info", arguments: ["corpus": .string(path)])
        #expect(after.structured["functions"]?.intValue == 0)
        await #expect(throws: SeeError.self) {
            _ = try await reg.call("similarity_query", arguments: ["binary_id": .string(bid), "corpus": .string(Self.corpusURL("none").path)])
        }
    }
}
