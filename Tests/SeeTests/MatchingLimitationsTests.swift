import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDiff
@testable import SeeSignatures
@testable import SeeSimilarity
@testable import SeeVT

/// Tests for the closed diffing / signature / similarity / version-tracking limitations:
/// Thumb masking, LCS change pairing, section diffs, fuzzy hashes, twin resolution, the
/// signature symbol source, deterministic hashing, high-level features kept out of LSH,
/// re-finding moved corpus binaries, and storage-keyed locals.
@Suite(.serialized) struct MatchingLimitationsTests {
    // MARK: Diffing

    @Test func thumbMasksBranchTargetsButNotArithmetic() {
        let m = Masker(arch: .arm)
        func h(_ bytes: [UInt8]) -> UInt64 { bytes.withUnsafeBytes { m.maskThumb($0, address: 0x1000, refs: []).hash } }
        // BL with different targets.
        #expect(h([0x00, 0xF0, 0x00, 0xF8]) == h([0x01, 0xF0, 0x02, 0xF8]))
        // B imm11, CBZ, LDR [PC, #imm8].
        #expect(h([0x05, 0xE0]) == h([0x40, 0xE0]))
        #expect(h([0x08, 0xB1]) == h([0x18, 0xB1]))
        #expect(h([0x01, 0x48]) == h([0x20, 0x48]))
        // ADDS r0, r0, r1 vs ADDS r0, r0, r2 stay different.
        #expect(h([0x40, 0x18]) != h([0x80, 0x18]))
    }

    @Test func pairChangesAnchorsSameMnemonics() {
        // One changed instruction in the middle: three steps, the middle a change pair.
        let a = FunctionDiffer.pairChanges([1, 2, 3], [1, 9, 3])
        #expect(a.count == 3)
        #expect(a.allSatisfy { $0.0 != nil && $0.1 != nil })
        // Different lengths: the shared mnemonic pairs, the extra one is a plain insert.
        let b = FunctionDiffer.pairChanges([4, 5], [4, 7, 5])
        #expect(b.contains { $0.0 == nil && $0.1 != nil })
        #expect(b.filter { $0.0 != nil && $0.1 != nil }.count == 2)
        #expect(FunctionDiffer.pairChanges([], [1, 2]).count == 2)
    }

    @Test func sectionSelfDiffHasNoChanges() throws {
        let fx = try SignatureTests.fixture("arm64")
        let p = try SignatureTests.analysed(fx.a)
        let diffs = SectionDiffer.diff(p, p)
        #expect(!diffs.isEmpty)
        for d in diffs { #expect(d.changes.allSatisfy { $0.kind == .equal }, "\(d.name)") }
    }

    // MARK: Signatures

    @Test func fuzzyHashSimilarityAndBands() {
        let tokens: [UInt32] = (0..<60).map { UInt32($0 % 17 + 1) * 31 }
        var near = tokens
        near[30] = 999
        let a = FuzzyHash.minhash(tokens), b = FuzzyHash.minhash(near), c = FuzzyHash.minhash((0..<60).map { UInt32($0) * 7919 })
        #expect(a.count == FuzzyHash.slots)
        #expect(FuzzyHash.similarity(a, a) == 1)
        #expect(FuzzyHash.similarity(a, b) > FuzzyHash.similarity(a, c))
        #expect(FuzzyHash.decode(FuzzyHash.encode(a)) == a)
        #expect(FuzzyHash.bandKeys(a).count == FuzzyHash.bands)
        #expect(FuzzyHash.minhash([]).isEmpty)
    }

    @Test func twinsWithBetterContextWin() {
        func m(_ a: Address, caller: Double) -> SignatureMatch {
            SignatureMatch(address: a, previousName: "sub", name: "twin", symbol: "_twin", library: "l", version: "1", confidence: 0.9,
                           specificMatch: true, calleeScore: 0.5, callerScore: caller, stringScore: 0.5, reason: "exact",
                           alternatives: [], status: .wouldApply)
        }
        var decided = [m(0x1000, caller: 1), m(0x2000, caller: 0)]
        SignatureMatcher.resolveTwins(&decided)
        #expect(decided[0].status == .wouldApply)
        #expect(decided[1].status == .ambiguous)
        var tied = [m(0x1000, caller: 0.5), m(0x2000, caller: 0.5)]
        SignatureMatcher.resolveTwins(&tied)
        #expect(tied.allSatisfy { $0.status == .ambiguous })
    }

    @Test func hashingIsDeterministicAcrossLoads() throws {
        let fx = try SignatureTests.fixture("x86_64")
        let p1 = try SignatureTests.analysed(fx.a), p2 = try SignatureTests.analysed(fx.a)
        for name in SignatureTests.libFunctions.sorted() {
            guard let f1 = p1.resolve(name).flatMap(p1.function(at:)), let f2 = p2.resolve(name).flatMap(p2.function(at:)),
                  let h1 = FunctionHasher.hash(p1, function: f1), let h2 = FunctionHasher.hash(p2, function: f2) else { continue }
            #expect(h1.fullHash == h2.fullHash && h1.specificHash == h2.specificHash, "\(name)")
            #expect(h1.looseHash == h2.looseHash, "\(name)")
            #expect(h1.minhash == h2.minhash, "\(name)")
        }
    }

    @Test func signatureNamesAreASeparateUndoableSource() throws {
        let fx = try SignatureTests.fixture("arm64")
        let p = try SignatureTests.analysed(fx.bStripped)
        let f = try #require(p.functions().first { $0.kind == .normal && p.symbol(at: $0.address)?.source == .auto })
        p.apply(Program.signatureName(f.address, "_lib_from_sig"))
        let sym = try #require(p.symbol(at: f.address))
        #expect(sym.source == .signature)
        #expect(p.signatureNames()[f.address] != nil)
        #expect(p.userNames()[f.address] == nil)
        // A user rename wins over the signature name.
        p.apply(.rename(f.address, "mine"))
        #expect(p.name(at: f.address) == "mine")
        _ = p.undo()
        #expect(p.symbol(at: f.address)?.source == .signature)
        _ = p.undo()
        #expect(p.signatureNames()[f.address] == nil)
        #expect(p.symbol(at: f.address)?.source == .auto)
    }

    // MARK: Similarity

    @Test func highLevelFeaturesStayOutOfLSHAndBaseCosine() {
        var base: [UInt32: Int] = [:]
        for i in 0..<80 { base[FeatureCategory.dataflow.id(UInt64(i))] = 1 + i % 3 }
        var withHL = base
        for i in 0..<40 { withHL[FeatureCategory.highLevel.id(UInt64(i))] = 2 }
        let v = SparseVector(counts: base), w = SparseVector(counts: withHL)
        #expect(w.has(.highLevel))
        #expect(!v.has(.highLevel))
        #expect(LSHParameters.default.buckets(v) == LSHParameters.default.buckets(w))
        #expect(abs(v.cosine(w, excluding: .highLevel) - 1) < 1e-4)
        #expect(v.cosine(w) < 0.99)
        #expect(FeatureCategory.architectureNeutral.contains(.highLevel))
        #expect(!FeatureCategory.architectureNeutral.contains(.opcodes))
    }

    @Test func movedCorpusBinaryIsFoundByHash() throws {
        let fx = try SimilarityTests.fixture()
        let fm = FileManager.default
        let root = SimilarityTests.dir.appendingPathComponent("moved-\(UUID().uuidString.prefix(8))")
        let before = root.appendingPathComponent("before"), after = root.appendingPathComponent("after/deeper")
        try fm.createDirectory(at: before, withIntermediateDirectories: true)
        try fm.createDirectory(at: after, withIntermediateDirectories: true)
        let original = before.appendingPathComponent("named_copy")
        try fm.copyItem(at: fx.named, to: original)
        let corpus = try SimilarityCorpus(url: SimilarityTests.corpusURL("moved"))
        let p = try SignatureTests.analysed(original)
        try SimilarityIndexer.index(p, into: corpus)
        let b = try #require(corpus.binaries().first)
        #expect(corpus.locate(b) == original)
        try fm.moveItem(at: original, to: after.appendingPathComponent("named_copy"))
        let found = try #require(corpus.locate(b, searchDirectories: [root]))
        #expect(found.standardizedFileURL.path == after.appendingPathComponent("named_copy").standardizedFileURL.path)
        #expect(corpus.binaries().first?.path == found.path)
    }

    // MARK: Version tracking

    @Test func localsResolveByStorageAcrossBuilds() throws {
        let fx = try VersionTrackingTests.fixture()
        let s = try SignatureTests.analysed(URL(fileURLWithPath: fx.v1)), d = try SignatureTests.analysed(URL(fileURLWithPath: fx.v2))
        for name in ["add", "compute"] {
            let fa = try #require(fx.symbols1[name].flatMap(s.function(at:))), fb = try #require(fx.symbols2[name].flatMap(d.function(at:)))
            let anchors = try #require(LocalStorage.anchors(s, fa.address))
            let params = Set(anchors.param.keys)
            #expect(!params.isEmpty, "\(name) has parameters")
            let map = Markup.addressMap(s, fa, d, fb, identical: name == "add")
            let resolved = LocalStorage.resolve(params, source: s, fa, destination: d, fb, map: map)
            for p in params { #expect(resolved[p] == p, "\(name): \(p)") }
        }
    }
}
