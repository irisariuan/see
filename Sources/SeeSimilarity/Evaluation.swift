public import SeeCore
public import SeeAnalysis
import Foundation

/// Precision/recall of name recovery: query every named function of a program as if it were
/// stripped and compare the best match's name with the real one.
public struct SimilarityEvaluation: Sendable, Hashable, Codable {
    public struct Point: Sendable, Hashable, Codable {
        public var minConfidence: Double
        /// Functions whose best match clears the threshold.
        public var predicted: Int
        public var correct: Int
        public var precision: Double
        public var recall: Double
        /// Precision over the functions whose true name is in the corpus (the others cannot be
        /// answered correctly; identical code under another name is their best possible answer).
        public var precisionRelevant: Double
    }

    /// Named functions queried (at least `minInstructions`).
    public var functions: Int
    /// Of those, functions whose name exists somewhere else in the corpus (the recall base).
    public var relevant: Int
    /// The true name is the best match / among the top 5 (no threshold), over `relevant`.
    public var top1: Double
    public var top5: Double
    public var points: [Point]
    public var elapsed: Double
    /// Up to 20 confident wrong answers (true name → predicted name, confidence).
    public var falsePositives: [String]

    public static let thresholds: [Double] = [0, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]

    public static func run(_ program: Program, corpus: SimilarityCorpus, minInstructions: Int = SimilarityFeatures.defaultMinInstructions,
                           options: SimilarityQueryOptions? = nil) -> SimilarityEvaluation {
        let start = Date()
        let sha = program.image.file.sha256()
        var opts = options ?? SimilarityQueryOptions()
        opts.excludeSHA256 = sha
        let named = program.functions().filter {
            $0.kind == .normal && $0.instructionCount >= minInstructions && SimilarityFeatures.realName(program, $0.address) != nil
        }
        let feats = SimilarityFeatures.extract(program, functions: named, minInstructions: minInstructions)
        let results = SimilaritySearch.query(feats, corpus: corpus, architecture: program.image.architecture, options: opts)
        let known = corpus.names(excludingSHA256: sha)
        var relevant = 0, top1 = 0, top5 = 0
        var pairs: [(conf: Double, correct: Bool, relevant: Bool, truth: String, guess: String)] = []
        for (f, r) in zip(feats, results) {
            let isRelevant = known.contains(f.name)
            if isRelevant { relevant += 1 }
            guard let best = r.best else { continue }
            let ok = best.function.name == f.name
            if isRelevant, ok { top1 += 1 }
            if isRelevant, r.matches.contains(where: { $0.function.name == f.name }) { top5 += 1 }
            pairs.append((best.confidence, ok, isRelevant, f.name, best.function.name))
        }
        let points = thresholds.map { t -> Point in
            let p = pairs.filter { $0.conf >= t && ($0.conf > 0 || t == 0) }
            let correct = p.filter(\.correct).count
            let rel = p.filter(\.relevant).count
            return Point(minConfidence: t, predicted: p.count, correct: correct,
                         precision: p.isEmpty ? 1 : Double(correct) / Double(p.count),
                         recall: relevant == 0 ? 0 : Double(correct) / Double(relevant),
                         precisionRelevant: rel == 0 ? 1 : Double(correct) / Double(rel))
        }
        let fps = pairs.filter { !$0.correct }.sorted { $0.conf > $1.conf }.prefix(20)
            .map { "\($0.truth) → \($0.guess) (\(String(format: "%.2f", $0.conf)))\($0.relevant ? "" : " [not in corpus]")" }
        return SimilarityEvaluation(functions: feats.count, relevant: relevant,
                                    top1: relevant == 0 ? 0 : Double(top1) / Double(relevant),
                                    top5: relevant == 0 ? 0 : Double(top5) / Double(relevant),
                                    points: points, elapsed: Date().timeIntervalSince(start), falsePositives: Array(fps))
    }
}
