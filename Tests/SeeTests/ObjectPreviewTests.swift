import Testing
import SeeCore
import SeeDecompiler
@testable import SeeUI

/// Force-click previews pick a preview per object kind.
@MainActor @Suite struct ObjectPreviewTests {
    /// Functions at 0x1000; a string at 0x3000; code in 0x1000..<0x2000; mapped 0x1000..<0x4000;
    /// one archived type, `Point` (also written `struct Point`).
    static let facts = PeekFacts(
        isFunctionStart: { $0 == 0x1000 },
        isString: { $0 == 0x3000 },
        isExecutable: { (0x1000..<0x2000).contains($0) },
        isMapped: { (0x1000..<0x4000).contains($0) },
        typeName: { $0 == "Point" || $0 == "struct Point" ? "Point" : nil })

    @Test func addressesByKind() {
        #expect(PeekClassifier.classify(address: 0x1000, facts: Self.facts) == .function(0x1000))
        #expect(PeekClassifier.classify(address: 0x1010, facts: Self.facts) == .code(0x1010))
        #expect(PeekClassifier.classify(address: 0x3000, facts: Self.facts) == .string(0x3000))
        #expect(PeekClassifier.classify(address: 0x3008, facts: Self.facts) == .data(0x3008))
    }

    @Test func tokensWithTargets() {
        let call = CodeToken(kind: .function, text: "helper", target: 0x1000)
        let string = CodeToken(kind: .constant, text: "\"hi\"", target: 0x3000)
        let global = CodeToken(kind: .global, text: "DAT_3010", target: 0x3010)
        let label = CodeToken(kind: .label, text: "LAB_1020", target: 0x1020)
        #expect(PeekClassifier.classify(token: call, facts: Self.facts) == .function(0x1000))
        #expect(PeekClassifier.classify(token: string, facts: Self.facts) == .string(0x3000))
        #expect(PeekClassifier.classify(token: global, facts: Self.facts) == .data(0x3010))
        #expect(PeekClassifier.classify(token: label, facts: Self.facts) == .code(0x1020))
    }

    @Test func typesAndLiterals() {
        #expect(PeekClassifier.classify(token: CodeToken(kind: .type, text: "struct Point"), facts: Self.facts) == .type("Point"))
        #expect(PeekClassifier.classify(token: CodeToken(kind: .type, text: "int"), facts: Self.facts) == nil)
        #expect(PeekClassifier.classify(token: CodeToken(kind: .constant, text: "0x3000"), facts: Self.facts) == .string(0x3000))
        #expect(PeekClassifier.classify(token: CodeToken(kind: .constant, text: "4096"), facts: Self.facts) == .function(0x1000))
        // Small numbers and unmapped values are just numbers.
        #expect(PeekClassifier.classify(token: CodeToken(kind: .constant, text: "0x10"), facts: Self.facts) == nil)
        // Locals and unresolved calls have nothing to preview (calls are resolved by name).
        #expect(PeekClassifier.classify(token: CodeToken(kind: .variable, text: "local_10"), facts: Self.facts) == nil)
        #expect(PeekClassifier.classify(token: CodeToken(kind: .function, text: "printf"), facts: Self.facts) == nil)
    }

    @Test func literalParsing() {
        #expect(PeekClassifier.literalAddress("0x1000") == 0x1000)
        #expect(PeekClassifier.literalAddress("0X1aUL") == 0x1a)
        #expect(PeekClassifier.literalAddress("42") == 42)
        #expect(PeekClassifier.literalAddress("-1") == nil)
        #expect(PeekClassifier.literalAddress("\"x\"") == nil)
        #expect(PeekClassifier.literalAddress("1.5") == nil)
    }

    @Test func hexRows() {
        let rows = PreviewFormat.hexRows(Array(0x41...0x52) + [0x00], base: 0x3000)
        #expect(rows.count == 2)
        #expect(rows[0] == "0x3000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  ABCDEFGHIJKLMNOP")
        // A short last row keeps the ASCII column aligned.
        #expect(rows[1].hasPrefix("0x3010  51 52 00 "))
        #expect(rows[1].hasSuffix("  QR."))
        #expect(rows[1].count == rows[0].count - 13)
    }

    @Test func escapesStrings() {
        #expect(PreviewFormat.escaped("a\tb\n\"q\"\\") == #"a\tb\n\"q\"\\"#)
    }

    @Test func headTruncates() {
        let h = PreviewFormat.head(Array(0..<45), limit: 30)
        #expect(h.shown.count == 30 && h.more == 15)
        #expect(PreviewFormat.head([1, 2], limit: 30).more == 0)
    }
}
