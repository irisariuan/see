import Foundation
import Testing
@testable import SeeDecompiler
import SeeCore

/// Structured pseudocode (if/else, loops, switch, try/catch/finally) for JVM and Dalvik.
/// Flow.class is javac `--release 8 -g` of src/com/example/Flow.java; flow.dex is the same
/// shapes hand-assembled by make_dex.py (plus an irreducible loop).
@Suite struct ManagedStructuringTests {
    /// Decompiled text with indentation collapsed, one line per entry.
    static func lines(_ file: String, _ method: String) throws -> (text: String, lines: [String], warnings: [String]) {
        let p = try ManagedFixtures.program(file)
        let f = try ManagedFixtures.decompile(p, "com.example.Flow.\(method)")
        let ls = f.lines.map { $0.text.trimmingCharacters(in: .whitespaces) }
        return (f.text, ls, f.warnings)
    }

    /// `expected` appear in order as whole lines.
    static func inOrder(_ ls: [String], _ expected: [String]) -> Bool {
        var i = 0
        for l in ls where i < expected.count && l == expected[i] { i += 1 }
        return i == expected.count
    }

    @Test(arguments: [("Flow.class", "i", "n", "total", "j"), ("flow.dex", "v1", "p0", "v0", "v1")])
    func loops(file: String, i: String, n: String, total: String, j: String) throws {
        let r = try Self.lines(file, "loops(int)")
        #expect(Self.inOrder(r.lines, [
            "for (\(i) = 0; \(i) < \(n); \(i)++) {",
            "if (\(i) != 3) {", "if (\(i) > 10) {", "break;", "}", "\(total) += \(i);", "}", "}",
            "while (\(j) > 0) {", "\(j) -= 2;", "}",
            "do {", "\(total)--;", "} while (\(total) > 100);",
            "return \(total) + \(j);",
        ]), "\(r.text)")
        #expect(!r.text.contains("goto") && r.warnings.isEmpty, "\(r.text)")
    }

    @Test(arguments: [("Flow.class", "a", "b"), ("flow.dex", "p0", "p1")])
    func nestedIfs(file: String, a: String, b: String) throws {
        let r = try Self.lines(file, "nested(int, int)")
        #expect(Self.inOrder(r.lines, [
            "if (\(a) > 0) {", "if (\(b) > 0) {", "return \"both\";", "}", "return \"a\";", "}",
            "if (\(b) > 0) {", "return \"b\";", "}", "return \"none\";",
        ]), "\(r.text)")
        #expect(!r.text.contains("goto"), "\(r.text)")
    }

    @Test(arguments: [("Flow.class", "k", "r", 100, 200), ("flow.dex", "p0", "v0", 4, 5)])
    func switchWithFallThrough(file: String, k: String, r: String, k3: Int, k4: Int) throws {
        let x = try Self.lines(file, "sw(int)")
        #expect(Self.inOrder(x.lines, [
            "switch (\(k)) {",
            "case 1:", "\(r) = 10;", "break;",
            "case 2:", "case 3:", "\(r) = 20;", "break;",
            "case \(k3):", "\(r) = 30;",          // falls through
            "case \(k4):", "\(r) = 40;", "break;",
            "default:", "\(r) = -1;",
            "}", "return \(r);",
        ]), "\(x.text)")
        #expect(!x.text.contains("goto"), "\(x.text)")
    }

    @Test(arguments: [("Flow.class", "s", "v", "e"), ("flow.dex", "p0", "v0", "v1")])
    func tryCatchFinally(file: String, s: String, v: String, e: String) throws {
        let r = try Self.lines(file, "guarded(java.lang.String)")
        #expect(Self.inOrder(r.lines, [
            "try {", "\(v) = Integer.parseInt(\(s));",
            "} catch (NumberFormatException \(e)) {", "\(v) = -1;",
            "} catch (RuntimeException \(e)) {", "\(v) = -2;",
            "} finally {", "System.out.println(\"done\");", "}",
            "return \(v);",
        ]), "\(r.text)")
        // The finally body is printed once, not once per path.
        #expect(r.text.components(separatedBy: "println").count == 2, "\(r.text)")
        #expect(!r.text.contains("goto") && !r.text.contains("Throwable"), "\(r.text)")
    }

    @Test(arguments: [("Flow.class", "a", "b"), ("flow.dex", "p0", "p1")])
    func shortCircuitConditions(file: String, a: String, b: String) throws {
        let r = try Self.lines(file, "cond(int, int)")
        #expect(Self.inOrder(r.lines, ["if (\(a) > 0 && \(b) < 5 || \(a) == -1) {", "return 1;", "}", "return 0;"]), "\(r.text)")
    }

    @Test func labelledBreak() throws {
        let r = try Self.lines("Flow.class", "search(int[][], int)")
        #expect(Self.inOrder(r.lines, [
            "loop1:", "for (r = 0; r < grid.length; r++) {", "for (c = 0; c < grid[r].length; c++) {",
            "if (grid[r][c] == x) {", "found = r;", "break loop1;", "}", "}", "}", "return found;",
        ]), "\(r.text)")
    }

    @Test func irreducibleFlowKeepsLabels() throws {
        let r = try Self.lines("flow.dex", "irreducible(int)")
        #expect(r.text.contains("goto L_") && r.lines.contains { $0.hasPrefix("L_") && $0.hasSuffix(":") }, "\(r.text)")
        #expect(r.text.contains("v0 += 2;") && r.text.contains("v0++;") && r.text.contains("return v0;"), "\(r.text)")
        #expect(r.warnings.contains { $0.contains("label") }, "\(r.warnings)")
    }

    @Test func dalvikFoldingKeepsOrder() throws {
        // A field read must not move past a call that could change it.
        let p = try ManagedFixtures.program("hello.apk")
        let main = try ManagedFixtures.decompile(p, "com.example.Hello.main(java.lang.String[])").text
        let add = try #require(main.range(of: "Hello.counter = Hello.add(Hello.counter, v0.sum(10));"))
        let greet = try #require(main.range(of: "v1.println(v0.greet());"))
        #expect(greet.lowerBound < add.lowerBound, "\(main)")
        #expect(!main.contains("v2") && !main.contains("v3"), "\(main)")
    }
}
