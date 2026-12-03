import Testing
import Foundation
@testable import SeeJS

/// SeeJS tokenizer and parser: ES2022+ syntax, JSX, ASI, regex/division, error recovery.
@Suite struct JSParserTests {
    func parse(_ s: String) -> JSParseResult { JSParser.parse(s) }

    func clean(_ s: String, sourceLocation: SourceLocation = #_sourceLocation) -> JSNode {
        let r = parse(s)
        #expect(r.errors.isEmpty, "\(r.errors) in: \(s)", sourceLocation: sourceLocation)
        return r.program
    }

    func kinds(_ n: JSNode) -> [JSNodeKind] {
        var out: [JSNodeKind] = []
        n.walk { out.append($0.kind); return true }
        return out
    }

    @Test func tokens() {
        let (toks, comments) = JSLexer.tokenize(Array("a = b / c; x = /re[/]g/i.test(s) // hi\n`t${1}u` 0x1F 1_000n".utf8))
        #expect(toks.map(\.kind) == [.name, .punct, .name, .punct, .name, .punct, .name, .punct, .regex, .punct, .name, .punct, .name, .punct,
                                     .template, .number, .template, .number, .bigint])
        #expect(toks[8].value == "re[/]g" && toks[8].flags == "i")
        #expect(comments.map(\.text) == [" hi"])
        #expect(toks[14].value == "t" && !toks[14].tail && toks[16].tail)
    }

    @Test func stringEscapes() {
        let p = clean(#"x = "a\nA\u{1F600}\x41\'";"#)
        let lit = p.list[0].a!.b!
        #expect(lit.value == .string("a\nA😀A'"))
    }

    @Test func modernSyntax() {
        let srcs = [
            "const {a, b: [c, ...d], ...e} = obj, f = a?.b?.[c]?.(d) ?? 1;",
            "async function* g() { for await (const x of y) yield* x; await z; }",
            "class A extends B { #p = 1; static s; static { init(); } get x() { return this.#p } set x(v) {} async *m() {} constructor() { super(); } static #q() {} }",
            "label: for (let i = 0, j; i < n; i++) { if (i in o) continue label; else break; }",
            "x ||= 1; y &&= 2; z ??= 3; a **= 2; b = 2 ** 3 ** 2;",
            "const f = async (a, {b} = {}, [c] = [], ...rest) => { return a; }; g = x => y => x + y; h = async x => x;",
            "new.target; import.meta.url; import('./x.js').then(m => m);",
            "tag`a${b}c${d}e`; `outer ${`inner ${x}`}`;",
            "switch (x) { case 1: case 2: f(); break; default: g() }",
            "try { a() } catch { b() } finally { c() } try {} catch ({message}) {}",
            "o = { a, b: 1, [c]: 2, 'd': 3, 4: 5, get e() {}, set e(v) {}, f() {}, async g() {}, *h() {}, async *i() {}, ...j, get: 1, set: 2, async: 3 };",
            "if (#p in obj) {}",
            "var re = /[/]/g, d = a / b / c, e = x\n/foo/g.test(y)",
            "do x++; while (x < 3) y()",
            "a = b ? c : d ? e : f; ({a} = b); [a, b] = [b, a];",
            "for (const k in o); for (x of y); for (;;) {}",
            "let async = 1; async(); var of = 2, get = 3, let_ = 4; yield = 5; await = 6;",
            "x = 1_000_000 + 0b1010 + 0o17 + .5e-3 + 10n;",
            "class C { 'quoted'() {} 123() {} [Symbol.iterator]() {} static async *[k]() {} }",
            "export default class {}",
        ]
        for s in srcs { _ = clean(s) }
    }

    @Test func modules() {
        let p = clean("""
        import a, {b as c, d} from "m1"; import * as ns from 'm2'; import "side";
        export const x = 1; export function f() {} export { a as default, c }; export * from "m3"; export * as n from "m4";
        export default function () {}
        export { "string name" as y } from "m5";
        """)
        #expect(p.name == "module")
        #expect(p.list.filter { $0.kind == .importDeclaration }.count == 3)
        #expect(p.list.filter { $0.kind == .exportNamedDeclaration }.count == 4)
    }

    @Test func asi() {
        let p = clean("a = 1\nb = 2\nreturn_ = 3\nx\n++y\nfunction f() { return\n1 }")
        #expect(p.list.count == 6)
        let f = p.list[5]
        #expect(f.b!.list[0].kind == .returnStatement && f.b!.list[0].a == nil)
    }

    @Test func jsx() {
        let p = clean("""
        const el = <div className="a" data-x='1' {...props} onClick={() => go(1)}>
          Don't stop {name}! <Foo.Bar x={<b/>} /> <>frag</>
        </div>;
        const g = a < b ? <span>{x}</span> : null;
        """)
        let k = kinds(p)
        #expect(k.filter { $0 == .jsxElement }.count == 4)
        #expect(k.contains(.jsxFragment) && k.contains(.jsxSpreadAttribute))
        var texts: [String] = []
        p.walk { if $0.kind == .jsxText { texts.append($0.name!.trimmingCharacters(in: .whitespacesAndNewlines)) }; return true }
        #expect(texts.contains("Don't stop"))
    }

    @Test func ranges() {
        let r = parse("let  foo = bar(1,\n  2);")
        let call = r.program.list[0].list[0].b!
        #expect(r.text(call) == "bar(1,\n  2)")
        #expect(r.position(call.end) == JSPosition(line: 2, column: 4))
        #expect(call.parent?.kind == .variableDeclarator)
    }

    @Test func recovery() {
        let r = parse("good1();\nlet x = ;\ngood2();\nfunction f() { if ( }\ngood3();")
        #expect(!r.errors.isEmpty)
        var calls: [String] = []
        r.program.walk { if $0.kind == .callExpression, let n = $0.a?.name { calls.append(n) }; return true }
        #expect(calls == ["good1", "good2", "good3"])
    }

    @Test func deepNesting() {
        let chain = (0..<3000).map { "a\($0)?\($0):" }.joined() + "z"
        let src = "x = " + chain + ";" + String(repeating: "(", count: 2000) + "1" + String(repeating: ")", count: 2000)
        let r = JSStack.run { JSParser.parse(src) }
        #expect(r.errors.isEmpty)
    }

    @Test func scopes() {
        let p = clean("""
        var g = 1;
        function f(a, {b}) { let c = a + b + g; { let g = 2; c += g; } return c; }
        const h = () => { try {} catch (e) { e; } undeclared(); };
        f(1, {b: 2}); g = 3;
        """)
        let a = JSScopeAnalysis.analyze(p)
        let globalG = a.root.bindings["g"]!
        #expect(globalG.references.count == 2) // `g` in f's sum, `g = 3`
        #expect(globalG.references.filter(\.isWrite).count == 1)
        let f = a.root.bindings["f"]!
        #expect(f.kind == .function && f.references.count == 1)
        #expect(a.globals["undeclared"]?.count == 1)
        #expect(a.bindings.contains { $0.name == "e" && $0.kind == .catch && $0.references.count == 1 })
        let inner = a.bindings.first { $0.name == "g" && $0.kind == .let }!
        #expect(inner.references.count == 1)
        let c = a.bindings.first { $0.name == "c" }!
        #expect(c.references.count == 2 && c.references.filter(\.isReadWrite).count == 1)
    }
}
