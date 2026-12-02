import Testing
import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler

/// Objective-C selector stubs: instruction decoding and the message-send rewrite.
struct ObjCStubTests {
    @Test func decodesAdrpAndLdr() {
        // adrp x1, 0x100096000 at 0x10004b3c0; ldr x1, [x1, #0xbc8]
        #expect(ObjCStubs.adrpTarget(0xF000_0241, pc: 0x1_0004_B3C0, register: 1) == 0x1_0009_6000)
        #expect(ObjCStubs.ldrOffset(0xF945_E421, register: 1) == 0xBC8)
        #expect(ObjCStubs.adrpTarget(0xF000_0241, pc: 0x1_0004_B3C0, register: 16) == nil)
        // adrp to an earlier page (negative offset)
        #expect(ObjCStubs.adrpTarget(0xF0FF_FFE1, pc: 0x1_0000_5000, register: 1) == 0x1_0000_4000)
    }

    private func tok(_ kind: CodeTokenKind, _ text: String) -> CodeToken { CodeToken(kind: kind, text: text) }

    private func rewrite(_ lines: [[CodeToken]], selector: String) -> [String] {
        let stub = ObjCStubs.Stub(address: 0x1000, selector: selector, size: 32)
        var f = DecompiledFunction(address: 0x2000, name: "f", backend: "test", lines: lines.map { CodeLine(indent: 0, tokens: $0) },
                                   ir: nil, warnings: [], dependencies: [], elapsed: 0)
        ObjCMessages.rewriteCalls(in: &f) { name, _ in name == stub.name ? stub : nil }
        return f.lines.map(\.text)
    }

    @Test func rewritesCallDroppingSelectorRegister() {
        let line = [tok(.variable, "r"), tok(.text, " = "), tok(.function, "objc_msgSend$doThing:with:"), tok(.text, "("),
                    tok(.variable, "obj"), tok(.text, ","), tok(.variable, "x1"), tok(.text, ","),
                    tok(.function, "g"), tok(.text, "("), tok(.variable, "a"), tok(.text, ","), tok(.variable, "b"), tok(.text, ")"),
                    tok(.text, ","), tok(.constant, "3"), tok(.text, ")"), tok(.text, ";")]
        #expect(rewrite([line], selector: "doThing:with:") == ["r = [obj doThing:g(a,b) with:3];"])
    }

    @Test func rewritesUnarySelectorAndWrappedCall() {
        let lines = [[tok(.text, "x = "), tok(.function, "objc_msgSend$copy")],
                     [tok(.text, "("), tok(.variable, "obj"), tok(.text, ")"), tok(.text, ";")],
                     [tok(.keyword, "return")]]
        #expect(rewrite(lines, selector: "copy") == ["x = [obj copy];", "return"])
    }

    @Test func splitsArgumentsSpacedLikeTheNativeBackend() {
        let line = [tok(.function, "objc_msgSend$doThing:with:"), tok(.text, "("), tok(.variable, "obj"), tok(.text, ", "),
                    tok(.variable, "x1"), tok(.text, ", "), tok(.variable, "a"), tok(.text, ", "), tok(.constant, "1"),
                    tok(.text, ")"), tok(.text, ";")]
        #expect(rewrite([line], selector: "doThing:with:") == ["[obj doThing:a with:1];"])
    }

    @Test func leavesOtherCallsAlone() {
        let line = [tok(.function, "other"), tok(.text, "("), tok(.variable, "a"), tok(.text, ")")]
        #expect(rewrite([line], selector: "copy") == ["other(a)"])
    }
}
