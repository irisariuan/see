import Foundation
import Testing
import SeeCore
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes
@testable import SeeTools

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

    // MARK: Stub prototypes

    @Test func stubPrototypeCarriesReceiverAndResult() {
        let decoder = ObjCTypeDecoder(pointerSize: 8) { _ in true }
        // Unknown selector: x0 in, x0 out, one untyped 8-byte value per colon. Receiver and
        // selector are unnamed so the engine does not rename the caller's values after them.
        let p = ObjCPrototypes.stubPrototype(selector: "objectForKey:", agreed: nil, decoder: decoder)
        #expect(p.returnType == .undefined(size: 8))
        #expect(p.parameters.map(\.type) == Array(repeating: .undefined(size: 8), count: 3))
        #expect(p.parameters.map(\.name) == [nil, nil, "key"])
        #expect(ObjCPrototypes.stubPrototype(selector: "unsignedIntegerValue", agreed: nil, decoder: decoder).parameters.count == 2)

        // A prototype every implementation in the image agrees on supplies the real types.
        let agreed = FunctionPrototype(returnType: .float(size: 8), parameters: [
            .init(name: "self", type: .named("id")), .init(name: "_cmd", type: .named("SEL")),
            .init(name: "scale", type: .float(size: 8))])
        let typed = ObjCPrototypes.stubPrototype(selector: "valueWithScale:", agreed: agreed, decoder: decoder)
        #expect(typed.returnType == .float(size: 8))
        #expect(typed.parameters.map(\.type) == [.undefined(size: 8), .undefined(size: 8), .float(size: 8)])
    }

    // MARK: Chained sends (TextEdit)

    static let textEdit = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"

    /// `[[defaults objectForKey:k] unsignedIntegerValue]`: the first send's result is the
    /// second's receiver. Both backends used to drop x0 between the two stub calls and print
    /// `[? unsignedIntegerValue]` (and tail sends as `return [? sel:?]` in the native backend).
    @Test(.enabled(if: FileManager.default.fileExists(atPath: textEdit)))
    func chainedSendsKeepTheirReceiver() async throws {
        let ws = Workspace(projectsDirectory: nil)
        let s = try ws.open(path: Self.textEdit, analyze: true)
        _ = await ws.waitForAnalysis(s, timeout: 300)
        let initialize = try #require(s.program.resolve("+[Controller initialize]"))
        for backend in ["ghidra", "native"] {
            let f = try s.decompiler.decompile(initialize, backend: backend)
            let lines = f.lines.map(\.text)
            #expect(!f.lines.contains { $0.tokens.contains { $0.kind == .error } }, "\(backend):\n\(lines.joined(separator: "\n"))")
            // `v = [d objectForKey:…]` is followed by `[v unsignedIntegerValue]`.
            let get = try #require(lines.firstIndex { $0.contains("objectForKey:") }, "\(backend)")
            let result = lines[get].split(separator: "=").first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
            #expect(lines[get].contains(" = ["), "\(backend): \(lines[get])")
            #expect(lines[get + 1].contains("[\(result) unsignedIntegerValue]"), "\(backend): \(lines[get + 1])")
        }
        // No send anywhere in the binary is missing its receiver or an argument.
        let all = s.program.functions().map(\.address)
        for backend in ["ghidra", "native"] {
            var missing: [String] = []
            for a in all {
                guard let f = try? s.decompiler.decompile(a, backend: backend) else { continue }
                for l in f.lines where l.tokens.contains(where: { $0.kind == .error && $0.text == "?" }) {
                    missing.append("\(a.hex): \(l.text)")
                }
            }
            #expect(missing.isEmpty, "\(backend): \(missing.count) sends\n\(missing.prefix(10).joined(separator: "\n"))")
        }
    }
}
