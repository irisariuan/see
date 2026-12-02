import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeDecompiler
@testable import SeeTypes

/// Objective-C type encodings → prototypes, and their automatic use by the decompiler.
@Suite struct ObjCPrototypeTests {
    static let archive = TypeArchive(dataModel: .lp64)
    static let decoder = ObjCTypeDecoder(pointerSize: 8) { archive.definition(named: $0) != nil }

    func d(_ s: String) -> TypeRef? { Self.decoder.decode(s) }

    // MARK: Decoder

    @Test func primitives() {
        #expect(d("v") == .void)
        #expect(d("@") == .named("id"))
        #expect(d(":") == .named("SEL"))
        #expect(d("#") == .named("Class"))
        #expect(d("c") == .named("BOOL"))
        #expect(d("B") == .named("BOOL"))
        #expect(d("i") == .int(size: 4, signed: true))
        #expect(d("I") == .int(size: 4, signed: false))
        #expect(d("l") == .int(size: 4, signed: true))
        #expect(d("q") == .int(size: 8, signed: true))
        #expect(d("Q") == .int(size: 8, signed: false))
        #expect(d("s") == .int(size: 2, signed: true))
        #expect(d("C") == .int(size: 1, signed: false))
        #expect(d("f") == .float(size: 4))
        #expect(d("d") == .float(size: 8))
        #expect(d("*") == .pointer(.char))
        #expect(d("?") == .pointer(.void))
    }

    @Test func objectsBlocksAndPointers() {
        #expect(d("@\"NSString\"") == .named("id"))
        #expect(d("@\"<NSCopying>\"") == .named("id"))
        #expect(d("@?") == .named("id"))
        #expect(d("@?<v@?@>") == .named("id"))
        #expect(d("^v") == .pointer(.void))
        #expect(d("^@") == .pointer(.named("id")))
        #expect(d("^?") == .pointer(.void))
        #expect(d("^^i") == .pointer(.pointer(.int(size: 4, signed: true))))
        #expect(d("^{__CFString=}") == .pointer(.void))
        #expect(d("^{CGRect}") == .pointer(.named("CGRect")))
        #expect(d("[4i]") == .array(.int(size: 4, signed: true), count: 4))
    }

    @Test func qualifiersAndOffsetsAreSkipped() {
        #expect(d("r*") == .pointer(.char))
        #expect(d("r^v") == .pointer(.void))
        #expect(d("Vv") == .void)
        #expect(d("no@") == .named("id"))
        #expect(d("Ai") == .int(size: 4, signed: true))
        let m = Self.decoder.decodeMethod("v32@0:8r^{CGPoint=dd}16N^@24")
        #expect(m?.returnType == .void)
        #expect(m?.arguments == [.named("id"), .named("SEL"), .pointer(.named("CGPoint")), .pointer(.named("id"))])
    }

    @Test func structsResolveByNameOrSize() {
        #expect(d("{CGRect={CGPoint=dd}{CGSize=dd}}") == .named("CGRect"))
        #expect(d("{_NSRange=QQ}") == .named("_NSRange"))
        #expect(d("{CGAffineTransform=dddddd}") == .named("CGAffineTransform"))
        // Unknown structs: undefined of the naturally laid-out size.
        #expect(d("{Unknown=ciq}") == .undefined(size: 16))
        #expect(d("{Pad=cc}") == .undefined(size: 2))
        #expect(d("{?=id}") == .undefined(size: 16))
        #expect(d("(U=iq)") == .undefined(size: 8))
        #expect(d("{Nested={Inner=ii}d}") == .undefined(size: 16))
        // Named fields (ivar/property encodings).
        #expect(d("{Named=\"a\"i\"b\"@\"NSString\"\"c\"d}") == .undefined(size: 24))
        #expect(d("{Bits=b1b7i}") == .undefined(size: 8))
        let m = Self.decoder.decodeMethod("{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8")
        #expect(m?.returnType == .named("CGRect"))
    }

    @Test func malformedEncodingsAreRejected() {
        #expect(d("") == nil)
        #expect(d("{CGRect=dd") == nil)
        #expect(d("^") == nil)
        #expect(d("[4") == nil)
        #expect(d("i!") == nil)
        #expect(Self.decoder.decodeMethod("v16@0:8%") == nil)
    }

    // MARK: Names and prototypes

    @Test func parameterNamesFromSelectors() {
        typealias P = ObjCPrototypes
        #expect(P.parameterNames(selector: "openFiles:fromFinderExtension:") == ["files", "fromFinderExtension"])
        #expect(P.parameterNames(selector: "initWithFrame:") == ["frame"])
        #expect(P.parameterNames(selector: "setTitle:") == ["title"])
        #expect(P.parameterNames(selector: "objectForKey:") == ["key"])
        #expect(P.parameterNames(selector: "application:openURLs:") == ["application", "openURLs"])
        #expect(P.parameterNames(selector: "loadURLString:") == ["urlString"])
        #expect(P.parameterNames(selector: "openURLs:") == ["urls"])
        #expect(P.parameterNames(selector: "performSelector:withObject:afterDelay:") == ["selector", "object", "afterDelay"])
        #expect(P.parameterNames(selector: "tableView:tableView:") == ["tableView", "tableView2"])
        #expect(P.parameterNames(selector: "foo::") == ["foo", "arg2"])
        #expect(P.parameterNames(selector: "setDefault:") == ["default_"])
        #expect(P.parameterNames(selector: "count").isEmpty)
    }

    @Test func methodPrototype() throws {
        let p = try #require(ObjCPrototypes.prototype(selector: "openFiles:fromFinderExtension:", types: "v28@0:8@16B24",
                                                      isClassMethod: false, decoder: Self.decoder))
        #expect(p.returnType == .void)
        #expect(p.parameters.map(\.name) == ["self", "_cmd", "files", "fromFinderExtension"])
        #expect(p.parameters.map(\.type) == [.named("id"), .named("SEL"), .named("id"), .named("BOOL")])
        #expect(p.callingConvention == nil)

        let c = try #require(ObjCPrototypes.prototype(selector: "rectFor:", types: "{CGRect={CGPoint=dd}{CGSize=dd}}24@0:8q16",
                                                      isClassMethod: true, decoder: Self.decoder))
        #expect(c.returnType == .named("CGRect"))
        #expect(c.parameters.map(\.type) == [.named("Class"), .named("SEL"), .int(size: 8, signed: true)])

        // Missing, unparsable or arity-mismatched encodings fall back to the decompiler's guess.
        #expect(ObjCPrototypes.prototype(selector: "x:", types: nil, isClassMethod: false, decoder: Self.decoder) == nil)
        #expect(ObjCPrototypes.prototype(selector: "x:", types: "v16@0:8", isClassMethod: false, decoder: Self.decoder) == nil)
        #expect(ObjCPrototypes.prototype(selector: "x:", types: "v24@0:8{bad", isClassMethod: false, decoder: Self.decoder) == nil)
    }

    // MARK: Decompiler integration

    static let source = """
    #import <Foundation/Foundation.h>
    #import <CoreGraphics/CoreGraphics.h>
    @interface Shape : NSObject
    - (void)openFiles:(NSArray *)files fromFinderExtension:(BOOL)flag;
    - (double)areaOfRect:(CGRect)r scale:(double)s;
    @end
    @implementation Shape
    - (void)openFiles:(NSArray *)files fromFinderExtension:(BOOL)flag { if (flag) NSLog(@"%@", files); }
    - (double)areaOfRect:(CGRect)r scale:(double)s { return r.size.width * r.size.height * s; }
    @end
    int main(void) { @autoreleasepool { [[Shape new] openFiles:@[] fromFinderExtension:YES]; } return 0; }
    """

    static let fixture: Result<String, any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-objcproto-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let src = dir.appendingPathComponent("s.m"), bin = dir.appendingPathComponent("s").path
        try source.write(to: src, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-O1", "-fobjc-arc", "-framework", "Foundation", src.path, "-o", bin]
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("clang failed") }
        return bin
    }

    @Test func decompilerUsesMethodPrototypesAndUserSignaturesWin() throws {
        let path: String
        switch Self.fixture {
        case .success(let b): path = b
        case .failure(let e): try Test.cancel("cannot build fixture: \(e)")
        }
        let image = try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: nil))
        let program = Program(id: "t", image: image, url: URL(fileURLWithPath: path))
        Analyzer(program: program).run()
        let shape = try #require(image.objc.classNamed("Shape"))
        let open = try #require(shape.methods.first { $0.selector == "openFiles:fromFinderExtension:" }).implementation
        let area = try #require(shape.methods.first { $0.selector == "areaOfRect:scale:" }).implementation

        let archive = TypeArchive.forProgram(program)
        #expect(archive.automaticSignatures()[open]?.parameters.map(\.name) == ["self", "_cmd", "files", "fromFinderExtension"])
        let decompiler = Decompiler(program: program)
        let text = try decompiler.decompile(open).text
        #expect(text.contains("id self"))
        #expect(text.contains("SEL _cmd"))
        #expect(text.contains("id files"))
        #expect(text.contains("BOOL fromFinderExtension"))
        let areaText = try decompiler.decompile(area).text
        #expect(areaText.contains("CGRect r"))
        #expect(areaText.contains("double scale"))

        // A user signature overrides the automatic one; removing it restores the automatic one.
        try archive.setSignature(try archive.parsePrototype("void f(void *me, void *sel, long things, int yes)"), at: open)
        let user = try decompiler.decompile(open).text
        #expect(user.contains("things"))
        #expect(!user.contains("fromFinderExtension)"))
        try archive.setSignature(nil, at: open)
        #expect(try decompiler.decompile(open).text.contains("BOOL fromFinderExtension"))
    }
}
