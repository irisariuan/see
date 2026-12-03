import Foundation
import Testing
@testable import SeeLoaders
@testable import SeeDecompiler
import SeeCore

/// Generic signatures, inner class names, local declarations, lambdas, method references, string
/// concatenation and enum switches (features.jar: `javac -g --release 11` on
/// src/com/example/Features.java and Shade.java), and DEX debug info (debug.dex from make_dex.py).
@Suite struct ManagedFeaturesTests {
    static func text(_ file: String, _ name: String) throws -> String {
        try ManagedFixtures.decompile(try ManagedFixtures.program(file), name).text
    }

    @Test func classFileAttributes() throws {
        let meta = try #require(try ManagedFixtures.load("features.jar").managed)
        let cfs = meta.units.compactMap(\.classFile)
        let features = try #require(cfs.first { $0.thisClass == "com/example/Features" })
        #expect(features.innerClasses.contains { $0.inner == "com/example/Features$Box" && $0.simpleName == "Box" })
        #expect(features.bootstrapMethods.count >= 3)
        let max = try #require(features.methods.first { $0.name == "max" })
        #expect(max.signature == "<T::Ljava/lang/Comparable<TT;>;>(Ljava/util/List<TT;>;)TT;")
        #expect(max.code?.locals.contains { $0.name == "item" && $0.signature == "TT;" } == true)
        let box = try #require(cfs.first { $0.thisClass == "com/example/Features$Box" })
        #expect(box.signature == "<T:Ljava/lang/Object;>Ljava/lang/Object;")
    }

    @Test func signatureParser() {
        let id: (String) -> String = { ManagedText.simpleName(JavaDescriptor.dottedClass($0)) }
        let m = JavaSignature.method("<K:Ljava/lang/Object;V::Ljava/lang/Comparable<-TV;>;>(Ljava/util/Map<TK;+TV;>;[TK;)Ljava/util/List<*>;", inner: id)
        #expect(m.typeParams == "<K, V extends Comparable<? super V>>")
        #expect(m.params == ["Map<K, ? extends V>", "K[]"] && m.ret == "List<?>")
        #expect(JavaSignature.field("Lpkg/Outer<TT;>.Inner<Ljava/lang/String;>;", inner: id) == "Outer<T>.Inner<String>")
        #expect(JavaSignature.field("[[I", inner: id) == "int[][]")
    }

    @Test func genericsLocalsAndInnerClasses() throws {
        let max = try Self.text("features.jar", "com.example.Features.max(java.util.List)")
        #expect(max.contains("static <T extends Comparable<T>> T max(List<T> items) {"), "\(max)")
        #expect(max.contains("    T best;") && max.contains("    T item;"), "\(max)")
        let names = try Self.text("features.jar", "com.example.Features.names(int)")
        #expect(names.contains("static List<String> names(int n) {") && names.contains("    List<String> out;"), "\(names)")
        #expect(names.contains("out.add(\"item\" + i + \"!\");"), "\(names)")
        let boxes = try Self.text("features.jar", "com.example.Features.boxes(java.lang.String)")
        #expect(boxes.contains("static Supplier<Features.Box<String>> boxes(String v) {"), "\(boxes)")
        let get = try Self.text("features.jar", "com.example.Features$Box.get()")
        #expect(get.contains("T get() {"), "\(get)")
    }

    @Test func lambdasAndMethodReferences() throws {
        let lengths = try Self.text("features.jar", "com.example.Features.lengths()")
        #expect(lengths.contains("return (arg0) -> Features.lambda$lengths$0(arg0);"), "\(lengths)")
        let boxes = try Self.text("features.jar", "com.example.Features.boxes(java.lang.String)")
        #expect(boxes.contains("return () -> Features.lambda$boxes$0(v);"), "\(boxes)")
        let parser = try Self.text("features.jar", "com.example.Features.parser()")
        #expect(parser.contains("return Integer::parseInt;"), "\(parser)")
    }

    @Test func enumSwitches() throws {
        // Enum nested in the same class: javac switches on ordinal() directly.
        let color = try Self.text("features.jar", "com.example.Features.colorName(com.example.Features$Color)")
        #expect(color.contains("switch (c) {") && color.contains("case RED:") && color.contains("case GREEN:"), "\(color)")
        // Top-level enum: through the synthetic Features$1.$SwitchMap$… array.
        let depth = try Self.text("features.jar", "com.example.Features.depth(com.example.Shade)")
        #expect(depth.contains("switch (s) {") && depth.contains("case DARK:") && depth.contains("case DIM:"), "\(depth)")
        #expect(!depth.contains("$SwitchMap$"), "\(depth)")
    }

    @Test func dexDebugInfo() throws {
        let img = try ManagedFixtures.load("debug.dex")
        let dex = try #require(img.managed?.units.first?.dex)
        let info = try #require(dex.classes.first?.methods.first?.code?.debugInfo)
        #expect(info.parameterNames == ["factor"])
        #expect(info.locals == [.init(register: 0, name: "base", type: "I", signature: nil, start: 1, end: 4)])
        #expect(info.name(register: 0, pc: 2) == "base" && info.name(register: 0, pc: 0) == nil)
        let scale = try Self.text("debug.dex", "com.example.Debug.scale(int)")
        #expect(scale.contains("static int scale(int factor) {"), "\(scale)")
        #expect(scale.contains("    int base;") && scale.contains("base = 3;") && scale.contains("return base;"), "\(scale)")
    }
}
