import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeAnalysis
@testable import SeeTools

/// Swift and Objective-C metadata analyzers: fixtures compiled with `xcrun swiftc` /
/// `xcrun clang -fobjc-arc`, a stripped Swift build, the MCP tools, and real system binaries.
@Suite(.serialized) struct MetadataTests {
    static let swiftSource = """
    import Foundation

    public protocol Shape {
        associatedtype Unit
        var area: Double { get }
        func describe() -> String
    }

    public protocol Named { var name: String { get } }

    open class Animal {
        public var name: String
        public var legs: Int
        public init(name: String, legs: Int) { self.name = name; self.legs = legs }
        open func speak() -> String { "..." }
        open func move(distance: Int) -> Int { distance * legs }
    }

    public final class Dog: Animal, Named {
        public var breed: String = "mutt"
        public override func speak() -> String { "Woof" }
        public override func move(distance: Int) -> Int { distance * 2 }
    }

    public struct Circle: Shape {
        public typealias Unit = Double
        public var radius: Double
        public let label: String
        public var area: Double { radius * radius * 3.14 }
        public func describe() -> String { "circle \\(label)" }
    }

    public enum Token {
        case number(Int)
        case word(String)
        indirect case pair(Token, Token)
        case end
        case empty
    }

    public struct Box<T> {
        public var value: T
        public var count: Int
    }

    public class Stack<Element> {
        public var items: [Element] = []
        public init() {}
        public func push(_ e: Element) { items.append(e) }
        public func pop() -> Element? { items.popLast() }
    }

    @objc public class Greeter: NSObject {
        @objc public var greeting: String = "hi"
        @objc public func greet(_ who: String) -> String { "\\(greeting) \\(who)" }
    }

    extension Circle: Equatable {}
    extension Animal { public struct Tag { public var id: Int; public var owner: Animal? } }
    public struct Pair<A: Hashable, B> where B: Equatable { public var a: A; public var b: B }

    @inline(never) func use(_ a: Animal) -> String { a.speak() + String(a.move(distance: 3)) }

    let d = Dog(name: "rex", legs: 4)
    print(use(d), Circle(radius: 2, label: "c").describe(), Token.pair(.number(1), .end), Box(value: 1, count: 2).count)
    let s = Stack<Int>(); s.push(1); print(s.pop() ?? 0, Greeter().greet("x"))
    print(Animal.Tag(id: 1, owner: nil).id, Pair(a: 1, b: "x").b)
    """

    static let objcSource = """
    #import <Foundation/Foundation.h>
    @protocol Greeting <NSObject>
    - (NSString *)greet:(NSString *)name;
    @optional
    - (void)wave;
    @property (nonatomic, readonly) NSInteger mood;
    @end

    @interface Person : NSObject <Greeting> {
      @public int _age;
      double _height;
    }
    @property (nonatomic, copy) NSString *name;
    @property (nonatomic, assign) NSInteger mood;
    @property (class, nonatomic, readonly) NSInteger population;
    + (instancetype)personNamed:(NSString *)n;
    @end
    @implementation Person
    + (NSInteger)population { return 7; }
    + (instancetype)personNamed:(NSString *)n { Person *p = [Person new]; p.name = n; return p; }
    - (NSString *)greet:(NSString *)name { return [NSString stringWithFormat:@"%@ greets %@ %d %f", self.name, name, _age, _height]; }
    @end

    @interface NSString (SeeExtras) <Greeting>
    - (NSString *)see_reversed;
    + (NSString *)see_make;
    @property (nonatomic, readonly) NSInteger see_score;
    @end
    @implementation NSString (SeeExtras)
    - (NSString *)see_reversed { return self; }
    + (NSString *)see_make { return @"x"; }
    - (NSInteger)see_score { return 1; }
    - (NSString *)greet:(NSString *)name { return name; }
    - (NSInteger)mood { return 0; }
    @end
    int main(void) { @autoreleasepool { NSLog(@"%@ %@", [[Person personNamed:@"a"] greet:@"b"], [@"q" see_reversed]); } return 0; }
    """

    /// Fixture binaries, built once per test process: (swift, swift stripped, objc).
    static let fixtures: Result<(swift: String, stripped: String, objc: String), any Error> = Result {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("see-meta-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let swiftSrc = dir.appendingPathComponent("fx.swift"), objcSrc = dir.appendingPathComponent("p.m")
        try swiftSource.write(to: swiftSrc, atomically: true, encoding: .utf8)
        try objcSource.write(to: objcSrc, atomically: true, encoding: .utf8)
        let swiftBin = dir.appendingPathComponent("fx").path, stripped = dir.appendingPathComponent("fx_stripped").path
        let objcBin = dir.appendingPathComponent("p").path
        try run(["swiftc", "-O", "-module-name", "main", swiftSrc.path, "-o", swiftBin])
        try FileManager.default.copyItem(atPath: swiftBin, toPath: stripped)
        try run(["strip", stripped])
        try run(["clang", "-fobjc-arc", "-framework", "Foundation", objcSrc.path, "-o", objcBin])
        return (swiftBin, stripped, objcBin)
    }

    static func run(_ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = args
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw SeeError.engine("xcrun \(args.joined(separator: " ")) failed") }
    }

    static func fixture() throws -> (swift: String, stripped: String, objc: String) {
        switch fixtures {
        case .success(let f): return f
        case .failure(let e): try Test.cancel("cannot build fixtures: \(e)")
        }
    }

    static func load(_ path: String) throws -> LoadedImage {
        try Loader.load(url: URL(fileURLWithPath: path), options: .init(architecture: nil))
    }

    static func analysed(_ path: String) throws -> Program {
        let p = Program(id: "t", image: try load(path), url: URL(fileURLWithPath: path))
        Analyzer(program: p).run()
        return p
    }

    // MARK: Swift

    @Test func swiftTypesFieldsAndClasses() throws {
        let m = try Self.load(Self.fixture().swift).swift
        #expect(m.sections.contains { $0.name == "__swift5_types" })

        let animal = try #require(m.type(named: "main.Animal"))
        #expect(animal.kind == .class)
        #expect(animal.module == "main")
        #expect(animal.fields.map(\.name) == ["name", "legs"])
        #expect(animal.fields.map(\.typeName) == ["Swift.String", "Swift.Int"])
        #expect(animal.fields.allSatisfy { $0.isVar })
        #expect(animal.vtable.count == 9)
        #expect(animal.vtable.map(\.kind) == [.getter, .setter, .modify, .getter, .setter, .modify, .`init`, .method, .method])
        #expect(animal.vtable.allSatisfy { $0.implementation != nil })
        #expect(animal.accessFunction != nil)
        // Unstripped: labels come from the method descriptor symbols.
        #expect(animal.vtable.contains { $0.label.hasPrefix("speak()") }, "\(animal.vtable.map(\.label))")

        let dog = try #require(m.type(named: "Dog"))
        #expect(dog.superclass == "main.Animal")
        #expect(dog.fields.map(\.name) == ["breed"])
        #expect(dog.overrides.count == 3)
        #expect(dog.overrides.allSatisfy { $0.baseClass == "main.Animal" && $0.implementation != nil })
        #expect(dog.overrides.contains { $0.label == "main.Dog.speak() -> Swift.String" }, "\(dog.overrides.map(\.label))")

        let tag = try #require(m.type(named: "main.Animal.Tag"))
        #expect(tag.kind == .struct && tag.parent == "main.Animal")
        #expect(tag.fields.map(\.typeName) == ["Swift.Int", "Swift.Optional<main.Animal>"])

        let circle = try #require(m.type(named: "Circle"))
        #expect(circle.fields.map(\.name) == ["radius", "label"])
        #expect(circle.fields.map(\.isVar) == [true, false])
    }

    @Test func swiftEnumsGenericsProtocolsAndConformances() throws {
        let m = try Self.load(Self.fixture().swift).swift
        let token = try #require(m.type(named: "main.Token"))
        #expect(token.numPayloadCases == 3 && token.numEmptyCases == 2)
        let cases = token.enumCases
        #expect(cases.map(\.name) == ["number", "word", "pair", "end", "empty"])
        #expect(cases.map(\.payloadType) == ["Swift.Int", "Swift.String", "(main.Token, main.Token)", nil, nil])
        #expect(cases[2].isIndirect)

        let box = try #require(m.type(named: "Box"))
        #expect(box.isGeneric && box.generics?.parameterCount == 1)
        #expect(box.displayName == "main.Box<A>")
        #expect(box.fields.map(\.typeName) == ["A", "Swift.Int"])
        let stack = try #require(m.type(named: "Stack"))
        #expect(stack.fields.first?.typeName == "Swift.Array<A>")
        #expect(stack.vtable.count == 6)
        let pair = try #require(m.type(named: "Pair"))
        #expect(pair.generics?.description == "<A, B where A: Swift.Hashable, B: Swift.Equatable>")

        let shape = try #require(m.type(named: "main.Shape"))
        #expect(shape.kind == .protocol)
        #expect(shape.associatedTypeNames == ["Unit"])
        #expect(shape.protocolRequirements.map(\.kind) == [.associatedTypeAccessFunction, .getter, .method])

        let circle = try #require(m.type(named: "main.Circle"))
        let protos = Set(m.conformances(of: circle).map(\.protocolName))
        #expect(protos == ["main.Shape", "Swift.Equatable"])
        let shapeConf = try #require(m.conformances(of: circle).first { $0.protocolName == "main.Shape" })
        #expect(shapeConf.witnessTable != nil && shapeConf.protocolDescriptor == shape.address)
        #expect(m.conformers(of: "main.Named").map(\.typeName) == ["main.Dog"])
        let assoc = try #require(m.associatedTypes(of: circle).first)
        #expect(assoc.protocolName == "main.Shape")
        #expect(assoc.entries.map(\.name) == ["Unit"] && assoc.entries.first?.typeName == "Swift.Double")
    }

    @Test func swiftClassesExposedToObjC() throws {
        let img = try Self.load(Self.fixture().swift)
        let greeter = try #require(img.objc.classes.first { $0.swiftName == "main.Greeter" })
        #expect(greeter.name.hasPrefix("_Tt"))
        #expect(greeter.isSwift)
        #expect(greeter.methods.contains { $0.selector == "greet:" })
        #expect(greeter.properties.contains { $0.name == "greeting" })
        #expect(img.objc.classNamed("main.Greeter")?.address == greeter.address)
        #expect(img.swift.type(named: "main.Greeter")?.kind == .class)
    }

    @Test func strippedSwiftBinaryGetsMetadataNames() throws {
        let path = try Self.fixture().stripped
        let p = try Self.analysed(path)
        #expect(!p.image.symbols.contains { $0.name.contains("6Animal") }, "fixture is stripped")
        let m = p.image.swift
        let animal = try #require(m.type(named: "main.Animal"))
        // Accessors are matched to the stored vars; other entries are numbered.
        #expect(animal.vtable.map(\.label) == ["name.getter", "name.setter", "name.modify", "legs.getter", "legs.setter", "legs.modify",
                                              "init#6", "method#7", "method#8"])
        for m in animal.vtable {
            let impl = try #require(m.implementation)
            #expect(p.function(at: impl) != nil, "vtable entry \(m.label) seeded as a function")
            #expect(p.name(at: impl)?.hasPrefix("main.") == true, "\(m.label) → \(p.name(at: impl) ?? "nil")")
        }
        let getter = try #require(animal.vtable[0].implementation)
        #expect(p.name(at: getter) == "main.Animal.name.getter")
        let accessor = try #require(animal.accessFunction)
        #expect(p.name(at: accessor) == "type metadata accessor for main.Animal")
        let dog = try #require(m.type(named: "main.Dog"))
        let ov = try #require(dog.overrides.first { $0.baseMethod == "main.Animal.method#7" }?.implementation)
        #expect(p.name(at: ov) == "main.Dog.method#7")
        let circle = try #require(m.type(named: "main.Circle"))
        let wt = try #require(m.conformances(of: circle).first { $0.protocolName == "main.Shape" }?.witnessTable)
        #expect(p.name(at: wt) == "protocol witness table for main.Circle : main.Shape")
        #expect(p.functions().contains { p.name(at: $0.address)?.hasPrefix("protocol witness for main.Shape.") == true })
    }

    // MARK: Objective-C

    @Test func objcPropertiesIvarsProtocolsAndCategories() throws {
        let img = try Self.load(Self.fixture().objc)
        let person = try #require(img.objc.classes.first { $0.name == "Person" })
        #expect(person.superclass == "NSObject")
        #expect(person.ivars == ["_age", "_height", "_name", "_mood"])
        #expect(person.ivarList.map(\.type) == ["i", "d", "@\"NSString\"", "q"])
        #expect(person.ivarList.map(\.offset) == [8, 16, 24, 32])
        let name = try #require(person.properties.first { $0.name == "name" })
        #expect(name.attributes == "T@\"NSString\",C,N,V_name")
        #expect(name.isCopy && name.ivar == "_name" && name.type == "@\"NSString\"")
        #expect(person.classProperties.map(\.name) == ["population"])
        #expect(Set(person.classMethods.map(\.selector)) == ["population", "personNamed:"])
        #expect(person.instanceMethods.contains { $0.selector == "greet:" })
        #expect(person.protocols == ["Greeting"])

        let greeting = try #require(img.objc.protocolNamed("Greeting"))
        #expect(greeting.protocols == ["NSObject"])
        #expect(greeting.requiredMethods.map(\.selector) == ["greet:"])
        #expect(Set(greeting.optionalMethods.map(\.selector)) == ["wave", "mood"])
        #expect(greeting.properties.map(\.name) == ["mood"])
        #expect(Set(greeting.adoptingClasses) == ["Person", "NSString(SeeExtras)"])

        let cat = try #require(img.objc.classes.first { $0.isCategory })
        #expect(cat.name == "NSString(SeeExtras)")
        #expect(cat.categoryClass == "NSString" && cat.categoryName == "SeeExtras")
        #expect(cat.classMethods.map(\.selector) == ["see_make"])
        #expect(cat.instanceMethods.contains { $0.selector == "see_reversed" })
        #expect(cat.properties.first?.name == "see_score")
        #expect(cat.protocols == ["Greeting"])
        #expect(cat.displayName(cat.classMethods[0]) == "+[NSString(SeeExtras) see_make]")
    }

    // MARK: Tools

    @Test func metadataTools() async throws {
        let f = try Self.fixture()
        let r = ToolRegistry(workspace: Workspace(projectsDirectory: nil))
        for name in ["swift_types", "swift_type", "swift_conformances", "objc_protocols", "objc_class", "objc_classes"] {
            #expect(r.spec(name) != nil, "\(name)")
        }
        let open = try await r.call("open_binary", arguments: ["path": .string(f.stripped), "wait_seconds": 60])
        let id = try #require(open.structured["binary_id"]?.stringValue)
        let types = try await r.call("swift_types", arguments: ["binary_id": .string(id), "kind": "class"])
        let names = types.structured["types"]?.arrayValue?.compactMap { $0["name"]?.stringValue } ?? []
        #expect(names.contains("main.Animal") && names.contains("main.Stack<A>") && !names.contains("main.Circle"))
        let dog = try await r.call("swift_type", arguments: ["binary_id": .string(id), "name": "Dog"])
        #expect(dog.structured["superclass"]?.stringValue == "main.Animal")
        #expect(dog.structured["overrides"]?.arrayValue?.count == 3)
        #expect(dog.structured["conformances"]?.arrayValue?.first?["protocol"]?.stringValue == "main.Named")
        let animal = try await r.call("swift_type", arguments: ["binary_id": .string(id), "name": "main.Animal"])
        let vt = animal.structured["vtable"]?.arrayValue ?? []
        #expect(vt.first?["name"]?.stringValue == "main.Animal.name.getter")
        let animalAddr = try #require(animal.structured["address"]?.stringValue)
        let byAddr = try await r.call("swift_type", arguments: ["binary_id": .string(id), "address": .string(animalAddr)])
        #expect(byAddr.structured["full_name"]?.stringValue == "main.Animal")
        let token = try await r.call("swift_type", arguments: ["binary_id": .string(id), "name": "Token"])
        #expect(token.structured["cases"]?.arrayValue?.count == 5)
        let confs = try await r.call("swift_conformances", arguments: ["binary_id": .string(id), "protocol": "Shape"])
        #expect(confs.structured["conformances"]?.arrayValue?.first?["type"]?.stringValue == "main.Circle")

        let open2 = try await r.call("open_binary", arguments: ["path": .string(f.objc), "wait_seconds": 60])
        let id2 = try #require(open2.structured["binary_id"]?.stringValue)
        let cls = try await r.call("objc_class", arguments: ["binary_id": .string(id2), "name": "Person"])
        #expect(cls.structured["ivars"]?.arrayValue?.count == 4, "legacy ivar name list kept")
        #expect(cls.structured["properties"]?.arrayValue?.contains { $0["name"]?.stringValue == "name" } == true)
        #expect(cls.structured["class_properties"]?.arrayValue?.count == 1)
        #expect(cls.structured["ivar_details"]?.arrayValue?.first?["offset"] == 8)
        let protos = try await r.call("objc_protocols", arguments: ["binary_id": .string(id2), "name": "Greeting"])
        #expect(protos.structured["adopting_classes"]?.arrayValue?.count == 2)
        let list = try await r.call("objc_protocols", arguments: ["binary_id": .string(id2), "query": "greet"])
        #expect(list.structured["total"] == 1)
    }

    // MARK: Real binaries

    @Test func systemApp() throws {
        let path = "/System/Applications/Calculator.app/Contents/MacOS/Calculator"
        guard FileManager.default.fileExists(atPath: path) else { try Test.cancel("Calculator not installed") }
        let img = try Self.load(path)
        let start = Date()
        let m = img.swift
        let elapsed = Date().timeIntervalSince(start)
        let named = m.types.filter { !$0.name.isEmpty && $0.name != "?" }.count
        print("[metadata] Calculator: \(m.types.count) Swift types (\(m.types.filter { $0.kind == .class }.count) classes), \(m.conformances.count) conformances, \(m.methodCount) vtable entries, \(img.objc.classes.count) ObjC classes, \(img.objc.protocols.count) ObjC protocols in \(String(format: "%.3f", elapsed)) s")
        #expect(m.types.count > 20)
        #expect(named == m.types.count)
        #expect(m.conformances.count > 20)
        #expect(m.conformances.allSatisfy { $0.protocolName != "?" })
        // Field types should demangle (no raw manglings left for the vast majority).
        let fields = m.types.flatMap(\.fields).filter { !$0.mangledTypeName.isEmpty }
        let demangled = fields.filter { $0.typeName != $0.mangledTypeName }.count
        print("[metadata] Calculator: \(demangled)/\(fields.count) field types demangled")
        #expect(fields.isEmpty || Double(demangled) / Double(fields.count) > 0.95)
    }

    @Test func swiftFrontendScale() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["-f", "swift-frontend"]
        let pipe = Pipe()
        p.standardOutput = pipe
        try p.run()
        p.waitUntilExit()
        let path = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard p.terminationStatus == 0, FileManager.default.fileExists(atPath: path) else { try Test.cancel("swift-frontend not found") }
        let img = try Self.load(path)
        let start = Date()
        let m = img.swift
        let elapsed = Date().timeIntervalSince(start)
        let fields = m.types.reduce(0) { $0 + $1.fields.count }
        print("[metadata] swift-frontend: \(m.types.count) Swift types, \(fields) fields, \(m.methodCount) vtable entries, \(m.conformances.count) conformances, \(m.builtinTypes.count) builtins, parsed in \(String(format: "%.3f", elapsed)) s")
        #expect(elapsed < 30)
        var names = MetadataNamingProbe()
        let t0 = Date()
        names.run(img)
        print("[metadata] swift-frontend: \(names.count) metadata names, \(names.seeds) function seeds in \(String(format: "%.3f", Date().timeIntervalSince(t0))) s")
    }
}

/// Runs the naming pass alone (no disassembly) to time it on large images.
struct MetadataNamingProbe {
    var count = 0
    var seeds = 0
    mutating func run(_ image: LoadedImage) {
        var names: [Address: NamedAddress] = [:]
        var fs = Set<Address>()
        MetadataNaming.seed(image: image, names: &names, functionSeeds: &fs)
        count = names.count
        seeds = fs.count
    }
}
