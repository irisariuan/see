import Testing
import SeeAnalysis

/// Renaming a demangled name edits only its entity name; the context around it stays.
struct EditableNameTests {
    func core(_ s: String) -> String { Demangler.editableParts(s).core }

    @Test func protocolWitnessEditsOnlyTheRequirement() {
        let s = "protocol witness for Swift.Hashable._rawHashValue(seed: Swift.Int) -> Swift.Int in conformance Search.AIProvider : Swift.Hashable"
        let p = Demangler.editableParts(s)
        #expect(p.prefix == "protocol witness for ")
        #expect(p.core == "Swift.Hashable._rawHashValue")
        #expect(p.suffix == "(seed: Swift.Int) -> Swift.Int in conformance Search.AIProvider : Swift.Hashable")
        #expect(p.full == s && p.isPartial)
        #expect(p.replacingCore(with: "Swift.Hashable.hashSeed") ==
                "protocol witness for Swift.Hashable.hashSeed(seed: Swift.Int) -> Swift.Int in conformance Search.AIProvider : Swift.Hashable")
    }

    @Test func commonSwiftForms() {
        #expect(core("Search.AIProvider.init(name: Swift.String) -> Search.AIProvider") == "Search.AIProvider.init")
        #expect(core("Search.Model.count.getter : Swift.Int") == "Search.Model.count")
        #expect(core("Search.Model.count.setter : Swift.Int") == "Search.Model.count")
        #expect(core("static Search.Model.shared.getter : Search.Model") == "Search.Model.shared")
        #expect(core("merged Search.View.body.getter : some") == "Search.View.body")
        #expect(core("partial apply for closure #1 (Swift.Int) -> () in Search.Loader.load() -> ()") == "Search.Loader.load")
        #expect(core("generic specialization <Swift.Int> of Search.Box.get() -> A") == "Search.Box.get")
        #expect(core("Search.Box<A>.get() -> A") == "Search.Box<A>.get")
        #expect(core("(extension in Foundation):Swift.String.trimmed() -> Swift.String") == "Swift.String.trimmed")
        #expect(core("@objc Search.Controller.viewDidLoad() -> ()") == "Search.Controller.viewDidLoad")
        #expect(core("type metadata accessor for Search.AIProvider") == "Search.AIProvider")
    }

    @Test func plainNamesAreEditableWhole() {
        for s in ["main", "sub_100003f20", "_objc_msgSend", "-[NSView setFrame:]", "+[Foo shared]", "operator new(unsigned long)"] {
            let p = Demangler.editableParts(s)
            #expect(p.core == s && !p.isPartial, "\(s)")
        }
    }
}
