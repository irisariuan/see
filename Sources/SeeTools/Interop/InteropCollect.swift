import SeeCore
public import SeeAnalysis
import SeeTypes
import Foundation

/// Gathers a program's analysis into an `InteropAnalysis` for the exporters.
public enum InteropCollector {
    /// - Parameter allNames: also export loader/analysis names of non-function addresses
    ///   (otherwise only user names and every function's name).
    public static func collect(_ program: Program, format: InteropFormat, allNames: Bool = false) -> InteropAnalysis {
        var out = InteropAnalysis(format: format, imageBase: program.image.imageBase, programName: program.url.lastPathComponent)
        let archive = TypeArchive.forProgram(program)
        let signatures = archive.signatures()
        var functionAddresses = Set<Address>()
        for f in program.functions() {
            functionAddresses.insert(f.address)
            let name = program.name(at: f.address)
            let proto = signatures[f.address].map { CRender.prototype($0, name: InteropText.sanitizedName(name ?? "sub_\(String(f.address, radix: 16))"), resolver: archive) }
            out.functions.append(.init(address: f.address, name: name, prototype: proto, end: f.blocks.isEmpty ? nil : f.highAddress))
        }
        var names = program.userNames()
        if allNames {
            for s in program.allSymbols() where !s.isFunction && names[s.address] == nil { names[s.address] = s.displayName }
        }
        for (a, n) in names.sorted(by: { $0.key < $1.key }) where !functionAddresses.contains(a) {
            out.symbols.append(.init(address: a, name: n))
        }

        for (a, t) in program.comments() { out.comments.append(.init(address: a, kind: .regular, text: t)) }
        let listing = ListingAnnotations.forProgram(program)
        for kind in [InteropCommentKind.repeatable, .pre, .post, .plate] {
            guard let k = CommentKind(rawValue: kind.rawValue) else { continue }
            for (a, t) in listing.comments(kind: k) { out.comments.append(.init(address: a, kind: kind, text: t)) }
        }
        out.comments.sort { ($0.address, $0.kind.rawValue) < ($1.address, $1.kind.rawValue) }

        for b in program.bookmarks() { out.bookmarks.append(.init(address: b.address, category: b.tags.first, note: b.note)) }
        out.bookmarks.sort { $0.address < $1.address }

        out.types = orderedTypes(archive).map { CRender.definition($0, resolver: archive) }

        let items = DataItems.forProgram(program)
        for item in items.items() {
            var d = InteropAnalysis.DataDefinition(address: item.address, type: "byte", name: names[item.address], size: item.size)
            switch item.type {
            case .string(let enc, let length):
                d.type = enc == .utf16 ? "utf16" : (enc == .pascal ? "pascal" : "string")
                d.count = length
            case .value(let t):
                if case .array(let e, let n) = t.unqualified {
                    d.type = typeName(e, archive)
                    d.count = n
                } else {
                    d.type = typeName(t, archive)
                }
            }
            out.data.append(d)
        }
        return out
    }

    /// See's data keyword for simple types, else the C type text.
    static func typeName(_ t: TypeRef, _ archive: TypeArchive) -> String {
        switch t.unqualified {
        case .int(1, false), .undefined(1): "byte"
        case .int(2, false), .undefined(2): "word"
        case .int(4, false), .undefined(4): "dword"
        case .int(8, false), .undefined(8): "qword"
        case .float(4): "float"
        case .float(8): "double"
        case .pointer(.void): "pointer"
        default: CRender.declaration(t, name: "", resolver: archive)
        }
    }

    /// User types, each after the types it refers to.
    static func orderedTypes(_ archive: TypeArchive) -> [TypeDefinition] {
        let user = archive.userTypes()
        let byName = Dictionary(user.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        var done = Set<String>(), visiting = Set<String>()
        var out: [TypeDefinition] = []
        func visit(_ d: TypeDefinition) {
            guard !done.contains(d.name), visiting.insert(d.name).inserted else { return }
            for n in d.referencedNames.sorted() where n != d.name { if let dep = byName[n] { visit(dep) } }
            visiting.remove(d.name)
            done.insert(d.name)
            out.append(d)
        }
        for d in user { visit(d) }
        return out
    }
}
