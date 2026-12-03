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
        out.inputSHA256 = program.image.file.sha256()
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

        let items = DataItems.forProgram(program)
        collectFrames(program, archive: archive, into: &out)
        collectListing(program, into: &out)
        for (a, tags) in FunctionTags.forProgram(program).all().sorted(by: { $0.key < $1.key }) where !tags.isEmpty {
            out.functionTags.append(.init(address: a, tags: tags))
        }

        // Enums that equates come from travel too (IDA applies equates as enum members).
        let equateEnums = Set(out.equates.compactMap(\.enumName))
        out.types = orderedTypes(archive, program: program, extraRoots: dataTypeRoots(program).union(equateEnums)).map { CRender.definition($0, resolver: archive) }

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

    /// User types plus every builtin or type-library type they, the prototypes, globals, locals,
    /// stack variables or `extraRoots` use, each after the types it refers to. (The other tool
    /// may not have the same libraries loaded, so used library types travel with the export.)
    static func orderedTypes(_ archive: TypeArchive, program: Program? = nil, extraRoots: Set<String> = []) -> [TypeDefinition] {
        let user = archive.userTypes()
        var roots = Set(user.map(\.name)).union(extraRoots)
        for f in archive.signatures().values { roots.formUnion(f.referencedNames) }
        for g in archive.globals().values { roots.formUnion(g.type.referencedNames) }
        for m in archive.allLocalTypes().values { for t in m.values { roots.formUnion(t.referencedNames) } }
        if let program {
            for m in StackFrames.forProgram(program).snapshot.members.values {
                for ov in m.values { if let t = ov.type { roots.formUnion(t.referencedNames) } }
            }
        }
        var byName: [String: TypeDefinition] = [:]
        for n in archive.closure(of: roots) { if let d = archive.definition(named: n) { byName[n] = d } }
        var done = Set<String>(), visiting = Set<String>()
        var out: [TypeDefinition] = []
        func visit(_ d: TypeDefinition) {
            guard !done.contains(d.name), visiting.insert(d.name).inserted else { return }
            for n in d.referencedNames.sorted() where n != d.name { if let dep = byName[n] { visit(dep) } }
            visiting.remove(d.name)
            done.insert(d.name)
            out.append(d)
        }
        for n in byName.keys.sorted() { if let d = byName[n] { visit(d) } }
        return out
    }

    /// Named types used by defined data items.
    static func dataTypeRoots(_ program: Program) -> Set<String> {
        var roots = Set<String>()
        for item in DataItems.forProgram(program).items() { if case .value(let t) = item.type { roots.formUnion(t.referencedNames) } }
        return roots
    }

    /// User stack frame members and decompiler local names/types.
    static func collectFrames(_ program: Program, archive: TypeArchive, into out: inout InteropAnalysis) {
        func text(_ t: TypeRef) -> String { CRender.declaration(t, name: "", resolver: archive).trimmingCharacters(in: .whitespaces) }
        var stack: [Address: [Int64: InteropAnalysis.StackVariable]] = [:]
        for (f, members) in StackFrames.forProgram(program).snapshot.members {
            for (offset, ov) in members where !ov.deleted && (ov.name != nil || ov.type != nil || ov.size != nil || ov.comment != nil) {
                stack[f, default: [:]][offset] = .init(function: f, offset: offset, name: ov.name, type: ov.type.map(text),
                                                        size: ov.type.flatMap { archive.sizeIfKnown($0) } ?? ov.size, comment: ov.comment)
            }
        }
        let localTypes = archive.allLocalTypes()
        var locals: [Address: [String: InteropAnalysis.LocalVariable]] = [:]
        for (f, names) in program.allLocalNames() {
            for (original, name) in names { locals[f, default: [:]][original] = .init(function: f, original: original, name: name) }
        }
        for (f, types) in localTypes {
            for (original, t) in types { locals[f, default: [:]][original, default: .init(function: f, original: original)].type = text(t) }
        }
        // Stack-named locals (`local_18`, `stack0x8`) are frame slots every tool understands.
        for (f, vars) in locals {
            for (original, v) in vars {
                if let offset = StackFrames.offset(ofDecompilerName: original) {
                    var s = stack[f]?[offset] ?? .init(function: f, offset: offset)
                    if s.name == nil { s.name = v.name }
                    if s.type == nil, let t = v.type { s.type = t; s.size = localTypes[f]?[original].flatMap { archive.sizeIfKnown($0) } }
                    stack[f, default: [:]][offset] = s
                } else {
                    out.locals.append(v)
                }
            }
        }
        out.stackVariables = stack.values.flatMap(\.values).sorted { ($0.function, $0.offset) < ($1.function, $1.offset) }
        out.locals.sort { ($0.function, $0.original) < ($1.function, $1.original) }
    }

    /// Equates, operand display formats and highlight colours.
    static func collectListing(_ program: Program, into out: inout InteropAnalysis) {
        let s = ListingAnnotations.forProgram(program).snapshot
        out.equates = s.equates.sorted { $0.key < $1.key }.map { r, e in
            var q = InteropAnalysis.OperandEquate(address: r.address, operand: r.operand, name: e.name, value: e.value)
            if let src = e.source, src.hasPrefix("enum ") { q.enumName = String(src.dropFirst(5)) }
            return q
        }
        out.operandFormats = s.formats.sorted { $0.key < $1.key }.map { .init(address: $0.key.address, operand: $0.key.operand, format: $0.value.rawValue) }
        out.colors = s.colors.sorted { $0.key < $1.key }.map { .init(address: $0.key, color: $0.value) }
            + s.functionColors.sorted { $0.key < $1.key }.map { .init(address: $0.key, color: $0.value, function: true) }
    }
}
