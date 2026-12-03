import SeeCore
import SeeDWARF
import SeeTypes

/// Converts one DWARF type and the layouts it references before editing the archive.
struct DWARFTypeImport {
    let graph: DWARFTypeGraph
    let archive: TypeArchive
    private var names: [DWARFTypeID: String] = [:]
    private var definitions: [String: TypeDefinition] = [:]

    init(graph: DWARFTypeGraph, archive: TypeArchive) {
        self.graph = graph
        self.archive = archive
    }

    mutating func apply(_ type: DWARFType) throws(SeeError) -> [TypeDefinition] {
        let ref = try convert(type.id, depth: 0)
        if !type.isAggregate, type.kind != .enumeration {
            let name = type.qualifiedName ?? type.name ?? "dwarf_\(String(type.id.rawValue, radix: 16))"
            try add(TypeDefinition(name: name, body: .typedef(ref), origin: .debugInfo))
        }
        let result = definitions.values.sorted { $0.name < $1.name }
        try archive.define(result.filter { archive.definition(named: $0.name) != $0 })
        return result
    }

    private mutating func convert(_ id: DWARFTypeID?, depth: Int) throws(SeeError) -> TypeRef {
        guard let id else { return .void }
        guard depth < 64, let type = graph[id] else { throw .unsupported("Unresolved or recursive DWARF type \(id)") }
        let next = depth + 1
        switch type.kind {
        case .const: return try convert(type.target, depth: next).qualified(.const)
        case .volatile: return try convert(type.target, depth: next).qualified(.volatile)
        case .restrict: return try convert(type.target, depth: next).qualified(.restrict)
        case .typedef, .atomic, .qualifier:
            return try convert(type.target, depth: next)
        case .pointer, .reference, .rvalueReference:
            return .pointer(try convert(type.target, depth: next))
        case .array:
            var element = try convert(type.target, depth: next)
            var count: UInt64 = 1
            for dimension in type.dimensions.reversed() {
                guard dimension.lowerBound == 0, let n = dimension.count, n > 0, n <= UInt64(Int32.max) / count else {
                    throw .unsupported("DWARF array \(id) has unsupported bounds")
                }
                count *= n
                element = .array(element, count: Int(n))
            }
            guard !type.dimensions.isEmpty else { throw .unsupported("DWARF array \(id) has no bounds") }
            return element
        case .base:
            let size = try size(of: type)
            switch type.encoding {
            case "boolean" where size == 1: return .bool
            case "float" where [2, 4, 8, 10, 16].contains(size): return .float(size: size)
            case "signed", "signed_char": return .int(size: size, signed: true)
            case "unsigned", "unsigned_char", "address": return .int(size: size, signed: false)
            default: throw .unsupported("Unsupported DWARF base type \(graph.name(of: id))")
            }
        case .structure, .class, .union, .enumeration:
            return try record(type, depth: next)
        case .subroutine:
            let result = try convert(type.target, depth: next)
            let parameters = try type.parameters.map { parameter throws(SeeError) -> FunctionPrototype.Parameter in
                guard let parameter else { throw .unsupported("DWARF function type \(id) has an unknown parameter type") }
                return FunctionPrototype.Parameter(type: try convert(parameter, depth: next))
            }
            return .function(FunctionPrototype(returnType: result, parameters: parameters, variadic: type.isVariadic))
        case .unspecified where type.name == "void": return .void
        default: throw .unsupported("DWARF type \(id) has unsupported kind \(type.kind.rawValue)")
        }
    }

    private mutating func record(_ original: DWARFType, depth: Int) throws(SeeError) -> TypeRef {
        let type = original.isDeclaration ? graph[graph.canonical(original.id)] ?? original : original
        if let name = names[type.id] { return .named(name) }
        let name = type.qualifiedName ?? type.name ?? "dwarf_\(String(type.id.rawValue, radix: 16))"
        names[type.id] = name
        let body: TypeDefinition.Body
        if type.kind == .enumeration {
            let encoding = graph.stripped(type.target).flatMap { graph[$0]?.encoding } ?? type.encoding
            body = .enumeration(EnumLayout(size: try size(of: type), signed: encoding?.hasPrefix("unsigned") != true,
                                           values: type.enumerators.map { .init(name: $0.name, value: $0.value) }))
        } else {
            let total = type.isDeclaration ? 0 : try size(of: type)
            let members = try type.members.enumerated().filter { !$0.element.isStatic }.map {
                (index, field) throws(SeeError) -> Member in
                guard let id = field.type,
                      let width = graph.size(of: id, pointerSize: UInt64(archive.dataModel.pointerSize)),
                      width > 0, width <= UInt64(total),
                      let offset = field.byteOffset ?? (type.kind == .union ? 0 : field.bitOffset.map { $0 / 8 }),
                      offset <= UInt64(total) - width,
                      field.bitSize == nil || (field.bitOffset.map { $0 >= offset * 8 && $0 - offset * 8 < width * 8 } == true
                                               && field.bitSize! <= width * 8 - (field.bitOffset! - offset * 8)) else {
                    throw .unsupported("DWARF field \(field.name ?? String(index)) in \(name) lacks a supported fixed layout")
                }
                return Member(name: field.name ?? "field_\(index)", offset: Int(offset),
                              type: try convert(id, depth: depth), bitOffset: field.bitOffset.map { Int($0 - offset * 8) },
                              bitSize: field.bitSize.map(Int.init))
            }
            let layout = StructLayout(size: total, alignment: 1,
                                      members: members.sorted { ($0.offset, $0.bitOffset ?? 0) < ($1.offset, $1.bitOffset ?? 0) })
            body = type.kind == .union ? .union(layout) : .structure(layout)
        }
        try add(TypeDefinition(name: name, body: body, origin: .debugInfo))
        return .named(name)
    }

    private mutating func add(_ definition: TypeDefinition) throws(SeeError) {
        if let existing = definitions[definition.name] ?? archive.definition(named: definition.name), existing != definition {
            throw .invalidArgument(field: "id", message: "Type name '\(definition.name)' already exists in the archive or import")
        }
        definitions[definition.name] = definition
    }

    private func size(of type: DWARFType) throws(SeeError) -> Int {
        guard let size = type.byteSize, size > 0, size <= UInt64(Int32.max) else {
            throw .unsupported("DWARF type \(type.id) has no supported byte size")
        }
        return Int(size)
    }
}
