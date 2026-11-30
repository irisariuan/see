import SeeCore
import SeePDB
import SeeTypes

/// Converts one PDB (TPI) type and the layouts it references before editing the archive.
struct PDBTypeImport {
    let table: PDBTypeTable
    let archive: TypeArchive
    private var names: [UInt32: String] = [:]
    private var definitions: [String: TypeDefinition] = [:]

    init(table: PDBTypeTable, archive: TypeArchive) {
        self.table = table
        self.archive = archive
    }

    static func defaultName(_ t: PDBType) -> String { t.name ?? "pdb_\(String(t.index, radix: 16))" }

    mutating func apply(_ ti: UInt32) throws(SeeError) -> [TypeDefinition] {
        guard let type = table[ti] else { throw .notFound("no PDB type \(String(format: "0x%x", ti))") }
        let ref = try convert(ti, depth: 0)
        if !type.isAggregate, type.kind != .enumeration {
            try add(TypeDefinition(name: Self.defaultName(type), body: .typedef(ref), origin: .debugInfo))
        }
        let result = definitions.values.sorted { $0.name < $1.name }
        try archive.define(result.filter { archive.definition(named: $0.name) != $0 })
        return result
    }

    private mutating func convert(_ ti: UInt32, depth: Int) throws(SeeError) -> TypeRef {
        guard depth < 64, let type = table[ti] else { throw .unsupported("Unresolved or recursive PDB type \(String(format: "0x%x", ti))") }
        let next = depth + 1
        switch type.kind {
        case .base:
            guard let b = PDBBaseType.info(ti & 0xff) else { throw .unsupported("Unknown PDB base type \(String(format: "0x%x", ti))") }
            switch b.encoding {
            case .void: return .void
            case .bool: return b.size == 1 ? .bool : .int(size: b.size, signed: false)
            case .char: return b.size == 1 ? .char : .int(size: b.size, signed: true)
            case .signed, .hresult: return .int(size: b.size, signed: true)
            case .unsigned, .wchar: return .int(size: b.size, signed: false)
            case .float:
                guard [2, 4, 8, 10, 16].contains(b.size) else { throw .unsupported("Unsupported PDB float size \(b.size)") }
                return .float(size: b.size)
            case .none: throw .unsupported("PDB type \(String(format: "0x%x", ti)) has no type")
            }
        case .pointer:
            if type.pointerMode == 2 || type.pointerMode == 3 {
                return .int(size: type.pointerSize > 0 ? type.pointerSize : table.pointerSize, signed: false) // member pointer
            }
            return .pointer(try convert(type.target, depth: next))
        case .modifier:
            return try convert(type.target, depth: next)
        case .bitfield:
            return try convert(type.target, depth: next)
        case .array:
            let element = try convert(type.target, depth: next)
            guard let total = type.size, let elem = table.size(of: type.target), elem > 0, total % elem == 0,
                  total / elem <= UInt64(Int32.max) else {
                throw .unsupported("PDB array \(String(format: "0x%x", ti)) has unsupported bounds")
            }
            return .array(element, count: Int(total / elem))
        case .procedure, .memberFunction:
            let result = type.target == 0 ? TypeRef.void : try convert(type.target, depth: next)
            let parameters = try type.parameters.map { p throws(SeeError) -> FunctionPrototype.Parameter in
                FunctionPrototype.Parameter(type: try convert(p, depth: next))
            }
            return .function(FunctionPrototype(returnType: result, parameters: parameters, variadic: type.isVariadic))
        case .structure, .class, .union, .interface, .enumeration:
            return try record(ti, depth: next)
        default:
            throw .unsupported("PDB type \(String(format: "0x%x", ti)) has unsupported kind \(type.kind.rawValue)")
        }
    }

    private mutating func record(_ original: UInt32, depth: Int) throws(SeeError) -> TypeRef {
        let ti = table.definition(of: original)
        guard let type = table[ti] else { throw .notFound("no PDB type \(String(format: "0x%x", ti))") }
        if let name = names[ti] { return .named(name) }
        let name = Self.defaultName(type)
        names[ti] = name
        let body: TypeDefinition.Body
        if type.kind == .enumeration {
            let base = PDBBaseType.info(table.stripped(type.target) & 0xff)
            guard let size = table.size(of: type.target), size > 0, size <= 16 else {
                throw .unsupported("PDB enum \(name) has no supported underlying type")
            }
            let signed = base.map { $0.encoding == .signed || $0.encoding == .char || $0.encoding == .hresult } ?? true
            body = .enumeration(EnumLayout(size: Int(size), signed: signed, values: type.enumerators.map { .init(name: $0.name, value: $0.value) }))
        } else {
            let total = type.isForwardReference ? 0 : Int(clamping: type.size ?? 0)
            guard type.isForwardReference || (type.size ?? 0) > 0 else { throw .unsupported("PDB type \(name) has no size") }
            var members: [Member] = []
            for (index, field) in type.members.enumerated() where field.kind != .staticMember {
                let storage = table[field.type].flatMap { $0.kind == .bitfield ? $0.target : nil } ?? field.type
                guard let width = table.size(of: storage), width > 0, width <= UInt64(total),
                      field.offset <= UInt64(total) - width,
                      field.bitSize == nil || (field.bitOffset! >= 0 && field.bitSize! > 0 && field.bitOffset! + field.bitSize! <= Int(width) * 8) else {
                    throw .unsupported("PDB field \(field.name.isEmpty ? String(index) : field.name) in \(name) lacks a supported fixed layout")
                }
                let fieldName: String
                if field.kind == .baseClass {
                    fieldName = "base_" + (table[table.definition(of: field.type)]?.name ?? String(index))
                        .map { $0.isLetter || $0.isNumber ? $0 : "_" }.reduce(into: "") { $0.append($1) }
                } else {
                    fieldName = field.name.isEmpty ? "field_\(index)" : field.name
                }
                members.append(Member(name: fieldName, offset: Int(field.offset), type: try convert(storage, depth: depth),
                                      bitOffset: field.bitOffset, bitSize: field.bitSize))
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
}
