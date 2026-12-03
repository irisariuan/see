import SeeCore

/// Everything one unit contributes to the model.
struct UnitResult {
    var functions: [DWARFFunction] = []
    /// Offsets reached through specification/abstract_origin, per function (for qualified names).
    var functionChains: [[UInt64]] = []
    var globals: [DWARFGlobal] = []
    var globalChains: [[UInt64]] = []
    var types: [DWARFType] = []
    /// Declarations inside named scopes: DIE offset → qualified name.
    var declScopes: [UInt64: String] = [:]
    /// DIEs that are stand-ins for a type unit type (DW_AT_signature): offset → real type.
    var aliases: [UInt64: DWARFTypeID] = [:]
    /// DWARF 2/3 bitfields whose storage size is the member type's size: (type, member, bit_offset).
    var legacyBitfields: [(type: Int, member: Int, bitOffset: UInt64)] = []
    var diagnostics: [DWARFDiagnostic] = []
}

/// Walks one unit's DIE tree once and builds functions, globals and types.
struct UnitExtractor {
    let ctx: DWARFContext
    let unit: Unit
    let files: [String]
    /// Scope separator: "." for Swift, "::" otherwise.
    let separator: String
    var result = UnitResult()
    private var declCache: [UInt64: DeclInfo] = [:]

    init(ctx: DWARFContext, unit: Unit) {
        self.ctx = ctx
        self.unit = unit
        files = ctx.files(unit)
        separator = unit.language == 0x1e ? "." : "::"
    }

    enum Role {
        case root
        case scope(String)
        case function(Int, depth: Int)
        /// Inside inlined call `call` of function `f`: inline nesting `depth`, lexical-block `scope`.
        case inlined(Int, call: Int, depth: Int, scope: Int)
        case type(Int)
        case ignore
    }

    /// Name/declaration data merged through specification and abstract_origin links.
    struct DeclInfo {
        var name: String?
        var linkageName: String?
        var declFile: String?
        var declLine: Int?
        var type: DWARFTypeID?
        var external = false
        var chain: [UInt64] = []
    }

    // MARK: Walk

    mutating func run() -> UnitResult {
        do { try walk() } catch {
            result.diagnostics.append(DWARFDiagnostic(unitOffset: UInt64(unit.offset), message: error.message))
        }
        return result
    }

    private mutating func walk() throws(DWARFError) {
        let table = try ctx.abbrevs(unit)
        let sec = ctx.sections[unit.section]
        var c = DWCursor(sec, from: unit.firstDIE, to: unit.end)
        var stack: [Role] = []
        stack.reserveCapacity(32)
        // Root DIE.
        let rootCode = try c.uleb()
        guard rootCode != 0, let rootAbbrev = table.get(rootCode) else { return }
        try unit.skipAttributes(rootAbbrev, &c)
        guard rootAbbrev.hasChildren else { return }
        stack.append(.root)

        while !c.atEnd, !stack.isEmpty {
            let off = UInt64(c.pos) | unit.sectionFlag
            let code = try c.uleb()
            if code == 0 { stack.removeLast(); continue }
            guard let ab = table.get(code) else { throw DWARFError("unknown abbreviation code \(code) at 0x\(String(off, radix: 16))") }
            let parent = stack[stack.count - 1]
            if case .ignore = parent {
                try unit.skipAttributes(ab, &c)
                if ab.hasChildren { stack.append(.ignore) }
                continue
            }
            let role = try handle(tag: ab.tag, abbrev: ab, offset: off, parent: parent, stack: stack, cursor: &c)
            if ab.hasChildren { stack.append(role) }
        }
    }

    /// Handles one DIE; returns the role its children get.
    private mutating func handle(tag: UInt16, abbrev: Abbrev, offset: UInt64, parent: Role, stack: [Role], cursor c: inout DWCursor) throws(DWARFError) -> Role {
        if let kind = Self.typeKind(tag) {
            if case .inlined = parent { try unit.skipAttributes(abbrev, &c); return .ignore }
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            return makeType(kind, d, offset: offset, stack: stack)
        }
        switch (tag, parent) {
        case (DW.TAG.namespace, .root), (DW.TAG.namespace, .scope), (DW.TAG.module, .root), (DW.TAG.module, .scope):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            return .scope(ctx.string(d.name, unit) ?? "(anonymous namespace)")

        case (DW.TAG.subprogram, _):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            return subprogram(d, offset: offset, stack: stack, parent: parent)

        case (DW.TAG.formal_parameter, .function(let f, 0)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            result.functions[f].parameters.append(variable(d, offset: offset, depth: 0))
            return .ignore

        case (DW.TAG.variable, .function(let f, let depth)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            let v = variable(d, offset: offset, depth: depth)
            if case .address(let a)? = v.location {
                let decl = resolve(d)
                result.globals.append(DWARFGlobal(name: decl.name, linkageName: decl.linkageName, qualifiedName: nil, address: a, type: decl.type,
                                                  declFile: decl.declFile, declLine: decl.declLine, isExternal: decl.external,
                                                  enclosingFunction: result.functions[f].displayName, unitOffset: UInt64(unit.offset), dieOffset: offset))
                result.globalChains.append(decl.chain)
            } else {
                result.functions[f].locals.append(v)
            }
            return .ignore

        case (DW.TAG.lexical_block, .function(let f, let depth)):
            try unit.skipAttributes(abbrev, &c)
            return .function(f, depth: depth + 1)

        case (DW.TAG.inlined_subroutine, .function(let f, _)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            result.functions[f].inlinedCalls.append(inlined(d, offset: offset, depth: 1))
            return .inlined(f, call: result.functions[f].inlinedCalls.count - 1, depth: 1, scope: 0)

        case (DW.TAG.inlined_subroutine, .inlined(let f, _, let depth, _)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            result.functions[f].inlinedCalls.append(inlined(d, offset: offset, depth: depth + 1))
            return .inlined(f, call: result.functions[f].inlinedCalls.count - 1, depth: depth + 1, scope: 0)

        case (DW.TAG.lexical_block, .inlined(let f, let call, let depth, let scope)):
            try unit.skipAttributes(abbrev, &c)
            return .inlined(f, call: call, depth: depth, scope: scope + 1)

        case (DW.TAG.formal_parameter, .inlined(let f, let call, _, 0)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            result.functions[f].inlinedCalls[call].parameters.append(variable(d, offset: offset, depth: 0))
            return .ignore

        case (DW.TAG.variable, .inlined(let f, let call, _, let scope)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            let v = variable(d, offset: offset, depth: scope)
            // Function statics inlined with their function are the function's globals, already listed.
            if case .address? = v.location { return .ignore }
            result.functions[f].inlinedCalls[call].locals.append(v)
            return .ignore

        case (DW.TAG.variable, .root), (DW.TAG.variable, .scope):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            globalVariable(d, offset: offset, stack: stack)
            return .ignore

        case (DW.TAG.member, .type(let t)), (DW.TAG.inheritance, .type(let t)), (DW.TAG.variable, .type(let t)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            member(tag, d, typeIndex: t)
            if result.types[t].members.last?.isStatic == true, let n = ctx.string(d.name, unit), let q = qualify(n, stack) {
                result.declScopes[offset] = q
            }
            return .ignore

        case (DW.TAG.enumerator, .type(let t)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            let value: Int64 = d.constValue.k == .uint && d.constValue.b == 0 ? Int64(bitPattern: d.constValue.a) : (d.constValue.signed ?? 0)
            result.types[t].enumerators.append(DWARFEnumerator(name: ctx.string(d.name, unit) ?? "", value: value))
            return .ignore

        case (DW.TAG.subrange_type, .type(let t)), (DW.TAG.generic_subrange, .type(let t)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            let lb = d.lowerBound.signed ?? 0
            var count: UInt64? = d.count.unsigned
            if count == nil, let ub = d.upperBound.signed, d.upperBound.isConstantClass {
                count = ub >= lb ? UInt64(ub - lb + 1) : nil
                // An all-ones udata upper bound marks an unknown bound.
                if d.upperBound.k == .uint, d.upperBound.b == 0, d.upperBound.a == UInt64.max { count = nil }
            }
            result.types[t].dimensions.append(DWARFArrayDimension(count: count, lowerBound: lb))
            return .ignore

        case (DW.TAG.formal_parameter, .type(let t)):
            var d = DIEInfo()
            try unit.readAttributes(abbrev, &c, into: &d)
            result.types[t].parameters.append(ctx.typeID(d.type))
            return .ignore

        case (DW.TAG.unspecified_parameters, .type(let t)):
            try unit.skipAttributes(abbrev, &c)
            result.types[t].isVariadic = true
            return .ignore

        default:
            try unit.skipAttributes(abbrev, &c)
            // Unknown containers at file/namespace scope are transparent (their children may be
            // types, functions or globals); elsewhere their children are not interesting.
            switch parent {
            case .root, .scope: return parent
            default: return .ignore
            }
        }
    }

    // MARK: Entities

    static func typeKind(_ tag: UInt16) -> DWARFTypeKind? {
        switch tag {
        case DW.TAG.base_type: .base
        case DW.TAG.pointer_type: .pointer
        case DW.TAG.reference_type: .reference
        case DW.TAG.rvalue_reference_type: .rvalueReference
        case DW.TAG.const_type: .const
        case DW.TAG.volatile_type: .volatile
        case DW.TAG.restrict_type: .restrict
        case DW.TAG.atomic_type: .atomic
        case DW.TAG.typedef: .typedef
        case DW.TAG.structure_type: .structure
        case DW.TAG.class_type: .class
        case DW.TAG.union_type: .union
        case DW.TAG.enumeration_type: .enumeration
        case DW.TAG.array_type: .array
        case DW.TAG.subroutine_type: .subroutine
        case DW.TAG.ptr_to_member_type: .pointerToMember
        case DW.TAG.unspecified_type: .unspecified
        case DW.TAG.APPLE_ptrauth_type, DW.TAG.immutable_type: .qualifier
        default: nil
        }
    }

    /// Names of the enclosing namespaces and aggregates.
    private func scopePrefix(_ stack: [Role]) -> [String] {
        var out: [String] = []
        for r in stack {
            switch r {
            case .scope(let n): out.append(n)
            case .type(let t):
                let ty = result.types[t]
                if let n = ty.name, ty.isAggregate || ty.kind == .enumeration { out.append(n) }
            default: break
            }
        }
        return out
    }

    private func qualify(_ name: String?, _ stack: [Role]) -> String? {
        guard let name else { return nil }
        let p = scopePrefix(stack)
        return p.isEmpty ? nil : (p + [name]).joined(separator: separator)
    }

    private mutating func makeType(_ kind: DWARFTypeKind, _ d: DIEInfo, offset: UInt64, stack: [Role]) -> Role {
        if d.signature.isSet, let target = ctx.typeID(d.signature) {
            result.aliases[offset] = target
            return .ignore
        }
        let name = ctx.string(d.name, unit) ?? (kind == .qualifier ? "__ptrauth" : nil)
        var t = DWARFType(id: DWARFTypeID(rawValue: offset), kind: kind, name: name, qualifiedName: nil,
                          linkageName: ctx.string(d.linkageName, unit), byteSize: d.byteSize.unsigned,
                          encoding: d.encoding.unsigned.map(DW.encodingName), target: ctx.typeID(d.type),
                          members: [], enumerators: [], dimensions: [], parameters: [], isVariadic: false,
                          isDeclaration: d.declaration, isScopedEnum: d.enumClass,
                          declFile: ctx.fileName(d.declFile, unit, files: files), declLine: d.declLine.unsigned.map { Int($0) },
                          containingType: ctx.typeID(d.containingType), unitOffset: UInt64(unit.offset))
        switch kind {
        case .structure, .class, .union, .enumeration, .typedef: t.qualifiedName = qualify(name, stack)
        default: break
        }
        result.types.append(t)
        return .type(result.types.count - 1)
    }

    private mutating func member(_ tag: UInt16, _ d: DIEInfo, typeIndex t: Int) {
        var m = DWARFMember(name: ctx.string(d.name, unit), type: ctx.typeID(d.type), byteOffset: nil, bitSize: d.bitSize.unsigned,
                            bitOffset: nil, isBaseClass: tag == DW.TAG.inheritance,
                            isStatic: tag == DW.TAG.variable || (tag == DW.TAG.member && d.declaration && !d.memberLocation.isSet),
                            isArtificial: d.artificial)
        if d.memberLocation.isConstantClass {
            m.byteOffset = d.memberLocation.unsigned
        } else if d.memberLocation.k == .block || d.memberLocation.k == .exprloc {
            let sec = ctx.sections[unit.section]
            var c = DWCursor(sec, from: Int(d.memberLocation.a), to: Int(d.memberLocation.a + d.memberLocation.b))
            if let op = try? c.u8(), op == DW.OP.plus_uconst || op == DW.OP.constu { m.byteOffset = try? c.uleb() }
        }
        if let dbo = d.dataBitOffset.unsigned {
            m.bitOffset = dbo
            if m.byteOffset == nil { m.byteOffset = dbo / 8 }
        } else if let bo = d.bitOffset.unsigned, let bs = m.bitSize {
            // DWARF 2/3: bit_offset counts from the most significant bit of the storage unit.
            // On big-endian targets that is the first bit in memory order, so it adds directly.
            if ctx.sections.bigEndian {
                m.bitOffset = (m.byteOffset ?? 0) * 8 + bo
            } else if let storage = d.byteSize.unsigned {
                let start = (m.byteOffset ?? 0) * 8
                m.bitOffset = start + storage * 8 - bo - bs
            } else {
                result.legacyBitfields.append((t, result.types[t].members.count, bo))
            }
        } else if m.bitSize != nil, m.byteOffset != nil {
            m.bitOffset = m.byteOffset! * 8
        }
        result.types[t].members.append(m)
    }

    /// Resolves name/type/declaration through specification and abstract_origin.
    private mutating func resolve(_ d: DIEInfo) -> DeclInfo {
        var out = DeclInfo(name: ctx.string(d.name, unit), linkageName: ctx.string(d.linkageName, unit),
                           declFile: ctx.fileName(d.declFile, unit, files: files), declLine: d.declLine.unsigned.map { Int($0) },
                           type: ctx.typeID(d.type), external: d.external)
        var next = ctx.ref(d.specification) ?? ctx.ref(d.abstractOrigin)
        var steps = 0
        while let r = next, steps < 6 {
            steps += 1
            out.chain.append(r)
            let other: DeclInfo
            if let cached = declCache[r] {
                other = cached
                next = nil
            } else {
                guard let (u, _, od) = ctx.readDIE(at: r) else { break }
                let f = u.index == unit.index ? files : ctx.files(u)
                var o = DeclInfo(name: ctx.string(od.name, u), linkageName: ctx.string(od.linkageName, u),
                                 declFile: ctx.fileName(od.declFile, u, files: f), declLine: od.declLine.unsigned.map { Int($0) },
                                 type: ctx.typeID(od.type), external: od.external)
                next = ctx.ref(od.specification) ?? ctx.ref(od.abstractOrigin)
                if next == nil { declCache[r] = o }
                o.chain = []
                other = o
            }
            if out.name == nil { out.name = other.name }
            if out.linkageName == nil { out.linkageName = other.linkageName }
            if out.declFile == nil { out.declFile = other.declFile; if out.declLine == nil { out.declLine = other.declLine } }
            if out.declLine == nil { out.declLine = other.declLine }
            if out.type == nil { out.type = other.type }
            out.external = out.external || other.external
        }
        return out
    }

    private mutating func subprogram(_ d: DIEInfo, offset: UInt64, stack: [Role], parent: Role) -> Role {
        let hasCode = !d.declaration && (d.lowPC.isSet || d.ranges.isSet)
        if !hasCode {
            if let n = ctx.string(d.name, unit), let q = qualify(n, stack) { result.declScopes[offset] = q }
            return .ignore
        }
        let decl = resolve(d)
        let ranges = ctx.ranges(d, unit)
        let entry = ctx.address(d.entryPC, unit) ?? ctx.address(d.lowPC, unit) ?? ranges.map(\.low).min()
        var qn: String?
        if !d.specification.isSet && !d.abstractOrigin.isSet { qn = qualify(decl.name, stack) }
        let f = DWARFFunction(name: decl.name, linkageName: decl.linkageName, qualifiedName: qn, ranges: ranges, entry: entry,
                              declFile: decl.declFile, declLine: decl.declLine, returnType: decl.type,
                              parameters: [], locals: [], inlinedCalls: [], frameBase: ctx.location(d.frameBase, unit),
                              isExternal: decl.external, isArtificial: d.artificial,
                              unitOffset: UInt64(unit.offset), dieOffset: offset)
        result.functions.append(f)
        result.functionChains.append(decl.chain)
        return .function(result.functions.count - 1, depth: 0)
    }

    private mutating func variable(_ d: DIEInfo, offset: UInt64, depth: Int) -> DWARFVariable {
        let needsOrigin = !d.name.isSet || !d.type.isSet
        let decl: DeclInfo? = needsOrigin && (d.abstractOrigin.isSet || d.specification.isSet) ? resolve(d) : nil
        return DWARFVariable(name: decl?.name ?? ctx.string(d.name, unit), type: decl?.type ?? ctx.typeID(d.type),
                             location: ctx.location(d.location, unit),
                             declFile: decl?.declFile ?? ctx.fileName(d.declFile, unit, files: files),
                             declLine: decl?.declLine ?? d.declLine.unsigned.map { Int($0) },
                             isArtificial: d.artificial, scopeDepth: depth, dieOffset: offset)
    }

    private mutating func inlined(_ d: DIEInfo, offset: UInt64, depth: Int) -> DWARFInlinedCall {
        let origin = ctx.ref(d.abstractOrigin)
        let decl = resolve(d)
        let ranges = ctx.ranges(d, unit)
        return DWARFInlinedCall(name: decl.name ?? decl.linkageName, ranges: ranges,
                                callFile: ctx.fileName(d.callFile, unit, files: files), callLine: d.callLine.unsigned.map { Int($0) },
                                depth: depth, origin: origin, entry: ctx.address(d.entryPC, unit) ?? ranges.map(\.low).min(),
                                callColumn: d.callColumn.unsigned.map { Int($0) }, dieOffset: offset)
    }

    private mutating func globalVariable(_ d: DIEInfo, offset: UInt64, stack: [Role]) {
        guard !d.declaration, d.location.isSet, case .address(let a)? = ctx.location(d.location, unit) else { return }
        let decl = resolve(d)
        let qn = d.specification.isSet ? nil : qualify(decl.name, stack)
        result.globals.append(DWARFGlobal(name: decl.name, linkageName: decl.linkageName, qualifiedName: qn, address: a, type: decl.type,
                                          declFile: decl.declFile, declLine: decl.declLine, isExternal: decl.external,
                                          enclosingFunction: nil, unitOffset: UInt64(unit.offset), dieOffset: offset))
        result.globalChains.append(decl.chain)
    }
}
