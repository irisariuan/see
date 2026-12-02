import SeeCore
public import SeeAnalysis

// Type-archive support for operand annotations (ListingAnnotations): equate candidates from
// enums and library constants, and struct-offset member paths.

/// A name that could stand for a constant (Set Equate's suggestions).
public struct EquateCandidate: Sendable, Hashable {
    public var name: String
    public var value: Int64
    /// `enum <type>`, `#define (<library>)` or `equate` (already used in this program).
    public var source: String
    public init(name: String, value: Int64, source: String) {
        self.name = name
        self.value = value
        self.source = source
    }
}

extension TypeArchive {
    /// Enum members, library constants (`#define`s and enum values of loaded type libraries)
    /// and equates already in use whose value is `value` (also when it matches only as a
    /// 32-bit pattern). Enum members come first, then equates in use, then library constants;
    /// `filter` keeps names containing it (case-insensitive).
    public func equateCandidates(for value: UInt64, filter: String? = nil, limit: Int = 200,
                                 inUse: [Equate] = []) -> [EquateCandidate] {
        let f = filter?.lowercased().trimmingCharacters(in: .whitespaces)
        func keep(_ name: String) -> Bool { f.map { $0.isEmpty || name.lowercased().contains($0) } ?? true }
        var out: [EquateCandidate] = []
        var seen = Set<String>()
        func add(_ c: EquateCandidate) {
            guard out.count < limit, keep(c.name), seen.insert(c.name).inserted else { return }
            out.append(c)
        }
        for d in allTypes() {
            guard case .enumeration(let e) = d.body else { continue }
            for v in e.values where OperandText.sameValue(UInt64(bitPattern: v.value), value) {
                add(EquateCandidate(name: v.name, value: v.value, source: "enum \(d.name)"))
            }
        }
        for e in inUse where OperandText.sameValue(e.value, value) {
            add(EquateCandidate(name: e.name, value: Int64(bitPattern: e.value), source: e.source ?? "equate"))
        }
        for l in loadedLibraries {
            for (name, v) in l.constants.sorted(by: { $0.key < $1.key }) where OperandText.sameValue(UInt64(bitPattern: v), value) {
                add(EquateCandidate(name: name, value: v, source: "#define (\(l.name))"))
            }
        }
        return out
    }

    /// The struct or union layout of a type name (through typedefs).
    public func recordLayout(named name: String) -> (name: String, layout: StructLayout, isUnion: Bool)? {
        var t = TypeRef.named(name)
        for _ in 0..<32 {
            guard case .named(let n) = t.unqualified, let d = definition(named: n) else { return nil }
            switch d.body {
            case .structure(let l): return (n, l, false)
            case .union(let l): return (n, l, true)
            case .typedef(let target): t = target
            default: return nil
            }
        }
        return nil
    }

    /// The member path of byte `offset` in `type`: `stat.st_mtimespec.tv_nsec`, `pair.items[2]`,
    /// `pair+0x4` (no member there). A negative offset that is minus a member's offset gives
    /// `-node.link` (a pointer to that member, used to reach the containing record). Nil when
    /// the type is not a struct/union or the offset is outside it.
    public func structOffsetPath(type: String, offset: Int64) -> String? {
        guard let rec = recordLayout(named: type) else { return nil }
        if offset < 0 {
            guard offset > Int64.min, let p = memberPath(rec.layout, isUnion: rec.isUnion, offset: Int(-offset), exact: true) else { return nil }
            return "-" + rec.name + p
        }
        guard offset < Int64(max(rec.layout.size, 1)) || (offset == 0) else { return nil }
        return rec.name + (memberPath(rec.layout, isUnion: rec.isUnion, offset: Int(offset), exact: false) ?? "")
    }

    /// `.a.b[2]+0x4`-style suffix for `offset` in a layout. With `exact`, only a member that
    /// starts exactly there (no remainder) matches.
    func memberPath(_ layout: StructLayout, isUnion: Bool, offset: Int, exact: Bool, depth: Int = 0) -> String? {
        guard depth < 16 else { return nil }
        let candidates = layout.members.filter { m in
            guard !m.isBitfield || m.bitOffset == 0 else { return false }
            let size = sizeIfKnown(m.type) ?? 0
            return m.offset <= offset && (offset < m.offset + max(size, 1))
        }
        // Structs: the last member starting at or before the offset; unions: the first.
        guard let m = isUnion ? candidates.first : candidates.last else {
            if exact { return offset == 0 ? "" : nil }
            return offset == 0 ? "" : "+0x" + String(offset, radix: 16)
        }
        let rel = offset - m.offset
        var path = "." + m.name
        var t = m.type.unqualified
        var rest = rel
        // Arrays: element index, then into the element.
        if case .array(let elem, let count) = resolvedType(t), let es = sizeIfKnown(elem), es > 0 {
            let i = rest / es
            if i < count {
                path += "[\(i)]"
                rest -= i * es
                t = elem.unqualified
            }
        }
        if case .named(let n) = resolvedType(t), let inner = recordLayout(named: n) {
            guard let sub = memberPath(inner.layout, isUnion: inner.isUnion, offset: rest, exact: exact, depth: depth + 1) else { return nil }
            return path + sub
        }
        if rest == 0 { return path }
        return exact ? nil : path + "+0x" + String(rest, radix: 16)
    }

    private func resolvedType(_ t: TypeRef) -> TypeRef {
        var t = t.unqualified
        var steps = 0
        while case .named(let n) = t, steps < 32, case .typedef(let target)? = definition(named: n)?.body {
            t = target.unqualified
            steps += 1
        }
        return t
    }

    /// The display path for a struct-offset operand with value `value` and delta `delta`.
    public func structOffsetDisplay(type: String, value: Int64, delta: Int64 = 0) -> String? {
        let (target, overflow) = delta.addingReportingOverflow(value)
        guard !overflow, let p = structOffsetPath(type: type, offset: target) else { return nil }
        guard delta != 0 else { return p }
        guard let base = structOffsetPath(type: type, offset: delta) else { return nil }
        return p + " - " + base
    }
}
