import SeeCore
import SeeAnalysis

/// Shows listing annotations in any backend's pseudocode: an integer literal produced by an
/// instruction with an equate prints as the equate's name (`-NAME` / `~NAME` for the negated
/// or complemented value), and one with a struct offset as `offsetof(Type, member)`. The Ghidra
/// engine already prints equates it could link itself (see `see_arch_add_equate`); this
/// covers the native backend and constants Ghidra moved away from their instruction.
enum ListingAnnotationOverlay {
    static func apply(_ result: inout DecompiledFunction, program: Program) {
        guard let store = ListingAnnotations.existing(for: program),
              let f = program.function(at: result.address) else { return }
        let inside = Set(f.blocks.flatMap(\.instructionAddresses))
        let equates = store.equates().filter { inside.contains($0.0.address) }
        let offsets = store.structOffsets().filter { inside.contains($0.0.address) }
        guard !equates.isEmpty || !offsets.isEmpty else { return }
        var eqByAddress: [Address: [Equate]] = [:]
        for (r, e) in equates { eqByAddress[r.address, default: []].append(e) }
        var offByAddress: [Address: [StructOffset]] = [:]
        for (r, o) in offsets { offByAddress[r.address, default: []].append(o) }
        // Ghidra tokens carry the address of the p-code op that read the constant; other
        // backends attribute a whole statement to one address. For those, a constant with no
        // equate at its own address takes the function's equate for that value, when the
        // function uses only one name for it.
        var byValue: [UInt64: Equate] = [:]
        if result.backend != "ghidra" {
            var names: [UInt64: Set<String>] = [:]
            for (_, e) in equates { names[e.value, default: []].insert(e.name); byValue[e.value] = e }
            byValue = byValue.filter { names[$0.key]?.count == 1 }
        }
        for li in result.lines.indices {
            for ti in result.lines[li].tokens.indices {
                let t = result.lines[li].tokens[ti]
                guard t.kind == .constant, let lit = IntegerLiteral(t.text) else { continue }
                let a = t.address ?? result.address
                let bits = lit.negative ? 0 &- lit.magnitude : lit.magnitude
                var replacement: String?
                var candidates = eqByAddress[a] ?? []
                if candidates.isEmpty, !byValue.isEmpty {
                    candidates = byValue.values.filter { OperandText.sameValue(bits, $0.value) || (lit.negative && lit.magnitude == $0.value) }
                }
                for e in candidates {
                    if OperandText.sameValue(bits, e.value) { replacement = e.name }
                    else if lit.negative, lit.magnitude == e.value { replacement = "-" + e.name }
                    else if OperandText.sameValue(~bits, e.value) { replacement = "~" + e.name }
                    if replacement != nil { break }
                }
                if replacement == nil {
                    for o in offByAddress[a] ?? [] where OperandText.sameValue(bits, UInt64(bitPattern: o.value)) {
                        replacement = offsetofText(o)
                        if replacement != nil { break }
                    }
                }
                if let r = replacement {
                    result.lines[li].tokens[ti].originalText = t.text
                    result.lines[li].tokens[ti].text = r
                    result.lines[li].tokens[ti].constantSite = nil
                }
            }
        }
    }

    /// `stat.st_mtimespec.tv_sec` → `offsetof(stat, st_mtimespec.tv_sec)`; `-node.link` →
    /// `-offsetof(node, link)`. Paths with a remainder (`pair+0x4`) or a delta stay literal.
    static func offsetofText(_ o: StructOffset) -> String? {
        guard o.delta == 0 else { return nil }
        var path = Substring(o.path)
        let negative = path.hasPrefix("-")
        if negative { path = path.dropFirst() }
        guard path.hasPrefix(o.type + "."), !path.contains("+") else { return nil }
        let member = path.dropFirst(o.type.count + 1)
        return (negative ? "-" : "") + "offsetof(\(o.type), \(member))"
    }
}
