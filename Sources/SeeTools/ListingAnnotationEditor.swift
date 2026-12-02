public import SeeCore
public import SeeAnalysis
import SeeTypes
public import SeeSleigh

/// Operand and listing annotation edits shared by the tools and the app: resolves operands and
/// values from the instruction text, validates names, types and colours, and applies one
/// undoable edit through `ListingAnnotations`.
public enum ListingAnnotationEditor {
    /// The operand an edit targets and the constant in it.
    public struct Target: Sendable, Hashable {
        public var ref: OperandRef
        public var value: UInt64
        public var operandText: String
    }

    /// Resolve `operand` and/or `value` at the instruction at `address`. With only `value`, the
    /// first operand containing it; with only `operand`, its first constant; with neither, the
    /// first constant of the instruction.
    public static func target(_ program: Program, at address: Address, operand: Int?, value: UInt64?) throws(SeeError) -> Target {
        guard let insn = program.instruction(at: address) else { throw .notFound("no instruction decodes at \(address.hex)") }
        let text = insn.operands
        let ranges = OperandText.operandRanges(text)
        func opText(_ i: Int) -> String {
            let u = Array(text.utf16)
            return String(decoding: u[ranges[i]], as: UTF16.self)
        }
        if let operand {
            guard ranges.indices.contains(operand) else {
                throw .invalidArgument(field: "operand", message: "\(insn.text) has \(ranges.count) operand(s); operand is 0-based")
            }
            let nums = OperandText.numbers(in: text, range: ranges[operand])
            if let value {
                guard nums.contains(where: { OperandText.sameValue($0.value, value) || $0.magnitude == value }) else {
                    throw .invalidArgument(field: "value", message: "operand \(operand) of '\(insn.text)' does not contain \(hex(value))")
                }
                return Target(ref: OperandRef(address: address, operand: operand), value: value, operandText: opText(operand))
            }
            guard let n = nums.first else {
                throw .invalidArgument(field: "operand", message: "operand \(operand) of '\(insn.text)' has no constant")
            }
            return Target(ref: OperandRef(address: address, operand: operand), value: n.value, operandText: opText(operand))
        }
        if let value {
            guard let (op, _) = OperandText.locate(value: value, in: text) else {
                throw .invalidArgument(field: "value", message: "'\(insn.text)' has no constant \(hex(value))")
            }
            return Target(ref: OperandRef(address: address, operand: op), value: value, operandText: opText(op))
        }
        for (i, r) in ranges.enumerated() {
            if let n = OperandText.numbers(in: text, range: r).first {
                return Target(ref: OperandRef(address: address, operand: i), value: n.value, operandText: opText(i))
            }
        }
        throw .invalidArgument(field: "address", message: "'\(insn.text)' has no constant operand")
    }

    static func hex(_ v: UInt64) -> String { "0x" + String(v, radix: 16) }

    /// Equate names are C identifiers, optionally qualified (`Foo::Bar`, `Enum.Member`).
    public static func validateName(_ name: String) throws(SeeError) {
        let ok = name.first.map { $0.isLetter || $0 == "_" } == true
            && name.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" || $0 == ":" || $0 == "." }
        guard ok else { throw .invalidArgument(field: "name", message: "'\(name)' is not an identifier") }
    }

    /// Every instruction of the function containing `address` that has `value` in an operand.
    public static func usesInFunction(_ program: Program, containing address: Address, value: UInt64) -> [OperandRef] {
        guard let f = program.function(containing: address) else { return [] }
        return program.disassemble(function: f).compactMap { insn in
            OperandText.locate(value: value, in: insn.operands).map { OperandRef(address: insn.address, operand: $0.operand) }
        }
    }

    public struct EquateResult: Sendable {
        public var target: Target
        public var applied: [OperandRef]
        public var equate: Equate?
    }

    /// Set (or with `name` nil, remove) an equate. With `allInFunction`, every use of the same
    /// value in the function gets it too (one undo step). The source is taken from a matching
    /// enum member or library constant when there is one.
    @discardableResult
    public static func setEquate(_ program: Program, at address: Address, operand: Int? = nil, value: UInt64? = nil,
                                 name: String?, allInFunction: Bool = false) throws(SeeError) -> EquateResult {
        let t = try target(program, at: address, operand: operand, value: value)
        let store = ListingAnnotations.forProgram(program)
        var equate: Equate?
        if let name {
            let n = name.trimmingCharacters(in: .whitespaces)
            try validateName(n)
            let source = TypeArchive.forProgram(program).equateCandidates(for: t.value, limit: 1000).first { $0.name == n }?.source
            equate = Equate(name: n, value: t.value, source: source)
        }
        var refs = [t.ref]
        if allInFunction {
            for r in usesInFunction(program, containing: address, value: t.value) where !refs.contains(r) { refs.append(r) }
        }
        // Removing across the function only drops equates of the same value.
        if equate == nil && allInFunction { refs = refs.filter { store.equate($0).map { OperandText.sameValue($0.value, t.value) } ?? false } + [t.ref] }
        let ops = Array(Set(refs)).sorted().map { ListingAnnotationOp.equate($0, equate) }
        store.perform(ops, anchor: address)
        return EquateResult(target: t, applied: Array(Set(refs)).sorted(), equate: equate)
    }

    /// Set (or with `type` nil, remove) a struct-offset operand.
    @discardableResult
    public static func setStructOffset(_ program: Program, at address: Address, operand: Int? = nil, value: UInt64? = nil,
                                       type: String?, delta: Int64 = 0) throws(SeeError) -> (Target, StructOffset?) {
        let t = try target(program, at: address, operand: operand, value: value)
        let store = ListingAnnotations.forProgram(program)
        guard let type, !type.isEmpty else {
            store.perform([.structOffset(t.ref, nil)])
            return (t, nil)
        }
        let archive = TypeArchive.forProgram(program)
        var name = type.trimmingCharacters(in: .whitespaces)
        for prefix in ["struct ", "union "] where name.hasPrefix(prefix) { name = String(name.dropFirst(prefix.count)) }
        guard let rec = archive.recordLayout(named: name) else {
            throw .invalidArgument(field: "type", message: "'\(type)' is not a struct or union in the type archive")
        }
        let v = Int64(bitPattern: t.value)
        guard let path = archive.structOffsetDisplay(type: name, value: v, delta: delta) else {
            throw .invalidArgument(field: "value", message: "offset \(v + delta) is outside \(rec.name) (size \(rec.layout.size))")
        }
        let o = StructOffset(type: rec.name, value: v, delta: delta, path: path)
        store.perform([.structOffset(t.ref, o)])
        return (t, o)
    }

    /// Set (or with `format` nil, clear) an operand display format.
    @discardableResult
    public static func setFormat(_ program: Program, at address: Address, operand: Int? = nil,
                                 format: OperandFormat?) throws(SeeError) -> Target {
        let t = try target(program, at: address, operand: operand, value: nil)
        ListingAnnotations.forProgram(program).perform([.format(t.ref, format)])
        return t
    }

    /// Where a colour goes.
    public enum ColorScope: String, Sendable, CaseIterable {
        case address, function, block
    }

    /// Colour (or with `color` nil, clear) an address, a function or a graph block. Block colours
    /// are the graph's colour tags (GraphAnnotationStore).
    @discardableResult
    public static func setColor(_ program: Program, at address: Address, scope: ColorScope, color: String?) throws(SeeError) -> Address {
        if let color, !HighlightPalette.isValid(color) {
            throw .invalidArgument(field: "color", message: "unknown colour '\(color)' (use \(HighlightPalette.names.joined(separator: ", ")))")
        }
        switch scope {
        case .address:
            ListingAnnotations.forProgram(program).perform([.color(address, color)])
            return address
        case .function:
            guard let f = program.function(at: address) ?? program.function(containing: address) else { throw .notFound("no function at \(address.hex)") }
            ListingAnnotations.forProgram(program).perform([.functionColor(f.address, color)])
            return f.address
        case .block:
            guard let f = program.function(containing: address),
                  let b = f.blocks.first(where: { $0.instructionAddresses.contains(address) || $0.start == address }) else {
                throw .notFound("no basic block contains \(address.hex)")
            }
            GraphAnnotationStore.forProgram(program).update(function: f.address) { $0.colors[b.start] = color.flatMap(BlockColor.init(rawValue:)) }
            return b.start
        }
    }

    /// Set (or with empty text, remove) a comment of any kind.
    public static func setComment(_ program: Program, at address: Address, kind: CommentKind, text: String?) {
        let t = text.flatMap { $0.isEmpty ? nil : $0 }
        switch kind {
        case .regular: program.apply(.comment(address, t))
        case .inline: program.apply(.inlineComment(address, t))
        default: ListingAnnotations.forProgram(program).perform([.comment(address, kind, t)])
        }
    }

    /// The current text of a comment of any kind.
    public static func comment(_ program: Program, at address: Address, kind: CommentKind) -> String? {
        switch kind {
        case .regular: program.comment(at: address)
        case .inline: program.inlineComment(at: address)
        default: ListingAnnotations.forProgram(program).comment(at: address, kind: kind)
        }
    }

    /// The instruction's operand text with annotations applied (as the listing shows it).
    public static func renderedOperands(_ program: Program, _ insn: Instruction) -> String {
        guard let store = ListingAnnotations.existing(for: program) else { return insn.operands }
        let ann = store.operands(at: insn.address)
        guard !ann.isEmpty else { return insn.operands }
        return OperandText.render(insn.operands, annotations: ann) { v in
            program.image.isMapped(v) ? program.label(for: v) : nil
        }
    }
}
