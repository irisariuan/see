public import SeeCore
public import SeeAnalysis
import SeeLoaders
public import Foundation
import Synchronization

// Manually defined data items (IDA's D/A/*/U, Ghidra's "Data" units): an address range typed as
// an integer, float, pointer, string, array or struct/union instance from the type archive.
//
// Edits go through the program's undo stack as `Edit.external(domain: "data", …)`, are persisted
// by `ProjectStore` (table `data_items`), and are respected by analysis through SeeAnalysis'
// defined-data index (`Program.updateDefinedData`): no instruction is decoded inside an item,
// and pointers inside items become `.pointer` cross references. An item with a C type also
// types the global in the archive, so the decompiler sees the same type.

/// How a string item is encoded.
public enum DataStringEncoding: String, Sendable, Hashable, Codable, CaseIterable {
    /// NUL-terminated 8-bit (UTF-8) string.
    case c
    /// NUL-terminated UTF-16LE string.
    case utf16
    /// Length-prefixed (one byte) 8-bit string.
    case pascal
}

/// What a data item holds.
public enum DataItemType: Sendable, Hashable, Codable {
    /// A value of a C type: integers (byte/word/dword/qword are unsigned 1/2/4/8-byte ints),
    /// floats, pointers, arrays, enums, typedefs and struct/union instances.
    case value(TypeRef)
    /// A string; `length` is the item's byte size (terminator or length prefix included).
    case string(DataStringEncoding, length: Int)

    public static let byte = DataItemType.value(.int(size: 1, signed: false))
    public static let word = DataItemType.value(.int(size: 2, signed: false))
    public static let dword = DataItemType.value(.int(size: 4, signed: false))
    public static let qword = DataItemType.value(.int(size: 8, signed: false))

    /// The C type of the item, as applied to the archive's global at its address.
    public var cType: TypeRef? {
        switch self {
        case .value(let t): t
        case .string(.c, let n): .array(.char, count: n)
        case .string(.utf16, let n): .array(.int(size: 2, signed: false), count: max(1, n / 2))
        case .string(.pascal, _): nil
        }
    }
}

/// A defined data item.
public struct DataItem: Sendable, Hashable, Codable {
    public var address: Address
    public var type: DataItemType
    /// Byte size (computed when the item is defined).
    public var size: Int

    public init(address: Address, type: DataItemType, size: Int) {
        self.address = address
        self.type = type
        self.size = size
    }

    public var range: Range<Address> { address..<(address + UInt64(size)) }
}

/// One reversible change in a data edit. An edit is a list of these; applying it returns the
/// inverse list, which is what the program's undo stack stores.
public enum DataItemOp: Sendable, Hashable, Codable {
    /// Define (or with nil remove) the item starting at an address.
    case item(Address, DataItem?)
    /// Run recursive descent from an address and keep it as a user code flow (or drop it).
    case codeFlow(Address, Bool)
    /// Create (or remove) a function.
    case function(Address, Bool)
    /// Type archive operations applied in the same undo step (global types of items).
    case types([TypeArchiveOp])
}

/// Rows for persistence (`ProjectStore` writes them to its own tables).
public struct DataItemRows: Sendable {
    public var items: [(address: Address, json: String)] = []
    public var codeFlows: [Address] = []
    public init() {}
    public var isEmpty: Bool { items.isEmpty && codeFlows.isEmpty }
}

/// One rendered line of a data item (the listing shows one row per line). Struct members and
/// array elements nest by `depth`; the first line of a struct, union or multi-line array is
/// its header.
public struct DataLine: Sendable, Hashable {
    public var address: Address
    public var size: Int
    public var depth: Int
    /// Member name or "[index]" (nil for the item's own line).
    public var label: String?
    /// "db"/"dw"/"dd"/"dq", "float", "double", "ptr", "string", or a C type name.
    public var directive: String
    /// The rendered value ("0x2a", "\"hello\"", "{…}" for a collapsed header).
    public var value: String
    /// Where a pointer value points (resolved to a name when displayed).
    public var target: Address?
    /// A struct/union/array header line (can be collapsed).
    public var isHeader: Bool
    /// Start of the item this line belongs to.
    public var item: Address

    public init(address: Address, size: Int, depth: Int, label: String?, directive: String, value: String,
                target: Address?, isHeader: Bool, item: Address) {
        self.address = address; self.size = size; self.depth = depth; self.label = label; self.directive = directive
        self.value = value; self.target = target; self.isHeader = isHeader; self.item = item
    }
}

public final class DataItems: @unchecked Sendable {
    public static let editDomain = "data"
    /// Lines rendered per item at most; longer arrays end with a "… N more" line.
    public static let maxLines = 4096
    /// Longest string accepted by `makeString` (bytes).
    public static let maxStringLength = 1 << 20

    public let archive: TypeArchive
    weak var program: Program?

    struct State {
        var items: [Address: DataItem] = [:]
        var order: [Address] = []
        var revision = 0
        mutating func reindex() { order = items.keys.sorted() }
    }
    let state = Mutex(State())
    private let persistence = Mutex<(@Sendable (DataItemRows) -> Void)?>(nil)

    init(program: Program) {
        self.program = program
        archive = TypeArchive.forProgram(program)
    }

    // MARK: Per-program registry

    private struct WeakEntry: @unchecked Sendable {
        weak var program: Program?
        let items: DataItems
    }
    private static let registry = Mutex<[ObjectIdentifier: WeakEntry]>([:])
    private static let handlerInstalled: Void = {
        Program.registerExternalEditHandler(domain: DataItems.editDomain) { program, payload in
            DataItems.forProgram(program).applyPayload(payload)
        }
    }()

    /// The data items of `program` (created on first use).
    public static func forProgram(_ program: Program) -> DataItems {
        _ = handlerInstalled
        return registry.withLock { r in
            if let e = r[ObjectIdentifier(program)], e.program === program { return e.items }
            r = r.filter { $0.value.program != nil }
            let d = DataItems(program: program)
            r[ObjectIdentifier(program)] = WeakEntry(program: program, items: d)
            return d
        }
    }

    // MARK: Lookup

    public var count: Int { state.withLock { $0.items.count } }
    public var revision: Int { state.withLock { $0.revision } }

    /// All items in address order.
    public func items() -> [DataItem] { state.withLock { s in s.order.compactMap { s.items[$0] } } }

    public func item(at address: Address) -> DataItem? { state.withLock { $0.items[address] } }

    /// The item whose range contains `address`.
    public func item(containing address: Address) -> DataItem? {
        state.withLock { s in
            var lo = 0, hi = s.order.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if s.order[mid] <= address { lo = mid + 1 } else { hi = mid }
            }
            guard lo > 0, let it = s.items[s.order[lo - 1]], it.range.contains(address) else { return nil }
            return it
        }
    }

    /// Items intersecting `range`, in address order.
    public func items(in range: Range<Address>) -> [DataItem] {
        state.withLock { s in
            var lo = 0, hi = s.order.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if s.order[mid] < range.lowerBound { lo = mid + 1 } else { hi = mid }
            }
            var out: [DataItem] = []
            if lo > 0, let prev = s.items[s.order[lo - 1]], prev.range.overlaps(range) { out.append(prev) }
            var i = lo
            while i < s.order.count, s.order[i] < range.upperBound {
                if let it = s.items[s.order[i]] { out.append(it) }
                i += 1
            }
            return out
        }
    }

    // MARK: Sizes and descriptions

    public var pointerSize: Int { archive.dataModel.pointerSize }

    /// Byte size of `type` (strings carry their own).
    public func size(of type: DataItemType) throws(SeeError) -> Int {
        switch type {
        case .string(_, let n):
            guard n > 0 else { throw .invalidArgument(field: "type", message: "a string needs at least one byte") }
            return n
        case .value(let t):
            if case .void = t.unqualified { throw .invalidArgument(field: "type", message: "data cannot be void") }
            if case .function = resolved(t) { throw .invalidArgument(field: "type", message: "data cannot have a function type; use a function pointer") }
            let n: Int
            do throws(TypeLayoutError) { n = try archive.size(of: t) } catch {
                throw .invalidArgument(field: "type", message: "\(error)")
            }
            guard n > 0 else { throw .invalidArgument(field: "type", message: "\(describe(type)) has no size") }
            return n
        }
    }

    /// Short human description: "dword", "char[12] string", "struct point", "int[4]".
    public func describe(_ type: DataItemType) -> String {
        switch type {
        case .string(let e, let n): return "\(e.rawValue) string (\(n) bytes)"
        case .value(let t):
            if case .int(let size, false) = t, let d = Self.directive(size: size) { return Self.sizeName(d) }
            return t.cName(archive)
        }
    }

    static func directive(size: Int) -> String? {
        switch size { case 1: "db"; case 2: "dw"; case 4: "dd"; case 8: "dq"; default: nil }
    }

    static func sizeName(_ directive: String) -> String {
        switch directive { case "db": "byte"; case "dw": "word"; case "dd": "dword"; default: "qword" }
    }

    /// Parse a type for `define_data`: a keyword (byte, word, dword, qword, float, double,
    /// pointer, string/cstring, utf16, pascal) or any C type the archive knows
    /// ("struct stat", "uint32_t", "char *", "int[4]"). `count` makes an array of it.
    public func parse(_ text: String, count: Int? = nil, at address: Address? = nil) throws(SeeError) -> DataItemType {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { throw .invalidArgument(field: "type", message: "required") }
        if let c = count, c < 1 { throw .invalidArgument(field: "count", message: "must be at least 1") }
        let base: DataItemType
        switch t.lowercased() {
        case "byte", "db": base = .byte
        case "word", "dw": base = .word
        case "dword", "dd": base = .dword
        case "qword", "dq": base = .qword
        case "float": base = .value(.float(size: 4))
        case "double": base = .value(.float(size: 8))
        case "pointer", "ptr": base = .value(.pointer(.void))
        case "string", "cstring", "asciz", "utf16", "wstring", "pascal", "pstring":
            let encoding: DataStringEncoding = t.lowercased().hasPrefix("p") ? .pascal
                : (t.lowercased() == "utf16" || t.lowercased() == "wstring") ? .utf16 : .c
            guard count == nil else { throw .invalidArgument(field: "count", message: "strings take their length from the bytes; omit count") }
            guard let address else { throw .invalidArgument(field: "address", message: "required for strings") }
            return .string(encoding, length: try stringLength(at: address, encoding: encoding))
        default:
            base = .value(try archive.parseType(t))
        }
        guard let count else { return base }
        guard case .value(let element) = base else { return base }
        return .value(.array(element, count: count))
    }

    // MARK: Edits

    /// Define `type` at `address` (one undoable edit). Overlapping items are replaced; functions
    /// and user code flows that start inside the new item are removed with it.
    @discardableResult
    public func define(_ type: DataItemType, at address: Address) throws(SeeError) -> DataItem {
        guard let program else { throw .invalidArgument(field: "address", message: "no program") }
        let size = try self.size(of: type)
        try checkRange(address, size: size, in: program)
        let item = DataItem(address: address, type: type, size: size)
        var ops: [DataItemOp] = []
        for old in items(in: item.range) where old.address != address { ops.append(.item(old.address, nil)) }
        ops += clearCode(in: item.range, program: program)
        ops.append(.item(address, item))
        if let t = type.cType { ops.append(.types([.setGlobal(address, GlobalVariableType(type: t, name: archive.globalType(at: address)?.name))])) }
        else if archive.globalType(at: address) != nil { ops.append(.types([.setGlobal(address, nil)])) }
        perform(ops, anchor: address)
        return item
    }

    /// Remove items, user code flows and functions in `range` (functions and flows that start
    /// there), leaving raw bytes. Returns how many units were removed. One undoable edit.
    @discardableResult
    public func undefine(_ range: Range<Address>) -> Int {
        guard let program else { return 0 }
        var ops: [DataItemOp] = []
        for it in items(in: range) {
            ops.append(.item(it.address, nil))
            if archive.globalType(at: it.address) != nil { ops.append(.types([.setGlobal(it.address, nil)])) }
        }
        ops += clearCode(in: range, program: program)
        perform(ops, anchor: range.lowerBound)
        return ops.reduce(0) { n, op in if case .types = op { n } else { n + 1 } }
    }

    /// Recursive-descent disassembly from `address`: the data item there (if any) is undefined,
    /// then the code becomes a function (`createFunction`) or a user code flow. One undoable edit.
    /// Returns the number of instructions decoded.
    @discardableResult
    public func defineCode(at address: Address, createFunction: Bool) throws(SeeError) -> Int {
        guard let program else { throw .invalidArgument(field: "address", message: "no program") }
        guard program.image.isExecutable(address) else {
            throw .invalidArgument(field: "address", message: "\(address.hex) is not in executable memory")
        }
        var ops: [DataItemOp] = []
        if let it = item(containing: address) {
            ops.append(.item(it.address, nil))
            if archive.globalType(at: it.address) != nil { ops.append(.types([.setGlobal(it.address, nil)])) }
        }
        if createFunction {
            if program.function(at: address) != nil, ops.isEmpty { return program.function(at: address)!.instructionCount }
            if program.userCodeFlow(at: address) != nil { ops.append(.codeFlow(address, false)) }
            ops.append(.function(address, true))
        } else {
            if let f = program.function(at: address), ops.isEmpty { return f.instructionCount }
            ops.append(.codeFlow(address, true))
        }
        perform(ops, anchor: address)
        if createFunction { return program.function(at: address)?.instructionCount ?? 0 }
        let n = program.userCodeFlow(at: address)?.instructionCount ?? program.function(containing: address)?.instructionCount ?? 0
        if n == 0 {
            // Nothing decodable: keep the program unchanged (and the history clean).
            _ = program.undo()
            throw .invalidArgument(field: "address", message: "no instruction decodes at \(address.hex)")
        }
        return n
    }

    /// IDA's D: undefined → byte → word → dword → qword → byte. Any other item becomes a byte.
    @discardableResult
    public func cycleSize(at address: Address) throws(SeeError) -> DataItem {
        let current = item(at: address)?.type
        let next: DataItemType
        switch current {
        case .value(.int(1, false)): next = .word
        case .value(.int(2, false)): next = .dword
        case .value(.int(4, false)): next = .qword
        default: next = .byte
        }
        return try define(next, at: address)
    }

    /// IDA's A: a string at `address`. With no encoding, an existing analysed string's encoding
    /// is used, else UTF-16 when the bytes look like it, else a C string.
    @discardableResult
    public func makeString(at address: Address, encoding: DataStringEncoding? = nil) throws(SeeError) -> DataItem {
        let e = encoding ?? guessEncoding(at: address)
        return try define(.string(e, length: try stringLength(at: address, encoding: e)), at: address)
    }

    /// IDA's *: an array of the item at `address` (its element type when it already is an
    /// array; a byte when nothing is defined there), `count` elements long.
    @discardableResult
    public func makeArray(at address: Address, count: Int) throws(SeeError) -> DataItem {
        guard count >= 1 else { throw .invalidArgument(field: "count", message: "must be at least 1") }
        return try define(.value(.array(elementType(at: address), count: count)), at: address)
    }

    /// The element type `makeArray` would use at `address`.
    public func elementType(at address: Address) -> TypeRef {
        switch item(at: address)?.type {
        case .value(let t):
            if case .array(let e, _) = t.unqualified { return e }
            return t
        case .string(.utf16, _): return .int(size: 2, signed: false)
        case .string: return .char
        case nil: return .int(size: 1, signed: false)
        }
    }

    /// Elements that fit from `address` to the next item or the end of its section.
    public func maxArrayCount(at address: Address) -> Int {
        guard let program, let section = program.image.section(containing: address) else { return 1 }
        let element = max(1, archive.sizeIfKnown(elementType(at: address)) ?? 1)
        var end = section.range.upperBound
        if let next = items(in: (address + 1)..<end).first(where: { $0.address > address }) { end = next.address }
        return max(1, Int((end - address) / UInt64(element)))
    }

    // MARK: Strings

    public func guessEncoding(at address: Address) -> DataStringEncoding {
        if let s = program?.string(at: address) { return s.encoding == .utf16 ? .utf16 : .c }
        guard let b = program?.image.bytes(at: address, count: 8) else { return .c }
        let looksUTF16 = b[0] != 0 && b[1] == 0 && b[2] != 0 && b[3] == 0
        return looksUTF16 ? .utf16 : .c
    }

    /// Byte length of the string at `address` including its terminator (or length prefix).
    public func stringLength(at address: Address, encoding: DataStringEncoding) throws(SeeError) -> Int {
        guard let program, let section = program.image.section(containing: address) else {
            throw .invalidArgument(field: "address", message: "\(address.hex) is not in a section")
        }
        let available = Int(min(UInt64(Self.maxStringLength), section.range.upperBound - address))
        guard available > 0, let bytes = program.image.bytes(at: address, count: available) else {
            throw .invalidArgument(field: "address", message: "no file-backed bytes at \(address.hex)")
        }
        switch encoding {
        case .pascal:
            let n = Int(bytes[0]) + 1
            guard n <= available else { throw .invalidArgument(field: "address", message: "length byte \(n - 1) runs past the section") }
            return n
        case .c:
            guard let i = bytes.firstIndex(of: 0) else { throw .invalidArgument(field: "address", message: "no NUL terminator within \(available) bytes") }
            return i + 1
        case .utf16:
            var i = 0
            while i + 1 < available {
                if bytes[i] == 0, bytes[i + 1] == 0 { return i + 2 }
                i += 2
            }
            throw .invalidArgument(field: "address", message: "no UTF-16 terminator within \(available) bytes")
        }
    }

    // MARK: Applying

    /// Apply operations as one edit through the program's undo stack.
    public func perform(_ ops: [DataItemOp], anchor: Address) {
        guard !ops.isEmpty else { return }
        if let program, let payload = try? JSONEncoder().encode(ops) {
            program.apply(.external(domain: Self.editDomain, address: anchor, payload: payload))
        } else {
            _ = applyRaw(ops)
        }
    }

    func applyPayload(_ payload: Data) -> Data {
        guard let ops = try? JSONDecoder().decode([DataItemOp].self, from: payload) else { return payload }
        return (try? JSONEncoder().encode(applyRaw(ops))) ?? payload
    }

    /// Apply without undo bookkeeping; returns the inverse operations.
    @discardableResult
    func applyRaw(_ ops: [DataItemOp]) -> [DataItemOp] {
        guard let program else { return [] }
        var inverse: [DataItemOp] = []
        var touched: [Address] = []
        // Item changes first (so code decoded below already sees the new data ranges).
        let itemOps = ops.compactMap { op -> (Address, DataItem?)? in if case .item(let a, let i) = op { (a, i) } else { nil } }
        if !itemOps.isEmpty {
            let previous = state.withLock { s -> [DataItemOp] in
                var inv: [DataItemOp] = []
                for (a, it) in itemOps {
                    inv.append(.item(a, s.items[a]))
                    s.items[a] = it
                }
                s.reindex()
                s.revision += 1
                return inv
            }
            inverse += previous
            touched = itemOps.map(\.0)
            let keys = touched
            let final = state.withLock { s in keys.compactMap { s.items[$0] } }
            program.updateDefinedData(removing: touched, adding: final.map { DefinedDataRange(range: $0.range, references: references(of: $0)) })
        }
        for op in ops {
            switch op {
            case .item: break
            case .codeFlow(let a, let defined):
                let existed = program.setUserCodeFlow(at: a, defined: defined)
                inverse.append(.codeFlow(a, existed))
            case .function(let a, let defined):
                let existed = defined ? program.defineFunctionWithoutUndo(at: a) : program.undefineFunctionWithoutUndo(at: a)
                inverse.append(.function(a, existed))
            case .types(let t):
                inverse.append(.types(archive.applyRaw(t)))
            }
        }
        persist()
        return inverse.reversed()
    }

    /// Ops removing functions and user code flows that start inside `range`.
    private func clearCode(in range: Range<Address>, program: Program) -> [DataItemOp] {
        var ops: [DataItemOp] = []
        for f in program.userCodeFlows() where range.contains(f.entry) { ops.append(.codeFlow(f.entry, false)) }
        for f in program.functions() where range.contains(f.address) && f.kind == .normal { ops.append(.function(f.address, false)) }
        return ops
    }

    private func checkRange(_ address: Address, size: Int, in program: Program) throws(SeeError) {
        guard program.image.isMapped(address) else { throw .invalidArgument(field: "address", message: "\(address.hex) is not mapped") }
        let end = address + UInt64(size)
        if let section = program.image.section(containing: address) {
            guard end <= section.range.upperBound else {
                throw .invalidArgument(field: "type", message: "\(size) bytes at \(address.hex) run past the end of \(section.fullName) (\(section.range.upperBound.hex))")
            }
        } else if let seg = program.image.segment(containing: address), end > seg.vmaddr + seg.vmsize {
            throw .invalidArgument(field: "type", message: "\(size) bytes at \(address.hex) run past the end of the segment")
        }
        if program.function(at: address)?.kind == .importStub {
            throw .invalidArgument(field: "address", message: "\(address.hex) is an import stub")
        }
    }

    // MARK: References

    /// `.pointer` references made by pointer values inside `item` (struct members and array
    /// elements included) to mapped addresses.
    public func references(of item: DataItem) -> [XRef] {
        guard let program, case .value(let t) = item.type else { return [] }
        var out: [XRef] = []
        var budget = 65_536
        func walk(_ t: TypeRef, at a: Address) {
            guard budget > 0 else { return }
            budget -= 1
            switch resolved(t) {
            case .pointer:
                if let target = program.image.pointer(at: a), target != 0, program.image.isMapped(target) {
                    out.append(.pointer(from: a, to: target))
                }
            case .array(let e, let n):
                guard let es = archive.sizeIfKnown(e), es > 0, containsPointer(e) else { return }
                for i in 0..<n { walk(e, at: a + UInt64(i * es)) }
            case .named(let name):
                guard let l = archive.definition(named: name)?.layout else { return }
                for m in l.members where !m.isBitfield { walk(m.type, at: a + UInt64(m.offset)) }
            default: break
            }
        }
        walk(t, at: item.address)
        return out
    }

    private func containsPointer(_ t: TypeRef, depth: Int = 0) -> Bool {
        guard depth < 16 else { return false }
        switch resolved(t) {
        case .pointer: return true
        case .array(let e, _): return containsPointer(e, depth: depth + 1)
        case .named(let n): return archive.definition(named: n)?.layout?.members.contains { containsPointer($0.type, depth: depth + 1) } ?? false
        default: return false
        }
    }

    /// `t` without qualifiers and typedefs (struct/union/enum names stay named).
    public func resolved(_ t: TypeRef) -> TypeRef {
        var t = t.unqualified
        var steps = 0
        while case .named(let n) = t, steps < 32, case .typedef(let target)? = archive.definition(named: n)?.body {
            t = target.unqualified
            steps += 1
        }
        return t
    }

    // MARK: Persistence

    public func setPersistence(_ body: (@Sendable (DataItemRows) -> Void)?) { persistence.withLock { $0 = body } }

    private func persist() {
        guard let body = persistence.withLock({ $0 }) else { return }
        body(rows())
    }

    public func rows() -> DataItemRows {
        let items = self.items()
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        var r = DataItemRows()
        r.items = items.compactMap { it in (try? enc.encode(it)).map { (it.address, String(decoding: $0, as: UTF8.self)) } }
        r.codeFlows = program?.userCodeFlows().map(\.entry) ?? []
        return r
    }

    /// Replace the items with persisted rows (no undo history). Rows that fail to decode are
    /// skipped. Code flows are decoded again.
    public func restore(rows: DataItemRows) {
        let dec = JSONDecoder()
        var items: [Address: DataItem] = [:]
        for (a, j) in rows.items { if let it = try? dec.decode(DataItem.self, from: Data(j.utf8)) { items[a] = it } }
        state.withLock { s in
            s.items = items
            s.reindex()
            s.revision += 1
        }
        guard let program else { return }
        program.restoreDefinedData(items.values.sorted { $0.address < $1.address }.map {
            DefinedDataRange(range: $0.range, references: references(of: $0))
        })
        for a in rows.codeFlows { program.setUserCodeFlow(at: a, defined: true) }
    }
}
