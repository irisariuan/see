public import SeeCore
public import SeeAnalysis
public import Foundation
import SeeSleigh
import CryptoKit

/// Minimal protobuf wire-format encoder (varints and length-delimited fields only, which is
/// everything BinExport2 needs).
public struct ProtoWriter {
    public private(set) var data = Data()
    public init() {}

    mutating func varint(_ v: UInt64) {
        var v = v
        while v >= 0x80 { data.append(UInt8(v & 0x7F) | 0x80); v >>= 7 }
        data.append(UInt8(v))
    }
    mutating func tag(_ field: Int, _ wire: Int) { varint(UInt64(field << 3 | wire)) }

    public mutating func uint(_ field: Int, _ v: UInt64) { tag(field, 0); varint(v) }
    /// int32/int64 (negative values take ten bytes, as protobuf specifies).
    public mutating func int(_ field: Int, _ v: Int) { tag(field, 0); varint(UInt64(bitPattern: Int64(v))) }
    public mutating func bool(_ field: Int, _ v: Bool) { tag(field, 0); varint(v ? 1 : 0) }
    public mutating func bytes(_ field: Int, _ d: Data) { tag(field, 2); varint(UInt64(d.count)); data.append(d) }
    public mutating func string(_ field: Int, _ s: String) { bytes(field, Data(s.utf8)) }
    public mutating func message(_ field: Int, _ build: (inout ProtoWriter) -> Void) {
        var w = ProtoWriter()
        build(&w)
        bytes(field, w.data)
    }
    /// Packed repeated varints.
    public mutating func packed(_ field: Int, _ values: [Int]) {
        guard !values.isEmpty else { return }
        var w = ProtoWriter()
        for v in values { w.varint(UInt64(bitPattern: Int64(v))) }
        bytes(field, w.data)
    }
}

/// BinExport v2 (`.BinExport`), the protobuf format BinDiff reads, written from See's analysis.
///
/// Field numbers follow binexport2.proto: meta_information (1), expression (2), operand (3),
/// mnemonic (4), instruction (5), basic_block (6), flow_graph (7), call_graph (8), string_table (9),
/// string_reference (11), data_reference (15), comment (17), section (13).
/// Operands are structured expression trees (size prefix, dereference, operators, registers,
/// immediates, symbols) parsed from the operand text; text that does not parse is one SYMBOL.
public enum BinExport {
    public struct Stats: Sendable {
        public var functions = 0, basicBlocks = 0, instructions = 0, edges = 0, callEdges = 0, comments = 0, references = 0
    }

    static func architectureName(_ program: Program) -> String {
        let a = program.image.architecture.rawValue.lowercased()
        if a.contains("arm64") || a.contains("aarch64") { return "ARM-64" }
        if a.contains("x86_64") || a.contains("x86-64") || a == "amd64" { return "x86-64" }
        if a.contains("x86") || a.contains("i386") { return "x86-32" }
        if a.hasPrefix("arm") { return "ARM-32" }
        if a.contains("ppc64") { return "PowerPC-64" }
        if a.contains("ppc") { return "PowerPC-32" }
        if a.contains("mips") { return a.contains("64") ? "MIPS-64" : "MIPS-32" }
        return a
    }

    static func sha256(_ program: Program) -> String {
        let img = program.image
        let all = img.file.bytes
        let lo = max(0, min(img.sliceOffset, all.count))
        let hi = img.sliceSize > 0 ? min(all.count, lo + img.sliceSize) : all.count
        return SHA256.hash(data: UnsafeRawBufferPointer(rebasing: all[lo..<hi])).map { String(format: "%02x", $0) }.joined()
    }

    /// Top-level operand split on commas outside brackets.
    static func operands(_ text: String) -> [String] {
        guard !text.isEmpty else { return [] }
        var out: [String] = [], cur = "", depth = 0
        for ch in text {
            if ch == "[" || ch == "(" || ch == "{" { depth += 1 } else if ch == "]" || ch == ")" || ch == "}" { depth -= 1 }
            if ch == ",", depth <= 0 { out.append(cur.trimmingCharacters(in: .whitespaces)); cur = "" } else { cur.append(ch) }
        }
        out.append(cur.trimmingCharacters(in: .whitespaces))
        return out.filter { !$0.isEmpty }
    }

    /// One node of a BinExport operand expression tree.
    struct Expr: Equatable {
        /// SYMBOL 1, IMMEDIATE_INT 2, IMMEDIATE_FLOAT 3, OPERATOR 4, REGISTER 5, SIZE_PREFIX 6, DEREFERENCE 7.
        var type: Int
        var symbol: String?
        var immediate: UInt64?
        var children: [Expr] = []
    }

    static let sizePrefixes: [String: String] = [
        "byte": "b1", "word": "b2", "dword": "b4", "qword": "b8", "tbyte": "b10", "tword": "b10", "xmmword": "b16",
        "oword": "b16", "ymmword": "b32", "zmmword": "b64", "fword": "b6",
    ]

    /// Parse one operand's text into an expression tree: size prefix → dereference → `+`/`-`/`*`
    /// operators → registers, immediates and symbols. Text it cannot parse becomes one SYMBOL.
    static func expression(_ text: String, registers: Set<String>, symbol: (UInt64) -> String?) -> Expr {
        var t = text.trimmingCharacters(in: .whitespaces)
        let words = t.split(separator: " ", maxSplits: 2).map(String.init)
        if words.count >= 2, words[1].lowercased() == "ptr", let p = sizePrefixes[words[0].lowercased()] {
            let rest = words.count > 2 ? words[2] : ""
            return Expr(type: 6, symbol: p, children: [expression(rest, registers: registers, symbol: symbol)])
        }
        // Segment override: fs:[rax] / fs:0x28.
        if let colon = t.firstIndex(of: ":"), !t.contains("::"), registers.contains(t[..<colon].lowercased()) {
            let seg = String(t[..<colon])
            let rest = String(t[t.index(after: colon)...])
            return Expr(type: 4, symbol: ":", children: [Expr(type: 5, symbol: seg), expression(rest, registers: registers, symbol: symbol)])
        }
        var writeback = false
        if t.hasSuffix("!") { writeback = true; t.removeLast() }
        if t.hasPrefix("["), t.hasSuffix("]") {
            let inner = String(t.dropFirst().dropLast())
            let deref = Expr(type: 7, symbol: "[", children: [sum(inner, registers: registers, symbol: symbol)])
            return writeback ? Expr(type: 4, symbol: "!", children: [deref]) : deref
        }
        return sum(t, registers: registers, symbol: symbol)
    }

    /// Top-level terms separated by `,` (ARM addressing), `+` or `-` become one `+` operator;
    /// a subtracted immediate is negated (as IDA's exporter does).
    static func sum(_ text: String, registers: Set<String>, symbol: (UInt64) -> String?) -> Expr {
        var terms: [(negative: Bool, text: String)] = []
        var cur = "", depth = 0, negative = false
        for ch in text {
            if ch == "[" || ch == "(" || ch == "{" { depth += 1 } else if ch == "]" || ch == ")" || ch == "}" { depth -= 1 }
            if depth == 0, ch == "+" || ch == "," || (ch == "-" && !cur.trimmingCharacters(in: .whitespaces).isEmpty && !cur.hasSuffix("#")) {
                terms.append((negative, cur)); cur = ""; negative = ch == "-"
            } else { cur.append(ch) }
        }
        terms.append((negative, cur))
        let parts = terms.map { (n: $0.negative, t: $0.text.trimmingCharacters(in: .whitespaces)) }.filter { !$0.t.isEmpty }
        // ARM shifted index: `x2, lsl #3` → lsl(x2, 3).
        var nodes: [Expr] = []
        var i = 0
        while i < parts.count {
            let p = parts[i]
            let shiftWords = p.t.split(separator: " ")
            if shiftWords.count == 2, ["lsl", "lsr", "asr", "ror", "uxtw", "sxtw", "sxtx", "uxtx"].contains(shiftWords[0].lowercased()), let prev = nodes.popLast() {
                nodes.append(Expr(type: 4, symbol: String(shiftWords[0]), children: [prev, atom(String(shiftWords[1]), registers: registers, symbol: symbol)]))
                i += 1; continue
            }
            var node = product(p.t, registers: registers, symbol: symbol)
            if p.n {
                if node.type == 2, let v = node.immediate { node.immediate = 0 &- v } else { node = Expr(type: 4, symbol: "-", children: [node]) }
            }
            nodes.append(node)
            i += 1
        }
        if nodes.count == 1 { return nodes[0] }
        if nodes.isEmpty { return Expr(type: 1, symbol: text) }
        return Expr(type: 4, symbol: "+", children: nodes)
    }

    static func product(_ text: String, registers: Set<String>, symbol: (UInt64) -> String?) -> Expr {
        let factors = text.split(separator: "*").map { $0.trimmingCharacters(in: .whitespaces) }
        if factors.count > 1 { return Expr(type: 4, symbol: "*", children: factors.map { atom($0, registers: registers, symbol: symbol) }) }
        return atom(text, registers: registers, symbol: symbol)
    }

    static func atom(_ text: String, registers: Set<String>, symbol: (UInt64) -> String?) -> Expr {
        var t = text.trimmingCharacters(in: .whitespaces)
        if registers.contains(t.lowercased()) { return Expr(type: 5, symbol: t) }
        if t.hasPrefix("#") { t.removeFirst() }
        var neg = false
        if t.hasPrefix("-") { neg = true; t.removeFirst() }
        if let v = InteropText.parseInteger(t), t.first?.isNumber == true {
            let value = neg ? 0 &- v : v
            if let name = symbol(value) { return Expr(type: 1, symbol: name, immediate: value) }
            return Expr(type: 2, immediate: value)
        }
        if (t.contains(".") || t.contains("e")), Double(t) != nil { return Expr(type: 3, symbol: (neg ? "-" : "") + t) }
        return Expr(type: 1, symbol: text.trimmingCharacters(in: .whitespaces))
    }

    public static func write(_ program: Program, names: [Address: String]? = nil) -> (data: Data, stats: Stats) {
        var stats = Stats()
        let functions = program.functions().sorted { $0.address < $1.address }
        // Global instruction table (unique, sorted) and per-block address lists.
        var instructions: [Address: Instruction] = [:]
        var blockInstructions: [Address: [Address]] = [:]
        var blockSuccessors: [Address: [Address]] = [:]
        var functionBlocks: [Address: [Address]] = [:]
        for f in functions where f.kind != .importStub {
            for insn in program.disassemble(function: f) { instructions[insn.address] = insn }
            var starts: [Address] = []
            for b in f.blocks where !b.lengths.isEmpty {
                starts.append(b.start)
                if blockInstructions[b.start] == nil {
                    blockInstructions[b.start] = b.instructionAddresses
                    blockSuccessors[b.start] = b.successors
                }
            }
            functionBlocks[f.address] = starts.sorted()
        }
        // Instructions inside blocks that the decoder did not return are decoded one by one.
        for addrs in blockInstructions.values {
            for a in addrs where instructions[a] == nil { if let i = program.instruction(at: a) { instructions[a] = i } }
        }
        let insnOrder = instructions.keys.sorted()
        let insnIndex = Dictionary(uniqueKeysWithValues: insnOrder.enumerated().map { ($1, $0) })
        let blockOrder = blockInstructions.keys.sorted()
        let blockIndex = Dictionary(uniqueKeysWithValues: blockOrder.enumerated().map { ($1, $0) })

        var mnemonics: [String] = [], mnemonicIndex: [String: Int] = [:]
        struct ExprKey: Hashable { var type: Int; var symbol: String?; var immediate: UInt64?; var parent: Int? }
        var expressions: [ExprKey] = [], expressionIndex: [ExprKey: Int] = [:]
        func internExpr(_ e: Expr, parent: Int?, into list: inout [Int]) {
            let key = ExprKey(type: e.type, symbol: e.symbol, immediate: e.immediate, parent: parent)
            let i = expressionIndex[key] ?? { expressionIndex[key] = expressions.count; expressions.append(key); return expressions.count - 1 }()
            list.append(i)
            for c in e.children { internExpr(c, parent: i, into: &list) }
        }
        let registers = Set(((try? program.engines.withEngine { $0.allRegisters() }) ?? []).map { $0.name.lowercased() })
        let symbolNames = names
        func symbol(_ v: UInt64) -> String? {
            guard v > 0xFFFF, program.image.isMapped(v) else { return nil }
            return symbolNames?[v] ?? program.name(at: v)
        }
        var operandsTable: [[Int]] = [], operandIndex: [[Int]: Int] = [:]
        func intern(_ s: String, _ table: inout [String], _ index: inout [String: Int]) -> Int {
            if let i = index[s] { return i }
            index[s] = table.count; table.append(s); return table.count - 1
        }

        var w = ProtoWriter()
        w.message(1) { m in
            m.string(1, program.url.lastPathComponent)
            m.string(2, sha256(program))
            m.string(3, architectureName(program))
            m.int(4, Int(Date().timeIntervalSince1970))
        }

        // Instructions (built first so the mnemonic/expression/operand tables are complete).
        var insnMessages: [Data] = []
        var previousEnd: Address?
        for a in insnOrder {
            guard let insn = instructions[a] else { continue }
            let mi = intern(insn.mnemonic, &mnemonics, &mnemonicIndex)
            var ops: [Int] = []
            for text in operands(insn.operands) {
                var key: [Int] = []
                internExpr(expression(text, registers: registers, symbol: symbol), parent: nil, into: &key)
                let oi = operandIndex[key] ?? { operandIndex[key] = operandsTable.count; operandsTable.append(key); return operandsTable.count - 1 }()
                ops.append(oi)
            }
            var iw = ProtoWriter()
            let raw = program.image.bytes(at: a, count: insn.length).map { Data($0) }
            // The address may be omitted when it follows the previous instruction (readers add
            // the previous instruction's raw byte count).
            if previousEnd != a || raw == nil { iw.uint(1, a) }
            if insn.flow == .call, let t = insn.target { iw.uint(2, t) }
            iw.int(3, mi)
            iw.packed(4, ops)
            if let raw { iw.bytes(5, raw) }
            insnMessages.append(iw.data)
            previousEnd = raw == nil ? nil : a + UInt64(insn.length)
        }
        for e in expressions {
            w.message(2) { m in
                m.int(1, e.type)
                if let s = e.symbol { m.string(2, s) }
                if let v = e.immediate { m.uint(3, v) }
                if let p = e.parent { m.int(4, p) }
            }
        }
        for o in operandsTable { w.message(3) { $0.packed(1, o) } }
        for m in mnemonics { w.message(4) { $0.string(1, m) } }
        for d in insnMessages { w.bytes(5, d) }
        stats.instructions = insnMessages.count

        // Basic blocks: ranges of consecutive instruction indices.
        for start in blockOrder {
            let idx = (blockInstructions[start] ?? []).compactMap { insnIndex[$0] }
            w.message(6) { b in
                var i = 0
                while i < idx.count {
                    var j = i
                    while j + 1 < idx.count, idx[j + 1] == idx[j] + 1 { j += 1 }
                    let begin = idx[i], end = idx[j] + 1
                    b.message(1) { r in r.int(1, begin); if end != begin + 1 { r.int(2, end) } }
                    i = j + 1
                }
            }
        }
        stats.basicBlocks = blockOrder.count

        // Flow graphs.
        for f in functions {
            guard let starts = functionBlocks[f.address], !starts.isEmpty, let entry = blockIndex[f.address] ?? blockIndex[starts[0]] else { continue }
            let inFunction = Set(starts)
            w.message(7) { g in
                g.packed(1, starts.compactMap { blockIndex[$0] })
                for s in starts {
                    let succ = (blockSuccessors[s] ?? []).filter { inFunction.contains($0) }
                    for t in succ {
                        guard let si = blockIndex[s], let ti = blockIndex[t] else { continue }
                        g.message(2) { e in
                            e.int(1, si); e.int(2, ti)
                            if succ.count == 2 { e.int(3, t == (blockInstructions[s]?.last).map { a in a + UInt64(instructions[a]?.length ?? 0) } ? 2 : 1) }
                            else if succ.count > 2 { e.int(3, 4) }
                            if t <= s { e.bool(4, true) }
                        }
                        stats.edges += 1
                    }
                }
                g.int(3, entry)
            }
            stats.functions += 1
        }

        // Call graph: one vertex per function, edges from callees.
        let vertexIndex = Dictionary(uniqueKeysWithValues: functions.enumerated().map { ($1.address, $0) })
        w.message(8) { cg in
            for f in functions {
                cg.message(1) { v in
                    v.uint(1, f.address)
                    switch f.kind {
                    case .importStub: v.int(2, 2)
                    case .thunk: v.int(2, 3)
                    case .normal: break
                    }
                    if let n = names?[f.address] ?? program.name(at: f.address) { v.string(3, n) }
                }
            }
            for f in functions {
                guard let s = vertexIndex[f.address] else { continue }
                for c in Set(f.callees).sorted() {
                    guard let t = vertexIndex[c] else { continue }
                    cg.message(2) { e in e.int(1, s); e.int(2, t) }
                    stats.callEdges += 1
                }
            }
        }

        // String table, comments (17), string references (11) and data references (15).
        var strings: [String] = [], stringIndex: [String: Int] = [:]
        var commentRecords: [(insn: Int, text: Int, repeatable: Bool, type: Int)] = []
        let listing = ListingAnnotations.forProgram(program)
        let functionStarts = Set(functions.map(\.address))
        func addComment(_ a: Address, _ text: String, repeatable: Bool, type: Int) {
            guard let i = insnIndex[a], !text.isEmpty else { return }
            commentRecords.append((i, intern(text, &strings, &stringIndex), repeatable, type))
        }
        for (a, t) in program.comments() { addComment(a, t, repeatable: false, type: functionStarts.contains(a) ? 3 : 0) }
        for (a, t) in listing.comments(kind: .repeatable) { addComment(a, t, repeatable: true, type: 0) }
        for (a, t) in listing.comments(kind: .pre) { addComment(a, t, repeatable: false, type: 1) }
        for (a, t) in listing.comments(kind: .post) { addComment(a, t, repeatable: false, type: 2) }
        for (a, t) in listing.comments(kind: .plate) { addComment(a, t, repeatable: false, type: functionStarts.contains(a) ? 3 : 1) }
        commentRecords.sort { ($0.insn, $0.type) < ($1.insn, $1.type) }
        var stringRefs: [(insn: Int, text: Int)] = [], dataRefs: [(insn: Int, to: Address)] = []
        for a in insnOrder {
            guard let i = insnIndex[a] else { continue }
            for x in program.xrefs(from: a) where !x.kind.isCode {
                if let s = program.string(at: x.to) { stringRefs.append((i, intern(s.value, &strings, &stringIndex))) }
                else { dataRefs.append((i, x.to)) }
            }
        }
        for s in strings { w.string(9, s) }
        for r in stringRefs { w.message(11) { m in m.int(1, r.insn); m.int(4, r.text) } }
        for r in dataRefs { w.message(15) { m in m.int(1, r.insn); m.uint(2, r.to) } }
        for c in commentRecords {
            w.message(17) { m in
                m.int(1, c.insn); m.int(4, c.text)
                if c.repeatable { m.bool(5, true) }
                if c.type != 0 { m.int(6, c.type) }
            }
        }
        stats.comments = commentRecords.count
        stats.references = stringRefs.count + dataRefs.count

        for s in program.image.sections where s.size > 0 {
            w.message(13) { m in
                m.uint(1, s.address); m.uint(2, s.size)
                m.bool(3, true); m.bool(4, s.kind != .code && s.kind != .cstrings); m.bool(5, s.kind == .code || s.kind == .symbolStubs)
            }
        }
        return (w.data, stats)
    }
}
