public import SeeCore
import SeeAnalysis
import SeeLoaders
import Foundation

// Rendering data items as listing lines: one line per scalar, quoted strings, struct members
// indented under a header, array elements labelled with their index (byte arrays 16 per line).

extension DataItems {
    /// The lines `item` renders as. Headers whose item-relative address is in `collapsed` show
    /// "{…}" and hide their members.
    public func lines(for item: DataItem, collapsed: Set<Address> = []) -> [DataLine] {
        var out: [DataLine] = []
        let image = program?.image
        func bytes(_ a: Address, _ n: Int) -> [UInt8] {
            if let b = image?.bytes(at: a, count: n) { return Array(b) }
            return Array(repeating: 0, count: n) // zero-fill
        }
        func add(_ a: Address, _ size: Int, _ depth: Int, _ label: String?, _ directive: String, _ value: String,
                 target: Address? = nil, header: Bool = false) {
            out.append(DataLine(address: a, size: size, depth: depth, label: label, directive: directive, value: value,
                                target: target, isHeader: header, item: item.address))
        }
        func full() -> Bool { out.count >= Self.maxLines }

        func scalar(_ t: TypeRef, at a: Address, depth: Int, label: String?) {
            let r = resolved(t)
            let size = max(1, archive.sizeIfKnown(t) ?? 1)
            let b = bytes(a, size)
            let raw = b.prefix(8).enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << (8 * UInt64($1.offset)) }
            switch r {
            case .int(let n, let signed):
                let d = Self.directive(size: n) ?? r.cName(archive)
                var v = "0x" + String(raw, radix: 16)
                if signed, n < 8, raw >> UInt64(n * 8 - 1) & 1 == 1 {
                    v += " (\(Int64(bitPattern: raw | ~((1 << UInt64(n * 8)) - 1))))"
                } else if signed, n == 8, Int64(bitPattern: raw) < 0 { v += " (\(Int64(bitPattern: raw)))" }
                add(a, n, depth, label, signed || t != r ? t.cName(archive) : d, v)
            case .char:
                let c = b[0]
                add(a, 1, depth, label, "db", c >= 0x20 && c < 0x7f ? "'\(Character(UnicodeScalar(c)))' (0x\(String(c, radix: 16)))" : "0x" + String(c, radix: 16))
            case .bool:
                add(a, size, depth, label, "bool", raw == 0 ? "false" : raw == 1 ? "true" : "0x" + String(raw, radix: 16))
            case .float(let n):
                let v = n == 4 ? "\(Float(bitPattern: UInt32(truncatingIfNeeded: raw)))" : n == 8 ? "\(Double(bitPattern: raw))" : "0x" + String(raw, radix: 16)
                add(a, n, depth, label, n == 4 ? "float" : n == 8 ? "double" : t.cName(archive), v)
            case .pointer:
                var target: Address?
                var v: String
                if case .bind(let i, let addend)? = image?.fixups[a] {
                    let name = image.map { $0.importNames.indices.contains(i) ? Demangler.displayName($0.importNames[i]) : "import #\(i)" } ?? "import"
                    v = "→ " + name + (addend != 0 ? " + \(addend)" : "")
                } else {
                    let p = image?.pointer(at: a) ?? raw
                    v = "0x" + String(p, radix: 16)
                    if p != 0, image?.isMapped(p) == true { target = p }
                }
                add(a, size, depth, label, t.cName(archive) == "void *" ? "ptr" : t.cName(archive), v, target: target)
            case .named(let n):
                if case .enumeration(let e)? = archive.definition(named: n)?.body {
                    let v = e.signed ? Int64(bitPattern: raw << UInt64(64 - e.size * 8)) >> Int64(64 - e.size * 8) : Int64(bitPattern: raw)
                    let name = e.values.first { $0.value == v }?.name
                    add(a, size, depth, label, "enum \(n)", name.map { "\($0) (\(v))" } ?? "\(v)")
                } else {
                    add(a, size, depth, label, t.cName(archive), hex(b))
                }
            default:
                add(a, size, depth, label, Self.directive(size: size) ?? "db", hex(b))
            }
        }

        func value(_ t: TypeRef, at a: Address, depth: Int, label: String?) {
            guard !full() else { return }
            let r = resolved(t)
            switch r {
            case .array(let e, let n):
                let er = resolved(e)
                let es = max(1, archive.sizeIfKnown(e) ?? 1)
                if case .char = er {
                    add(a, es * n, depth, label, t.cName(archive), quote(bytes(a, n), encoding: .c))
                    return
                }
                let key = a
                let isByte = { if case .int(1, _) = er { true } else if case .undefined(1) = er { true } else { false } }()
                if isByte {
                    if n <= 16 { add(a, n, depth, label, t.cName(archive) == "uint8_t[\(n)]" ? "db[\(n)]" : t.cName(archive), hex(bytes(a, n))); return }
                    add(a, n, depth, label, describeArray(t), collapsed.contains(key) ? "{…}" : "", header: true)
                    guard !collapsed.contains(key) else { return }
                    var i = 0
                    while i < n, !full() {
                        let c = min(16, n - i)
                        add(a + UInt64(i), c, depth + 1, "[\(i)]", "db", hex(bytes(a + UInt64(i), c)))
                        i += 16
                    }
                    if i < n { add(a + UInt64(i), n - i, depth + 1, nil, "…", "\(n - i) more bytes") }
                    return
                }
                add(a, es * n, depth, label, describeArray(t), collapsed.contains(key) ? "{…}" : "", header: true)
                guard !collapsed.contains(key) else { return }
                for i in 0..<n {
                    if full() {
                        add(a + UInt64(i * es), (n - i) * es, depth + 1, nil, "…", "\(n - i) more elements")
                        return
                    }
                    value(e, at: a + UInt64(i * es), depth: depth + 1, label: "[\(i)]")
                }
            case .named(let name):
                guard let def = archive.definition(named: name), let layout = def.layout else {
                    scalar(t, at: a, depth: depth, label: label)
                    return
                }
                let kw = def.kind == .union ? "union" : "struct"
                add(a, layout.size, depth, label, "\(kw) \(name)", collapsed.contains(a) ? "{…}" : "", header: true)
                guard !collapsed.contains(a) else { return }
                for m in layout.members {
                    guard !full() else { return }
                    if m.isBitfield {
                        let s = max(1, archive.sizeIfKnown(m.type) ?? 1)
                        let b = bytes(a + UInt64(m.offset), s)
                        let raw = b.prefix(8).enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << (8 * UInt64($1.offset)) }
                        let bits = m.bitSize ?? 0
                        let v = (raw >> UInt64(m.bitOffset ?? 0)) & (bits >= 64 ? ~0 : (1 << UInt64(bits)) - 1)
                        add(a + UInt64(m.offset), s, depth + 1, "\(m.name):\(bits)", m.type.cName(archive), "0x" + String(v, radix: 16))
                    } else {
                        value(m.type, at: a + UInt64(m.offset), depth: depth + 1, label: m.name)
                    }
                }
            default:
                scalar(t, at: a, depth: depth, label: label)
            }
        }

        switch item.type {
        case .string(let e, let n):
            let b = bytes(item.address, n)
            let directive = e == .c ? "string" : e == .utf16 ? "utf16" : "pstring"
            add(item.address, n, 0, nil, directive, quote(b, encoding: e))
        case .value(let t):
            value(t, at: item.address, depth: 0, label: nil)
        }
        return out
    }

    /// The deepest line of `item` containing `address` (a struct member, array element), for
    /// struct-offset displays and the inspector.
    public func component(at address: Address) -> DataLine? {
        guard let item = item(containing: address) else { return nil }
        return lines(for: item).last { $0.address <= address && address < $0.address + UInt64(max(1, $0.size)) }
    }

    private func describeArray(_ t: TypeRef) -> String { t.cName(archive) }

    private func hex(_ b: [UInt8]) -> String { b.map { String(format: "0x%02x", $0) }.joined(separator: ", ") }

    /// A quoted, escaped, length-capped rendering of string bytes.
    public func quote(_ bytes: [UInt8], encoding: DataStringEncoding) -> String {
        var b = bytes
        let text: String
        switch encoding {
        case .c:
            if let z = b.firstIndex(of: 0) { b = Array(b[..<z]) }
            text = String(decoding: b, as: UTF8.self)
        case .pascal:
            let n = Int(b.first ?? 0)
            text = String(decoding: b.dropFirst().prefix(n), as: UTF8.self)
        case .utf16:
            var units: [UInt16] = []
            var i = 0
            while i + 1 < b.count {
                let u = UInt16(b[i]) | UInt16(b[i + 1]) << 8
                if u == 0 { break }
                units.append(u)
                i += 2
            }
            text = String(decoding: units, as: UTF16.self)
        }
        var escaped = ""
        for ch in text.unicodeScalars.prefix(240) {
            switch ch {
            case "\n": escaped += "\\n"
            case "\r": escaped += "\\r"
            case "\t": escaped += "\\t"
            case "\"": escaped += "\\\""
            case "\\": escaped += "\\\\"
            default: escaped += ch.value < 0x20 ? String(format: "\\x%02x", ch.value) : String(ch)
            }
        }
        if text.unicodeScalars.count > 240 { escaped += "…" }
        return (encoding == .utf16 ? "u\"" : "\"") + escaped + "\""
    }
}
