import SeeCore
import Foundation

/// IDC scripts: read (the calls IDA's "Dump database to IDC file" and See's exporter emit,
/// old and new API names) and written. The reader is a call scanner, not an IDC interpreter:
/// it understands literal arguments, `+ - |` between integers, adjacent string literals,
/// `var = add_struc(…)` / `add_enum(…)` assignments and the E_PREV/E_NEXT/BADADDR constants.
public enum IDCScript {
    // MARK: Reading

    struct Call {
        var name: String
        var args: [String]
        var assignedTo: String?
    }

    /// Scan `text` for `ident(args)` calls (skipping comments and string contents).
    static func calls(in text: String) -> [Call] {
        let s = Array(text.unicodeScalars)
        var i = 0
        var out: [Call] = []
        var lastIdent: String?
        var pendingAssign: String?
        func isIdentStart(_ c: Unicode.Scalar) -> Bool { CharacterSet.letters.contains(c) || c == "_" }
        func isIdent(_ c: Unicode.Scalar) -> Bool { isIdentStart(c) || CharacterSet.decimalDigits.contains(c) || c == "." }
        func skipString(_ j: inout Int) {
            let q = s[j]; j += 1
            while j < s.count, s[j] != q { if s[j] == "\\" { j += 1 }; j += 1 }
            j += 1
        }
        while i < s.count {
            let c = s[i]
            if c == "/", i + 1 < s.count, s[i + 1] == "/" { while i < s.count, s[i] != "\n" { i += 1 }; continue }
            if c == "/", i + 1 < s.count, s[i + 1] == "*" {
                i += 2
                while i + 1 < s.count, !(s[i] == "*" && s[i + 1] == "/") { i += 1 }
                i += 2; continue
            }
            if c == "#" { while i < s.count, s[i] != "\n" { i += 1 }; continue }
            if c == "\"" || c == "'" { skipString(&i); lastIdent = nil; continue }
            if isIdentStart(c) {
                var j = i
                while j < s.count, isIdent(s[j]) { j += 1 }
                lastIdent = String(String.UnicodeScalarView(s[i..<j]))
                i = j; continue
            }
            if c == "=", let id = lastIdent, i + 1 < s.count, s[i + 1] != "=" {
                pendingAssign = id; lastIdent = nil; i += 1; continue
            }
            if c == "(", let name = lastIdent {
                // Collect arguments up to the matching parenthesis.
                var depth = 1, j = i + 1, start = j
                var args: [String] = []
                while j < s.count, depth > 0 {
                    let d = s[j]
                    if d == "\"" || d == "'" { skipString(&j); continue }
                    if d == "(" { depth += 1 } else if d == ")" { depth -= 1; if depth == 0 { break } }
                    else if d == ",", depth == 1 { args.append(String(String.UnicodeScalarView(s[start..<j]))); start = j + 1 }
                    j += 1
                }
                let last = String(String.UnicodeScalarView(s[start..<min(j, s.count)]))
                if !(args.isEmpty && last.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) { args.append(last) }
                let bare = name.split(separator: ".").last.map(String.init) ?? name
                out.append(Call(name: bare, args: args.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }, assignedTo: pendingAssign))
                pendingAssign = nil; lastIdent = nil
                // Nested calls in the arguments (apply_type(ea, parse_decl(...))) are scanned too.
                i += 1; continue
            }
            if c == ";" || c == "{" || c == "}" { pendingAssign = nil }
            if !c.properties.isWhitespace { lastIdent = nil }
            i += 1
        }
        return out
    }

    static let constants: [String: UInt64] = [
        "E_PREV": 1000, "E_NEXT": 2000, "BADADDR": UInt64.max, "SN_NOWARN": 0x100, "SN_NOCHECK": 0x01, "SN_FORCE": 0x800,
        "SN_CHECK": 0, "SN_PUBLIC": 0x02, "SN_NON_PUBLIC": 0x04, "SN_LOCAL": 0x200, "SN_AUTO": 0x20, "PT_SILENT": 1,
    ]

    /// Integer argument: literals and constants joined by `+`, `-` or `|`.
    static func integer(_ arg: String?) -> UInt64? {
        guard var t = arg?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        while t.hasPrefix("("), t.hasSuffix(")") { t = String(t.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces) }
        var total: UInt64 = 0
        var op: Character = "+"
        var token = ""
        func apply() -> Bool {
            let tok = token.trimmingCharacters(in: .whitespaces)
            token = ""
            guard !tok.isEmpty else { return true }
            guard let v = constants[tok] ?? InteropText.parseInteger(tok) else { return false }
            switch op {
            case "-": total &-= v
            case "|": total |= v
            default: total &+= v
            }
            return true
        }
        for ch in t {
            if ch == "+" || ch == "|" || (ch == "-" && !token.trimmingCharacters(in: .whitespaces).isEmpty) {
                guard apply() else { return nil }
                op = ch
            } else {
                token.append(ch)
            }
        }
        guard apply() else { return nil }
        return total
    }

    /// String argument: one or more adjacent literals.
    static func string(_ arg: String?) -> String? {
        guard let t = arg, t.contains("\"") else { return nil }
        var out = ""
        var i = t.startIndex
        while let open = t[i...].firstIndex(of: "\"") {
            var j = t.index(after: open)
            while j < t.endIndex, t[j] != "\"" { if t[j] == "\\" { j = t.index(after: j) }; if j < t.endIndex { j = t.index(after: j) } }
            guard j < t.endIndex else { break }
            out += InteropText.unquote(t[open...j])
            i = t.index(after: j)
        }
        return out
    }

    /// IDA data flag → element size (FF_BYTE…FF_DOUBLE); nil for strings/structs.
    static func flagSize(_ flags: UInt64) -> (Int, String)? {
        switch flags & 0xF000_0000 {
        case 0x0000_0000: (1, "uint8_t")
        case 0x1000_0000: (2, "uint16_t")
        case 0x2000_0000: (4, "uint32_t")
        case 0x3000_0000: (8, "uint64_t")
        case 0x7000_0000: (16, "uint8_t[16]")
        case 0x8000_0000: (4, "float")
        case 0x9000_0000: (8, "double")
        default: nil
        }
    }

    public static func read(_ text: String) -> InteropAnalysis {
        var out = InteropAnalysis(format: .idc)
        // Structs/enums built with add_struc/add_enum: variable → name; name → members.
        var vars: [String: String] = [:]
        var structs: [(name: String, union: Bool, members: [(name: String, offset: Int, size: Int, type: String)])] = []
        var enums: [(name: String, values: [(String, Int64)])] = []
        var extra: [Address: [Int: String]] = [:]
        var lastData: [Address: Int] = [:]  // address → index in out.data
        var functionNames: [Address: Int] = [:]
        var bookmarksSeen = Set<Address>()

        func structIndex(_ arg: String?) -> Int? {
            guard let a = arg?.trimmingCharacters(in: .whitespaces) else { return nil }
            let name = vars[a] ?? string(a)
            return structs.firstIndex { $0.name == name }
        }
        func enumIndex(_ arg: String?) -> Int? {
            guard let a = arg?.trimmingCharacters(in: .whitespaces) else { return nil }
            let name = vars[a] ?? string(a)
            return enums.firstIndex { $0.name == name }
        }
        func addData(_ ea: Address, _ type: String, count: Int? = nil, size: Int? = nil) {
            let d = InteropAnalysis.DataDefinition(address: ea, type: type, count: count, size: size)
            if let i = lastData[ea] { out.data[i] = d } else { lastData[ea] = out.data.count; out.data.append(d) }
        }
        func arg(_ c: Call, _ i: Int) -> String? { i < c.args.count ? c.args[i] : nil }

        for c in calls(in: text) {
            switch c.name {
            case "set_name", "MakeName", "MakeNameEx", "set_name_ex":
                guard let ea = integer(arg(c, 0)), let n = string(arg(c, 1)), !n.isEmpty else { continue }
                if let i = functionNames[ea] { out.functions[i].name = n } else { out.symbols.append(.init(address: ea, name: n)) }
            case "set_cmt", "MakeComm", "MakeRptCmt":
                guard let ea = integer(arg(c, 0)), let t = string(arg(c, 1)), !t.isEmpty else { continue }
                let repeatable = c.name == "MakeRptCmt" || (c.name == "set_cmt" && (integer(arg(c, 2)) ?? 0) != 0)
                out.comments.append(.init(address: ea, kind: repeatable ? .repeatable : .regular, text: t))
            case "set_func_cmt", "SetFunctionCmt":
                guard let ea = integer(arg(c, 0)), let t = string(arg(c, 1)), !t.isEmpty else { continue }
                out.comments.append(.init(address: ea, kind: (integer(arg(c, 2)) ?? 0) != 0 ? .repeatable : .plate, text: t))
            case "update_extra_cmt", "ExtLinA", "ExtLinB":
                guard let ea = integer(arg(c, 0)), var n = integer(arg(c, 1)), let t = string(arg(c, 2)) else { continue }
                if c.name == "ExtLinA" { n += 1000 } else if c.name == "ExtLinB" { n += 2000 }
                extra[ea, default: [:]][Int(n)] = t
            case "add_func", "MakeFunction":
                guard let ea = integer(arg(c, 0)) else { continue }
                var f = InteropAnalysis.Function(address: ea)
                if let e = integer(arg(c, 1)), e != UInt64.max, e > ea { f.end = e }
                if let i = out.symbols.lastIndex(where: { $0.address == ea }) { f.name = out.symbols.remove(at: i).name }
                if let i = functionNames[ea] { out.functions[i].end = f.end ?? out.functions[i].end; continue }
                functionNames[ea] = out.functions.count
                out.functions.append(f)
            case "SetType", "apply_type":
                guard let ea = integer(arg(c, 0)), var t = string(arg(c, 1)), !t.isEmpty else { continue }
                t = t.trimmingCharacters(in: .whitespaces)
                if t.hasSuffix(";") { t.removeLast() }
                if t.contains("(") {
                    if let i = functionNames[ea] { out.functions[i].prototype = t }
                    else {
                        functionNames[ea] = out.functions.count
                        out.functions.append(.init(address: ea, prototype: t))
                    }
                } else {
                    addData(ea, GhidraXML.cType(t))
                }
            case "parse_decls", "ParseTypes":
                if let t = string(arg(c, 0)), !t.isEmpty { out.types.append(t) }
            case "create_byte", "MakeByte": if let ea = integer(arg(c, 0)) { addData(ea, "byte") }
            case "create_word", "MakeWord": if let ea = integer(arg(c, 0)) { addData(ea, "word") }
            case "create_dword", "MakeDword": if let ea = integer(arg(c, 0)) { addData(ea, "dword") }
            case "create_qword", "MakeQword": if let ea = integer(arg(c, 0)) { addData(ea, "qword") }
            case "create_float", "MakeFloat": if let ea = integer(arg(c, 0)) { addData(ea, "float") }
            case "create_double", "MakeDouble": if let ea = integer(arg(c, 0)) { addData(ea, "double") }
            case "create_strlit", "MakeStr":
                guard let ea = integer(arg(c, 0)) else { continue }
                let end = integer(arg(c, 1)).flatMap { $0 == UInt64.max || $0 <= ea ? nil : $0 }
                addData(ea, "string", size: end.map { Int($0 - ea) })
            case "make_array", "MakeArray":
                guard let ea = integer(arg(c, 0)), let n = integer(arg(c, 1)), n > 1, let i = lastData[ea] else { continue }
                if out.data[i].type != "string" { out.data[i].count = Int(n) }
            case "create_struct", "MakeStructEx", "MakeStruct":
                guard let ea = integer(arg(c, 0)) else { continue }
                if let n = string(arg(c, c.name == "MakeStruct" ? 1 : 2)) { addData(ea, "struct \(n)") }
            case "put_bookmark", "MarkPosition":
                guard let ea = integer(arg(c, 0)), bookmarksSeen.insert(ea).inserted else { continue }
                out.bookmarks.append(.init(address: ea, note: string(arg(c, 5)) ?? ""))
            case "add_struc", "AddStrucEx":
                guard let n = string(arg(c, 1)) else { continue }
                let isUnion = (integer(arg(c, 2)) ?? 0) != 0
                if !structs.contains(where: { $0.name == n }) { structs.append((n, isUnion, [])) }
                if let v = c.assignedTo { vars[v] = n }
            case "get_struc_id", "GetStrucIdByName":
                if let n = string(arg(c, 0)), let v = c.assignedTo { vars[v] = n }
            case "add_struc_member", "AddStrucMember":
                guard let si = structIndex(arg(c, 0)), let n = string(arg(c, 1)), let off = integer(arg(c, 2)), let flags = integer(arg(c, 3)) else { continue }
                let nbytes = Int(integer(arg(c, 5)) ?? 1)
                var type = "uint8_t"
                var count = nbytes
                if let (size, t) = flagSize(flags), size > 0 { type = t; count = max(1, nbytes / size) }
                if count > 1 && !type.hasSuffix("]") { type = "\(type)[\(count)]" }
                let offset = off == UInt64.max ? (structs[si].members.last.map { $0.offset + $0.size } ?? 0) : Int(off)
                structs[si].members.append((n, offset, nbytes, type))
            case "add_enum", "AddEnum":
                guard let n = string(arg(c, 1)) else { continue }
                if !enums.contains(where: { $0.name == n }) { enums.append((n, [])) }
                if let v = c.assignedTo { vars[v] = n }
            case "get_enum", "GetEnum":
                if let n = string(arg(c, 0)), let v = c.assignedTo { vars[v] = n }
            case "add_enum_member", "AddConstEx", "AddConst":
                guard let ei = enumIndex(arg(c, 0)), let n = string(arg(c, 1)), let v = integer(arg(c, 2)) else { continue }
                enums[ei].values.append((n, Int64(bitPattern: v)))
            default:
                continue
            }
        }
        for (name, union, members) in structs {
            let decl = GhidraXML.structDeclaration(name: name, union: union, size: members.map { $0.offset + $0.size }.max() ?? 0,
                                                   members: members.map { ($0.offset, $0.size, $0.type, $0.name) })
            out.types.insert(decl, at: 0)
        }
        for (name, values) in enums where !values.isEmpty {
            out.types.insert("enum \(name) {\n" + values.map { "    \($0.0) = \($0.1)" }.joined(separator: ",\n") + "\n};", at: 0)
        }
        for (ea, lines) in extra.sorted(by: { $0.key < $1.key }) {
            let pre = lines.filter { $0.key >= 1000 && $0.key < 2000 }.sorted { $0.key < $1.key }.map(\.value)
            let post = lines.filter { $0.key >= 2000 }.sorted { $0.key < $1.key }.map(\.value)
            if !pre.isEmpty { out.comments.append(.init(address: ea, kind: .pre, text: pre.joined(separator: "\n"))) }
            if !post.isEmpty { out.comments.append(.init(address: ea, kind: .post, text: post.joined(separator: "\n"))) }
        }
        return out
    }

    // MARK: Writing

    static func idcName(_ s: String) -> String { InteropText.quoted(InteropText.sanitizedName(s)) }

    public static func write(_ a: InteropAnalysis) -> String {
        let q = InteropText.quoted
        let h = InteropText.hex
        var x = """
        // IDC script generated by See from \(a.programName ?? "a binary")
        // Image base: \(a.imageBase.map(h) ?? "unknown"). Run in IDA with File → Script file…
        // Addresses assume IDA loaded the binary at the same base; rebase the database first if not.
        #include <idc.idc>

        static main()
        {

        """
        if !a.types.isEmpty {
            x += "    // Types\n"
            x += "    parse_decls(\(q(a.types.joined(separator: "\n"))), PT_SILENT);\n\n"
        }
        x += "    // Functions\n"
        for f in a.functions {
            x += "    add_func(\(h(f.address)));\n"
            if let n = f.name { x += "    set_name(\(h(f.address)), \(idcName(n)), SN_NOWARN | SN_NOCHECK);\n" }
            if let p = f.prototype { x += "    SetType(\(h(f.address)), \(q(p + ";")));\n" }
        }
        x += "\n    // Names\n"
        for s in a.symbols { x += "    set_name(\(h(s.address)), \(idcName(s.name)), SN_NOWARN | SN_NOCHECK);\n" }
        x += "\n    // Data\n"
        for d in a.data { x += dataLines(d, indent: "    ", idc: true) }
        x += "\n    // Comments\n"
        for c in a.comments {
            switch c.kind {
            case .regular: x += "    set_cmt(\(h(c.address)), \(q(c.text)), 0);\n"
            case .repeatable: x += "    set_cmt(\(h(c.address)), \(q(c.text)), 1);\n"
            case .plate where a.functions.contains { $0.address == c.address }:
                x += "    set_func_cmt(\(h(c.address)), \(q(c.text)), 0);\n"
            case .pre, .plate, .post:
                let base = c.kind == .post ? "E_NEXT" : "E_PREV"
                for (i, line) in c.text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                    x += "    update_extra_cmt(\(h(c.address)), \(base) + \(i), \(q(String(line))));\n"
                }
            }
        }
        x += "\n    // Bookmarks\n"
        for (i, b) in a.bookmarks.prefix(1024).enumerated() {
            let note = [b.category.map { "[\($0)]" }, b.note.isEmpty ? nil : b.note].compactMap { $0 }.joined(separator: " ")
            x += "    put_bookmark(\(h(b.address)), 0, 0, 0, \(i + 1), \(q(note.isEmpty ? "See bookmark" : note)));\n"
        }
        x += "}\n"
        return x
    }

    /// Lines that define one data item (shared with the IDAPython writer via `idc.` prefix).
    static func dataLines(_ d: InteropAnalysis.DataDefinition, indent: String, idc: Bool,
                          address: ((Address) -> String)? = nil) -> String {
        let p = idc ? "" : "idc."
        let fmt = address ?? InteropText.hex
        let h = fmt(d.address)
        var x = ""
        let simple = ["byte": "create_byte", "word": "create_word", "dword": "create_dword", "qword": "create_qword",
                      "float": "create_float", "double": "create_double"]
        if let fn = simple[d.type] {
            x += "\(indent)\(p)\(fn)(\(h))\(idc ? ";" : "")\n"
            if let n = d.count, n > 1 { x += "\(indent)\(p)make_array(\(h), \(n))\(idc ? ";" : "")\n" }
        } else if d.type == "string" || d.type == "utf16" || d.type == "pascal" {
            let end = d.size.map { fmt(d.address + UInt64($0)) } ?? (idc ? "BADADDR" : "idc.BADADDR")
            let strtype = d.type == "utf16" ? (idc ? "STRTYPE_C_16" : "idc.STRTYPE_C_16") : d.type == "pascal" ? (idc ? "STRTYPE_PASCAL" : "idc.STRTYPE_PASCAL") : (idc ? "STRTYPE_C" : "idc.STRTYPE_C")
            x += "\(indent)\(p)create_strlit(\(h), \(end)\(d.type == "string" ? "" : ", \(strtype)"))\(idc ? ";" : "")\n"
        } else if d.type == "pointer" {
            x += "\(indent)\(p)SetType(\(h), \(InteropText.quoted("void *;")))\(idc ? ";" : "")\n"
        } else {
            let decl = d.count.map { "\(d.type)[\($0)]" } ?? d.type
            x += "\(indent)\(p)SetType(\(h), \(InteropText.quoted(decl + ";")))\(idc ? ";" : "")\n"
        }
        if let n = d.name {
            x += "\(indent)\(p)set_name(\(h), \(idcName(n)), \(idc ? "SN_NOWARN | SN_NOCHECK" : "idc.SN_NOWARN | idc.SN_NOCHECK"))\(idc ? ";" : "")\n"
        }
        return x
    }
}

/// IDAPython script that re-applies See's names, comments, types, prototypes, data and
/// bookmarks (IDA 7.4+ API, including IDA 8/9).
public enum IDAPythonScript {
    static func py(_ s: String) -> String { InteropText.quoted(s) }

    public static func write(_ a: InteropAnalysis) -> String {
        let h = InteropText.hex
        var x = """
        # -*- coding: utf-8 -*-
        # IDAPython script generated by See from \(a.programName ?? "a binary")
        # Image base: \(a.imageBase.map(h) ?? "unknown"). Run in IDA with File -> Script file...
        import idc
        import ida_funcs
        import ida_name
        import ida_lines
        import ida_typeinf

        DELTA = 0  # set to (IDA image base - See image base) if the database was rebased
        \(a.imageBase.map { "SEE_IMAGE_BASE = \(h($0))\ntry:\n    import ida_nalt\n    DELTA = ida_nalt.get_imagebase() - SEE_IMAGE_BASE\nexcept Exception:\n    pass" } ?? "")

        def ea(x):
            return x + DELTA

        NAME_FLAGS = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | getattr(ida_name, "SN_FORCE", 0)


        """
        x += "TYPES = \(py(a.types.joined(separator: "\n")))\n"
        x += "FUNCTIONS = [\n"
        for f in a.functions {
            x += "    (\(h(f.address)), \(f.name.map { py(InteropText.sanitizedName($0)) } ?? "None"), \(f.prototype.map { py($0 + ";") } ?? "None")),\n"
        }
        x += "]\nNAMES = [\n"
        for s in a.symbols { x += "    (\(h(s.address)), \(py(InteropText.sanitizedName(s.name)))),\n" }
        x += "]\n# kind: 0 regular, 1 repeatable, 2 anterior (pre/plate), 3 posterior, 4 function comment\nCOMMENTS = [\n"
        let functionStarts = Set(a.functions.map(\.address))
        for c in a.comments {
            let kind: Int = switch c.kind {
            case .regular: 0
            case .repeatable: 1
            case .pre: 2
            case .post: 3
            case .plate: functionStarts.contains(c.address) ? 4 : 2
            }
            x += "    (\(h(c.address)), \(kind), \(py(c.text))),\n"
        }
        x += "]\nBOOKMARKS = [\n"
        for b in a.bookmarks.prefix(1024) {
            let note = [b.category.map { "[\($0)]" }, b.note.isEmpty ? nil : b.note].compactMap { $0 }.joined(separator: " ")
            x += "    (\(h(b.address)), \(py(note.isEmpty ? "See bookmark" : note))),\n"
        }
        x += "]\n\n\ndef apply_data():\n"
        if a.data.isEmpty { x += "    pass\n" }
        for d in a.data {
            x += IDCScript.dataLines(d, indent: "    ", idc: false, address: { "ea(\(h($0)))" })
        }
        x += """


        def main():
            if TYPES:
                errors = idc.parse_decls(TYPES, idc.PT_SILENT)
                if errors:
                    print("See: %d type declaration error(s)" % errors)
            for addr, name, proto in FUNCTIONS:
                a = ea(addr)
                if not ida_funcs.get_func(a):
                    ida_funcs.add_func(a)
                if name:
                    ida_name.set_name(a, name, NAME_FLAGS)
                if proto:
                    idc.SetType(a, proto)
            for addr, name in NAMES:
                ida_name.set_name(ea(addr), name, NAME_FLAGS)
            apply_data()
            for addr, kind, text in COMMENTS:
                a = ea(addr)
                if kind == 0 or kind == 1:
                    idc.set_cmt(a, text, kind)
                elif kind == 4:
                    idc.set_func_cmt(a, text, 0)
                else:
                    base = ida_lines.E_PREV if kind == 2 else ida_lines.E_NEXT
                    for i, line in enumerate(text.split("\\n")):
                        ida_lines.update_extra_cmt(a, base + i, line)
            for slot, (addr, note) in enumerate(BOOKMARKS, 1):
                idc.put_bookmark(ea(addr), 0, 0, 0, slot, note)
            print("See: applied %d functions, %d names, %d comments, %d bookmarks" % (len(FUNCTIONS), len(NAMES), len(COMMENTS), len(BOOKMARKS)))


        main()

        """
        return x
    }
}
