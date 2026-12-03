import Foundation
import CryptoKit

// The parts of YARA's `pe` and `elf` modules that need more than headers: PE imports and exports
// read from the file, imphash, the Rich header, resources, version info and Authenticode
// certificates; ELF symbol tables and dynamic entries.

extension YARAModules {
    // MARK: PE

    struct PEImport { var library: String; var function: String?; var ordinal: Int? }
    struct PEExport { var name: String?; var ordinal: Int; var rva: UInt64 }

    /// Extra `pe` fields. `dataDirs` are (rva, size) pairs; `rvaToOffset` maps an RVA to a file offset.
    static func peExtras(_ f: YARAByteSource, lfanew: Int, dataDirs: [(rva: UInt64, size: UInt64)],
                         is64: Bool, rvaToOffset: @escaping @Sendable (UInt64) -> Int64?,
                         loaderImports: [(library: String, function: String)]) -> [String: YARAModuleValue] {
        var m: [String: YARAModuleValue] = [:]
        func off(_ rva: UInt64) -> Int? { rvaToOffset(rva).map(Int.init) }
        func cString(_ o: Int, max: Int = 512) -> String? {
            var b: [UInt8] = []
            var k = o
            while let c = f.u8(k), c != 0, b.count < max { b.append(c); k += 1 }
            return f.u8(o) == nil ? nil : String(decoding: b, as: UTF8.self)
        }

        // Imports, in import-table order.
        var imports: [PEImport] = []
        if dataDirs.count > 1, dataDirs[1].rva != 0, var d = off(dataDirs[1].rva) {
            for _ in 0..<4096 {
                let oft = f.le(d, 4) ?? 0, nameRVA = f.le(d + 12, 4) ?? 0, ft = f.le(d + 16, 4) ?? 0
                if oft == 0 && nameRVA == 0 && ft == 0 { break }
                guard let no = off(nameRVA), let lib = cString(no) else { break }
                if let t0 = off(oft != 0 ? oft : ft) {
                    var t = t0
                    let w = is64 ? 8 : 4
                    for _ in 0..<65536 {
                        guard let v = f.le(t, w), v != 0 else { break }
                        let ordFlag: UInt64 = is64 ? 1 << 63 : 1 << 31
                        if v & ordFlag != 0 { imports.append(PEImport(library: lib, function: nil, ordinal: Int(v & 0xffff))) }
                        else if let ho = off(v & 0x7fff_ffff), let n = cString(ho + 2) { imports.append(PEImport(library: lib, function: n, ordinal: nil)) }
                        t += w
                    }
                }
                d += 20
            }
        }
        if imports.isEmpty {
            imports = loaderImports.map { PEImport(library: $0.library, function: $0.function, ordinal: nil) }
        }
        let importList = imports
        m["imphash"] = .function { _ in
            guard !importList.isEmpty else { return .undefined }
            let parts = importList.map { i -> String in
                var lib = i.library.lowercased()
                for ext in [".dll", ".ocx", ".sys"] where lib.hasSuffix(ext) { lib.removeLast(ext.count); break }
                let fn = i.function?.lowercased() ?? "ord\(i.ordinal ?? 0)"
                return lib + "." + fn
            }
            return .string(Array(md5Hex(Array(parts.joined(separator: ",").utf8)).utf8))
        }
        m["import_details"] = .array(Dictionary(grouping: importList, by: { $0.library.lowercased() }).sorted { $0.key < $1.key }.map { lib, fns in
            .structure(["library_name": .str(lib), "number_of_functions": .int(fns.count),
                        "functions": .array(fns.map { fn in
                            var s: [String: YARAModuleValue] = [:]
                            if let n = fn.function { s["name"] = .str(n) }
                            if let o = fn.ordinal { s["ordinal"] = .int(o) }
                            return .structure(s)
                        })])
        })

        // Exports.
        var exports: [PEExport] = []
        var dllName: String?
        if !dataDirs.isEmpty, dataDirs[0].rva != 0, let e = off(dataDirs[0].rva) {
            dllName = off(f.le(e + 12, 4) ?? 0).flatMap { cString($0) }
            let base = Int(f.le(e + 16, 4) ?? 0)
            let nfun = Int(min(f.le(e + 20, 4) ?? 0, 65536)), nnames = Int(min(f.le(e + 24, 4) ?? 0, 65536))
            let funcs = off(f.le(e + 28, 4) ?? 0), names = off(f.le(e + 32, 4) ?? 0), ords = off(f.le(e + 36, 4) ?? 0)
            var nameOf: [Int: String] = [:]
            if let names, let ords {
                for i in 0..<nnames {
                    guard let nr = f.le(names + i * 4, 4), let idx = f.le(ords + i * 2, 2), let no = off(nr), let n = cString(no) else { continue }
                    nameOf[Int(idx)] = n
                }
            }
            if let funcs {
                for i in 0..<nfun {
                    guard let rva = f.le(funcs + i * 4, 4), rva != 0 else { continue }
                    exports.append(PEExport(name: nameOf[i], ordinal: base + i, rva: rva))
                }
            }
        }
        let exportList = exports
        if let dllName { m["dll_name"] = .str(dllName) }
        m["export_details"] = .array(exportList.map { e in
            var s: [String: YARAModuleValue] = ["ordinal": .int(e.ordinal), "rva": .int(e.rva)]
            if let n = e.name { s["name"] = .str(n) }
            if let o = rvaToOffset(e.rva) { s["offset"] = .int(o) }
            return .structure(s)
        })
        m["exports_index"] = .function { args in
            let i: Int?
            switch args.first {
            case .string(let s)?: let n = String(decoding: s, as: UTF8.self); i = exportList.firstIndex { $0.name == n }
            case .int(let o)?: i = exportList.firstIndex { Int64($0.ordinal) == o }
            case .matcher(let re)?: i = exportList.firstIndex { $0.name.map { re(Array($0.utf8)) } ?? false }
            default: i = nil
            }
            return i.map { .int(Int64($0)) } ?? .undefined
        }
        // Without an export table in the file, keep the loader's export names.
        if !exportList.isEmpty { m["exports"] = .function { args in
            switch args.first {
            case .string(let s)?: let n = String(decoding: s, as: UTF8.self); return .int(exportList.contains { $0.name == n } ? 1 : 0)
            case .int(let o)?: return .int(exportList.contains { Int64($0.ordinal) == o } ? 1 : 0)
            case .matcher(let re)?: return .int(Int64(exportList.filter { $0.name.map { re(Array($0.utf8)) } ?? false }.count))
            default: return .undefined
            }
        }
        m["number_of_exports"] = .int(exportList.count) }
        m["imports"] = .function { args in
            func libMatches(_ i: PEImport) -> Bool {
                switch args.first {
                case .string(let s)?: return i.library.lowercased() == String(decoding: s, as: UTF8.self).lowercased()
                case .matcher(let re)?: return re(Array(i.library.utf8))
                default: return false
                }
            }
            let libs = importList.filter(libMatches)
            guard args.count >= 2 else { return .int(Int64(libs.count)) }
            switch args[1] {
            case .string(let s):
                let fn = String(decoding: s, as: UTF8.self)
                return .int(libs.contains { $0.function == fn || $0.function == "_" + fn } ? 1 : 0)
            case .int(let o): return .int(libs.contains { $0.ordinal == Int(o) } ? 1 : 0)
            case .matcher(let re): return .int(Int64(libs.filter { $0.function.map { re(Array($0.utf8)) } ?? false }.count))
            default: return .undefined
            }
        }
        m["number_of_imports"] = .int(Set(importList.map { $0.library.lowercased() }).count)
        m["number_of_imported_functions"] = .int(importList.count)

        m["rich_signature"] = richSignature(f, lfanew: lfanew)
        m.merge(resources(f, dataDirs: dataDirs, rvaToOffset: rvaToOffset)) { _, b in b }
        m.merge(signatures(f, dataDirs: dataDirs)) { _, b in b }
        return m
    }

    static func md5Hex(_ b: [UInt8]) -> String { Insecure.MD5.hash(data: b).map { String(format: "%02x", $0) }.joined() }
    static func sha1Hex(_ b: [UInt8]) -> String { Insecure.SHA1.hash(data: b).map { String(format: "%02x", $0) }.joined() }

    /// `pe.rich_signature`: the XOR-masked block between the DOS stub and the PE header.
    static func richSignature(_ f: YARAByteSource, lfanew: Int) -> YARAModuleValue {
        var rich = -1
        var k = 0x40
        while k + 8 <= lfanew { if f.le(k, 4) == 0x6863_6952 { rich = k; break }; k += 4 }   // "Rich"
        guard rich > 0, let key = f.le(rich + 4, 4) else { return .structure([:]) }
        var start = -1
        k = rich - 4
        while k >= 0x40 { if (f.le(k, 4) ?? 0) ^ key == 0x536e_6144 { start = k; break }; k -= 4 }   // "DanS"
        guard start >= 0, let raw = f.slice(start, rich + 8 - start) else { return .structure([:]) }
        let rawBytes = Array(raw)
        var clear = rawBytes
        for i in stride(from: 0, to: rich - start, by: 4) {
            for j in 0..<4 { clear[i + j] ^= UInt8((key >> UInt64(8 * j)) & 0xff) }
        }
        // Entries after "DanS" and three padding dwords: (comp.id, count) pairs.
        var entries: [(toolid: Int64, version: Int64, count: Int64)] = []
        var i = 16
        while i + 8 <= rich - start {
            let id = clear[i..<(i + 4)].enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << UInt64(8 * $1.offset) }
            let cnt = clear[(i + 4)..<(i + 8)].enumerated().reduce(UInt64(0)) { $0 | UInt64($1.element) << UInt64(8 * $1.offset) }
            entries.append((Int64(id >> 16), Int64(id & 0xffff), Int64(cnt)))
            i += 8
        }
        let list = entries
        @Sendable func lookup(_ args: [YARAValue], primary: KeyPath<(toolid: Int64, version: Int64, count: Int64), Int64>,
                              secondary: KeyPath<(toolid: Int64, version: Int64, count: Int64), Int64>) -> YARAValue {
            guard let a = args.first?.int else { return .undefined }
            let b = args.count > 1 ? args[1].int : nil
            return .int(list.filter { $0[keyPath: primary] == a && (b == nil || $0[keyPath: secondary] == b!) }.reduce(0) { $0 + $1.count })
        }
        return .structure([
            "offset": .int(start), "length": .int(rich - start), "key": .int(key),
            "raw_data": .string(rawBytes), "clear_data": .string(clear),
            "version": .function { lookup($0, primary: \.version, secondary: \.toolid) },
            "toolid": .function { lookup($0, primary: \.toolid, secondary: \.version) },
        ])
    }

    /// `pe.resources`, `pe.number_of_resources`, `pe.resource_timestamp`, `pe.version_info`.
    static func resources(_ f: YARAByteSource, dataDirs: [(rva: UInt64, size: UInt64)],
                          rvaToOffset: (UInt64) -> Int64?) -> [String: YARAModuleValue] {
        guard dataDirs.count > 2, dataDirs[2].rva != 0, let root = rvaToOffset(dataDirs[2].rva).map(Int.init) else {
            return ["number_of_resources": .int(0)]
        }
        struct Leaf { var type: Int?; var typeName: [UInt8]?; var id: Int?; var name: [UInt8]?; var lang: Int?; var langName: [UInt8]?; var rva: UInt64; var size: UInt64 }
        var leaves: [Leaf] = []
        func utf16Name(_ o: Int) -> [UInt8]? {
            guard let n = f.le(root + o, 2) else { return nil }
            return f.slice(root + o + 2, Int(n) * 2).map(Array.init)
        }
        func walk(_ dir: Int, depth: Int, _ path: [(Int?, [UInt8]?)]) {
            guard depth < 3, leaves.count < 10_000 else { return }
            let named = Int(f.le(root + dir + 12, 2) ?? 0), ids = Int(f.le(root + dir + 14, 2) ?? 0)
            for e in 0..<min(named + ids, 4096) {
                let eo = root + dir + 16 + e * 8
                guard let nameField = f.le(eo, 4), let dataField = f.le(eo + 4, 4) else { return }
                let key: (Int?, [UInt8]?) = nameField & 0x8000_0000 != 0 ? (nil, utf16Name(Int(nameField & 0x7fff_ffff))) : (Int(nameField & 0xffff), nil)
                if dataField & 0x8000_0000 != 0 {
                    walk(Int(dataField & 0x7fff_ffff), depth: depth + 1, path + [key])
                } else {
                    let d = root + Int(dataField)
                    let p = path + [key]
                    var leaf = Leaf(rva: f.le(d, 4) ?? 0, size: f.le(d + 4, 4) ?? 0)
                    if p.count > 0 { leaf.type = p[0].0; leaf.typeName = p[0].1 }
                    if p.count > 1 { leaf.id = p[1].0; leaf.name = p[1].1 }
                    if p.count > 2 { leaf.lang = p[2].0; leaf.langName = p[2].1 }
                    leaves.append(leaf)
                }
            }
        }
        walk(0, depth: 0, [])
        var m: [String: YARAModuleValue] = [
            "number_of_resources": .int(leaves.count),
            "resource_timestamp": .int(f.le(root + 4, 4) ?? 0),
            "resource_version": .structure(["major": .int(f.le(root + 8, 2) ?? 0), "minor": .int(f.le(root + 10, 2) ?? 0)]),
        ]
        m["resources"] = .array(leaves.map { l in
            var s: [String: YARAModuleValue] = ["rva": .int(l.rva), "length": .int(l.size)]
            if let o = rvaToOffset(l.rva) { s["offset"] = .int(o) }
            if let t = l.type { s["type"] = .int(t) }
            if let t = l.typeName { s["type_string"] = .string(t) }
            if let t = l.id { s["id"] = .int(t) }
            if let t = l.name { s["name_string"] = .string(t) }
            if let t = l.lang { s["language"] = .int(t) }
            if let t = l.langName { s["language_string"] = .string(t) }
            return .structure(s)
        })
        // Version info: the first RT_VERSION (16) resource.
        var info: [String: YARAModuleValue] = [:]
        var infoList: [YARAModuleValue] = []
        if let v = leaves.first(where: { $0.type == 16 }), let o = rvaToOffset(v.rva).map(Int.init), let b = f.slice(o, Int(min(v.size, 65536))) {
            for (k, val) in versionStrings(Array(b)) {
                info[k] = .str(val)
                infoList.append(.structure(["key": .str(k), "value": .str(val)]))
            }
        }
        m["version_info"] = .dictionary(info)
        m["version_info_list"] = .array(infoList)
        m["number_of_version_infos"] = .int(infoList.count)
        return m
    }

    /// Key/value pairs of every `String` block under `StringFileInfo` in a VS_VERSIONINFO.
    static func versionStrings(_ b: [UInt8]) -> [(String, String)] {
        var out: [(String, String)] = []
        func u16(_ o: Int) -> Int { o + 1 < b.count ? Int(b[o]) | Int(b[o + 1]) << 8 : 0 }
        func wstr(_ o: Int, end: Int) -> (String, Int) {
            var units: [UInt16] = []
            var k = o
            while k + 1 < min(end, b.count) { let u = UInt16(u16(k)); k += 2; if u == 0 { break }; units.append(u) }
            return (String(decoding: units, as: UTF16.self), k)
        }
        func align(_ o: Int) -> Int { (o + 3) & ~3 }
        func block(_ o: Int, depth: Int, inStrings: Bool) {
            guard depth < 6, o + 6 <= b.count else { return }
            let len = u16(o), valueLen = u16(o + 2), type = u16(o + 4)
            guard len >= 6 else { return }
            let end = min(o + len, b.count)
            let (key, afterKey) = wstr(o + 6, end: end)
            var p = align(afterKey)
            if depth == 3 && inStrings {
                // String: value is valueLen UTF-16 units (type 1) including the terminator.
                let (value, _) = wstr(p, end: min(end, p + max(valueLen, 1) * (type == 1 ? 2 : 1)))
                out.append((key, value))
                return
            }
            p = align(p + (type == 1 ? valueLen * 2 : valueLen))
            let strings = inStrings || key == "StringFileInfo"
            while p + 6 <= end {
                let childLen = u16(p)
                guard childLen >= 6 else { break }
                block(p, depth: depth + 1, inStrings: strings)
                p = align(p + childLen)
            }
        }
        block(0, depth: 0, inStrings: false)
        return out
    }

    /// `pe.signatures` and `pe.number_of_signatures`: one entry per certificate in the
    /// Authenticode PKCS#7 blob (the security directory holds a file offset, not an RVA).
    static func signatures(_ f: YARAByteSource, dataDirs: [(rva: UInt64, size: UInt64)]) -> [String: YARAModuleValue] {
        var certs: [YARAModuleValue] = []
        if dataDirs.count > 4, dataDirs[4].rva != 0, dataDirs[4].size > 8 {
            var o = Int(dataDirs[4].rva)
            let end = min(o + Int(dataDirs[4].size), f.count)
            while o + 8 <= end {
                let len = Int(f.le(o, 4) ?? 0), type = f.le(o + 6, 2) ?? 0
                guard len > 8 else { break }
                if type == 2, let blob = f.slice(o + 8, len - 8) {
                    for c in DER.certificates(inPKCS7: Array(blob)) { certs.append(certificateValue(c)) }
                }
                o += (len + 7) & ~7
            }
        }
        return ["number_of_signatures": .int(certs.count), "signatures": .array(certs), "is_signed": .int(certs.isEmpty ? 0 : 1)]
    }

    static func certificateValue(_ c: DER.Certificate) -> YARAModuleValue {
        let notBefore = c.notBefore, notAfter = c.notAfter
        return .structure([
            "issuer": .str(c.issuer), "subject": .str(c.subject), "version": .int(c.version),
            "serial": .str(c.serial.map { String(format: "%02x", $0) }.joined(separator: ":")),
            "algorithm_oid": .str(c.signatureOID), "algorithm": .str(DER.algorithmName(c.signatureOID)),
            "not_before": .int(notBefore), "not_after": .int(notAfter),
            "thumbprint": .str(sha1Hex(c.der)),
            "valid_on": .function { args in
                guard let t = args.first?.int else { return .undefined }
                return .int(t >= notBefore && t <= notAfter ? 1 : 0)
            },
        ])
    }

    // MARK: ELF

    /// `elf.symtab`, `elf.dynsym` (with their `_entries` counts) and `elf.dynamic`.
    static func elfExtras(_ f: YARAByteSource, is64: Bool, big: Bool,
                          sections: [(type: UInt64, offset: UInt64, size: UInt64, link: Int, entsize: UInt64)],
                          segments: [(type: UInt64, offset: UInt64, size: UInt64)]) -> [String: YARAModuleValue] {
        func rd(_ o: Int, _ n: Int) -> UInt64 { (big ? f.be(o, n) : f.le(o, n)) ?? 0 }
        var m: [String: YARAModuleValue] = [
            "STT_NOTYPE": .int(0), "STT_OBJECT": .int(1), "STT_FUNC": .int(2), "STT_SECTION": .int(3), "STT_FILE": .int(4),
            "STT_COMMON": .int(5), "STT_TLS": .int(6),
            "STB_LOCAL": .int(0), "STB_GLOBAL": .int(1), "STB_WEAK": .int(2),
            "DT_NULL": .int(0), "DT_NEEDED": .int(1), "DT_PLTRELSZ": .int(2), "DT_PLTGOT": .int(3), "DT_HASH": .int(4),
            "DT_STRTAB": .int(5), "DT_SYMTAB": .int(6), "DT_RELA": .int(7), "DT_STRSZ": .int(10), "DT_SYMENT": .int(11),
            "DT_INIT": .int(12), "DT_FINI": .int(13), "DT_SONAME": .int(14), "DT_RPATH": .int(15), "DT_SYMBOLIC": .int(16),
            "DT_REL": .int(17), "DT_JMPREL": .int(23), "DT_RUNPATH": .int(29), "DT_FLAGS": .int(30),
            "SHT_DYNAMIC": .int(6), "SHT_RELA": .int(4), "SHT_REL": .int(9), "SHT_NOTE": .int(7), "SHT_HASH": .int(5),
        ]
        func symbols(_ type: UInt64) -> [YARAModuleValue] {
            guard let s = sections.first(where: { $0.type == type }), s.link < sections.count else { return [] }
            let str = sections[s.link]
            let es = Int(s.entsize != 0 ? s.entsize : (is64 ? 24 : 16))
            var out: [YARAModuleValue] = []
            for i in 0..<min(Int(s.size) / es, 200_000) {
                let o = Int(s.offset) + i * es
                let nameIdx = Int(rd(o, 4))
                let info: UInt64, other: UInt64, shndx: UInt64, value: UInt64, size: UInt64
                if is64 { info = rd(o + 4, 1); other = rd(o + 5, 1); shndx = rd(o + 6, 2); value = rd(o + 8, 8); size = rd(o + 16, 8) }
                else { value = rd(o + 4, 4); size = rd(o + 8, 4); info = rd(o + 12, 1); other = rd(o + 13, 1); shndx = rd(o + 14, 2) }
                var name: [UInt8] = []
                var k = Int(str.offset) + nameIdx
                while nameIdx < Int(str.size), let b = f.u8(k), b != 0, name.count < 1024 { name.append(b); k += 1 }
                out.append(.structure(["name": .string(name), "value": .int(value), "size": .int(size), "type": .int(info & 0xf),
                                       "bind": .int(info >> 4), "other": .int(other), "shndx": .int(shndx)]))
            }
            return out
        }
        let symtab = symbols(2), dynsym = symbols(11)
        m["symtab"] = .array(symtab)
        m["symtab_entries"] = .int(symtab.count)
        m["dynsym"] = .array(dynsym)
        m["dynsym_entries"] = .int(dynsym.count)
        var dynamic: [YARAModuleValue] = []
        let dynRange: (UInt64, UInt64)? = sections.first(where: { $0.type == 6 }).map { ($0.offset, $0.size) }
            ?? segments.first(where: { $0.type == 2 }).map { ($0.offset, $0.size) }
        if let (o0, size) = dynRange {
            let es = is64 ? 16 : 8
            for i in 0..<min(Int(size) / es, 4096) {
                let o = Int(o0) + i * es
                let tag = is64 ? rd(o, 8) : rd(o, 4), val = is64 ? rd(o + 8, 8) : rd(o + 4, 4)
                dynamic.append(.structure(["type": .int(tag), "val": .int(val)]))
                if tag == 0 { break }
            }
        }
        m["dynamic"] = .array(dynamic)
        m["dynamic_section_entries"] = .int(dynamic.count)
        return m
    }
}

// MARK: Minimal DER reader (X.509 certificates in PKCS#7 SignedData)

enum DER {
    struct Node { var tag: UInt8; var start: Int; var header: Int; var length: Int; var end: Int { start + header + length } }

    struct Certificate {
        var der: [UInt8]
        var version: Int64
        var serial: [UInt8]
        var signatureOID: String
        var issuer: String
        var subject: String
        var notBefore: Int64
        var notAfter: Int64
    }

    static func read(_ b: [UInt8], at o: Int) -> Node? {
        guard o + 2 <= b.count else { return nil }
        let tag = b[o]
        var len = Int(b[o + 1]), header = 2
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard n >= 1, n <= 4, o + 2 + n <= b.count else { return nil }
            len = 0
            for k in 0..<n { len = len << 8 | Int(b[o + 2 + k]) }
            header += n
        }
        guard o + header + len <= b.count else { return nil }
        return Node(tag: tag, start: o, header: header, length: len)
    }

    static func children(_ b: [UInt8], _ n: Node) -> [Node] {
        var out: [Node] = []
        var o = n.start + n.header
        while o < n.end, let c = read(b, at: o) { out.append(c); o = c.end }
        return out
    }

    static func content(_ b: [UInt8], _ n: Node) -> [UInt8] { Array(b[(n.start + n.header)..<n.end]) }

    static func oid(_ bytes: [UInt8]) -> String {
        guard let first = bytes.first else { return "" }
        var parts = [Int(first) / 40, Int(first) % 40]
        var v = 0
        for x in bytes.dropFirst() { v = v << 7 | Int(x & 0x7f); if x & 0x80 == 0 { parts.append(v); v = 0 } }
        return parts.map(String.init).joined(separator: ".")
    }

    static let nameKeys: [String: String] = [
        "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
        "2.5.4.5": "serialNumber", "2.5.4.12": "title", "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode",
        "1.2.840.113549.1.9.1": "emailAddress", "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
        "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST", "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL",
    ]

    static func algorithmName(_ oid: String) -> String {
        [
            "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
            "1.2.840.113549.1.1.12": "sha384WithRSAEncryption", "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
            "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
            "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10040.4.3": "dsaWithSHA1",
        ][oid] ?? oid
    }

    /// OpenSSL one-line form: `/C=US/O=Example/CN=Name`.
    static func name(_ b: [UInt8], _ n: Node) -> String {
        var out = ""
        for set in children(b, n) {
            for atv in children(b, set) {
                let kv = children(b, atv)
                guard kv.count == 2 else { continue }
                let key = oid(content(b, kv[0]))
                let raw = content(b, kv[1])
                let value: String
                if kv[1].tag == 0x1e {   // BMPString
                    value = String(decoding: stride(from: 0, to: raw.count - 1, by: 2).map { UInt16(raw[$0]) << 8 | UInt16(raw[$0 + 1]) }, as: UTF16.self)
                } else {
                    value = String(decoding: raw, as: UTF8.self)
                }
                out += "/\(nameKeys[key] ?? key)=\(value)"
            }
        }
        return out
    }

    /// UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ) as a Unix timestamp.
    static func time(_ b: [UInt8], _ n: Node) -> Int64 {
        let s = String(decoding: content(b, n), as: UTF8.self)
        let digits = s.prefix { $0.isNumber }
        var c = DateComponents()
        c.timeZone = TimeZone(identifier: "UTC")
        let d = Array(digits)
        func num(_ i: Int, _ len: Int) -> Int { i + len <= d.count ? Int(String(d[i..<(i + len)])) ?? 0 : 0 }
        var i = 0
        if n.tag == 0x17 { let y = num(0, 2); c.year = y < 50 ? 2000 + y : 1900 + y; i = 2 } else { c.year = num(0, 4); i = 4 }
        c.month = num(i, 2); c.day = num(i + 2, 2); c.hour = num(i + 4, 2); c.minute = num(i + 6, 2); c.second = num(i + 8, 2)
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "UTC")!
        return Int64(cal.date(from: c)?.timeIntervalSince1970 ?? 0)
    }

    static func certificate(_ b: [UInt8], _ n: Node) -> Certificate? {
        let top = children(b, n)
        guard top.count >= 2, top[0].tag == 0x30 else { return nil }
        var tbs = children(b, top[0])
        var version: Int64 = 1
        if let first = tbs.first, first.tag == 0xa0 {
            if let v = children(b, first).first { version = Int64(content(b, v).last ?? 0) + 1 }
            tbs.removeFirst()
        }
        guard tbs.count >= 5 else { return nil }
        let sigAlg = children(b, top[1]).first.map { oid(content(b, $0)) } ?? ""
        let validity = children(b, tbs[3])
        guard validity.count == 2 else { return nil }
        var serial = content(b, tbs[0])
        if serial.count > 1, serial[0] == 0 { serial.removeFirst() }
        return Certificate(der: Array(b[n.start..<n.end]), version: version, serial: serial, signatureOID: sigAlg,
                           issuer: name(b, tbs[2]), subject: name(b, tbs[4]),
                           notBefore: time(b, validity[0]), notAfter: time(b, validity[1]))
    }

    /// Every certificate in the `certificates [0]` field of a PKCS#7 SignedData ContentInfo.
    static func certificates(inPKCS7 b: [UInt8]) -> [Certificate] {
        guard let ci = read(b, at: 0), ci.tag == 0x30 else { return [] }
        let parts = children(b, ci)
        guard parts.count >= 2, parts[1].tag == 0xa0, let sd = children(b, parts[1]).first, sd.tag == 0x30 else { return [] }
        guard let certSet = children(b, sd).first(where: { $0.tag == 0xa0 }) else { return [] }
        return children(b, certSet).compactMap { $0.tag == 0x30 ? certificate(b, $0) : nil }
    }
}
