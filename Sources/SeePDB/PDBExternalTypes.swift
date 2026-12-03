import SeeCore
import SeeLoaders
import Foundation

/// Types that live outside the PDB: a `/DEBUG:FASTLINK` PDB keeps them in each module's object
/// file (`.debug$T`), which holds the records themselves (`/Z7`) or an `LF_TYPESERVER2` record
/// naming the compiler's type-server PDB (`/Zi`, `vc140.pdb`).
public struct PDBModuleTypes: Sendable {
    public let types: PDBTypeTable
    let ids: PDBIdTable
    /// The object file, or the type-server PDB the types came from.
    public let source: String

    /// The function type of a procedure of this module.
    public func functionType(_ f: PDBFunction) -> UInt32 {
        if f.typeIndex != 0 { return f.typeIndex }
        return f.functionID.flatMap { ids.functionTypes[$0] } ?? 0
    }
}

enum PDBExternalTypes {
    static let typeServer2: UInt16 = 0x1515

    /// Paths tried for a file the PDB names by a (usually Windows) path: the path itself when it
    /// is a local absolute path, then its file name next to each of `dirs`.
    static func candidates(_ recorded: String, near dirs: [String]) -> [String] {
        let name = recorded.split(whereSeparator: { $0 == "\\" || $0 == "/" }).last.map(String.init) ?? recorded
        var out: [String] = recorded.hasPrefix("/") ? [recorded] : []
        for d in dirs { out.append((d as NSString).appendingPathComponent(name)) }
        return out
    }

    /// The bytes of the first COFF section named `name` (8 characters or fewer), nil for anything
    /// that is not a plain COFF object.
    static func coffSection(_ b: [UInt8], named name: String) -> [UInt8]? {
        guard b.count >= 20 else { return nil }
        func u16(_ o: Int) -> Int { o + 2 <= b.count ? Int(b[o]) | Int(b[o + 1]) << 8 : 0 }
        func u32(_ o: Int) -> Int { o + 4 <= b.count ? u16(o) | u16(o + 2) << 16 : 0 }
        guard !(u16(0) == 0 && u16(2) == 0xffff) else { return nil } // bigobj / import object
        let n = u16(2), opt = u16(16)
        let want = Array(name.utf8)
        for i in 0..<min(n, 65_535) {
            let h = 20 + opt + 40 * i
            guard h + 40 <= b.count else { return nil }
            let raw = b[h..<(h + 8)]
            let nm = raw.prefix { $0 != 0 }
            guard Array(nm) == want else { continue }
            let size = u32(h + 16), ptr = u32(h + 20)
            guard ptr + size <= b.count else { return nil }
            return Array(b[ptr..<(ptr + size)])
        }
        return nil
    }

    /// Types of module `m` of `pdb`, from its object file or type server. Nil (with a reason in
    /// `diagnostics`) when they cannot be found.
    static func load(module m: PDBModule, pdbPath: String, pointerSize: Int, diagnostics: inout [String]) -> PDBModuleTypes? {
        let pdbDir = (pdbPath as NSString).deletingLastPathComponent
        let objPaths = candidates(m.objectFile.isEmpty ? m.name : m.objectFile, near: [pdbDir])
        guard let objPath = objPaths.first(where: { FileManager.default.fileExists(atPath: $0) }),
              let obj = FileManager.default.contents(atPath: objPath) else {
            diagnostics.append("module \(m.index) (\(m.name)): object file not found (looked in \(objPaths.joined(separator: ", ")))")
            return nil
        }
        guard let section = coffSection([UInt8](obj), named: ".debug$T"), section.count >= 8,
              section[0] == 4, section[1] == 0, section[2] == 0, section[3] == 0 else {
            diagnostics.append("module \(m.index) (\(m.name)): \(objPath) has no CodeView .debug$T section")
            return nil
        }
        guard let file = try? MappedFile(url: URL(fileURLWithPath: objPath + "#debug$T"), contents: section) else { return nil }
        let s = MSFStream(file: file, blocks: [0], blockSize: max(section.count, 1), size: section.count)
        // LF_TYPESERVER2: GUID, age, path of the type-server PDB.
        if s.u16(at: 6) == typeServer2, let len = s.u16(at: 4).map(Int.init) {
            let guid = s.withBytes(at: 8, count: 16) { PELoader.formatGUID(Array($0)) } ?? ""
            // The record ends at 6 + len (len counts the kind); the name starts at 28.
            let name = s.cString(at: 28, limit: max(0, len - 22)) ?? ""
            let tsPaths = candidates(name, near: [(objPath as NSString).deletingLastPathComponent, pdbDir])
            guard let tsPath = tsPaths.first(where: { FileManager.default.fileExists(atPath: $0) }),
                  let tsFile = try? MappedFile(url: URL(fileURLWithPath: tsPath)), let msf = try? MSFFile(file: tsFile) else {
                diagnostics.append("module \(m.index) (\(m.name)): type server \(name) not found (looked in \(tsPaths.joined(separator: ", ")))")
                return nil
            }
            if let info = msf.stream(1), info.size >= 28, let g = info.withBytes(at: 12, count: 16, { PELoader.formatGUID(Array($0)) }), g != guid {
                diagnostics.append("module \(m.index) (\(m.name)): type server \(tsPath) has GUID \(g), the object expects \(guid)")
                return nil
            }
            let types = PDBTypeTable.parse(msf.stream(2), pointerSize: pointerSize, diagnostics: &diagnostics)
            return PDBModuleTypes(types: types, ids: PDBIdTable.parse(msf.stream(4)), source: tsPath)
        }
        // /Z7: the records themselves; types and ids share the index space from 0x1000.
        let types = PDBTypeTable.build(s, headerSize: 4, begin: 0x1000, expected: nil, recordBytes: section.count - 4,
                                       pointerSize: pointerSize, diagnostics: &diagnostics)
        return PDBModuleTypes(types: types, ids: PDBIdTable.records(s, from: 4, to: section.count, begin: 0x1000), source: objPath)
    }
}
