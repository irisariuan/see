public import SeeCore
public import SeeLoaders
public import Foundation

/// Managed local variable names from a Windows PDB (the format the classic .NET Framework
/// compilers write): module symbol streams hold `S_GMANPROC` / `S_LMANPROC` records carrying the
/// method's metadata token, then `S_MANSLOT` records naming each local signature slot, nested in
/// `S_BLOCK32` scopes. The result feeds the CIL decompiler through `ManagedDebugInfo`.
extension PDBDebugInfo {
    static let sManSlot: UInt16 = 0x1120, sGManProc: UInt16 = 0x112A, sLManProc: UInt16 = 0x112B, sBlock32: UInt16 = 0x1103

    /// Local names of managed methods, keyed by MethodDef row. Empty for native PDBs.
    public func managedDebugInfo() -> ManagedDebugInfo {
        var info = ManagedDebugInfo(source: "Windows PDB \(origin.path)")
        for m in modules {
            guard let idx = m.symbolStream, let s = msf.stream(idx), m.symbolBytes >= 4, s.u32(at: 0) == 4 else { continue }
            // Open scopes: (MethodDef row, IL start, IL end); the proc itself is the outermost.
            var scopes: [(row: Int, start: Int, end: Int)] = []
            var procOffset: UInt32 = 0
            s.forEachRecord(from: 4, to: min(s.size, m.symbolBytes)) { kind, _, data in
                var r = data
                switch kind {
                case Self.sGManProc, Self.sLManProc:
                    r.skip(12) // parent, end, next
                    let len = r.u32()
                    r.skip(8) // debug start/end
                    let token = r.u32(), off = r.u32()
                    procOffset = off
                    scopes = token >> 24 == 0x06 ? [(Int(token & 0xffffff), 0, Int(len))] : []
                case Self.sBlock32 where !scopes.isEmpty:
                    r.skip(8) // parent, end
                    let len = r.u32(), off = r.u32()
                    let start = Int(off &- procOffset)
                    scopes.append((scopes[0].row, start, start + Int(len)))
                case S.end:
                    if !scopes.isEmpty { scopes.removeLast() }
                case Self.sManSlot where !scopes.isEmpty:
                    let slot = r.u32()
                    r.skip(4) // type index or token
                    r.skip(6) // off, seg
                    let flags = r.u16()
                    let name = r.cString()
                    let scope = scopes[scopes.count - 1]
                    info.locals[scope.row, default: []].append(ManagedDebugInfo.Local(index: Int(slot), name: name, isHidden: flags & 0x4 != 0 || name.hasPrefix("CS$"),
                                                                     scopeStart: scope.start, scopeEnd: scope.end))
                default:
                    break
                }
                return true
            }
        }
        return info
    }

    /// Lets `LoadedImage.managedDebugInfo` read Windows PDBs found next to a .NET assembly.
    public static func registerManagedReader() {
        ManagedDebugInfo.registerWindowsPDBReader { url, image in
            guard let file = try? MappedFile(url: url) else { return nil }
            let h = PELoader.debugHeaders(file: image.file)
            guard let pdb = try? PDBDebugInfo(file: file, imageBase: image.imageBase, sectionRVAs: h?.sectionRVAs ?? [], binary: h?.codeView) else { return nil }
            let info = pdb.managedDebugInfo()
            return info.isEmpty ? nil : info
        }
    }
}
