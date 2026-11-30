import SeeCore
public import SeeAnalysis
import Foundation

/// Options for `PDBImporter.apply(to:options:)`.
public struct PDBApplyOptions: Sendable {
    public var dryRun = false
    public var renameFunctions = true
    public var renameGlobals = true
    /// Also use S_PUB32 publics (undecorated) for addresses no procedure or data record names.
    public var usePublics = true
    /// Define functions at PDB procedure entries the analysis did not find.
    public var defineFunctions = false
    public var maxItems = 500
    public init(dryRun: Bool = false, renameFunctions: Bool = true, renameGlobals: Bool = true, usePublics: Bool = true,
                defineFunctions: Bool = false, maxItems: Int = 500) {
        self.dryRun = dryRun
        self.renameFunctions = renameFunctions
        self.renameGlobals = renameGlobals
        self.usePublics = usePublics
        self.defineFunctions = defineFunctions
        self.maxItems = maxItems
    }
}

public struct PDBApplyItem: Sendable, Codable, Hashable {
    public enum Status: String, Sendable, Codable {
        case renamed, wouldRename = "would_rename", alreadyNamed = "already_named", nameTaken = "name_taken"
    }
    public var address: UInt64
    /// "function" or "global".
    public var kind: String
    public var name: String
    /// "proc", "data" or "public".
    public var source: String
    public var previousName: String?
    public var status: Status
}

public struct PDBApplyReport: Sendable, Codable, Hashable {
    public var dryRun: Bool
    public var functionsInPDB = 0
    public var functionsRenamed = 0
    public var functionsAlreadyNamed = 0
    public var functionsNameTaken = 0
    public var functionsNotInImage = 0
    public var functionsUnknownToAnalysis = 0
    public var functionsDefined = 0
    public var globalsInPDB = 0
    public var globalsRenamed = 0
    public var globalsAlreadyNamed = 0
    public var globalsNameTaken = 0
    public var globalsNotInImage = 0
    public var items: [PDBApplyItem] = []
    public var itemsTruncated = false
    public var elapsed: Double = 0
}

/// Applies PDB names to an analysed `Program` through ordinary undoable edits, like
/// `DWARFImporter`: only addresses without a real name are renamed, and a name that already
/// names another address is skipped.
public struct PDBImporter: Sendable {
    public let info: PDBDebugInfo
    public init(info: PDBDebugInfo) { self.info = info }

    static func isAutomatic(_ name: String) -> Bool {
        let n = name.hasPrefix("_") ? String(name.dropFirst()) : name
        for p in ["sub_", "FUN_", "func_", "loc_", "j_sub_", "thunk_FUN_", "LAB_", "DAT_", "data_", "off_", "str_", "unk_"] where n.hasPrefix(p) {
            return true
        }
        return false
    }

    static func hasRealName(_ program: Program, _ addr: Address) -> (Bool, String?) {
        guard let s = program.symbol(at: addr) else { return (false, nil) }
        switch s.source {
        case .auto: return (false, s.displayName)
        default: return (!isAutomatic(s.name), s.displayName)
        }
    }

    /// Function candidates: procedures first, then function publics at other addresses.
    public func functionNames(x86: Bool) -> [(address: UInt64, name: String, source: String)] {
        var out: [(UInt64, String, String)] = []
        var seen = Set<UInt64>()
        for f in info.functions where !f.name.isEmpty && seen.insert(f.address).inserted { out.append((f.address, f.name, "proc")) }
        for p in info.publics where (p.isFunction || p.isCode) && seen.insert(p.address).inserted {
            out.append((p.address, PDBNames.undecorate(p.name, stripUnderscore: x86), "public"))
        }
        return out.map { (address: $0.0, name: $0.1, source: $0.2) }
    }

    /// Data candidates: S_GDATA32/S_LDATA32, then data publics at other addresses.
    public func globalNames(x86: Bool) -> [(address: UInt64, name: String, source: String)] {
        var out: [(UInt64, String, String)] = []
        var seen = Set<UInt64>()
        for g in info.globals where !g.name.isEmpty && seen.insert(g.address).inserted { out.append((g.address, g.name, "data")) }
        for p in info.publics where !(p.isFunction || p.isCode) && seen.insert(p.address).inserted {
            out.append((p.address, PDBNames.undecorate(p.name, stripUnderscore: x86), "public"))
        }
        return out.map { (address: $0.0, name: $0.1, source: $0.2) }
    }

    public func apply(to program: Program, options: PDBApplyOptions = .init()) -> PDBApplyReport {
        let start = Date()
        var r = PDBApplyReport(dryRun: options.dryRun)
        let image = program.image
        let x86 = image.architecture == .x86
        var claimed = Set<String>()
        func taken(_ name: String, by addr: Address) -> Bool {
            if claimed.contains(name) { return true }
            if let a = program.resolve(name), a != addr { return true }
            return false
        }
        func note(_ item: PDBApplyItem) {
            if r.items.count < options.maxItems { r.items.append(item) } else { r.itemsTruncated = true }
        }

        if options.renameFunctions || options.defineFunctions {
            for f in functionNames(x86: x86) where f.source == "proc" || options.usePublics {
                guard f.name.count <= 256 else { continue }
                let e = f.address
                r.functionsInPDB += 1
                guard image.isExecutable(e) else { r.functionsNotInImage += 1; continue }
                if program.function(at: e) == nil {
                    r.functionsUnknownToAnalysis += 1
                    if options.defineFunctions && !options.dryRun && f.source == "proc" {
                        program.apply(.defineFunction(e))
                        if program.function(at: e) != nil { r.functionsDefined += 1 }
                    }
                }
                guard options.renameFunctions else { continue }
                let (named, previous) = Self.hasRealName(program, e)
                if named {
                    r.functionsAlreadyNamed += 1
                    note(PDBApplyItem(address: e, kind: "function", name: f.name, source: f.source, previousName: previous, status: .alreadyNamed))
                    continue
                }
                if taken(f.name, by: e) {
                    r.functionsNameTaken += 1
                    note(PDBApplyItem(address: e, kind: "function", name: f.name, source: f.source, previousName: previous, status: .nameTaken))
                    continue
                }
                claimed.insert(f.name)
                if !options.dryRun { program.apply(.rename(e, f.name)) }
                r.functionsRenamed += 1
                note(PDBApplyItem(address: e, kind: "function", name: f.name, source: f.source, previousName: previous,
                                  status: options.dryRun ? .wouldRename : .renamed))
            }
        }

        if options.renameGlobals {
            for g in globalNames(x86: x86) where g.source == "data" || options.usePublics {
                guard g.name.count <= 256 else { continue }
                r.globalsInPDB += 1
                guard image.isMapped(g.address) else { r.globalsNotInImage += 1; continue }
                let (named, previous) = Self.hasRealName(program, g.address)
                if named {
                    r.globalsAlreadyNamed += 1
                    note(PDBApplyItem(address: g.address, kind: "global", name: g.name, source: g.source, previousName: previous, status: .alreadyNamed))
                    continue
                }
                if taken(g.name, by: g.address) {
                    r.globalsNameTaken += 1
                    note(PDBApplyItem(address: g.address, kind: "global", name: g.name, source: g.source, previousName: previous, status: .nameTaken))
                    continue
                }
                claimed.insert(g.name)
                if !options.dryRun { program.apply(.rename(g.address, g.name)) }
                r.globalsRenamed += 1
                note(PDBApplyItem(address: g.address, kind: "global", name: g.name, source: g.source, previousName: previous,
                                  status: options.dryRun ? .wouldRename : .renamed))
            }
        }
        r.elapsed = Date().timeIntervalSince(start)
        return r
    }
}
