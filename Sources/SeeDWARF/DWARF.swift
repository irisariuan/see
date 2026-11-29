import SeeCore
public import SeeAnalysis
import Foundation

/// Options for `DWARFImporter.apply(to:options:)`.
public struct DWARFApplyOptions: Sendable {
    /// Report what would change without editing the program.
    public var dryRun = false
    public var renameFunctions = true
    public var renameGlobals = true
    /// Add a "file.c:42" comment at function entries that have no comment yet.
    public var lineComments = false
    /// Define functions at DWARF entry points the analysis did not find.
    public var defineFunctions = false
    /// Maximum per-address items kept in the report (counts are always complete).
    public var maxItems = 500
    public init(dryRun: Bool = false, renameFunctions: Bool = true, renameGlobals: Bool = true, lineComments: Bool = false,
                defineFunctions: Bool = false, maxItems: Int = 500) {
        self.dryRun = dryRun
        self.renameFunctions = renameFunctions
        self.renameGlobals = renameGlobals
        self.lineComments = lineComments
        self.defineFunctions = defineFunctions
        self.maxItems = maxItems
    }
}

public struct DWARFApplyItem: Sendable, Codable, Hashable {
    public enum Status: String, Sendable, Codable {
        case renamed, wouldRename = "would_rename", alreadyNamed = "already_named", nameTaken = "name_taken"
    }
    public var address: UInt64
    /// "function" or "global".
    public var kind: String
    public var name: String
    public var previousName: String?
    public var status: Status
}

public struct DWARFApplyReport: Sendable, Codable, Hashable {
    public var dryRun: Bool
    public var functionsInDWARF = 0
    public var functionsRenamed = 0
    public var functionsAlreadyNamed = 0
    public var functionsNameTaken = 0
    /// DWARF functions whose entry is not executable memory of the program (dead-stripped, other image).
    public var functionsNotInImage = 0
    /// DWARF functions at addresses the analysis had no function for.
    public var functionsUnknownToAnalysis = 0
    public var functionsDefined = 0
    public var globalsInDWARF = 0
    public var globalsRenamed = 0
    public var globalsAlreadyNamed = 0
    public var globalsNameTaken = 0
    public var globalsNotInImage = 0
    public var commentsAdded = 0
    public var items: [DWARFApplyItem] = []
    public var itemsTruncated = false
    public var elapsed: Double = 0
}

/// Applies DWARF names (and optionally line comments) to an analysed `Program` through
/// ordinary undoable edits (`Program.apply(.rename(...))`).
///
/// Only addresses without a real name are renamed: an address keeps its symbol-table, ObjC,
/// entry-point or user name. A DWARF name that already names a different address is skipped
/// (static functions with the same name in two files: the first one wins).
public struct DWARFImporter: Sendable {
    public let info: DWARFDebugInfo
    public init(info: DWARFDebugInfo) { self.info = info }

    /// Name used for a function: demangled linkage name when short enough (keeps C++ overloads
    /// apart), else the qualified name, the plain name, or the raw linkage name.
    public static func importName(_ f: DWARFFunction) -> String? {
        if let l = f.linkageName, let d = Demangler.demangle(l), d.count <= 200, !d.contains("\n") { return d }
        return f.qualifiedName ?? f.name ?? f.linkageName
    }

    public static func importName(_ g: DWARFGlobal) -> String? {
        if let l = g.linkageName, let d = Demangler.demangle(l), d.count <= 200, !d.contains("\n") { return d }
        let base = g.qualifiedName ?? g.name ?? g.linkageName
        if let base, let fn = g.enclosingFunction, g.qualifiedName == nil { return "\(fn)::\(base)" }
        return base
    }

    static func isAutomatic(_ name: String) -> Bool {
        let n = name.hasPrefix("_") ? String(name.dropFirst()) : name
        for p in ["sub_", "FUN_", "func_", "loc_", "j_sub_", "thunk_FUN_", "LAB_", "DAT_", "data_", "off_", "str_", "unk_"] where n.hasPrefix(p) {
            return true
        }
        return false
    }

    /// Whether the program already has a meaningful name at `addr`.
    static func hasRealName(_ program: Program, _ addr: Address) -> (Bool, String?) {
        guard let s = program.symbol(at: addr) else { return (false, nil) }
        switch s.source {
        case .auto: return (false, s.displayName)
        default: return (!isAutomatic(s.name), s.displayName)
        }
    }

    public func apply(to program: Program, options: DWARFApplyOptions = .init()) -> DWARFApplyReport {
        let start = Date()
        var r = DWARFApplyReport(dryRun: options.dryRun)
        let image = program.image
        var claimed = Set<String>()
        let thumbMask: UInt64 = image.architecture == .arm ? ~1 : ~0

        func taken(_ name: String, by addr: Address) -> Bool {
            if claimed.contains(name) { return true }
            if let a = program.resolve(name), a != addr { return true }
            return false
        }
        func note(_ item: DWARFApplyItem) {
            if r.items.count < options.maxItems { r.items.append(item) } else { r.itemsTruncated = true }
        }

        if options.renameFunctions || options.lineComments || options.defineFunctions {
            var seen = Set<Address>()
            for f in info.functions {
                guard let e = f.entry.map({ $0 & thumbMask }), let name = Self.importName(f), !name.isEmpty, name.count <= 256 else { continue }
                guard seen.insert(e).inserted else { continue }
                r.functionsInDWARF += 1
                guard image.isExecutable(e) else { r.functionsNotInImage += 1; continue }
                if program.function(at: e) == nil {
                    r.functionsUnknownToAnalysis += 1
                    if options.defineFunctions && !options.dryRun {
                        program.apply(.defineFunction(e))
                        if program.function(at: e) != nil { r.functionsDefined += 1 }
                    }
                }
                if options.lineComments, let file = f.declFile, let line = f.declLine, program.comment(at: e) == nil {
                    if !options.dryRun { program.apply(.comment(e, "\((file as NSString).lastPathComponent):\(line)")) }
                    r.commentsAdded += 1
                }
                guard options.renameFunctions else { continue }
                let (named, previous) = Self.hasRealName(program, e)
                if named {
                    r.functionsAlreadyNamed += 1
                    note(DWARFApplyItem(address: e, kind: "function", name: name, previousName: previous, status: .alreadyNamed))
                    continue
                }
                if taken(name, by: e) {
                    r.functionsNameTaken += 1
                    note(DWARFApplyItem(address: e, kind: "function", name: name, previousName: previous, status: .nameTaken))
                    continue
                }
                claimed.insert(name)
                if !options.dryRun { program.apply(.rename(e, name)) }
                r.functionsRenamed += 1
                note(DWARFApplyItem(address: e, kind: "function", name: name, previousName: previous, status: options.dryRun ? .wouldRename : .renamed))
            }
        }

        if options.renameGlobals {
            var seen = Set<Address>()
            for g in info.globals {
                guard let name = Self.importName(g), !name.isEmpty, name.count <= 256, seen.insert(g.address).inserted else { continue }
                r.globalsInDWARF += 1
                guard image.isMapped(g.address) else { r.globalsNotInImage += 1; continue }
                let (named, previous) = Self.hasRealName(program, g.address)
                if named {
                    r.globalsAlreadyNamed += 1
                    note(DWARFApplyItem(address: g.address, kind: "global", name: name, previousName: previous, status: .alreadyNamed))
                    continue
                }
                if taken(name, by: g.address) {
                    r.globalsNameTaken += 1
                    note(DWARFApplyItem(address: g.address, kind: "global", name: name, previousName: previous, status: .nameTaken))
                    continue
                }
                claimed.insert(name)
                if !options.dryRun { program.apply(.rename(g.address, name)) }
                r.globalsRenamed += 1
                note(DWARFApplyItem(address: g.address, kind: "global", name: name, previousName: previous, status: options.dryRun ? .wouldRename : .renamed))
            }
        }
        r.elapsed = Date().timeIntervalSince(start)
        return r
    }
}
