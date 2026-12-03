public import SeeCore
public import SeeAnalysis
import SeeSleigh
import Foundation

/// Matches decompiler local variables across two builds by storage instead of by name.
/// Ghidra's names (`uVar3`, `local_28`, `param_2`) shift when code or the frame layout changes.
/// A variable is anchored by its parameter index or by the instructions that define it; the
/// destination variable with the same parameter index, or defined at a mapped instruction, is
/// the same variable.
enum LocalStorage {
    struct Anchors: Sendable {
        /// Decompiler name → parameter index.
        var param: [String: Int] = [:]
        /// Decompiler name → defining instruction addresses (ascending).
        var defs: [String: [Address]] = [:]
        /// Defining instruction → decompiler names defined there.
        var byDef: [Address: [String]] = [:]
        var byParam: [Int: String] = [:]
    }

    /// Anchors of every named variable in the raw decompilation of `function`.
    static func anchors(_ p: Program, _ function: Address) -> Anchors? {
        guard let raw = try? p.engines.withEngine({ e in try e.decompile(function, includeHighPcode: false, includeDataFlow: true) }),
              let df = raw.dataFlow else { return nil }
        // High variable → names shown for it.
        var names: [Int32: String] = [:]
        for t in raw.tokens where t.varnode >= 0 && Int(t.varnode) < df.varnodes.count {
            let v = df.varnodes[Int(t.varnode)]
            guard v.flags & 1 == 0, v.high >= 0, let c = t.text.unicodeScalars.first,
                  CharacterSet.letters.contains(c) || c == "_" else { continue }
            if names[v.high] == nil { names[v.high] = t.text }
        }
        var out = Anchors()
        for v in df.varnodes where v.high >= 0 {
            guard let n = names[v.high] else { continue }
            if v.param >= 0, out.param[n] == nil { out.param[n] = Int(v.param); out.byParam[Int(v.param)] = n }
            guard v.defOp >= 0, Int(v.defOp) < df.ops.count else { continue }
            let op = df.ops[Int(v.defOp)]
            guard op.opcode != 60, op.opcode != 61 else { continue } // MULTIEQUAL, INDIRECT
            out.defs[n, default: []].append(op.address)
        }
        for (n, list) in out.defs {
            let sorted = Array(Set(list)).sorted()
            out.defs[n] = sorted
            for a in sorted { out.byDef[a, default: []].append(n) }
        }
        return out
    }

    /// Source decompiler name → destination decompiler name, for the source names in `names`.
    /// Names that cannot be anchored, or whose anchor is ambiguous, are left out.
    static func resolve(_ names: Set<String>, source s: Program, _ fa: FunctionInfo, destination d: Program, _ fb: FunctionInfo,
                        map: (Address) -> Address?) -> [String: String] {
        guard !names.isEmpty, let sa = anchors(s, fa.address), let da = anchors(d, fb.address) else { return [:] }
        var out: [String: String] = [:]
        for n in names {
            if let i = sa.param[n], let m = da.byParam[i] { out[n] = m; continue }
            for a in sa.defs[n] ?? [] {
                guard let b = map(a), let hits = da.byDef[b] else { continue }
                if hits.count == 1 { out[n] = hits[0] }
                break
            }
        }
        return out
    }
}
