public import Foundation
import Synchronization

/// Finds enum types of other assemblies so custom attribute values typed by them decode with the
/// right width (an enum backed by `short` or `long` would otherwise misread the blob). Looks for
/// `<name>.dll` / `<name>.exe` next to the assembly, then in the newest installed .NET shared
/// framework, following type forwarders (ExportedType rows of facades such as System.Runtime).
final class CLIAssemblyResolver: Sendable {
    let directories: [URL]
    private let cache = Mutex<[String: CLIMetadata?]>([:])
    private let answers = Mutex<[String: String?]>([:])

    init(nextTo url: URL?, extraDirectories: [URL] = CLIAssemblyResolver.sharedFrameworkDirectories()) {
        directories = (url.map { [$0.deletingLastPathComponent()] } ?? []) + extraDirectories
    }

    /// The newest `Microsoft.NETCore.App` of each standard macOS .NET install location.
    static func sharedFrameworkDirectories() -> [URL] {
        let fm = FileManager.default
        let roots = ["/usr/local/share/dotnet", "/opt/homebrew/share/dotnet", NSHomeDirectory() + "/.dotnet"]
        return roots.compactMap { root in
            let base = URL(fileURLWithPath: root).appendingPathComponent("shared/Microsoft.NETCore.App")
            guard let versions = try? fm.contentsOfDirectory(atPath: base.path), !versions.isEmpty else { return nil }
            let newest = versions.max { a, b in
                a.split(separator: ".").compactMap { Int($0) }.lexicographicallyPrecedes(b.split(separator: ".").compactMap { Int($0) })
            }
            return newest.map { base.appendingPathComponent($0) }
        }
    }

    func metadata(_ assembly: String) -> CLIMetadata? {
        let key = assembly.lowercased()
        if let hit = cache.withLock({ $0[key] }) { return hit }
        var found: CLIMetadata?
        search: for dir in directories {
            for ext in ["dll", "exe", "winmd"] {
                let url = dir.appendingPathComponent("\(assembly).\(ext)")
                if FileManager.default.fileExists(atPath: url.path), let md = CLIMetadata.load(assemblyAt: url) { found = md; break search }
            }
        }
        cache.withLock { $0[key] = found }
        return found
    }

    /// Underlying type (`short`, `long`, …) of enum `type` (`Ns.Outer/Inner` or `Ns.Outer+Inner`),
    /// searching `candidates` (assembly names, most likely first); nil when it is not found.
    func underlyingType(_ type: String, candidates: [String]) -> String? {
        let name = type.replacingOccurrences(of: "+", with: "/")
        if let hit = answers.withLock({ $0[name] }) { return hit }
        var queue = candidates, visited = Set<String>(), result: String?
        search: while !queue.isEmpty, visited.count < 32 {
            let a = queue.removeFirst()
            guard visited.insert(a.lowercased()).inserted, let md = metadata(a) else { continue }
            if let t = md.typeDefs.first(where: { $0.fullName == name }) {
                if t.kind == "enum" { result = t.fields.compactMap { md.field($0) }.first { !$0.isStatic }?.type }
                break search
            }
            if let to = md.exportedTypes.first(where: { $0.fullName == name })?.forwardedTo { queue.insert(to, at: 0) }
        }
        answers.withLock { $0[name] = result }
        return result
    }
}

extension CLIMetadata {
    /// Metadata of the .NET assembly in a PE file (no image is loaded; enum references in its
    /// own attributes are not resolved further).
    static func load(assemblyAt url: URL) -> CLIMetadata? {
        guard let data = try? Data(contentsOf: url, options: .alwaysMapped) else { return nil }
        let b = [UInt8](data)
        func u16(_ o: Int) -> Int? { o >= 0 && o + 2 <= b.count ? Int(b[o]) | Int(b[o + 1]) << 8 : nil }
        func u32(_ o: Int) -> Int? { guard let lo = u16(o), let hi = u16(o + 2) else { return nil }; return lo | hi << 16 }
        guard u16(0) == 0x5a4d, let pe = u32(0x3c), u32(pe) == 0x4550, let nsect = u16(pe + 6), let optSize = u16(pe + 20) else { return nil }
        let opt = pe + 24
        guard let magic = u16(opt) else { return nil }
        let dirs = opt + (magic == 0x20b ? 112 : 96)
        guard let cliRVA = u32(dirs + 14 * 8), cliRVA != 0 else { return nil }
        let sects = opt + optSize
        func offset(_ rva: Int) -> Int? {
            for i in 0..<min(nsect, 96) {
                let s = sects + i * 40
                guard let vsize = u32(s + 8), let va = u32(s + 12), let rawSize = u32(s + 16), let raw = u32(s + 20) else { return nil }
                if rva >= va, rva < va + max(vsize, rawSize) { return raw + (rva - va) }
            }
            return nil
        }
        guard let h = offset(cliRVA), let mdRVA = u32(h + 8), let mdSize = u32(h + 12), let mo = offset(mdRVA),
              mdSize > 0, mo + mdSize <= b.count else { return nil }
        let header = Header(runtimeVersion: "", flags: UInt32(u32(h + 16) ?? 0), entryPointToken: 0, metadataRVA: UInt32(mdRVA),
                            metadataSize: UInt32(mdSize), resourcesRVA: 0, resourcesSize: 0, strongNameRVA: 0, strongNameSize: 0,
                            vtableFixupsRVA: 0, vtableFixupsSize: 0)
        return try? CLIMetadata(header: header, metadata: Array(b[mo..<(mo + mdSize)]))
    }
}
