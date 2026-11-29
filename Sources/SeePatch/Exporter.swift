public import SeeCore
public import SeeLoaders
public import Foundation

/// Result of writing a patched copy of a binary.
public struct ExportResult: Sendable, Codable {
    public var path: String
    public var patchCount: Int
    public var bytesChanged: Int
    public var universal: Bool
    public var sliceOffset: Int
    /// The original carried an LC_CODE_SIGNATURE (in any slice).
    public var wasSigned: Bool
    public var resigned: Bool
    /// "valid", "unsigned" or "invalid: <codesign message>".
    public var signature: String
    public var codesignOutput: String?
}

/// Writes a patched copy of the loaded binary. Patches are applied at absolute file offsets
/// (slice offset + segment file offset), so universal binaries keep their other slices intact.
/// The original file is never modified.
public enum PatchExporter {
    public static func export(image: LoadedImage, to dest: URL, overwrite: Bool = false, resign: Bool? = nil) throws(SeeError) -> ExportResult {
        let fm = FileManager.default
        let source = image.file.url.standardizedFileURL.resolvingSymlinksInPath()
        let target = dest.standardizedFileURL
        guard target.resolvingSymlinksInPath().path != source.path else {
            throw .invalidArgument(field: "output", message: "refusing to overwrite the original binary; choose another path")
        }
        if fm.fileExists(atPath: target.path), !overwrite {
            throw .invalidArgument(field: "output", message: "\(target.path) exists; pass overwrite to replace it")
        }
        var data: Data
        do { data = try Data(contentsOf: source) } catch { throw .io("cannot read \(source.path): \(error.localizedDescription)") }
        guard data.count == image.file.size else { throw .io("\(source.path) changed on disk since it was opened") }

        let patches = image.patches
        var changed = 0
        for p in patches {
            guard let off = image.absoluteFileOffset(of: p.address), off + p.count <= data.count else {
                throw .malformed("patch at \(p.address.hex) has no file offset")
            }
            data.replaceSubrange(off..<(off + p.count), with: p.patched)
            changed += p.count
        }

        let wasSigned = hasCodeSignature(data)
        do {
            try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
            if fm.fileExists(atPath: target.path) { try fm.removeItem(at: target) }
            try data.write(to: target, options: .atomic)
            let perms = (try? fm.attributesOfItem(atPath: source.path)[.posixPermissions] as? NSNumber)?.intValue ?? 0o755
            try fm.setAttributes([.posixPermissions: NSNumber(value: perms | 0o200)], ofItemAtPath: target.path)
        } catch { throw .io("cannot write \(target.path): \(error.localizedDescription)") }

        var resigned = false
        var output: String?
        let shouldSign = resign ?? wasSigned
        if shouldSign, image.format == .machO {
            let r = run("/usr/bin/codesign", ["-f", "-s", "-", "--preserve-metadata=entitlements,flags,runtime", target.path])
            output = r.output
            guard r.status == 0 else { throw .engine("codesign failed: \(r.output)") }
            resigned = true
        }
        let signature: String
        if image.format != .machO || !hasCodeSignature((try? Data(contentsOf: target)) ?? Data()) {
            signature = "unsigned"
        } else {
            let v = run("/usr/bin/codesign", ["-v", "--strict", target.path])
            signature = v.status == 0 ? "valid" : "invalid: " + v.output.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ExportResult(path: target.path, patchCount: patches.count, bytesChanged: changed,
                            universal: isUniversal(data), sliceOffset: image.sliceOffset,
                            wasSigned: wasSigned, resigned: resigned, signature: signature, codesignOutput: output)
    }

    static func run(_ tool: String, _ args: [String]) -> (status: Int32, output: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return (-1, "\(error)") }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: d, as: UTF8.self))
    }

    static func isUniversal(_ d: Data) -> Bool {
        guard d.count >= 4 else { return false }
        let m = d.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        return [0xbebafeca, 0xbfbafeca].contains(m)
    }

    /// Whether any Mach-O slice carries LC_CODE_SIGNATURE.
    public static func hasCodeSignature(_ d: Data) -> Bool {
        d.withUnsafeBytes { b -> Bool in
            func u32(_ o: Int) -> UInt32? { o >= 0 && o + 4 <= b.count ? b.loadUnaligned(fromByteOffset: o, as: UInt32.self) : nil }
            func u64(_ o: Int) -> UInt64? { o >= 0 && o + 8 <= b.count ? b.loadUnaligned(fromByteOffset: o, as: UInt64.self) : nil }
            func thin(_ base: Int) -> Bool {
                guard let magic = u32(base), magic == 0xfeedfacf || magic == 0xfeedface, let ncmds = u32(base + 16) else { return false }
                var cmd = base + (magic == 0xfeedfacf ? 32 : 28)
                for _ in 0..<min(ncmds, 4096) {
                    guard let c = u32(cmd), let size = u32(cmd + 4), size >= 8 else { return false }
                    if c == 0x1d { return true }
                    cmd += Int(size)
                }
                return false
            }
            guard let magic = u32(0) else { return false }
            if magic == 0xbebafeca || magic == 0xbfbafeca {
                let n = Int(UInt32(bigEndian: u32(4) ?? 0))
                let is64 = magic == 0xbfbafeca
                for i in 0..<min(n, 64) {
                    let e = 8 + i * (is64 ? 32 : 20)
                    let off = is64 ? Int(UInt64(bigEndian: u64(e + 8) ?? 0)) : Int(UInt32(bigEndian: u32(e + 8) ?? 0))
                    if thin(off) { return true }
                }
                return false
            }
            return thin(0)
        }
    }
}
