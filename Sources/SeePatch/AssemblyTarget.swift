public import SeeCore
public import SeeLoaders
import SeeSleigh
import Foundation
import Synchronization

/// Which encoder produced (or may produce) the bytes.
public enum AssemblerBackend: String, Sendable, Codable, CaseIterable {
    /// LLVM if it supports the target, else the SLEIGH-based search.
    case auto
    /// The LLVM integrated assembler (`xcrun clang`, or an `llvm-mc` with the target).
    case llvm
    /// See's encoder search over the SLEIGH constructor tables (SleighAssembler.swift).
    case sleigh
}

/// Everything the assembler needs to know about the code at the patch address: the SLEIGH
/// language (processor, endianness, size, variant) and the decoding mode there (ARM Thumb,
/// microMIPS / MIPS16 `ISA_MODE`).
public struct AssemblyTarget: Sendable, Hashable {
    public var architecture: CPUArchitecture
    public var languageID: String
    /// SLEIGH context values that hold at the patch address (`TMode`, `ISA_MODE`, …).
    public var context: [String: UInt32]

    public init(architecture: CPUArchitecture, languageID: String? = nil, context: [String: UInt32] = [:]) {
        self.architecture = architecture
        self.languageID = languageID ?? architecture.languageID
        var ctx = context
        // Languages whose compressed ISA is the only mode (microMIPS, MIPS16, ARM `thumb`).
        for c in CPUArchitecture.defaultContext(forLanguage: self.languageID) where ctx[c.name] == nil { ctx[c.name] = c.value }
        if ctx["TMode"] == nil, self.languageID.hasPrefix("ARM:"), Self.variant(self.languageID).contains("cortex") || architecture.rawValue == "thumb" {
            ctx["TMode"] = 1
        }
        self.context = ctx
    }

    /// The target for code at `address` in a loaded image: its language and the context there.
    public init(image: LoadedImage, at address: Address) {
        var ctx: [String: UInt32] = [:]
        for r in image.processorContext.ranges where r.start <= address && address < r.end {
            ctx[r.name] = r.value
        }
        self.init(architecture: image.architecture, languageID: image.languageID, context: ctx)
    }

    var parts: [Substring] { languageID.split(separator: ":", omittingEmptySubsequences: false) }
    /// SLEIGH processor name (`ARM`, `MIPS`, `PowerPC`, …).
    public var processor: String { String(parts.first ?? "") }
    public var bigEndian: Bool { parts.count > 1 && parts[1] == "BE" }
    public var bits: Int { parts.count > 2 ? Int(parts[2]) ?? 32 : 32 }
    static func variant(_ id: String) -> String {
        let p = id.split(separator: ":", omittingEmptySubsequences: false)
        return p.count > 3 ? p[3].lowercased() : ""
    }
    public var variant: String { Self.variant(languageID) }

    /// 32-bit ARM in Thumb mode at this address.
    public var isThumb: Bool { processor == "ARM" && (context["TMode"] ?? 0) != 0 }
    /// microMIPS (or MIPS16) code at this address.
    public var isCompressedMIPS: Bool { processor == "MIPS" && (context["ISA_MODE"] ?? 0) != 0 }
    public var isARM64: Bool { processor == "AARCH64" }
    public var isX86: Bool { processor == "x86" }

    /// Context regions to install in a private engine decoding at `range`.
    func contextRegions(_ range: Range<Address>) -> [ContextRegion] {
        context.sorted { $0.key < $1.key }.map { ContextRegion(name: $0.key, start: range.lowerBound, end: max(range.upperBound, range.lowerBound + 1), value: $0.value) }
    }

    /// Alignment every instruction start needs (1 when instructions are byte-aligned).
    public var instructionAlignment: Int {
        switch processor {
        case "AARCH64", "PowerPC", "sparc": 4
        case "MIPS": isCompressedMIPS ? 2 : 4
        case "ARM": isThumb ? 2 : 4
        case "RISCV", "avr8", "TI_MSP430", "TI_MSP430X", "SuperH", "SuperH4", "68000": 2
        default: 1
        }
    }

    /// Canonical NOP encodings, largest first (so fills use as few instructions as possible).
    public var nops: [[UInt8]] {
        func word(_ w: UInt32) -> [UInt8] {
            let le = [UInt8(w & 0xff), UInt8(w >> 8 & 0xff), UInt8(w >> 16 & 0xff), UInt8(w >> 24)]
            return bigEndian ? le.reversed() : le
        }
        func half(_ h: UInt16) -> [UInt8] { bigEndian ? [UInt8(h >> 8), UInt8(h & 0xff)] : [UInt8(h & 0xff), UInt8(h >> 8)] }
        switch processor {
        case "AARCH64": return [word(0xd503_201f)]
        case "x86": return [[0x90]]
        case "ARM": return isThumb ? [half(0xbf00)] : [word(0xe320_f000)]
        case "MIPS": return isCompressedMIPS ? [half(0x0c00)] : [word(0)]
        case "PowerPC": return [word(0x6000_0000)]
        case "RISCV": return [word(0x0000_0013), half(0x0001)]
        case "sparc": return [word(0x0100_0000)]
        case "avr8": return [[0, 0]]
        case "TI_MSP430", "TI_MSP430X": return [half(0x4303)]
        case "SuperH", "SuperH4": return [half(0x0009)]
        case "68000": return [half(0x4e71)]
        default: return []
        }
    }

    // MARK: LLVM

    /// How LLVM spells this target: which tool, `-triple`/`-target`, `-mattr` and `-mcpu`.
    struct LLVMTarget: Hashable {
        enum Tool { case clang, llvmMC }
        var tool: Tool
        var triple: String
        /// llvm-mc `Registered Targets` name that must be present (e.g. `mips`, `riscv64`).
        var registeredName: String
        var mattr: [String] = []
        var mcpu: String?
        /// Lines emitted before the user's statements (syntax mode, ISA mode, no reordering).
        var prologue: [String] = []
        /// Object format the tool writes.
        var machO: Bool { triple.contains("apple") }
    }

    /// The LLVM spelling of this target, or nil when LLVM has no backend for it.
    var llvm: LLVMTarget? {
        let be = bigEndian
        switch processor {
        case "AARCH64":
            if !be { return LLVMTarget(tool: .clang, triple: architecture == .arm64e ? "arm64e-apple-macos11" : "arm64-apple-macos11", registeredName: "aarch64") }
            return LLVMTarget(tool: .clang, triple: "aarch64_be-none-elf", registeredName: "aarch64_be")
        case "x86":
            if bits == 64 { return LLVMTarget(tool: .clang, triple: "x86_64-apple-macos10.15", registeredName: "x86-64") }
            if bits == 32 { return LLVMTarget(tool: .clang, triple: "i386-apple-macos10.13", registeredName: "x86") }
            return LLVMTarget(tool: .llvmMC, triple: "i386-unknown-linux-code16", registeredName: "x86")
        case "ARM":
            let v = variant
            let arch: String
            if v.contains("cortex") { arch = "v7m" }
            else if v.hasPrefix("v8") { arch = "v8a" }
            else if v.hasPrefix("v7") { arch = "v7a" }
            else if v.hasPrefix("v6") { arch = "v6k" }
            else if v.hasPrefix("v5") { arch = "v5te" }
            else if v.hasPrefix("v4t") { arch = "v4t" }
            else if v.hasPrefix("v4") { arch = "v4" }
            else { arch = "v7a" }
            let base = isThumb ? (be ? "thumbeb" : "thumb") : (be ? "armeb" : "arm")
            return LLVMTarget(tool: .clang, triple: "\(base)\(arch)-none-eabi", registeredName: base,
                              prologue: [isThumb ? ".thumb" : ".arm", ".syntax unified"])
        case "MIPS":
            let r6 = variant.contains("r6")
            let triple = bits == 64 ? (be ? "mips64" : "mips64el") : (be ? "mips" : "mipsel")
            var attrs: [String] = []
            if isCompressedMIPS { attrs.append("+micromips") }
            let cpu = bits == 64 ? (r6 ? "mips64r6" : "mips64r2") : (r6 ? "mips32r6" : (isCompressedMIPS ? "mips32r3" : "mips32r2"))
            return LLVMTarget(tool: .llvmMC, triple: triple + "-unknown-linux-gnu", registeredName: triple, mattr: attrs, mcpu: cpu,
                              prologue: [".set noreorder", ".set nomacro"] + (isCompressedMIPS ? [".set micromips"] : []))
        case "PowerPC":
            let triple = bits == 64 ? (be ? "powerpc64" : "powerpc64le") : (be ? "powerpc" : "powerpcle")
            let reg = bits == 64 ? (be ? "ppc64" : "ppc64le") : (be ? "ppc32" : "ppc32le")
            return LLVMTarget(tool: .llvmMC, triple: triple + "-unknown-linux-gnu", registeredName: reg)
        case "RISCV":
            let triple = bits == 64 ? "riscv64" : "riscv32"
            return LLVMTarget(tool: .llvmMC, triple: triple + "-unknown-elf", registeredName: triple,
                              mattr: ["+m", "+a", "+f", "+d", "+c", "-relax"])
        case "sparc":
            return bits == 64
                ? LLVMTarget(tool: .llvmMC, triple: "sparcv9-unknown-linux-gnu", registeredName: "sparcv9")
                : LLVMTarget(tool: .llvmMC, triple: "sparc-unknown-linux-gnu", registeredName: "sparc")
        case "avr8":
            let cpu = variant.contains("xmega") ? "atxmega128a1" : (variant.contains("atmega256") || variant.contains("extended") ? "atmega2560" : "atmega328p")
            return LLVMTarget(tool: .llvmMC, triple: "avr-none-none", registeredName: "avr", mcpu: cpu)
        case "TI_MSP430":
            return LLVMTarget(tool: .llvmMC, triple: "msp430-none-elf", registeredName: "msp430")
        default:
            return nil
        }
    }
}

/// Discovers the LLVM assemblers on this machine and the targets each supports.
enum LLVMToolchain {
    struct Tool: Sendable { var path: String; var arguments: [String]; var targets: Set<String> }

    private static let cache = Mutex<[String: Tool?]>([:])

    /// `xcrun clang` (Apple: AArch64, ARM/Thumb, x86).
    static var clang: Tool? { lookup("clang") { FileManager.default.isExecutableFile(atPath: "/usr/bin/xcrun") ? Tool(path: "/usr/bin/xcrun", arguments: ["clang"], targets: ["aarch64", "aarch64_be", "arm", "armeb", "thumb", "thumbeb", "x86", "x86-64"]) : nil } }

    /// An `llvm-mc`: `$SEE_LLVM_MC`, `xcrun -f llvm-mc`, Homebrew's LLVM, or one on `PATH`.
    static var llvmMC: Tool? {
        lookup("llvm-mc") {
            var candidates: [String] = []
            let env = ProcessInfo.processInfo.environment
            if let p = env["SEE_LLVM_MC"], !p.isEmpty { candidates.append(p) }
            candidates += ["/opt/homebrew/opt/llvm/bin/llvm-mc", "/usr/local/opt/llvm/bin/llvm-mc", "/opt/homebrew/bin/llvm-mc", "/usr/local/bin/llvm-mc"]
            for dir in (env["PATH"] ?? "").split(separator: ":") { candidates.append("\(dir)/llvm-mc") }
            for dir in ["/opt/homebrew/opt", "/usr/local/opt"] {
                if let items = try? FileManager.default.contentsOfDirectory(atPath: dir) {
                    for i in items.sorted().reversed() where i.hasPrefix("llvm@") { candidates.append("\(dir)/\(i)/bin/llvm-mc") }
                }
            }
            for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
                let targets = registeredTargets(c)
                if !targets.isEmpty { return Tool(path: c, arguments: [], targets: targets) }
            }
            return nil
        }
    }

    private static func lookup(_ key: String, _ make: () -> Tool?) -> Tool? {
        if let hit = cache.withLock({ $0[key] }) { return hit }
        let t = make()
        cache.withLock { $0[key] = .some(t) }
        return t
    }

    /// Names under "Registered Targets:" in `llvm-mc --version`.
    static func registeredTargets(_ path: String) -> Set<String> {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = ["--version"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return [] }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        var names: Set<String> = []
        var inList = false
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            if line.contains("Registered Targets") { inList = true; continue }
            guard inList else { continue }
            let t = line.trimmingCharacters(in: .whitespaces)
            if let name = t.split(separator: " ").first, t.contains("-") { names.insert(String(name)) }
        }
        return names
    }

    /// The tool that can assemble `target`, if any.
    static func tool(for target: AssemblyTarget.LLVMTarget) -> Tool? {
        switch target.tool {
        case .clang: clang
        case .llvmMC: llvmMC.flatMap { $0.targets.contains(target.registeredName) ? $0 : nil }
        }
    }
}
