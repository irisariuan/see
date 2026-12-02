public import SeeCore
public import SeeLoaders
import SeeSleigh
import Foundation

/// Assembly syntax for x86 targets (ignored for arm64).
public enum AssemblySyntax: String, Sendable, Codable, CaseIterable {
    case intel, att
}

/// One instruction decoded back from assembled (or patched) bytes by SLEIGH.
public struct AssembledInstruction: Sendable, Hashable, Codable {
    public var address: Address
    public var bytes: [UInt8]
    public var text: String
    public var target: Address?
    public init(address: Address, bytes: [UInt8], text: String, target: Address? = nil) {
        self.address = address
        self.bytes = bytes
        self.text = text
        self.target = target
    }
}

/// Result of assembling a snippet for a fixed address.
public struct AssemblyResult: Sendable {
    public var address: Address
    public var architecture: CPUArchitecture
    public var bytes: [UInt8]
    /// SLEIGH disassembly of `bytes` at `address` (the verification pass).
    public var instructions: [AssembledInstruction]
    /// Absolute targets the input referred to, rewritten relative to the patch address.
    public var absoluteTargets: [Address]
    /// The exact source handed to the system assembler (for diagnostics).
    public var assemblerSource: String
}

/// Assembler built on the system LLVM toolchain (`xcrun clang -c -x assembler`), run out of
/// process. Ghidra's SLEIGH assembler is Java and is not ported; LLVM's integrated assembler is
/// the most complete arm64/x86 assembler on macOS and ships with the Command Line Tools.
///
/// Position dependence: numbers used as branch / `adr` / literal-load targets (and, for x86-64
/// Intel syntax, `[0x…]` memory operands) are *absolute addresses*, exactly as See's listing
/// prints them. They are rewritten into assembler symbols defined relative to the patch start
/// (`Lsee_tN = Lsee_start + (target - address)`), so the assembler resolves them as same-section
/// PC-relative fixups with no relocations. `adrp` is page-relative, so its operand becomes an
/// explicit page delta computed from the instruction's real address. Every result is decoded
/// back with SLEIGH and each absolute target is checked in the decoded output.
public enum Assembler {
    /// Path of the `xcrun` driver; nil when the developer tools are missing.
    public static var toolchainAvailable: Bool { FileManager.default.isExecutableFile(atPath: "/usr/bin/xcrun") }

    static func triple(_ arch: CPUArchitecture) throws(SeeError) -> String {
        switch arch {
        case .arm64: "arm64-apple-macos11"
        case .arm64e: "arm64e-apple-macos11"
        case .x86_64: "x86_64-apple-macos10.15"
        case .x86: "i386-apple-macos10.13"
        case .arm: throw .unsupported("assembling for 32-bit ARM is not supported (arm64, arm64e, x86_64 and x86 are)")
        default: throw .unsupported("assembling for \(arch.rawValue) is not supported (arm64, arm64e, x86_64 and x86 are)")
        }
    }

    // MARK: Assemble

    /// Assemble `source` so that it runs at `address`.
    /// - Parameters:
    ///   - source: one or more statements separated by newlines or `;`. Labels and directives are allowed.
    ///   - resolve: optional symbol resolver; a branch target that is not a local label is looked up here.
    public static func assemble(_ source: String, at address: Address, architecture: CPUArchitecture,
                                syntax: AssemblySyntax = .intel,
                                resolve: ((String) -> Address?)? = nil) throws(SeeError) -> AssemblyResult {
        let triple = try triple(architecture)
        guard toolchainAvailable else {
            throw .capabilityUnavailable("the assembler needs the Xcode Command Line Tools (xcrun clang); install them with xcode-select --install")
        }
        let isARM = architecture == .arm64 || architecture == .arm64e
        let statements = splitStatements(source, arm: isARM)
        guard statements.contains(where: { $0.kind == .instruction || $0.kind == .directive }) else {
            throw .invalidArgument(field: "assembly", message: "no instructions to assemble")
        }
        let labels = Set(statements.compactMap { $0.kind == .label ? $0.label : nil })

        var symbols: [Address: String] = [:]
        var symbolOrder: [Address] = []
        func symbol(for target: Address) -> String {
            if let s = symbols[target] { return s }
            let s = "Lsee_t\(symbols.count)"
            symbols[target] = s
            symbolOrder.append(target)
            return s
        }
        func absolute(_ operand: String) -> Address? {
            let t = operand.trimmingCharacters(in: .whitespaces)
            if let n = parseNumber(t) { return n }
            if isIdentifier(t), !labels.contains(t), !isRegister(t, arm: isARM), let r = resolve?(t) { return r }
            return nil
        }

        var lines: [String] = []
        var statementForLine: [Int] = []
        var pcOffset: UInt64? = 0
        for (index, st) in statements.enumerated() {
            switch st.kind {
            case .label:
                lines.append("\(st.label!):")
            case .directive:
                lines.append(st.text)
                if isARM, let size = directiveSize(st.text), let pc = pcOffset { pcOffset = pc + size } else { pcOffset = nil }
            case .instruction:
                var ops = splitOperands(st.operands)
                let m = st.mnemonic.lowercased()
                if isARM {
                    if m == "adrp", let last = ops.indices.last, let t = absolute(ops[last]) {
                        guard let pc = pcOffset else {
                            throw .invalidArgument(field: "assembly", message: "statement \(index + 1) (`\(st.text)`): cannot place adrp after a directive of unknown size")
                        }
                        let here = address &+ pc
                        let delta = Int64(bitPattern: (t & ~0xfff) &- (here & ~0xfff))
                        ops[last] = "#\(delta)"
                        _ = symbol(for: t & ~0xfff) // verified below (adrp prints the page address)
                    } else if let idx = armLabelOperand(m, ops), let t = absolute(ops[idx]) {
                        ops[idx] = symbol(for: t)
                    }
                    pcOffset = pcOffset.map { $0 + 4 }
                } else {
                    if isX86Branch(m), ops.count == 1, let t = absolute(ops[0]) {
                        ops[0] = symbol(for: t)
                    } else if architecture == .x86_64, syntax == .intel {
                        for i in ops.indices {
                            if let r = ripRelative(ops[i], absolute: absolute) { ops[i] = r.text.replacingOccurrences(of: "@SYM@", with: symbol(for: r.target)) }
                        }
                    }
                }
                lines.append("  " + st.mnemonic + (ops.isEmpty ? "" : " " + ops.joined(separator: ", ")))
            }
            statementForLine.append(index)
        }

        var header: [String] = []
        if !isARM { header.append(syntax == .intel ? ".intel_syntax noprefix" : ".att_syntax prefix") }
        header.append(".text")
        header.append("Lsee_start:")
        for t in symbolOrder {
            let s = symbols[t]!
            header.append(t >= address ? ".set \(s), Lsee_start + \(t - address)" : ".set \(s), Lsee_start - \(address - t)")
        }
        let firstStatementLine = header.count + 1
        let text = (header + lines).joined(separator: "\n") + "\n"

        let bytes = try runAssembler(text, triple: triple) { line, message in
            let i = line - firstStatementLine
            if i >= 0, i < statementForLine.count {
                let st = statements[statementForLine[i]]
                return "statement \(statementForLine[i] + 1) (`\(st.text)`): \(message)"
            }
            return message
        }
        guard !bytes.isEmpty else { throw .invalidArgument(field: "assembly", message: "the assembler produced no bytes") }

        let insns = try disassemble(bytes, at: address, architecture: architecture)
        // Every absolute target must show up in the decoded code (flow target or operand text).
        for t in symbolOrder {
            let hex = t.hex
            let found = insns.contains { $0.target == t || $0.text.lowercased().contains(hex) }
            if !found {
                throw .engine("verification failed: no decoded instruction refers to \(hex); decoded: " + insns.map(\.text).joined(separator: "; "))
            }
        }
        return AssemblyResult(address: address, architecture: architecture, bytes: bytes, instructions: insns,
                              absoluteTargets: symbolOrder, assemblerSource: text)
    }

    // MARK: Disassemble (SLEIGH)

    private final class ByteBox {
        let buffer: UnsafeMutableRawBufferPointer
        init(_ bytes: [UInt8]) {
            buffer = .allocate(byteCount: max(1, bytes.count), alignment: 16)
            buffer.initializeMemory(as: UInt8.self, repeating: 0)
            bytes.withUnsafeBytes { buffer.copyMemory(from: $0) }
        }
        deinit { buffer.deallocate() }
    }

    /// Decode `bytes` as if they were mapped at `address`, using a private SLEIGH engine.
    /// Trailing bytes that do not form an instruction are reported as `.byte` lines.
    public static func disassemble(_ bytes: [UInt8], at address: Address, architecture: CPUArchitecture) throws(SeeError) -> [AssembledInstruction] {
        guard !bytes.isEmpty else { return [] }
        let box = ByteBox(bytes)
        let region = MemoryRegion(vmaddr: address, vmsize: UInt64(bytes.count), data: UnsafeRawPointer(box.buffer.baseAddress!),
                                  dataSize: UInt64(bytes.count), writable: false)
        let engine = try SleighEngine(languageID: architecture.languageID, regions: [region], owner: box)
        var out: [AssembledInstruction] = []
        var off = 0
        while off < bytes.count {
            let a = address + UInt64(off)
            if let insn = engine.decode(at: a, text: true, pcode: true), insn.length > 0, off + insn.length <= bytes.count {
                out.append(AssembledInstruction(address: a, bytes: Array(bytes[off..<(off + insn.length)]),
                                                text: insn.unimplemented ? insn.text + " (no p-code)" : insn.text, target: insn.target))
                off += insn.length
            } else {
                out.append(AssembledInstruction(address: a, bytes: [bytes[off]], text: ".byte 0x" + String(bytes[off], radix: 16)))
                off += 1
            }
        }
        return out
    }

    // MARK: Toolchain

    static func runAssembler(_ source: String, triple: String, describe: (Int, String) -> String) throws(SeeError) -> [UInt8] {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("see-asm-\(UUID().uuidString)", isDirectory: true)
        do { try fm.createDirectory(at: dir, withIntermediateDirectories: true) } catch { throw .io("cannot create \(dir.path)") }
        defer { try? fm.removeItem(at: dir) }
        let input = dir.appendingPathComponent("patch.s"), output = dir.appendingPathComponent("patch.o")
        do { try source.write(to: input, atomically: true, encoding: .utf8) } catch { throw .io("cannot write \(input.path)") }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        p.arguments = ["clang", "-c", "-x", "assembler", "-target", triple, "-o", output.path, input.path]
        p.currentDirectoryURL = dir
        let err = Pipe()
        p.standardError = err
        p.standardOutput = FileHandle.nullDevice
        do { try p.run() } catch { throw .capabilityUnavailable("cannot run xcrun clang: \(error.localizedDescription)") }
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let stderr = String(decoding: errData, as: UTF8.self)
        guard p.terminationStatus == 0, fm.fileExists(atPath: output.path) else {
            throw .invalidArgument(field: "assembly", message: diagnostics(stderr, file: input.lastPathComponent, describe: describe))
        }
        return try textSection(of: output)
    }

    /// Turn clang diagnostics into short messages tied to the user's statements.
    static func diagnostics(_ stderr: String, file: String, describe: (Int, String) -> String) -> String {
        var msgs: [String] = []
        for line in stderr.split(separator: "\n") {
            guard let r = line.range(of: file + ":") else { continue }
            let rest = line[r.upperBound...]
            let parts = rest.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false)
            guard parts.count == 4, let ln = Int(parts[0]) else { continue }
            let kind = parts[2].trimmingCharacters(in: .whitespaces)
            guard kind == "error" else { continue }
            msgs.append(describe(ln, parts[3].trimmingCharacters(in: .whitespaces)))
        }
        if msgs.isEmpty {
            let lines = stderr.split(separator: "\n").filter { !$0.contains("xcrun_db") && !$0.contains("cache file") }
            return lines.isEmpty ? "the assembler failed" : lines.prefix(5).joined(separator: "\n")
        }
        return msgs.joined(separator: "; ")
    }

    /// Bytes of `__text` from an object file, read with See's Mach-O loader. Fails when the
    /// section carries relocations: the code would not be self-contained at the patch address.
    static func textSection(of url: URL) throws(SeeError) -> [UInt8] {
        let image = try Loader.load(url: url)
        guard let text = image.sections.first(where: { $0.name == "__text" }) else { return [] }
        let slice = image.slice
        let off = Int(text.fileOffset), n = Int(text.size)
        guard n > 0 else { return [] }
        guard off >= 0, off + n <= slice.count else { throw .malformed("assembler output is truncated") }
        if let relocs = relocationCount(slice, section: "__text"), relocs > 0 {
            throw .invalidArgument(field: "assembly", message: "the code needs \(relocs) relocation(s): it references a symbol the assembler cannot resolve at the patch address. Use absolute addresses (0x…) or symbols known to the binary")
        }
        return Array(slice[off..<(off + n)])
    }

    /// `nreloc` of a section in a thin Mach-O object.
    static func relocationCount(_ b: UnsafeRawBufferPointer, section: String) -> Int? {
        func u32(_ o: Int) -> UInt32? { o + 4 <= b.count ? b.loadUnaligned(fromByteOffset: o, as: UInt32.self) : nil }
        guard let magic = u32(0), magic == 0xfeedfacf || magic == 0xfeedface, let ncmds = u32(16) else { return nil }
        let is64 = magic == 0xfeedfacf
        var cmd = is64 ? 32 : 28
        for _ in 0..<ncmds {
            guard let c = u32(cmd), let size = u32(cmd + 4), size > 0 else { return nil }
            if c == 0x19 || c == 0x1 {
                let nsects = u32(cmd + (is64 ? 64 : 48)) ?? 0
                var s = cmd + (is64 ? 72 : 56)
                for _ in 0..<nsects {
                    guard s + 16 <= b.count else { return nil }
                    let name = String(decoding: b[s..<(s + 16)].prefix { $0 != 0 }, as: UTF8.self)
                    if name == section { return u32(s + (is64 ? 60 : 52)).map(Int.init) }
                    s += is64 ? 80 : 68
                }
            }
            cmd += Int(size)
        }
        return nil
    }

    // MARK: Source parsing

    struct Statement {
        enum Kind { case label, directive, instruction }
        var kind: Kind
        var text: String
        var label: String?
        var mnemonic: String = ""
        var operands: String = ""
    }

    static func splitStatements(_ source: String, arm: Bool) -> [Statement] {
        var out: [Statement] = []
        for rawLine in source.split(omittingEmptySubsequences: true, whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            var line = String(rawLine)
            if let r = line.range(of: "//") { line = String(line[..<r.lowerBound]) }
            if !arm, let r = line.firstIndex(of: "#") { line = String(line[..<r]) }
            for piece in line.split(separator: ";") {
                var t = piece.trimmingCharacters(in: .whitespaces)
                // Leading labels ("loop: subs x0, x0, #1").
                while let colon = t.firstIndex(of: ":"), isIdentifier(String(t[..<colon])) {
                    out.append(Statement(kind: .label, text: String(t[...colon]), label: String(t[..<colon])))
                    t = t[t.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                }
                guard !t.isEmpty else { continue }
                if t.hasPrefix(".") {
                    out.append(Statement(kind: .directive, text: t))
                    continue
                }
                let parts = t.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                var mnemonic = String(parts[0])
                var operands = parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : ""
                // x86 prefixes stay attached to the instruction they modify.
                if !arm, ["lock", "rep", "repe", "repz", "repne", "repnz", "notrack", "bnd"].contains(mnemonic.lowercased()), !operands.isEmpty {
                    let more = operands.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                    mnemonic += " " + more[0]
                    operands = more.count > 1 ? more[1].trimmingCharacters(in: .whitespaces) : ""
                }
                out.append(Statement(kind: .instruction, text: t, mnemonic: mnemonic, operands: operands))
            }
        }
        return out
    }

    /// Split operands on top-level commas (not inside [], (), {}).
    static func splitOperands(_ s: String) -> [String] {
        guard !s.isEmpty else { return [] }
        var out: [String] = []
        var depth = 0
        var cur = ""
        for ch in s {
            switch ch {
            case "[", "(", "{": depth += 1; cur.append(ch)
            case "]", ")", "}": depth -= 1; cur.append(ch)
            case "," where depth == 0:
                out.append(cur.trimmingCharacters(in: .whitespaces)); cur = ""
            default: cur.append(ch)
            }
        }
        out.append(cur.trimmingCharacters(in: .whitespaces))
        return out
    }

    /// A plain address: "0x1f20", "#0x1f20", "8000". Decimal and hex only, no expressions.
    static func parseNumber(_ s: String) -> Address? {
        var t = Substring(s)
        if t.hasPrefix("#") { t = t.dropFirst() }
        if t.hasPrefix("0x") || t.hasPrefix("0X") { return t.count > 2 ? UInt64(t.dropFirst(2), radix: 16) : nil }
        guard !t.isEmpty, t.allSatisfy(\.isNumber) else { return nil }
        return UInt64(t)
    }

    static func isIdentifier(_ s: String) -> Bool {
        guard let f = s.first, f.isLetter || f == "_" || f == "." || f == "$" else { return false }
        return s.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "." || $0 == "$" }
    }

    static func isRegister(_ s: String, arm: Bool) -> Bool {
        let t = s.lowercased()
        if arm {
            if ["sp", "wsp", "xzr", "wzr", "lr", "fp"].contains(t) { return true }
            if let f = t.first, "xwvqdshb".contains(f), let n = Int(t.dropFirst()), n < 32 { return true }
            return false
        }
        let regs: Set<String> = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx",
                                 "esi", "edi", "ebp", "esp", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "al", "bl", "cl", "dl"]
        return regs.contains(t) || (t.hasPrefix("r") && Int(t.dropFirst().prefix { $0.isNumber }) != nil)
    }

    /// Index of the label operand of an arm64 PC-relative instruction, if any.
    static func armLabelOperand(_ m: String, _ ops: [String]) -> Int? {
        guard !ops.isEmpty else { return nil }
        if ["b", "bl", "cbz", "cbnz", "tbz", "tbnz", "adr"].contains(m) || m.hasPrefix("b.") || m.hasPrefix("bc.") {
            return ops.count - 1
        }
        if ["ldr", "ldrsw", "prfm"].contains(m), ops.count == 2, !ops[1].contains("["), !ops[1].hasPrefix("=") { return 1 }
        return nil
    }

    static func isX86Branch(_ m: String) -> Bool {
        if m == "jmp" || m == "call" || m == "callq" || m == "jmpq" || m == "xbegin" || m.hasPrefix("loop") { return true }
        return m.hasPrefix("j") && m.count <= 6
    }

    /// x86-64 Intel memory operand "[0xABS]" (as SLEIGH prints RIP-relative operands) →
    /// "[rip + SYM]" so it is encoded RIP-relative to the real address.
    static func ripRelative(_ op: String, absolute: (String) -> Address?) -> (text: String, target: Address)? {
        guard let open = op.firstIndex(of: "["), let close = op.lastIndex(of: "]"), open < close else { return nil }
        let inner = op[op.index(after: open)..<close].trimmingCharacters(in: .whitespaces)
        guard let t = parseNumber(inner) ?? (isIdentifier(inner) && !isRegister(inner, arm: false) ? absolute(inner) : nil) else { return nil }
        return (String(op[...open]) + "rip + @SYM@" + String(op[close...]), t)
    }

    /// Bytes emitted by simple data directives (arm64 adrp page math needs exact offsets).
    static func directiveSize(_ d: String) -> UInt64? {
        let parts = d.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
        let name = parts[0].lowercased()
        let items = UInt64(parts.count > 1 ? splitOperands(String(parts[1])).count : 0)
        switch name {
        case ".inst", ".word", ".long", ".int": return 4 * items
        case ".quad", ".xword", ".dword": return 8 * items
        case ".hword", ".short": return 2 * items
        case ".byte": return items
        case ".p2align", ".align", ".balign": return nil
        default: return nil
        }
    }
}
