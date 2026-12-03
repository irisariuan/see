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
    /// SLEIGH language the bytes were encoded for (and decoded back with).
    public var languageID: String
    /// Encoder that produced the bytes.
    public var backend: AssemblerBackend
    public var bytes: [UInt8]
    /// SLEIGH disassembly of `bytes` at `address` (the verification pass).
    public var instructions: [AssembledInstruction]
    /// Absolute targets the input referred to, rewritten relative to the patch address.
    public var absoluteTargets: [Address]
    /// The exact source handed to the LLVM assembler (the input as given for SLEIGH).
    public var assemblerSource: String
}

/// Assembler for every architecture See decodes. Two encoders:
///
/// - **LLVM** (`xcrun clang -c -x assembler` for AArch64, ARM/Thumb and x86, which ships with
///   the Command Line Tools; an `llvm-mc` with the target for MIPS, PowerPC, RISC-V, SPARC,
///   AVR and MSP430), run out of process. The `-triple`/`-mattr`/`-mcpu` come from the SLEIGH
///   language and the mode at the address (Thumb, microMIPS).
/// - **SLEIGH** (`SleighAssembler`): an encoder search over SLEIGH's constructor tables, used
///   when no LLVM tool supports the target (or LLVM rejects the statement).
///
/// Position dependence (LLVM): constant expressions used as branch / `adr` / literal-load
/// targets (and x86-64 absolute memory operands: Intel `[0x…]`, AT&T `0x…` / `*0x…`) are
/// *absolute addresses*, exactly as See's listing prints them. They are rewritten into
/// assembler symbols defined relative to the patch start (`Lsee_tN = Lsee_start + (target -
/// address)`), so the assembler resolves them as same-section PC-relative fixups. `adrp` is
/// page-relative, so its operand becomes an explicit page delta computed from the
/// instruction's real address. ARM `bl`/`blx` relocations (kept for interworking) are applied
/// here. Every result is decoded back with SLEIGH and each absolute target is checked.
public enum Assembler {
    /// The Xcode Command Line Tools (`xcrun clang`) are installed.
    public static var toolchainAvailable: Bool { FileManager.default.isExecutableFile(atPath: "/usr/bin/xcrun") }

    /// Path of the `llvm-mc` See found (MIPS, PowerPC, RISC-V, SPARC, AVR, MSP430), if any.
    public static var llvmMCPath: String? { LLVMToolchain.llvmMC?.path }

    /// Which backend `assemble` would use for `target` with `.auto`.
    public static func preferredBackend(for target: AssemblyTarget) -> AssemblerBackend {
        if let l = target.llvm, LLVMToolchain.tool(for: l) != nil { return .llvm }
        return .sleigh
    }

    // MARK: Assemble

    /// Assemble `source` so that it runs at `address` on `architecture` (its default language
    /// and mode; use `assemble(_:at:target:)` for Thumb or another language variant).
    public static func assemble(_ source: String, at address: Address, architecture: CPUArchitecture,
                                syntax: AssemblySyntax = .intel, backend: AssemblerBackend = .auto,
                                resolve: ((String) -> Address?)? = nil) throws(SeeError) -> AssemblyResult {
        try assemble(source, at: address, target: AssemblyTarget(architecture: architecture), syntax: syntax, backend: backend, resolve: resolve)
    }

    /// Assemble `source` so that it runs at `address`.
    /// - Parameters:
    ///   - source: one or more statements separated by newlines or `;`. Labels are allowed;
    ///     directives only with the LLVM backend (and `.byte/.short/.word/.long/.inst` with SLEIGH).
    ///   - target: language and mode (Thumb, microMIPS) at `address`.
    ///   - backend: `.auto` uses LLVM when a tool supports the target, else SLEIGH, and falls
    ///     back to SLEIGH when LLVM rejects the code (not for x86/AArch64).
    ///   - resolve: optional symbol resolver; identifiers that are not local labels or registers resolve here.
    public static func assemble(_ source: String, at address: Address, target: AssemblyTarget,
                                syntax: AssemblySyntax = .intel, backend: AssemblerBackend = .auto,
                                resolve: ((String) -> Address?)? = nil) throws(SeeError) -> AssemblyResult {
        let align = UInt64(target.instructionAlignment)
        if align > 1, address % align != 0 {
            throw .invalidArgument(field: "address", message: "\(address.hex) is not \(align)-byte aligned (\(target.processor)\(target.isThumb ? " Thumb" : "") instructions are)")
        }
        let llvmTarget = target.llvm
        let tool = llvmTarget.flatMap { LLVMToolchain.tool(for: $0) }
        let sleighFallback = !target.isX86 && !target.isARM64
        switch backend {
        case .sleigh:
            return try assembleSLEIGH(source, at: address, target: target, resolve: resolve)
        case .llvm:
            guard let llvmTarget, let tool else { throw missingLLVM(target, llvmTarget) }
            return try assembleLLVM(source, at: address, target: target, llvm: llvmTarget, tool: tool, syntax: syntax, resolve: resolve)
        case .auto:
            guard let llvmTarget, let tool else {
                if sleighFallback { return try assembleSLEIGH(source, at: address, target: target, resolve: resolve) }
                throw missingLLVM(target, llvmTarget)
            }
            do {
                return try assembleLLVM(source, at: address, target: target, llvm: llvmTarget, tool: tool, syntax: syntax, resolve: resolve)
            } catch {
                guard sleighFallback, case .invalidArgument(_, let llvmMessage) = error else { throw error }
                do {
                    return try assembleSLEIGH(source, at: address, target: target, resolve: resolve)
                } catch {
                    let detail: String = { if case .invalidArgument(_, let m) = error { return m } else { return error.description } }()
                    throw .invalidArgument(field: "assembly", message: "\(llvmMessage) (SLEIGH assembler: \(detail))")
                }
            }
        }
    }

    static func missingLLVM(_ target: AssemblyTarget, _ l: AssemblyTarget.LLVMTarget?) -> SeeError {
        guard let l else { return .unsupported("LLVM has no assembler for \(target.languageID); use backend sleigh") }
        switch l.tool {
        case .clang:
            return .capabilityUnavailable("the assembler needs the Xcode Command Line Tools (xcrun clang); install them with xcode-select --install")
        case .llvmMC:
            return .capabilityUnavailable("no llvm-mc with the \(l.registeredName) target was found (install LLVM with `brew install llvm`, or set SEE_LLVM_MC); backend sleigh needs no toolchain")
        }
    }

    // MARK: LLVM backend

    static func assembleLLVM(_ source: String, at address: Address, target: AssemblyTarget, llvm: AssemblyTarget.LLVMTarget,
                             tool: LLVMToolchain.Tool, syntax: AssemblySyntax,
                             resolve: ((String) -> Address?)?) throws(SeeError) -> AssemblyResult {
        let flavor = Flavor(target)
        let statements = splitStatements(source, flavor: flavor)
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
        /// Value of an operand that is a constant expression of numbers and binary symbols
        /// (local labels and registers excluded: the assembler handles those itself).
        func absolute(_ operand: String) -> Address? {
            var t = operand.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("#") { t.removeFirst() }
            if t.contains(".") && AsmExpr.tokens(t).contains(.ident(".")) { return nil }
            var sawLocal = false
            let v = AsmExpr.evaluate(t) { name in
                if labels.contains(name) { sawLocal = true; return nil }
                if isRegister(name, flavor: flavor) { return nil }
                return resolve?(name)
            }
            return sawLocal ? nil : v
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
                if let size = directiveSize(st.text), let pc = pcOffset { pcOffset = pc + size } else { pcOffset = nil }
            case .instruction:
                var ops = splitOperands(st.operands)
                let m = st.mnemonic.lowercased()
                switch flavor {
                case .arm64:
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
                case .x86:
                    if isX86Branch(m), ops.count == 1, let t = absolute(ops[0]) {
                        ops[0] = symbol(for: t)
                    } else if target.bits == 64 {
                        for i in ops.indices {
                            if syntax == .intel {
                                if let r = ripRelative(ops[i], absolute: absolute) { ops[i] = r.text.replacingOccurrences(of: "@SYM@", with: symbol(for: r.target)) }
                            } else if let r = attRipRelative(ops[i], absolute: absolute) {
                                ops[i] = r.text.replacingOccurrences(of: "@SYM@", with: symbol(for: r.target))
                            }
                        }
                    }
                    pcOffset = nil
                default:
                    if let idx = pcRelativeOperand(m, ops, flavor: flavor), let t = absolute(ops[idx]) {
                        ops[idx] = symbol(for: t)
                    } else if let idx = absoluteOperand(m, ops, flavor: flavor), let t = absolute(ops[idx]) {
                        ops[idx] = flavor == .msp430 ? "#0x" + String(t, radix: 16) : "0x" + String(t, radix: 16)
                    }
                    pcOffset = nil
                }
                lines.append("  " + st.mnemonic + (ops.isEmpty ? "" : " " + ops.joined(separator: ", ")))
            }
            statementForLine.append(index)
        }

        var header: [String] = []
        if flavor == .x86 { header.append(syntax == .intel ? ".intel_syntax noprefix" : ".att_syntax prefix") }
        header.append(".text")
        header += llvm.prologue
        header.append("Lsee_start:")
        for t in symbolOrder {
            let s = symbols[t]!
            header.append(t >= address ? ".set \(s), Lsee_start + \(t - address)" : ".set \(s), Lsee_start - \(address - t)")
        }
        let firstStatementLine = header.count + 1
        let text = (header + lines).joined(separator: "\n") + "\n"

        let bytes = try runAssembler(text, llvm: llvm, tool: tool, target: target) { line, message in
            let i = line - firstStatementLine
            if i >= 0, i < statementForLine.count {
                let st = statements[statementForLine[i]]
                return "statement \(statementForLine[i] + 1) (`\(st.text)`): \(message)"
            }
            return message
        }
        guard !bytes.isEmpty else { throw .invalidArgument(field: "assembly", message: "the assembler produced no bytes") }

        let insns = try disassemble(bytes, at: address, target: target)
        try verify(insns, targets: symbolOrder)
        return AssemblyResult(address: address, architecture: target.architecture, languageID: target.languageID, backend: .llvm,
                              bytes: bytes, instructions: insns, absoluteTargets: symbolOrder, assemblerSource: text)
    }

    /// Every absolute target must show up in the decoded code (flow target or operand text).
    static func verify(_ insns: [AssembledInstruction], targets: [Address]) throws(SeeError) {
        for t in targets {
            let hex = t.hex
            let short = "0x" + String(t, radix: 16)
            let found = insns.contains { $0.target == t || $0.text.lowercased().contains(hex) || $0.text.lowercased().contains(short) }
            if !found {
                throw .engine("verification failed: no decoded instruction refers to \(hex); decoded: " + insns.map(\.text).joined(separator: "; "))
            }
        }
    }

    // MARK: SLEIGH backend

    static func assembleSLEIGH(_ source: String, at address: Address, target: AssemblyTarget,
                               resolve: ((String) -> Address?)?) throws(SeeError) -> AssemblyResult {
        let flavor = Flavor(target)
        let statements = splitStatements(source, flavor: flavor)
        guard statements.contains(where: { $0.kind == .instruction || $0.kind == .directive }) else {
            throw .invalidArgument(field: "assembly", message: "no instructions to assemble")
        }
        let maxInsn = 16
        let capacity = statements.reduce(0) { n, st in n + (st.kind == .directive ? max(16, Int(directiveSize(st.text) ?? 16)) : maxInsn) }
        let asm = try SleighAssembler(target: target, base: address, capacity: capacity + 16)
        let bigEndian = target.bigEndian

        // Labels need addresses before the code is sized: iterate until the layout is stable.
        var labelAddr: [String: Address] = [:]
        for st in statements where st.kind == .label { labelAddr[st.label!] = address }
        var output: [UInt8] = []
        for pass in 0..<6 {
            output = []
            var newLabels: [String: Address] = [:]
            var pc = address
            for (index, st) in statements.enumerated() {
                func fail(_ e: SeeError) -> SeeError {
                    let m: String = { if case .invalidArgument(_, let m) = e { return m } else { return e.description } }()
                    return .invalidArgument(field: "assembly", message: "statement \(index + 1) (`\(st.text)`): \(m)")
                }
                let here = pc
                let sym: (String) -> UInt64? = { name in
                    if name == "." { return here }
                    if let a = labelAddr[name] { return a }
                    return resolve?(name)
                }
                switch st.kind {
                case .label:
                    newLabels[st.label!] = pc
                case .directive:
                    let bytes: [UInt8]
                    do { bytes = try dataDirective(st.text, bigEndian: bigEndian, symbol: sym) } catch { throw fail(error) }
                    asm.commit(bytes, at: pc)
                    output += bytes
                    pc += UInt64(bytes.count)
                case .instruction:
                    let bytes: [UInt8]
                    do { bytes = try asm.encode(mnemonic: st.mnemonic, operands: st.operands, at: pc, symbol: sym) } catch { throw fail(error) }
                    asm.commit(bytes, at: pc)
                    output += bytes
                    pc += UInt64(bytes.count)
                }
            }
            if newLabels == labelAddr || labelAddr.isEmpty { labelAddr = newLabels; break }
            labelAddr = newLabels
            if pass == 5 { throw .invalidArgument(field: "assembly", message: "label addresses did not settle") }
        }
        guard !output.isEmpty else { throw .invalidArgument(field: "assembly", message: "no bytes were produced") }
        let insns = try disassemble(output, at: address, target: target)
        return AssemblyResult(address: address, architecture: target.architecture, languageID: target.languageID, backend: .sleigh,
                              bytes: output, instructions: insns, absoluteTargets: [], assemblerSource: source)
    }

    /// `.byte/.short/.hword/.word/.long/.int/.inst/.quad` for the SLEIGH backend.
    static func dataDirective(_ d: String, bigEndian: Bool, symbol: (String) -> UInt64?) throws(SeeError) -> [UInt8] {
        let parts = d.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
        let name = parts[0].lowercased()
        let size: Int
        switch name {
        case ".byte": size = 1
        case ".short", ".hword", ".half", ".2byte": size = 2
        case ".word", ".long", ".int", ".inst", ".4byte": size = 4
        case ".quad", ".dword", ".xword", ".8byte": size = 8
        default: throw .invalidArgument(field: "assembly", message: "the SLEIGH assembler supports only data directives (.byte/.short/.word/.long/.inst/.quad), not \(name)")
        }
        var out: [UInt8] = []
        for item in splitOperands(parts.count > 1 ? String(parts[1]) : "") {
            guard let v = AsmExpr.evaluate(item, symbol: symbol) else {
                throw .invalidArgument(field: "assembly", message: "`\(item)` is not a constant expression")
            }
            var le: [UInt8] = (0..<size).map { UInt8(truncatingIfNeeded: v >> (8 * UInt64($0))) }
            if bigEndian { le.reverse() }
            out += le
        }
        return out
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
        try disassemble(bytes, at: address, target: AssemblyTarget(architecture: architecture))
    }

    /// Decode `bytes` at `address` in `target`'s language and mode (Thumb, microMIPS).
    public static func disassemble(_ bytes: [UInt8], at address: Address, target: AssemblyTarget) throws(SeeError) -> [AssembledInstruction] {
        guard !bytes.isEmpty else { return [] }
        // Zero padding after the bytes: delay-slot ISAs (MIPS, SPARC) read the next instruction.
        let box = ByteBox(bytes + [UInt8](repeating: 0, count: 16))
        let size = UInt64(bytes.count + 16)
        let region = MemoryRegion(vmaddr: address, vmsize: size, data: UnsafeRawPointer(box.buffer.baseAddress!),
                                  dataSize: size, writable: false)
        let engine = try SleighEngine(languageID: target.languageID, regions: [region], owner: box)
        try engine.setContext(target.contextRegions(address..<(address + size)))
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

    static func runAssembler(_ source: String, llvm: AssemblyTarget.LLVMTarget, tool: LLVMToolchain.Tool, target: AssemblyTarget,
                             describe: (Int, String) -> String) throws(SeeError) -> [UInt8] {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("see-asm-\(UUID().uuidString)", isDirectory: true)
        do { try fm.createDirectory(at: dir, withIntermediateDirectories: true) } catch { throw .io("cannot create \(dir.path)") }
        defer { try? fm.removeItem(at: dir) }
        let input = dir.appendingPathComponent("patch.s"), output = dir.appendingPathComponent("patch.o")
        do { try source.write(to: input, atomically: true, encoding: .utf8) } catch { throw .io("cannot write \(input.path)") }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool.path)
        switch llvm.tool {
        case .clang:
            p.arguments = tool.arguments + ["-c", "-x", "assembler", "-target", llvm.triple, "-o", output.path, input.path]
        case .llvmMC:
            var args = tool.arguments + ["-triple=\(llvm.triple)", "-filetype=obj"]
            if !llvm.mattr.isEmpty { args.append("-mattr=" + llvm.mattr.joined(separator: ",")) }
            if let cpu = llvm.mcpu { args.append("-mcpu=\(cpu)") }
            p.arguments = args + ["-o", output.path, input.path]
        }
        p.currentDirectoryURL = dir
        let err = Pipe()
        p.standardError = err
        p.standardOutput = FileHandle.nullDevice
        do { try p.run() } catch { throw .capabilityUnavailable("cannot run \(tool.path): \(error.localizedDescription)") }
        let errData = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let stderr = String(decoding: errData, as: UTF8.self)
        guard p.terminationStatus == 0, fm.fileExists(atPath: output.path) else {
            throw .invalidArgument(field: "assembly", message: diagnostics(stderr, file: input.lastPathComponent, describe: describe))
        }
        if llvm.machO { return try textSection(of: output) }
        let data: [UInt8]
        do { data = try [UInt8](Data(contentsOf: output)) } catch { throw .io("cannot read \(output.path)") }
        let obj = try ObjectCode.elf(data)
        var code = obj.text
        var left = obj.relocations
        if target.processor == "ARM" { left = ObjectCode.applyARMBranches(&code, left, bigEndian: target.bigEndian) }
        if !left.isEmpty {
            let names = Set(left.map(\.symbol)).sorted().prefix(4).joined(separator: ", ")
            throw .invalidArgument(field: "assembly", message: "the code needs \(left.count) relocation(s) (\(names)): it references a symbol the assembler cannot resolve at the patch address. Use absolute addresses (0x…) or symbols known to the binary")
        }
        return code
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

    /// Assembly dialect family: decides comment characters and which operands are addresses.
    enum Flavor: Equatable {
        case arm64, x86, arm, mips, ppc, riscv, sparc, avr, msp430, other

        init(_ t: AssemblyTarget) {
            switch t.processor {
            case "AARCH64": self = .arm64
            case "x86": self = .x86
            case "ARM": self = .arm
            case "MIPS": self = .mips
            case "PowerPC": self = .ppc
            case "RISCV": self = .riscv
            case "sparc": self = .sparc
            case "avr8": self = .avr
            case "TI_MSP430", "TI_MSP430X": self = .msp430
            default: self = .other
            }
        }

        /// `#` starts a comment (it is not immediate syntax in this dialect).
        var hashComment: Bool { [.x86, .mips, .ppc, .riscv].contains(self) }
    }

    static func splitStatements(_ source: String, arm: Bool) -> [Statement] {
        splitStatements(source, flavor: arm ? .arm64 : .x86)
    }

    static func splitStatements(_ source: String, flavor: Flavor) -> [Statement] {
        var out: [Statement] = []
        for rawLine in source.split(omittingEmptySubsequences: true, whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            var line = String(rawLine)
            if let r = line.range(of: "//") { line = String(line[..<r.lowerBound]) }
            if flavor.hashComment, let r = line.firstIndex(of: "#") { line = String(line[..<r]) }
            if flavor == .sparc, let r = line.firstIndex(of: "!") { line = String(line[..<r]) }
            for piece in line.split(separator: ";") {
                var t = piece.trimmingCharacters(in: .whitespaces)
                // Leading labels ("loop: subs x0, x0, #1").
                while let colon = t.firstIndex(of: ":"), isIdentifier(String(t[..<colon])) {
                    out.append(Statement(kind: .label, text: String(t[...colon]), label: String(t[..<colon])))
                    t = t[t.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                }
                guard !t.isEmpty else { continue }
                if t.hasPrefix("."), t.count > 1, t.dropFirst().first?.isLetter == true {
                    out.append(Statement(kind: .directive, text: t))
                    continue
                }
                let parts = t.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                var mnemonic = String(parts[0])
                var operands = parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : ""
                // x86 prefixes stay attached to the instruction they modify.
                if flavor == .x86, ["lock", "rep", "repe", "repz", "repne", "repnz", "notrack", "bnd"].contains(mnemonic.lowercased()), !operands.isEmpty {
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

    static func isRegister(_ s: String, arm: Bool) -> Bool { isRegister(s, flavor: arm ? .arm64 : .x86) }

    /// Register names (so they are never taken for binary symbols in address expressions).
    static func isRegister(_ s: String, flavor: Flavor) -> Bool {
        var t = s.lowercased()
        func numbered(_ prefixes: String, max: Int = 32) -> Bool {
            guard let f = t.first, prefixes.contains(f), let n = Int(t.dropFirst()) else { return false }
            return n >= 0 && n < max
        }
        switch flavor {
        case .arm64:
            if ["sp", "wsp", "xzr", "wzr", "lr", "fp"].contains(t) { return true }
            return numbered("xwvqdshb")
        case .x86:
            if t.hasPrefix("%") { return true }
            let regs: Set<String> = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx",
                                     "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip",
                                     "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl",
                                     "cs", "ds", "es", "fs", "gs", "ss"]
            if regs.contains(t) { return true }
            if t.hasPrefix("xmm") || t.hasPrefix("ymm") || t.hasPrefix("zmm") || t.hasPrefix("st") { return true }
            return t.hasPrefix("r") && Int(t.dropFirst().prefix { $0.isNumber }) != nil
        case .arm:
            if ["sp", "lr", "pc", "fp", "ip", "sb", "sl", "apsr", "cpsr", "spsr", "fpscr"].contains(t) { return true }
            return numbered("rsdq")
        case .mips:
            if t.hasPrefix("$") { return true }
            return SleighAssembler.mipsNames.contains(t) || t == "fp" || numbered("f")
        case .ppc:
            if t.hasPrefix("%") { t.removeFirst() }
            if ["sp", "rtoc", "lr", "ctr", "xer", "cr"].contains(t) { return true }
            if t.hasPrefix("cr"), let n = Int(t.dropFirst(2)), n < 8 { return true }
            return numbered("rfv")
        case .riscv:
            return SleighAssembler.riscvNames.contains(t) || SleighAssembler.riscvFloatNames.contains(t) || t == "fp" || numbered("xfv")
        case .sparc:
            if t.hasPrefix("%") { return true }
            return SleighAssembler.sparcNames.contains(t) || t == "sp" || t == "fp"
        case .avr:
            return numbered("r") || ["x", "y", "z", "x+", "y+", "z+"].contains(t)
        case .msp430:
            return numbered("r", max: 16) || ["pc", "sp", "sr", "cg"].contains(t)
        case .other:
            return false
        }
    }

    static let armConditions: Set<String> = ["", "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"]

    /// Index of the operand that is a PC-relative target (rewritten to a patch-relative symbol).
    static func pcRelativeOperand(_ m: String, _ ops: [String], flavor: Flavor) -> Int? {
        guard !ops.isEmpty else { return nil }
        let last = ops.count - 1
        var base = m
        for suffix in [".w", ".n"] where base.hasSuffix(suffix) { base.removeLast(2) }
        switch flavor {
        case .arm:
            for stem in ["blx", "bl", "b"] where base.hasPrefix(stem) {
                if armConditions.contains(String(base.dropFirst(stem.count))) { return last }
            }
            if ["cbz", "cbnz", "adr"].contains(base) { return last }
            if base.hasPrefix("ldr") || base == "pld" || base == "pli" || base.hasPrefix("vldr") || base == "ldrd" {
                if !ops[last].contains("["), !ops[last].hasPrefix("=") { return last }
            }
            return nil
        case .mips:
            if base == "j" || base == "jal" || base == "jalx" { return nil } // region-absolute: number as is
            if base.hasPrefix("b") { return last }
            if base == "lapc" || base == "addiupc" || base == "lwpc" || base == "ldpc" { return last }
            return nil
        case .ppc:
            guard base.hasPrefix("b") else { return nil }
            let core = base.trimmingCharacters(in: CharacterSet(charactersIn: "+-"))
            if core.hasSuffix("lr") || core.hasSuffix("ctr") || core.hasSuffix("lrl") || core.hasSuffix("ctrl") || core.hasSuffix("tar") || core.hasSuffix("tarl") { return nil }
            if core != "b", core.hasSuffix("a") || core.hasSuffix("la") { return nil } // absolute forms
            return last
        case .riscv:
            if ["jal", "j", "c.j", "c.jal", "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
                "bgt", "ble", "bgtu", "bleu", "c.beqz", "c.bnez"].contains(base) { return last }
            return nil
        case .sparc:
            let core = base.split(separator: ",").first.map(String.init) ?? base
            if core == "call" || core.hasPrefix("b") || core.hasPrefix("fb") || core.hasPrefix("cb") { return last }
            return nil
        case .msp430:
            if ["jmp", "jne", "jnz", "jeq", "jz", "jnc", "jlo", "jc", "jhs", "jn", "jge", "jl"].contains(base) { return last }
            return nil
        case .avr:
            if base == "rjmp" || base == "rcall" || (base.hasPrefix("br") && base != "break") { return last }
            return nil
        default:
            return nil
        }
    }

    /// Index of an operand that is an absolute code address (evaluated, written as a number).
    static func absoluteOperand(_ m: String, _ ops: [String], flavor: Flavor) -> Int? {
        guard let last = ops.indices.last else { return nil }
        switch flavor {
        case .mips: return ["j", "jal", "jalx"].contains(m) ? last : nil
        case .ppc: return m.hasPrefix("b") && (m.hasSuffix("a") || m.hasSuffix("la")) && m != "b" ? last : nil
        case .avr: return m == "jmp" || m == "call" ? last : nil
        case .msp430:
            guard m == "call" || m == "br" || m == "calla" || m == "bra" else { return nil }
            return ops[last].hasPrefix("#") ? last : nil
        default: return nil
        }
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

    /// x86-64 Intel memory operand "[EXPR]" (as SLEIGH prints RIP-relative operands, e.g.
    /// "[0x100008000]" or "qword ptr [0x1000+8]") → "[rip + SYM]" so it is encoded RIP-relative
    /// to the real address.
    static func ripRelative(_ op: String, absolute: (String) -> Address?) -> (text: String, target: Address)? {
        guard let open = op.firstIndex(of: "["), let close = op.lastIndex(of: "]"), open < close else { return nil }
        let inner = op[op.index(after: open)..<close].trimmingCharacters(in: .whitespaces)
        // Segment overrides ("fs:[...]") are absolute: leave them alone.
        if op[..<open].contains(":") || inner.contains(":") { return nil }
        guard let t = absolute(inner) else { return nil }
        return (String(op[...open]) + "rip + @SYM@" + String(op[close...]), t)
    }

    /// x86-64 AT&T absolute memory operand ("0x100008000", "sym+8", "*0x1000" for indirect
    /// jumps/calls) → "SYM(%rip)" / "*SYM(%rip)". Immediates (`$…`), registers, operands with a
    /// base or index register and segment-prefixed operands are left alone.
    static func attRipRelative(_ op: String, absolute: (String) -> Address?) -> (text: String, target: Address)? {
        var t = op.trimmingCharacters(in: .whitespaces)
        var star = ""
        if t.hasPrefix("*") { star = "*"; t.removeFirst() }
        guard !t.hasPrefix("$"), !t.contains("%"), !t.contains(":") else { return nil }
        guard let target = absolute(t) else { return nil }
        return (star + "@SYM@(%rip)", target)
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
