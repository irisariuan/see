public import SeeCore
public import SeeLoaders
public import SeeAnalysis
import SeeSleigh
import Foundation

/// A patch ready to apply: the bytes to write plus before/after disassembly.
public struct PatchPlan: Sendable {
    public var address: Address
    public var bytes: [UInt8]
    /// Bytes currently at `address` (what the patch overwrites).
    public var current: [UInt8]
    /// Current instructions covering the patched range.
    public var before: [AssembledInstruction]
    /// SLEIGH disassembly of the new bytes at `address`.
    public var after: [AssembledInstruction]
    /// NOP bytes appended so the patch ends on an instruction boundary.
    public var nopPadding: Int
    public var range: Range<Address> { address..<(address + UInt64(bytes.count)) }
}

/// Patch operations over a `Program` (assemble-and-patch, NOP fill, branch helpers, revert).
/// All writes go through `Program.patch`, so they are undoable, persisted by the project store,
/// re-analysed, and visible to SLEIGH and the decompiler.
public enum Patcher {
    // MARK: NOPs

    /// One canonical NOP for the architecture (its default language and mode).
    public static func nop(for arch: CPUArchitecture) -> [UInt8] {
        AssemblyTarget(architecture: arch).nops.first ?? []
    }

    /// `count` bytes of NOPs. Fixed-width ISAs require a multiple of the instruction size.
    public static func nopFill(count: Int, architecture: CPUArchitecture) throws(SeeError) -> [UInt8] {
        try nopFill(count: count, target: AssemblyTarget(architecture: architecture))
    }

    /// `count` bytes of NOPs for the language and mode of `target` (Thumb, microMIPS, …),
    /// using the largest NOP first (RISC-V: `nop`, then `c.nop`).
    public static func nopFill(count: Int, target: AssemblyTarget) throws(SeeError) -> [UInt8] {
        let units = target.nops
        guard !units.isEmpty else { throw .unsupported("no NOP is known for \(target.languageID)") }
        guard count >= 0 else { throw .invalidArgument(field: "count", message: "negative size") }
        var out: [UInt8] = []
        var left = count
        for u in units {
            while left >= u.count, (left - u.count) % (units.last!.count) == 0 {
                out += u
                left -= u.count
            }
        }
        guard left == 0 else {
            throw .invalidArgument(field: "count", message: "\(count) bytes is not a multiple of the \(units.last!.count)-byte \(target.processor) NOP")
        }
        return out
    }

    // MARK: Planning

    /// Current instructions from `address` until at least `byteCount` bytes are covered.
    public static func currentInstructions(_ program: Program, at address: Address, covering byteCount: Int) -> [AssembledInstruction] {
        var out: [AssembledInstruction] = []
        var a = address
        let end = address + UInt64(max(1, byteCount))
        while a < end {
            guard let insn = program.instruction(at: a), insn.length > 0,
                  let b = program.image.bytes(at: a, count: insn.length) else { break }
            out.append(AssembledInstruction(address: a, bytes: Array(b), text: insn.text, target: insn.target))
            a += UInt64(insn.length)
        }
        return out
    }

    /// Plan writing raw bytes. With `fillToBoundary`, NOPs pad the patch to the end of the last
    /// instruction it touches (only in executable memory).
    public static func plan(bytes: [UInt8], at address: Address, in program: Program, fillToBoundary: Bool) throws(SeeError) -> PatchPlan {
        guard !bytes.isEmpty else { throw .invalidArgument(field: "bytes", message: "no bytes") }
        let image = program.image
        let target = AssemblyTarget(image: image, at: address)
        let code = image.isExecutable(address)
        if code {
            let align = UInt64(target.instructionAlignment)
            guard address % align == 0 else {
                throw .invalidArgument(field: "address", message: "\(address.hex) is not \(align)-byte aligned (\(target.processor)\(target.isThumb ? " Thumb" : "") instructions are)")
            }
        }
        var data = bytes
        var padding = 0
        var before: [AssembledInstruction] = []
        if code {
            before = currentInstructions(program, at: address, covering: bytes.count)
            if fillToBoundary, let last = before.last {
                let end = last.address + UInt64(last.bytes.count)
                let have = address + UInt64(bytes.count)
                if end > have {
                    let pad = try nopFill(count: Int(end - have), target: target)
                    data += pad
                    padding = pad.count
                }
            }
        }
        guard let cur = image.bytes(at: address, count: data.count) else {
            throw .invalidArgument(field: "address", message: "\(address.hex)+\(data.count) is not file-backed memory of a single segment")
        }
        let after = code ? try Assembler.disassemble(data, at: address, target: target) : []
        return PatchPlan(address: address, bytes: data, current: Array(cur), before: before, after: after, nopPadding: padding)
    }

    /// Assemble `source` at `address` (absolute branch targets and symbol names resolve against
    /// the program) and plan writing it, NOP-padded to an instruction boundary by default.
    /// The language and mode (Thumb, microMIPS) come from the image at `address`.
    public static func plan(assembly source: String, at address: Address, in program: Program,
                            syntax: AssemblySyntax = .intel, backend: AssemblerBackend = .auto,
                            fillToBoundary: Bool = true) throws(SeeError) -> (PatchPlan, AssemblyResult) {
        let asm = try Assembler.assemble(source, at: address, target: AssemblyTarget(image: program.image, at: address),
                                         syntax: syntax, backend: backend) { program.resolve($0) }
        return (try plan(bytes: asm.bytes, at: address, in: program, fillToBoundary: fillToBoundary), asm)
    }

    /// Replace `count` whole instructions starting at `address` with NOPs.
    public static func planNop(at address: Address, instructions count: Int = 1, in program: Program) throws(SeeError) -> PatchPlan {
        guard count >= 1, count <= 4096 else { throw .invalidArgument(field: "count", message: "1–4096 instructions") }
        guard program.image.isExecutable(address) else { throw .invalidArgument(field: "address", message: "\(address.hex) is not executable") }
        var a = address
        for _ in 0..<count {
            guard let insn = program.instruction(at: a), insn.length > 0 else {
                throw .invalidArgument(field: "address", message: "no decodable instruction at \(a.hex)")
            }
            a += UInt64(insn.length)
        }
        let fill = try nopFill(count: Int(a - address), target: AssemblyTarget(image: program.image, at: address))
        return try plan(bytes: fill, at: address, in: program, fillToBoundary: false)
    }

    public enum BranchEdit: String, Sendable, CaseIterable, Codable {
        /// Flip the condition (b.eq ↔ b.ne, cbz ↔ cbnz, tbz ↔ tbnz, jz ↔ jnz, …).
        case invert
        /// Always take the branch (conditional → unconditional to the same target).
        case unconditional
    }

    /// Invert a conditional branch or make it unconditional, keeping the instruction length.
    /// Works for every architecture the assembler supports (see `BranchRewriter`).
    public static func planBranch(_ edit: BranchEdit, at address: Address, in program: Program) throws(SeeError) -> PatchPlan {
        let arch = program.image.architecture
        guard let insn = program.instruction(at: address), let cur = program.image.bytes(at: address, count: insn.length) else {
            throw .invalidArgument(field: "address", message: "no decodable instruction at \(address.hex)")
        }
        guard insn.flow == .conditionalJump, let target = insn.target else {
            throw .invalidArgument(field: "address", message: "\(address.hex) (`\(insn.text)`) is not a conditional direct branch")
        }
        var b = Array(cur)
        switch arch {
        case .arm64, .arm64e:
            var w = UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
            switch edit {
            case .invert:
                if w & 0xff00_0010 == 0x5400_0000 { // b.cond
                    guard w & 0xf < 0xe else { throw .invalidArgument(field: "address", message: "b.al/b.nv cannot be inverted") }
                    w ^= 1
                } else if w & 0x7e00_0000 == 0x3400_0000 || w & 0x7e00_0000 == 0x3600_0000 { // cbz/cbnz, tbz/tbnz
                    w ^= 0x0100_0000
                } else {
                    throw .unsupported("cannot invert `\(insn.text)`")
                }
            case .unconditional:
                let delta = Int64(bitPattern: target &- address) / 4
                guard delta >= -(1 << 25), delta < (1 << 25) else { throw .invalidArgument(field: "address", message: "target out of range for b") }
                w = 0x1400_0000 | (UInt32(truncatingIfNeeded: delta) & 0x03ff_ffff)
            }
            b = [UInt8(w & 0xff), UInt8(w >> 8 & 0xff), UInt8(w >> 16 & 0xff), UInt8(w >> 24)]
        case .x86_64, .x86:
            if b.count == 2, (0x70...0x7f).contains(b[0]) {
                if edit == .invert { b[0] ^= 1 } else { b[0] = 0xeb }
            } else if b.count == 6, b[0] == 0x0f, (0x80...0x8f).contains(b[1]) {
                if edit == .invert { b[1] ^= 1 } else {
                    let rel = Int64(bitPattern: target &- (address + 5))
                    guard rel >= Int64(Int32.min), rel <= Int64(Int32.max) else { throw .invalidArgument(field: "address", message: "target out of range") }
                    let r = UInt32(bitPattern: Int32(rel))
                    b = [0xe9, UInt8(r & 0xff), UInt8(r >> 8 & 0xff), UInt8(r >> 16 & 0xff), UInt8(r >> 24), 0x90]
                }
            } else {
                throw .unsupported("only short (7x) and near (0F 8x) Jcc branches can be rewritten; `\(insn.text)` is neither")
            }
        default:
            let ctx = BranchRewriter.Context(address: address, target: target, bytes: b, text: insn.text,
                                             asm: AssemblyTarget(image: program.image, at: address))
            b = try BranchRewriter.rewrite(edit, ctx)
            try BranchRewriter.verify(edit, b, ctx)
        }
        return try plan(bytes: b, at: address, in: program, fillToBoundary: false)
    }

    // MARK: Apply / revert

    /// Write a planned patch (undoable). Returns the instructions now at the patched range.
    @discardableResult
    public static func apply(_ plan: PatchPlan, to program: Program) throws(SeeError) -> [AssembledInstruction] {
        guard program.image.bytes(at: plan.address, count: plan.bytes.count).map(Array.init) == plan.current else {
            throw .invalidArgument(field: "address", message: "bytes at \(plan.address.hex) changed since the patch was planned; plan it again")
        }
        try program.patch(plan.bytes, at: plan.address)
        return program.image.isExecutable(plan.address) ? currentInstructions(program, at: plan.address, covering: plan.bytes.count) : []
    }

    /// Restore original bytes: of the patch run containing `address`, or every patch when nil.
    /// Undoable like any other patch. Returns the reverted runs.
    @discardableResult
    public static func revert(_ program: Program, containing address: Address? = nil) throws(SeeError) -> [BytePatch] {
        let all = program.image.patches
        let victims = address.map { a in all.filter { $0.range.contains(a) } } ?? all
        if let a = address, victims.isEmpty { throw .notFound("no patch covers \(a.hex)") }
        for p in victims { try program.patch(p.original, at: p.address) }
        return victims
    }
}
