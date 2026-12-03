import SeeCore
import SeeLoaders
import SeeAnalysis
import SeePatch
import Foundation

enum PatchTools {
    static func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    static func parseHex(_ s: String) throws(SeeError) -> [UInt8] {
        var t = s.replacingOccurrences(of: "0x", with: "").filter { !$0.isWhitespace && $0 != "," && $0 != ":" }
        guard !t.isEmpty, t.count % 2 == 0, t.allSatisfy(\.isHexDigit) else {
            throw .invalidArgument(field: "bytes", message: "expected an even number of hex digits, e.g. \"1f2003d5\" or \"90 90\"")
        }
        var out: [UInt8] = []
        out.reserveCapacity(t.count / 2)
        while !t.isEmpty {
            out.append(UInt8(t.prefix(2), radix: 16)!)
            t.removeFirst(2)
        }
        guard out.count <= 65536 else { throw .invalidArgument(field: "bytes", message: "at most 65536 bytes per patch") }
        return out
    }

    static func insns(_ list: [AssembledInstruction]) -> JSONValue {
        .array(list.prefix(256).map { ["address": .string($0.address.hex), "bytes": .string(hex($0.bytes)), "text": .string($0.text)] })
    }

    static func patchJSON(_ p: BytePatch, program: Program) -> JSONValue {
        ["address": .string(p.address.hex), "end": .string((p.address + UInt64(p.count)).hex), "size": .int(Int64(p.count)),
         "label": .string(program.label(for: p.address)),
         "original": .string(hex(Array(p.original.prefix(4096)))), "patched": .string(hex(Array(p.patched.prefix(4096))))]
    }

    static func backend(_ args: ToolArguments) throws(SeeError) -> AssemblerBackend {
        guard let s = args.optionalString("backend") else { return .auto }
        guard let v = AssemblerBackend(rawValue: s) else { throw .invalidArgument(field: "backend", message: "auto, llvm or sleigh") }
        return v
    }

    static let backendSchema = Schema.enumeration(
        "Encoder: auto (LLVM when a tool supports the target, else See's SLEIGH-based assembler), llvm, or sleigh (no toolchain needed; mnemonics as the listing prints them).",
        ["auto", "llvm", "sleigh"])

    static func syntax(_ args: ToolArguments) throws(SeeError) -> AssemblySyntax {
        guard let s = args.optionalString("syntax") else { return .intel }
        guard let v = AssemblySyntax(rawValue: s) else { throw .invalidArgument(field: "syntax", message: "intel or att") }
        return v
    }

    /// Apply a plan and build the common result.
    static func applyResult(_ plan: PatchPlan, _ s: Session, extra: [String: JSONValue] = [:]) throws(SeeError) -> ToolOutput {
        let now = try Patcher.apply(plan, to: s.program)
        var o: [String: JSONValue] = [
            "address": .string(plan.address.hex), "size": .int(Int64(plan.bytes.count)), "bytes": .string(hex(plan.bytes)),
            "original": .string(hex(plan.current)), "nop_padding": .int(Int64(plan.nopPadding)),
            "before": insns(plan.before), "after": insns(now),
        ]
        for (k, v) in extra { o[k] = v }
        let summary = "patched \(plan.bytes.count) bytes at \(plan.address.hex): " + now.prefix(4).map(\.text).joined(separator: "; ")
        return ToolOutput(.object(o), summary: summary)
    }

    static let fillSchema = Schema.boolean("Pad with NOPs to the end of the last instruction the patch overlaps, so no partial instruction remains.", default: true)

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "assemble", title: "Assemble (preview)",
            description: "Assemble instructions for a given address and return the bytes plus their SLEIGH disassembly. Does not modify anything. Architectures: arm64, x86/x86-64 and 32-bit ARM/Thumb (system LLVM, xcrun clang); MIPS (32/64, either endianness, microMIPS), PowerPC (32/64, LE/BE), RISC-V (RV32/RV64 GC), SPARC, AVR and MSP430 (an llvm-mc with the target if installed, else See's SLEIGH-based assembler). Statements are separated by newlines or ';'. Branch / adr / literal-load targets are absolute addresses or constant expressions, as the listing prints them (\"b 0x100003f20\", \"call 0x1000+4\", \"beq a0, a1, main+8\"); for x86-64, absolute memory operands (Intel \"[0x…]\", AT&T \"0x…\") become RIP-relative. With binary_id, symbol names resolve, and the language and mode (Thumb, microMIPS) come from the binary at the address.",
            inputSchema: Schema.object([
                "binary_id": Schema.string("Optional binary handle; supplies the language, the mode at the address and symbol names."),
                "address": Schema.string("Address the code will run at (hex, or a symbol when binary_id is given)."),
                "assembly": Schema.string("Assembly text, e.g. \"mov w0, #1; ret\"."),
                "architecture": Schema.string("Target architecture without binary_id (default: the binary's): a short name (arm64, x86_64, x86, arm, armbe, thumb, mips, mipsel, mips64, mips64el, micromips, micromipsel, ppc, ppcle, ppc64, ppc64le, riscv32, riscv64, sparc, sparc64, avr8, msp430, …) or a SLEIGH language id."),
                "thumb": Schema.boolean("32-bit ARM: assemble Thumb (default: the mode at the address, or ARM without a binary)."),
                "syntax": Schema.enumeration("x86 syntax (default intel). Ignored for other architectures.", ["intel", "att"]),
                "backend": backendSchema,
            ], required: ["address", "assembly"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let session = args.optionalString("binary_id") != nil ? try args.session() : nil
            let addr: Address
            if let session { addr = try args.address(in: session) } else {
                guard let a = AddressParser.parse(try args.string("address")) else { throw .invalidArgument(field: "address", message: "hex address required without binary_id") }
                addr = a
            }
            var target: AssemblyTarget? = session.map { AssemblyTarget(image: $0.image, at: addr) }
            if let a = args.optionalString("architecture") {
                guard let v = CPUArchitecture(rawValue: a) else { throw .invalidArgument(field: "architecture", message: "a short architecture name (arm64, mips, riscv64, …) or a SLEIGH language id") }
                target = AssemblyTarget(architecture: v)
            }
            guard var target else { throw .invalidArgument(field: "architecture", message: "required without binary_id") }
            if let thumb = args.raw["thumb"]?.boolValue {
                guard target.processor == "ARM" else { throw .invalidArgument(field: "thumb", message: "only for 32-bit ARM") }
                target.context["TMode"] = thumb ? 1 : 0
            }
            let r = try Assembler.assemble(try args.string("assembly"), at: addr, target: target, syntax: try syntax(args), backend: try backend(args),
                                           resolve: session.map { s in { s.program.resolve($0) } })
            var out: [String: JSONValue] = ["address": .string(addr.hex), "architecture": .string(target.architecture.rawValue),
                                            "language": .string(target.languageID), "backend": .string(r.backend.rawValue),
                                            "size": .int(Int64(r.bytes.count)),
                                            "bytes": .string(hex(r.bytes)), "instructions": insns(r.instructions),
                                            "absolute_targets": .array(r.absoluteTargets.map { .string($0.hex) })]
            if target.processor == "ARM" { out["thumb"] = .bool(target.isThumb) }
            if let session, session.image.isExecutable(addr) {
                out["would_overwrite"] = insns(Patcher.currentInstructions(session.program, at: addr, covering: r.bytes.count))
            }
            return ToolOutput(.object(out), summary: "\(r.bytes.count) bytes (\(r.backend.rawValue)): " + r.instructions.prefix(4).map(\.text).joined(separator: "; "))
        },
        ToolSpec(
            name: "patch_bytes", title: "Patch bytes",
            description: "Overwrite bytes at an address in the loaded image (the file on disk is not changed; use export_patched_binary to write a copy). The original bytes are kept, so the patch can be reverted (revert_patch) or undone (undo). Affected functions are re-analysed and decompiler output is refreshed. Persisted in the project.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "bytes": Schema.string("Hex bytes, e.g. \"1f2003d5\" or \"90 90 90\"."),
                "fill_nops": Schema.boolean("Pad with NOPs to the end of the last instruction the patch overlaps.", default: false),
            ], required: ["binary_id", "address", "bytes"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let plan = try Patcher.plan(bytes: try parseHex(try args.string("bytes")), at: try args.address(in: s), in: s.program,
                                        fillToBoundary: args.bool("fill_nops", default: false))
            return try applyResult(plan, s)
        },
        ToolSpec(
            name: "patch_instruction", title: "Patch instruction",
            description: "Assemble instructions at an address and write them into the loaded image (revertible, undoable, persisted). Same assembly rules and architectures as `assemble`: branch/adr/adrp targets are absolute addresses or constant expressions, symbol names resolve, and the language and mode (ARM/Thumb, microMIPS) are the binary's at the address. The patch is decoded back and checked. By default it is NOP-padded to the end of the last instruction it overlaps. Returns the instructions before and after.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "assembly": Schema.string("Assembly text, e.g. \"mov w0, #0; ret\" or \"jmp 0x100003f40\"."),
                "syntax": Schema.enumeration("x86 syntax (default intel). Ignored for other architectures.", ["intel", "att"]),
                "backend": backendSchema,
                "fill_nops": fillSchema,
            ], required: ["binary_id", "address", "assembly"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let (plan, asm) = try Patcher.plan(assembly: try args.string("assembly"), at: try args.address(in: s), in: s.program,
                                               syntax: try syntax(args), backend: try backend(args),
                                               fillToBoundary: args.bool("fill_nops", default: true))
            return try applyResult(plan, s, extra: ["absolute_targets": .array(asm.absoluteTargets.map { .string($0.hex) }),
                                                    "backend": .string(asm.backend.rawValue), "language": .string(asm.languageID)])
        },
        ToolSpec(
            name: "nop_instruction", title: "NOP instructions",
            description: "Replace `count` whole instructions starting at an address with NOPs for the language and mode there (arm64 nop, x86 0x90, ARM/Thumb nop, MIPS/microMIPS nop, PowerPC ori 0,0,0, RISC-V nop/c.nop, SPARC nop, AVR nop, MSP430 nop, …). Revertible, undoable, persisted.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "count": Schema.integer("Number of instructions to replace.", min: 1, max: 4096, default: 1),
            ], required: ["binary_id", "address"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let plan = try Patcher.planNop(at: try args.address(in: s), instructions: try args.int("count", default: 1, min: 1, max: 4096), in: s.program)
            return try applyResult(plan, s)
        },
        ToolSpec(
            name: "patch_branch", title: "Patch conditional branch",
            description: "Rewrite the conditional branch at an address in place: mode \"invert\" flips the condition (b.eq↔b.ne, cbz↔cbnz, tbz↔tbnz, jz↔jnz, beq↔bne, bt↔bf, …); mode \"unconditional\" always jumps to the same target (b / jmp / j / ba / rjmp, …). Every architecture the assembler supports. Instruction length is kept. To never take a branch, use nop_instruction. Revertible, undoable, persisted.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID, "address": Schema.address,
                "mode": Schema.enumeration("invert or unconditional.", ["invert", "unconditional"]),
            ], required: ["binary_id", "address", "mode"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: false),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            guard let mode = Patcher.BranchEdit(rawValue: try args.string("mode")) else { throw .invalidArgument(field: "mode", message: "invert or unconditional") }
            return try applyResult(try Patcher.planBranch(mode, at: try args.address(in: s), in: s.program), s)
        },
        ToolSpec(
            name: "list_patches", title: "List patches",
            description: "All byte patches in the loaded image as contiguous runs with original and patched bytes (hex).",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "limit": Schema.limit, "cursor": Schema.cursor], required: ["binary_id"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let (offset, limit) = try args.page()
            let all = s.image.patches
            let slice = offset < all.count ? Array(all[offset..<min(all.count, offset + limit)]) : []
            let next = offset + slice.count < all.count ? String(offset + slice.count) : nil
            return ToolOutput(["patches": .array(slice.map { patchJSON($0, program: s.program) }), "total": .int(Int64(all.count)),
                               "bytes_patched": .int(Int64(all.reduce(0) { $0 + $1.count })), "next_cursor": next.map { .string($0) } ?? .null],
                              summary: "\(all.count) patches", nextCursor: next)
        },
        ToolSpec(
            name: "revert_patch", title: "Revert patch",
            description: "Restore the original bytes of the patch run covering `address`, or of every patch with all=true. Undoable.",
            inputSchema: Schema.object(["binary_id": Schema.binaryID, "address": Schema.address,
                                        "all": Schema.boolean("Revert every patch.", default: false)], required: ["binary_id"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let all = args.bool("all", default: false)
            guard all || args.optionalString("address") != nil else { throw .invalidArgument(field: "address", message: "pass an address or all=true") }
            let reverted = try Patcher.revert(s.program, containing: all ? nil : try args.address(in: s))
            return ToolOutput(["reverted": .array(reverted.map { patchJSON($0, program: s.program) }), "remaining": .int(Int64(s.image.patches.count))],
                              summary: "reverted \(reverted.count) patches")
        },
        ToolSpec(
            name: "export_patched_binary", title: "Export patched binary",
            description: "Write a copy of the binary with all patches applied (universal binaries keep every slice; only the patched slice changes). If the original was code-signed, the copy is re-signed ad hoc (codesign -f -s -). Reports the signature status. Never overwrites the original file.",
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "output": Schema.string("Destination path for the patched copy."),
                "overwrite": Schema.boolean("Replace the destination if it exists.", default: false),
                "resign": Schema.boolean("Force (true) or skip (false) ad hoc re-signing. Default: re-sign when the original was signed."),
            ], required: ["binary_id", "output"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let path = (try args.string("output") as NSString).expandingTildeInPath
            let r = try PatchExporter.export(image: s.image, to: URL(fileURLWithPath: path), overwrite: args.bool("overwrite", default: false),
                                             resign: args.raw["resign"]?.boolValue)
            return ToolOutput(["path": .string(r.path), "patches": .int(Int64(r.patchCount)), "bytes_changed": .int(Int64(r.bytesChanged)),
                               "universal": .bool(r.universal), "slice_offset": .int(Int64(r.sliceOffset)), "was_signed": .bool(r.wasSigned),
                               "resigned": .bool(r.resigned), "signature": .string(r.signature)],
                              summary: "wrote \(r.path) (\(r.patchCount) patches, signature \(r.signature))")
        },
    ]
}
