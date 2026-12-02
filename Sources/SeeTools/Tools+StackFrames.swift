import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTypes
import Foundation

/// Stack frame tools: read a function's frame (members by entry-relative offset, gaps, accesses),
/// create/rename/retype/resize members and delete them. Every edit is one undoable step,
/// persisted with the project, and reaches both decompilers. See docs/stack-frames.md.
enum StackFrameTools {
    static func frames(_ s: Session) -> StackFrames { StackFrames.forProgram(s.program) }

    static func hex(_ o: Int64) -> String { o < 0 ? "-0x" + String(UInt64(-o), radix: 16) : "0x" + String(UInt64(o), radix: 16) }

    /// Parse an offset: an integer, "0x28", "-0x18", "-24".
    static func parseOffset(_ v: JSONValue?) -> Int64? {
        guard let v else { return nil }
        if let i = v.intValue { return Int64(i) }
        guard var t = v.stringValue?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        var neg = false
        if t.hasPrefix("-") { neg = true; t.removeFirst() } else if t.hasPrefix("+") { t.removeFirst() }
        let mag: UInt64?
        if t.lowercased().hasPrefix("0x") { mag = UInt64(t.dropFirst(2), radix: 16) } else { mag = UInt64(t) }
        guard let m = mag, m <= UInt64(Int64.max) else { return nil }
        return neg ? -Int64(m) : Int64(m)
    }

    /// The member offset named by `offset` or `variable` (frame name, default name, decompiler
    /// name or a pseudocode rename).
    static func resolveOffset(_ args: ToolArguments, _ s: Session, function f: Address, frame: StackFrameInfo?) throws(SeeError) -> Int64 {
        if let o = parseOffset(args.raw["offset"]) { return o }
        guard let v = args.optionalString("variable") else {
            throw .invalidArgument(field: "offset", message: "pass offset (entry-relative, e.g. -0x18) or variable")
        }
        if let m = frame?.member(named: v) { return m.offset }
        let original = s.program.localNames(function: f).first { $0.value == v }?.key
        if let o = StackFrames.offset(ofDecompilerName: original ?? v) { return o }
        throw .notFound("no stack variable named '\(v)' in \(s.program.label(for: f))")
    }

    static func accessJSON(_ a: StackAccess) -> JSONValue {
        var o: [String: JSONValue] = ["address": .string(a.instruction.hex), "kind": .string(a.kind.rawValue), "offset": .string(hex(a.offset))]
        if a.size > 0 { o["size"] = .int(Int64(a.size)) }
        return .object(o)
    }

    static func memberJSON(_ m: StackFrameMember, accesses: Bool) -> JSONValue {
        var o: [String: JSONValue] = [
            "offset": .string(hex(m.offset)), "size": .int(Int64(m.size)), "name": .string(m.name),
            "default_name": .string(m.defaultName), "decompiler_name": .string(m.decompilerName),
            "type": .string(m.typeName), "role": .string(m.role.rawValue), "user": .bool(m.isUser),
            "source": .string(m.isAuto ? "analysis" : m.fromDecompiler ? "decompiler" : "user"),
            "reads": .int(Int64(m.accesses.filter { $0.kind == .read }.count)),
            "writes": .int(Int64(m.accesses.filter { $0.kind == .write }.count)),
            "address_taken": .bool(m.accesses.contains { $0.kind == .addressOf }),
        ]
        if let r = m.register { o["register"] = .string(r) }
        if let c = m.comment { o["comment"] = .string(c) }
        if accesses { o["accesses"] = .array(m.accesses.map(accessJSON)) }
        return .object(o)
    }

    static func frameJSON(_ fr: StackFrameInfo, _ s: Session, accesses: Bool) -> JSONValue {
        var o: [String: JSONValue] = [
            "function": .string(fr.function.hex), "name": .string(s.program.label(for: fr.function)),
            "frame_size": .int(fr.frameSize), "argument_base": .string(hex(fr.argumentBase)),
            "pointer_size": .int(Int64(fr.pointerSize)), "incomplete": .bool(fr.incomplete),
            "offsets": .string("relative to the stack pointer at function entry"),
            "members": .array(fr.members.map { memberJSON($0, accesses: accesses) }),
            "gaps": .array(fr.gaps.map { ["offset": .string(hex($0.lowerBound)), "size": .int($0.upperBound - $0.lowerBound)] }),
        ]
        if let r = fr.returnAddressOffset { o["return_address"] = .string(hex(r)) }
        if let r = fr.frameRegister { o["frame_register"] = .string(r) }
        if let r = fr.frameRegisterOffset { o["frame_register_offset"] = .string(hex(r)) }
        if accesses, !fr.unassigned.isEmpty { o["unassigned_accesses"] = .array(fr.unassigned.map(accessJSON)) }
        return .object(o)
    }

    static func functionArg(_ args: ToolArguments, _ s: Session) throws(SeeError) -> Address {
        let a = try args.address("function", in: s)
        if let f = s.program.function(at: a) ?? s.program.function(containing: a) { return f.address }
        throw .notFound("no function at \(a.hex)")
    }

    static let specs: [ToolSpec] = [
        ToolSpec(
            name: "get_stack_frame", title: "Get stack frame",
            description: """
            A function's stack frame (IDA's Ctrl-K, Ghidra's stack frame editor): members by offset relative to \
            the stack pointer at entry (locals negative; incoming stack arguments at or above argument_base), \
            with size, name, type, role (local, argument, saved_register, return_address), the instructions that \
            read, write or take the address of each, and unused gaps. Derived from stack/frame-pointer tracking \
            and user edits; use_decompiler also merges the stack variables Ghidra places (slower: decompiles). \
            default_name (var_18, arg_8) is what the listing shows; decompiler_name (local_18) is the pseudocode's.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name); an address inside it also works."),
                "use_decompiler": Schema.boolean("Merge Ghidra's stack variables (decompiles the function).", default: false),
                "include_accesses": Schema.boolean("List every access per member.", default: true),
            ], required: ["binary_id", "function"]),
            annotations: .init(readOnly: true, destructive: false, idempotent: true),
            returnsTargetContent: true
        ) { args throws(SeeError) in
            let s = try args.session()
            let f = try functionArg(args, s)
            let st = frames(s)
            if args.bool("use_decompiler", default: false) { try st.loadDecompilerVariables(function: f, using: s.decompiler) }
            guard let fr = st.frame(function: f) else { throw .notFound("no function at \(f.hex)") }
            return ToolOutput(frameJSON(fr, s, accesses: args.bool("include_accesses", default: true)),
                              summary: "\(s.program.label(for: f)): \(fr.members.count) stack members, frame size \(fr.frameSize)",
                              untrusted: true)
        },
        ToolSpec(
            name: "set_stack_variable", title: "Set stack variable",
            description: """
            Create or change a stack frame member: rename, retype (C type; `count` makes an array, struct types \
            define a struct in the frame), resize (untyped bytes), mark as an incoming argument, or comment. \
            Identify it by `offset` (entry-relative, e.g. "-0x18") or `variable` (frame, listing or pseudocode name). \
            The name and type reach both decompilers and the listing (`[sp, #var_28]` becomes `[sp, #name]`). \
            Members may not overlap other user members. One undoable step.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name)."),
                "offset": Schema.string("Entry-relative offset (\"-0x18\", \"0x8\", or an integer)."),
                "variable": Schema.string("Existing member by name (var_18, local_18, or a user name), instead of offset."),
                "name": Schema.string("New name (C identifier); \"\" restores the default."),
                "type": Schema.string("C type (\"int\", \"char[32]\", \"struct stat\", \"uint8_t *\")."),
                "count": Schema.integer("Make an array of `type` with this many elements.", min: 1, max: 1 << 20),
                "size": Schema.integer("Size in bytes for an untyped member (drops the type).", min: 1, max: 1 << 20),
                "clear_type": Schema.boolean("Remove the user type (back to the decompiler's).", default: false),
                "argument": Schema.boolean("Mark as an incoming stack argument (true) or a local (false)."),
                "comment": Schema.string("Member comment (\"\" removes it)."),
            ], required: ["binary_id", "function"]),
            annotations: .init(readOnly: false, destructive: false, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let f = try functionArg(args, s)
            let st = frames(s)
            let o = try resolveOffset(args, s, function: f, frame: st.frame(function: f))
            var type: TypeRef?
            if let t = args.optionalString("type") {
                let archive = TypeArchive.forProgram(s.program)
                var parsed = try archive.parseType(t)
                if let c = args.raw["count"]?.intValue {
                    guard c >= 1 else { throw .invalidArgument(field: "count", message: "must be at least 1") }
                    parsed = .array(parsed, count: c)
                }
                type = parsed
            } else if args.raw["count"] != nil {
                throw .invalidArgument(field: "count", message: "count needs type")
            }
            let size = args.raw["size"]?.intValue
            try st.setMember(function: f, offset: o, name: args.raw["name"]?.stringValue, type: type,
                             clearType: args.bool("clear_type", default: false), size: size,
                             isArgument: args.raw["argument"]?.boolValue, comment: args.raw["comment"]?.stringValue)
            guard let fr = st.frame(function: f), let m = fr.members.first(where: { $0.offset == o }) else {
                return ToolOutput(["function": .string(f.hex), "offset": .string(hex(o))], summary: "updated \(hex(o))")
            }
            return ToolOutput(["function": .string(f.hex), "member": memberJSON(m, accesses: false)],
                              summary: "\(s.program.label(for: f)) \(hex(o)): \(m.typeName) \(m.name)")
        },
        ToolSpec(
            name: "delete_stack_variable", title: "Delete stack variable",
            description: """
            Delete a stack frame member (by `offset` or `variable`). A member found by analysis is hidden (its bytes \
            become a gap; the listing shows raw offsets); a user-created member is removed. reset=true instead drops \
            every user change at that offset and shows the analysed member again. One undoable step.
            """,
            inputSchema: Schema.object([
                "binary_id": Schema.binaryID,
                "function": Schema.string("Function (address or name)."),
                "offset": Schema.string("Entry-relative offset (\"-0x18\")."),
                "variable": Schema.string("Member name instead of offset."),
                "reset": Schema.boolean("Restore the analysed member instead of hiding it.", default: false),
            ], required: ["binary_id", "function"]),
            annotations: .init(readOnly: false, destructive: true, idempotent: true),
            returnsTargetContent: false
        ) { args throws(SeeError) in
            let s = try args.session()
            let f = try functionArg(args, s)
            let st = frames(s)
            let o = try resolveOffset(args, s, function: f, frame: st.frame(function: f))
            let reset = args.bool("reset", default: false)
            try st.deleteMember(function: f, offset: o, reset: reset)
            return ToolOutput(["function": .string(f.hex), "offset": .string(hex(o)), "reset": .bool(reset)],
                              summary: "\(reset ? "reset" : "deleted") stack variable at \(hex(o)) in \(s.program.label(for: f))")
        },
    ]
}
