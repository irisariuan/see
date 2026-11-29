import CSeeGhidra

/// A named register and the register-space varnode that holds it.
public struct RegisterInfo: Sendable, Hashable {
    public var name: String
    public var varnode: Varnode
}

extension SleighEngine {
    /// Register varnode by exact SLEIGH name ("x0", "RAX"). See `RegisterFile` for
    /// case-insensitive lookup.
    public func registerVarnode(named name: String) -> Varnode? {
        var v = see_varnode()
        guard see_arch_register_lookup(handle, name, &v) == 0 else { return nil }
        return Varnode(space: v.space, offset: v.offset, size: v.size)
    }

    /// Every named register of the language (includes sub-registers such as w0 inside x0).
    public func allRegisters() -> [RegisterInfo] {
        guard let p = see_arch_register_list(handle) else { return [] }
        defer { see_free(p) }
        var out: [RegisterInfo] = []
        for line in String(cString: p).split(separator: "\n") {
            let f = line.split(separator: "\t")
            guard f.count == 4, let sp = Int32(f[1]), let off = UInt64(f[2]), let sz = Int32(f[3]) else { continue }
            out.append(RegisterInfo(name: String(f[0]), varnode: Varnode(space: sp, offset: off, size: sz)))
        }
        return out
    }

    /// The value LOAD/STORE ops carry in their first (constant) input to select this space.
    public func spaceID(_ index: Int32) -> UInt64 { see_arch_space_id(handle, index) }

    /// Name of a user-defined p-code op (the constant in CALLOTHER's first input).
    public func userOpName(_ index: UInt64) -> String? {
        guard index <= UInt64(UInt32.max), let p = see_arch_userop_name(handle, UInt32(index)) else { return nil }
        return String(cString: p)
    }

    /// Stack pointer register from the compiler spec.
    public var stackPointerVarnode: Varnode? {
        var v = see_varnode()
        guard see_arch_stack_pointer(handle, &v) == 0 else { return nil }
        return Varnode(space: v.space, offset: v.offset, size: v.size)
    }

    /// Return-address storage from the compiler spec: a register (AArch64 x30), or a varnode in
    /// the stack (spacebase) space at offset 0 (x86: the slot `[sp]` on entry).
    public var returnAddressVarnode: Varnode? {
        var v = see_varnode()
        guard see_arch_return_address(handle, &v) == 0 else { return nil }
        return Varnode(space: v.space, offset: v.offset, size: v.size)
    }
}
