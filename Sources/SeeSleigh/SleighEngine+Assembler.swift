public import SeeCore
import CSeeGhidra

/// Fixed bits of one root-table constructor (SLEIGH's own encoding tables), used by the
/// fallback assembler in SeePatch to seed its search for an encoding.
public struct SleighPattern: Sendable, Hashable {
    public var constructor: UInt32
    public var mask: [UInt8]
    public var value: [UInt8]
    public var contextMask: [UInt8]
    public var contextValue: [UInt8]
    /// Literal mnemonic pieces; `\u{1}` marks a piece printed by an operand (wildcard). Empty
    /// when a subtable prints the whole mnemonic.
    public var mnemonic: String
    public var length: Int { mask.count }
}

extension SleighEngine {
    /// Every (pattern, constructor) pair of the root `instruction` table.
    public func rootPatterns() -> [SleighPattern] {
        let total = Int(see_asm_patterns(handle, nil, 0))
        guard total > 0 else { return [] }
        var buf = [see_asm_pattern](repeating: see_asm_pattern(), count: total)
        let n = Int(see_asm_patterns(handle, &buf, Int32(total)))
        return buf.prefix(min(n, total)).map { p in
            var q = p
            func bytes<T>(_ t: inout T, _ count: Int32) -> [UInt8] {
                withUnsafeBytes(of: &t) { Array($0.prefix(Int(max(0, min(16, count))))) }
            }
            let mnem = withUnsafeBytes(of: &q.mnemonic) { raw in
                String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
            }
            return SleighPattern(constructor: p.ctor, mask: bytes(&q.mask, p.length), value: bytes(&q.value, p.length),
                                 contextMask: bytes(&q.cmask, p.context_length), contextValue: bytes(&q.cvalue, p.context_length),
                                 mnemonic: mnem)
        }
    }

    /// Context register bytes at `address` (same layout as `SleighPattern.contextMask`).
    public func contextBytes(at address: Address) -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: 64)
        let n = Int(see_context_bytes(handle, address, &buf, 64))
        return Array(buf.prefix(max(0, n)))
    }

    /// Drop the cached parse at `address`; call after changing the bytes there.
    public func forgetDecode(at address: Address) { see_decode_forget(handle, address) }

    /// Text-only decode (no p-code): (length, mnemonic, operands), or nil when the bytes do not
    /// form an instruction. Re-reads memory on every call (the parse cache entry is dropped).
    public func decodeText(at address: Address) -> (length: Int, mnemonic: String, operands: String)? {
        see_decode_forget(handle, address)
        var insn = see_insn()
        let st = see_decode(handle, address, UInt32(SEE_DECODE_TEXT), &insn)
        guard st == SEE_DECODE_OK, insn.length > 0, let m = insn.mnemonic, let o = insn.operands else { return nil }
        return (Int(insn.length), String(cString: m), String(cString: o))
    }
}
