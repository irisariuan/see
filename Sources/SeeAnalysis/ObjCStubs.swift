public import SeeCore
public import SeeLoaders

/// Objective-C selector stubs (`__TEXT,__objc_stubs`, arm64). The linker emits one stub per
/// selector; each loads the selector into x1 and jumps to `objc_msgSend`, so a call to the
/// stub is `[x0 selector:x2 …]`:
///
///     adrp x1, selrefs@PAGE ; ldr x1, [x1, selrefs@PAGEOFF]     ; both forms
///     adrp x16, _objc_msgSend@GOTPAGE ; ldr x16, [...] ; br x16  ; "fast": 32 bytes, padded
///     b _objc_msgSend                                            ; "small": 12 bytes
public enum ObjCStubs {
    public static let sectionName = "__objc_stubs"
    /// Name prefix the linker gives these stubs in unstripped binaries.
    public static let namePrefix = "objc_msgSend$"

    public struct Stub: Sendable, Hashable {
        public var address: Address
        public var selector: String
        public var size: Int
        /// Linker-style name, e.g. "objc_msgSend$readPackageAtPath:".
        public var name: String { ObjCStubs.namePrefix + selector }
        /// Number of arguments after the receiver (one per colon).
        public var argumentCount: Int { selector.reduce(0) { $1 == ":" ? $0 + 1 : $0 } }
    }

    /// Every selector stub in the image (empty for non-arm64 images or without the section).
    public static func scan(_ image: LoadedImage) -> [Stub] {
        guard image.architecture == .arm64 || image.architecture == .arm64e else { return [] }
        var out: [Stub] = []
        for sec in image.sections where sec.name == sectionName {
            var a = sec.address
            let end = sec.address + sec.size
            while a + 12 <= end {
                if let s = stub(at: a, in: image) {
                    out.append(s)
                    a += UInt64(s.size)
                } else {
                    a += 4
                }
            }
        }
        return out
    }

    /// The stub starting at `address`, if there is one.
    public static func stub(at address: Address, in image: LoadedImage) -> Stub? {
        guard image.architecture == .arm64 || image.architecture == .arm64e,
              image.section(containing: address)?.name == sectionName,
              let i0 = image.readInteger(UInt32.self, at: address),
              let i1 = image.readInteger(UInt32.self, at: address + 4),
              let page = adrpTarget(i0, pc: address, register: 1),
              let offset = ldrOffset(i1, register: 1),
              let selector = image.objc.selectorRefs[page &+ offset]
        else { return nil }
        let i2 = image.readInteger(UInt32.self, at: address + 8) ?? 0
        let size = i2 & 0xFC00_0000 == 0x1400_0000 ? 12 : 32   // `b` → small stub
        return Stub(address: address, selector: selector, size: size)
    }

    /// Page address of `adrp xN, page` when `insn` is one targeting `register`.
    static func adrpTarget(_ insn: UInt32, pc: Address, register: UInt32) -> Address? {
        guard insn & 0x9F00_0000 == 0x9000_0000, insn & 31 == register else { return nil }
        let immlo = UInt64((insn >> 29) & 3)
        let immhi = UInt64((insn >> 5) & 0x7FFFF)
        let imm = Int64(bitPattern: (immhi << 2 | immlo) << 43) >> 31   // sign-extend 21 bits, ×4096
        return (pc & ~0xFFF) &+ UInt64(bitPattern: imm)
    }

    /// Offset of `ldr xN, [xN, #off]` (64-bit, unsigned offset) when `insn` is one for `register`.
    static func ldrOffset(_ insn: UInt32, register: UInt32) -> UInt64? {
        guard insn & 0xFFC0_0000 == 0xF940_0000, insn & 31 == register, (insn >> 5) & 31 == register else { return nil }
        return UInt64((insn >> 10) & 0xFFF) * 8
    }
}
