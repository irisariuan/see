public import SeeCore
public import SeeSleigh
public import SeeLoaders

/// Native AArch64 `NInstructionSource`: decodes and lifts straight from the image bytes, with no
/// SLEIGH engine. Returns nil for instructions it does not cover (pair it with SLEIGH through
/// `FallbackInstructionSource`).
public struct AArch64InstructionSource: NInstructionSource {
    public let registers: AArch64Registers
    public let image: LoadedImage
    public var arch: NArch { registers.arch }

    public init(image: LoadedImage, registers: AArch64Registers) {
        self.image = image
        self.registers = registers
    }

    public func instruction(at address: Address) -> Instruction? {
        guard address & 3 == 0, let b = image.bytes(at: address, count: 4) else { return nil }
        return Self.decode(UInt32(littleEndian: b.loadUnaligned(as: UInt32.self)), at: address, registers: registers)
    }

    public func registerName(_ v: Varnode) -> String? { registers.names[v] }
    public func userOpName(_ index: UInt64) -> String? { registers.userOpNames[index] }

    /// Decode and lift one instruction word; nil if not covered natively.
    public static func decode(_ word: UInt32, at address: Address, registers t: AArch64Registers) -> Instruction? {
        AArch64Decoder.decode(word, at: address, registers: t)
    }
}
