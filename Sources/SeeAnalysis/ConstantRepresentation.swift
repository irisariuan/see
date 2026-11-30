public import SeeCore

/// Which integer representation to display for one pseudocode literal.
public enum ConstantRepresentation: String, CaseIterable, Codable, Sendable {
    case hexadecimal, binary, decimal, signed32, unsigned32, signed64, unsigned64
}

/// Identifies an occurrence in a function's unformatted decompiler output.
public struct ConstantSite: Hashable, Codable, Sendable {
    public var backend: String
    public var instruction: Address?
    public var literal: String
    public var occurrence: Int

    public init(backend: String, instruction: Address?, literal: String, occurrence: Int) {
        self.backend = backend
        self.instruction = instruction
        self.literal = literal
        self.occurrence = occurrence
    }
}
