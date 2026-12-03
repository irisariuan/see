public import SeeCore
public import SeeAnalysis
public import SeeLoaders
import Foundation

/// Decompiler backend for managed .NET methods (CIL). There is no SLEIGH processor for CIL and
/// IL bodies are labels, not native functions, so the `Decompiler` facade routes any address
/// that starts an IL body here whatever backend is selected (`CILBackend.methodStart`); native
/// code in mixed-mode assemblies still goes to Ghidra or See's native decompiler.
public final class CILBackend: DecompilerBackend, Sendable {
    public static let id = "cil"
    public let identifier = CILBackend.id
    public let displayName = ".NET CIL"
    let program: Program

    public init(program: Program) { self.program = program }

    /// The IL body start (method header address) of the managed method containing `address`.
    public static func methodStart(_ image: LoadedImage, containing address: Address) -> Address? {
        guard image.clr != nil, let row = image.managedIndex?.method(containing: address), let m = image.clr?.method(row) else { return nil }
        return image.managedAddress(m)
    }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        let clock = ContinuousClock.now
        let image = program.image
        guard let md = image.clr else {
            throw .capabilityUnavailable("the cil backend only decompiles managed .NET methods; this image has no CLI metadata")
        }
        guard let row = image.managedIndex?.method(containing: address), let m = md.method(row), image.managedAddress(m) == address else {
            throw .notFound("no managed IL method starts at \(address.hex)")
        }
        guard let body = image.cilBody(m) else { throw .notFound("\(md.methodName(m)) has no IL body") }
        options.progress?(.decompiling(instructions: body.code.count, blocks: 0))
        var writer = CILPseudocode(image: image, metadata: md, method: m, body: body, address: address)
        let (lines, warnings) = writer.run()
        options.progress?(.building)
        var deps = Set<Address>()
        for r in image.managedIndex?.references(from: row) ?? [] {
            if r.token >> 24 == 0x06, let callee = md.method(Int(r.token & 0xffffff)), let a = image.managedAddress(callee) { deps.insert(a) }
            if r.kind == .string, let a = image.userStringAddress(r.token) { deps.insert(a) }
        }
        let elapsed = ContinuousClock.now - clock
        return DecompiledFunction(address: address, name: md.methodName(m), backend: identifier, lines: lines, ir: nil, warnings: warnings,
                                  dependencies: deps.sorted(),
                                  elapsed: Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18)
    }
}
