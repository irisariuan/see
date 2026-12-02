public import SeeCore
public import SeeAnalysis
import SeeLoaders
import Foundation

/// Decompiler backend for managed bytecode (JVM class files and JARs, Android DEX and APKs).
/// Ghidra's C++ decompiler cannot run JVM or Dalvik p-code without the Java side of Ghidra
/// (constant pool and dynamic p-code injection), so See renders these methods itself as
/// Java-like pseudocode (JVMPseudocode, DalvikPseudocode).
public final class ManagedBackend: DecompilerBackend, Sendable {
    public static let id = "managed"
    public let identifier = ManagedBackend.id
    public let displayName = "JVM / Dalvik bytecode"
    let program: Program

    public init(program: Program) { self.program = program }

    public func decompile(function address: Address, options: DecompileOptions) throws(SeeError) -> DecompiledFunction {
        let clock = ContinuousClock.now
        guard let meta = program.image.managed else {
            throw .capabilityUnavailable("the managed backend only decompiles JVM and DEX code; this is a \(program.image.format.rawValue) image")
        }
        guard let index = meta.methodIndex(at: address) else {
            throw .notFound("no JVM/DEX method starts at \(address.hex)")
        }
        let m = meta.methods[index]
        options.progress?(.decompiling(instructions: m.size, blocks: 0))
        let unit = meta.units[m.unit]
        var lines: [CodeLine] = []
        var warnings: [String] = []
        if let cf = unit.classFile, let code = meta.jvmCode(m) {
            (lines, warnings) = JVMPseudocode(meta: meta, method: m, cf: cf, code: code, base: address).run()
        } else if let dex = unit.dex, let code = meta.dexCode(m) {
            (lines, warnings) = DalvikPseudocode(meta: meta, method: m, dex: dex, code: code, base: address).run()
        } else {
            throw .notFound("\(m.fullName) has no code")
        }
        options.progress?(.building)
        let deps = meta.references(of: m).map(\.to)
        let elapsed = ContinuousClock.now - clock
        return DecompiledFunction(address: address, name: m.fullName, backend: identifier, lines: lines, ir: nil, warnings: warnings,
                                  dependencies: Array(Set(deps)).sorted(),
                                  elapsed: Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18)
    }
}
