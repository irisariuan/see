import SeeCore
import SeeLoaders

extension BuiltinAnalyzers {
    public static let managedReferences = "managed-references"

    /// JVM and DEX bytecode refers to methods, fields and strings through constant-pool and
    /// table indices that SLEIGH p-code cannot follow. The loader resolved them
    /// (`ManagedMetadata.references`); this pass adds them as call, read, write and string
    /// references.
    static let managedRefs = AnalyzerDescriptor(
        id: managedReferences, name: "JVM/DEX references",
        summary: "Adds call, field read/write and string references from JVM and Dalvik bytecode (constant pool and DEX tables).",
        stage: .functions, priority: 900, formats: [.jvm, .dex],
        isApplicable: { $0.managed != nil }, supportsScope: true
    ) { ctx in
        guard let meta = ctx.image.managed else { return }
        var refs: [XRef] = []
        for m in meta.methods {
            guard let a = m.address, ctx.scope.contains(a) else { continue }
            if ctx.isCancelled { return }
            for r in meta.references(of: m) {
                let kind: XRefKind = switch r.kind {
                case .call: .call
                case .read: .read
                case .write: .write
                case .string, .type: .addressOf
                }
                refs.append(XRef(from: r.from, to: r.to, kind: kind))
            }
        }
        ctx.addReferences(refs)
        ctx.note("\(refs.count) references from \(meta.methods.count) methods")
    }
}
