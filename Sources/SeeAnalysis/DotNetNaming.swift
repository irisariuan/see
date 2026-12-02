import SeeCore
import SeeLoaders

extension BuiltinAnalyzers {
    public static let dotnetMetadata = "dotnet-metadata"

    /// .NET assemblies: labels each managed method body `Namespace.Type::Method(params)` (CIL is
    /// not decoded as native code, so IL bodies stay labels, not functions) and seeds the native
    /// methods of mixed-mode (C++/CLI) assemblies as functions.
    static let dotnet = AnalyzerDescriptor(
        id: dotnetMetadata, name: ".NET metadata",
        summary: "Names managed method bodies from CLI metadata and seeds native methods of mixed-mode assemblies; never replaces symbol names.",
        stage: .seeding, priority: 320,
        isApplicable: { $0.clr != nil }
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        guard let md = image.clr else { return }
        for m in md.methods {
            guard let a = image.managedAddress(m), ctx.scope.contains(a) else { continue }
            let name = md.methodName(m)
            if m.isNative, image.isExecutable(a) {
                ctx.functionSeeds.insert(a)
                if let old = ctx.names[a], old.source == .symbolTable || old.source == .user { continue }
                ctx.names[a] = NamedAddress(address: a, name: name, displayName: name, source: .auto, isFunction: true)
            } else if m.isIL, ctx.names[a] == nil {
                ctx.names[a] = NamedAddress(address: a, name: name, displayName: name, source: .auto, isFunction: false)
            }
        }
        // Program xrefs for managed references that land in this image: calls and ldftn to local
        // method bodies, ldstr to the string's #US heap entry. Everything else (MemberRefs into
        // other assemblies, fields) is in the managed index (dotnet_xrefs).
        guard let index = image.managedIndex else { return }
        var refs: [XRef] = []
        for r in index.references where ctx.scope.contains(r.address) {
            switch r.kind {
            case .call, .function:
                guard r.token >> 24 == 0x06, let callee = md.method(Int(r.token & 0xffffff)), let to = image.managedAddress(callee) else { continue }
                refs.append(XRef(from: r.address, to: to, kind: r.kind == .call ? .call : .addressOf))
            case .string:
                if let to = image.userStringAddress(r.token) { refs.append(XRef(from: r.address, to: to, kind: .read)) }
            default: continue
            }
        }
        ctx.addReferences(refs)
    }
}
