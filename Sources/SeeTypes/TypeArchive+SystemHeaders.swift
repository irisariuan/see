public import SeeCore

extension TypeArchive {
    /// What the loaded SDK type libraries came from: the system headers they were generated
    /// from, and the type and function names they define. Code that writes C (the C export)
    /// includes these headers instead of declaring the same names again.
    public struct SystemHeaderCoverage: Sendable {
        public var headers: [String] = []
        public var types: Set<String> = []
        public var functions: Set<String> = []
    }

    public func systemHeaderCoverage() -> SystemHeaderCoverage {
        var out = SystemHeaderCoverage()
        for lib in loadedLibraries {
            guard let recipe = TypeLibraryCatalog.shared.entry(named: lib.name)?.recipe, recipe.useSDK else { continue }
            for line in recipe.source.split(separator: "\n") where line.hasPrefix("#include <") {
                let h = String(line.dropFirst("#include <".count).prefix { $0 != ">" })
                if !h.isEmpty, !out.headers.contains(h) { out.headers.append(h) }
            }
            out.types.formUnion(lib.types.keys)
            out.functions.formUnion(lib.functions.keys)
        }
        return out
    }
}
