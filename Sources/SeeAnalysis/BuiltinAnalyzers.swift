import SeeCore
import SeeLoaders
import Foundation

/// The auto-analysis passes that ship with See, as registry entries. With every one enabled and
/// default options, a full run is the original fixed pipeline (same functions, references,
/// strings, names and commit order: `see bench` fingerprints are unchanged).
///
/// Ids are stable: they appear in project files, tool arguments and CLI flags.
public enum BuiltinAnalyzers {
    public static let symbols = "symbols"
    public static let objcMethods = "objc-methods"
    public static let metadataNames = "metadata-names"
    public static let languageRuntimes = "language-runtimes"
    public static let cxxRTTI = "cxx-rtti"
    public static let entryPoints = "entry-points"
    public static let functionStarts = "function-starts"
    public static let objcBlocks = "objc-blocks"
    public static let imports = "imports"
    public static let objcStubs = "objc-stubs"
    public static let disassembly = "disassembly"
    public static let constantReferences = "constant-references"
    public static let noReturn = "noreturn"
    public static let strings = "strings"

    static var all: [AnalyzerDescriptor] {
        [symbolTable, objcMethodNames, metadata, dotnet, languageRuntime, cxx, entries, starts, exceptionTables, blocks, importStubs, selectorStubs,
         recursiveDescent, constants, nonReturning, stringFinder, stackFrameAnalyzer, managedRefs, CryptoAnalysis.descriptor]
    }

    // MARK: Seeding

    static let symbolTable = AnalyzerDescriptor(
        id: symbols, name: "Symbol table",
        summary: "Names every symbol-table address and makes each code symbol a function entry.",
        stage: .seeding, priority: 100
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        for s in image.symbols where ctx.scope.contains(s.address) {
            let isCode = image.section(containing: s.address)?.kind == .code
            ctx.names[s.address] = NamedAddress(address: s.address, name: s.name, displayName: Demangler.displayName(s.name),
                                                source: .symbolTable, isFunction: isCode)
            if isCode { ctx.functionSeeds.insert(s.address) }
        }
    }

    static let objcMethodNames = AnalyzerDescriptor(
        id: objcMethods, name: "Objective-C methods",
        summary: "Names method implementations from Objective-C class metadata (-[Class selector]) and makes them functions.",
        stage: .seeding, priority: 200,
        isApplicable: { !$0.objc.classes.isEmpty }
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        for c in image.objc.classes {
            for m in c.methods where image.isExecutable(m.implementation) && ctx.scope.contains(m.implementation) {
                let n = c.displayName(m)
                if ctx.names[m.implementation]?.source != .symbolTable {
                    ctx.names[m.implementation] = NamedAddress(address: m.implementation, name: n, displayName: n, source: .objc, isFunction: true)
                }
                ctx.functionSeeds.insert(m.implementation)
            }
        }
    }

    static let metadata = AnalyzerDescriptor(
        id: metadataNames, name: "Swift metadata",
        summary: "Names Swift type descriptors, metadata accessors, vtable and witness implementations; never replaces symbol names.",
        stage: .seeding, priority: 300,
        isApplicable: { !$0.swift.isEmpty || $0.objc.classes.contains { $0.swiftName != nil } }
    ) { ctx in
        ctx.seedingRan = true
        MetadataNaming.seed(image: ctx.image, names: &ctx.names, functionSeeds: &ctx.functionSeeds)
    }

    static let languageRuntime = AnalyzerDescriptor(
        id: languageRuntimes, name: "Go and Rust runtimes",
        summary: "Names Go functions, types, itabs and runtime tables from pclntab/moduledata and seeds their functions; Go and Rust ptr+len strings are found by the strings analyzer.",
        stage: .seeding, priority: 350,
        isApplicable: { $0.isGo || RustMetadata.isLikelyRust($0) }
    ) { ctx in
        ctx.seedingRan = true
        LanguageRecovery.seed(image: ctx.image, names: &ctx.names, functionSeeds: &ctx.functionSeeds)
    }

    static let cxx = AnalyzerDescriptor(
        id: cxxRTTI, name: "C++ RTTI and vtables",
        summary: "Names Itanium and MSVC RTTI objects, vtables and virtual functions, and seeds the virtual functions.",
        stage: .seeding, priority: 360
    ) { ctx in
        ctx.seedingRan = true
        CXXNaming.seed(image: ctx.image, names: &ctx.names, functionSeeds: &ctx.functionSeeds)
    }

    static let entries = AnalyzerDescriptor(
        id: entryPoints, name: "Entry points",
        summary: "Makes the image's entry points (main, initializers, exports marked as entries) functions.",
        stage: .seeding, priority: 400
    ) { ctx in
        ctx.seedingRan = true
        for e in ctx.image.entryPoints where ctx.scope.contains(e.address) {
            if ctx.names[e.address] == nil { ctx.names[e.address] = NamedAddress(address: e.address, name: e.name, displayName: e.name, source: .entry, isFunction: true) }
            ctx.functionSeeds.insert(e.address)
        }
    }

    static let starts = AnalyzerDescriptor(
        id: functionStarts, name: "Function starts",
        summary: "Makes every address in the image's function-start table (LC_FUNCTION_STARTS, unwind info) a function.",
        stage: .seeding, priority: 500,
        isApplicable: { !$0.functionStarts.isEmpty }
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        ctx.functionSeeds.formUnion(image.functionStarts.filter { image.isExecutable($0) && ctx.scope.contains($0) })
    }

    static let blocks = AnalyzerDescriptor(
        id: objcBlocks, name: "Blocks",
        summary: "Finds Objective-C/C blocks: global block literals seed their invoke functions, stack blocks found by descent seed one more round, and invoke functions, descriptors and literals get clang's names.",
        stage: .seeding, priority: 600
    ) { ctx in
        ctx.seedingRan = true
        let literals = Blocks.seed(image: ctx.image, functionSeeds: &ctx.functionSeeds)
        ctx.onDescentSettled.append { ctx in
            Array(Blocks.stackBlockInvokes(image: ctx.image, results: ctx.results.values))
        }
        ctx.onDescentFinished.append { ctx in
            Blocks.name(program: ctx.program, globals: literals, results: ctx.results)
        }
    }

    static let importStubs = AnalyzerDescriptor(
        id: imports, name: "Imports",
        summary: "Turns import stubs into named pseudo-functions and names import pointer slots.",
        stage: .seeding, priority: 700,
        isApplicable: { !$0.imports.isEmpty },
        options: [.bool("noreturn-imports", "Known non-returning imports", default: true,
                        "Mark stubs of exit, abort, __stack_chk_fail, objc_exception_throw and similar as non-returning, so code after calls to them is not disassembled.")]
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        let markNoReturn = ctx.bool("noreturn-imports")
        for imp in image.imports where ctx.scope.contains(imp.address) {
            // ELF symbol versions (`puts@GLIBC_2.2.5`) stay in the import's name; the function's
            // import name and display name drop them so prototypes and decompiled calls use `puts`.
            let base = ELFSymbolVersion.baseName(imp.name)
            let display = Demangler.displayName(base)
            switch imp.site {
            case .stub:
                ctx.names[imp.address] = NamedAddress(address: imp.address, name: imp.name, displayName: display, source: .importStub, isFunction: true)
                ctx.stubAddresses.insert(imp.address)
                let len = image.sections.first { $0.range.contains(imp.address) }.map { Int($0.reserved2) } ?? 4
                ctx.stubFunctions.append(FunctionInfo(address: imp.address, kind: .importStub,
                                                      blocks: [BasicBlock(start: imp.address, lengths: ctx.analyzer.lengthsForStub(len), successors: [])],
                                                      callees: [], isNoReturn: markNoReturn && Analyzer.isNoReturn(importName: imp.name),
                                                      hasIndirectJumps: true, importName: base))
            case .pointer:
                if ctx.names[imp.address] == nil {
                    ctx.names[imp.address] = NamedAddress(address: imp.address, name: "ptr_" + imp.name, displayName: "→" + display,
                                                          source: .importStub, isFunction: false)
                }
            }
        }
    }

    static let selectorStubs = AnalyzerDescriptor(
        id: objcStubs, name: "Objective-C selector stubs",
        summary: "Names objc_msgSend$selector stubs and makes them functions; names selector and class reference slots.",
        stage: .seeding, priority: 800,
        formats: [.machO]
    ) { ctx in
        ctx.seedingRan = true
        let image = ctx.image
        // "objc_msgSend$sel" (the linker's own name) unless the symbol table has one.
        for stub in ObjCStubs.scan(image) where ctx.scope.contains(stub.address) {
            if ctx.names[stub.address] == nil {
                ctx.names[stub.address] = NamedAddress(address: stub.address, name: stub.name, displayName: stub.name, source: .objc, isFunction: true)
            }
            ctx.functionSeeds.insert(stub.address)
        }
        for (slot, sel) in image.objc.selectorRefs where ctx.names[slot] == nil && ctx.scope.contains(slot) {
            ctx.names[slot] = NamedAddress(address: slot, name: "selRef_" + sel, displayName: "@selector(\(sel))", source: .objc, isFunction: false)
        }
        for (slot, cls) in image.objc.classRefs where ctx.names[slot] == nil && ctx.scope.contains(slot) {
            ctx.names[slot] = NamedAddress(address: slot, name: "classRef_" + cls, displayName: "&OBJC_CLASS_\(cls)", source: .objc, isFunction: false)
        }
    }

    // MARK: Disassembly

    static let recursiveDescent = AnalyzerDescriptor(
        id: disassembly, name: "Disassembly (recursive descent)",
        summary: "Follows control flow from every entry point in parallel rounds, creating functions, basic blocks, call and jump references. On a selection it re-disassembles the functions there.",
        stage: .disassembly, priority: 100,
        options: [
            .int("max-instructions", "Instructions per function", default: 100_000, range: 1_000...10_000_000,
                 "Stop following a function's control flow after this many instructions."),
            .int("max-rounds", "Discovery rounds", default: 64, range: 1...1_000,
                 "Rounds of call-target discovery (each round disassembles the functions the previous one called)."),
        ],
        supportsScope: true
    ) { ctx in
        ctx.descentConfig.maxInstructions = ctx.int("max-instructions")
        ctx.descentConfig.maxRounds = ctx.int("max-rounds")
        ctx.descentConfig.constantReferences = ctx.runs(constantReferences)
        ctx.analyzer.descend(ctx, seeds: ctx.functionSeeds.sorted())
    }

    static let constants = AnalyzerDescriptor(
        id: constantReferences, name: "Constant references",
        summary: "Tracks constants through registers (adrp/add, lea, literal pools) during disassembly and records the data and code addresses they form as references.",
        stage: .disassembly, priority: 200, after: [disassembly],
        supportsScope: true
    ) { ctx in
        // Fused into recursive descent for speed: when `disassembly` ran in this run it already
        // recorded these references. Alone (one-shot), it re-disassembles the functions in scope.
        guard !ctx.descended else { return }
        ctx.descentConfig.constantReferences = true
        ctx.analyzer.redescendExisting(ctx)
    }

    // MARK: Function analysis

    static let nonReturning = AnalyzerDescriptor(
        id: noReturn, name: "Non-returning functions",
        summary: "Marks functions with no reachable return or tail exit as non-returning and re-disassembles their callers, so code after such calls is not treated as reachable.",
        stage: .functions, priority: 100,
        options: [.int("iterations", "Propagation passes", default: 4, range: 1...32,
                       "How many times newly non-returning functions are propagated to their callers.")],
        supportsScope: true
    ) { ctx in
        ctx.analyzer.propagateNoReturn(ctx, iterations: ctx.int("iterations"))
    }

    // MARK: Data

    static let stringFinder = AnalyzerDescriptor(
        id: strings, name: "Strings",
        summary: "Finds C strings, Objective-C name strings, CFString constants, UTF-16 literals and printable runs in read-only data, and labels them.",
        stage: .data, priority: 100,
        options: [
            .bool("const-data", "Search read-only data", default: true, "Also accept printable runs in __const / .rodata sections."),
            .int("min-data-length", "Shortest string in read-only data", default: 5, range: 1...256,
                 "Minimum length of a printable run in read-only data (string sections accept any length)."),
            .bool("utf16", "UTF-16 literals", default: true, "Read __ustring UTF-16 literals."),
            .bool("cfstrings", "CFString constants", default: true, "Read __cfstring constant string objects."),
        ],
        supportsScope: true
    ) { ctx in
        let image = ctx.image
        var config = StringFinder.Config()
        config.scanConstData = ctx.bool("const-data")
        config.dataMinLength = ctx.int("min-data-length")
        config.utf16 = ctx.bool("utf16")
        config.cfStrings = ctx.bool("cfstrings")
        var found = Trace.interval("analysis.strings") {
            LanguageRecovery.strings(image: image, refs: ctx.references, found: StringFinder.find(in: image, config: config))
        }
        if !ctx.scope.isProgram { found = found.filter { ctx.scope.contains($0.address) } }
        let labels = StringFinder.labels(for: found)
        var named: [NamedAddress] = []
        named.reserveCapacity(found.count)
        for (s, l) in zip(found, labels) { named.append(NamedAddress(address: s.address, name: l, displayName: l, source: .auto, isFunction: false)) }
        if ctx.scope.isProgram { ctx.program.commitStrings(found) } else { ctx.program.replaceStrings(in: ctx.scope, with: found) }
        ctx.program.addAutoNames(named)
    }
}
