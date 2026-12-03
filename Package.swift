// swift-tools-version: 6.2
import PackageDescription

/// Ghidra sources that are Java-bridge glue, standalone programs, or depend on GNU BFD.
/// See never builds them: the Java side is replaced by Swift.
let ghidraExcluded = [
    // Java IPC bridge (replaced by the CSeeGhidra bridge + Swift)
    "ghidra_arch.cc", "inject_ghidra.cc", "ghidra_translate.cc", "loadimage_ghidra.cc",
    "typegrp_ghidra.cc", "database_ghidra.cc", "ghidra_context.cc", "cpool_ghidra.cc",
    "ghidra_process.cc", "comment_ghidra.cc", "string_ghidra.cc", "signature_ghidra.cc",
    // SLEIGH compiler front end (built as the `sleighc` tool)
    "slgh_compile.cc", "slghparse.cc", "slghscan.cc",
    // Standalone programs / tests / GNU BFD users
    "consolemain.cc", "sleighexample.cc", "test.cc", "bfd_arch.cc", "loadimage_bfd.cc",
    "codedata.cc", "analyzesigs.cc",
]

let vendoredCxx: [CXXSetting] = [
    .unsafeFlags(["-w", "-fexceptions"]),
    // Debug builds get libc++'s debug hardening mode, which re-validates a whole red-black
    // tree on every std::set/std::map erase. Ghidra keeps its varnodes and ops in such trees,
    // so a 1,500-instruction function took 43 s instead of 0.3 s (docs/performance.md).
    // Keep the cheap bounds checks (fast mode) and drop the O(n) invariant checks.
    .unsafeFlags(["-U_LIBCPP_HARDENING_MODE", "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST"],
                 .when(configuration: .debug)),
]

let swiftSettings: [SwiftSetting] = [
    .enableUpcomingFeature("ExistentialAny"),
    .enableUpcomingFeature("InternalImportsByDefault"),
]

let package = Package(
    name: "See",
    platforms: [.macOS(.v26)],
    products: [
        .library(name: "SeeKit", targets: ["SeeTools"]),
        .library(name: "SeeUI", targets: ["SeeUI"]),
        .executable(name: "see", targets: ["see"]),
        .executable(name: "sleighc", targets: ["sleighc"]),
    ],
    dependencies: [
        .package(url: "https://github.com/modelcontextprotocol/swift-sdk.git", from: "0.12.1"),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.6.0"),
    ],
    targets: [
        // MARK: Native engine (vendored Ghidra C++ + See bridge, one C++ target)
        // The bridge and Ghidra must live in the same target: SwiftPM pre-links each C++
        // target into a merged object, which splits C++ type info across targets and breaks
        // dynamic_cast / exception catching between them.
        .target(
            name: "CSeeGhidra",
            path: "Sources/CSeeGhidra",
            exclude: ghidraExcluded.map { "ghidra/" + $0 },
            cxxSettings: vendoredCxx + [.headerSearchPath("ghidra")],
            linkerSettings: [.linkedLibrary("z")]
        ),
        // Native SLEIGH compiler (.slaspec -> .sla), self-contained source set.
        .executableTarget(
            name: "sleighc",
            path: "Vendor/ghidra/sleighc",
            cxxSettings: vendoredCxx + [.headerSearchPath("../../../Sources/CSeeGhidra/ghidra")],
            linkerSettings: [.linkedLibrary("z")]
        ),

        // MARK: Swift engine
        .target(name: "SeeCore", swiftSettings: swiftSettings),
        .target(name: "SeeTelemetry", swiftSettings: swiftSettings),
        .target(name: "SeeLoaders", dependencies: ["SeeCore", "SeeSleigh"], swiftSettings: swiftSettings),
        .target(
            name: "SeeSleigh",
            dependencies: ["SeeCore", "CSeeGhidra"],
            resources: [.copy("Processors")],
            swiftSettings: swiftSettings
        ),
        .target(name: "SeeAnalysis", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh"], swiftSettings: swiftSettings),
        .target(name: "SeeDecompiler", dependencies: ["SeeAnalysis", "SeeSleigh", "CSeeGhidra"], swiftSettings: swiftSettings),
        // MARK: M7 modules (each owned by one subsystem; SeeTools exposes them as tools)
        .target(name: "SeeEmulator", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeeSymbolic", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis", "SeeEmulator"], swiftSettings: swiftSettings),
        .target(name: "SeePatch", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeeSignatures", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeeDiff", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeeVT", dependencies: ["SeeCore", "SeeSleigh", "SeeAnalysis", "SeeDiff", "SeeTypes"], swiftSettings: swiftSettings),
        .target(name: "SeeSimilarity", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis", "SeeSignatures"], swiftSettings: swiftSettings),
        .target(name: "SeeTypes", dependencies: ["SeeCore", "SeeLoaders", "SeeSleigh", "SeeAnalysis", "SeeDecompiler", "CSeeGhidra"], swiftSettings: swiftSettings),
        .target(name: "SeeDWARF", dependencies: ["SeeCore", "SeeLoaders", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeePDB", dependencies: ["SeeCore", "SeeLoaders", "SeeAnalysis"], swiftSettings: swiftSettings),
        .target(name: "SeeDebugger", dependencies: ["SeeCore", "SeeLoaders", "SeeAnalysis"], swiftSettings: swiftSettings),
        // JavaScript analysis (docs/javascript.md): parser, beautifier, bundles, source maps, Electron IPC.
        .target(name: "SeeJS", swiftSettings: swiftSettings),
        .target(
            name: "SeeTools",
            dependencies: ["SeeCore", "SeeLoaders", "SeeAnalysis", "SeeDecompiler",
                           "SeeEmulator", "SeeSymbolic", "SeePatch", "SeeSignatures", "SeeDiff", "SeeVT", "SeeSimilarity", "SeeDebugger",
                           "SeeTypes", "SeeDWARF", "SeePDB", "SeeJS"],
            // The `see` Python package and runner for Python scripts and plugins (docs/python.md).
            resources: [.copy("Python")],
            swiftSettings: swiftSettings
        ),
        .target(
            name: "SeeMCP",
            dependencies: ["SeeTools", .product(name: "MCP", package: "swift-sdk")],
            swiftSettings: swiftSettings
        ),
        .target(name: "SeeUI", dependencies: ["SeeTools", "SeeMCP", "SeeTelemetry", "SeeJS"],
                swiftSettings: swiftSettings + [.defaultIsolation(MainActor.self)]),
        .executableTarget(
            name: "see",
            dependencies: [
                "SeeTools", "SeeMCP", "SeeSimilarity",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ],
            swiftSettings: swiftSettings
        ),

        // MARK: Tests
        .testTarget(name: "SeeTests", dependencies: ["SeeTools", "SeeMCP", "SeeUI", "SeeTelemetry"], swiftSettings: swiftSettings),
    ],
    cxxLanguageStandard: .cxx17
)
