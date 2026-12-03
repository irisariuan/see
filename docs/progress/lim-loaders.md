# lim-loaders progress (branch claude/lim-loaders-d88074)

Builds (`swift build`); tests pass: ELFTests, ELFRelocationGapTests, LoaderGapTests, DWARFTests,
PETests, PDBTests, PEMetadataTests.

## Done
- docs/elf.md: ET_REL GOT-relative types on all four machines (synthetic `.got` + GOT origin,
  `_GLOBAL_OFFSET_TABLE_`), AArch64 MOVW_*/LD_PREL_LO19/GOT_LD_PREL19/LD64_GOTPAGE_LO15, narrow
  types, TLS GD/LD/IE/descriptor relaxation (x86-64, i386, AArch64), indirect `bx/blx rN` via the
  constant tracker, `DT_ANDROID_RELR`. Remaining limitations documented with reasons.
- docs/pe.md: `PELoader.metadata` (Sources/SeeLoaders/PEMetadata.swift) — .rsrc (version, manifest,
  strings, message tables, icons), full load config (CFG tables, SEH, slots), bound/delay imports,
  TLS callbacks, certificates (listed), Rich header; CFG/SEH starts and slot symbols in the loader;
  ARM64EC/ARM64X metadata and alternate-ISA view via `architecture`; incremental-linking thunks;
  Windows no-return names; PDB names on open (`Workspace.applyPDB`, `SEE_PDB_AUTO=0`); `pe_info`
  tool and `see pe-info`.

## Not started
- docs/shared-cache.md: x86_64 stub/GOT discovery, slide info v1 and v4, ObjC preoptimised hash
  tables, list-of-lists protocols/properties/methods, mapping string/CFString constants from other
  images. Code: Sources/SeeLoaders/DyldSharedCache*.swift.
- docs/metadata.md (Swift): resilient class stubs, ELF `swift5_*` synthetic-fixture tests,
  punycode re-encoding, symbolic references to accessor functions. Code: Sources/SeeLoaders/SwiftMetadata*.swift.

## Next steps
1. Shared cache: add an x86_64 stub scan (`jmp [rip+GOT]`) beside the arm64 linear scan; decode
   slide info v1 (bitmap of 4 KiB pages) and v4 (arm64_32 delta chains); then ObjC items; tests with
   synthetic cache fixtures; update Limitations.
2. Swift metadata: items above, tests, update Limitations.
3. Shared files touched (watch at merge): Workspace.swift, see/main.swift, Analyzer.swift,
   ConstantTracker.swift, App/See.xcodeproj (regenerated).
