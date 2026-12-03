# lim-loaders progress (branch claude/lim-loaders-d88074)

Builds (`swift build`). Tests pass: ELFTests, ELFRelocationGapTests, LoaderGapTests, DWARFTests,
PETests, PDBTests, PEMetadataTests, SharedCacheTests, SharedCacheGapTests, MetadataTests,
SwiftMetadataGapTests, ObjCStubTests.

## Done
- docs/elf.md:
  - ET_REL GOT-relative types on all four machines (synthetic `.got` + GOT origin,
    `_GLOBAL_OFFSET_TABLE_`).
  - AArch64 MOVW_*, LD_PREL_LO19, GOT_LD_PREL19 and LD64_GOTPAGE_LO15; narrow types.
  - TLS GD/LD/IE/descriptor relaxation (x86-64, i386, AArch64).
  - Indirect `bx/blx rN` via the constant tracker; `DT_ANDROID_RELR`.
- docs/pe.md:
  - .rsrc, the full load config, bound/delay imports, TLS callbacks, certificates (listed only),
    Rich header.
  - CFG/SEH starts and slot symbols; ARM64EC/ARM64X views; incremental-linking thunks.
  - Windows no-return names; PDB names on open; `pe_info` / `see pe-info`.
- docs/shared-cache.md:
  - Slide info v1 and v4, including 4-byte pointer rewrite for 32-bit caches.
  - x86_64 stub/GOT/lea scan.
  - Preoptimised ObjC selector, class and protocol tables (`objcPreoptimized*`,
    `cache_objc_lookup` tool).
  - List-of-lists protocols and properties; class and category properties.
  - C strings, CFStrings and exported string variables from other images mapped as
    `__CACHE_CSTR*`, `__CACHE_CFSTR*` and `__CACHE_CONST*`.
- docs/metadata.md:
  - ELF `swift5_*` covered by a synthetic relocatable object test.
  - Accessor-function (0x09) and extended-existential (0x0a/0x0b) symbolic references.
  - Resilient superclass names and ObjC resilient class stubs (compiled library-evolution
    fixture).
  - Punycode identifiers (`SwiftPunycode`).

## Remaining (documented in each Limitations section)
- ELF: ARM traditional TLS (needs GOT bytes the synthetic GOT lacks); bx/blx only for same-block
  constants.
- PE: COFF objects stay in COFFLoader, ARMNT Thumb-only, one ISA per hybrid load, Authenticode
  is not verified.
- Shared cache:
  - The x86_64 scan is byte-wise (keeps only exported targets).
  - v1, v4 and x86_64 are tested on synthetic bytes only.
  - No ObjC metadata for 32-bit caches; non-string foreign data is not mapped.
- Swift: absolute symbolic references (0x18-0x1f); canonical prespecialisations and global
  actor records are not decoded.

## Shared files touched (watch at merge)
Workspace.swift, see/main.swift, Analyzer.swift, ConstantTracker.swift,
Tests/SeeTests/ELFTests.swift (fixture), Tools+SharedCache.swift, App/See.xcodeproj (regenerated).
