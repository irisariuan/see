# ELF loader

`Sources/SeeLoaders/ELFLoader.swift` (+ `ELFDynamic.swift`, `ELFUnwind.swift`) loads ELF files into the
same `LoadedImage` the Mach-O loader produces, so analysis, the decompiler, the tools, the CLI and
the UI work unchanged. `Loader.load` dispatches to it on the `\x7fELF` magic.

## Supported input

| | |
|---|---|
| Classes | ELF32, ELF64 (extended section/program header numbering) |
| Byte order | Headers are parsed in either order. Supported machines must be little-endian (big-endian AArch64/ARM are rejected with `unsupported`, naming the machine). |
| Machines | x86-64 (`EM_X86_64`), x86/i386 (`EM_386`), AArch64 (`EM_AARCH64`), 32-bit ARM (`EM_ARM`) |
| Types | `ET_EXEC`, `ET_DYN` (PIE and shared objects), `ET_REL` (objects), `ET_CORE` (segments only) |

Other machines fail with a factual error, e.g.
`ELF machine RISC-V (e_machine 243) is not supported. See loads x86-64, x86 (i386), AArch64 and 32-bit ARM ELF files.`
x32 (ELF32 x86-64) and AArch64 ILP32 are rejected the same way.

## What is extracted

- **Segments**: one per `PT_LOAD`, named `LOAD0`, `LOAD1`, …, with `r/w/x` from `p_flags`;
  `vmsize = p_memsz` so `.bss` tails are zero-fill. File sizes are clamped to the file.
- **Sections**: allocated sections only (they have addresses), mapped to `Section.Kind` like Mach-O:
  executable → `code`; `.plt`, `.plt.sec`, `.plt.got`, `.iplt` → `symbolStubs` (with `reserved2` = entry
  size, which analysis uses as the stub length); `.got` → `nonLazyPointers`; `.got.plt` → `lazyPointers`;
  `SHT_NOBITS` → `zeroFill`; `SHF_STRINGS` → `cstrings`; `.rodata*` and other read-only data →
  `constData`; writable → `data`; loader metadata (`.dynsym`, `.rela.*`, `.eh_frame`, notes…) → `other`.
  `.tbss` and empty sections are skipped and overlaps clipped (lookups binary-search sections).
  Without section headers (sstrip'ed files) one synthetic section per segment (`code`/`rodata`/`data`/`bss`)
  is created. `ELFLoader.fileSections(of:)` returns every section header, including non-allocated
  `.debug_*`, `.symtab`, `.comment` (for DWARF and other consumers).
- **Symbols**: `.symtab` and `.dynsym` (merged, de-duplicated by name+address). `STT_FUNC`/`STT_GNU_IFUNC`
  → function, `STT_OBJECT`/`STT_TLS`/`STT_COMMON` → data, `STT_NOTYPE` → function when in an executable
  section. Exported = global/weak/unique binding with default or protected visibility. Sizes are kept.
  Section/file symbols and ARM/AArch64 mapping symbols (`$a`, `$t`, `$d`, `$x`) are dropped. The Thumb
  bit is cleared from ARM function addresses. Without section headers `.dynsym` is found through
  `DT_SYMTAB`, sized by `DT_HASH` or `DT_GNU_HASH`. Names are stored as in the file (no leading underscore).
- **Libraries**: `DT_NEEDED`, in order. Imports are attributed to a library through symbol versioning
  (`.gnu.version` + `.gnu.version_r`); when there is exactly one `DT_NEEDED`, everything is attributed to it.
- **Relocations → fixups** (dynamic tables `DT_RELA`/`DT_REL`/`DT_JMPREL`/`DT_RELR`; static
  executables fall back to allocated `SHT_RELA`/`SHT_REL`/`SHT_RELR` sections):

  | Kind | x86-64 | i386 | AArch64 | ARM | Result |
  |---|---|---|---|---|---|
  | RELATIVE | 8 | 8 | 1027 | 23 | `.rebase(B + A)` |
  | IRELATIVE | 37 | 42 | 1032 | 160 | `.rebase(resolver)` |
  | GLOB_DAT | 6 | 6 | 1025 | 21 | `.bind` + pointer `ImportRef` (or `.rebase` when defined locally) |
  | JUMP_SLOT | 7 | 7 | 1026 | 22 | `.bind` + pointer `ImportRef` (or `.rebase`) |
  | ABS64/32 | 1 | 1 | 257 | 2 | `.bind(addend)` or `.rebase(S + A)` |
  | COPY | 5 | 5 | 1024 | 20 | adds a data symbol for the copied object |
  | RELR | — | — | — | — | `.rebase(in-place + B)` |

  REL addends are read in place. `pointer(at:)` therefore resolves PIE pointers whose in-place value is 0.
- **PLT stubs → stub `ImportRef`s** named by symbol: each entry is decoded to find its GOT slot, then
  matched against the JUMP_SLOT/GLOB_DAT slots:
  - x86-64: `jmp [rip+disp]` with optional `bnd`/`endbr64` (`.plt`, `.plt.sec`, `.plt.got`, IBT layouts);
  - i386: `jmp [abs32]` (non-PIC) and `jmp [ebx+disp]` (PIC, relative to `DT_PLTGOT`), optional `endbr32`;
  - AArch64: `adrp x16; ldr x17, [x16, #off]` (optional leading `bti`);
  - ARM: `add ip, pc, #…; add ip, ip, #…; ldr pc, [ip, #…]!` and the long `ldr ip, [pc]; add ip, ip, pc` form.

  Without section headers the PLT is located from the lazy-binding values its GOT slots initially hold
  (x86: entry+6, ARM/AArch64: PLT0), with a bounded scan of executable segments as a last resort.
  Stubs are only created for undefined symbols (locally defined ones get rebase fixups instead).
- **Entry points**: `e_entry` (`entry`), `DT_INIT` (`init`), `DT_FINI` (`fini`), each
  `.preinit_array`/`.init_array`/`.fini_array` element (`init_array_0`, …, read through fixups), and
  `main` recovered from `_start` (x86-64 `lea rdi`/`mov rdi`, i386 `push imm32`, AArch64 `adrp x0` +
  `ldr`/`add`) when the image has no `main` symbol.
- **Function starts**: `.eh_frame_hdr` (via `PT_GNU_EH_FRAME`) binary search table, else a walk of
  `.eh_frame` CIEs/FDEs; ARM adds `.ARM.exidx` (`PT_ARM_EXIDX`). These seed analysis of stripped binaries.
- **Metadata**: `uuid` = GNU build-id (hex); `platform`/`minOS` from the ABI-tag / Android / FreeBSD
  notes, `EI_OSABI`, or the interpreter path.
- **fileType**: `ELF executable`, `ELF executable (static)`, `ELF executable (PIE)`,
  `ELF executable (static PIE)`, `ELF shared object`, `ELF relocatable object`, `ELF core dump`.

## Image base

- `ET_EXEC`: link-time addresses (`imageBase` = lowest `PT_LOAD`).
- `ET_DYN`: link-time addresses (normally base 0) unless `LoadOptions.rawBase` is non-zero; then the image
  is slid so its lowest page loads there (`open_binary … base: "0x555555554000"`), and every segment,
  section, symbol, import, fixup and entry point moves with it.
- `ET_REL`: allocated sections are laid out from `rawBase` (default `0x10000`), one synthetic segment
  per section (relocations of objects are not applied).

## Efficiency

Everything reads from the `MappedFile` mapping; no section or segment is copied. Work is linear in the
number of symbols, relocations and FDEs; code bytes are only touched inside PLT sections (or the small
PLT window of section-less files). Symbol names use `memchr`-bounded string reads.

## Language selection

The loader sets `LoadedImage.languageOverride` (read through `image.languageID`):

- AArch64 → `AARCH64:LE:64:v8A:default` (generic AAPCS64, `AARCH64.cspec`) instead of the Mach-O
  `AppleSilicon` spec, whose compiler spec models Apple's stack-passed variadic arguments.
- ARM → `ARM:LE:32:v8T:default` (Thumb is default) when `e_entry` has the Thumb bit, or, without an
  entry point, when most `STT_FUNC` symbols do; otherwise `ARM:LE:32:v8:default`.
- x86/x86-64 keep `CPUArchitecture.languageID` (`gcc` compiler spec, correct for ELF).

The analysis engine pool (`Program`) and the Ghidra backend must create engines from `image.languageID`
for the override to take effect (both decompile ELF correctly either way).

## Non-allocated sections

Non-allocated DWARF sections (`.debug_*`, `.zdebug_*`) are appended to `sections` with kind `other`,
an empty segment name and synthetic addresses past the end of the image (never mapped by a segment), so
DWARF readers find them by name and `fileOffset`. `ELFLoader.fileSections(of:)` lists every section
header with its real file offset and flags (including `SHF_COMPRESSED`).

## Limitations

- ARM/Thumb is chosen per image, not per function: mixed images decode every function in the default
  mode of the selected language.
- With the default base 0, constants below 0x1000 (Ghidra's pointer lower bound) are not taken as
  pointers, so string literals in the first page of a PIE (common with lld) print as numbers; pass a base
  (`open_binary` `base`, `LoadOptions.rawBase`) such as `0x100000` to get them resolved.
- Relocations of `ET_REL` objects are not applied (call targets in objects show as unresolved).
- Android packed relocations (`DT_ANDROID_REL[A]`) and TLS relocations are ignored.
- Big-endian variants of supported machines are rejected (See's engines model them as little-endian).
- Symbol versions are not part of names (`memcpy@GLIBC_2.14` appears as `memcpy`).

## Tests

`Tests/SeeTests/ELFTests.swift` builds ELF images in Swift (no ELF toolchain ships with macOS): an
x86-64 PIE, an AArch64 shared object, a section-less i386 executable and an ARM executable, each with
`.dynsym`, versions, RELA/REL relocations, a lazy PLT, `.got`/`.got.plt`, `.init_array` and
`.eh_frame_hdr`. They check segments, sections, symbols, imports, fixups, entry points, function starts,
analysis, Ghidra decompilation, the `open_binary`/`decompile` tools, factual rejections and resistance to
corrupted input. When Go's `debug/elf` test data is present, real gcc binaries are loaded and decompiled too.

```
swift test --filter ELFTests
```
