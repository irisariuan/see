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
- `ET_DYN`: images linked below `0x10000` default to base `0x100000`. Other images keep
  their link-time addresses. A nonzero `LoadOptions.rawBase` sets the lowest mapped page
  (`open_binary … base: "0x555555554000"`). Sections, symbols, imports, fixups, entry points,
  and DWARF addresses follow the mapped image.
- `ET_REL`: see [Relocatable objects](#relocatable-objects-et_rel).

## Relocatable objects (`ET_REL`)

Objects have no addresses, so the loader gives them a synthetic layout, as Ghidra's ELF loader does
(`ELFRelocatable.swift`):

1. Every `SHF_ALLOC` section (except `.tbss`) is placed from `rawBase` (default `0x10000`) at its
   `sh_addralign`, one segment per section named after it (`.text`, `.data`, …).
2. `COMMON`: a zero-fill block for `SHN_COMMON` symbols (each at its alignment).
3. `EXTERNAL`: one 8-byte slot per undefined global/weak symbol, in an `r-x` zero-fill segment with a
   `symbolStubs` section. Each slot is an import stub `ImportRef` named by the symbol, so analysis
   makes it an import pseudo-function and calls to it are named (`ext_fn(…)` in the decompiler).
4. `.got` (x86-64 only): a zero-fill `rw-` block with one slot per target of a GOT-relative relocation
   that cannot be relaxed (see below). Slots get `.rebase` fixups (local targets) or `.bind` fixups plus
   a pointer `ImportRef` (undefined targets).

`LoadedImage.objectLayout` records the section, external, common and GOT addresses.

Symbols: section-relative `STT_FUNC`/`STT_OBJECT`/`STT_NOTYPE` symbols get `section address + st_value`
(Thumb bit cleared), `COMMON` symbols their block address.

### Relocations

The `.rel[a].<section>` tables of allocated sections are applied once to the image's private
(copy-on-write) mapping when the object is loaded, so instruction and data bytes read by
`bytes(at:)`, analysis, the native engines and the decompiler hold relocated values (the file on disk
is never changed; an export of patches starts from the disk bytes). REL addends are read in place
(from the disk bytes if the same mapping is loaded again). S is the symbol's synthetic address (an
undefined symbol's `EXTERNAL` slot), A the addend, P the place.

| Machine | Types | Result |
|---|---|---|
| x86-64 | `R_X86_64_64` (1), `PC64` (24) | S + A, S + A − P (64-bit) |
| | `PC32` (2), `PLT32` (4), `32` (10), `32S` (11) | S + A − P, S + A (32-bit) |
| | `GOTPCRELX` (41), `REX_GOTPCRELX` (42) | relaxed as `ld` does: `mov r, [rip+GOT]` → `lea r, [rip+S]`, `call/jmp [rip+GOT]` → `addr32 call S` / `jmp S; nop`; otherwise as `GOTPCREL` |
| | `GOTPCREL` (9) | GOT slot + A − P |
| i386 | `R_386_32` (1), `PC32` (2), `PLT32` (4) | S + A, S + A − P |
| AArch64 | `ABS64` (257), `ABS32` (258), `PREL64` (260), `PREL32` (261) | S + A, S + A − P |
| | `CALL26` (283), `JUMP26` (282), `CONDBR19` (280), `TSTBR14` (279) | branch immediate (S + A − P) |
| | `ADR_PREL_PG_HI21(_NC)` (275/276), `ADR_PREL_LO21` (274) | page / byte delta |
| | `ADD_ABS_LO12_NC` (277), `LDST{8,16,32,64,128}_ABS_LO12_NC` (278/284/285/286/299) | low 12 bits, scaled by the access size |
| | `ADR_GOT_PAGE` (311), `LD64_GOT_LO12_NC` (312) | relaxed: the page of S, and `ldr xT, [xN, #got_lo12]` → `add xT, xN, #lo12(S)` |
| ARM | `ABS32` (2), `TARGET1` (38), `REL32` (3), `PREL31` (42) | (S + A) \| T, ((S + A) \| T) − P |
| | `CALL` (28), `JUMP24` (29), `PC24` (1) | B/BL imm24; `CALL` to a Thumb symbol becomes `BLX`, `BLX` to ARM code becomes `BL` |
| | `THM_CALL` (10), `THM_JUMP24` (30) | Thumb-2 BL/B.W; `THM_CALL` to ARM code becomes `BLX` (offset from `Align(P, 4)`) |
| | `MOVW_ABS_NC`/`MOVT_ABS` (43/44), `THM_MOVW_ABS_NC`/`THM_MOVT_ABS` (47/48) | imm16 of (S + A) \| T / (S + A) >> 16 |

Pointer-sized absolute relocations (`R_X86_64_64`, `R_386_32`, `R_AARCH64_ABS64`, `R_ARM_ABS32`) in
non-executable sections also become fixups: `.rebase(S + A)` for local targets, `.bind(import, A)` for
undefined ones (the bytes hold the `EXTERNAL` slot + A). Unknown types are left unrelocated. Allocated
`.eh_frame` and `.ARM.exidx` are relocated like any section and then seed function starts, and
`.init_array`/`.fini_array` entries become entry points.

Non-allocated sections (`.debug_*`) are not written in the mapping; `ELFLoader.relocatedSection(named:of:)`
returns a relocated copy (DWARF uses it, see `docs/dwarf.md`).

## Efficiency

Everything reads from the `MappedFile` mapping; no section or segment is copied. Work is linear in the
number of symbols, relocations and FDEs; code bytes are only touched inside PLT sections (or the small
PLT window of section-less files). Symbol names use `memchr`-bounded string reads. Relocatable objects
are the exception: each section with relocations is copied once, relocated and written back into the
private mapping.

## Language selection

The loader sets `LoadedImage.languageOverride` (read through `image.languageID`):

- AArch64 → `AARCH64:LE:64:v8A:default` (generic AAPCS64, `AARCH64.cspec`) instead of the Mach-O
  `AppleSilicon` spec, whose compiler spec models Apple's stack-passed variadic arguments.
- ARM → `ARM:LE:32:v8T:default` (Thumb is default) when `e_entry` has the Thumb bit, or, without an
  entry point, when most `STT_FUNC` symbols do; otherwise `ARM:LE:32:v8:default`. The language only
  sets the default mode; the mode is chosen per function (below).
- x86/x86-64 keep `CPUArchitecture.languageID` (`gcc` compiler spec, correct for ELF).

The analysis engine pool (`Program`) and the Ghidra backend must create engines from `image.languageID`
for the override to take effect (both decompile ELF correctly either way).

## ARM and Thumb per function

32-bit ARM images decode each function in its own instruction set. The loader fills
`LoadedImage.processorContext` with SLEIGH `TMode` ranges covering every executable section:

- `$a` (ARM) and `$t` (Thumb) mapping symbols start a range in that mode; `$d` starts a range that
  keeps the mode in force (literal pools). Mapping symbols win over function symbols at the same address.
- `STT_FUNC` symbols (`.symtab` and `.dynsym`) start a range in Thumb mode when their value has bit 0
  set, ARM otherwise.
- Code before the first boundary of a section, and images without any symbols, take the language
  default.

Engine pools (`EnginePool(context:)`, fed from `LoadedImage.engineContext`) apply the ranges to every
new engine through `see_arch_set_context` (`ContextDatabase::setVariableRegion`) before it decodes
anything, so analysis, listings and the decompiler agree. Every range is explicitly set, so a mode
change SLEIGH commits at a branch target (`globalset` on `BLX`) stops at the next boundary.

Analysis refines the map: when a call writes the Thumb state register (`TB`/`ISAModeSwitch`) with a
constant different from the caller's mode (ARM `blx label`, Thumb `blx label`), the target's range is
switched from the target to the next boundary (`ProcessorContextMap.set`), the engine pools are reset,
and the target is analysed again in the new mode. Mach-O and other architectures have an empty map
and are unaffected.

## Non-allocated sections

Non-allocated DWARF sections (`.debug_*`, `.zdebug_*`) are appended to `sections` with kind `other`,
an empty segment name and synthetic addresses past the end of the image (never mapped by a segment), so
DWARF readers find them by name and `fileOffset`. `ELFLoader.fileSections(of:)` lists every section
header with its real file offset and flags (including `SHF_COMPRESSED`).

## Limitations

- `ET_REL`: TLS, GOT-relative types other than those listed (e.g. `R_ARM_GOT_PREL`, `R_386_GOTOFF`,
  `R_386_GOTPC`), AArch64 `MOVW_UABS_G*` and other rare types are not applied. The synthetic `.got`
  holds no bytes (its slots are described by fixups), and section groups (COMDAT) are not merged.
- Indirect mode switches (`bx rN`, `blx rN`) are not followed; their targets take the mode of their
  range (symbols, mapping symbols or the default).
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

`ELFObjectFixture` writes relocatable objects for x86-64, AArch64, i386 and ARM (calls to local and
undefined functions, data references, GOT loads, data pointers; the ARM object mixes ARM and Thumb
functions with mapping symbols and an unnamed Thumb function reached by `blx`). The tests check the
relocated bytes, symbols, imports, fixups, per-function decoding and that the decompiler names the
callees. When `xcrun clang` can target ELF, real objects are cross-compiled (no linker needed) for the
four machines and decompiled as well.

```
swift test --filter ELFTests
```
