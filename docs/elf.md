# ELF loader

`Sources/SeeLoaders/ELFLoader.swift` (+ `ELFDynamic.swift`, `ELFUnwind.swift`) loads ELF files into the
same `LoadedImage` the Mach-O loader produces, so analysis, the decompiler, the tools, the CLI and
the UI work unchanged. `Loader.load` dispatches to it on the `\x7fELF` magic.

## Supported input

| | |
|---|---|
| Classes | ELF32, ELF64 (extended section/program header numbering) |
| Byte order | Either. Big-endian files are loaded like little-endian ones; their language comes from the `.opinion` query (below), e.g. MIPS BE, PowerPC, SPARC or AArch64 BE (`AARCH64:BE:64:v8A`). |
| Machines | x86-64 (`EM_X86_64`), x86/i386 (`EM_386`), AArch64 (`EM_AARCH64`) and 32-bit ARM (`EM_ARM`) are handled directly; every other `e_machine`, and every big-endian file, is mapped to a language by the bundled Ghidra `.opinion` files (`e_machine`, `e_flags`, class and byte order) |
| Types | `ET_EXEC`, `ET_DYN` (PIE and shared objects), `ET_REL` (objects), `ET_CORE` (segments only) |

A machine with no matching `.opinion` entry fails with a factual error naming the class, byte order
and `e_machine`, and suggests `--language`. x32 (ELF32 x86-64) and ELF64 i386/ARM are rejected.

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
- **Symbol versions** are part of `.dynsym` names, as `readelf` and `nm -D` show them: an undefined
  symbol with a needed version (`.gnu.version_r`) is `memcpy@GLIBC_2.14`; a defined symbol with a
  hidden (non-default) version from `.gnu.version_d` is `myfunc@VERS_1`; default versions keep the
  plain name. Imports, stubs, GOT slots, `COPY` symbols and fixups use these names. Analysis gives an
  import stub function the unversioned import and display name, so prototypes apply and decompiled
  calls read `puts(…)`. Lookups of well-known APIs (no-return functions in analysis and the emulator,
  Itanium RTTI binds) strip the version first (`ELFSymbolVersion.baseName`), and
  `.gnu.version` is also found through its section when `DT_VERSYM` is missing.
- **Relocations → fixups** (dynamic tables `DT_RELA`/`DT_REL`/`DT_JMPREL`/`DT_RELR`, and Android's
  `DT_ANDROID_RELR` (0x6fffe000) when there is no `DT_RELR`; static executables fall back to allocated
  `SHT_RELA`/`SHT_REL`/`SHT_RELR`/`SHT_ANDROID_RELR` sections):

  | Kind | x86-64 | i386 | AArch64 | ARM | Result |
  |---|---|---|---|---|---|
  | RELATIVE | 8 | 8 | 1027 | 23 | `.rebase(B + A)` |
  | IRELATIVE | 37 | 42 | 1032 | 160 | `.rebase(resolver)` |
  | GLOB_DAT | 6 | 6 | 1025 | 21 | `.bind` + pointer `ImportRef` (or `.rebase` when defined locally) |
  | JUMP_SLOT | 7 | 7 | 1026 | 22 | `.bind` + pointer `ImportRef` (or `.rebase`) |
  | ABS64/32 | 1 | 1 | 257 | 2 | `.bind(addend)` or `.rebase(S + A)` |
  | COPY | 5 | 5 | 1024 | 20 | adds a data symbol for the copied object |
  | RELR | — | — | — | — | `.rebase(in-place + B)` |
  | DTPMOD | 16 | 35 | 1028 | 17 | slot symbol `name@dtpmod` (`__tls_module` without a symbol) |
  | DTPOFF | 17 | 36 | 1029 | 18 | slot symbol `name@dtpoff` |
  | TPOFF | 18 | 14, 37 | 1030 | 19 | slot symbol `name@tpoff` |
  | TLSDESC | 36 | 41 | 1031 | 13 | slot symbol `name@tlsdesc` |

  REL addends are read in place. `pointer(at:)` therefore resolves PIE pointers whose in-place value is 0.
  TLS slots hold module ids and thread-pointer offsets, not addresses, so they get no fixup; the data
  symbol on the slot names the variable it refers to.

  Android packed relocations (`DT_ANDROID_REL[A]` + `DT_ANDROID_REL[A]SZ`, or `SHT_ANDROID_REL[A]`
  sections) are decoded as bionic's `packed_reloc_iterator` reads them: the `APS2` magic, then SLEB128
  count, start offset and groups whose flags (`GROUPED_BY_INFO`, `GROUPED_BY_OFFSET_DELTA`,
  `GROUPED_BY_ADDEND`, `GROUP_HAS_ADDEND`) say which fields are shared by the group. The entries then go
  through the table above.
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
4. `.got`: a zero-fill `rw-` block with one slot per target of a GOT-relative relocation that cannot
   be relaxed (see below), on every machine. Slots get `.rebase` fixups (local targets) or `.bind` fixups
   plus a pointer `ImportRef` (undefined targets). The block's address is the GOT origin
   (`objectLayout.gotBase`): `_GLOBAL_OFFSET_TABLE_` resolves to it (it is not made an import), and an
   object that only uses `GOTOFF`/`GOTPC`/`BASE_PREL` gets a one-word `.got` so the origin exists.

`LoadedImage.objectLayout` records the section, external, common and GOT addresses.

**Section groups** (`SHT_GROUP`): every group is listed in `objectLayout.groups` (signature, COMDAT flag,
member sections). As a linker does, only the first COMDAT group with a given signature is kept: the
members of later ones are not laid out (`objectLayout.discardedSections`), and relocations against
symbols defined in a discarded member go to the same-named definition in the kept copy.

**TLS**: `.tdata` and `.tbss` sections form a TLS template (`objectLayout.tlsOffset`, `tlsSize`,
`tlsAlignment`). `.tdata` is laid out like data; `.tbss` takes no address space. TLS symbols have their
template offset as value. Thread-pointer offsets follow each ABI: variant II on x86 and x86-64
(`offset − alignUp(tlsSize, align)`), variant I on AArch64 (16-byte TCB) and ARM (8-byte TCB).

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
| | `TPOFF32` (23), `TPOFF64` (18), `DTPOFF32` (21), `DTPOFF64` (17) | thread-pointer offset, offset in the TLS block |
| | `GOTTPOFF` (22) | relaxed to local-exec as `ld` does: `mov r, [rip+GOT]` → `mov r, imm32`, `add r, [rip+GOT]` → `add r, imm32` |
| | `GOT32` (3), `GOT64` (27), `GOTPCREL64` (28) | G + A (G = slot − GOT), slot + A − P |
| | `GOTOFF64` (25), `GOTPC32` (26), `GOTPC64` (29) | S + A − GOT, GOT + A − P |
| | `16` (12), `PC16` (13), `8` (14), `PC8` (15) | S + A, S + A − P (narrow) |
| | `TLSGD` (19), `TLSLD` (20), `GOTPC32_TLSDESC` (34), `TLSDESC_CALL` (35) | relaxed to local-exec with `ld`'s byte sequences: GD → `mov %fs:0,%rax; lea tpoff(%rax),%rax`, LD → padded `mov %fs:0,%rax` (later `DTPOFF32` become TP offsets), descriptor `lea` → `mov $tpoff`, its call → `xchg %ax,%ax`; the `__tls_get_addr` call relocation inside a rewritten sequence is skipped |
| i386 | `R_386_32` (1), `PC32` (2), `PLT32` (4) | S + A, S + A − P |
| | `TLS_LE` (17), `TLS_LE_32` (34), `TLS_LDO_32` (32) | thread-pointer offset, its negation, offset in the TLS block |
| | `GOT32` (3), `GOT32X` (43) | G + A from the GOT base register; slot + A when the operand has no base register |
| | `GOTOFF` (9), `GOTPC` (10) | S + A − GOT, GOT + A − P |
| | `16` (20), `PC16` (21), `8` (22), `PC8` (23) | S + A, S + A − P (narrow) |
| | `TLS_GD` (18), `TLS_LDM` (19), `TLS_IE` (15), `TLS_GOTIE` (16), `TLS_IE_32` (33), `TLS_GOTDESC` (39), `TLS_DESC_CALL` (40) | relaxed to local-exec as `ld` does (`movl %gs:0,%eax; subl $tpoff,%eax`, `movl $tpoff,%reg`, …) |
| AArch64 | `ABS64` (257), `ABS32` (258), `PREL64` (260), `PREL32` (261) | S + A, S + A − P |
| | `CALL26` (283), `JUMP26` (282), `CONDBR19` (280), `TSTBR14` (279) | branch immediate (S + A − P) |
| | `ADR_PREL_PG_HI21(_NC)` (275/276), `ADR_PREL_LO21` (274) | page / byte delta |
| | `ADD_ABS_LO12_NC` (277), `LDST{8,16,32,64,128}_ABS_LO12_NC` (278/284/285/286/299) | low 12 bits, scaled by the access size |
| | `ADR_GOT_PAGE` (311), `LD64_GOT_LO12_NC` (312) | relaxed: the page of S, and `ldr xT, [xN, #got_lo12]` → `add xT, xN, #lo12(S)` |
| | `TLSLE_ADD_TPREL_HI12` (549), `TLSLE_ADD_TPREL_LO12(_NC)` (550/551) | `add` immediate of the thread-pointer offset |
| | `TLSLD_ADD_DTPREL_HI12/LO12(_NC)` (528–530) | `add` immediate of the offset in the TLS block |
| | `MOVW_UABS_G0…G3(_NC)` (263–269), `MOVW_SABS_G0…G2` (270–272), `MOVW_PREL_G0…G3(_NC)` (287–293), `TLSLE_MOVW_TPREL_G*` (544–548), `TLSLD_MOVW_DTPREL_G*` (523–527) | 16-bit field of S + A, S + A − P or the TLS offset; signed forms switch `movz`/`movn` |
| | `ABS16` (259), `PREL16` (262), `LD_PREL_LO19` (273) | S + A, S + A − P, `ldr` literal |
| | `GOT_LD_PREL19` (309), `LD64_GOTPAGE_LO15` (313) | `ldr` literal of the GOT slot, slot − Page(GOT) |
| | `TLSIE_ADR_GOTTPREL_PAGE21`/`TLSIE_LD64_GOTTPREL_LO12_NC` (541/542), `TLSDESC_ADR_PAGE21`/`LD64_LO12`/`ADD_LO12`/`CALL` (562/563/564/569), `TLSGD_ADR_PAGE21`/`ADD_LO12_NC` (513/514), `TLSLD_ADR_PAGE21`/`ADD_LO12_NC` (518/519) | relaxed to local-exec as `ld` does: `movz xD, #tprel_g1, lsl 16; movk xD, #tprel_g0_nc`, descriptor `add`/`blr` → `nop`; for GD/LD the following `bl __tls_get_addr; nop` → `mrs x1, tpidr_el0; add x0, x1, x0` |
| ARM | `ABS32` (2), `TARGET1` (38), `REL32` (3), `PREL31` (42) | (S + A) \| T, ((S + A) \| T) − P |
| | `CALL` (28), `JUMP24` (29), `PC24` (1) | B/BL imm24; `CALL` to a Thumb symbol becomes `BLX`, `BLX` to ARM code becomes `BL` |
| | `THM_CALL` (10), `THM_JUMP24` (30) | Thumb-2 BL/B.W; `THM_CALL` to ARM code becomes `BLX` (offset from `Align(P, 4)`) |
| | `MOVW_ABS_NC`/`MOVT_ABS` (43/44), `THM_MOVW_ABS_NC`/`THM_MOVT_ABS` (47/48) | imm16 of (S + A) \| T / (S + A) >> 16 |
| | `MOVW_PREL_NC`/`MOVT_PREL` (45/46), `THM_MOVW_PREL_NC`/`THM_MOVT_PREL` (49/50) | the same, of ((S + A) \| T) − P |
| | `GOT_BREL` (26), `GOT_ABS` (95), `GOT_PREL` (96), `TARGET2` (41, as `GOT_PREL` on Linux) | slot − GOT, slot, slot − P (each + A) |
| | `GOTOFF32` (24), `BASE_PREL` (25) | ((S + A) \| T) − GOT, B(S) + A − P (B = GOT for `_GLOBAL_OFFSET_TABLE_`) |
| | `ABS16` (5), `THM_JUMP19` (51) | S + A, Thumb-2 `B<cond>.W` |
| | `TLS_LE32` (108), `TLS_LDO32` (106) | thread-pointer offset, offset in the TLS block |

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
and the target is analysed again in the new mode. Indirect switches are followed the same way when the
register is a tracked constant: for `ldr r3, =fn+1; blx r3` or `bx r3`, the constant tracker evaluates
`BXWritePC` (the Thumb bit test and the masked target), and the target becomes a callee in the mode the
register's low bit selects. `bx lr` (a return) is not followed. Mach-O and other architectures have an empty map
and are unaffected.

## Non-allocated sections

Non-allocated DWARF sections (`.debug_*`, `.zdebug_*`) are appended to `sections` with kind `other`,
an empty segment name and synthetic addresses past the end of the image (never mapped by a segment), so
DWARF readers find them by name and `fileOffset`. `ELFLoader.fileSections(of:)` lists every section
header with its real file offset and flags (including `SHF_COMPRESSED`).

## Limitations

- `ET_REL`, 32-bit ARM traditional TLS (`TLS_GD32`, `TLS_LDM32`, `TLS_IE32`) and ARM TLS descriptors
  stay unrelocated. `ld` does not relax them either: it fills GOT entries with the module id and offset,
  and the synthetic `.got` is a zero-fill area whose slots are described by fixups (it has no file bytes
  to hold constants). Code reaches the right slot, but the slot reads as zero.
- `bx rN`/`blx rN` are followed only when rN is a constant inside the same basic block (as the constant
  tracker sees it); values computed across blocks or loaded from writable memory keep the target's
  range mode.

## Tests

`Tests/SeeTests/ELFTests.swift` builds ELF images in Swift (no ELF toolchain ships with macOS): an
x86-64 PIE, an AArch64 shared object, a section-less i386 executable and an ARM executable, each with
`.dynsym`, versions, RELA/REL relocations, a lazy PLT, `.got`/`.got.plt`, `.init_array` and
`.eh_frame_hdr`. They check segments, sections, symbols, imports, fixups, entry points, function starts,
analysis, Ghidra decompilation, the `open_binary`/`decompile` tools, factual rejections and resistance to
corrupted input. When Go's `debug/elf` test data is present, real gcc binaries are loaded and decompiled too.

`Tests/SeeTests/ELFRelocationGapTests.swift` writes objects that use the GOT origin and GOT slots
(i386 `GOTPC`/`GOTOFF`/`GOT32X`, x86-64 `GOTPC32`/`GOTOFF64`, AArch64 `GOT_LD_PREL19`, ARM
`GOT_PREL`/`GOT_BREL`/`GOTOFF32`/`BASE_PREL`), AArch64 `MOVW_UABS_G*` and `MOVW_PREL_G0`, and the TLS
relaxations (i386 GD and GOTIE, x86-64 GD, LD and descriptors, AArch64 IE and descriptors), checking
the rewritten bytes. It also loads an ARM object whose Thumb code is reached only through
`ldr r3, =fn+1; blx r3` and checks that analysis switches it to Thumb, and an executable whose
relative relocations are in `DT_ANDROID_RELR`.

`Tests/SeeTests/LoaderGapTests.swift` covers versioned names (`.gnu.version_r` and `.gnu.version_d`),
an `APS2` stream with grouped and ungrouped fields, TLS slot symbols, a big-endian MIPS executable, and an
x86-64 object with two COMDAT groups of the same signature and `.tdata`/`.tbss` relocations
(`TPOFF32`, relaxed `GOTTPOFF`).

`ELFObjectFixture` writes relocatable objects for x86-64, AArch64, i386 and ARM (calls to local and
undefined functions, data references, GOT loads, data pointers; the ARM object mixes ARM and Thumb
functions with mapping symbols and an unnamed Thumb function reached by `blx`). The tests check the
relocated bytes, symbols, imports, fixups, per-function decoding and that the decompiler names the
callees. When `xcrun clang` can target ELF, real objects are cross-compiled (no linker needed) for the
four machines and decompiled as well.

```
swift test --filter "ELFTests|ELFRelocationGapTests"
```
