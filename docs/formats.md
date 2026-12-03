# Other formats: objects, archives, kernelcaches, firmware, WebAssembly

Besides Mach-O, ELF and PE images ([elf.md](elf.md), [pe.md](pe.md)), See opens the formats
below. Detection uses magic bytes (`Loader.detectFormat`), never the file extension. Every
format lives in its own file in `Sources/SeeLoaders`, and `Containers.load` dispatches to it
before the core loaders run.

| Format | Detected by | Loader | Opens as |
|---|---|---|---|
| COFF object (`.obj`) | known machine, no optional header, tables inside the file | `COFFLoader.swift` | `coff` image |
| COFF `/bigobj` | `0000 ffff`, version ≥ 2, bigobj class id | `COFFLoader.swift` | `coff` image |
| Mach-O `MH_OBJECT` (`.o`) | Mach-O magic, file type 1 | `MachOLoader` + `MachOObject.swift` | `mach-o` image |
| `ar` archive (`.a`, `.lib`) | `!<arch>\n` | `Archive.swift` | one member |
| Universal static library | fat header whose slices are archives | `Containers.swift` | one member of one slice |
| MH_FILESET kernel collection | Mach-O file type 12 | `KernelCache.swift` | one entry (kernel or kext) |
| IMG4 / IM4P (`kernelcache`, `.im4p`) | DER `SEQUENCE { "IMG4" \| "IM4P" … }` | `KernelCache.swift` | the payload, or one of its fileset entries |
| DOS MZ executable (`.exe`) | `MZ` without a PE/NE/LE header at `e_lfanew` | `DOSLoaders.swift` | `mz` image, x86 real mode |
| NE executable (Win16, OS/2 1.x) | `MZ` + `NE` at `e_lfanew` | `DOSLoaders.swift` | `ne` image, x86 16-bit protected mode |
| OMF-51 object (8051) | module header record (`0x02`) with a valid checksum, then OMF-51 record types | `OMF51Loader.swift` | `omf` image, 8051 |
| Intel HEX | `:` + hex record with a valid checksum | `HexImage.swift` | `raw` image, one segment per run |
| Motorola S-record | `S0`–`S9` + hex | `HexImage.swift` | `raw` image, one segment per run |
| Electron ASAR (`app.asar`) | Pickle header (`04 00 00 00`) + `{"files"` JSON index | `ASAR.swift` | one native addon member; files via `asar_*` tools (see `docs/electron.md`) |
| WebAssembly | `\0asm` | `Wasm.swift`, `WasmDisassembler.swift` | not an image: `wasm_*` tools and a listing window |
| Java class / JAR, Android DEX / APK | `CAFEBABE` + class-file major, `dex\n`, ZIP with `.class` / `classes*.dex` | `Managed/` | `jvm` / `dex` image (see `docs/jvm-dex.md`) |

## Using it

MCP:

```jsonc
{"name": "list_members", "arguments": {"path": "~/lib/libfoo.a"}}
{"name": "open_binary", "arguments": {"path": "~/lib/libfoo.a", "member": "foo.o"}}
{"name": "open_binary", "arguments": {"path": "/path/to/kernelcache", "member": "com.apple.kernel"}}
{"name": "open_binary", "arguments": {"path": "~/fw/app.hex", "arch": "arm"}}
{"name": "wasm_info", "arguments": {"path": "~/m.wasm"}}
{"name": "wasm_disassemble", "arguments": {"path": "~/m.wasm", "function": "main"}}
```

CLI:

```
see members libfoo.a
see info libfoo.a --member foo.o
see members kernelcache --query IOSurface
see decompile kernelcache --member com.apple.iokit.IOSurface --function …
see info app.hex --arch arm
see wasm info m.wasm
see wasm disasm m.wasm --function main      # or --all
```

`member` takes the exact name, `#N` (1-based position in `list_members`), or a unique suffix.
For a fileset it is the entry's bundle id, matched exactly, case-insensitively, or by a unique
suffix (`IOSurface`). Opening a container without `member` fails with `invalid_argument` and
says how many members it holds. `binary_info` and `list_binaries` report `member`. Each member
gets its own session and project (its key is the member's UUID, or the SHA-256 of its bytes),
and `.seeproj` files record the member so they reopen it.

In the app, opening a container shows a member picker (for a kernelcache,
`com.apple.kernel` is preselected). Intel HEX and S-record files show the
language picker (every bundled language, compiler spec and a base that is added to every record
address); unrecognised files offer **Choose Language…** and open as raw code. Add RAM, MMIO or more
files afterwards in the memory map ([memory-map.md](memory-map.md)).
A `.wasm` file opens in a read-only listing window.

## COFF objects

- Machines: x86-64, i386, ARM64 (also ARM64EC/ARM64X, loaded as ARM64) and ARMv7 Thumb-2.
  The SLEIGH language uses the Windows compiler spec, as for PE images.
- Layout follows the ELF relocatable loader: sections are placed from the base (`base`, default
  `0x10000`) at their alignment, one segment per section. Sections the linker drops are left out:
  `IMAGE_SCN_LNK_REMOVE`, `IMAGE_SCN_LNK_INFO` (`.drectve`), `.debug$*` and `.llvm_addrsig`.
  COMDAT duplicates (`.text$mn` several times) get `#2`, `#3`, … in their segment name.
- Long section names (`/123`, and `//` base64 offsets) and long symbol names come from the
  string table. `IMAGE_SCN_LNK_NRELOC_OVFL` relocation counts are honoured.
- Symbols: external and static definitions become symbols; section definitions, `$LN` labels
  and `.file` records are skipped. Undefined externals get 8-byte slots in an `EXTERNAL` segment
  (import stubs), common symbols get space in `COMMON`. `__imp_X` slots become pointer imports
  bound to `X`, so `call [__imp_X]` is named.
- Relocations are applied to the private mapping (addends are stored in place):
  - x86-64: `ADDR64`, `ADDR32`, `ADDR32NB`, `REL32` … `REL32_5`, `SECREL`;
  - i386: `DIR32`, `DIR32NB`, `REL32`, `SECREL`;
  - ARM64: `ADDR64`, `ADDR32`, `ADDR32NB`, `BRANCH26`, `BRANCH19`, `BRANCH14`,
    `PAGEBASE_REL21`, `REL21`, `PAGEOFFSET_12A`, `PAGEOFFSET_12L`, `SECREL`, `REL32`;
  - ARMv7 (ARMNT): `ADDR32` (Thumb bit set for code targets), `ADDR32NB`, `MOV32T` and `MOV32`
    (MOVW/MOVT pairs), `BRANCH20T` and `BRANCH24T` (Thumb-2 `B.W`/`BL`), `BLX23T` (written as `BL`,
    since targets are Thumb), the ARM-mode `BRANCH24`/`BLX24`, `REL32` and `SECREL`. In-place
    addends are decoded from the instruction fields.
  Pointer-sized absolute relocations in data sections become fixups (rebase, or bind for an
  external symbol).

## DOS MZ, NE and OMF-51

- **DOS MZ**: the load module (after `e_cparhdr` paragraphs, up to the size given by `e_cblp`/`e_cp`)
  is loaded at segment `0x1000` (linear `0x10000`; `base` picks another, rounded to a paragraph).
  Every segment relocation adds the load segment to its word, in the private mapping. Segments
  `seg_XXXX` start at each paragraph a relocation, `CS` or `SS` names, plus `e_minalloc` paragraphs
  of zero fill. The entry point is `CS:IP` (`(CS + load) × 16 + IP`). The language is
  `x86:LE:16:Real Mode` (`x86_16`), where an address is `segment × 16 + offset`. A PE, NE or LE/LX
  header at `e_lfanew` takes precedence (LE/LX VxDs and OS/2 2.x files fail with `unsupported`).
- **NE**: segment *n* is placed at selector *n* (linear `n << 16`), as
  `x86:LE:16:Protected Mode` (`x86_16p`) forms addresses (`selector << 16 + offset`), so near branches
  stay in their segment and far pointers read as addresses. Segments are `CODEn`/`DATAn`. Per-segment
  relocations are applied: internal references (fixed, and movable ones through the entry table),
  imports by ordinal and by name, additive and chained fixups (`LOBYTE`, `SEGMENT`, `FAR_ADDR`,
  `OFFSET`). Each import gets a 4-byte stub in an `IMPORTS` segment after the last one, named
  `MODULE!name` or `MODULE!#ordinal`; `libraries` lists the module reference table. Exports come
  from the entry table with names from the resident and non-resident name tables (`Ordinal_N`
  otherwise). `fileType` names the module. `OSFIXUP` (floating-point) records are skipped and
  resources are not read.
- **OMF-51** (Intel 8051 relocatable objects and absolute modules): module header, segment
  definitions, public and external definitions, content and fixup records. Absolute content keeps
  its address in CODE; relocatable CODE segments follow the highest absolute byte, aligned as their
  relocation type says. DATA/IDATA segments are placed from `0x08`, XDATA from `0`, BIT from `0`
  (these spaces are not mapped; fixups get the addresses). Externals get a 2-byte stub each in an
  `EXTERNAL` block after the code, as import stubs. Fixups `LOW`/`BYTE`, `HIGH`, `WORD` (big-endian),
  `RELATIVE`, `INBLOCK` (`ajmp`/`acall` 11-bit) and `BIT` are applied. Unused CODE bytes read as
  `0xff`. The language is 8051 (no `arch` needed); `reset` is an entry point when absolute code starts
  at 0. Public symbols in data spaces are not added as symbols.

## Raw firmware: base-address detection

A raw blob has no header that says where it is loaded. `BaseDetector` (`BaseDetector.swift`) ranks
candidate bases: it finds string starts (≥ 5 printable bytes, NUL-terminated) and function prologues
for the chosen processor (ARM/Thumb `push {…, lr}`, AArch64 `stp x29, x30` / `pacibsp`, MIPS
`addiu sp, sp, -n`, PowerPC `stwu r1`, RISC-V `addi sp, sp, -n`, x86 `push ebp; mov ebp, esp` /
`endbr`, 68000 `link a6`, Xtensa `entry`), then reads every aligned pointer-sized word in the file's
byte order. A pointer *v* votes for base *v − s* for each string or prologue offset *s* with the same
low bits (alignment: 0x1000, or 0x100 for 16-bit pointers); prologue hits weigh twice a string hit.
The top candidates are then scored in full. A Cortex-M vector table at offset 0 (initial SP, odd
reset vector, handlers 2–15) adds its own candidates (the most aligned bases that put every handler
inside the image) and a bonus. Results list base, score, string and function hits, whether a vector
table agrees, and a confidence (best score over the runner-up).

```jsonc
{"name": "detect_base", "arguments": {"path": "~/fw/app.bin", "arch": "thumb"}}
```

```
see detect-base app.bin --language thumb [--alignment 0x100] [--limit 5] [--format json]
```

In the app, the language picker for an unrecognised file has a **Detect** button next to the base
field: it runs the detector for the chosen language, fills in the best base and offers the other
candidates in a menu.

## Mach-O objects

64-bit `MH_OBJECT` files on arm64 and x86-64. Sections keep the addresses the compiler gave
them. A `COMMON` and an `EXTERNAL` segment follow the last section. Only *external* relocations
are applied: section-relative ones already hold the right values for this layout.

- arm64: `UNSIGNED` (with `SUBTRACTOR` pairs), `BRANCH26`, `PAGE21`, `PAGEOFF12` (scaled by the
  access size), `GOT_LOAD_PAGE21`/`GOT_LOAD_PAGEOFF12` and the TLVP pair (the GOT load is relaxed
  to an `add` of the symbol, so it reads as the address), `ADDEND`.
- x86-64: `UNSIGNED`, `SUBTRACTOR`, `SIGNED`, `SIGNED_1/2/4`, `BRANCH`, `GOT_LOAD` (relaxed
  from `movq` to `leaq`), `GOT`, `TLV`.

32-bit objects load without relocation processing.

## Archives

- BSD (`#1/len` names, `__.SYMDEF`) and GNU/COFF (`/` and `/SYM64/` symbol tables, the `//` long
  name table, `name/`) layouts. Thin archives (`!<thin>`) are refused: their members are separate
  files.
- Symbol tables and name tables are hidden. Duplicate member names get `#2`, `#3`, ….
- Each member's format is detected; Mach-O, ELF and COFF objects (and anything else a loader
  takes) are loadable. A member is copied into an anonymous mapping before loading.
- MSVC import libraries: short import objects (`0000 ffff`, version 0) are listed with kind
  `import` and a detail such as `CreateFileW from KERNEL32.dll (code)`. They hold no code and
  cannot be opened. Long-format import members are ordinary COFF objects.
- Universal static libraries: `arch` picks the slice (default arm64e, arm64, x86_64, x86, arm).

## Kernel caches

- **IMG4/IM4P**: a minimal DER reader finds the IM4P payload inside an `IMG4` sequence or a bare
  `IM4P`. Payloads compressed with LZFSE (`bvx2`) are decompressed with the Compression
  framework; Apple's `complzss` (LZSS, 4 KB window) is decoded natively. Encrypted payloads (a
  KBAG and no known compression) are refused. The decompressed payload lives in an anonymous
  mapping; the last one is cached, so `list_members` followed by `open_binary` decompresses once.
  A payload that is not a fileset (an older single-image kernel) opens directly.
- **MH_FILESET**: `LC_FILESET_ENTRY` commands give each entry's bundle id, address and file
  offset. An entry loads from its own Mach-O header inside the shared file (file offsets are
  relative to the whole collection), with its own symbols, function starts and segments.
- **Chained fixups** of a kernel collection are declared once, in the collection's header. They
  are parsed there and the fixups inside the entry's segments are added to it. Pointer formats
  `DYLD_CHAINED_PTR_64_KERNEL_CACHE` (8), `DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE` (11) and
  `DYLD_CHAINED_PTR_ARM64E_KERNEL` (7) are decoded (target = collection base + offset), in
  addition to the user-space formats.

On this machine the kernelcache (124 MB LZFSE payload, 369 entries) lists in 0.5 s and opens
`com.apple.kernel` in about 2 s.

Limitations: the kernel's `LC_UNIXTHREAD` entry point is not read; auxiliary kernel collections
that bind to symbols in another collection (cache level ≠ 0) resolve against their own base; the
older pre-fileset `__PRELINK_INFO` kernelcaches load as one Mach-O without kext splitting.

## Intel HEX and S-record

- Intel HEX record types 00–05 (data, EOF, extended segment and linear addresses, start
  segment/linear address). S-record S0 (header, shown in the file type), S1–S3 data, S5/S6
  counts, S7–S9 start address. Every checksum is verified; a bad record fails with its line.
- Records are merged into contiguous runs (later records win where they overlap). Each run
  becomes one `ROMn` segment (rwx, code) at its address, so gaps stay unmapped.
- The start address becomes the entry point (Thumb bit cleared for `arm`), otherwise the first
  run's address.
- These formats name no processor: pass `arch`, or the load fails with `invalid_argument` on
  `arch`. `base` does not apply: addresses come from the records.

Plain raw binaries still need `arch` and `base` (`LoadOptions.rawBase`).

## WebAssembly

There is no SLEIGH processor specification for WebAssembly in See (Ghidra ships none), and
analysis, the listing pane and the decompiler are built on SLEIGH engines. So `.wasm` modules are
not loaded as a `LoadedImage`; `open_binary` fails with `unsupported` and names the tools below.

`WasmModule` parses core modules (version 1; components are refused):

- sections (custom sections by name), types (function types; GC `rec`/`sub` types are not
  decoded), imports (func, table, memory, global, tag), functions and their bodies with local
  declarations, tables, memories, globals with their initialisers, exports, start, data segments
  (active with a constant offset, passive, explicit memory);
- names: the `name` section (module, function, local, global and data names), the `linking`
  symbol table of relocatable objects (`clang --target=wasm32 -c`), then export and import names.

`WasmDisassembler` is a native decoder for function bodies. It covers the MVP opcodes, sign
extension, saturating truncation, bulk memory and reference types (`0xFC`), multi-value block
types, tail calls, typed function references, exception handling (legacy `try`/`catch` and
`try_table`), threads (`0xFE`, memarg decoded; the common atomics are named) and SIMD (`0xFD`,
all immediates decoded; common opcodes named, the rest shown as `simd.N`). Each instruction has
its file offset, bytes, block depth and text, with function, global and local names resolved.
An undecodable byte is shown as `.byte` and decoding resumes after it. There is no decompiler
and no cross-reference analysis for Wasm.

Tools: `wasm_info` (module summary) and `wasm_disassemble` (one function). CLI:
`see wasm info` and `see wasm disasm --function NAME | --all`. The app opens a `.wasm` file in a
read-only window with the listing of every function.

## Tests

`Tests/SeeTests/FormatTests.swift` builds its fixtures at test time and skips what the machine
cannot build:

- `clang -c` for x86-64 and ARM64 Windows COFF objects, arm64 and x86-64 Mach-O objects and
  a wasm32 object; the bigobj fixture is the x86-64 object rewritten with the bigobj header;
- a GNU-style archive (symbol table, long names, an MSVC short import object) written by the
  test, BSD archives from `/usr/bin/ar`, a universal static library from `lipo`;
- Intel HEX and S-record text written by the test (with a gap between two regions; macOS ships
  no `llvm-objcopy`);
- IM4P/IMG4 wrappers with raw, LZSS (literal-only) and LZFSE (Compression framework) payloads;
- the machine's own kernelcache, when readable (`/System/Volumes/Preboot/…/kernelcache`);
- a hand-assembled Wasm module with a names section, export and data segment.

`Tests/SeeTests/LoaderGapTests.swift` writes a DOS MZ executable with a segment relocation, an NE
executable with name and ordinal imports and a segment fixup, an OMF-51 module with absolute and
relocatable code and an external call, an ARMNT COFF object (`BRANCH24T`, `MOV32T`), Cortex-M and
big-endian MIPS firmware blobs for base detection, and calls the `detect_base` tool.
