# PE/COFF (Windows) binaries

See loads Windows executables and DLLs natively in Swift (`Sources/SeeLoaders/PELoader.swift`).
A PE file becomes the same `LoadedImage` a Mach-O file does, so auto-analysis, xrefs, strings,
the decompiler, the MCP tools, the CLI and the UI work on it unchanged. .NET assemblies (a CLI
header in data directory 14) also get their managed metadata and CIL: see [.NET](dotnet.md).

## Using it

Nothing is PE-specific: open the file and `Loader` picks the PE loader from the `MZ` magic.

```jsonc
{"name": "open_binary", "arguments": {"path": "/tmp/app.exe", "wait_seconds": 60}}
{"name": "list_imports", "arguments": {"binary_id": "…", "query": "KERNEL32"}}
```

```
see analyze app.exe
```

## What is parsed

| Part | Result |
|---|---|
| DOS header, `PE\0\0`, COFF header | Machine: AMD64 → `x86_64`, i386 → `x86`, ARM64 → `arm64`, ARMNT (`0x01c4`, Windows on ARM 32-bit) → `arm` in Thumb-2. Other machines go through the bundled `.opinion` files; one with no language fails with `unsupported`, naming it. |
| Optional header (PE32 `0x10b` and PE32+ `0x20b`) | Image base, entry point, alignments, subsystem, subsystem version (→ `minOS`), the 16 data directories. A magic that does not match the machine's pointer size is `malformed`. |
| Section table | One `Segment` + one `Section` per section, named after it (`.text`). Long `/nnn` names are read from the COFF string table. A `HEADER` segment (read-only) maps the headers at the image base. |
| Imports (directory 1) | Every IAT slot becomes a `.pointer` `ImportRef` named `DLL!Function`, or `DLL!#ordinal`, plus a `.bind` fixup on the slot (so `boundImport(at:)` names it). |
| Delay-load imports (directory 13) | Same as imports; the delay IAT slot is the pointer site. Old VA-based descriptors (attribute bit 0 clear) are handled. |
| Import thunks | `jmp [IAT]` (`FF 25`, RIP-relative on x64 and absolute on i386), the ARM64 `adrp x16 / ldr x16 / br x16` sequence and the ARMNT `movw r12 / movt r12 / ldr.w pc, [r12]` sequence are found by scanning code sections. Each one becomes a `.stub` `ImportRef`, so analysis makes it an import-stub function. |
| Exports (directory 0) | `ImageSymbol`s, `isExported`. Ordinal-only exports are named `Ordinal_<n>`. A forwarder becomes a `.data` symbol at its `"DLL.Function"` string. |
| Base relocations (directory 5) | `DIR64` and `HIGHLOW` entries become `.rebase` fixups that hold the pointer at the load base. `pointer(at:)` returns them. `HIGH`, `LOW` and `HIGHADJ`, and the ARMNT `ARM_MOV32` (5) and `THUMB_MOV32` (7) MOVW/MOVT pairs, are applied when [rebasing](#rebasing). `ABSOLUTE` entries are padding. |
| Entry points | `entry` (AddressOfEntryPoint, when it is non-zero; DLLs without one have none) and `tls_callback_<i>` for each TLS callback. On ARMNT the Thumb bit is cleared from these and from exports. |
| Exception directory (directory 3) | x64 `RUNTIME_FUNCTION`, ARM64 and ARMNT `.pdata` begin addresses become `functionStarts`, which seed analysis. Chained x64 entries (`UNW_FLAG_CHAININFO`, or an indirect unwind RVA) and ARM64/ARMNT fragment records (flag 3) are skipped, because they are not function starts. |
| Debug directory (directory 6) | The CodeView record (`RSDS`, or the older `NB10`). The GUID goes in `uuid`, and the PDB path and age are appended to `fileType`. `PELoader.debugHeaders(file:)` returns the record (GUID bytes, age, path) and the section table for the [PDB reader](pdb.md). |
| CLR directory (directory 14) | `fileType` gets ` (.NET)`. Managed metadata is not parsed. |
| Load config (directory 10) | CFG function table entries and SafeSEH handlers become `functionStarts`. `_load_config_used`, `__security_cookie`, `__guard_check_icall_fptr`, `__guard_dispatch_icall_fptr`, the XFG slots, `__chpe_metadata` and the other pointer fields become data symbols. |
| CHPE metadata (ARM64EC / ARM64X) | See [hybrid images](#arm64ec-and-arm64x). |
| No-return imports | Analysis matches its no-return list on Windows names too: `KERNEL32.dll!ExitProcess`, `__imp_ExitProcess`, `_ExitProcess@4`, `@f@8` and MSVC `?terminate@@YAXXZ` / `?terminate@std@@…` reduce to the bare name, and the list covers `ExitThread`, `FatalExit`, `RaiseFailFastException`, `RtlExitUserProcess`, `__fastfail`, `__std_terminate` and others. |
| Incremental-linking thunks | Runs of three or more back-to-back `jmp rel32` (x86, x86-64) or `b imm26` (ARM64) whose distinct targets are code outside the run (MSVC `/INCREMENTAL` tables): every entry and target is a function start, and a target reached from a named entry (an export or the entry point) gets that name too. |

`fileType` reads like `PE32+ executable (console)`, `PE32+ executable (GUI)` or `PE32 DLL`,
followed by `, PDB C:\path\app.pdb (age 1)` when there is a CodeView record. `platform` is
`Windows`, or `UEFI` for the EFI subsystems.

### Section mapping

- `vmsize` is `VirtualSize`, or `SizeOfRawData` when `VirtualSize` is zero.
- `fileSize` is `min(SizeOfRawData rounded up to FileAlignment, VirtualSize)`, clipped to the
  end of the file. The rest of the section is zero-fill.
- Uninitialised-data sections have no file bytes.
- `PointerToRawData` is rounded down to 512 when FileAlignment is 512 or more, as the Windows
  loader does.
- Protections come from `IMAGE_SCN_MEM_READ`/`WRITE`/`EXECUTE`. `CNT_CODE` also implies `r-x`.
- Section kinds: executable → `code`; uninitialised → `zeroFill`; writable → `data`;
  `.pdata`, `.reloc`, `.idata`, `.edata`, `.tls`, `.rsrc` and similar → `other`; any other
  read-only section → `constData`, which is scanned for strings.
- Import thunks: the stub size (6 bytes on x86, 12 on ARM64 and ARMNT) is stored in `reserved2` of the
  code section that holds them. Analysis reads this to size stub functions.

Everything reads from the shared `MappedFile`, so no section bytes are copied.

## PE metadata

`PELoader.metadata(file:)` decodes what loading does not need, and the `pe_info` tool (`see pe-info
<file>`) returns it. Addresses are at the preferred image base.

| Part | Result |
|---|---|
| Resources (directory 2) | Every type/name/language leaf: type (`VERSION`, `MANIFEST`, `ICON`, … or `#n`), name (`#id` or the string), language, address, size, code page. Decoded: `VS_VERSIONINFO` (fixed file and product versions, flags, OS and type; the first StringFileInfo table's strings; VarFileInfo translations), the manifest text (UTF-8, or UTF-16 with a BOM), `RT_STRING` tables (id → string), `RT_MESSAGETABLE` (id → text, ANSI or UTF-16) and `RT_GROUP_ICON` entries (size, bit depth, icon id). |
| Load config (directory 10) | 32- and 64-bit layouts, read up to the structure's own `Size`: security cookie, SafeSEH handler table (i386), guard flags (named), CFG check/dispatch slots, the CFG function table (with its per-entry flag bytes; the stride comes from the guard flags), address-taken IAT, long-jump and EH-continuation tables, XFG slots, dynamic value relocation table, CHPE, volatile metadata and enclave configuration pointers. |
| Bound imports (directory 11) | DLL, time stamp and forwarder DLLs. |
| Delay imports (directory 13) | DLL, module handle slot, IAT and number of functions (old VA-based descriptors included). |
| TLS callbacks | Callback addresses (also entry points `tls_callback_<i>`). |
| Certificates (directory 4) | Each `WIN_CERTIFICATE`: file offset, length, revision and type (`PKCS7_SIGNED_DATA` for Authenticode). |
| Rich header | Product id, build and count per record, a name for well-known MSVC product ids (`Utc1900_CPP`, `Linker1400`, …), and whether the key matches the checksum of the DOS header and records. |
| Headers | Time stamp, checksum, named `DllCharacteristics` (`DYNAMIC_BASE`, `NX_COMPAT`, `GUARD_CF`, …). |

```jsonc
{"name": "pe_info", "arguments": {"path": "/tmp/app.exe"}}
```

## ARM64EC and ARM64X

The load config's `CHPEMetadataPointer` leads to `IMAGE_ARM64EC_METADATA`: the code map (ranges of
ARM64, ARM64EC and x64 code), `CodeRangesToEntryPoints`, redirection metadata and the
`__os_arm64x_dispatch_*`, auxiliary IAT and other slots. `fileType` gets ` (ARM64EC)` (machine AMD64)
or ` (ARM64X)` (machine ARM64), the dispatch slots become symbols, and function starts outside the
ranges of the instruction set being decoded are dropped.

An image holds one instruction set per load, so a hybrid image opens in its machine's view by
default and in the other with `architecture`: an ARM64EC image with `architecture: "arm64"` decodes
with `AARCH64:LE:64:v8A:windows` (its ARM64/ARM64EC ranges, plus the entry-point and redirection
targets there), an ARM64X image with `architecture: "x86_64"` decodes its x64 ranges. `fileType`
then ends in `, ARM64 view` or `, x64 view`.

## Rebasing

By default an image loads at its preferred `ImageBase`. Pass a different load address to load it
elsewhere: `LoadOptions.rawBase`, `base` in `open_binary`, or `--base` on the CLI.

```jsonc
{"name": "open_binary", "arguments": {"path": "/tmp/app.dll", "base": "0x7ff6a0000000"}}
```

```
see analyze app.dll --base 0x7ff6a0000000
```

The loader then does what the Windows loader does:

- Every address moves by `delta = base − ImageBase`: segments, sections, exports, imports and
  thunks, entry points and TLS callbacks, `.pdata` function starts, and fixup slots. `imageBase`
  is the new base and `addressSlide` is the delta.
- Each base relocation is re-applied. `DIR64` adds the delta to 8 bytes, `HIGHLOW` to 4 bytes,
  `LOW` adds the low 16 bits of the delta, `HIGH` the high 16 bits, and `HIGHADJ` the high 16
  bits with the low half taken from the next entry. ARM64 images use only `DIR64`. ARMNT
  `THUMB_MOV32` and `ARM_MOV32` entries decode the 32-bit value of a MOVW/MOVT pair, add the delta
  and encode it back. MIPS and RISC-V types are skipped.
- The relocated slots are written into the file's private copy-on-write mapping. `bytes(at:)`,
  `readInteger`, the hex view, the native SLEIGH engine and the decompiler all see relocated
  pointers and absolute operands, for example the `call [__imp_X]` operand of 32-bit code.
  `.rebase` fixups hold the relocated targets. The file on disk is never written, and these
  writes are not patches (`isPatched` stays false). IAT slots are skipped, because the loader
  binds them. `Loader.load(url:)` maps the file again for every load, so loads at different
  bases do not interfere. Do not rebase a `MappedFile` you pass to `Loader.load(file:)` more
  than once.

The base must be page aligned. Windows itself uses 64 KiB alignment. A PE32 image must still fit
below 4 GiB. An image with `IMAGE_FILE_RELOCS_STRIPPED` set cannot be rebased. Each of these is
an `invalid_argument` error. Passing the preferred base is the same as passing nothing.

A rebased image has its own project file, because annotations are stored by address. Opening the
same path at another base gives a separate session.

## PDB debug info

[`SeePDB`](pdb.md) reads the PDB that the CodeView record names. It finds the PDB next to the
binary, or takes one given as `pdb_path`, and checks that its GUID and age match. It reads
procedures, data, publics, modules and TPI types. The `pdb_*` tools and `see pdb` apply the
names to the analysis and import types into the type archive.

When a matching PDB (same GUID and age) is found next to the binary or at the path its CodeView
record names, its names are applied when the binary's auto-analysis finishes, as `pdb_apply` with
publics would (each rename undoable, existing names kept). `Workspace(applyPDB: false)` or
`SEE_PDB_AUTO=0` turns this off; a missing or mismatched PDB is skipped silently.

## Language and compiler spec

PE images set `LoadedImage.languageOverride`, and `LoadedImage.languageID` returns it:

| Machine | Language id |
|---|---|
| x86-64 | `x86:LE:64:default:windows` (`x86-64-win.cspec`) |
| i386 | `x86:LE:32:default:windows` (`x86win.cspec`) |
| ARM64 | `AARCH64:LE:64:v8A:windows` (`AARCH64_win.cspec`, `AARCH64.sla`) |
| ARMNT | `ARM:LE:32:v8T:windows` (`ARM_win.cspec`, Thumb by default) |

All four are already bundled under `Sources/SeeSleigh/Processors`. For the Windows calling
convention to reach analysis and the decompiler, the engine pools must be created with
`image.languageID` instead of `image.architecture.languageID`
(`SeeAnalysis/Program.swift` and `SeeDecompiler/GhidraBackend.swift`).

## Limitations

- COFF object files (`.obj`) are loaded by `COFFLoader`, not this loader (see
  [formats.md](formats.md#coff-objects)).
- ARMNT code is assumed to be Thumb-2 throughout (Windows on ARM has no ARM-mode code).
- A hybrid (ARM64EC/ARM64X) image decodes one instruction set per load: a `LoadedImage` has one
  SLEIGH language, and x64 and AArch64 cannot share a decoder. Open it a second time with the
  other `architecture` to work on the other code.
- Authenticode signatures are listed, not verified: verification needs a PKCS#7/X.509 chain
  validator, the Authenticode image hash and a trust store, which belong to a signing tool rather
  than a disassembler's loader.

## Tests

`Tests/SeeTests/PETests.swift` builds minimal PE32+ (x86-64), PE32 (i386 DLL) and ARM64 images
byte by byte, because macOS has no PE files or `lld-link`. The tests check sections and zero
fill, named, ordinal and delay imports, thunks, exports and forwarders, relocations through
`pointer(at:)`, `.pdata` function starts, TLS callbacks, CodeView, machine rejection, the
Windows language in the native engine, analysis, the decompiler, and the `open_binary` tool.
The rebasing tests load the x86-64 image at another base and the i386 DLL at another base. They
check moved addresses, relocated pointers through `pointer(at:)` and `readInteger`, rewritten
absolute operands, analysis of the rebased DLL, the unchanged file, the `base` argument, and the
rejected bases. `LoaderGapTests` builds an ARMNT DLL with a `THUMB_MOV32` base relocation and
checks the language, the Thumb-bit-free entry point, Thumb decoding and the MOVW/MOVT pair after
rebasing, plus the ARMNT thunk scanner. `PDBTests` covers the PDB side (see [PDB debug info](pdb.md#tests)).

`Tests/SeeTests/PEMetadataTests.swift` builds an x86-64 image with a Rich header (valid checksum),
a load config (cookie, CFG check slot, a 5-byte-stride CFG table), bound imports, an incremental-
linking table reached from the entry point and an export, and a `.rsrc` with version info, a
manifest, a string table and an icon group, and checks the decoded metadata, the extra function
starts and symbols, and that `ExitProcess` reached through a thunk stops decoding. It checks
decorated no-return names (`DLL!name`, `__imp_`, `@N`, MSVC `?name@@`), an ARM64EC image in its x64
and ARM64 views, and PDB names applied on open (and not with `applyPDB: false`).

```
swift test --filter 'PETests|PDBTests|PEMetadataTests'
```
