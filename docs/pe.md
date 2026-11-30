# PE/COFF (Windows) binaries

See loads Windows executables and DLLs natively in Swift (`Sources/SeeLoaders/PELoader.swift`).
A PE file becomes the same `LoadedImage` a Mach-O file does, so auto-analysis, xrefs, strings,
the decompiler, the MCP tools, the CLI and the UI work on it unchanged.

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
| DOS header, `PE\0\0`, COFF header | Machine: AMD64 → `x86_64`, i386 → `x86`, ARM64 → `arm64`. Any other machine fails with `unsupported`, naming it (for example `PE machine 0x01c4 (ARM Thumb-2 (ARMNT))`). |
| Optional header (PE32 `0x10b` and PE32+ `0x20b`) | Image base, entry point, alignments, subsystem, subsystem version (→ `minOS`), the 16 data directories. A magic that does not match the machine's pointer size is `malformed`. |
| Section table | One `Segment` + one `Section` per section, named after it (`.text`). Long `/nnn` names are read from the COFF string table. A `HEADER` segment (read-only) maps the headers at the image base. |
| Imports (directory 1) | Every IAT slot becomes a `.pointer` `ImportRef` named `DLL!Function`, or `DLL!#ordinal`, plus a `.bind` fixup on the slot (so `boundImport(at:)` names it). |
| Delay-load imports (directory 13) | Same as imports; the delay IAT slot is the pointer site. Old VA-based descriptors (attribute bit 0 clear) are handled. |
| Import thunks | `jmp [IAT]` (`FF 25`, RIP-relative on x64 and absolute on i386) and the ARM64 `adrp x16 / ldr x16 / br x16` sequence are found by scanning code sections. Each one becomes a `.stub` `ImportRef`, so analysis makes it an import-stub function. |
| Exports (directory 0) | `ImageSymbol`s, `isExported`. Ordinal-only exports are named `Ordinal_<n>`. A forwarder becomes a `.data` symbol at its `"DLL.Function"` string. |
| Base relocations (directory 5) | `DIR64` and `HIGHLOW` entries become `.rebase` fixups that hold the pointer at the preferred image base. `pointer(at:)` returns them. Other relocation types are ignored. |
| Entry points | `entry` (AddressOfEntryPoint, when it is non-zero; DLLs without one have none) and `tls_callback_<i>` for each TLS callback. |
| Exception directory (directory 3) | x64 `RUNTIME_FUNCTION` and ARM64 `.pdata` begin addresses become `functionStarts`, which seed analysis. Chained x64 entries (`UNW_FLAG_CHAININFO`, or an indirect unwind RVA) and ARM64 fragment records are skipped, because they are not function starts. |
| Debug directory (directory 6) | The CodeView record (`RSDS`, or the older `NB10`). The GUID goes in `uuid`, and the PDB path and age are appended to `fileType`. The PDB itself is not read. |
| CLR directory (directory 14) | `fileType` gets ` (.NET)`. Managed metadata is not parsed. |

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
- Import thunks: the stub size (6 bytes on x86, 12 on ARM64) is stored in `reserved2` of the
  code section that holds them. Analysis reads this to size stub functions.

Everything reads from the shared `MappedFile`, so no section bytes are copied.

## Language and compiler spec

PE images set `LoadedImage.languageOverride`, and `LoadedImage.languageID` returns it:

| Machine | Language id |
|---|---|
| x86-64 | `x86:LE:64:default:windows` (`x86-64-win.cspec`) |
| i386 | `x86:LE:32:default:windows` (`x86win.cspec`) |
| ARM64 | `AARCH64:LE:64:v8A:windows` (`AARCH64_win.cspec`, `AARCH64.sla`) |

All three are already bundled under `Sources/SeeSleigh/Processors`. For the Windows calling
convention to reach analysis and the decompiler, the engine pools must be created with
`image.languageID` instead of `image.architecture.languageID`
(`SeeAnalysis/Program.swift` and `SeeDecompiler/GhidraBackend.swift`).

## Limitations

- The image is loaded at its preferred base. Relocations are recorded but never re-applied
  to a different base.
- No PDB parsing. Names come from exports and imports only.
- Resources (`.rsrc`), the load-config directory (CFG tables, SEH handler table), bound
  imports, Authenticode signatures and the Rich header are not parsed.
- No ARM64EC/ARM64X hybrid metadata. ARM64EC images (machine AMD64) load as x86-64.
- COFF object files (`.obj`) without an optional header are rejected.
- Thunk detection matches only the plain `jmp [IAT]` forms listed above. Incremental-linking
  `jmp rel32` tables are left to analysis.
- Analysis's built-in no-return list uses bare names (`exit`, `abort`), so
  `KERNEL32.dll!ExitProcess` is not marked no-return automatically.

## Tests

`Tests/SeeTests/PETests.swift` builds minimal PE32+ (x86-64), PE32 (i386 DLL) and ARM64 images
byte by byte, because macOS has no PE files or `lld-link`. The tests check sections and zero
fill, named, ordinal and delay imports, thunks, exports and forwarders, relocations through
`pointer(at:)`, `.pdata` function starts, TLS callbacks, CodeView, machine rejection, the
Windows language in the native engine, analysis, the decompiler, and the `open_binary` tool.

```
swift test --filter PETests
```
