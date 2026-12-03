# lim-debuginfo progress (DWARF + PDB Limitations)

Branch: `claude/lim-debuginfo-4a6ef7`. Builds (`swift build --product see`). Not merged.

## Done (DWARF, code only, checked by hand with the CLI)

- Big-endian: `DWCursor`/`DWBuf` carry byte order (`DWARFSections.bigEndian`); DWARF 2/3
  `bit_offset` handled for BE. Checked on clang `aarch64_be` / `armebv7` objects.
- Debug relocations for every arch: `Sources/SeeDWARF/DWARFELF.swift` (`ELFDebugFile`,
  `DebugRelocation`): x86/x86-64, AArch64, ARM, MIPS (incl. MIPS64 r_info), PPC/PPC64,
  RISC-V and LoongArch ADD/SUB/SET/ULEB128, SPARC, s390, SH, m68k, Xtensa, BPF, Hexagon,
  OpenRISC, AVR, MSP430, PA-RISC, plus DTP-relative TLS. Replaces `ELFLoader.relocatedSection`
  for debug sections. Unknown types go into diagnostics.
- Compressed sections: `SHF_COMPRESSED` zlib (libcompression) and zstd (new Swift decoder
  `Zstd.swift`), and GNU `.zdebug_*`. zlib was checked with `clang -gz=zlib`. zstd is NOT tested yet.
- Split DWARF: `DWARFSplit.swift` (`.dwo` lookup by comp_dir/dwo_name/binary dir, `<binary>.dwp`
  with cu/tu index v2+v5), skeleton patching in `DWARFContext.readRoot`, file tags (bits 48–62)
  on DIE refs, GNU `.debug_loc.dwo`. DWARF 4 and 5 `.dwo` checked. `.dwp` NOT tested.
- Mach-O debug maps: `DWARFDebugMap.swift` (N_OSO/N_FUN/N_STSYM/N_GSYM, `lib.a(member.o)`),
  address map applied to functions, globals and line rows. Checked with a two-object arm64 exe.
- Expression evaluator: `DWARFExpression.swift` decodes all DW_OP (v2–5 + GNU); new
  `DWARFLocation` cases `computed`, `pieces`, `implicitValue`, `optimizedOut`; JSON in Tools+DWARF.
- Inlined subroutines: `DWARFInlinedCall` has parameters, locals, entry, column, dieOffset.
- VLIW `op_index`: line program, `DWARFLineTable.Row.opIndex`, `DWARFSourceLocation.opIndex`.

## Half-done / not started

- Tests: none added yet. Needed in `Tests/SeeTests/DWARFTests.swift`: BE objects
  (aarch64_be, `-gdwarf-2` bitfields), `-gz=zlib`, zstd (embed a frame made with `zstd`; build an
  SHF_COMPRESSED zstd ELF in-test), `-gsplit-dwarf` v4/v5 compared with non-split output,
  a synthetic `.dwp` (ELF writer + cu_index), debug map exe (link two `.o`, no dsymutil),
  expression rendering unit tests, inlined params, a hand-built line program with max_ops > 1,
  RISC-V ADD/SUB/ULEB relocation unit tests on `DebugRelocation.apply`.
- `docs/dwarf.md`: update What is parsed / Model / Limitations (only supplementary `dwz`
  files remain; say why or implement).
- CLI text output for inlined params and computed locations (Sources/see) not checked.
- PDB: nothing started. All items in the task remain (JG types, VC 4.1–6.0 MODI check,
  S_REGREL32/S_LOCAL/S_DEFRANGE*/blocks/inline sites/thunks, C13 lines, TLS/constants/S_UDT,
  publics/globals hash, virtual bases/methods/nested types, type server + FASTLINK, Debug Info
  window PDB tab), with tests in `PDBTests.swift` and `docs/pdb.md`.

## Next steps

1. Run `swift test --filter DWARFTests` (outside the sandbox) and fix regressions (relocation
   path changed for all ELF objects; discarded-COMDAT symbols now resolve to 0).
2. Add the DWARF tests above, then update `docs/dwarf.md`.
3. Start PDB work in `Sources/SeePDB`.
