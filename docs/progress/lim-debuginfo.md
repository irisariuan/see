# lim-debuginfo progress (DWARF + PDB Limitations)

Branch: `claude/lim-debuginfo-4a6ef7`. Not merged (the coordinator merges).

## Status: done

All DWARF and PDB Limitations items from the brief are closed, with tests and docs.

- DWARF: big-endian, all ELF debug relocation types, zlib/zstd/.zdebug, split DWARF (.dwo, .dwp),
  dwz supplementary files, Mach-O debug maps, the full DW_OP evaluator, inlined subroutines with
  their variables (also in the CLI), VLIW op_index. Tests: `DWARFProTests` (28). Docs:
  `docs/dwarf.md`.
- PDB: PDB 2.0 `_16t` and VC 5–6 `_ST` types, VC 4.1–6.0 module layouts (detected by fit),
  locals/params (S_REGREL32, S_BPREL32, S_REGISTER, S_LOCAL + S_DEFRANGE_*), blocks, inline sites,
  thunks, TLS, constants, S_UDT, C13 and C11 lines, GSI global/publics hash + address map,
  virtual bases/methods/nested types, FASTLINK (/Z7 objects and LF_TYPESERVER2 type servers),
  `pdb_line` tool and `see pdb line`, `pdb_symbols` name/details/new kinds, the Debug Info window
  and inspector lines for PE. Tests: `PDBProTests` (11) plus `PDBTests`/`LoaderGapTests`. Docs:
  `docs/pdb.md`.

## Left, with reasons (in the Limitations sections)

- DWARF: symbolic-only evaluation (no live registers/memory), referenced files (.dwo, .dwp, dwz,
  debug-map objects) must exist on disk, code relocations are not applied to non-debug sections.
- PDB: FASTLINK/type-server types need the object and type-server files on disk; S_DEFRANGE and
  S_DEFRANGE_SUBFIELD (DIA programs) have no static location; parameter/local split falls back to
  the procedure's parameter count; JG, VC 4.1–5.0 and VC 6.0 layouts are checked with synthetic
  files only (no real files or toolchain on macOS).
