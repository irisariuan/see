# PDB debug info

`SeePDB` is a native Swift reader for Microsoft PDB files (MSF 7.0, the format every MSVC and
`lld-link` since Visual C++ 7.0 writes). It reads the PDB of a PE binary into a plain Swift
model: procedures, data symbols, publics, modules and a type table. It can name the functions
and globals of an analysed `Program` and import types into the project's type archive, the same
way the [DWARF reader](dwarf.md) does for Mach-O and ELF.

## Finding and matching the PDB

`PDBDebugInfo.load(for:binaryURL:pdbPath:requireMatch:)` uses `pdbPath` when given. Otherwise it
tries these files, in order (`PDBLocator.candidates`):

1. The file name of the CodeView path next to the binary (`C:\build\app.pdb` → `<dir>/app.pdb`).
2. `<binary name>.pdb` next to the binary.
3. A symbol-store layout next to the binary: `<dir>/app.pdb/<GUID><age>/app.pdb`.
4. The CodeView path itself, when it is an absolute POSIX path.
5. The symbol cache (`<cache>/app.pdb/<GUID><age>/app.pdb`), filled from symbol servers by
   `fetch_symbols` (see [symbol servers](symbol-servers.md)).

The PE side comes from `PELoader.debugHeaders(file:)`, which re-reads the headers and returns the
CodeView (`RSDS`) record (GUID bytes, age, path) and the section table.

The PDB belongs to the binary when the info stream GUID equals the RSDS GUID, and the RSDS age
equals the info stream age or the DBI stream age. A mismatch, or a binary without a CodeView
record, throws `invalid_argument` unless `requireMatch` is false (`allow_mismatch` in the tools).
`origin.matches` records the result. NB10 (PDB 2.0) records are compared by signature, but PDB 2.0
files themselves are rejected as unsupported.

## What is parsed

| Stream | Result |
|---|---|
| MSF superblock and stream directory | Block size (512 to 32768), stream sizes and block lists. Absent streams (`0xFFFFFFFF`) are `nil`. |
| PDB info (1) | Version, signature, age, GUID (formatted like `LoadedImage.uuid`). |
| DBI (3) | Age, machine, symbol record stream index. Module info (`PDBModule`: name, object file, symbol stream, source file count). Section contributions (V60 and V2), with their RVAs. The optional debug header's section header stream. |
| Section headers (DBI optional header, slot 5) | Section RVAs used to turn `segment:offset` into an RVA. Without this stream, the PE's own section table is used. |
| Symbol records (DBI `SymRecordStream`) | `S_PUB32` → `PDBPublic` (code / function / managed flags). `S_GDATA32` / `S_LDATA32` → `PDBGlobal`. |
| Module streams (C13) | `S_GPROC32` / `S_LPROC32` and their `_ID` forms → `PDBFunction` (RVA, size, type, module). `S_LDATA32` / `S_GDATA32` → module-local `PDBGlobal`s. |
| TPI (2) | `PDBTypeTable` (see below). |
| IPI (4) | `LF_FUNC_ID` / `LF_MFUNC_ID`, so `S_*PROC32_ID` records get their function type. |

Each `address` field is the loaded image base plus the RVA. A rebased image (see
[PE rebasing](pe.md#rebasing)) therefore moves every PDB address with it. A bare PDB parsed with
`PDBDebugInfo(file:)` uses base 0, so `address` equals the RVA.

### Types

`PDBTypeTable` decodes every TPI record and indexes it by type index. Simple types below `0x1000`
(`T_INT4`, `T_64PCHAR`, ...) are synthesized, including their pointer modes.

| Leaf | Model |
|---|---|
| `LF_STRUCTURE`, `LF_CLASS`, `LF_INTERFACE`, `LF_UNION` | `structure` / `class` / `interface` / `union` with size, name, unique name and members from the field list. Forward references resolve to the definition with the same unique name (or name). |
| `LF_ENUM` | `enumeration` with its underlying type and `LF_ENUMERATE` values. |
| `LF_FIELDLIST` | `LF_MEMBER`, `LF_STMEMBER`, `LF_BCLASS`, `LF_ENUMERATE`, `LF_INDEX` continuations. `LF_VBCLASS`, `LF_IVBCLASS`, `LF_METHOD`, `LF_ONEMETHOD`, `LF_NESTTYPE` and `LF_VFUNCTAB` are skipped. `LF_PAD` bytes are skipped. |
| `LF_BITFIELD` | The member gets the storage type, bit position and width. |
| `LF_POINTER` | Pointee, size, mode (pointer, `&`, `&&`, member pointers), `const`/`volatile`. |
| `LF_MODIFIER` | `const` / `volatile` qualifier. |
| `LF_ARRAY` | Element type and total byte size. The count is size ÷ element size. |
| `LF_PROCEDURE`, `LF_MFUNCTION`, `LF_ARGLIST` | Return type, parameters, variadic (a trailing `T_NOTYPE`), class and `this` type. |

All numeric leaves (`LF_CHAR` … `LF_UQUADWORD`) are decoded. The table can spell types
(`name(of:)`, `declaration(of:named:)`, `signature(of:named:)`) and dump record layouts
(`layout(of:)`).

### Names

Procedure and data records carry undecorated names. Publics carry linker names, which
`PDBNames.undecorate` simplifies: `?name@Scope@@…` becomes `Scope::name`, `_name@8` and
`@name@8` become `name`, and on x86 a leading `_` is dropped. Special MSVC names (`??0…`,
`??_7…`) stay decorated.

## Robustness

The reader works on the memory-mapped PDB. Stream bytes are read in place through the block
map. Only a record that straddles two non-adjacent blocks is copied, into a small temporary
buffer. Every read is bounds-checked:

- The superblock, block map and directory must be well-formed, or `init` throws `malformed`.
- Blocks past the end of a truncated file are unreadable. A stream that needs one is treated as
  absent.
- A record with an impossible length ends that stream's walk. A field list stops at the first
  unknown sub-record. Numeric leaves of an unknown width are rejected.
- Damaged or missing streams are skipped and described in `diagnostics`. The DBI, symbol, module
  and TPI streams are independent: one damaged stream does not hide the others.

`PDBTests.corruptInputNeverCrashes` truncates a PDB at many points and applies 400 rounds of
random byte flips, checking that parsing and type spelling never trap.

## Tools and CLI

| Tool | What it does |
|---|---|
| `pdb_info` | Location, GUID/age and match, MSF block size and stream count, machine, counts, modules, diagnostics |
| `pdb_symbols` | `kind` `function` (with signature, size, module), `global` (with type) or `public` (with the undecorated name). `filter`, `address`, paged. |
| `pdb_types` | List with `filter`/`kind` (forward references hidden unless `all`), or one layout by `name` or `id` (`"0x1004"`) |
| `pdb_import_type` | Import a type (by `id` or `name`) and the layouts it references into the type archive, as one undoable edit |
| `pdb_apply` | Rename unnamed functions and globals: procedures, data and (with `publics`, default on) undecorated publics. `dry_run`, `functions`, `globals`, `define_functions`. |

Every tool takes `pdb_path` and `allow_mismatch`. Parsed PDBs are cached per open binary.

`pdb_apply` works like `dwarf_apply`. An address that already has a real name (export, entry
point, user rename) keeps it. A name that already names another address is skipped. Each rename
is one undoable edit.

```
see pdb info app.exe
see pdb symbols app.exe --kind public --filter Widget
see pdb types app.exe --name point
see pdb apply app.exe --save
see pdb import-type app.exe point
see pdb info app.exe --pdb ~/symbols/app.pdb --allow-mismatch
```

## Limitations

- Only MSF 7.0 PDBs are read. PDB 2.0 (`JG`) files and the "big MSF" variant are rejected.
- Locals and parameters (`S_REGREL32`, `S_LOCAL`, `S_DEFRANGE*`), blocks, inline sites and thunks
  are not read. Neither are C13 line tables, so there is no file:line lookup.
- Thread-local data (`S_GTHREAD32` / `S_LTHREAD32`), constants and `S_UDT` records are skipped.
- The publics hash table and the global symbol hash are not used. Lookups walk the parsed arrays.
- Virtual base classes, methods and nested types are not modelled. Class layouts include data
  members and non-virtual base classes only.
- Type-server PDBs (`/Zi` with an external type server) and `/DEBUG:FASTLINK` PDBs, which keep
  types in the object files, have no types here.
- No UI: the Debug Info tool window shows DWARF only.

## Tests

`Tests/SeeTests/PDBTests.swift` builds a complete MSF 7.0 PDB byte by byte, with info, TPI, DBI,
IPI, symbol record, module and section header streams. It does this once laid out contiguously
and once scattered across non-adjacent blocks. It also builds a PE32+ image whose RSDS record
matches the PDB. The tests check streams, modules, contributions, procedures, globals and publics,
every supported type leaf, undecoration, GUID/age matching and rejection, locating the PDB next to
the binary, rebased addresses, corrupt input, and the five tools end to end.

```
swift test --filter PDBTests
```
