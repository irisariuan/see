# PDB debug info

`SeePDB` is a native Swift reader for Microsoft PDB files (MSF 7.0, the format every MSVC and
`lld-link` since Visual C++ 7.0 writes). It reads the PDB of a PE binary into a plain Swift
model: procedures with their parameters, locals, blocks and inline sites, data and thread-local
symbols, constants, user types, thunks, publics, modules, line tables and a type table. It can
name the functions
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
`origin.matches` records the result. NB10 (PDB 2.0) records are compared by signature; a PDB 2.0
file's GUID is its 8-digit hex signature.

## What is parsed

| Stream | Result |
|---|---|
| MSF superblock and stream directory | Block size (512 to 32768), stream sizes and block lists. Absent streams (`0xFFFFFFFF`) are `nil`. The directory's block numbers are read from the block-map blocks listed in the superblock from offset 52: one for most files, several for a "big MSF" whose directory needs more block numbers than one block holds. PDB 2.0 (`JG`, "small MSF") files are read too: 16-bit page numbers, a header with the page size, page count and directory size, and a directory of `{size, reserved}` pairs followed by each stream's page list. `MSFFile.isPDB20` tells them apart. |
| PDB info (1) | Version, signature, age, GUID (formatted like `LoadedImage.uuid`). An NB10-era info stream (12 bytes, or a version before 20000404) has no GUID: the GUID is the signature in hex. The named-stream map (`namedStreams`: `/names`, `/LinkInfo`, ...) and the feature codes after it (`features`; `MINI` marks a `/DEBUG:FASTLINK` PDB, `isFastLink`). |
| DBI (3) | Age, machine, global/public/symbol record stream indices. Module info (`PDBModule`: name, object file, symbol stream, source file count, C11 and C13 line byte counts). Section contributions (V60 and V2, and `SC40` when the version word is unknown), with their RVAs. The optional debug header's section header stream. Module records come in three layouts: 64 bytes (`MODI`, VC 7.0+), 56 bytes (VC 6.0: no source and PDB name indices) and 48 bytes (`MODI50`, VC 4.1–5.0). The DBI version picks the order they are tried in, and the layout whose records end exactly at the substream end, with every symbol stream present, wins. The pre-VC 4.1 header (24 bytes: 16-bit global, public and symbol record stream numbers, then the module and contribution sizes; told apart from the newer header, whose signature is −1, by the version word at offset 4) is read too. |
| Section headers (DBI optional header, slot 5) | Section RVAs used to turn `segment:offset` into an RVA. Without this stream, the PE's own section table is used. |
| Symbol records (DBI `SymRecordStream`) | `S_PUB32` → `PDBPublic` (code / function / managed flags). `S_GDATA32` / `S_LDATA32` → `PDBGlobal`. `S_GTHREAD32` / `S_LTHREAD32` → `PDBGlobal` with `isThreadLocal` (the RVA is the offset in the `.tls` section). `S_CONSTANT` → `PDBConstant`, `S_UDT` → `PDBUserType`. `S_PROCREF` / `S_LPROCREF` resolve to the module's procedure. The older 16-bit-type (`_16t`) and length-prefixed-name (`_ST`) forms of all of these too. |
| Global and publics hash tables (DBI `GlobalStreamIndex`, `PublicStreamIndex`) | The VC 7.0+ GSI hash: header, hash records (symbol record offset + 1), the 4097-bit bucket bitmap and the bucket offsets. Names hash with CodeView's `hashStringV1` into 4096 buckets. `symbols(named:)` finds a name in both tables without walking the arrays. The publics stream adds the address map (record offsets sorted by address), used by `publicSymbol(at:)`. |
| Module streams | `S_GPROC32` / `S_LPROC32` and their `_ID`, `_16t` and `_ST` forms → `PDBFunction` (RVA, size, type, module). Inside a procedure: `S_FRAMEPROC` (frame size and the registers locals and parameters are addressed from), `S_REGREL32`, `S_BPREL32`, `S_REGISTER` and `S_LOCAL` with its `S_DEFRANGE_REGISTER`, `_FRAMEPOINTER_REL`, `_SUBFIELD_REGISTER`, `_REGISTER_REL` and `_FRAMEPOINTER_REL_FULL_SCOPE` ranges and gaps → `PDBVariable`s; `S_BLOCK32` → nested `PDBBlock`s with their own variables; `S_INLINESITE` / `S_INLINESITE2` → `PDBInlineSite` (inlinee function id and name, call-site file and line from the inlinee line table, code ranges from the binary annotations, variables, depth). `S_THUNK32` → `PDBThunk` (adjustor thunks with their adjustment and target). Data, thread-local, constant and UDT records (all forms) → module-local entries. Module streams with CodeView signature 1, 2 or 4 are accepted. |
| Module line tables | C13 subsections: `DEBUG_S_LINES` (with columns), `DEBUG_S_FILECHKSMS` and `DEBUG_S_INLINEELINES`, with file names from `/names`. C11 line blocks (VC 6.0 and earlier: per file, per segment, offset/line pairs). Together they form `lines` (`PDBLineTable`): `lookup(_:)` and `sourceLocation(for:)` give file, line and column of an address, `addresses(file:line:)` the statement addresses of a line. |
| TPI (2) | `PDBTypeTable` (see below). |
| IPI (4) | `LF_FUNC_ID` / `LF_MFUNC_ID`, so `S_*PROC32_ID` records and inline sites get their function type and name. |

Parameters are told apart from locals by the procedure's type: a procedure with *n* parameters
lists its first *n* variables as parameters (`S_REGREL32` and `S_LOCAL` carry no parameter flag
the reader can rely on; `S_LOCAL`'s `fIsParam` is used when set).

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
| `LF_FIELDLIST` | `LF_MEMBER`, `LF_STMEMBER`, `LF_BCLASS`, `LF_ENUMERATE`, `LF_INDEX` continuations. `LF_VBCLASS` / `LF_IVBCLASS` → `virtualBases` (base, direct or indirect, vbptr offset, vbtable slot, access). `LF_ONEMETHOD` and `LF_METHOD` (through its `LF_METHODLIST`) → `methods` (name, type, access, kind such as virtual or static, vtable offset of introducing virtuals). `LF_NESTTYPE` → `nestedTypes`. `LF_VFUNCTAB` → `vfptrType`. `LF_VFUNCOFF` and friend records are skipped. `LF_PAD` bytes are skipped. |
| `LF_BITFIELD` | The member gets the storage type, bit position and width. |
| `LF_POINTER` | Pointee, size, mode (pointer, `&`, `&&`, member pointers), `const`/`volatile`. |
| `LF_MODIFIER` | `const` / `volatile` qualifier. |
| `LF_ARRAY` | Element type and total byte size. The count is size ÷ element size. |
| `LF_PROCEDURE`, `LF_MFUNCTION`, `LF_ARGLIST` | Return type, parameters, variadic (a trailing `T_NOTYPE`), class and `this` type. |

All numeric leaves (`LF_CHAR` … `LF_UQUADWORD`) are decoded. The table can spell types
(`name(of:)`, `declaration(of:named:)`, `signature(of:named:)`) and dump record layouts
(`layout(of:)`, which lists virtual bases, the vfptr, nested types and methods too).

Older compilers wrote other leaf numbers for the same records, and they decode into the same
model:

- VC 5.0–6.0 `_ST` leaves (0x1003–0x1007, `LF_MEMBER_ST` and the other 0x14xx field records):
  32-bit type indices, names with a length byte.
- PDB 2.0 `_16t` leaves (0x0001–0x0009, 0x0201–0x0206, field records 0x0400–0x040c): 16-bit type
  indices, names with a length byte. A PDB 2.0 TPI header has 16-bit first and last indices; the
  reader accepts the 16-, 14- and 12-byte header variants and keeps the one whose records fill the
  stream exactly. Near (16-bit) pointers are 2 bytes, far and huge pointers 4.

#### Types outside the PDB

A `/DEBUG:FASTLINK` PDB keeps no types of its own: each module's types stay in its object file's
`.debug$T` section, either as records (`/Z7`) or as an `LF_TYPESERVER2` record naming the
compiler's type-server PDB (`/Zi`, `vc140.pdb`). `moduleTypes(_:)` loads them on first use: it
looks for the object file at its recorded path and next to the PDB, reads `.debug$T`, and for a
type server opens that PDB (next to the object or the PDB) and checks its GUID. The result
(`PDBModuleTypes`) gives the module's type table and resolves a procedure's function id to its
type (`functionType(_:)`). When a file is missing, `externalTypeDiagnostics` says which and where
it looked. For an ordinary PDB, `moduleTypes(_:)` returns the PDB's own table.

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
| `pdb_info` | Location, GUID/age and match, MSF block size and stream count, machine, FASTLINK flag, counts (functions, globals, publics, thunks, constants, UDTs, types, line rows, hash table entries), modules, diagnostics |
| `pdb_symbols` | `kind` `function` (with signature, size, module; `details` adds frame size, parameters, locals, blocks and inline sites with their locations), `global` (with type and `thread_local`), `public` (with the undecorated name), `thunk`, `constant` or `udt`. `filter`, `address`, paged. `name` looks an exact name up in the global and publics hash tables, whatever its kind. For a FASTLINK PDB, function types come from the module's object file or type server. |
| `pdb_line` | `address` → file, line, column and the containing procedure; `file` (path suffix, case-insensitive) + `line` → the statement addresses of that line |
| `pdb_types` | List with `filter`/`kind` (forward references hidden unless `all`), or one layout by `name` or `id` (`"0x1004"`) |
| `pdb_import_type` | Import a type (by `id` or `name`) and the layouts it references into the type archive, as one undoable edit |
| `pdb_apply` | Rename unnamed functions and globals: procedures, data and (with `publics`, default on) undecorated publics. `dry_run`, `functions`, `globals`, `define_functions`. |

Every tool takes `pdb_path` and `allow_mismatch`. Parsed PDBs are cached per open binary.
`pdb_types` layouts include `virtual_bases`, `methods`, `nested_types` and `has_vfptr`.

In the app, the Debug Info tool window uses the `pdb_*` tools for PE binaries: "Choose PDB…"
picks the file, the Functions tab lists procedures, the Types tab shows layouts and imports them,
and the line under the toolbar shows the file and line of the selected address. The inspector and
the listing's source-line annotations read the PDB line tables through `DebugInfoQueries`.

`pdb_apply` works like `dwarf_apply`. An address that already has a real name (export, entry
point, user rename) keeps it. A name that already names another address is skipped. Each rename
is one undoable edit.

```
see pdb info app.exe
see pdb symbols app.exe --kind public --filter Widget
see pdb symbols app.exe --name g_counter
see pdb line app.exe 0x140001020
see pdb line app.exe widget.cpp:42
see pdb types app.exe --name point
see pdb apply app.exe --save
see pdb import-type app.exe point
see pdb info app.exe --pdb ~/symbols/app.pdb --allow-mismatch
```

## Limitations

What is left comes from the format or from what can be tested on macOS:

- FASTLINK and type-server types need the object files and the type-server PDB on disk, at their
  recorded path or next to the PDB. The PDB itself holds no copy of them; without the files, those
  modules have no types and `externalTypeDiagnostics` says which file is missing.
- `S_DEFRANGE` and `S_DEFRANGE_SUBFIELD` describe a variable's location as a DIA "program" (a
  location the debugger evaluates with its own engine). There is no documented static meaning, so
  such ranges are kept without a location. The register, register-relative and frame-relative
  `S_DEFRANGE_*` forms are fully decoded.
- Parameters are told apart from locals by the procedure's parameter count when the records do
  not say (see *What is parsed*). Hand-written assembly or unusual record orders can put a local
  first.
- The PDB 2.0 (`JG`), VC 4.1–5.0 (`MODI50`, `SC40`) and VC 6.0 (56-byte module record, C11 lines,
  `_ST` records) layouts follow the published CodeView headers and are checked with synthetic files
  only: no MSVC toolchain of that age runs on macOS, and no real files are in the test fixtures.

## Tests

`Tests/SeeTests/PDBTests.swift` builds a complete MSF 7.0 PDB byte by byte, with info, TPI, DBI,
IPI, symbol record, module and section header streams. It does this once laid out contiguously
and once scattered across non-adjacent blocks. It also builds a PE32+ image whose RSDS record
matches the PDB. The tests check streams, modules, contributions, procedures, globals and publics,
every supported type leaf, undecoration, GUID/age matching and rejection, locating the PDB next to
the binary, rebased addresses, corrupt input, and the five tools end to end.

`LoaderGapTests` builds a PDB 2.0 (`JG`) small-MSF file with an NB10 info stream, a pre-VC 4.1 DBI
(one `MODI50` module), `_16t` publics and globals and a C11 module stream with `S_GPROC32_16t`, and an
MSF 7.0 file with 512-byte blocks and 17,000 streams whose directory block map spans two
non-adjacent blocks listed in the superblock.

`PDBProTests` covers the rest, again with synthetic files:

- An x64 PDB with a named-stream map and `/names`; a TPI with a virtual base, `LF_ONEMETHOD`,
  `LF_METHOD` + `LF_METHODLIST`, `LF_NESTTYPE` and `LF_VFUNCTAB`; an IPI `LF_FUNC_ID`; publics, data,
  thread-local, constant, UDT and `S_PROCREF` records indexed by GSI global and publics hash tables
  (with the address map); and a module with `S_FRAMEPROC`, `S_REGREL32` parameters and locals, a
  block with `S_BPREL32`, an inline site with binary annotations, `S_LOCAL` with
  `S_DEFRANGE_REGISTER` (and a gap) and `_FRAMEPOINTER_REL_FULL_SCOPE`, an adjustor thunk, and C13
  checksums, lines with columns and inlinee lines. The tests check variables and their locations,
  blocks, inline sites, thunks, TLS, constants, UDTs, line lookup both ways, hash lookup by name and
  by address, the class model and its layout, and `pdb_line`, `pdb_symbols` (`name`, `details`,
  kinds) and the inspector's line lookup end to end.
- `hashStringV1` against values from an independent implementation.
- A PDB 2.0 small-MSF file with `_16t` type records.
- A VC 6.0 PDB: DBI version 19970606, 56-byte module record, `SC40` contributions, `_ST` type and
  symbol records, C11 lines.
- A FASTLINK PDB with a `/Z7` object, an object naming a type server, the type server itself and a
  module whose object is missing; and a type server with the wrong GUID.

```
swift test --filter "PDBTests|PDBProTests|LoaderGapTests"
```
