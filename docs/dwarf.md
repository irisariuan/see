# DWARF debug info

`SeeDWARF` is a native Swift DWARF reader. It reads debug info embedded in a binary or object
file, or from a separate dSYM bundle, and turns it into a plain Swift model: functions with
parameters and locals, globals, a type graph, and a line table. It can also name the functions
and globals of an analysed `Program`.

## Where debug info comes from

`DWARFDebugInfo.load(for:binaryURL:dsymPath:requireUUIDMatch:)` looks in this order:

1. `dsymPath`, when given: a `.dSYM` bundle (the entry in `Contents/Resources/DWARF` named like
   the binary, or the only entry) or a DWARF/Mach-O file.
2. DWARF embedded in the binary. Sections are found by name only (`LoadedImage.sections`), so
   Mach-O `__DWARF,__debug_*` (object files, binaries linked with embedded DWARF) and ELF
   `.debug_*` sections both work.
3. `<binary>.dSYM/Contents/Resources/DWARF/<name>` next to the binary, then
   `<Bundle>.app.dSYM/...` (or `.framework.dSYM`, ...) next to the enclosing bundle.
4. ELF only: separate debug info by GNU build id, in the symbol cache
   (`<cache>/buildid/<id>/debuginfo`, fetched from debuginfod by `fetch_symbols`, see
   [symbol servers](symbol-servers.md)) and `/usr/lib/debug/.build-id/<xx>/<rest>.debug`.
5. Mach-O only: the binary's debug map (see below), when it has no dSYM.

Whichever file is used may pull in more files. Their paths are listed in `origin.additional_files`:

- **Split DWARF** (`-gsplit-dwarf`, DWARF 4 GNU and DWARF 5). Each skeleton unit is completed from
  `<binary>.dwp` when it exists (DWARF 4 and 5 `.debug_cu_index`/`.debug_tu_index`), otherwise from its
  `.dwo` file, looked up by `DW_AT_comp_dir` + `DW_AT_dwo_name`, then next to the binary. The split
  unit takes `addr_base`, `ranges_base`, `low_pc`, `comp_dir` and `stmt_list` from its skeleton, and
  reads `.debug_addr`, `.debug_ranges` and (when it has none) `.debug_line` from the main file.
  The GNU `.debug_loc.dwo` entry format is read. A `.dwo` that is not found is a diagnostic.
- **Supplementary files** (`dwz -m`). `.gnu_debugaltlink` or DWARF 5 `.debug_sup` names the file.
  It is looked up as written, next to the debug file, by build id in `/usr/lib/debug/.build-id`, and
  in `.dwz/`. `GNU_ref_alt`/`ref_sup4`/`ref_sup8` references and `GNU_strp_alt`/`strp_sup` strings are
  resolved in it, and its partial units add their types to the type graph.

Every file has a tag in bits 48-62 of its DIE references, so offsets of different files never
collide.

### Mach-O debug maps

A Mach-O binary linked without `dsymutil` keeps its debug info in the object files. Its `N_OSO`
stabs name them (`lib.a(member.o)` for archive members), and `N_FUN`, `N_STSYM`, `N_LCSYM` and
`N_GSYM` give the final address of each function and variable. See loads each object (the slice of
the binary's architecture), reads its DWARF and moves every function, global, range and line row to
the linked address, symbol by symbol. Code that the linker dropped has no entry and is left out.
Objects that are missing or unreadable are diagnostics. `origin.kind` is `debug_map`.

The dSYM is loaded with See's own Mach-O loader (for a universal dSYM, the slice that matches
the binary's architecture). When both files have an `LC_UUID`, they must match. A mismatch
throws `invalid_argument` unless `requireUUIDMatch` is false. `origin.uuidMatch` records the
result (`nil` when either UUID is missing).

Sections read: `debug_info`, `debug_abbrev`, `debug_str`, `debug_line`, `debug_line_str`,
`debug_str_offsets` (Mach-O `__debug_str_offs`), `debug_addr`, `debug_rnglists`,
`debug_loclists`, `debug_ranges`, `debug_loc`, `debug_types`, and the `.dwo` variants and
`debug_cu_index`/`debug_tu_index` of split DWARF.

### ELF sections: byte order, compression, relocations

ELF debug sections are read by `ELFDebugFile` (`DWARFELF.swift`) straight from the file, for
ELF32 and ELF64 in either byte order. Every read honours the file's byte order, so big-endian
targets (MIPS, PowerPC, s390x, SPARC, `aarch64_be`, ARM BE8) work like little-endian ones.

Compressed sections are inflated once, when they are first read:

- `SHF_COMPRESSED` with `ELFCOMPRESS_ZLIB` (zlib, through libcompression) or `ELFCOMPRESS_ZSTD`
  (a Swift zstd decoder in `Zstd.swift`: raw, RLE and compressed blocks, FSE and Huffman tables,
  repeat offsets, skippable frames).
- GNU `.zdebug_*` sections (`ZLIB` + 8-byte big-endian size + zlib stream).

Corrupt data is a diagnostic and the section is skipped. `dwarf_info` lists the sections that were
compressed.

In an ELF `.o` the debug sections hold section-relative values (zero for RELA objects) and the real
ones live in `.rela.debug_*` (`.rel.*` with in-place addends). For such images each debug section is
copied once with its relocations applied against the loader's synthetic layout: section symbols of
allocated sections resolve to their synthetic address (`.text` at `0x10000` by default), symbols of
non-allocated sections (`.debug_str`, `.debug_line`, …) to 0, and TLS symbols to their offset in the
TLS block. `DebugRelocation` knows the data relocations that compilers emit in debug sections for
every common architecture:

| Machine | Types |
|---|---|
| x86-64, i386 | 8/16/32/64-bit absolute, PC-relative, `DTPOFF32/64` |
| AArch64 | `ABS16/32/64`, `PREL16/32/64`, `TLS_DTPREL64` |
| ARM | `ABS8/16/32`, `TARGET1`, `REL32`, `TLS_LDO32` |
| MIPS, MIPS64 | `16`, `32`, `64`, `REL32`, `TLS_DTPREL32/64` (with the 0x8000 bias); MIPS64 `r_info` layout |
| PowerPC, PowerPC64 | `ADDR16/32/64`, `UADDR32`, `REL32/64`, `DTPREL32/64` (0x8000 bias) |
| RISC-V | `32`, `64`, `ADD8/16/32/64`, `SUB6/8/16/32/64`, `SET6/8/16/32`, `32_PCREL`, `SET_ULEB128`/`SUB_ULEB128`, `TLS_DTPREL32/64` |
| LoongArch | `32`, `64`, `ADD8/16/24/32/64`, `SUB8/16/24/32/64`, `ADD6`/`SUB6`, `ADD_ULEB128`/`SUB_ULEB128`, `32_PCREL`, `64_PCREL`, `TLS_DTPREL32/64` |
| Others | SPARC, s390x, SuperH, m68k, Xtensa, BPF, Hexagon, OpenRISC, AVR, MSP430, PA-RISC: their absolute and PC-relative data types |

A relocation type that is not known is reported once per section in the diagnostics. Mach-O
objects need nothing: their debug sections already hold in-object addresses.

## What is parsed

- DWARF versions 2 to 5, in 32-bit and 64-bit format. Compile, partial, type and skeleton units,
  including DWARF 4 `.debug_types` units.
- Every `DW_FORM`, including `strx1-4`, `addrx1-4`, `rnglistx`, `loclistx`, `data16`,
  `implicit_const`, `ref_sig8` and `indirect`. The GNU index forms and the supplementary-file
  forms (`ref_sup4/8`, `strp_sup`, `GNU_ref_alt`, `GNU_strp_alt`) are also read.
- `DW_AT_specification` and `DW_AT_abstract_origin` chains, also across units (`ref_addr`), so
  out-of-line C++ methods and concrete inlined instances get their names, types and
  declaration lines.
- Range lists (v5 `rnglists` and v2-4 `ranges`) and location lists (v5 `loclists` and v2-4 `loc`).
- Line programs v2-5, with DWARF 5 directory/file entry formats (`line_strp`, MD5). For VLIW
  targets (`maximum_operations_per_instruction` > 1) the `op_index` is tracked as DWARF 4 defines
  it, and each row and source location carries it (`opIndex`).
- Location expressions, by the evaluator in `DWARFExpression.swift` (see below).
- Inlined subroutines (`DW_TAG_inlined_subroutine`), nested to any depth, with their own formal
  parameters and variables.

### Location expressions

Every DWARF 2-5 operation and the GNU extensions (`GNU_entry_value`, `GNU_parameter_ref`,
`GNU_push_tls_address`, `GNU_addr_index`, `GNU_const_index`, `GNU_implicit_pointer`,
`GNU_uninit`, the typed-stack `GNU_*_type` forms) are decoded. The evaluator then runs the
expression on a symbolic stack:

- Simple results stay simple: `fbreg`, `bregN`, `regN`, `addr`/`addrx`, `constu` + `stack_value`,
  `call_frame_cfa`.
- Arithmetic on registers, memory loads (`deref`, `deref_size`, `xderef`), `entry_value`, TLS and
  `implicit_pointer` fold into one `computed` location with a readable form, such as `[[rbp-8]+0x10]`
  or `value(rdi+1)`.
- `piece`/`bit_piece` give `pieces` (each with its size, bit offset and location; a missing location
  is an optimized-out piece). `implicit_value` gives its bytes. An empty expression is `optimizedOut`.
- Control flow (`bra`, `skip`) and calls (`call2/4`, `call_ref`) cannot be folded. They stay
  `computed` with the operations shown as DWARF assembly (`DW_OP_lit0, DW_OP_bra +1, …`).
- Only an operation that cannot be decoded at all leaves the raw `expression` bytes.

### Laziness and speed

`DWARFDebugInfo.init` only scans the unit headers and reads each unit's root DIE in parallel.
The first access to `functions`, `globals` or `typeGraph` walks every unit's DIE tree once,
with one unit per task on `DispatchQueue.concurrentPerform`. The result is cached.
The line table is parsed the first time it is needed, also in parallel. All reads are
zero-copy from the memory-mapped file. Attributes the extractor does not use are skipped by
form, without being decoded.

## Model

| Type | Content |
|---|---|
| `DWARFFunction` | name, linkage name, qualified name (`ns::Class::method`), ranges, entry, decl file/line, return type, `parameters`, `locals`, `inlinedCalls`, frame base, external, DIE/unit offsets |
| `DWARFVariable` | name, type, location, decl file/line, artificial, lexical-block depth |
| `DWARFLocation` | `frameOffset` (fbreg), `register`, `registerOffset` (bregN), `address`, `constant`, `callFrameCFA`, `list` (location list), `computed` (folded expression and its operations), `pieces`, `implicitValue`, `optimizedOut`, `expression` (raw bytes when undecodable) |
| `DWARFInlinedCall` | name, ranges, entry, call file/line/column, nesting depth, `parameters`, `locals`, DIE offset |
| `DWARFGlobal` | name, linkage/qualified name, address, type, decl file/line, external, enclosing function (function statics) |
| `DWARFUnitInfo` | offset, version, kind, address size, 64-bit format, name, producer, language, comp dir |
| `DWARFLineTable` | files, address-sorted rows; `lookup(address)` and `addresses(file:line:)` |

Register names are given for arm64, x86-64, x86 and ARM.

### Type graph (`DWARFTypeGraph`)

The type graph is self-contained, so a type system can use it without depending on the
reader:

- **IDs**: `DWARFTypeID` is the section offset of the defining DIE. Bit 63 is set for
  `.debug_types`. IDs are stable for a given file, and their string form is `t0x1a2b`
  (`DWARFTypeID(string:)` parses it back). `void` is a nil `DWARFTypeID?`.
- **Nodes**: `DWARFType` has `kind` (base, pointer, reference, rvalueReference, const,
  volatile, restrict, atomic, typedef, structure, class, union, enumeration, array,
  subroutine, pointerToMember, unspecified, qualifier), `name`, `qualifiedName`,
  `linkageName`, `byteSize`, base `encoding`, and `target`. The `target` is the pointee,
  qualified type, typedef target, array element, enum underlying type or return type. A node
  also has `members`, `enumerators`, `dimensions`, subroutine `parameters` and `isVariadic`,
  plus `isDeclaration`, `isScopedEnum` and decl file/line.
- **Members**: `DWARFMember` has `byteOffset`, and for bitfields `bitSize` and `bitOffset`.
  The `bitOffset` counts from the start of the struct. DWARF 4+ `data_bit_offset` is used as
  is; DWARF 2/3 `bit_offset` is converted for the target's byte order. A member also has `isBaseClass`
  (inheritance) and `isStatic`.
- **References are resolved**: `ref_addr` across units, and `ref_sig8` / `DW_AT_signature`
  stand-ins to the type-unit type.
- **Deduplication**: each C compile unit repeats its types. `canonical(id)` maps every node to
  one representative per (kind, qualified name, size, member count), and maps forward
  declarations to a definition. `isCanonical(id)` tells whether a node is its own
  representative.
- **Helpers**: `lookup(name:)`, `definition(named:)`, `stripped(_:)` (through typedefs and
  qualifiers), `size(of:)`, `name(of:)` (C spelling, e.g. `int (*)(int, char)`),
  `declaration(of:named:)`, and `layout(of:)` (a text dump of a struct).

Swift and C++ DIEs are often partial (declarations, Swift types with only a mangled
`linkageName`). They are kept as nodes with `isDeclaration` and nil sizes, and are never
treated as errors.

## Applying to a Program

`DWARFImporter(info:).apply(to: program, options:)` makes ordinary undoable edits:

- It renames each function entry and global address that has no real name (`sub_*`, or
  nothing) with `program.apply(.rename(...))`. Symbol-table, ObjC, entry-point and user names
  are kept and counted as `already_named`.
- If a DWARF name already names another address, the rename is skipped (`name_taken`). For
  example, with two `static helper` functions in two files, only the first gets the name.
- The function name is the demangled linkage name when it is short (this keeps C++ overloads
  apart, e.g. `ns::Widget::get(int) const`). Otherwise it is the qualified name, then the plain
  name. Function statics are named `function::variable`.
- `lineComments` adds `file.c:42` at function entries that have no comment yet. This is cheap,
  because the line comes from `DW_AT_decl_line`.
- `defineFunctions` defines functions at DWARF entries that the analysis missed.
- Entries outside the program's executable memory are counted as `not_in_image` and skipped,
  for example dead-stripped code in object files.
- `dryRun` changes nothing.

The report (`DWARFApplyReport`) has complete counts and up to `maxItems` per-address items.

## App

Open **Tools → Debug Info** (⌥⌘U) to browse functions and types. See checks the binary and
nearby dSYM bundles automatically. Use **Choose dSYM…** to specify one. Selecting a function
moves the document cursor to its entry. Select a type to view its layout, or use
**Import Type** to add it to the Type Editor. **Apply Names** names unnamed functions and
globals after analysis finishes.

## MCP tools

All tools take `binary_id` and an optional `dsym_path` / `allow_uuid_mismatch`. The parsed
debug info is cached for each open binary. Results contain names and paths from the target, so
they are marked as untrusted content.

| Tool | Purpose |
|---|---|
| `dwarf_info` | source (embedded/dSYM, path, UUIDs, match), section sizes, units (producer, language, version); counts and parse time |
| `dwarf_functions` | paged functions; `filter`, `address`; `details` adds parameters, locals and inlined calls with types and locations |
| `dwarf_types` | paged list (duplicates collapsed unless `all`) by `filter`/`kind`; `name` or `id` returns one type with its layout |
| `dwarf_import_type` | import a type and its referenced layouts by `id` into the type archive in one undoable edit |
| `source_line` | `address` → file:line:column (+ containing function); `file` + `line` → statement addresses |
| `dwarf_apply` | rename unnamed functions/globals; `dry_run`, `line_comments`, `define_functions`, `functions`, `globals` |

## CLI

```
see dwarf info      <binary> [--dsym P] [--allow-uuid-mismatch] [--no-counts]
see dwarf functions <binary> [--filter S] [--address A] [--brief]
see dwarf types     <binary> [--filter S] [--kind K] [--name N | --id ID] [--all]
see dwarf import-type <binary> <id>
see dwarf line      <binary> <address>      |  --source types.c --line 42
see dwarf apply     <binary> [--dry-run] [--line-comments] [--define-functions] [--save]
```

All subcommands take `--format text|json|ndjson` and `--arch`. Only `apply` waits for auto-analysis.
Imported types persist in the binary's project and appear in the Type Editor. A conflicting
archive definition or unsupported layout leaves the archive intact. ELF debug addresses
follow the loaded image base for function, global and source-line lookups.

## Limitations

These are inherent to reading debug info without running the program:

- Location expressions are evaluated symbolically. A value that depends on registers or memory at
  run time (`[rbp-8]`, `entry(rdi)`) is shown as an expression, not a number. The debugger computes
  the number when a process is stopped.
- Split DWARF, supplementary files and debug maps need the files they name. A file that is not on
  disk cannot be read, so its units are missing and a diagnostic names the paths tried.
- Relocation types that compilers do not emit in debug sections (code relocations such as GOT/PLT
  or instruction-field types) are not applied. If one appears, the diagnostics name it.

## Tests

`DWARFTests` and `DWARFProTests` build fixtures with the system clang and check them against the
compiler's own layout:

- `aarch64_be` and `armebv7` objects (DWARF 2 and 5 bitfields) give the same model as little-endian ones.
- `-gz=zlib` objects match plain ones. zstd frames (made with `zstd -1` and `-19`, embedded as base64)
  decode exactly, and truncated or corrupted frames fail without crashing. An in-test ELF writer
  builds `SHF_COMPRESSED` zstd and `.zdebug` sections.
- `-gsplit-dwarf` DWARF 4 and 5 objects match unsplit ones. A synthetic `.dwp` (the `.dwo` sections
  plus a DWARF 5 `.debug_cu_index`) does too. A missing `.dwo` is a diagnostic.
- A synthetic `dwz` pair (`GNU_ref_alt`, `GNU_strp_alt`, `.gnu_debugaltlink`) resolves names and types.
- An arm64 executable linked from an object and a static archive, without `dsymutil`, is read through
  its debug map, with addresses equal to the symbol table's.
- Relocation arithmetic (RISC-V ADD/SUB/SET/ULEB128, MIPS DTP bias, PowerPC64), expression folding
  and pieces, inlined-call parameters and locals, and a hand-written line program with
  `maximum_operations_per_instruction = 3`.
