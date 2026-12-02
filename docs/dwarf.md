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

The dSYM is loaded with See's own Mach-O loader (for a universal dSYM, the slice that matches
the binary's architecture). When both files have an `LC_UUID`, they must match. A mismatch
throws `invalid_argument` unless `requireUUIDMatch` is false. `origin.uuidMatch` records the
result (`nil` when either UUID is missing).

Sections read: `debug_info`, `debug_abbrev`, `debug_str`, `debug_line`, `debug_line_str`,
`debug_str_offsets` (Mach-O `__debug_str_offs`), `debug_addr`, `debug_rnglists`,
`debug_loclists`, `debug_ranges`, `debug_loc`, `debug_types`.

### ELF relocatable objects

In an ELF `.o` the debug sections hold section-relative values (zero for RELA objects) and the real
ones live in `.rela.debug_info`, `.rela.debug_line`, `.rela.debug_addr`, `.rela.debug_str_offsets`,
`.rela.debug_rnglists`, … (`.rel.*` with in-place addends on i386/ARM). For such images
(`LoadedImage.objectLayout` is set) each debug section is copied once with its relocations applied
(`ELFLoader.relocatedSection(named:of:)`) against the loader's synthetic layout: section symbols of
allocated sections resolve to their synthetic address, symbols of non-allocated sections
(`.debug_str`, `.debug_line`, …) to 0. Function and variable addresses, ranges and line rows
therefore match the loaded object's symbols and code (`.text` at `0x10000` by default), and
`strp`/`strx`, `stmt_list`, `addrx` and range-list offsets are resolved. Mach-O objects need nothing:
their debug sections already hold in-object addresses.

## What is parsed

- DWARF versions 2 to 5, in 32-bit and 64-bit format. Compile, partial, type and skeleton units,
  including DWARF 4 `.debug_types` units.
- Every `DW_FORM`, including `strx1-4`, `addrx1-4`, `rnglistx`, `loclistx`, `data16`,
  `implicit_const`, `ref_sig8` and `indirect`. The GNU index forms are also read. Supplementary-file
  forms (`ref_sup*`, `GNU_ref_alt`) are skipped.
- `DW_AT_specification` and `DW_AT_abstract_origin` chains, also across units (`ref_addr`), so
  out-of-line C++ methods and concrete inlined instances get their names, types and
  declaration lines.
- Range lists (v5 `rnglists` and v2-4 `ranges`) and location lists (v5 `loclists` and v2-4 `loc`).
- Line programs v2-5, with DWARF 5 directory/file entry formats (`line_strp`, MD5).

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
| `DWARFLocation` | `frameOffset` (fbreg), `register`, `registerOffset` (bregN), `address`, `constant`, `callFrameCFA`, `list` (location list), `expression` (raw bytes for anything else) |
| `DWARFInlinedCall` | summary only: name, ranges, call file/line, nesting depth |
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
  is; DWARF 2/3 `bit_offset` is converted (little-endian). A member also has `isBaseClass`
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

- Little-endian targets only.
- ELF objects: only the relocation types listed in `docs/elf.md` are applied (debug sections use the
  absolute 32/64-bit ones). Split DWARF relocations (`.rela.debug_*.dwo`) are not read.
- Compressed sections (`.zdebug_*`, `SHF_COMPRESSED`), split DWARF (`.dwo`/`.dwp`), and
  supplementary files (`dwz`) are not read.
- Mach-O debug maps (`N_OSO` stabs that point at `.o` files) are not followed. Run `dsymutil`.
- Location expressions are simplified only when they are a single operation. Everything else is
  returned as raw bytes.
- Inlined subroutines are summarised: their parameters and locals are not extracted.
- VLIW `op_index` in line programs is ignored.
