# Interchange with other tools

See can bring analysis in from Ghidra, IDA Pro and Binary Ninja, and write it out for Ghidra, IDA
Pro and BinDiff. The code lives in `Sources/SeeTools/Interop/`.

| Format | Import | Export | Carries |
|---|---|---|---|
| Ghidra XML (`ghidra_xml`, `.xml`) | yes | yes | function names, prototypes and extents, symbols, all five comment kinds, bookmarks, structs, unions, enums, typedefs, function typedefs, defined data, stack frames, equates, program trees (as function tags), executable MD5/SHA-256 |
| IDC script (`idc`, `.idc`) | yes | yes | functions, names, prototypes (`SetType`), comments (regular, repeatable, extra lines, function comments), all bookmarks, `parse_decls` types, `add_struc`/`add_enum` types, data (`create_*`, `make_array`, `create_strlit`, `create_struct`), stack frames, decompiler locals, enum equates, operand formats, colours |
| IDAPython script (`idapython`, `.py`) | no | yes | the same as the IDC export |
| IDA database (`ida_db`, `.idb`, `.i64`) | yes | no | function starts and ends, names, regular, repeatable and extra comments, function comments, local types (TIL), prototypes and item types, image base, input MD5/SHA-256 |
| Binary Ninja database (`bndb`, `.bndb`) | yes (heuristic) | no | symbols, functions, comments and the image base it can recognise (see below) |
| BinExport v2 (`binexport`, `.BinExport`) | no | yes | functions, basic blocks, instructions (mnemonics, structured operand expressions, raw bytes, call targets), flow graphs, call graph, comments, string and data references, sections |

Every export carries See's user types plus the builtin and type-library types that its prototypes,
globals, locals, stack frames, data items and equate enums use, each after the types it refers to.

## Using it

- **App:** File → Import Analysis… and File → Export Analysis…. The export panel has a format
  popup. The file extension wins when it names a format. Messages go to the activity log.
- **MCP:** `import_analysis` (`path`, optional `format`, `source_base`, `rebase`, `overwrite`,
  `include`, `dry_run`) and `export_analysis` (`path`, optional `format`, `all_names`).
- **CLI:**

  ```bash
  see import-analysis /bin/ls ls.xml            # format detected from the file
  see import-analysis /bin/ls ls.i64 --dry-run  # parse and count only
  see import-analysis app.exe app.idc --source-base 0x400000 --keep-existing --include names,comments
  see export-analysis /bin/ls ls.BinExport      # then open it in BinDiff
  see export-analysis /bin/ls ls.py             # run in IDA: File → Script file…
  ```

  Imports are saved to the binary's project unless `--ephemeral` is given.

## How an import is applied

Every reader produces the same tool-neutral `InteropAnalysis` (`InteropModel.swift`).
`InteropApplier` then applies it through the normal edit machinery:

1. **Rebase.** When the file records an image base (Ghidra's `IMAGE_BASE`, the IDA database's
   `Root Node` image base, a Binary Ninja image-base key), or `source_base` is given, every address
   moves by `this image base − source base`. Pass `source_base` when a file records no base and
   the other tool loaded the binary somewhere else. When the file records the input's MD5 or
   SHA-256 and it matches neither the whole file nor the loaded slice, the import warns.
2. **Types** go to the type archive in one `define(cSource:)` call. If that fails (for example
   because of the order), each declaration is retried until no more succeed. The rest are reported
   as warnings.
3. **Functions** are created (`Edit.defineFunction`) at starts inside code sections, then named.
   Prototypes are parsed against the archive and set with `setSignature`.
4. **Names** are `Edit.rename`. A name that already belongs to another address is skipped with a
   warning.
5. **Comments** use `ListingAnnotationEditor.setComment`: regular, repeatable, pre, post and plate.
6. **Bookmarks** become `Edit.bookmark`. A category becomes the bookmark's tag.
7. **Data** goes through `DataItems.define`. Definitions that fall inside a function are skipped,
   so code is never turned into data.
8. **Frames** (`frames`): stack variables by entry-SP offset go to `StackFrames.setMember`;
   decompiler locals are `Edit.renameLocal` and `TypeArchive.setLocalType`.
9. **Equates, formats, colours** (`equates`, `formats`, `colors`) use `ListingAnnotationEditor`.
   An equate that names only an enum (IDA's `op_enum`) resolves to the member with the operand's
   value.
10. **Tags** (`tags`) are merged into `FunctionTags`.

`include` (CLI `--include`) takes any of `names, comments, bookmarks, types, prototypes, data,
functions, frames, equates, formats, colors, tags`.

`Program.groupUndo(since:anchor:)` (`Program+UndoGroup.swift`) then folds every undo entry the
import pushed into one batch edit. One Undo reverts the whole import and Redo re-applies it.
`ProjectStore` persists the edits and the regrouped history like any other change.

With `overwrite` off (`--keep-existing`), user names, comments, bookmarks and prototypes that
already exist are kept and counted as skipped. Items at unmapped addresses are skipped, and one
warning gives the count.

## Format notes

### Ghidra XML

`GhidraXML.swift` reads the file with `XMLParser`. External entities are not resolved. Addresses
may carry a space prefix (`ram:00401000`). Ghidra builtin type names (`undefined4`, `dword`,
`uint`, `pointer`, …) are mapped to C (`uint32_t`, `unsigned int`, `void *`, …), in prototypes
too. Structs are written as packed C structs with explicit `_pad_<offset>` byte arrays, so each
member keeps Ghidra's offset and the struct keeps Ghidra's size. A function's `REGULAR_CMT`
becomes a plate comment.

The reader also takes `STACK_FRAME`/`STACK_VAR` (Ghidra's default `local_`/`param_` names are
dropped, so only real names and types travel), `EQUATES` and `MARKUP` `EQUATE_REFERENCE`,
`PROPERTIES` (the executable MD5 and SHA-256) and `PROGRAM_TREES`: each fragment's folder path, or
the fragment name in the root, becomes a function tag on the functions it covers; the default
per-block fragments are skipped. `MARKUP` memory, stack and external references and
`REGISTER_VAR` entries are counted and reported in a warning.

The exporter writes `PROCESSOR`, `PROPERTIES`, `DATATYPES`, `MEMORY_MAP` (section headers only,
no bytes), `PROGRAM_TREES` (a "See Function Tags" tree), `DATA`, `EQUATES`, `COMMENTS`,
`BOOKMARKS`, `PROGRAM_ENTRY_POINTS`, `SYMBOL_TABLE`, `MARKUP` and `FUNCTIONS` with
`TYPEINFO_CMT` prototypes and `STACK_FRAME` members. Ghidra's XML importer accepts a file without memory contents when you
add it to an existing program (File → Add to Program… or the XML importer's "Add to program"
option).

### IDC

`IDC.swift` does not interpret IDC. It scans the script for calls and reads literal arguments:
integers (`0x…`, `…h`, decimal), `+ - |` between them, the constants `E_PREV`, `E_NEXT`,
`BADADDR` and `SN_*`, and adjacent string literals. Comments and `#` lines are skipped. Old and new
API names are both recognised (`MakeName`/`set_name`, `MakeComm`/`set_cmt`, `ExtLinA`/
`update_extra_cmt`, `MakeFunction`/`add_func`, `MakeDword`/`create_dword`, `AddStrucEx`/
`add_struc`, …). `id = add_struc(…)` and `id = add_enum(…)` assignments are tracked, so the
`add_struc_member` and `add_enum_member` calls in IDA's "Dump database to IDC file" output build
structs and enums. Member sizes come from the data flag (`FF_BYTE` … `FF_DOUBLE`) and `nbytes`.

The reader also understands `set_frame_size`/`MakeFrame` with `define_local_var`/`MakeLocal`
(`[bp±X]` is converted to an entry-SP offset), `op_enum`/`OpEnumEx`, the `op_hex`/`op_dec`/
`op_bin`/`op_oct`/`op_chr`/`op_offset` family and their old names (`toggle_sign` makes a decimal
operand signed, otherwise negated), `set_color`, and See's own `see_stkvar`/`see_lvar` helpers.

The exported script starts with `parse_decls` (types, after a fixed-width integer prelude that
the reader filters out again), then for each function `add_func`, `set_name` and `SetType`, then
names, data definitions, comments, every bookmark (slots past IDA's 1024 become an anterior line
`[bookmark] …`), stack variables (`see_stkvar`, which creates the frame member and sets its type),
locals (`see_lvar`, through Hex-Rays when it is present), a `see_equates` enum with `op_enum` for
user equates, operand formats and colours. See reads its own IDC export back (tested).

### IDAPython

The exported script keeps the data in Python lists and applies them in `main()` with the IDA 7.4+
API (`ida_funcs`, `ida_name`, `ida_lines`, `ida_frame`, `ida_hexrays`, `idc`). It reads IDA's image
base and shifts every address by the difference, so it still works after IDA rebased the database.
Each category is applied inside `try`, so one IDA refusal (a frame member that collides, a missing
Hex-Rays) does not stop the rest.

### IDA databases (`.idb` / `.i64`)

`IDADatabase.swift` reads:

- The file header in both layouts: 32-bit offsets for database version ≤ 4, 64-bit offsets for
  version ≥ 5. `IDA1` means 4-byte addresses and `IDA2` means 8-byte addresses. The `0xAABBCCDD`
  signature is checked.
- The ID0 section, stored as-is or zlib-compressed.
- The ID0 B-tree. Both "B-tree v2" (IDA 6 to 9) and "B-tree v 1.6" (IDA ≤ 5) are read. Every
  page is walked in key order, branch records included, and leaf keys are decompressed from their
  common prefix.
- Netnodes. `N<name>` gives a named netnode. Address names are tag `N` with no index. Regular
  and repeatable comments are tag `S` with index 0 and 1. Anterior and posterior extra lines are
  tag `S` with index 1000+ and 2000+. Functions come from `$ funcs`: tag `S` holds `func_t`,
  whose packed start and size give the function's extent, and function tails are skipped. Tags `C`
  and `R` there are function comments. `Root Node` gives the input file name (tag `V`), the image
  base (altval −6, so imports rebase automatically), and the input MD5 and SHA-256 (supvals 1302
  and 1349).
- Type strings: supval 0x3000 on an address holds its `type_t` string and 0x3001 the argument
  names. Function types become prototypes; other types become data definitions.
  `IDATypes.swift` decodes base types, pointers, arrays, functions (cdecl, stdcall, fastcall,
  thiscall, varargs, spoiled lists), struct, union and enum definitions and references, typedef
  names, `#ordinal` references and bitfields.
- The TIL section (found through the header, stored or zlib, or by its `IDATIL` signature): header
  flags (`TIL_ZIP`, `TIL_ESI`, `TIL_ORD`, `TIL_ALI`, `TIL_SLD`), the symbol and type buckets, and
  each entry's type and field names, with or without the ordinal field. The types become C
  definitions; ordinals resolve `#n` references.

Types that use encodings See does not decode (for example `__usercall` argument locations) are
counted in a warning. Not read: the NAM, SEG, ID1 and ID2 sections, frame structs, equates and
operand formats (stored in ID1 flags and in struct netnodes), bookmarks, cross-references, segment
registers, and databases that IDA left unpacked (separate `.id0` files). The type decoder follows
the SDK's documented encoding and is tested with byte-built fixtures, not with databases from every
IDA version; for those items, or if a database's types do not come through, export an IDC from IDA
(File → Produce file → Dump database to IDC file) and import that.

### Binary Ninja databases (`.bndb`)

A `.bndb` is SQLite. Its snapshots hold Binary Ninja's KeyValueStore serialization, which is not
publicly documented. `BinaryNinjaDB.swift` finds the global and snapshot tables by name
(`global`/`globals`, `snapshot`/`snapshots`, or a table whose name contains them) and other
tables with payload columns (`contents`, `data`, `value`, `payload`, …). It takes the current
snapshot (named in the globals as `currentSnapshot` and similar keys, else the newest), the
global values and the newest rows of the other tables, inflates zlib streams at any offset (two
levels deep), splits length-prefixed key/value records, and decodes every JSON document embedded
in them. A key that names the image base (`imageBase`, `view.imageBase`, `start`, …) sets the
base. It collects:

- objects with a name (`name`, `full_name`, `raw_name`) and an address (`address`, `addr`,
  `start`): a function when `type` mentions "function" or the object is in a `functions` list,
  otherwise a symbol;
- comment maps (`comments`: address → text) and objects with an address and a `comment`/`text`.

It never guesses from other binary structures. When nothing is recognised, the import reports a
warning that names the tables it saw and suggests exporting from Binary Ninja as Ghidra XML or IDC
(with a community plugin) instead; a database without an image base gets a warning too.

### BinExport v2

`BinExport.swift` writes the protobuf wire format by hand (`ProtoWriter`: varints and
length-delimited fields). It adds no dependency. Field numbers follow `binexport2.proto`:

- meta (1): executable name, SHA-256 of the image, architecture (`x86-64`, `ARM-64`, …),
  timestamp;
- expression (2), operand (3), mnemonic (4): deduplicated tables. Each operand's text is parsed
  into a tree, as IDA's exporter builds it: `SIZE_PREFIX` (`b1`…`b64` from `byte ptr` …
  `zmmword ptr`), `DEREFERENCE` for `[…]`, `OPERATOR` for `+` (also ARM's `,` inside brackets),
  `*`, segment `:`, writeback `!` and ARM shifts (`lsl`, `sxtw`, …), `REGISTER` (names from the
  SLEIGH register set), `IMMEDIATE_INT` (subtracted immediates negated), `IMMEDIATE_FLOAT` and
  `SYMBOL` (an immediate that is a mapped, named address; text that does not parse). Expressions
  are deduplicated by (type, symbol, immediate, parent), and an operand lists its expressions in
  preorder;
- instruction (5): sorted and unique, with raw bytes. The address is omitted when the instruction
  directly follows the previous one, as the format allows;
- basic_block (6): ranges into the instruction table;
- flow_graph (7): one per function, except import stubs. Edges are typed true, false,
  unconditional or switch, with back edges marked;
- call_graph (8): one vertex per function, typed normal, imported or thunk, and edges from
  callees;
- string_table (9), string_reference (11), data_reference (15): non-code cross-references from
  each instruction, to a string literal or to other data;
- comment (17): regular comments (function comments at a function start), repeatable, anterior
  (pre and plate) and posterior comments, with the text in the string table;
- section (13).

## Limitations

These remain because the formats or the other tools set them:

- Ghidra XML has no element for highlight colours or operand display formats, so those travel
  only through IDC and IDAPython. Bitfield members are dropped from Ghidra XML structs because the
  DTD has no bit offset.
- Register-based locals (Ghidra `REGISTER_VAR`, Hex-Rays register variables) are tied to one
  decompiler's variable naming and register allocation, so they are counted, not applied.
  Stack-based locals travel as stack variables, which every tool understands.
- See has no store for user-defined cross-references, so Ghidra `MARKUP` memory, stack and
  external references are counted, not applied. Relocations and memory contents are not imported:
  See always works from the binary itself.
- IDA databases: frame structs, equates, operand formats and bookmarks live in the ID1 flags and
  in struct netnodes whose layout changes between IDA versions; they are not read. The TIL and type
  decoder follows the SDK documentation and is verified only with byte-built fixtures. For anything
  missing, export an IDC from IDA.
- Binary Ninja: the KeyValueStore format is undocumented, so the reader stays heuristic and was
  tested only on generated fixtures. A database it cannot read gives a warning that names its
  tables, never wrong data.
- BinExport libraries and modules (fields 12 and 14) are not written: See has no per-function
  library attribution to put there.

## Tests

`Tests/SeeTests/InteropTests.swift` builds each fixture in the test:

- a Ghidra XML file with a different image base (rebasing, types, every comment kind, bookmarks,
  data, prototypes, one-step undo and redo, keep-existing);
- Ghidra XML and IDC round trips (export, read back, apply to a fresh session);
- an IDC script in IDA's dump style that mixes old and new API names, `add_struc` and `add_enum`;
- the IDAPython export, syntax-checked with the system Python when it is installed;
- a byte-built `.i64` with a branch root and two prefix-compressed leaves, stored and
  zlib-compressed;
- Ghidra XML and IDC round trips of stack variables, locals, equates, operand formats, colours,
  function tags (program trees) and the input hash, and an IDC/IDAPython export of 1100 bookmarks;
- a byte-built `.i64` with a TIL section (a struct with an ordinal), 0x3000/0x3001 type supvals, a
  shifted image base (applied as an automatic rebase) and an MD5 that does not match; type-string
  decoding;
- a SQLite `.bndb` with a zlib-framed JSON snapshot, and one with plural table names, a current
  snapshot named in the globals and a key/value blob; an unreadable `.bndb` gives a warning;
- a BinExport of `/bin/ls`, decoded with a generic protobuf reader and checked for referential
  integrity, structured expressions, comments and references; operand parsing on its own;
- the MCP tools end to end.
