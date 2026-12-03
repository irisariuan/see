# Interchange with other tools

See can bring analysis in from Ghidra, IDA Pro and Binary Ninja, and write it out for Ghidra, IDA
Pro and BinDiff. The code lives in `Sources/SeeTools/Interop/`.

| Format | Import | Export | Carries |
|---|---|---|---|
| Ghidra XML (`ghidra_xml`, `.xml`) | yes | yes | function names, prototypes and extents, symbols, all five comment kinds, bookmarks, structs, unions, enums, typedefs, function typedefs, defined data |
| IDC script (`idc`, `.idc`) | yes | yes | functions, names, prototypes (`SetType`), comments (regular, repeatable, extra lines, function comments), bookmarks, `parse_decls` types, `add_struc`/`add_enum` types, data (`create_*`, `make_array`, `create_strlit`, `create_struct`) |
| IDAPython script (`idapython`, `.py`) | no | yes | the same as the IDC export |
| IDA database (`ida_db`, `.idb`, `.i64`) | yes | no | function starts and ends, names, regular, repeatable and extra comments, function comments |
| Binary Ninja database (`bndb`, `.bndb`) | yes (heuristic) | no | symbols, functions and comments it can recognise (see below) |
| BinExport v2 (`binexport`, `.BinExport`) | no | yes | functions, basic blocks, instructions (mnemonics, operands, raw bytes, call targets), flow graphs, call graph, sections |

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

1. **Rebase.** When the file records an image base (Ghidra's `IMAGE_BASE`), or `source_base` is
   given, every address moves by `this image base − source base`. IDA and Binary Ninja files carry
   no base that See reads, so their addresses are used as they are. Pass `source_base` when the
   other tool loaded the binary somewhere else.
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

The exporter writes `PROCESSOR`, `DATATYPES`, `MEMORY_MAP` (section headers only, no bytes),
`DATA`, `COMMENTS`, `BOOKMARKS`, `PROGRAM_ENTRY_POINTS`, `SYMBOL_TABLE` and `FUNCTIONS` with
`TYPEINFO_CMT` prototypes. Ghidra's XML importer accepts a file without memory contents when you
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

The exported script starts with `parse_decls` (types), then for each function `add_func`,
`set_name` and `SetType`, then names, data definitions, comments and bookmarks (the first 1024,
IDA's slot limit). See reads its own IDC export back (tested).

### IDAPython

The exported script keeps the data in Python lists and applies them in `main()` with the IDA 7.4+
API (`ida_funcs`, `ida_name`, `ida_lines`, `idc`). It reads IDA's image base and shifts every
address by the difference, so it still works after IDA rebased the database.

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
  and `R` there are function comments. The input file name comes from `Root Node` (tag `V`).

Not read: the TIL section (local types and function prototypes), the NAM, SEG, ID1 and ID2
sections, structs, enums, bookmarks, cross-references, segment registers, and databases that IDA
left unpacked (separate `.id0` files). To bring IDA's types and prototypes over, use
File → Produce file → Dump database to IDC file in IDA and import the `.idc`.

### Binary Ninja databases (`.bndb`)

A `.bndb` is SQLite. Its snapshots hold Binary Ninja's KeyValueStore serialization, which is not
publicly documented. `BinaryNinjaDB.swift` checks for the `snapshot` and `global` tables, then
takes the newest snapshot's blobs and the `global` values, inflates zlib streams, and decodes every
JSON document embedded in them. It collects:

- objects with a name (`name`, `full_name`, `raw_name`) and an address (`address`, `addr`,
  `start`): a function when `type` mentions "function" or the object is in a `functions` list,
  otherwise a symbol;
- comment maps (`comments`: address → text) and objects with an address and a `comment`/`text`.

It never guesses from binary structures. When nothing is recognised, the import reports a
warning that suggests exporting from Binary Ninja as Ghidra XML or IDC (with a community plugin)
instead.

### BinExport v2

`BinExport.swift` writes the protobuf wire format by hand (`ProtoWriter`: varints and
length-delimited fields). It adds no dependency. Field numbers follow `binexport2.proto`:

- meta (1): executable name, SHA-256 of the image, architecture (`x86-64`, `ARM-64`, …),
  timestamp;
- expression (2), operand (3), mnemonic (4): deduplicated tables;
- instruction (5): sorted and unique, with raw bytes. The address is omitted when the instruction
  directly follows the previous one, as the format allows;
- basic_block (6): ranges into the instruction table;
- flow_graph (7): one per function, except import stubs. Edges are typed true, false,
  unconditional or switch, with back edges marked;
- call_graph (8): one vertex per function, typed normal, imported or thunk, and edges from
  callees;
- section (13).

## Limitations

- Each operand is exported as a single `SYMBOL` expression that holds the operand's text. There
  is no register, immediate or dereference tree. BinDiff matches on mnemonics, flow graphs and the
  call graph, so diffing works, but operand-level views are flat. Comments, string references,
  data references, libraries and modules are not exported to BinExport.
- Only See's user types are exported. Builtin and type-library types are assumed to exist in the
  other tool. Bitfield members are dropped from Ghidra XML structs.
- Ghidra XML import ignores `MARKUP`, `EQUATES`, `PROPERTIES`, `PROGRAM_TREES`, stack frames,
  register variables, relocations and memory contents.
- IDA databases: see above. Only names, comments and functions are read. Prototypes and types
  need an IDC export.
- Binary Ninja: heuristic. It was tested only on a generated fixture. Real databases may give
  nothing, and the import then says so.
- IDA and Binary Ninja addresses are not rebased automatically. Pass `source_base`.
- Local variable names and types, stack frames, equates, operand formats and colours are not
  carried by any format yet.
- Bookmarks beyond 1024 are not written to IDC or IDAPython scripts.

## Tests

`Tests/SeeTests/InteropTests.swift` builds each fixture in the test:

- a Ghidra XML file with a different image base (rebasing, types, every comment kind, bookmarks,
  data, prototypes, one-step undo and redo, keep-existing);
- Ghidra XML and IDC round trips (export, read back, apply to a fresh session);
- an IDC script in IDA's dump style that mixes old and new API names, `add_struc` and `add_enum`;
- the IDAPython export, syntax-checked with the system Python when it is installed;
- a byte-built `.i64` with a branch root and two prefix-compressed leaves, stored and
  zlib-compressed;
- a SQLite `.bndb` with a zlib-framed JSON snapshot;
- a BinExport of `/bin/ls`, decoded with a generic protobuf reader and checked for referential
  integrity;
- the MCP tools end to end.
