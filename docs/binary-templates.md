# Binary templates

A binary template describes a file format as C-like declarations. Running one over the bytes of
the open binary produces a tree of named, typed fields with their offsets, sizes and decoded
values. The tree shows beside the Hex view, and it can be applied as data definitions.

See runs a subset of the 010 Editor `.bt` language (see Language below), so many simple
templates written for 010 Editor run unchanged.

## Bundled templates

| Name | Scope | What it parses |
| --- | --- | --- |
| `png` | file | Signature, then chunks (length, type, data, CRC). Decodes IHDR, tEXt and pHYs. |
| `zip` | file | Local file headers, central directory entries and the end-of-central-directory record. |
| `macho-header` | memory | Mach-O header and every load command. Segments with sections, dylibs, symtab, UUID, build version, entry point. |
| `elf-header` | file | ELF header (32/64-bit, either endianness), program headers and section headers. |

User templates are the `*.bt` files in `~/Library/Application Support/See/Templates`. They are
listed after the bundled ones under their file name. A file is file scope unless it contains
the line `// @scope memory`.

## Scopes

- **file**: the raw file bytes from offset 0. For a fat binary or a shared-cache image, this is
  the slice that See loaded. `FileSize()` is the size of that slice.
- **memory** ("From cursor" in the app): memory starting at an address (the hex cursor,
  `--address`, or the image base), up to the end of the run of adjacent memory-map blocks that
  contains it. Reads go through the memory map, so zero-fill (bss) sections, uninitialised block
  tails and blocks backed by added files or fills are visible; bytes with no backing read as
  zeros. Field offsets are relative to the start address.

## In the app

In the Hex view, click **Templates** (the indent icon in the status bar) to show the template
panel next to the hex.

1. Pick a template. Choose **Custom…** to write your own. The pencil button shows the source of
   the selected template, and **Copy to Custom** starts a custom template from it. The custom
   source is kept between launches.
2. Choose **File** or **From cursor**, then click **Run** (⌘⇧R). Templates run off the main
   thread.
3. Browse the tree. Selecting a field selects its bytes in the hex view. The footer shows the
   path of the field under the hex cursor (for example `program_headers[1].p_offset`), plus any
   `Printf` and `Warning` output and the error, if there is one.
4. **Apply as Data** defines every leaf field as a data item: integers become byte, word, dword
   or qword; floats stay floats; char arrays and `string` become strings; other arrays become
   arrays. Bitfields that share a storage unit define that unit once. With a name prefix,
   top-level fields are also named `<prefix>_<field>`. Everything is one undoable edit, and it
   is saved in the project. Fields that could not be defined are listed under **Fields not
   applied**, each with its path and the reason.
5. The last result of each template is saved in the project. Choosing that template again, or
   reopening the panel or the project, shows the saved tree without running it again.

## Tools and CLI

| Tool | What it does |
| --- | --- |
| `list_templates` | Bundled and user templates: name, title, scope, and the magic bytes the template expects. |
| `run_template` | Runs `template` (a name or a `.bt` path) or inline `source`. Optional: `scope`, `address`, `depth`, `limit` (fields). Returns the field tree, messages, the error and the end offset. The result is saved in the project; `saved: true` returns the saved result of `template` without running it. |
| `apply_template` | Runs the template, then defines the fields as data (optional `name_prefix`). One undo step. Returns `skipped` (path and reason of each field that was not defined, first 200) and `skipped_count`. |

```bash
see template /bin/ls --template macho-header
```

```bash
see template firmware.bin --source my.bt --scope file --apply --prefix hdr
```

```bash
see templates
```

## Language

Supported:

- **Declarations**: `struct`, `union`, `typedef`, and `enum <base> { A = 1, B }`. A declaration
  reads bytes at the current position and advances it. Arrays may have a run-time size, for
  example `uchar data[length];`. Structs can take parameters: `struct CHUNK (int n) { … }` is
  declared as `CHUNK c(len);`.
- **Types**: `char`, `uchar`, `byte`, `short`, `ushort`, `WORD`, `int`, `uint`, `DWORD`, `int64`,
  `uint64`, `QWORD`, `float`, `double`, `hfloat`, `string` (NUL-terminated), `wstring`, and the
  usual aliases (`uint32_t`, `BYTE`, `time_t`, `DOSDATE`, …).
- **Bitfields**: `ushort flags : 3;`. Consecutive bitfields of the same type share one storage
  unit, as in 010 Editor's default (padded) mode: in little-endian mode they fill it from the
  least significant bit, in big-endian mode from the most significant bit. A different type, a
  full unit, `: 0` or any other declaration starts a new unit. Each bitfield row shows the whole
  unit's bytes; signed types are sign-extended.
- **Local arrays**: `local int counts[16];`, with initialisers `local uchar key[] = { 1, 2, 3 };`
  or `local int t[4] = { 7 };` (the rest are zero). Elements are read with `a[i]` and assigned
  with `a[i] = v`, `a[i] += v` and `a[i]++`.
- **`#include "file.bt"`** (or `<file.bt>`): relative paths resolve against the directory of the
  file that contains the include; for bundled and inline templates, against the user template
  directory. Includes nest. Other preprocessor lines (`#define`, `#pragma`) are ignored.
- **Statements**: `local` variables, `if`/`else`, `while`, `do … while`, `for`, `switch`,
  `break`, `continue`, `return`, and user functions.
- **Expressions**: C operators, casts, `sizeof`, `startof`, member access (`hdr.ncmds`),
  indexing, `exists(x)`, and `++`/`--`.
- **Attributes**: `<format=hex>`, `<comment="…">`, `<name="…">`, `<hidden=true>`.
- **Built-in functions**: `FTell`, `FSeek`, `FSkip`, `FEof`, `FileSize`, `ReadByte`/`ReadUInt`/…
  (peek without moving), `ReadString`, `LittleEndian`, `BigEndian`, `Printf`, `Warning`,
  `Assert`, `Strlen`, `Strcmp`, `Str`, `Min`, `Max`, `Abs`, `EnumToString`.
- If a field name repeats in one struct, the copies become `name[0]`, `name[1]`, …, as in 010
  Editor.

A failing template still returns the fields it read before the error, together with the error
and its line.

## Limitations

- Not supported, by design: the 010 Editor GUI functions (colours, bookmarks, `Input*`),
  writing bytes (templates are read-only in See), `<read=…>`/`<write=…>`/`<optimize=…>` custom
  functions, and preprocessor macros (`#define` with values, `#ifdef`). These belong to 010
  Editor's editor; See's templates only describe structure.
- Primitive arrays get one child per element only when they have 256 elements or fewer. Bigger
  arrays show as one row (their elements are still readable as `a[i]`).
- Limits: 200 000 fields, 20 million interpreter steps and 20 seconds. A template that goes past
  a limit stops with an error, and the fields read so far are kept. A run with more than 50 000
  fields is not saved in the project; the project keeps the 16 most recent templates.
- Memory scope sees what the memory map describes. Runtime memory of a live process is not
  part of a static project; use the debugger's memory view for that.
