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
- **memory** ("From cursor" in the app): the mapped bytes starting at an address (the hex cursor,
  `--address`, or the image base), up to the end of that segment's file-backed bytes. Field
  offsets are then relative to that address.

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
   arrays. With a name prefix, top-level fields are also named `<prefix>_<field>`. Everything is
   one undoable edit, and it is saved in the project.

## Tools and CLI

| Tool | What it does |
| --- | --- |
| `list_templates` | Bundled and user templates: name, title, scope, and the magic bytes the template expects. |
| `run_template` | Runs `template` (a name or a `.bt` path) or inline `source`. Optional: `scope`, `address`, `depth`, `limit` (fields). Returns the field tree, messages, the error and the end offset. |
| `apply_template` | Runs the template, then defines the fields as data (optional `name_prefix`). One undo step. |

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

- These are not supported: bitfields (`int x : 4`), local arrays, array initialisers, `#include`
  and the preprocessor, the 010 Editor GUI functions (colours, bookmarks, `Input*`), writing
  bytes, and `<read=…>`/`<optimize=…>` custom functions.
- Primitive arrays get one child per element only when they have 256 elements or fewer. Bigger
  arrays show as one row.
- Limits: 200 000 fields, 20 million interpreter steps and 20 seconds. A template that goes past
  a limit stops with an error, and the fields read so far are kept.
- Memory scope reads only file-backed bytes. Zero-fill (bss) and runtime memory are not visible.
- When applying, a field that cannot be defined as data (for example one that overlaps code, or
  a type with no data equivalent) is skipped. The report lists each skipped field and the reason.
- The tree in the app is not kept after the panel closes. Run the template again, or apply it to
  keep the result as data.
