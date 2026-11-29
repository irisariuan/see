# dyld shared cache

See reads the dyld shared cache natively in Swift. You can list its images, inspect its
layout, and open any cached dylib as a normal binary: it gets auto-analysis, xrefs, ObjC
metadata, the decompiler, and annotations that persist.

## Using it

MCP:

```jsonc
{"name": "shared_cache_info"}                                 // header, subcaches, mappings
{"name": "list_cache_images", "arguments": {"filter": "libsystem_"}}
{"name": "open_binary", "arguments": {"cache_image": "libsystem_c.dylib", "wait_seconds": 60}}
```

`cache_image` takes a full install name (`/usr/lib/system/libsystem_c.dylib`) or a unique path
suffix (`libsystem_c.dylib`, `AppKit`). If the suffix is ambiguous, the call fails and lists the
candidates. `path` (MCP `open_binary`) or `cache_path` (other tools) selects a cache file. When
it is omitted, See uses this machine's cache:
`/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e`.
Opening a cache file without `cache_image` fails with an `invalid_argument` error that tells
you what to do.

CLI:

```
see cache info [--cache PATH] [--format json]
see cache list [--filter libsystem_] [--aliases]
see cache analyze libsystem_c.dylib [--decompile strdup] [--ephemeral]
```

`analyze` prints the load time, the load+analysis time and the process memory footprint.

Each session's project key is `dsc-<cache UUID>-<arch>-<image name>-<hash of install name>`.
Names and comments therefore persist per cache build. After an OS update the cache UUID
changes and you start with a fresh project.

## What is parsed

| Part | Notes |
|---|---|
| Header | magic/arch, UUID, platform, OS version, format version, base address, ObjC optimisation header |
| Subcaches | v1 (`.1`, `.2`, …) and v2 entries with explicit suffixes (`.01`, `.25.dylddata`, `.26.dyldreadonly`, `.81.dyldlinkedit`, …). Each subcache UUID is checked against the main header |
| Mappings | `mapping_and_slide_info` (address, file, protections, flags) plus the legacy single-file mapping table |
| Slide info | v2 (x86_64/old arm64), v3 (older arm64e), v5 (current arm64e). Single pointers decode directly; whole ranges are walked through the page-start chains |
| Images | image list with install names and aliases, image text info (UUID, text size) |
| Local symbols | `.symbols` file (64-bit entries) or an embedded local-symbols table. Current macOS caches ship none; locals come from the image's nlist in the shared `__LINKEDIT` instead |

All files are mmap'd read-only. The parser never copies the cache. The main file plus
81 subcaches (about 5 GB) use virtual address space only.

## Loading one image

An image's segments are spread over several subcache files. For example, libsystem_c's
`__TEXT` is in `.01`, its data is in `.25.dylddata`, and its linkedit is in `.81.dyldlinkedit`.
`LoadedImage` reads through one `MappedFile`, so the loader builds a *synthetic mapping*:

1. It creates and maps a sparse placeholder file with the total size, then unlinks it at once.
2. It re-maps each piece on top of the placeholder with `mmap(MAP_FIXED | MAP_PRIVATE)`, straight
   from its subcache file. A piece is an image segment, a stub-island range, a shared-GOT range,
   or the shared ObjC string range. Each piece keeps its offset inside its page.
3. Data pieces are mapped writable. Their slid pointers are rewritten in place to unslid
   targets, then the pages are made read-only again. `pointer(at:)`, the SLEIGH engine and the
   decompiler therefore see real addresses. Only the dirtied data pages use memory.

The segments added beyond the image's own are:

| Segment | Contents |
|---|---|
| `__CACHE_STUBS*` | Stub-island entries (in `.02`, `.04`, … subcaches) that the image's code branches to. In current caches each dylib's own `__auth_stubs` section is empty, and every cross-image call goes through an island stub (`adrp x17; add x17; ldr x16,[x17]; braa x16,x17`). Each used stub becomes an import stub with the target's name |
| `__CACHE_GOT*` | Shared, coalesced GOT slots that the code loads with `adrp`+`ldr`. Recorded as `.bind` fixups and pointer imports |
| `__CACHE_XCALL*` | Direct branches into another image's text, if any (none were seen in practice) |
| `__CACHE_OBJC_RO` | The span of the shared read-only mapping that holds the image's selector, class-name and method-type strings. Only mapped when the span is at most 96 MB (`ImageLoadOptions`) |

The 1.6 GB shared `__LINKEDIT` is never mapped into the image. Symbols are read from it
through the cache.

### Symbols

- nlist entries of the image (locals, external definitions) from the shared string pool.
- Locals from `.symbols`, when present.
- The exports trie.
- `LC_FUNCTION_STARTS`.

### Imports and stub resolution

1. A linear arm64 pass over each code section collects B/BL targets outside the image, and
   `adrp`+`ldr` (or `adrp`+`add`+`ldr`) loads from 8-byte slots outside it.
2. Each island stub is decoded to its GOT slot. The slot's slide pointer gives the target.
3. The target is mapped to the image that contains it, through the image text-info table. A
   segment index over all headers is built lazily for data targets.
4. The name comes from that image's export map (exports trie plus external nlist). Export maps
   are built lazily and cached per image on the shared `DyldSharedCache` instance. If several
   names alias the same address, the importer's own undefined-symbol names break the tie. For
   example, `_memcpy` beats the platform-internal alias.
5. The image's own `__got`/`__auth_got` entries are named through the indirect symbol table.
   They are zero in current caches, which use the shared GOT.

### ObjC

ObjC metadata is read straight from the cache, so data that is coalesced outside the image
still resolves. Supported:

- class lists, categories, `selrefs`, `classrefs`/`superrefs`;
- small (relative) method lists with *direct* selector offsets from the cache's
  relative-method-selector base (flag `0x40000000`), and selector-reference offsets otherwise;
- pointer method lists;
- `baseMethods` tagged with bit 0, a list-of-lists of 48-bit relative entries;
- superclass and category-target names in other images;
- ivar names and protocol names.

## Limitations

- Stub and GOT discovery is a linear arm64 scan. On x86_64 caches the image loads with symbols,
  slide info and ObjC, but cross-image calls are not named.
- Slide info v1 (pre-2015) and v4 (arm64_32 watchOS) are not decoded.
- ObjC gaps:
  - the preoptimised selector, class and protocol hash tables are not used;
  - protocol lists in list-of-lists form are skipped;
  - properties are not read;
  - methods attached through a list-of-lists from other images are listed under the class, but
    their implementations are outside the loaded image.
- String and CFString constants that live in *other* images are not mapped. Only the image's
  own segments, its stubs and GOT slots, and the shared ObjC string span are visible to the
  analyzer and decompiler.
- The `.symbols` path is implemented but untested here: this macOS cache has no symbols file
  (its `symbolFileUUID` is zero).
- `Session.path` is the cache's main file; the image is in `Session.cacheImage`.
