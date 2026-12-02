# Go and Rust binaries

See recovers the metadata that the Go and Rust runtimes keep in every binary. This works on
Mach-O, ELF and PE, and on stripped binaries: the Go runtime needs these tables to run.

## Go

### Detection

A binary is Go when See finds either of these:

- **Build info**: the `\xff Go buildinf:` header. See looks in the `.go.buildinfo` /
  `__go_buildinfo` section first, then at any 16-byte-aligned offset in the data sections.
- **pclntab**: in a `*gopclntab` section, under the `runtime.pclntab` symbol (PE COFF symbols), or,
  when build info was found, by scanning the data sections for a valid header.

`LoadedImage.go` parses the metadata once, on first use, and is nil for other binaries.
`LoadedImage.isGo` reports detection.

### Build info

| Format | Layout |
|---|---|
| Go 1.18+ (flag bit 2) | Varint-prefixed version and module info strings right after the 32-byte header |
| Go 1.13–1.17 | Two pointers to Go `string` headers (version, module info) |

The module info gives the main module path (`path`), the main module and dependencies
(`mod`/`dep`: path, version, checksum) and the build settings (`build`: `-compiler`, `GOOS`,
`GOARCH`, `CGO_ENABLED`, `vcs.revision`, …).

### pclntab

| Magic | Go versions | Function table |
|---|---|---|
| `0xFFFFFFFB` | 1.2–1.15 | `{entry, funcoff}` pointer pairs; names and file table relative to the pclntab |
| `0xFFFFFFFA` | 1.16–1.17 | Header with `funcnametab`, `cutab`, `filetab`, `pctab` and `pclntable` offsets |
| `0xFFFFFFF0` | 1.18–1.19 | As 1.16, plus `textStart`; entries are 32-bit offsets from the text start |
| `0xFFFFFFF1` | 1.20+ | As 1.18 |

Every function gives its name, entry and end. Analysis uses the entries as function starts and the
names wherever the symbol table has none, so a stripped Go binary is fully named.

The `pcfile` and `pcln` pc-value tables give each instruction's file and line. They are decoded
per function on demand and cached. Recent Go versions write 0 for the header's `textStart`; See
then takes the text start from moduledata.

### Source lines

Go line tables feed the same display as DWARF: **View → Show Source Lines** and the inspector work
without debug info. When the binary also has DWARF (unstripped `go build` output), DWARF is used.
The sidebar footer names the source **Go pclntab**. `DebugInfoQueries.sourceLine(s)` falls back to
the pclntab, and `summary` reports a `go-pclntab` symbol source. There is nothing to apply, so the
Apply Debug Info banner is not shown for this source.

### moduledata, types and itabs

See finds `runtime.firstmoduledata` by looking in the data sections (`.go.module` first, where Go
1.26 puts it) for a word that points at the pclntab and has code addresses at the `minpc` and
`text` fields. Then it reads:

- `types` / `etypes`, the region that type and name offsets are relative to;
- `typelinks`, offsets of the runtime type descriptors;
- `itablinks`, pointers to the interface tables.

Field indexes differ between Go versions. See tries each known layout and keeps the first whose
first typelink is a valid type descriptor.

Type descriptors (`internal/abi.Type`) are walked from the typelinks and itabs, following element,
key, field, parameter and method types. Types that are only reachable through code are missed.
For each type See records the name, kind, size, alignment, package path and kind-specific data:

| Kind | Recovered |
|---|---|
| struct | Fields: name, type, offset, embedded. Before Go 1.19 the offset is stored as `offset<<1 \| embedded` |
| interface | Method names and signatures |
| pointer, slice, chan | Element type |
| array | Element type and length |
| map | Key and element types (both the hash-map and Swiss-table layouts) |
| func | Parameters, results, variadic flag |

Names use a varint length since Go 1.17 and a 2-byte big-endian length before that.

Itabs give the interface, the concrete type and the method implementations (`fun[i]` follows the
interface's method order). Analysis names descriptors `type:main.Point` and itabs
`go:itab.main.Rect,main.Shape`, matching the Go linker's symbol names.

`go_types` with `import: true` adds named structs to the type archive as packed C structs.
Explicit padding keeps every field at its Go offset. Go strings become
`GoString {ptr, len}`, slices `GoSlice {ptr, len, cap}`, and interfaces `GoIface {tab, data}` or
`GoEface {type, data}` (empty interface). Maps, channels and funcs become `void *`. Names are
C-safe: `main.Point` becomes `main_Point`.

### Strings

A Go `string` is a pointer and a length with no NUL terminator. The linker packs the string bytes
back to back in read-only data, so a C-string scan finds long runs of unrelated text. See recovers
Go strings in two ways:

1. **Headers**: `{ptr, len}` pairs in data whose pointer lands in read-only data and whose bytes are
   printable UTF-8. This finds global string variables and strings in composite literals, with
   exact lengths.
2. **Code references**: an address in read-only data that code loads (`LEA`, `ADRP`+`ADD`). The
   string runs to the next referenced string, a NUL or an unprintable byte. To count, a run must
   be at least 3 bytes long and contain a letter.

Recovered pieces replace the long NUL-terminated runs that contain them. The Ghidra backend prints
these strings at their recorded length: `concatstring2(0, "hello, ", 7, …)`, not the run of
strings that follows.

### Decompiling

For Go binaries the Ghidra backend uses Ghidra's Go compiler specs (`AARCH64_golang.cspec`,
`x86-64-golang.cspec`, `x86-32-golang.cspec`). These model the Go register ABI, so arguments and
results go in the right registers (`AX`, `BX`, `CX`, … on amd64; `R0`… on arm64).
`LoadedImage.decompilerLanguageID` picks the spec. Analysis keeps the default spec. 32-bit ARM
has no Go spec and keeps the default.

### Tools

| Tool | Result |
|---|---|
| `go_info` | Go version, module path, dependencies, build settings, pclntab address and format, moduledata, function/file/type/itab/string-header counts, decompiler language |
| `go_types` | Types (filter with `query`, `kind`), with fields, methods, element and key types. Set `itabs: true` to list itabs instead. Set `import: true` (optionally with `names`) to add named structs to the type archive |

## Rust

### Demangling

`RustDemangler` handles both mangling schemes natively:

- **legacy**: `_ZN…17h<hash>E`, Itanium-shaped with `$LT$`, `$GT$`, `$u20$`, … escapes and `..`
  for `::`;
- **v0**: `_R…` (RFC 2603). This covers paths, impls (`<T as Trait>`), generic arguments,
  closures and shims (`{closure#0}`), every basic type, references, raw pointers, arrays, slices,
  tuples, `fn` and `dyn` types with binders, integer/bool/char/str constants, backreferences and
  Punycode identifiers.

`Demangler.demangle` and `displayName` try Rust first, so Rust names show demangled everywhere: the
listing, navigator, pseudocode, tools. A legacy name is treated as Rust only when it has the
`17h<hash>` suffix or Rust escapes; other `_ZN` names go to the C++ demangler. `.llvm.<n>`
suffixes are dropped and other `.suffix` parts are kept, as `rustc-demangle` does.

**Hiding the hash.** The default form matches `rustc-demangle`: `core::fmt::write::h0123456789abcdef`
and `std[1a2b3c4d5e6f7a8b]::io`. With the hash hidden, as in `rustc-demangle`'s alternate form,
these become `core::fmt::write` and `std::io`. Set it in **Settings → General → Rust names**, with
`SEE_RUST_HIDE_HASH=1` for the CLI and MCP server, or per call with `demangle`'s `hide_hash`. The
setting applies to binaries opened afterwards, because display names are computed during
analysis.

The demangler is tested against known vectors and, when `rustc` and Xcode's `llvm-cxxfilt` are
installed, against every v0 symbol of a freshly built binary.

### Metadata

`RustMetadata.parse` (tool `rust_info`) reports:

- **rustc version**: the `rustc version 1.x.y (hash date)` line of an ELF `.comment` section;
- **rustc commit**: the 40-hex-digit commit from `/rustc/<hash>/library/...` paths in panic
  locations (Mach-O has no `.comment`);
- counts of legacy and v0 symbols;
- **panic locations**: `core::panic::Location { file: &str, line: u32, col: u32 }` records in
  data. Analysis names them `panic_location_main_rs_11`, displayed as
  `Location { src/main.rs:11:24 }`.

`&str` slices are recovered as strings the same way as Go strings, from `{ptr, len}` headers and
code references.

## Limits

- Go 1.2–1.15 binaries use the older moduledata layout. See reads their functions and lines, but
  their type recovery is less tested than for 1.16 and later.
- Inlined functions are not expanded: the `funcdata` inline trees are not read, so line rows
  belong to the outer function.
- Methods of named types (the `uncommon` section) are not listed. pclntab names them anyway
  (`main.Rect.Area`, `main.(*Rect).Area`).
- String recovery from code references is a heuristic. A string that no code or data references
  joins the one before it.
- Newer rustc versions encode `format_args!` templates compactly instead of as `&str` pieces, so
  those pieces are not recovered as separate strings.

## Tests

`Tests/SeeTests/GoMetadataTests.swift` builds a small Go program when a Go toolchain is installed
(skipped otherwise). Targets: darwin/arm64 (plain and `-s -w`), linux/amd64 (plain and stripped),
windows/amd64, linux/386. The tests check build info, functions, line tables, types, itabs,
strings, the tools, and Ghidra decompilation with the golang spec. No Go binary is checked in.
`RustDemanglerTests.swift` holds the demangler vectors and the rustc/llvm-cxxfilt comparison.
`GoRustToolTests.rustInfoAndNames` builds a Rust fixture when `rustc` is installed.
