# Symbol servers

See can download the debug symbols of a binary instead of asking for them by hand:

- **PE**: the PDB named by the CodeView (`RSDS`) record, over the Microsoft symbol server
  (symsrv) protocol.
- **ELF**: separate debug info by GNU build id, over debuginfod.

Fetched files go to a local cache and are applied through the normal [PDB](pdb.md) and
[DWARF](dwarf.md) paths. The PDB and DWARF locators search the cache, so the `pdb_*` and
`dwarf_*` tools find fetched files later without network access.

## Opt-in

Nothing is sent over the network until a server is enabled. Servers come from:

- **Settings ▸ Symbols** in the app. The default list holds Microsoft's server
  (`https://msdl.microsoft.com/download/symbols`), turned off.
- `servers` in the `fetch_symbols` tool, or `--server` on the CLI.
- `_NT_SYMBOL_PATH` / `_NT_ALT_SYMBOL_PATH` (PE) and `DEBUGINFOD_URLS` (ELF). The CLI reads these
  unless you pass `--no-environment`. The tool reads them only with `use_environment`.

A request names only the PDB file and its GUID and age, or the build id.

## Protocols

symsrv (`SymbolFetcher`, in `Sources/SeeLoaders/SymbolServer.swift`). For each enabled server,
in order, See tries:

1. `<server>/<pdb>/<GUID><age>/<pdb>`, where GUID is upper-case hex without dashes and age is hex.
2. `<server>/<pdb>/<GUID><age>/<pd_>`: a cabinet. Stored and MSZIP folders are extracted by
   `Cabinet` and `Inflate` (`Sources/SeeLoaders/Cabinet.swift`). LZX and Quantum are reported as
   unsupported.
3. `<server>/<pdb>/<GUID><age>/file.ptr`. A `PATH:` that points to a local file is copied. A UNC
   path or a `MSG:` is reported.

debuginfod: `<server>/buildid/<id>/debuginfo`.

A server can be an `http(s)://` URL, a `file://` URL or a local directory. A local directory is
also searched flat (`<dir>/<pdb>`) and in `.build-id/<xx>/<rest>.debug` layout. A response must
start with the PDB (MSF 7.00) or ELF magic, or it is rejected and nothing is cached. Downloads go
through `URLSession` with byte progress and can be cancelled.

## `_NT_SYMBOL_PATH` syntax

`SymbolPath.parse` accepts entries separated by `;`:

| Entry | Meaning |
| --- | --- |
| `srv*https://server` | Server; files go to the shared cache |
| `srv*C:\cache*https://server` | Server with its own downstream store (the last cache of `srv*c1*c2*url` is used) |
| `symsrv*symsrv.dll*cache*url` | Same as `srv*` |
| `cache*dir` | Searched; becomes the store of later `srv*url` entries that name none |
| `dir` | Local store |

## Cache

`~/Library/Caches/See/symbols`, laid out like a symbol store (`<pdb>/<key>/<pdb>`,
`buildid/<id>/debuginfo`). You can change it with Settings ▸ Symbols ▸ Cache folder (UserDefaults
`symbolCacheDirectory`), `SEE_SYMBOL_CACHE`, or `cache_dir` / `--cache`. Settings also shows the
cache size and can clear it.

## App

When **Fetch and apply symbols when opening a binary** is on and a server is enabled, opening a
PE without a local PDB, or an ELF without debug info, starts a fetch. Progress shows in a row
above the document, which has a Cancel button. When analysis finishes, the names are applied as
an undoable edit. **File ▸ Fetch Symbols from Servers** does the same on demand.

## Tool and CLI

`fetch_symbols`: `binary_id`, `servers` (array), `use_settings` (default true), `use_environment`
(default false), `cache_dir`, `apply` (default true). It returns the path, the source, whether it
came from the cache, whether it was extracted from a cabinet, every URL tried, and the rename
counts.

```
see fetch-symbols app.exe --server 'srv*~/symbols*https://msdl.microsoft.com/download/symbols'
DEBUGINFOD_URLS=https://debuginfod.elfutils.org see fetch-symbols libfoo.so
see fetch-symbols app.exe --no-apply --format json
```

## Tests

`Tests/SeeTests/SymbolServerTests.swift` makes no network requests. Servers are `file://`
stores, plus one HTTP test through a `URLProtocol` stub. The tests cover path parsing, the
opt-in defaults, inflate and cabinets, the plain, `.pd_` and `file.ptr` forms, rejection of junk
responses, debuginfod by build id, and applying through the tool.
