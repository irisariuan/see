# Progress: interop and team-server Limitations (branch claude/lim-interop-team-8f5928)

State: done. `swift build` passes; `swift test --filter "InteropTests|TeamServerTests"` passes
(16 + 20 tests). `docs/interop.md` and `docs/team-server.md` are updated, Limitations included.
Not merged into main.

## Closed

Interop: structured BinExport operand expressions plus string table, comments, string and data
references; export of used builtin and type-library types; Ghidra XML import of MARKUP equate
references, EQUATES, PROPERTIES, PROGRAM_TREES (as function tags) and stack frames; IDA TIL types,
0x3000/0x3001 prototypes and item types; robust Binary Ninja import (schema detection, current
snapshot, nested zlib, key/value records, warnings naming tables); automatic rebase of IDA and
Binary Ninja imports from the recorded image base; input-hash check; locals, stack frames,
equates, operand formats, colours and function tags in IDC/IDAPython (and frames, equates, tags in
Ghidra XML); no bookmark cap.

Team server: built-in TLS (PKCS#12, `serve --tls-p12`) and client certificate pinning; roles
(admin/writer/reader) and per-project grants enforced on every route; rollback (CLI and HTTP);
wider sharing (locals, local types, stack members, data, bookmarks, tags, listing comments, type
removal) with event-kind filtering for old clients; per-edit journal; rebuilt-binary links through
a function map; batched queries; keep-alive, pipelining and chunked bodies (client streams > 1 MiB);
cross-version feature comparison on shared categories (`FeatureSchemes`, `partial` matches).

## Remaining (documented in the Limitations sections, with reasons)

- Ghidra XML has no element for colours, operand formats or bitfields.
- Register locals are decompiler-specific; MARKUP memory/stack/external references are counted
  (See has no user-xref store).
- IDB frames, equates, formats and bookmarks (ID1 / struct netnodes) are not read; IDB/TIL
  decoding is verified only with byte-built fixtures; Binary Ninja stays heuristic.
- BinExport libraries/modules: no per-function library attribution in See.
- Team: tokens in a 0600 file; patches and listing equates/formats/colours not shared live;
  rebuild links translate only through functions; unknown (newer) feature versions skipped;
  single SQLite store.
