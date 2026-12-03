# Progress: interop and team-server Limitations (branch claude/lim-interop-team-8f5928)

State: `swift build` passes. No tests have been added or run for the new code. `docs/interop.md` and
`docs/team-server.md` are not updated yet.

## Done (interop, builds, untested)

- `InteropModel.swift`: `StackVariable`, `LocalVariable`, `OperandEquate`, `OperandDisplay`, `Color`,
  `FunctionTag`, `properties`, `inputMD5`/`inputSHA256`; all rebased; palette ↔ RGB/IDA BGR helpers.
- `InteropCollect.swift`: collects user stack members (`StackFrames`), decompiler locals (stack-named ones
  become stack variables), equates, formats, colours and function tags. `orderedTypes` now exports used
  builtin and type-library types (the closure of the names that prototypes, globals, locals, frames, data
  and equate enums use).
- `InteropApply.swift`: new categories `frames, equates, formats, colors, tags` (`InteropApplyOptions.categories`,
  `restrict(to:)`), applied inside the single undo group. Equates from `op_enum` are resolved to the enum
  member with the operand's value. Applying warns when the MD5/SHA-256 recorded in the file does not match.
- `GhidraXML.swift`: reads EQUATES and MARKUP `EQUATE_REFERENCE`, PROPERTIES (executable MD5/SHA256),
  PROGRAM_TREES (folder path → function tag; the default per-block fragments are skipped) and STACK_FRAME/STACK_VAR
  (default names dropped). It counts MEMORY/STACK/EXT references and REGISTER_VAR and warns about them. Writes EQUATES,
  PROPERTIES, PROGRAM_TREES ("See Function Tags"), MARKUP and STACK_FRAME.
- `IDC.swift`: reads `set_frame_size` + `define_local_var` (`[bp±X]`), `see_stkvar`, `see_lvar`, `op_enum`,
  `op_*`/`Op*` formats (toggle_sign → negate or signed), and `set_color`. Writes the same, plus helpers
  `see_stkvar`/`see_lvar`, the `see_equates` enum for user equates, and fixed-width typedefs before
  `parse_decls` (these are filtered out again on read). The bookmark cap is removed from IDC and IDAPython. In
  IDAPython, a slot that IDA refuses falls back to an anterior line.
- IDAPython: lists `STACK_VARS`, `LOCALS` (`ida_hexrays.rename_lvar`), `USER_EQUATES`, `EQUATES`, `FORMATS`,
  `COLORS`, applied in `apply_frames()`/`apply_listing()` with try/except.
- `IDATypes.swift` (new): IDA type-string decoder (base, pointer, array, function, struct, union, enum, typedef,
  `#ordinal`, bitfield) → C, `dt`/`de`/pstring encoders for fixtures, and a TIL reader (header flags,
  zipped buckets, entry layout with or without the ordinal field).
- `IDADatabase.swift`: reads the TIL section (from the header offset at 0x30/0x28, or by scanning for `IDATIL`),
  prototypes from supvals 0x3000/0x3001, item types → data definitions, the image base (Root Node altval −6, so
  imports rebase automatically), and MD5 (supval 1302) and SHA-256 (supval 1349).
- `BinaryNinjaDB.swift`: schema detection (table and column names), the current snapshot taken from `global`,
  other payload tables scanned, zlib streams at any offset (nested), a scan of length-prefixed key/value
  entries, more image-base keys, and better warnings.
- `Tools+Interop.swift` and the CLI `--include` now list the new categories and counts.

## Not started

1. BinExport (`BinExport.swift`): structured operand expressions. Tokenize the operand text into
   SIZE_PREFIX (b1/b2/b4/b8/b16) → DEREFERENCE `[` → OPERATOR `+`/`*`/`,`-as-`+` → REGISTER (names from
   `program.engines.withEngine { $0.allRegisters() }`, lowercased) / IMMEDIATE_INT / SYMBOL (named
   addresses). Deduplicate expressions by (type, symbol, immediate, parent_index) and list operand indices
   in preorder. Also write `string_table` (9), `comment` (17: DEFAULT/ANTERIOR/POSTERIOR/FUNCTION, repeatable),
   `string_reference` (11) and `data_reference` (15) from `program.xrefs(from:)` and `program.string(at:)`.
2. Team server (all items):
   - TLS: `NWParameters(tls:)` with an identity loaded by `SecPKCS12Import` (`kSecImportToMemoryOnly`).
     Add `serve --tls-p12 PATH --tls-password-env VAR` and log the certificate SHA-256. On the client,
     add a `pinned_certificate_sha256` config key and check it in a URLSession delegate.
   - Roles (admin/writer/reader) and a `project_access(binary_sha256, user, level)` table. Enforce them
     in push, query (filter the results), records, history and events. Add CLI commands `set-role`,
     `grant` and `revoke`, and possibly `rollback`.
   - Wider sharing: new event kinds `local`, `local_type`, `stack_var`, `data`, `bookmark`, `tag` and
     `listing_comment`. The client sends the kinds it supports in a query parameter, and the server
     filters unknown kinds out for old clients.
   - Per-edit tracking: in `TeamProjectSync`, observe `program.observe`. On each change, diff the capture
     and append to a journal, ignoring changes while remote edits are applied. Publish each journal entry
     as its own event.
   - Rebuilt binaries: link to another SHA. Map functions by matching the server's records of that SHA
     against local features (exact hash first, then mutual best cosine above a threshold). Translate event
     addresses through the map (function-relative offsets only for exact-hash functions).
   - Batched queries in `TeamStore.query`: one temp-table join for LSH buckets, one `IN` query for exact
     hashes, and one fetch of the candidate rows.
   - HTTP keep-alive (a per-connection loop with leftover buffer, an idle timeout and `Connection: close`
     handling) and chunked request bodies. On the client, send large bodies through `httpBodyStream`.
   - Feature-version conversion: per-category hash-scheme tables per extractor version. Keep the shared
     categories, renormalise, and mark the match as partial with lower confidence.
3. Tests in `Tests/SeeTests/InteropTests.swift` (Ghidra round trip with frames/equates/trees/properties,
   IDC round trip with formats/colours/equates/frames, a byte-built IDB with TIL and 0x3000 supvals and an
   image-base altval, a BNDB with a key/value blob, more than 1024 bookmarks) and in `TeamServerTests.swift`.
4. Update the Limitations sections in both docs. These items may stay, with their reasons: Ghidra XML has no
   element for colours, operand formats or bitfields; register locals cannot be carried between different
   decompilers; IDB frames, equates and formats are stored in ID1 and in struct netnodes whose layout
   changes between IDA versions.
