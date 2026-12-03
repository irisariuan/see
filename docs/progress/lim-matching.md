# Progress: lim-matching (closing Limitations in diffing / signatures / similarity / version-tracking)

Branch: `claude/lim-matching-333b09`. Not merged into main. Builds, and the matching test suites pass
(DiffTests, SignatureTests, SimilarityTests, VersionTrackingTests, MatchingLimitationsTests).

## Closed
- Diffing: decoded mnemonics; data refs masked by mapped segments; Thumb masking; section/unowned-code
  diff (`filter:"sections"`); cross-arch p-code features; LCS change pairing.
- Signatures: fuzzy (loose hash + MinHash) matching; caller/string context and twin resolution;
  deterministic hashing (tested); all arm64 page-offset forms + MOVZ/MOVK; x86-64 address-like values
  outside mapped segments; separate undoable, persisted `signature` symbol source.
- Similarity: optional high-IL features (`high_level` tool arg); 2–4 instruction functions (exact-only,
  capped); architecture-neutral cross-arch scoring; caller/callee context margin; moved corpus binaries
  re-found by SHA-256; prototypes straight from DWARF/PDB.
- VT: locals/types keyed by storage (`Sources/SeeVT/LocalStorage.swift`); annotated unnamed globals
  proposed via reference propagation; cross-arch inherits the diff's p-code features.
- Tests: `Tests/SeeTests/MatchingLimitationsTests.swift` (10 tests).
- Docs: Limitations sections of the four docs rewritten.

## Remaining (kept in docs with a reason)
- VT CLI analysis cache between steps: needs a persisted analysis snapshot in SeeAnalysis/Workspace
  (functions, xrefs, defined data, analyser outputs) — a core change outside this task's scope.
  Workaround documented: `see vt port`, the tools, or the app.
- No end-to-end tests yet for: fuzzy signature matching across compiler flags, the similarity
  small-function gate / context margin on real binaries, typed-global propagation in VT.
