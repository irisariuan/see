# Progress: lim-matching (closing Limitations in diffing / signatures / similarity / version-tracking)

Branch: `claude/lim-matching-333b09`. Not merged into main. The branch builds (`swift build`). The Xcode project was regenerated.

## Done (committed, builds; existing tests passed after the diff and signature commits)

### Diffing (commit 4c431aa)
- Decoded mnemonics. `InstructionDecoder` in `Sources/SeeDiff/Features.swift` uses the SLEIGH engine.
- p-code cross-arch features: histogram, MinHash and const set. They are used by the cross-arch `Similarity.score`.
- Masking:
  - x86 operands that point into mapped segments are masked.
  - ARM LDR/ADR [PC] is masked.
  - Thumb masking (`Masker.maskThumb`, keyed on the `TMode` context).
- LCS pairing of changed instructions (`FunctionDiff.pairChanges`).
- Unowned code and data sections: new `Sources/SeeDiff/SectionDiff.swift`, exposed through `diff_binaries filter:"sections"`.

### Signatures (commits 0f1484d, e85fb62)
- Fuzzy matching:
  - Loose p-code hash (register-tolerant).
  - MinHash with LSH bands (`FuzzyHash`).
  - `SignatureMatcher.Options.fuzzy` and `minFuzzySimilarity`.
- Caller and string context for identical code. Twins are resolved through callers and callees (`resolveTwins`).
- MOVZ/MOVK chain masking. All arm64 page-offset forms. x86-64 values outside mapped segments are masked when address-like.
- Separate `SymbolSource.signature`:
  - `Program.signatureName` is undoable through the external domain `signature_name`.
  - It is persisted in the ProjectStore meta key `signature_names`.
  - Tool arguments `fuzzy` and `as_user_names`.

### Similarity (commit 269dc26: builds, NO new tests yet)
- Prototypes come from DWARF/PDB (`Tools+Similarity.swift`, `debugPrototypes`).
- Optional high-IL features. `FeatureCategory.highLevel` is kept out of LSH and the base cosine. It is blended in when both sides have it.
- Functions under 5 instructions:
  - Minimum is now 2 instructions.
  - Functions under 5 instructions get an exact-only gate and a confidence cap in `rank`.
- Cross-arch: `FeatureCategory.architectureNeutral` is used when the architectures differ.
- Callee/caller-context margin. Corpus stores callees and callers (migrated columns). `contextAgreement` nudges the rank.
- Moved binaries are found again by SHA-256 (`Corpus.locate` / `relocate`). SimilarityView uses it.

## Half-done
- Similarity tools need a `high_level` bool argument on `similarity_index` / `similarity_query`, passed into `SimilarityIndexOptions.highLevel`. The `targets()` default `min_instructions` must become 2. File: `Sources/SeeTools/Tools+Similarity.swift`, around lines 190–300.
- Run `swift test --filter SimilarityTests` to confirm the tests still pass with min instructions = 2.

## Not started
- VT (`Sources/SeeVT`):
  1. Local names and types keyed by storage. Use the decompiler dataflow param index, the stack offset, or the mapped def address. Add SeeDecompiler to the SeeVT deps in Package.swift.
  2. Carry typed unnamed globals. Map them through the diff address map, or through xrefs from matched functions.
  3. Better cross-arch matching. Reuse the SeeDiff p-code features (histogram/MinHash) in the VT correlators.
  4. Cache CLI analysis between steps (`Sources/see/Command+VT.swift`). Persist analysed programs to a project/cache file and reuse it on the next step.
- New tests (Tests/SeeTests):
  - Thumb masking, `pairChanges`, `SectionDiffer`.
  - Fuzzy signature match, `resolveTwins`, MOVZ/MOVK masking, determinism (two runs give the same output), persistence of the signature source.
  - Similarity: small-function gate, context margin, `Corpus.locate`, high-level features.
- Update the Limitations sections in `docs/diffing.md`, `docs/signatures.md`, `docs/similarity.md` and `docs/version-tracking.md`. Remove the closed items. Keep the VT items until they are done.
- Run `cd App && xcodegen` again after adding any test files.
