# lim-tools-misc — progress

Branch `claude/lim-tools-misc-a91528`. Builds, tests pass. Not merged (coordinator's instruction).

## Done (tests, docs Limitations updated)

- **Function tags** (`docs/function-tags.md`): `*`/`?` patterns in the `tag:` filter and `list_functions_by_tag`.
- **YARA** (`docs/yara.md`): atom + Aho–Corasick prefilter, `include` relative to the rule file, `strict`, `pe` extras (imphash, Rich, resources, version info, signatures, `exports_index`, regex args), `elf` symbols/dynamic, sections joined over the memory map, exact `#a` to 1,000,000.
- **Binary templates** (`docs/binary-templates.md`): bitfields, local arrays and initialisers, `#include`, memory scope via the memory map, saved runs in the project, list of skipped fields.
- **Patching** (`docs/patching.md`):
  - `patch_branch` on every assembler architecture (`BranchRewriter`).
  - Engines are reused after patches: their SLEIGH parse cache is dropped for the patched ranges (`EnginePool.invalidate`, `invalidatePools`).
  - C strings are re-read around patched bytes (`Program.rescanStrings`).
  - The file hash is frozen before the first patch (`MappedFile.freezeSHA256`).
  - Patches made during an analysis run are redone when the run ends (`beginAnalysis`/`endAnalysis`).
- **Localization** (`docs/localization.md`):
  - `Scripts/extract-strings.py` uses the compiler's `-emit-localized-strings`, so interpolated keys get typed specifiers. It also has `--import` and `--missing`.
  - AppKit menus and alerts go through `L()` and `ClosureMenuItem(String.LocalizationValue)`.
  - Full zh-Hant translation (941 keys), checked by `LocalizationTests`.

## Remaining (by design, documented in Limitations)

- Engine and CLI text stays English.
- Enum titles are looked up at run time, but the script does not collect them.
- Strings that are not C strings are re-read only by re-running the strings analyzer.
- Memory map and context changes still reset engines.
