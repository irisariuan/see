# lim-tools-misc — progress

Branch `claude/lim-tools-misc-a91528`. `swift build` passes. Not merged.

## Done (tests pass, docs updated)

- **Function tags** (`docs/function-tags.md`): `*`/`?` patterns in the `tag:` filter and `list_functions_by_tag` (`FunctionTags.tag(_:matches:)`).
- **YARA** (`docs/yara.md`): atom + Aho–Corasick prefilter (`BytePattern.atom`, `AhoCorasick`), `include` relative to the rule file, `strict` flag (tool, CLI `--strict`), `pe` extras (imphash, Rich header, resources, version info, signature certificates, `exports_index`, regex arguments) and `elf` symtab/dynsym/dynamic in `YARAModulesExtra.swift`, sections mode over the memory map with adjacent blocks joined, exact `#a` up to 1,000,000 matches.
- **Binary templates** (`docs/binary-templates.md`): bitfields, local arrays and initialisers, `#include`, memory scope through the memory map, saved runs in the project (`TemplateRuns`, meta key `template_runs`, `run_template saved: true`), list of fields not applied in the panel.

## Half-done

- **patch_branch for every architecture**: `Sources/SeePatch/BranchRewriter.swift` (bit-level for ARM/Thumb, MIPS, PowerPC, RISC-V, SPARC, AVR, MSP430; assembler fallback; decode check). Builds. No tests. `docs/patching.md` not updated.

## Next steps

1. Run `cd App && xcodegen` (new files: `YARAModulesExtra.swift`, `TemplateRuns.swift`, `BranchRewriter.swift`).
2. Add branch tests in `Tests/SeeTests/PatchArchTests.swift`: raw image with a known branch at base+8, `Patcher.planBranch(.invert/.unconditional)`, apply, check text and target. Encodings: mips `0x10850003`→`0x14850003`; ppc `0x41820010`→`0x40820010`; riscv `0x00B50863`→`0x00B51863`, c.beqz `0xC501`; sparc `0x12800004`→`0x02800004`/`0x10800004`; avr `0xF421`→`0xF021`; msp430 `0x2004`→`0x2404`/`0x3C04`; arm `0x1A000002`→`0x0A000002`/`0xEA000002`; thumb `0xD102`→`0xD002`/`0xE002`. Then update the patching Limitations section.
3. Patching, remaining items: re-scan strings after data patches; retire fewer engines or reuse them after patches; a stable project key independent of patches (hash at open before patches load, store in meta); analysis that waits for, or re-decodes after, patches.
4. Localization: catalog entries for interpolated literals with format strings; make AppKit menus built from `String` localizable; ship a complete zh-Hant (or ja) translation; update `docs/localization.md`.
