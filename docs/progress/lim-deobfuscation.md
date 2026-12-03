# lim-deobfuscation progress

Branch `claude/lim-deobfuscation-033299`, commit 864e5a6 (builds; deobfuscation tests pass).

## Done
- Backends: `auto` keeps native output when passes are requested; `ghidra` + passes runs through `auto`.
- MBA: 6-leaf bitwise truth tables, variable partitioning (≤16 variables), sub-expression solving.
- Opaque predicates: odd moduli without overflow, 6-leaf low-bit enumeration, bounded SeeSymbolic
  prover (`NPredicateSolver` hook, installed in `Session.init`).
- Flattening: up to 3 state locations, replayed dispatcher stores, flag-based state tests, next states
  through arithmetic / selects / read-only tables, implicit call/return liveness, shared-tail duplication.
- `annotate_deobfuscation` tool (post comments + in-memory jump xrefs); report `edges`.
- Tests: `Tests/SeeTests/DeobfuscationLimitsTests.swift`. Docs: `docs/deobfuscation.md` (Limitations updated).

## Half-done
- Nothing.

## Next steps (optional, outside the assigned list)
- MBA over constant masks (`x & 0xff`), across zero extensions, non-constant shifts.
- Merge into main (coordinating session).
