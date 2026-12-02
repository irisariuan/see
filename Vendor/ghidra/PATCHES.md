# Local patches to vendored Ghidra 12.2 C++ sources

Keep this list minimal so upstream updates stay mergeable.

1. `Sources/CSeeGhidra/ghidra/prettyprint.hh` — `EmitPrettyPrint::setLowlevel(Emit*)` added so See can install a
   token-recording emitter under the pretty printer (structured pseudocode tokens without XML).
2. `Sources/CSeeGhidra/ghidra/printlanguage.hh` — `PrintLanguage::getEmitter()` accessor so the bridge can reach the
   pretty printer and install the token emitter from (1).
3. `block.cc` — `FlowBlock::compareFinalOrder` returned true for `comp(entry, entry)`, which is
   not a strict weak ordering. Recent libc++ `std::sort` can then read out of bounds (hardened
   builds abort; release builds corrupt memory and crash later). Added an identity check.

## Processor specs (`Processors/`)

4. `V850/languages/V850.cspec` — `<register name="ctbp"/>` → `CTBP`. The SLEIGH spec defines the
   register in upper case; Ghidra's Java side looks registers up case-insensitively, the C++
   decompiler does not ("Unknown register name: ctbp").
