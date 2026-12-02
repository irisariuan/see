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
5. `JVM/languages/JVM.slaspec` — `tableswitch` / `lookupswitch` no longer decode their whole
   jump table as one instruction (the C++ `ParserContext` caps instructions at 16 bytes, so any
   real table failed to decode). The opcode now covers only the padding, default, and bounds
   (or pair count); each table entry decodes as its own `case` instruction, selected by the
   `in_table_switch` / `in_lookup_switch` context the JVM loader sets over the table, with
   `switch_low` (entry distance from the opcode) and `alignmentPad` also loader-set. Branch
   targets are unchanged.
6. `Dalvik/languages/Dalvik.ldefs` — trimmed to `DEX_Base`, `DEX_Android12` and
   `DEX_Android13`; the other DEX/ODEX variants' `.slaspec` files were not copied.
