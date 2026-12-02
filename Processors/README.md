# SLEIGH processor specifications

Copied from Ghidra 12.2 (`Ghidra_12.2_build`, commit
8ca9077040cc43cd790babcfccf19475622a3e9a), `Ghidra/Processors/<family>/data/languages`.
Local changes: `Vendor/ghidra/PATCHES.md`. Licensed under the Apache License 2.0; see `Vendor/ghidra/LICENSE` and `Vendor/ghidra/NOTICE`.

`Scripts/build-sla.sh` compiles them to `.sla` and stages them in `Sources/SeeSleigh/Processors`.
See `docs/processors.md`.

`JVM` and `Dalvik` are used for disassembly and flow only: Ghidra's C++ decompiler cannot run
their p-code without the Java side (constant pool, dynamic injection), so JVM/DEX methods are
decompiled by See's own `managed` backend (`Sources/SeeDecompiler/Managed`).
