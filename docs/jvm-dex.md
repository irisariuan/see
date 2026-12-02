# Java class files, JARs, Android DEX and APKs

`see` opens `.class` files, JARs (any ZIP with `.class` entries), `.dex` files and APKs (any
ZIP with `classes.dex`, `classes2.dex`, … — multidex is merged in that order) as one image.

| | JVM | DEX |
|---|---|---|
| Format | `jvm` | `dex` |
| Language | `JVM:BE:32:default` | `Dalvik:LE:32:DEX_Android12` |
| Parser | `JavaClassFile.swift` | `DexFile.swift` |
| Bytecode | `JVMBytecode.swift` | `DalvikBytecode.swift` |

## Synthetic address space

Bytecode has no addresses, so the loader (`ManagedImage.swift`) lays one out:

- `CODE` at `0x10000`: every method body with code, 16-byte aligned, in class order.
- `STRINGS`: string constants (JVM `CONSTANT_String`; DEX strings used by `const-string`).
- `FIELDS`: an 8-byte slot per declared field, so field reads/writes are xrefs to a symbol.
- `EXTERN`: an 8-byte slot per referenced but undefined method or field (the JDK, Android
  framework, classes not in the file).

Methods are named `pkg.Class.method(param types)`, e.g. `com.example.Hello.add(int, int)`;
fields `pkg.Class.field`. Public methods are exported; `main(String[])` is an entry point.

## Disassembly

The SLEIGH JVM and Dalvik processors decode and give flow. The listing text comes from See's
own decoders (`InstructionTextOverride`), so constant-pool / DEX indices show as resolved
names (`invokevirtual java.lang.StringBuilder.append(java.lang.String)`, `const-string v1,
"Hello, "`), registers as `vN`, and branch targets as addresses. JVM `tableswitch` /
`lookupswitch` tables show one `case` line per entry (see `Vendor/ghidra/PATCHES.md`).
Exception handlers and Dalvik switch-payload targets are added to flow by the loader
(`ManagedMetadata.extraFlow`), so catch blocks and every case are disassembled.

The `managed-references` analyzer adds call, field read/write and string xrefs from the
bytecode.

## Decompiling

Ghidra's C++ decompiler cannot handle JVM/Dalvik p-code (it needs Ghidra's Java-side constant
pool and dynamic p-code injection), so these images get a `managed` decompiler backend, which
is the default for them. It prints Java-like pseudocode:

- JVM: stack simulation to expressions (`System.out.println(h.greet());`,
  `new Hello("world")`, `x.f`, `Class.f`, casts, compares folded into `if`), `switch` for
  table/lookup switches, temporaries for values live across blocks.
- Dalvik: one statement per instruction over registers (`this`, `p0…` parameters, `vN`
  locals), invoke + `move-result` and `new-instance` + `<init>` merged.

Control flow is labels and `goto` (no loop/if structuring yet); try ranges and catch blocks
are comments and labels. Calls, fields and strings are clickable tokens.

## Tools and CLI

- `java_info` — kind, units (with class-file / DEX version), counts.
- `list_classes` — classes with superclass, interfaces, modifiers, source file, unit; with
  `members: true`, fields (slot address) and methods (address, size).
- `see java <file>` lists classes; `see java <file> --class Name` shows members.
- `see info`, `see functions`, `see disasm --function`, `see decompile` and the regular tools
  work as for native images.

## Tests

`Tests/SeeTests/ManagedTests.swift` over `Tests/Fixtures/managed`: `Hello.class` and
`hello.jar` (javac `--release 8 -g` from `src/`), and `classes.dex`, `classes2.dex`,
`hello.apk` written by `make_dex.py` (a tiny DEX assembler for the same classes; no Android
SDK needed).

## Not done

- No structuring of loops/ifs in the pseudocode; no local-variable types for Dalvik.
- No invokedynamic bootstrap resolution (lambdas / string concatenation show as
  `invokedynamic` calls), no smali-level annotations or debug-info variable names for DEX.
- Resources (`resources.arsc`, binary XML manifest) are not decoded.
