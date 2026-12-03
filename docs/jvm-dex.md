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
  `new Hello("world")`, `x.f`, `Class.f`, casts, compares folded into `if`), temporaries
  (`sN`) for values left on the stack across blocks. Locals use LocalVariableTable names.
- Dalvik: registers (`this`, `p0…` parameters, `vN` locals) with expression folding: a value
  defined and used once in the same basic block, and not live after it (register liveness over
  the CFG, exception edges included), is substituted into its use, so `const-string` /
  `sget-object` / invoke + `move-result` / `new-instance` + `<init>` chains read as one
  statement (`System.out.println(v0.greet());`, `return Integer.parseInt(p0);`). Memory reads
  and side effects keep their order: a pending value is written out first when folding would
  move it past a call, store or another pending side effect. A call whose result is never used
  prints as a bare call. Registers a covering exception handler reads are never folded.
- Both: `x = x + 1` prints as `x++`, `x = x op y` as `x op= y`; comparisons with 0 print as
  `b` / `!b` for known booleans (`instanceof`, `Z` fields/calls/locals) and `== null` for known
  references (Dalvik `if-eqz`).

Control flow is structured (`ManagedStructurer.swift`, shared by both) into what JADX prints:

- `if` / `else` / `else if`, nested along the dominator tree; the join is the immediate
  post-dominator (or the earliest dominated merge). Branches that end in `return` / `throw` /
  `break` / `continue` are not wrapped in `else`. Chained tests with no statements between them
  merge into `&&` / `||` conditions.
- Loops from back edges (natural loops): `while (c)`, `do { } while (c)`, `for (init; c;
  update)` (when the init assignment comes right before the loop and the update ends the body)
  and `while (true)`; `break` / `continue`, labelled (`loop1:` / `break loop1;`) when they leave
  an outer loop.
- `switch` for `tableswitch` / `lookupswitch` / `packed-switch` / `sparse-switch`: cases sharing
  a body are grouped, `break` where the case leaves the switch, fall-through kept, `default` last.
- `try` / `catch (Type name)` from the exception table (DEX try items), with the catch variable
  taken from the handler's first store (`astore` / `move-exception`). A catch-all handler of the
  form `t = ex; F; throw t;` whose `F` is also copied after the protected code is javac's
  `finally`: printed once as `finally { F }` and the copies removed. Entries that only restate
  the catch-all over the catch blocks are dropped. Other catch-alls print as
  `catch (Throwable ex)`.
- `x = e; return x;` becomes `return e;`; a small `return` / `throw` block reached from two
  places is copied instead of jumped to.

Irreducible flow (a loop entered in the middle) and jumps the structurer cannot place stay as
`L_xxx:` labels and `goto`, and the result carries a warning. Calls, fields and strings are
clickable tokens.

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
SDK needed). `Tests/SeeTests/ManagedStructuringTests.swift` checks loops (for/while/do-while,
break/continue, labelled break), nested ifs, switch with fall-through, try/catch/finally,
`&&`/`||` conditions and an irreducible loop over `Flow.class` (javac of
`src/com/example/Flow.java`) and `flow.dex` (the same shapes from `make_dex.py`).

## Not done

- No local declarations or types (`int i = 0;`): locals print as bare names, and Dalvik
  locals are registers (`vN`), not split per use or renamed from debug info.
- No ternaries (`c ? a : b` prints as an if/else assigning a temporary), no string-concatenation
  rebuilding (`new StringBuilder().append(…)` chains stay), no `synchronized` blocks
  (`monitor_enter` / `monitor_exit` calls), no `try`-with-resources or `switch` on strings /
  enums recovery.
- `finally` is recognised only in javac's copy-per-exit shape; D8's merged handlers, or a
  `finally` whose copies differ textually, print as `catch (Throwable …) { …; throw …; }`.
- Folding stays within a basic block; values flowing between blocks stay in registers / `sN`.
- No invokedynamic bootstrap resolution (lambdas / string concatenation show as
  `invokedynamic` calls), no smali-level annotations or debug-info variable names for DEX.
- Resources (`resources.arsc`, binary XML manifest) are not decoded.
