# Types, the type editor and struct recovery

See keeps a type archive per binary: C types (structures, unions, enums, typedefs, function
types), function signatures, global variable types and decompiler variable types. Every part
reaches the decompiler, so typed pseudocode (`p->x`, `size_t sVar1 = strlen(s)`, `g_pt.x`)
follows from a type edit. Code: `Sources/SeeTypes` (model, C preprocessor and parser, archive, engine sync,
struct recovery), the bridge additions at the end of `Sources/CSeeGhidra/see_ghidra.{h,cc}`,
tools in `Sources/SeeTools/Tools+Types.swift`, the CLI in `Sources/see/Command+TypesCmd.swift`
and the editor in `Sources/SeeUI/TypeEditorView.swift`.

Open **Tools → Type Editor** (⌥⌘T) to browse the archive, edit layouts, or paste C declarations.
Right-click a parameter or local in pseudocode and choose **Recover Structure** to create the
layout and apply the pointer type in one undoable edit. The editor opens to the recovered type.

## Model

`TypeRef` is how members, parameters and variables refer to a type:

| Case | C |
|---|---|
| `.void`, `.bool`, `.char` | `void`, `bool`, `char` |
| `.int(size:signed:)` | `short`, `int`, `long`, `unsigned …`, `intN_t` |
| `.float(size:)` | `float`, `double`, `long double` |
| `.undefined(size:)` | Ghidra's `undefined`, `undefined4`, … |
| `.pointer(T)`, `.array(T, count:)` | `T *`, `T[n]` |
| `.named("point")` | a type in the archive |
| `.function(FunctionPrototype)` | function type (for function pointers) |
| `.qualified(T, [.const, .volatile])` | `const T`, `volatile T`, `T *const` |

Qualifiers are built with `t.qualified(q)`, which keeps one canonical form: no empty or nested
qualifier sets, and no qualified arrays (`const int[4]` is an array of `const int`, as in C).
Function types ignore qualifiers. `unqualified`, `qualifiers` and `strippingQualifiers` take them
apart. Sizes, alignment and layout look through qualifiers. `restrict` is accepted but not
modelled.

`TypeDefinition` names a type: `.structure`/`.union` (a `StructLayout`: size, alignment,
members with explicit offsets and optional bitfields, a packed flag), `.enumeration` (size,
signedness, values), `.typedef` and `.function`. A layout with no members and size 0 is a
forward declaration (opaque). Gaps between members are undefined bytes.

Sizes follow Darwin's data model for the binary: LP64 on 64-bit (pointer and `long` are 8
bytes), ILP32 on 32-bit. Structures are laid out with natural alignment; bitfields are packed
into storage units of their declared type, as clang does on arm64 and x86-64.

### Builtin types

A curated Darwin/libc library is always visible (user types of the same name win): `size_t`,
`ssize_t`, `off_t`, `pid_t`, `uid_t`, `mode_t`, `time_t`, `intptr_t`, `socklen_t`, `BOOL`,
`id`/`SEL`/`Class`, `pthread_t`, `va_list`, `struct timespec`, `timeval`, `tm`, `stat` (144
bytes), `iovec`, `sockaddr`, `sockaddr_in`, `in_addr`, `FILE` (`struct __sFILE`, 152 bytes),
`DIR`. It also has prototypes for about 120 common imports (string, memory, stdio, POSIX file
and socket calls, `malloc` family, `objc_msgSend`, `dlsym`, …). Prototypes are applied only when
asked: `set_function_signature` without a prototype, or `TypeArchive.applyBuiltinSignatures()`.
To see which prototypes are known (builtin and from the loaded type libraries), use
`list_types` with `prototypes: true` (`only_imported` limits it to the binary's imports) or
`see types list --prototypes [--imported]`.
Full system libraries (generated from the macOS SDK, plus Linux glibc and the Windows API core)
are applied to imports automatically when a binary is analysed: see
[Type libraries](type-libraries.md).

## C declarations

C source goes through `Preprocessor` and then `CParser`. Together they parse real Darwin SDK
headers such as `<stdio.h>`, `<sys/stat.h>`, `<pthread.h>`, `<mach/mach.h>`,
`<CoreFoundation/CoreFoundation.h>` and `<xpc/xpc.h>`, and the layouts match clang's (`struct
stat` is 144 bytes, `mach_msg_header_t` 24, `struct __darwin_mcontext64` 816).

`CParser` handles:

- `struct`/`union`/`enum` definitions, forward declarations, nested and anonymous aggregates
  (C11 anonymous members are flattened into the parent), `typedef` (including
  `typedef struct { … } name;` and several declarators), function prototypes (variadic,
  `void` parameter lists, parameter names optional), pointers, multi-dimensional arrays,
  function pointers and blocks (as pointers), bitfields (including unnamed and zero width),
  enums with explicit values and fixed underlying types (`enum e : uint8_t`, also anonymous).
- `const` and `volatile` in every position (`const char *`, `char *const`, `int (*const cb)(void)`),
  kept in the type (see Model).
- `__attribute__((packed))`, `aligned(N)` and `#pragma pack(n)` / `pack(push, n)` /
  `pack(pop)`. Other attributes, `__declspec(…)`, `__asm(…)` labels, availability
  attributes, nullability (`_Nullable`, `_Nonnull`), `restrict`/`__restrict`, `__inline`,
  `_Static_assert` (top level and in structures) and top-level `asm` are skipped.
  `_Atomic(T)` is `T`. `static inline` function bodies are skipped (the prototype is kept).
- Integer constant expressions in array sizes, bitfield widths and enum values: arithmetic,
  shifts, bitwise and logical operators, `?:`, casts (integer casts truncate), character
  constants (multi-character ones pack big-endian, `'abcd'`), `sizeof`/`_Alignof` of any type,
  `__builtin_offsetof`/`offsetof`, enum constants and macros.
- Base type spellings beyond C keywords: `intN_t`/`uintN_t`, `wchar_t`, `char16_t`,
  `__builtin_va_list`, `_Float16`, Ghidra's `undefinedN`, `byte`, `uint`, `ulong`, `dword`, …
  and every archive and builtin type name. A bare structure name works without the `struct`
  keyword (one namespace, as in Ghidra).
- Errors stop at the first problem and carry 1-based `line:column`, prefixed by the file when
  the problem is in an included header (or the main source was named), e.g.
  `3:1: expected ';', found '}'`, `2:21: unknown type 'mystery_t'` or
  `/path/inc/bad.h:3:21: unknown type 'mystery_t'`. Tokens from a macro expansion report the
  location of the macro's use.

### Preprocessor

`Preprocessor.run(_:options:)` (and every `CParser` parse) implements C's preprocessor:

- Object-like and function-like macros with `#` (stringize), `##` (paste, including placemarkers
  for empty arguments), `__VA_ARGS__`, GNU named variadics (`args...`), GNU `, ## __VA_ARGS__`
  and `__VA_OPT__`. Rescanning follows C's rules with per-token hide sets, so self-referential
  macros stop expanding where the standard says (the C11 6.10.3.5 examples are tests).
  `#undef`, `#pragma push_macro`/`pop_macro`, `__LINE__`, `__FILE__`, `__COUNTER__`,
  `__INCLUDE_LEVEL__`, and `_Pragma("…")`.
- `#if`/`#elif`/`#else`/`#endif`/`#ifdef`/`#ifndef`/`#elifdef`/`#elifndef` with C's integer
  arithmetic (unsigned when an operand is unsigned, short-circuit `&&`/`||`/`?:`), `defined X`,
  `defined(X)` and undefined identifiers as 0.
- Builtin queries, in `#if` and in macro bodies: `__has_include(<…>)`/`("…")`,
  `__has_include_next`, `__has_feature`/`__has_extension` (true for nullability, blocks,
  C11 features and the availability/deprecation attribute features), `__has_attribute` (true:
  the parser skips attributes anyway), `__has_builtin` (true for `__builtin_*`, `__is_target_*`
  and atomics), `__has_c_attribute`/`__has_cpp_attribute`/`__has_declspec_attribute`/
  `__has_warning` (false), and `__is_target_arch`/`__is_target_os`/`__is_target_vendor` for the
  selected target.
- `#include`, `#include_next` and `#import` with `"…"`, `<…>` or a macro that expands to one.
  Quoted names are looked up next to the including file first. Then come `includePaths` (`-I`),
  `systemIncludePaths` (`-isystem`), the SDK's `usr/include`, `frameworkPaths` and the SDK's
  frameworks (`<CoreFoundation/CFString.h>` → `CoreFoundation.framework/Headers/CFString.h`,
  including sub-frameworks of umbrella frameworks), and last small built-in replacements for
  the compiler's own headers (`stdarg.h`, `stdbool.h`, `stdalign.h`, `stdnoreturn.h`,
  `ptrauth.h`). `#pragma once`, `#import` and classic include guards (`#ifndef X` / `#define X`
  … `#endif` around the whole file, or `#if !defined(X)`) skip repeated includes without
  re-reading the file.
- The SDK is used only when `useSDK` is set (or `sdkPath` is given). `DarwinSDK.path()` then
  runs `xcrun --sdk macosx --show-sdk-path` once per process (or uses `$SDKROOT`).
- An `#include` that is not found is skipped with a warning (`CDeclarations.warnings`) unless
  `missingIncludesAreErrors` is set, so snippets pasted with `#include <stdio.h>` still work
  without search paths.
- `#error` stops with the directive's file, line and column (`err.h:2:2: #error from header`).
  `#warning` and `#pragma GCC warning` add a warning. `#line N "file"` and GNU line markers
  renumber and rename later lines. `#pragma pack` reaches the parser. Other pragmas (`clang`,
  `GCC`, `mark`, `diagnostic`, …), `#ident` and `#sccs` are ignored.
- Predefined macros for the target (`PreprocessorOptions.Target`: `arm64`, `x86_64`, `i386`,
  `armv7`; the archive picks the binary's architecture): `__STDC__`, `__STDC_VERSION__`
  (C17), `__GNUC__` 4.2, `__clang__` and its version macros, `__APPLE__`, `__MACH__`,
  `__APPLE_CC__`, `__BLOCKS__`, `__LP64__`/`_LP64` or `__ILP32__`, `__arm64__`/`__aarch64__`
  or `__x86_64__`/`__amd64__` (or `__i386__`, `__arm__`), byte order, `__SIZEOF_*__`,
  `__*_TYPE__`, `__*_MAX__`, `__USER_LABEL_PREFIX__` and
  `__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__` (140000). `defines` (`NAME`, `NAME=VALUE`,
  `NAME(a)=VALUE`) and `undefines` apply after them.

`TypeArchive.preprocessorOptions` gives the archive's defaults; `define(cSource:…,
preprocessor:)` and `parser(options:)` take explicit options.

`CRender` prints types back as C, qualifiers included (`const char *strchr(const char *s, int c)`,
`char *const name;`). A structure with gaps prints filler members (`undefined1 _gap_0x4[2];`)
and, when natural alignment cannot reproduce an offset, `__attribute__((packed))`, so the
printed text parses back to the same layout.

## The archive

`TypeArchive.forProgram(program)` returns the program's archive (created on first use). It
stores:

- user, recovered and debug-info types (`define(cSource:)`, `define(_:)`, `deleteType`,
  `renameType`, which also rewrites references),
- function signatures keyed by function address (`setSignature`),
- global variable types keyed by address, with an optional name (`setGlobalType`),
- decompiler variable types keyed by (function, original variable name) (`setLocalType`).
  Variable names are the decompiler's own names (`param_1`, `local_18`, `uVar2`). The tools also
  accept a user rename and map it back.

Lookups: `definition(named:)`, `allTypes(includeBuiltins:)`, `signature(at:)`,
`globalType(at:)`, `localTypes(function:)`, `references(to:)`, `closure(of:)`.

### Undo

Type edits go through the program's undo stack, so `undo`/`redo` (GUI, CLI and agents) step
through renames, comments, patches and type edits in one history. Program.swift has one
additive case for this: `Edit.external(domain:address:payload:)` with
`Program.registerExternalEditHandler(domain:_:)`. SeeTypes registers the `"types"` domain. A
type edit is a list of `TypeArchiveOp` values (set or clear one type, signature, global or
variable type). Applying the list returns the inverse list, which is what the undo stack stores.
Recovering and applying a structure is one edit: the struct plus the variable type.

### Persistence

`ProjectStore` has four tables: `types(name, json)`, `type_signatures(address, json)`,
`type_globals(address, json)` and `type_locals(function, name, json)`. The archive is
rewritten in one transaction after each type edit (it is small) and restored on open with
no undo history. Qualifiers are stored as an extra `TypeRef` case (`{"qualified":…}`), so rows
written before qualifiers existed decode unchanged, as types without qualifiers.

## Decompiler integration

`GhidraBackend.sync` mirrors names and comments into each pooled engine, then calls
`DecompilerTypeProvider.syncTypes(into:)`. The provider is the archive, registered through
`DecompilerTypeHooks`. The archive's revision is part of the engine's sync key. For each engine
it remembers what was pushed. It pushes again only when the archive changed or a typed
function was renamed (a rename re-creates the engine's function symbol). Each push resets the
previous state and then:

1. builds the needed types in the engine's `TypeFactory` (only the closure of what signatures,
   globals and variables use). Ghidra's decompiler has no `const`/`volatile` datatypes, so
   qualifiers are dropped here, at the engine boundary, and stay in the archive. Structures, unions and enums go through the factory's own XML
   decoder, the only public path that takes explicit offsets, sizes and bitfields. The XML is
   written with Ghidra's encoder. Ghidra cannot redefine a complete structure in place, so
   each named type gets an id derived from its name and the archive's definition generation:
   a changed definition becomes a new engine type with the same display name.
2. sets prototypes: `FuncProto::setModel`, `updateAllTypes`, `setInputLock`, `setOutputLock`
   (`see_arch_set_prototype`). Callers pick them up through their call specs.
3. types globals: a type-locked symbol through `ScopeInternal::addSymbol`, replacing the
   overlapping string or pointer symbol (restored on reset) (`see_arch_set_global_type`).
4. types variables by name (`see_arch_set_variable_type`): one internal decompile finds the
   variable's symbol in the function scope. A local is retyped and locked (`retypeSymbol`,
   `typelock|namelock`), so `clearAnalysis` keeps it. A parameter commits the recovered
   parameter list with that parameter retyped and the input locked (what Ghidra's "commit
   params" does). The name is kept, so the facade's local-rename overlay still works.

`see_arch_reset_user_types` undoes all of it: it unlocks prototypes, unlocks locals and
removes typed globals. Problems from a push, such as a variable name that no longer exists,
do not fail decompilation. They are collected in `TypeArchive.lastSyncIssues`, and
`set_variable_type` reports them.

Invalidation: the archive notifies `DecompilerTypeHooks.typesChanged` after each edit. Each
facade (`Decompiler`) observes it. A signature change invalidates that function and, through
the facade's dependency index, every cached caller. A global type change invalidates the
functions that reference the global. A variable type change invalidates its function. A type
definition change invalidates everything.

Example (`clang -O1`, arm64), before:

```c
int32_t sum_point(int32_t *param_1)
{
  return *param_1 * 3 + param_1[1];
}

uint64_t measure(void)
{
  int64_t iVar1;
  iVar1 = strlen();
  return iVar1 << 1 | 1;
}
```

After `struct point { int x; int y; };`, `param_1` of `sum_point` typed `struct point *`, and
`size_t strlen(const char *s)` set on the import stub:

```c
int32_t sum_point(point *param_1)
{
  return param_1->x * 3 + param_1->y;
}

uint64_t measure(char *param_1)
{
  size_t sVar1;
  sVar1 = strlen(param_1);
  return sVar1 << 1 | 1;
}
```

## Struct recovery

`StructRecovery.recover(archive:decompiler:function:variable:name:followCallees:apply:)` is
Ghidra's "Auto Create Structure":

1. `see_arch_collect_accesses` decompiles the function and starts from every varnode of the
   variable's high. It follows `COPY`, `CAST`, `MULTIEQUAL`, `INDIRECT`, `INT_ADD`/`INT_SUB`
   by constants, `PTRSUB` and constant `PTRADD`. It records each `LOAD`/`STORE` through the
   pointer with its offset, size and usage flags: the value feeds floating point ops, is
   dereferenced, or has a decompiler-inferred int/char/pointer type. A `PTRADD` with a variable
   index is recorded as an array access. A call that receives the pointer is recorded as well.
   When the callee's prototype is unknown, the decompiler shows no arguments, so a parameter
   register that still holds the pointer at the call counts as an implicit argument.
2. Callees: with `followCallees` (on by default), accesses in callees are collected
   recursively up to two levels deep, with offsets shifted. Implicit register arguments are
   looked up as `@x0` (the parameter passed in that register).
3. Inference: one member per distinct offset, using the largest access there. An access that
   overlaps an earlier member is reported as a conflict. Member types:
   - floating point use gives `float`/`double`;
   - a dereferenced pointer-size value gives `void *`;
   - a character gives `char`;
   - an inferred signed or unsigned integer gives `int`/`unsigned`;
   - anything else gives `undefinedN`.

   Indexed-only offsets become arrays running up to the next member. Holes stay undefined
   bytes. The size is rounded up to the alignment. Members are named `field_0x<offset>`.
4. The result is always returned as a proposal. With `apply`, the struct
   (`struct_<var>_<function>` or the given name) is added and the variable is typed as a
   pointer to it, in one undoable edit.

For `float use_rec(struct rec *p) { return p->a + p->c[2] + p->f; }` this recovers members at
offset 0 (`int`), 6 (`char`, from `p->c[2]`) and 8 (`float`) in a 12-byte struct.

## Tools (MCP)

| Tool | What it does |
|---|---|
| `define_types` | Preprocess and parse C (`c_source`), add or replace its types, and apply prototypes to same-named functions (`apply_prototypes`). `sdk` resolves `#include <…>` against the macOS SDK; `include_paths`, `defines` (`NAME[=VALUE]`) and `target` set up the preprocessor |
| `list_types` | List types (filter, kind, `include_builtin`, paginated), plus counts of signatures, globals and variables |
| `get_type` | Show members (offset, size, name, type, bitfields), holes, values or target, the C declaration, and `used_by` |
| `delete_type` | Delete a user type; refuses while the type is used unless `force` is set |
| `set_function_signature` | Set a C prototype; with no prototype, the builtin prototype of an import; `clear`, `calling_convention` |
| `set_variable_type` | Type `function` + `variable`, or a global `address` (optional `name`); an empty `type` clears it |
| `recover_struct` | Propose a structure (members, holes, C, accesses, conflicts); `apply`, `name`, `follow_callees` |

## CLI

```
see types list <binary> [--filter s] [--builtin]
see types define <binary> <file.h|->      # also applies prototypes to same-named functions
      [-I dir]... [-D NAME[=VALUE]]... [--sdk] [--target arm64|x86_64|i386|armv7]
                                          # the header's directory is searched for includes
see types show <binary> <name>
see types sig <binary> <fn> '<proto>'     # omit the prototype for a libc import; --clear
see types recover <binary> <fn> <var> [--apply] [--name n]
```

Types persist in the project database unless `--ephemeral` is passed.

## Type editor

Open the Type Editor from the document’s Tools menu or from a type in pseudocode. It has three parts:

- A filterable type list, with a builtin toggle, a new-struct button and delete.
- A layout table for structures and unions, with columns for offset, size, name and type.
  Holes show as undefined rows. Names and types edit in place: a type is parsed as C and must
  fit before the next member. Add appends a field. Insert adds an undefined byte before the
  selected field and moves later fields down. Delete removes a field and closes the gap. Clear
  removes a field and leaves a hole. The size field resizes the struct.
- A C declaration pane with Check (shows parse errors with file, line and column) and Apply C.
  The SDK headers checkbox resolves `#include <…>` against the macOS SDK.

The table edits a draft. Apply commits it through the archive, which makes it undoable.

## Objective-C, C++, qualifiers and per-target layout

- `const`, `volatile` and `restrict` are kept in the archive and rendered in pseudocode
  declarations by See (`QualifierRendering.swift`, through `DecompilerTypeProvider.adjustOutput`);
  Ghidra's engine still receives unqualified types. DWARF import carries the qualifiers.
- `__builtin_va_list` follows the target (`DataModel.vaList`): `struct __va_list_tag[1]`
  (24 bytes) on System V x86-64, `struct __va_list` (32 bytes) on Linux arm64, a one-pointer
  struct on 32-bit ARM Linux, `char *` on Darwin arm64, Windows and i386. PE archives use LLP64.
- `PreprocessorOptions.language` (`.objectiveC`, `.cplusplus`) defines `__OBJC__`/`__cplusplus`.
  `@interface`/`@protocol`/`@property` become class structures and `-[Class sel]` prototypes
  (applied to matching method symbols by `define(cSource:)`). C++ classes, single and multiple
  inheritance, virtual methods (`Class_vtbl` and `_vptr`), namespaces, references, default
  arguments and class templates (instantiated on use) parse into qualified names (`ns::C::m`).
- Variable types also store where the variable lives (`VariableStorageKey`); when code changes
  rename it, the sync finds it by storage and reports the new name in `lastSyncIssues`.
- Register variables can be retyped to another size (the symbol is re-created over the same
  register: narrower takes the low part, wider merges the following bytes).
- Struct recovery follows pointers stored in globals (reloaded elsewhere) and, for parameters,
  into callers (`follow_globals`, `follow_callers`).
- Library constants name literal arguments of known functions in pseudocode (`open(p,
  O_WRONLY | O_CREAT)`): see `ConstantFamily` and [type-libraries.md](type-libraries.md).

## Limitations

- Temporaries with only dynamic (hash) storage keep their size when retyped: the decompiler
  ties them to one varnode. Retype the register or stack variable they are copied to.
- C++: virtual inheritance is laid out like ordinary inheritance, tail padding is not reused,
  template specializations, function templates and member templates are skipped, and
  `__typeof__`, `[[…]]` attributes and `sizeof` of expressions are not supported.
- Builtin prototypes are applied only when asked (`set_function_signature` without a
  prototype, or `TypeArchive.applyBuiltinSignatures()`), on purpose: the full type libraries
  already type imports automatically, and the builtin set would otherwise override them.
