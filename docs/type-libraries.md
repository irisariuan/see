# Type libraries

A type library holds the C types, function prototypes, global variable types and integer
constants of one API family, keyed by the modules that export it. See applies them to a binary's
imports when analysis finishes, so calls such as `open`, `getopt_long`, `CreateFileW` or
`objc_retain` decompile with typed parameters and named prototypes out of the box (IDA's TILs
and Ghidra's GDTs fill the same role).

Code: `Sources/SeeTypes/TypeLibraryFile.swift` (format), `TypeLibraryBuilder.swift`
(generator), `TypeLibraryCatalog.swift` and `TypeLibrarySources*.swift` (the built-in
libraries), `TypeArchive+Libraries.swift` (loading, applying, auto-apply), tools in
`Sources/SeeTools/Tools+TypeLibraries.swift`, the CLI in `Sources/see/Command+Til.swift` and
the sheet in `Sources/SeeUI/TypeLibrariesView.swift`.

## Libraries

| Library | Platform | Source | Modules |
|---|---|---|---|
| `libc` | macOS | SDK: libc and POSIX headers (stdio, stdlib, string, unistd, fcntl, fts, sys/*, netdb, …) | libSystem (always applied) |
| `pthread` | macOS | SDK: `pthread.h`, `sched.h` | libSystem |
| `dispatch` | macOS | SDK: `dispatch/dispatch.h` | libSystem, libdispatch |
| `objc` | macOS | SDK: `objc/runtime.h`, `objc/message.h`, plus the ARC entry points (`objc_retain`, `objc_storeStrong`, `objc_alloc_init`, …) | libobjc |
| `corefoundation` | macOS | SDK: `CoreFoundation/CoreFoundation.h` | CoreFoundation |
| `commoncrypto` | macOS | SDK: `CommonCrypto/*.h` | libSystem |
| `security` | macOS | SDK: `Security/Security.h` (C API) | Security |
| `darwin-core` | macOS | See's curated Darwin declarations; used instead of the SDK libraries when no SDK is installed | libSystem |
| `glibc` | Linux | written for See: about 390 libc/POSIX/pthread/socket/`_chk` functions, x86-64/AArch64/i386/ARM layouts | `libc.so.6`, `libpthread.so.0`, `libdl.so.2`, `libm.so.6` |
| `foundation` | macOS | written for See in Objective-C: `NSObject`, `NSString`, `NSData`, `NSArray`, `NSDictionary`, `NSNumber`, `NSError`, `NSURL`, `NSBundle`, `NSFileManager`, `NSUserDefaults`, `NSProcessInfo` (and mutable variants) as instance layouts and `-[Class selector]` prototypes, plus `NSLog` and friends | Foundation |
| `cxxabi`, `cxxabi-linux` | macOS, Linux (64-bit) | written for See in C++: the Itanium C++ ABI runtime (`__cxa_throw`, `__cxa_guard_*`, `__dynamic_cast`, …), the mangled `operator new`/`delete` (`_Znwm`, `_ZdlPv`, …), libstdc++/libc++ `__throw_*` helpers, and the RTTI classes (`std::type_info`, `__cxxabiv1::__si_class_type_info`, …) with their vtables | libc++abi, libc++, libstdc++ |
| `kernel32`, `user32`, `advapi32`, `ntdll`, `ws2_32` | Windows | written for See: about 500 functions with the documented Win32/NT structures and common constants | the DLL of the same name |
| `shell32`, `ole32`, `gdi32`, `wininet`, `crypt32`, `version` | Windows | written for See: ShellExecute/known folders, COM (`CoCreateInstance`, `IUnknown`, BSTR), GDI bitmaps, WinINet HTTP, CryptoAPI and CNG (`BCrypt*`), version info | shell32/shlwapi, ole32/oleaut32/combase, gdi32, wininet, crypt32/bcrypt, version |
| `msvcrt` | Windows | written for See: the MSVC C runtime (string, memory, stdio including the UCRT `__stdio_common_*` entry points, `_s` functions, startup `_initterm`/`__p___argv`, vcruntime `_CxxThrowException`, `__security_check_cookie`) | ucrtbase, `api-ms-win-crt-*`, vcruntime140, msvcrt, msvcr100/120 |

Licensing: the macOS libraries are **generated on this Mac from the installed SDK** (the first
time they are needed, about 2 s for `libc`, under 10 s for all of them) and cached in
`~/Library/Caches/See/TypeLibraries` (`$SEE_TYPE_LIBRARY_CACHE`). See never ships Apple's
headers or anything derived from them. A new SDK regenerates them (the cache key includes the
SDK path and version). The Linux and Windows declarations were written for See from the
documented APIs; no glibc, Windows SDK or MinGW header text is copied.

SDK headers often leave parameters unnamed (`int open(const char *, int, ...)`). The generator
fills missing names from See's own declarations of the same function (darwin-core, then glibc)
when the parameter counts match. Types always come from the SDK.

## Auto-apply

When the workspace opens a binary, auto-analysis ends with a post-analysis pass ("applying type
libraries"), before the status turns complete:

1. **Selection** (`TypeLibraryCatalog.select`): libraries of the binary's platform (Mach-O → macOS,
   ELF → Linux, PE → Windows) whose modules the binary links (load commands, `DT_NEEDED`, PE
   import DLLs; compared by file name without version: `libSystem.B.dylib` → `libsystem`), plus
   the platform's C library. macOS uses the SDK libraries when an SDK is installed, else
   `darwin-core`.
2. **Variant**: the one for the binary's architecture (`arm64`, `x86_64`, `i386`, `armv7`).
   Windows libraries use LLP64 (`long` is 4 bytes, `wchar_t` 2) and `__stdcall` on 32-bit x86.
3. **Application** (`TypeArchive.applyLibraries`): every import stub and thunk whose name a
   library declares gets that prototype as its signature, so callers re-decompile with typed
   arguments. Linker decorations are undone first: Mach-O's leading `_` and `$INODE64`-style
   suffixes, ELF versions (`printf@GLIBC_2.2.5`), PE `__imp_` and stdcall `@N`. Import pointer
   slots (PE import address tables, GOT entries) get a pointer-to-function type, or a pointer to
   the variable's type for data imports (`__stderrp` → `FILE **`). `objc_msgSend*` stubs are
   left to the decompiler's message-send support.

Everything is one undoable edit (`undo` removes the signatures and unloads the libraries). The
loaded libraries and an "auto-applied" flag are stored in the project (`type_libraries` table),
so reopening restores them and auto-apply never runs twice: signatures you cleared stay
cleared. Existing signatures are never replaced.

Turn it off with `SEE_TYPE_LIBRARIES=0`, `Workspace(applyTypeLibraries: false)` or the CLI's
`--no-type-libraries`.

On `/bin/ls` (arm64e) this types 82 import stubs and 87 import pointer slots. `main` goes from untyped calls to:

```c
setlocale(0,"");
iVar4 = compat_mode("bin/ls","Unix2003");
iVar4 = getopt_long(param_1,param_2,"+@1ABCD:FGHILOPRSTUWXabcdefghiklmnopqrstuvwxy%,",
                    (option *)0x100008000,(int32_t *)0x0);
```

## Loading without applying

A loaded library's types sit between the project's own types and the builtin Darwin types: they
can be used in `define_types`, `set_variable_type` (`FTSENT *`) and `set_function_signature`,
which with no prototype looks the import up in the loaded libraries first. Library types show
with origin `library` and are not copied into the project; the project records which libraries
it uses. Unloading a library whose types are still used by signatures or variables is refused
unless forced.

## Format (`.seetil`)

`TypeLibraryFile`: name, title, platform, modules, provenance, and one variant per target, each
with its data model, types (with explicit layouts), prototypes, globals and constants. On disk:
the magic `SEETIL`, a version byte, a compression byte (0 none, 1 LZFSE) and the JSON
encoding. Plain JSON (`see til build --json`) loads too. Sizes: libc for one target is about
140 KB compressed (2,200 functions, 2,000 types, 6,000 constants), CoreFoundation 35 KB; loading one takes a few milliseconds.

## Building your own

```
see til build '<zlib.h>' --sdk --name zlib --module /usr/lib/libz.1.dylib --out zlib.seetil
see til build mylib.h -I include -D MYLIB_API= --platform linux --module libmylib.so.1 \
    --target x86_64 --target arm64 --out mylib.seetil
see til install zlib.seetil      # ~/Library/Application Support/See/TypeLibraries
```

The generator runs the archive's preprocessor and C parser (docs/types.md). It is tolerant: a
declaration that does not parse is skipped and reported, instead of failing the library.
`--only` keeps declarations from some headers (`--only zlib.h`, `--only CoreFoundation/` for a
directory or framework) plus the types they use. Object-like `#define`s whose expansion is an
integer constant expression (including `sizeof`, casts and other macros) become constants, as
do enum values.

Installed libraries, and those in `$SEE_TYPE_LIBRARY_PATH` (colon-separated directories), are
listed with the built-in ones and auto-applied to binaries that link one of their modules.

## Tools (MCP)

| Tool | What it does |
|---|---|
| `list_type_libraries` | The catalog; with `binary_id`, which are loaded, which fit the binary and whether auto-apply ran |
| `load_type_library` | Load by `name`/`names` or a `.seetil` `path` (types only); `unload=true` removes one (`force` when its types are used) |
| `apply_type_library` | Load and apply to imports (default: the libraries that fit); `overwrite` replaces existing signatures |

## CLI

```
see til list
see til show <name|file.seetil> [--target t] [--functions] [--types] [--constants] [--filter s]
see til build <header|'<sys/header.h>'>… --out x.seetil [--name] [--platform] [--module]…
              [--target]… [-I dir]… [-D NAME[=VALUE]]… [--sdk] [--only file]… [--json]
see til install <file.seetil>
see til prebuild [--out dir] [--library name]…     # Scripts/build-type-libraries.sh
see til apply <binary> [--library name]… [--path file.seetil] [--overwrite]
```

## App

The Types navigator's footer shows how many libraries are loaded. **Libraries…** opens a sheet
listing every library, with the ones that fit the binary in bold: toggle to load or unload, **Add
.seetil File…**, and **Apply to Imports** (keeps signatures you set). All of it is undoable with ⌘Z.

## Constants as equates

Type-library constants name literal arguments in pseudocode for functions with a known
constant family (`ConstantFamily.builtin`: `open`/`mmap`/`socket`/`signal`…, `VirtualAlloc`,
`CreateFileW`, `MessageBoxW`…). Flags are decomposed into ORs. Add rules with
`TypeArchive.addConstantFamilies`. A display format set on the literal shows the number again.

PE archives use the LLP64 data model (`long` 4 bytes, `wchar_t` 2), matching the Windows libraries.

## Limitations

- The bundled Windows, Foundation and C++ ABI libraries are hand-written subsets of the most
  used APIs, not the whole Windows SDK, Foundation or libc++: See does not ship SDK headers, and
  writing every API by hand is open-ended. Anything missing can be added with `see til build`
  from your own headers (the parser reads Objective-C and the C++ subset described in
  [Types](types.md)).
- The C++ libraries use the 64-bit mangled names (`_Znwm`); 32-bit binaries import `_Znwj`,
  which is not declared.
