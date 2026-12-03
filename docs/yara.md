# YARA scanning

See has its own YARA engine, written in Swift (`Sources/SeeAnalysis/Scan/YARA*.swift`). It does not link libyara. Rules are compiled once, then a single pass over the bytes finds every string. Conditions are evaluated afterwards. Each hit is reported with its file offset, virtual address, section and containing function.

## Where to use it

| Surface | How |
|---|---|
| App | **Tools → Scanners** (⌥⌘X), **YARA** tab. Write rules in the editor, **Open Rules…** to add `.yar` files, pick **Bundled** sets, choose **File** or **Sections**, then **Scan** (⌘↩). Click a hit to go to its address. |
| Tool | `yara_scan` |
| CLI | `see yara FILE` |

```bash
see yara /bin/ls --bundled all
```

```bash
see yara app.exe --rules rules/ --mode sections --section .text
```

```bash
see yara bin --rule-text 'rule r { strings: $a = "http://" nocase wide ascii condition: #a > 2 }' --format json
```

With no rules given, `see yara` runs every bundled set.

### `yara_scan` arguments

| Argument | Meaning |
|---|---|
| `binary_id` | Open binary |
| `rules` | Rule source text (namespace `inline`) |
| `rules_path` / `rules_paths` | A `.yar`/`.yara` file or a directory of them. Each file is its own namespace, named after the file |
| `bundled` | Bundled sets: `packers`, `compilers`, `crypto`, or `all` |
| `mode` | `file` (default) or `sections` |
| `sections` | Sections mode: only these sections (`.text`, or `__TEXT,__cstring`) |
| `start`, `end` | File mode: scan only this range of file offsets |
| `include_private` | Also report private rules |
| `max_matches_per_string` | Matches recorded per string (default 10,000) |
| `limit` | String hits listed (default 1,000; `total_hits` gives the full count) |
| `list_bundled` | List the bundled sets and their rules, then stop |

The result has `matches` (rule, namespace, tags, meta, number of string hits) and `hits` (rule, string, offset, address, file offset, section, function, data as hex and printable text). It also has `warnings` (for example a string that hit its match cap), `bytes_scanned` and `elapsed_seconds`. A compile error is an `invalid_argument` error that gives the line.

## Modes

- **file** scans the file bytes. For a universal binary that is the loaded slice. Offsets, `@a`, `entrypoint`, `pe.entry_point` and `uint32(x)` all use file offsets, as the `yara` command does. Hits are mapped to virtual addresses where the offset is inside a loaded segment.
- **sections** scans each file-backed section on its own. Offsets and `uint32(x)` use virtual addresses, and `entrypoint` is the entry address. A string cannot match across two sections. `filesize` is still the file size, and the modules still read the file.

## Supported language

**Rules.** `import`, `private` and `global` rules, tags, `meta` (string, integer and boolean values), anonymous strings (`$`), and references to earlier rules. A false global rule makes every rule in its namespace false. `include` is refused: pass all the rule files instead.

**Text strings.** Escapes `\" \\ \t \n \r \xHH`. Modifiers:

- `nocase`, `ascii`, `wide`, `fullword`, `private`.
- `xor`, `xor(k)` and `xor(a-b)`. Wide strings are XORed after widening, as YARA does.
- `base64`, `base64wide` and custom alphabets (`base64("…64 chars…")`). The three shifted encodings are generated and their unstable edge characters dropped, the same algorithm as YARA.

**Hex strings.** Bytes, `??`, nibble wildcards (`?A`, `A?`), not-bytes (`~4D`, `~?A`), and jumps `[n]`, `[n-m]`, `[n-]` and `[-]`. Alternatives `( … | … )` may be nested. Comments are allowed inside. Unbounded jumps are not allowed inside alternatives, and a string cannot start or end with a jump.

**Regular expressions.** `/…/` with the `i` and `s` flags, plus the `nocase`, `wide`, `ascii`, `fullword` and `private` modifiers. The engine matches bytes and supports:

- Alternation, groups (`(…)`, `(?:…)`), the classes `[…]` and `[^…]` with ranges, and `.`.
- `\d \w \s \D \W \S`, `\b \B`, `\xHH`, `\n \r \t \f \v \a \0`.
- `^` and `$`, which anchor at the start and end of the scanned block.
- `* + ? {n} {n,} {,m} {n,m}`, and their lazy forms.

**Conditions.**

- `and`, `or`, `not`, `defined`. Comparisons and arithmetic with `\` for division and `%`. Bitwise `& | ^ ~ << >>`. Integer suffixes `KB` and `MB`, hex (`0x`) and octal (`0o`) literals, and floats.
- `contains`, `icontains`, `startswith`, `istartswith`, `endswith`, `iendswith`, `iequals`, `matches /re/`.
- `$a`, `$a at X`, `$a in (X..Y)`, `#a`, `#a in (X..Y)`, `@a`, `@a[i]`, `!a`, `!a[i]`.
- `filesize`, `entrypoint`, and `int8/16/32`, `uint8/16/32` with their `be` forms.
- `N of them`, `all of (…)`, `any`, `none`, `N% of`. String sets with wildcards (`$a*`), and rule sets (`any of (r1, r2*)`). `… of … at X` and `… of … in (X..Y)`.
- `for <quantifier> of <set> : ( … )` with `$`, `#`, `@` and `!` for the current string.
- `for <quantifier> i in (a..b)`, `in (x, y, z)`, or over a module array (`for any s in pe.sections : (s.name == ".text")`). Dictionaries iterate as `k, v`.

Undefined values follow YARA: reading outside the data, `@a[9]` with fewer matches, or a module field that is missing all give *undefined*. That is false in a boolean context and propagates through `not` and comparisons.

### Modules

| Module | What is there |
|---|---|
| `pe` | `is_pe`, `machine`, `number_of_sections`, `timestamp`, `characteristics`, `dll_characteristics`, `entry_point` (file offset), `entry_point_raw` (RVA), `image_base`, `subsystem`, `opthdr_magic`, `sections[i]` (`name`, `virtual_address`, `virtual_size`, `raw_data_offset`, `raw_data_size`, `characteristics`), `number_of_imports`, `number_of_imported_functions`, `number_of_exports`. Functions: `is_dll()`, `is_32bit()`, `is_64bit()`, `section_index(name or offset)`, `imports(dll[, function])`, `exports(name)`, `rva_to_offset(rva)`. Constants: `MACHINE_*`, `SUBSYSTEM_*`, `SECTION_*`, `DLL`, `EXECUTABLE_IMAGE` and more. Headers are parsed from the file; imports and exports come from See's loader |
| `elf` | `type`, `machine`, `entry_point` (file offset), `number_of_sections`, `number_of_segments`, `sections[i]` (`name`, `type`, `flags`, `address`, `offset`, `size`), `segments[i]` (`type`, `flags`, `offset`, `virtual_address`, `file_size`, `memory_size`), `sh_offset`, `ph_offset`. Constants: `ET_*`, `EM_*`, `SHT_*`, `SHF_*`, `PT_*`, `PF_*` |
| `math` | `entropy`, `mean`, `deviation`, `serial_correlation`, `mode`, `count`, `percentage` over `(offset, size)` or a string; `in_range`, `min`, `max`, `abs`, `to_number`; `MEAN_BYTES` |

## Bundled rule sets

| Set | Rules |
|---|---|
| `packers` | UPX, ASPack, MPRESS, Themida/WinLicense, VMProtect, PECompact, Petite, NsPack, Enigma, MEW, kkrunchy, Obsidium, FSG (entry stub), high whole-file entropy |
| `compilers` | MSVC Rich header and runtime, GCC, Clang/Apple clang, MinGW, Go, Rust, Swift, Nim, Delphi, .NET, Visual Basic 6, PyInstaller, AutoIt, NSIS, Inno Setup, Electron |
| `crypto` | OpenSSL/LibreSSL/BoringSSL, mbed TLS, libsodium, Windows CryptoAPI/CNG imports, CommonCrypto/CryptoKit, cipher-suite names |

They are identification hints, built from section names, version strings and header traits. They are not malware verdicts. `yara_scan` with `list_bundled: true` lists every rule and its description. For crypto *constants* (S-boxes, IVs, CRC tables) use the `crypto-constants` analyzer or `find_crypto` ([docs/analysis.md](analysis.md#crypto-constants)).

## How it works

1. **Parse.** A hand-written lexer and recursive-descent parser follow YARA's grammar and operator precedence. Hex strings are lexed when `{` follows `$id =`.
2. **Compile.** Every string, and each modifier variant (ascii/wide, 256 XOR keys, base64 shifts), becomes one small backtracking byte program. Hex jumps become a "skip n–m bytes" instruction that tries the shortest length first. Each program records its exact prefix and the set of bytes a match can start with.
3. **Scan.** A 256-entry table keyed by the first byte dispatches each position only to the programs that can start there. The program then verifies the match. Matches are recorded once per offset per string.
4. **Evaluate.** Global rules run first, then the rest in order. Modules are built lazily on first use.

## Limitations

- A regex or hex match is limited to 4,096 bytes, including unbounded jumps (`[-]`, `.*`). YARA has a similar limit.
- Each match attempt has a backtracking budget, so a pathological regex stops matching instead of hanging.
- Patterns are not split into atoms the way libyara's Aho–Corasick scanner does it. A string that can start with any byte (`{ ?? … }`, `/.…/`) is tried at every offset. Many such strings over a large file are slow.
- Modules: `pe` lacks resources, version info, Rich-header decoding, signatures, `imphash`, `exports_index` and regex arguments to `imports`. `elf` lacks symbols and dynamic entries. `hash`, `dotnet`, `macho`, `cuckoo`, `magic` and `time` are not available. External variables (`-d name=value`) are not supported.
- `include` is refused, and so are regexes inside `pe.imports(/…/)`.
- Unused strings are allowed, where YARA would reject the rule.
- Sections mode scans file-backed bytes only, so zero-fill sections and memory-map blocks backed by other files are skipped. A string cannot match across a section boundary.
- `max_matches_per_string` caps recorded matches. `#a` counts only the recorded ones, and a warning says when the cap was reached.
