# Scripting (JavaScriptCore)

> Python 3 scripts are also supported, with the same tool access: see [python.md](python.md).
> Plugins (commands, context-menu actions, analysis passes, panels, hooks and tools written in
> JavaScript or Python) are described in [plugins.md](plugins.md).

See replaces Ghidra's Java/Jython scripting with JavaScript run by the system
JavaScriptCore framework. Scripts drive the same tool layer as agents (`ToolRegistry`): every
MCP tool can be called from a script, and the helpers below are thin wrappers over those tools.

Ways to run a script:

| Where | How |
|---|---|
| CLI | `see script file.js [--binary PATH] [--arch ARCH] [-- args…]` or `see script --eval 'code'` |
| MCP | the `run_script` tool (`code` or `path`, optional `language`, `binary_id`, `args`, `timeout_seconds`, `max_output_bytes`) |
| Swift | `ScriptEngine(workspace:)` or `ScriptEngine(registry:)`, then `await engine.run(code, options:)` |
| GUI | Script Console (⌥⌘J); its language switch also runs Python |

## Execution model

- Each engine has one dedicated thread. Every run gets a fresh `JSContext`, so globals do not
  carry over between runs. The exception is notebook sessions (`ScriptOptions.session`, see
  Notebook below).
- The result of a script is the completion value of its last statement, or the value of a
  top-level `return`. A top-level `await` also works: the script then runs as an async function,
  so use `return` to give a result. If the result is a Promise, it is settled before the run ends.
- There is no event loop. `setTimeout`, timers, `fetch`, `require` and file or network access do
  not exist. Scripts can only reach the binary through tools.
- The result value is converted to JSON. `undefined` and functions become `null`; a BigInt becomes
  a hex string.

### Addresses

Addresses are **hex strings** (`"0x100003f20"`), the same as in the tool layer. JavaScript Numbers
are exact only up to 2^53, so do not do arithmetic on addresses as Numbers. Use BigInt instead:

```js
const next = see.hex(BigInt(f.address) + 0x10n);   // "0x100003f30"
```

Every helper that takes an address also accepts a symbol name (`"main"`), a BigInt, a safe
non-negative Number, or an object with an `.address` field (for example a function record). Any
BigInt inside the arguments of `see.call` is sent as a hex string.

### Limits

- **Timeout:** 30 s by default for `run_script` (1–600), 300 s by default for `see script`
  (`--timeout`). When the time is up, the next call into `see.*` or `console.*` throws a
  `SeeError` with code `timeout`, and a tool call in progress is abandoned. If the script catches
  that error, the run is still reported as a timeout.
- **Cancellation:** `engine.cancel()`, or cancelling the Swift task that awaits `run`, works the
  same way with code `cancelled`.
- **Pure CPU loops:** a loop that never calls into `see`/`console` (for example `for (;;) {}`)
  cannot be interrupted with public JavaScriptCore API. Two seconds after the deadline the run
  returns a timeout anyway, the thread is abandoned (it is parked if it ever calls native code
  again), and the engine starts a new thread. The abandoned thread keeps one CPU core busy until
  the process exits. In long loops, call `see.checkCancelled()` now and then.
- **Output cap:** captured logs plus the JSON result are limited (`max_output_bytes`, default
  40 000 bytes for `run_script`). After the cap, log lines are dropped and the result is
  `truncated: true`. A result value that is too large is replaced by a short placeholder string.

## API reference

### Globals

| Name | Description |
|---|---|
| `see.call(name, args)` | Run any tool synchronously and return its structured result as plain objects. Throws `see.SeeError` on failure. When `see.binary` is set and the tool takes `binary_id`, it is filled in if missing. `run_script` cannot be called. |
| `see.tools.<name>(args)` | A generated wrapper for every registered tool, for example `see.tools.decompile({ address: 'main' })`. |
| `see.open(path, opts)` | Open a binary (the `open_binary` tool) and return a `Binary` handle. `opts`: `arch` (`"arm64e"`, …), `base` (raw binaries), `wait` (seconds to wait for analysis, default 120). Opening the same path again returns the same binary. |
| `see.current()` | The `Binary` handle for `see.binary`. |
| `see.binaryHandle(id)` | A `Binary` handle for any open binary id. |
| `see.binary` | The binary id given to the run (`run_script` `binary_id`, `see script --binary`), or `null`. |
| `see.args` | The run's arguments: the CLI arguments after `--` (strings), or `run_script` `args`. |
| `see.hex(n)` | Format a Number, BigInt or numeric string as `0x…`. |
| `see.addr(a)` | Normalize an address argument (see Addresses) to a string. |
| `see.checkCancelled()` | Throw the timeout/cancel error if the run must stop. |
| `see.toolNames()`, `see.describe(name)` | List tools, or get one tool's description. |
| `see.SeeError` | The class of tool errors. |
| `console.log/info/debug/warn/error(...)` | Captured. Strings print as they are, other values as JSON, errors as `Name: message [code]`. |

### Errors

A tool failure throws `see.SeeError` with these fields:

| Field | Meaning |
|---|---|
| `code` | `invalid_argument`, `not_found`, `analysis_pending`, `timeout`, `capability_unavailable`, `malformed_input`, `unsupported`, `io_error`, `engine_error`, or `cancelled` |
| `message` | What went wrong. For `invalid_argument`, it starts with the field name. |
| `remediation` | What to do about it, or `null` |
| `retryable` | Whether repeating the same call can succeed |
| `tool` | The tool that failed |

An uncaught error ends the run. The result's `error` has `code` (the SeeError code,
`syntax_error`, or `exception` for other JS errors), `message`, `remediation`, `name`, `stack`,
and `line`/`column` in the script.

### `Binary` handle

Properties: `id`, `path`, `arch`. Methods (each one calls the tool in brackets):

| Method | Returns |
|---|---|
| `info()` [`binary_info`], `status()` [`analysis_status`], `waitForAnalysis(sec)` | objects |
| `functions(opts)` [`list_functions`, all pages] | `[{address, name, kind, size, instructions, blocks, no_return}]`. `opts`: `query`, `include_stubs`, `sort` (`address`/`size`/`name`), `max` |
| `function(addr)` [`function_info`] | details, including `callers`/`callees` |
| `resolve(nameOrAddr)` [`resolve`] | `{address, label, function, function_start, section, …}` |
| `decompile(addr, opts)` [`decompile`, all pages] | `{address, name, code, total_lines, warnings, …}` |
| `disassemble(addr, opts)` [`disassemble`] | instruction list (the whole function, or `opts.count` instructions) |
| `rename(addr, name)` [`rename`] | an empty name restores the automatic name |
| `renameVariable(fn, variable, newName)` [`rename_variable`] | |
| `comment(addr, text)` [`set_comment`] | an empty text removes the comment |
| `bookmark(addr, note, tags)` [`bookmark`], `bookmarks(tags)` [`list_bookmarks`] | |
| `undo()` [`undo`], `redo()` [`redo`] | |
| `xrefsTo(addr)` / `xrefsFrom(addr)` [`xrefs_to`/`xrefs_from`, all pages] | `[{from, to, kind, from_function, from_label, to_label}]` |
| `callers(addr)` / `callees(addr)` | `[{address, name}]` |
| `strings(opts)` [`list_strings`] | `opts`: `query`, `regex`, `referenced_only`, `max` |
| `imports()`, `symbols(opts)`, `segments()` | lists |
| `readBytes(addr, length)`, `readString(addr)` | |
| `call(name, args)` | any tool, with this binary's `binary_id` |
| `close()` [`close_binary`] | |

Edits made by a script go through the normal undoable transactions, so they are persisted (when
the workspace persists annotations) and the GUI and `undo` can reverse them.

## Notebook

The Script Console (⌥⌘J) has two modes: **Console**, which runs one script, and **Notebook**.
A notebook is a column of cells. Each cell is JavaScript or Python, and you can run a cell, run
it and the cells below it, or run every cell (**Run All**, ⌘⇧↩). Logs, the result value and any
error show under the cell, with an execution count (`[3]`) as in Jupyter.

- **Persistent state.** Each language has one session per notebook. Variables, functions and
  imports from one cell are visible in later cells: `var b = see.current()` in cell 1, then
  `b.functions().length` in cell 2. **Restart** discards both sessions.
- **JavaScript** cells share one `JSContext`. Top-level `var`, `let`, `const`, functions and
  `globalThis.x` persist. `see.selectedAddress` is updated for each cell.
- **Python** cells run in one long-lived interpreter (a kernel) with one globals dict. See
  Notebook kernels in [python.md](python.md).
- **Run All** stops at the first cell that fails. Stop interrupts the running cell, and the
  sessions survive.
- Cell sources are saved between launches. Outputs are not saved.

### Limitations

- A JavaScript cell that uses top-level `await` or `return` runs inside a function, so its
  `let`/`const`/`var` declarations stay local to that cell. Assign to `globalThis.name` to keep
  a value.
- Declaring the same top-level `let`/`const` twice in one JavaScript session is a SyntaxError,
  as in any script. Use `var`, or restart.
- A JavaScript cell stuck in a pure CPU loop is abandoned after the timeout, as described in
  Limits. Its session is lost, and the next cell starts fresh.
- JavaScript and Python do not share variables. Pass data through the binary (comments, tags) or
  through `see.call` results.
- The notebook is one per app (stored in user defaults), not per project.

Hosts can use sessions directly: `ScriptOptions(session: "key")` makes every run with that key
reuse one context, and `ScriptEngine.resetSession("key")` discards it.

## The `run_script` MCP tool

The tool is **not read-only**: scripts can rename, comment, bookmark, define or undefine
functions, and close binaries. Its output is marked as untrusted target content, because logs
and values can contain strings from the binary. A script error does not make the tool call fail.
The call returns:

```json
{ "ok": false, "logs": [{"level": "log", "message": "…"}], "value": null,
  "error": {"code": "not_found", "message": "…", "remediation": "…", "line": 3, "column": 5, "stack": "…"},
  "duration_ms": 12, "tool_calls": 4, "truncated": false }
```

## CLI

```
see script <file.js> [--binary PATH] [--arch ARCH] [--timeout S] [--analysis-timeout S]
                     [--json] [--ephemeral] [-- args…]
see script --eval '<code>' [same options]
```

`console.log`/`info`/`debug` lines go to stdout and `warn`/`error` lines go to stderr as they
happen. A result that is not `undefined` prints to stdout: a string as plain text, anything else
as pretty JSON. `--json` prints the whole result envelope instead. Exit status: 0 success,
1 script error, 3 timeout, 4 unreadable script file (other open errors use the usual `see` codes).

## Examples

These are also in `Examples/scripts/`.

### 1. Triage (`triage.js`)

```js
// see script Examples/scripts/triage.js --binary /bin/ls -- 10
const b = see.binary ? see.current() : see.open(see.args[0] || '/bin/ls');
const top = Number(see.args[see.binary ? 0 : 1] || 10);
const stubs = new Set(b.functions({ include_stubs: true }).filter(f => f.kind === 'import_stub').map(f => f.address));
const fns = b.functions({ sort: 'size' }).slice(0, top);
for (const f of fns) {
  const imports = b.callees(f.address).filter(c => stubs.has(c.address)).map(c => c.name);
  console.log(`${f.address} ${f.size} ${f.name}` + (imports.length ? ` -> ${imports.slice(0, 5).join(', ')}` : ''));
}
return { functions: fns.map(f => f.name), strings: b.strings({ regex: '(?i)(error|usage)', max: 20 }).map(s => s.value) };
```

### 2. Rename functions after the strings they use (`rename_by_string.js`)

```js
// see script Examples/scripts/rename_by_string.js --binary /bin/ls -- apply
const b = see.current();
const apply = see.args.includes('apply');
const renamed = [];
for (const s of b.strings({ referenced_only: true, max: 400 })) {
  const word = s.value.toLowerCase().match(/^[a-z][a-z0-9_]{3,24}/);
  if (!word) continue;
  for (const x of b.xrefsTo(s.address)) {
    if (!x.from_function || !/^(sub_|fn_|FUN_)/.test(x.from_function)) continue;
    const fn = b.function(x.from), name = 'fn_' + word[0];
    if (renamed.some(r => r.address === fn.address || r.name === name)) continue;
    if (apply) { try { b.rename(fn.address, name); } catch (e) { console.warn(e.message); continue; } }
    renamed.push({ address: fn.address, from: fn.name, name });
  }
}
return renamed;   // undo any of them with b.undo()
```

### 3. Call tree with error handling (`call_tree.js`)

```js
// see script Examples/scripts/call_tree.js --binary /bin/ls -- main 2
const root = see.args[0] || 'main', depth = Number(see.args[1] || 2);
const b = see.current();
try {
  console.log(b.decompile(root).code.split('\n').slice(0, 12).join('\n'));
} catch (e) {
  if (!(e instanceof see.SeeError)) throw e;
  console.warn(`decompile failed: ${e.code}: ${e.message} (${e.remediation})`);
}
const seen = new Set();
function walk(addr, name, level) {
  console.log('  '.repeat(level) + name + ' ' + addr);
  if (level >= depth || seen.has(addr)) return;
  seen.add(addr);
  for (const c of see.tools.callees({ address: addr }).callees) walk(c.address, c.name, level + 1);
}
const start = see.tools.resolve({ query: root });
walk(start.function_start || start.address, start.function || root, 0);
```

From MCP, the same kind of script batches many calls into one round trip:

```json
{ "name": "run_script", "arguments": { "binary_id": "b1", "code":
  "return see.current().functions({ sort: 'size', max: 20 }).map(f => [f.address, f.name, see.current().callers(f.address).length])" } }
```
