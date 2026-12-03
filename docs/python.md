# Python scripting

See runs Python 3 scripts against the same tool layer as JavaScript scripts, MCP agents and the
CLI. Every tool is callable, and the bundled `see` package adds a `Binary` handle and IDA-style
helpers. For the JavaScript API, limits and the tool catalogue, see [scripting.md](scripting.md).

Ways to run a Python script:

| Where | How |
|---|---|
| CLI | `see run file.py [--binary PATH] [--arch ARCH] [--python PATH] [-- args…]` (`see script` is the same command) or `see run --language python --eval 'code'` |
| MCP | `run_script` with `language: "python"` and `code`, or `path` to a `.py` file |
| GUI | Script Console (⌥⌘J), **Python** in the language switch |
| Swift | `PythonEngine(registry:)`, then `await engine.run(code, options:)` |

## How it works

See does not embed Python. Each run starts your own `python3` with the bundled runner
(`See_SeeTools.bundle/…/Python/see_runner.py`), and the two talk line-delimited JSON over the
child's stdin and stdout. Reasons for this design:

- Your interpreter and packages work unchanged (a venv, Homebrew, numpy, capstone, …).
- No Python runtime ships inside the signed, hardened app, and none has to match the user's version.
- A crashing extension module or a runaway script cannot take the app down; See can always kill it.

The cost is the interpreter's start-up time, roughly 30–60 ms per run.

**Interpreter.** In order: `--python` / the Settings → Plugins field, `$SEE_PYTHON`, `python3` on
`$PATH`, `/opt/homebrew/bin`, `/usr/local/bin`, `~/.pyenv/shims`, the python.org framework, and
last `/usr/bin/python3` (only when the Command Line Tools or Xcode provide it, so the system stub
never opens its install dialog). Python 3.9 or later. The app's `$PATH` is short, so set the path
in Settings when you use a venv.

`$PYTHONPATH` gets the bundled package prepended. Bytecode caches go to
`~/Library/Caches/See/pycache` (`$PYTHONPYCACHEPREFIX`), never into the app bundle.

## Execution model

- Every run is a fresh process; nothing carries over between runs.
- The script runs as `__main__`. `sys.argv` is the script name plus `see.args` (as strings). The
  script's own directory is on `sys.path` (file runs).
- **Result:** the value of `see.set_result(v)` if called, otherwise the value of a final
  expression statement (like a REPL), otherwise `None`. It is converted to JSON: tuples and sets
  become lists, bytes become hex, unknown objects their `repr`.
- **Output:** `print()` and `sys.stdout` are `log` lines, `sys.stderr` is `warn`, and
  `see.log/info/warn/error/debug` pick the level. Writes to file descriptors 1 and 2 from C code or
  child processes are captured as `warn` lines. Standard input is `/dev/null`.
- **Errors:** an uncaught exception ends the run with `code` = the `SeeError` code,
  `syntax_error`, or `exception`, plus `name` (the exception class), `line`, and a `stack` without
  the runner's frames. `sys.exit(0)` is success; another exit status is an error.
- **Limits:** the same timeouts and output cap as JavaScript. On timeout or cancel the process
  gets SIGINT (a `KeyboardInterrupt` you can see in `finally` blocks), and SIGKILL 2 s later.
  Tool calls made after the stop fail with `timeout`/`cancelled`.
- Python has the user's file and network access; that is not sandboxed. Only the binary is
  reached through tools.

### Notebook kernels

Notebook cells (Script Console → Notebook) use `PythonKernel`. It starts the same runner once in
kernel mode and keeps it running. Each cell executes in one shared globals dict, so variables,
imports and functions persist from cell to cell. Each cell gets its own result, logs and error,
and `see.selected_address` is updated for each cell.

- An interrupted cell (Stop or timeout) gets a `KeyboardInterrupt`. The kernel survives, and
  globals that were already set are kept.
- A cell that ignores the interrupt (stuck in C code) is killed after the 2 s grace period. The
  kernel is lost, and the next cell starts a new one with empty globals.
- **Restart** in the notebook ends the kernel. The kernel is also stopped when the console
  closes.
- Protocol: after `init` (which carries `"kernel": true`), the runner sends `{"m": "cell"}` and
  gets back `{source, source_name, selected_address, args}` or `{"exit": true}`. It answers each
  cell with a `done` message, as for a normal run.

## API reference

```python
import see
```

### Module

| Name | Description |
|---|---|
| `see.call(name, args=None, **kw)` | Run any tool and return its structured result (dicts and lists). Raises `see.SeeError`. `binary_id` is filled in from `see.binary` when the tool takes one. |
| `see.tools.<name>(**kw)` | A wrapper for every tool: `see.tools.decompile(address="main")`. `dir(see.tools)` lists them. |
| `see.open(path, arch=None, base=None, wait=120)` | Open a binary and return a `Binary`. |
| `see.current()` | The `Binary` for `see.binary`. |
| `see.binary_handle(id)` | A `Binary` for any open binary id. |
| `see.binary`, `see.selected_address`, `see.args` | The run's binary id, the GUI cursor when it started (hex string or `None`), the arguments. |
| `see.hex(n)`, `see.addr(a)`, `see.ea(a)` | Format an int; normalise an address argument to a string; any address (or symbol name) to an int. |
| `see.check_cancelled()` | Raise the timeout/cancel error if the run must stop. |
| `see.set_result(v)`, `see.progress(fraction, message)` | Set the result; report progress (shown for plugin analysis passes). |
| `see.tool_names()`, `see.describe(name)` | The tool catalogue. |
| `see.SeeError` | Tool errors: `code`, `message`, `remediation`, `retryable`, `tool`. |

**Addresses.** Results use hex strings (`"0x100003f20"`). Every helper accepts a hex string, a
symbol name, a Python `int` (Python ints are exact at any size), or a dict with an `"address"` key
(a function record, say).

### IDA-style helpers (on the current binary)

| Helper | Equivalent |
|---|---|
| `here()` | The cursor as an int: `see.selected_address`, else the live GUI cursor (`current_location`). |
| `jumpto(a)` | Move the app's cursor (`goto`). Returns `False` headless. |
| `get_name(a)` / `set_name(a, name)` | Label at an address / rename (`None` or `""` restores the automatic name). Undoable. |
| `get_func(a)`, `get_func_name(a)` | Function containing `a` (`function_info`), or `None`. |
| `functions(**opts)` | All functions (`list_functions`, every page). |
| `decompile(a)` | Pseudocode (`decompile`, every page joined in `["code"]`). |
| `disasm(a, count=None)` | Instructions of the function, or `count` instructions from `a`. |
| `xrefs_to(a)`, `xrefs_from(a)`, `code_refs_to(a)` | References (the last as a list of int source addresses). |
| `callers(a)`, `callees(a)` | Call graph neighbours. |
| `set_comment(a, text, kind="regular")` | Set or (with `None`) remove a comment. `kind`: regular, inline, repeatable, pre, post or plate. |
| `set_equate(a, name, value=None, operand=None, all_in_function=False)` | Name a constant operand; `None` removes it ([annotations](annotations.md)). |
| `strings(**opts)` | Strings (`list_strings`). |
| `get_bytes(a, n)`, `get_string(a)` | Raw bytes as `bytes`; the string at an address. |

### `Binary`

`id`, `path`, `arch`, and the same methods as the JavaScript handle in snake case: `info()`,
`status()`, `wait_for_analysis(s)`, `functions(max=None, **opts)`, `function(a)`, `resolve(q)`,
`decompile(a)`, `disassemble(a, count=None)`, `rename(a, name)`, `rename_variable(fn, var, new)`,
`comment(a, text)`, `bookmark(a, note, tags)`, `bookmarks(tags)`, `undo()`, `redo()`,
`xrefs_to(a)`, `xrefs_from(a)`, `callers(a)`, `callees(a)`, `strings(max=None, **opts)`,
`imports()`, `symbols()`, `segments()`, `read_bytes(a, n)`, `read_string(a)`,
`call(name, **args)`, `close()`.

## Examples

```python
# see run Examples/scripts/triage.py --binary /bin/ls -- 10
import see
b = see.current()
for f in b.functions(sort="size")[:10]:
    print(f["address"], f["size"], f["name"])
```

```python
# Rename every caller of an import after the import (undo with see.current().undo()).
import see
for x in see.xrefs_to("_getenv"):
    fn = see.get_func(x["from"])
    if fn and fn["name"].startswith("sub_"):
        see.set_name(fn["address"], "uses_getenv_" + fn["address"][2:])
```

From MCP:

```json
{ "name": "run_script", "arguments": { "binary_id": "b1", "language": "python",
  "code": "import see\n[(f['name'], len(see.callers(f))) for f in see.functions(sort='size')[:20]]" } }
```

## Protocol (for tools that want to speak it)

One JSON object per line. Script to See: `{"id":n,"m":"init"}` (reply: binary, args, tools,
source or plugin dispatch), `{"id":n,"m":"call","name":…,"args":{…}}`, `{"id":n,"m":"check"}`,
and the notifications `{"m":"log","level":…,"message":…}`, `{"m":"progress","fraction":…,"message":…}`
and the final `{"m":"done","ok":true,"value":…}` or `{"m":"done","ok":false,"error":{…}}`.
See to script: `{"id":n,"ok":true,"result":…}` or `{"id":n,"ok":false,"error":{code,message,remediation,retryable,tool}}`.
The implementation is `Sources/SeeTools/Script/PythonEngine.swift` and `Sources/SeeTools/Python/`.
