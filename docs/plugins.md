# Plugins

A plugin is a folder with a `plugin.json` manifest and one entry script, in JavaScript or Python.
See loads plugins from `~/Library/Application Support/See/Plugins` (or `$SEE_PLUGINS_DIR`). The
manifest declares what the plugin contributes, so menus and tools exist before any plugin code
runs. The entry script registers a handler for each contribution.

Two complete examples are in [Examples/plugins](../Examples/plugins):
`function-stats` (JavaScript) and `string-xrefs` (Python). To try them, copy or symlink a folder
into the Plugins folder and allow it when See asks:

```bash
ln -s "$PWD/Examples/plugins/string-xrefs" ~/Library/Application\ Support/See/Plugins/
```

## Manifest

```json
{
  "id": "com.example.hello",
  "name": "Hello",
  "version": "1.0.0",
  "description": "Optional one-line description.",
  "author": "Optional",
  "entry": "main.py",
  "contributes": {
    "commands":        [{ "id": "count", "title": "Count Functions" }],
    "address_actions": [{ "id": "explain", "title": "Explain This Address" }],
    "analysis_passes": [{ "id": "tag", "title": "Tag crypto constants", "description": "…" }],
    "panels":          [{ "id": "stats", "title": "Stats", "icon": "chart.bar", "follows_cursor": false }],
    "hooks":           ["open", "rename", "cursor", "analysis"],
    "tools":           [{ "name": "count_functions", "description": "…", "read_only": true,
                          "input_schema": { "type": "object", "properties": { "binary_id": { "type": "string" } } } }]
  }
}
```

| Field | Rules |
|---|---|
| `id` | Letters, digits, `.`, `_`, `-`; unique among installed plugins (reverse-DNS is conventional). |
| `version` | Any non-empty string. |
| `entry` | A `.js` or `.py` file inside the plugin folder. The extension picks the language. |
| contribution `id`s | Unique within their kind. |
| tool `name` | `snake_case`, and not the name of a built-in tool. `input_schema` must be an object schema; without one the tool takes any arguments. `read_only` (default false) sets the MCP annotations. |

Errors (bad JSON, a missing entry, duplicate ids) are shown in **Settings → Plugins** and by
`see plugins list`; the other plugins still load.

## Contribution points

| Contribution | Where it appears | Handler gets | Default time limit |
|---|---|---|---|
| `commands` | **Plugins** menu, command palette (⌘K), the Plugins panel's **Run** menu | `ctx` | 300 s |
| `address_actions` | Right-click in disassembly or pseudocode → **Plugins**; the palette (for the cursor) | `ctx` with `ctx.address` | 300 s |
| `analysis_passes` | Run automatically once auto-analysis of a document finishes, in plugin order; progress and **Cancel** in the Plugins panel (⌥⌘K); **Plugins → Run Analysis Passes** runs them again | `ctx`; report with `ctx.progress(fraction, message)` | 1800 s |
| `panels` | The Plugins tool panel (⌥⌘K): a picker of every plugin panel | `ctx` (with `ctx.address` = cursor); return content (below) | 60 s |
| `hooks` | `open` (document opened), `rename` (a user name changed: `address`, `name`, `old_name`, `label`), `cursor` (cursor settled for 300 ms: `address`, `label`), `analysis` (auto-analysis finished: `functions`) | the event object | 60 s |
| `tools` | The shared tool registry: the CLI (`see call`, `see tools`), `see mcp`, `see mcp --attach`, and `see.tools.*` in scripts | `(args, ctx)`; return a JSON value (a non-object is wrapped as `{"value": …}`) | 300 s |

Hooks fire in every enabled plugin that declares them. One invocation per plugin, event and
document runs at a time; events that arrive while one is running are dropped. Command, action and
pass results are written to the Plugins panel's output and the document's activity log; their
logs go to the Plugins panel output.

### Panel content

Panels return declarative content; the app renders it:

```json
{ "type": "table", "title": "…", "columns": ["Address", "Name"], "rows": [["0x100003f20", "main"]] }
{ "type": "tree",  "title": "…", "nodes": [{ "label": "main", "address": "0x100003f20", "children": [] }] }
{ "type": "text",  "title": "…", "text": "…", "monospaced": true }
```

A table cell or tree node holding a hex address is a link that moves the cursor, so a panel works
as a custom navigator list. A panel with `"follows_cursor": true` refreshes when the cursor moves.
Anything else is shown as JSON.

## Writing the entry script

Every invocation runs the entry script fresh (a new JavaScript context, or a new Python process),
then calls the one handler that was asked for. Keep top-level code cheap, and keep state in the
program (names, comments, bookmarks with tags) or in files, not in globals.

### JavaScript

The script has the whole [scripting API](scripting.md) (`see.*`, `console.*`) plus `plugin`:

```js
plugin.command('count', ctx => `${ctx.binary.functions().length} functions`);
plugin.addressAction('explain', ctx => console.log(ctx.address, ctx.binary.resolve(ctx.address).label));
plugin.analysisPass('tag', ctx => {
  const fns = ctx.binary.functions();
  fns.forEach((f, i) => { if (i % 50 === 0) { ctx.progress(i / fns.length, f.name); ctx.checkCancelled(); } });
});
plugin.panel('stats', ctx => plugin.table(['Name', 'Size'], ctx.binary.functions({ max: 50 }).map(f => [f.name, f.size])));
plugin.on('rename', event => console.log(event.old_name, '->', event.name));
plugin.tool('count_functions', (args, ctx) => ({ count: see.binaryHandle(args.binary_id).functions().length }));
```

`ctx` has `binary` (a `Binary` handle), `binaryId`, `address`, `event`, `args`, `pluginId`,
`progress(fraction, message)` and `checkCancelled()`. Helpers: `plugin.table(columns, rows, title)`
(rows may be arrays or objects keyed by column), `plugin.tree(nodes, title)`,
`plugin.node(label, address, children)`, `plugin.text(text, title)`. Do not declare your own
top-level `plugin`; the API is installed on the entry's first line, so line numbers in errors match
the file.

### Python

```python
import see
from see import plugin

@plugin.command("count")
def count(ctx):
    return f"{len(ctx.binary.functions())} functions"

@plugin.address_action("explain")
def explain(ctx):
    print(ctx.address, see.get_name(ctx.address))

@plugin.analysis_pass("tag")
def tag(ctx):
    fns = ctx.binary.functions()
    for i, f in enumerate(fns):
        if i % 50 == 0:
            ctx.progress(i / len(fns), f["name"])

@plugin.panel("stats")
def stats(ctx):
    return plugin.table(["Name", "Size"], [[f["name"], f["size"]] for f in ctx.binary.functions(max=50)])

@plugin.on("rename")
def renamed(event):
    print(event["old_name"], "->", event["name"])

@plugin.tool("count_functions")
def count_tool(args, ctx):
    return {"count": len(see.binary_handle(args["binary_id"]).functions())}
```

`ctx` has `binary`, `binary_id`, `address`, `event`, `args`, `plugin_id`, `progress()` and
`check_cancelled()`. The plugin folder is on `sys.path`, so a plugin can import its own modules,
and any package installed for the interpreter (see [python.md](python.md)) imports as usual.
Helpers: `plugin.table`, `plugin.tree`, `plugin.node`, `plugin.text`.

## Trust and permissions

Plugins run with the same permissions as scripts: through tools they can read and edit every
open binary (edits are undoable), and Python plugins are ordinary processes with your file and
network access. So a plugin runs only after you allow it:

- At launch, See asks once for each enabled plugin it has not seen, and again when a plugin's
  `plugin.json` or entry script changed since you allowed it (trust is tied to a SHA-256 of both).
  **Don’t Allow** disables the plugin.
- **Settings → Plugins** lists every plugin with its contributions, an enable switch, **Allow…** /
  **Revoke Trust**, and its load and runtime errors. It also sets the Python interpreter.
- The state is in `~/Library/Application Support/See/plugin-state.json`, shared with the CLI.

Plugin tools are marked as returning untrusted content, like `run_script`.

## CLI

```
see plugins list [--json]              installed plugins, state, contributions and errors
see plugins trust <id>                 allow a plugin at its current content (also enables it)
see plugins untrust|enable|disable <id>
see plugins invoke <id> <contribution> [--binary PATH] [--address A] [--allow-untrusted]
                                       run a command, address action, analysis pass or panel headless
```

`see mcp`, `see tools`, `see call` and `see run` register the tools of enabled, trusted plugins,
so agents and scripts can call them (`see run --no-plugins` skips them). All commands take
`--dir` / `$SEE_PLUGINS_DIR` to use another folder. Hooks and automatic analysis passes are
app-only.

## Implementation

`Sources/SeeTools/Plugins/` (manifest, loader, trust store, `PluginHost` which dispatches handlers
and registers tools), `Sources/SeeUI/Plugins/` (menus, panels, hooks, settings) and
`Sources/see/Command+Plugins.swift`. Tests: `Tests/SeeTests/PluginTests.swift`.
