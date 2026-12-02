"""Plugin handlers (docs/plugins.md).

A plugin's entry script registers a handler for each contribution its plugin.json declares.
See runs the entry script in a fresh process for every invocation, then calls the matching
handler with a context object, so keep module-level code cheap and keep state in the program
(names, comments, bookmarks) rather than in globals.

    from see import plugin

    @plugin.command("count-functions")
    def count(ctx):
        return f"{len(ctx.binary.functions())} functions"

    @plugin.address_action("explain")
    def explain(ctx):
        print(ctx.address, see.get_name(ctx.address))

    @plugin.analysis_pass("tag-crypto")
    def tag(ctx):
        for i, f in enumerate(fns):
            ctx.progress(i / len(fns), f["name"])

    @plugin.panel("stats")
    def stats(ctx):
        return plugin.table(["Name", "Size"], [[f["name"], f["size"]] for f in ...])

    @plugin.on("rename")
    def renamed(event): ...

    @plugin.tool("count_functions")
    def tool(args, ctx): return {"count": ...}
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

_handlers: Dict[str, Callable[..., Any]] = {}

HOOKS = ("open", "rename", "cursor", "analysis")


def _register(kind: str, ident: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    if not isinstance(ident, str) or not ident:
        raise ValueError(f"plugin.{kind}: id must be a non-empty string")

    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        _handlers[f"{kind}:{ident}"] = fn
        return fn

    return deco


def command(ident: str):
    """Handler for a `commands` contribution (menu + command palette)."""
    return _register("command", ident)


def address_action(ident: str):
    """Handler for an `address_actions` contribution (context menus). ctx.address is set."""
    return _register("action", ident)


def analysis_pass(ident: str):
    """Handler for an `analysis_passes` contribution, run after auto-analysis."""
    return _register("pass", ident)


def panel(ident: str):
    """Handler for a `panels` contribution. Return table(), tree() or text() content."""
    return _register("panel", ident)


def on(event: str):
    """Handler for a hook: "open", "rename", "cursor" or "analysis" (analysis complete)."""
    if event not in HOOKS:
        raise ValueError(f"plugin.on: unknown event {event!r}; expected one of {', '.join(HOOKS)}")
    return _register("hook", event)


def tool(name: str):
    """Handler for a `tools` contribution: fn(args, ctx) -> JSON-serialisable result."""
    return _register("tool", name)


def handler(kind: str, ident: str) -> Optional[Callable[..., Any]]:
    return _handlers.get(f"{kind}:{ident}")


# MARK: - Panel content (declarative; rendered by the app)

def table(columns: List[str], rows: List[List[Any]], title: Optional[str] = None) -> Dict[str, Any]:
    """A table. A cell that is a hex address string ("0x…") is clickable in the app.
    Rows may also be dicts keyed by column name."""
    out_rows = [[r.get(c) for c in columns] if isinstance(r, dict) else list(r) for r in rows]
    return {"type": "table", "title": title, "columns": list(columns), "rows": out_rows}


def tree(nodes: List[Dict[str, Any]], title: Optional[str] = None) -> Dict[str, Any]:
    """A tree: nodes are {"label": str, "address": optional hex, "children": [nodes]}."""
    return {"type": "tree", "title": title, "nodes": nodes}


def text(body: str, title: Optional[str] = None, monospaced: bool = True) -> Dict[str, Any]:
    return {"type": "text", "title": title, "text": body, "monospaced": monospaced}


def node(label: str, address: Any = None, children: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    from . import addr
    return {"label": label, "address": None if address is None else addr(address), "children": children or []}


class Context:
    """What a handler gets: the binary, the address (actions, cursor), the event, tool args."""

    def __init__(self, data: Dict[str, Any]):
        from . import binary_handle
        self.data = data
        self.binary_id: Optional[str] = data.get("binary")
        self.address: Optional[str] = data.get("address")
        self.event: Dict[str, Any] = data.get("event") or {}
        self.args: Any = data.get("args")
        self.plugin_id: Optional[str] = data.get("plugin")
        self._binary_handle = binary_handle
        self._binary = None

    @property
    def binary(self):
        if self._binary is None:
            self._binary = self._binary_handle(self.binary_id)
        return self._binary

    def progress(self, fraction: Optional[float] = None, message: Optional[str] = None) -> None:
        from . import progress
        progress(fraction, message)

    def check_cancelled(self) -> None:
        from . import check_cancelled
        check_cancelled()

    def __repr__(self) -> str:
        return f"<see.plugin.Context binary={self.binary_id} address={self.address} event={self.event}>"
