"""Python API for See (docs/python.md).

Scripts run in a normal `python3` process that talks to See's tool layer over a pipe, so every
MCP tool is callable and your own packages (numpy, capstone, ...) import as usual.

    import see
    b = see.current()                      # the binary the script was started with
    for f in b.functions(sort="size")[:10]:
        print(f["address"], f["name"])
    see.set_name(see.here(), "interesting")
    print(see.decompile("main")["code"])

Addresses: tool results use hex strings ("0x100003f20"). Every helper accepts a hex string, a
symbol name, a Python int, or a dict with an "address" key. `see.ea(x)` turns any of those that
is numeric into an int; `see.hex(n)` formats an int.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Union

from . import _rpc
from ._rpc import SeeError

__all__ = [
    "SeeError", "Binary", "call", "tools", "open", "current", "binary_handle", "hex", "addr", "ea",
    "binary", "selected_address", "args", "log", "info", "warn", "error", "debug", "set_result",
    "check_cancelled", "tool_names", "describe", "progress",
    # IDA-style conveniences
    "here", "jumpto", "get_name", "set_name", "get_func", "get_func_name", "functions", "decompile",
    "disasm", "xrefs_to", "xrefs_from", "code_refs_to", "set_comment", "set_equate", "strings",
    "get_bytes", "get_string", "callers", "callees",
    "plugin",
]

Address = Union[str, int, Dict[str, Any]]

# Filled in by the runner from the host's init reply.
binary: Optional[str] = None
"""The binary id the run was started with ("b1"), or None."""
selected_address: Optional[str] = None
"""The GUI cursor when the run started (hex string), or None (headless)."""
args: Any = []
"""The run's arguments: CLI arguments after `--`, or run_script `args`."""

_specs: List[Dict[str, Any]] = []
_takes_binary: set = set()
_result: List[Any] = []


def _configure(init: Dict[str, Any]) -> None:
    global binary, selected_address, args, _specs, _takes_binary
    binary = init.get("binary")
    selected_address = init.get("selected_address")
    args = init.get("args", [])
    _specs = init.get("tools") or []
    _takes_binary = {s["name"] for s in _specs if s.get("binary")}
    tools._names = [s["name"] for s in _specs]


# MARK: - Formatting

def hex(n: Union[int, str]) -> str:  # noqa: A001 - mirrors see.hex in JavaScript
    """Format an int (or numeric string) as 0x…"""
    if isinstance(n, str):
        t = n.strip()
        n = int(t, 16) if t.lower().startswith(("0x", "-0x")) else int(t)
    if not isinstance(n, int):
        raise TypeError("see.hex: expected an int or numeric string")
    return ("-0x%x" % -n) if n < 0 else ("0x%x" % n)


def addr(a: Address) -> str:
    """Normalise an address argument to the string form tools accept."""
    if isinstance(a, bool):
        raise TypeError("expected an address, got a bool")
    if isinstance(a, int):
        if a < 0:
            raise ValueError("address must be non-negative")
        return hex(a)
    if isinstance(a, str) and a:
        return a
    if isinstance(a, dict) and isinstance(a.get("address"), str):
        return a["address"]
    address = getattr(a, "address", None)
    if isinstance(address, str):
        return address
    raise TypeError("expected an address (int, hex string, symbol name or a dict with 'address')")


def ea(a: Address) -> int:
    """An address as an int. Symbol names are resolved through the current binary."""
    s = addr(a)
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return int(current().resolve(s)["address"], 16)


# MARK: - Calling tools

def call(name: str, arguments: Optional[Dict[str, Any]] = None, /, **kwargs: Any) -> Any:
    """Run any tool and return its structured result. Raises SeeError on failure.

    Arguments go in a dict, as keywords, or both: `see.call("decompile", address="main")`.
    When the run has a binary and the tool takes `binary_id`, it is filled in if missing.
    """
    if not isinstance(name, str):
        raise TypeError("see.call(name, args): name must be a string")
    a: Dict[str, Any] = dict(arguments or {})
    a.update(kwargs)
    if binary and name in _takes_binary and "binary_id" not in a:
        a["binary_id"] = binary
    return _rpc.request("call", name=name, args=a)


def _all(name: str, a: Dict[str, Any], key: str, max: Optional[int] = None) -> List[Any]:  # noqa: A002
    out: List[Any] = []
    cursor = None
    while True:
        page = dict(a)
        if cursor:
            page["cursor"] = cursor
        r = call(name, page)
        out.extend(r.get(key) or [])
        cursor = r.get("next_cursor")
        if not cursor or (max is not None and len(out) >= max):
            break
    return out if max is None else out[:max]


class _Tools:
    """`see.tools.<name>(**args)`: a wrapper for every registered tool."""

    _names: List[str] = []

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        if self._names and name not in self._names:
            raise AttributeError(f"no tool named {name!r}; see.tool_names() lists them")

        def invoke(arguments: Optional[Dict[str, Any]] = None, /, **kwargs: Any) -> Any:
            return call(name, arguments, **kwargs)

        invoke.__name__ = name
        return invoke

    def __dir__(self) -> Iterable[str]:
        return list(self._names)


tools = _Tools()


def tool_names() -> List[str]:
    return [s["name"] for s in _specs]


def describe(name: str) -> Optional[Dict[str, Any]]:
    for s in _specs:
        if s["name"] == name:
            return {"name": s["name"], "description": s.get("description"), "read_only": s.get("readOnly")}
    return None


def check_cancelled() -> None:
    """Raise the timeout/cancel SeeError if the run must stop."""
    _rpc.request("check")


def set_result(value: Any) -> None:
    """Set the run's result value (otherwise the value of a final expression statement)."""
    _result[:] = [value]


def progress(fraction: Optional[float] = None, message: Optional[str] = None) -> None:
    """Report progress (analysis passes show it in the app; elsewhere it is ignored)."""
    _rpc.notify("progress", fraction=fraction, message=message)


# MARK: - Logging (print() also goes to the log)

def _log(level: str, *parts: Any) -> None:
    _rpc.notify("log", level=level, message=" ".join(p if isinstance(p, str) else _rpc._encode(p) for p in parts))


def log(*parts: Any) -> None:
    _log("log", *parts)


def info(*parts: Any) -> None:
    _log("info", *parts)


def warn(*parts: Any) -> None:
    _log("warn", *parts)


def error(*parts: Any) -> None:
    _log("error", *parts)


def debug(*parts: Any) -> None:
    _log("debug", *parts)


# MARK: - Binary handle

class Binary:
    """One open binary. Methods mirror the JavaScript Binary handle (docs/scripting.md)."""

    def __init__(self, info: Dict[str, Any]):
        self.id: str = info["binary_id"]
        self.path: Optional[str] = info.get("path")
        self.arch: Optional[str] = info.get("architecture")

    def __repr__(self) -> str:
        return f"<see.Binary {self.id} {self.path} {self.arch}>"

    def __see_json__(self) -> Dict[str, Any]:
        return {"binary_id": self.id, "path": self.path, "arch": self.arch}

    def call(self, name: str, arguments: Optional[Dict[str, Any]] = None, /, **kwargs: Any) -> Any:
        a = {"binary_id": self.id}
        a.update(arguments or {})
        a.update(kwargs)
        return call(name, a)

    def info(self) -> Dict[str, Any]:
        return self.call("binary_info")

    def status(self) -> Dict[str, Any]:
        return self.call("analysis_status")

    def wait_for_analysis(self, seconds: int = 120) -> Dict[str, Any]:
        return self.call("wait_for_analysis", timeout_seconds=seconds)

    def functions(self, max: Optional[int] = None, **opts: Any) -> List[Dict[str, Any]]:  # noqa: A002
        a = {"binary_id": self.id, "limit": 1000}
        a.update(opts)
        return _all("list_functions", a, "functions", max)

    def function(self, a: Address) -> Dict[str, Any]:
        return self.call("function_info", address=addr(a))

    def resolve(self, q: Address) -> Dict[str, Any]:
        return self.call("resolve", query=addr(q))

    def decompile(self, a: Address, **opts: Any) -> Dict[str, Any]:
        first = r = self.call("decompile", dict(opts, address=addr(a)))
        parts = [r.get("code", "")]
        while r.get("next_cursor"):
            r = self.call("decompile", dict(opts, address=addr(a), cursor=r["next_cursor"]))
            parts.append(r.get("code", ""))
        first["code"] = "\n".join(parts)
        first["next_cursor"] = None
        return first

    def disassemble(self, a: Address, count: Optional[int] = None, **opts: Any) -> List[Dict[str, Any]]:
        o = dict(opts, address=addr(a))
        if count is not None:
            o.setdefault("whole_function", False)
            o["count"] = count
        if o.get("whole_function") is False:
            return self.call("disassemble", o)["instructions"]
        return _all("disassemble", dict(o, binary_id=self.id), "instructions")

    def rename(self, a: Address, name: Optional[str]) -> Any:
        return self.call("rename", address=addr(a), name="" if name is None else str(name))

    def rename_variable(self, fn: Address, variable: str, new_name: Optional[str] = None) -> Any:
        o = {"address": addr(fn), "variable": str(variable)}
        if new_name is not None:
            o["new_name"] = str(new_name)
        return self.call("rename_variable", o)

    def comment(self, a: Address, text: Optional[str], kind: str = "regular") -> Any:
        return self.call("set_comment", address=addr(a), text="" if text is None else str(text), kind=kind)

    def equate(self, a: Address, name: Optional[str], value: Optional[int] = None, operand: Optional[int] = None,
               all_in_function: bool = False) -> Any:
        o: Dict[str, Any] = {"address": addr(a), "all_in_function": all_in_function}
        if name is not None:
            o["name"] = name
        if value is not None:
            o["value"] = value
        if operand is not None:
            o["operand"] = operand
        return self.call("set_equate", o)

    def bookmark(self, a: Address, note: Optional[str] = None, tags: Optional[List[str]] = None) -> Any:
        o: Dict[str, Any] = {"address": addr(a)}
        if note is not None:
            o["note"] = note
        if tags is not None:
            o["tags"] = tags
        return self.call("bookmark", o)

    def bookmarks(self, tags: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        return self.call("list_bookmarks", {"tags": tags} if tags else {})["bookmarks"]

    def undo(self) -> Any:
        return self.call("undo")

    def redo(self) -> Any:
        return self.call("redo")

    def xrefs_to(self, a: Address, **opts: Any) -> List[Dict[str, Any]]:
        return _all("xrefs_to", dict(opts, binary_id=self.id, address=addr(a), limit=1000), "xrefs")

    def xrefs_from(self, a: Address, **opts: Any) -> List[Dict[str, Any]]:
        return _all("xrefs_from", dict(opts, binary_id=self.id, address=addr(a), limit=1000), "xrefs")

    def callers(self, a: Address) -> List[Dict[str, Any]]:
        return self.call("callers", address=addr(a))["callers"]

    def callees(self, a: Address) -> List[Dict[str, Any]]:
        return self.call("callees", address=addr(a))["callees"]

    def strings(self, max: Optional[int] = None, **opts: Any) -> List[Dict[str, Any]]:  # noqa: A002
        return _all("list_strings", dict(opts, binary_id=self.id, limit=1000), "strings", max)

    def imports(self, **opts: Any) -> List[Dict[str, Any]]:
        return _all("list_imports", dict(opts, binary_id=self.id, limit=1000), "imports")

    def symbols(self, **opts: Any) -> List[Dict[str, Any]]:
        return _all("list_symbols", dict(opts, binary_id=self.id, limit=1000), "symbols")

    def segments(self) -> List[Dict[str, Any]]:
        return self.call("list_segments")["segments"]

    def read_bytes(self, a: Address, length: int) -> Any:
        return self.call("read_bytes", address=addr(a), length=length)

    def read_string(self, a: Address) -> Optional[str]:
        return self.call("read_string", address=addr(a)).get("value")

    def close(self) -> Any:
        return call("close_binary", binary_id=self.id)


def open(path: str, arch: Optional[str] = None, base: Optional[Address] = None, wait: int = 120) -> Binary:  # noqa: A001
    """Open a binary (open_binary) and return its handle. Opening the same path again reuses it."""
    a: Dict[str, Any] = {"path": str(path), "wait_seconds": wait}
    if arch:
        a["arch"] = arch
    if base is not None:
        a["base"] = addr(base)
    return Binary(call("open_binary", a))


def binary_handle(binary_id: Optional[str] = None) -> Binary:
    bid = binary_id or binary
    if not bid:
        raise SeeError({"code": "invalid_argument", "message": "binary_id: no binary given; pass an id or run the script with a binary",
                        "remediation": "Pass binary_id to run_script or --binary to see run."})
    for info in call("list_binaries").get("binaries", []):
        if info.get("binary_id") == bid:
            return Binary(info)
    raise SeeError({"code": "invalid_argument", "message": f"binary_id: unknown binary_id {bid}",
                    "remediation": "Call see.open(path) first."})


_current: List[Binary] = []


def current() -> Binary:
    """The Binary the run was started with (see.binary)."""
    if not _current or _current[0].id != binary:
        _current[:] = [binary_handle(binary)]
    return _current[0]


# MARK: - IDA-style conveniences (all act on the current binary)

def here() -> int:
    """The cursor address as an int (GUI cursor when the run started, else the live GUI cursor)."""
    if selected_address:
        return int(selected_address, 16)
    return int(call("current_location")["address"], 16)


def jumpto(a: Address) -> bool:
    """Move the app's cursor (no-op headless). Returns False when no GUI is attached."""
    try:
        call("goto", address=addr(a))
        return True
    except SeeError as e:
        if e.code == "capability_unavailable":
            return False
        raise


def get_name(a: Address) -> Optional[str]:
    """The label at an address (function, symbol or generated name)."""
    r = current().resolve(a)
    return r.get("label") or r.get("function")


def set_name(a: Address, name: Optional[str]) -> Any:
    """Rename an address; None or "" restores the automatic name. Undoable."""
    return current().rename(a, name)


def get_func(a: Address) -> Optional[Dict[str, Any]]:
    """The function containing an address, or None."""
    try:
        return current().function(a)
    except SeeError as e:
        if e.code in ("not_found", "invalid_argument"):
            return None
        raise


def get_func_name(a: Address) -> Optional[str]:
    f = get_func(a)
    return f.get("name") if f else None


def functions(**opts: Any) -> List[Dict[str, Any]]:
    return current().functions(**opts)


def decompile(a: Address, **opts: Any) -> Dict[str, Any]:
    return current().decompile(a, **opts)


def disasm(a: Address, count: Optional[int] = None) -> List[Dict[str, Any]]:
    return current().disassemble(a, count=count)


def xrefs_to(a: Address) -> List[Dict[str, Any]]:
    return current().xrefs_to(a)


def xrefs_from(a: Address) -> List[Dict[str, Any]]:
    return current().xrefs_from(a)


def code_refs_to(a: Address) -> List[int]:
    """Addresses of instructions that reference `a` (like IDA's CodeRefsTo)."""
    return [int(x["from"], 16) for x in xrefs_to(a)]


def callers(a: Address) -> List[Dict[str, Any]]:
    return current().callers(a)


def callees(a: Address) -> List[Dict[str, Any]]:
    return current().callees(a)


def set_comment(a: Address, text: Optional[str], kind: str = "regular") -> Any:
    return current().comment(a, text, kind)


def set_equate(a: Address, name: Optional[str], value: Optional[int] = None, operand: Optional[int] = None,
               all_in_function: bool = False) -> Any:
    return current().equate(a, name, value, operand, all_in_function)


def strings(**opts: Any) -> List[Dict[str, Any]]:
    return current().strings(**opts)


def get_bytes(a: Address, length: int) -> bytes:
    r = current().read_bytes(a, length)
    h = r.get("hex") if isinstance(r, dict) else None
    if isinstance(h, str):
        return bytes.fromhex(h.replace(" ", ""))
    return bytes(r.get("bytes") or []) if isinstance(r, dict) else b""


def get_string(a: Address) -> Optional[str]:
    return current().read_string(a)


from . import plugin  # noqa: E402  (needs the names above)
