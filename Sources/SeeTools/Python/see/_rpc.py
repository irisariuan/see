"""Line-delimited JSON transport between a Python script and the See host.

The runner (see_runner.py) calls `connect()` before any user code runs. It duplicates the
process's original stdin/stdout into private file objects for the protocol and points file
descriptors 0 and 1 elsewhere, so `print`, C extensions and child processes cannot corrupt the
channel. Every message is one JSON object on one line:

    script -> See   {"id": 3, "m": "call", "name": "decompile", "args": {...}}
    See -> script   {"id": 3, "ok": true, "result": {...}}  or  {"id": 3, "ok": false, "error": {...}}
    script -> See   {"m": "log", "level": "log", "message": "..."}         (no reply)
    script -> See   {"m": "progress", "fraction": 0.5, "message": "..."}   (no reply)
    script -> See   {"m": "done", "ok": true, "value": ...}                 (last message)
"""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any, Optional

_in = None
_out = None
_lock = threading.Lock()
_next_id = 0


class SeeError(Exception):
    """A tool error from See. Fields match the JavaScript SeeError."""

    def __init__(self, error: dict):
        self.code: str = error.get("code") or "engine_error"
        self.message: str = error.get("message") or self.code
        self.remediation: Optional[str] = error.get("remediation")
        self.retryable: bool = bool(error.get("retryable"))
        self.tool: Optional[str] = error.get("tool")
        super().__init__(self.message)

    def __str__(self) -> str:
        return f"{self.message} [{self.code}]"


def connect() -> None:
    """Take over fds 0/1 for the protocol. Called once by the runner."""
    global _in, _out
    if _in is not None:
        return
    _in = os.fdopen(os.dup(0), "r", encoding="utf-8", newline="\n")
    _out = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.dup2(2, 1)  # stray writes to fd 1 land in the host's stderr capture, not the channel


def connected() -> bool:
    return _in is not None


def _encode(obj: Any) -> str:
    return json.dumps(obj, default=_default, separators=(",", ":"), ensure_ascii=False)


def _default(o: Any) -> Any:
    to_json = getattr(o, "__see_json__", None)
    if callable(to_json):
        return to_json()
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, (set, frozenset, tuple)):
        return list(o)
    return repr(o)


def send(obj: dict) -> None:
    if _out is None:
        raise RuntimeError("see: not connected to a See host (run this script with `see run` or from the app)")
    line = _encode(obj)
    with _lock:
        _out.write(line + "\n")
        _out.flush()


def request(method: str, **fields: Any) -> Any:
    """Send a request and wait for its reply. Raises SeeError on an error reply."""
    global _next_id
    with _lock:
        _next_id += 1
        rid = _next_id
    msg = {"id": rid, "m": method}
    msg.update(fields)
    send(msg)
    while True:
        line = _in.readline() if _in is not None else ""
        if not line:
            raise SystemExit("see: host closed the connection")
        reply = json.loads(line)
        if reply.get("id") != rid:
            continue  # stale reply (should not happen: calls are synchronous)
        if reply.get("ok"):
            return reply.get("result")
        raise SeeError(reply.get("error") or {})


def notify(method: str, **fields: Any) -> None:
    msg = {"m": method}
    msg.update(fields)
    send(msg)


class LogStream:
    """A text stream that forwards whole lines to the host log at one level."""

    def __init__(self, level: str):
        self.level = level
        self._buf = ""
        self.encoding = "utf-8"
        self.errors = "replace"

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        self._buf += s
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            notify("log", level=self.level, message=line)
        return len(s)

    def flush(self) -> None:
        if self._buf:
            notify("log", level=self.level, message=self._buf)
            self._buf = ""

    def isatty(self) -> bool:
        return False

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        return sys.__stderr__.fileno()
