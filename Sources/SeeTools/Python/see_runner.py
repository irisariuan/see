"""Entry point See starts as `python3 see_runner.py`. Not for direct use.

1. Take over stdin/stdout for the JSON-lines protocol (see/_rpc.py).
2. Ask the host for the run (`init`): script source or plugin entry + dispatch, binary, args.
3. Run it, then send `done` with the result value or the error, and exit.

Notebook kernels (`init` carries `"kernel": true`) instead loop: ask for the next cell
(`cell`), run it in one persistent globals dict, send `done` for it, and repeat until the host
replies `{"exit": true}` or closes the channel.
"""
import ast
import builtins
import json
import os
import sys
import traceback


def main() -> None:
    from see import _rpc
    _rpc.connect()
    import see
    from see import plugin as see_plugin

    sys.stdout = _rpc.LogStream("log")
    sys.stderr = _rpc.LogStream("warn")
    init = _rpc.request("init")
    see._configure(init)
    filename = init.get("source_name") or "script.py"
    if init.get("kernel"):
        kernel(see, _rpc)
        return

    try:
        value = run(init, filename, see, see_plugin)
        sys.stdout.flush()
        sys.stderr.flush()
        if see._result:
            value = see._result[0]
        _rpc.send({"m": "done", "ok": True, "value": value})
    except SystemExit as e:
        if e.code in (None, 0):
            sys.stdout.flush()
            _rpc.send({"m": "done", "ok": True, "value": see._result[0] if see._result else None})
        else:
            _rpc.send({"m": "done", "ok": False, "error": failure(e, filename)})
    except BaseException as e:  # noqa: BLE001 - everything is reported to the host
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:  # noqa: BLE001
            pass
        _rpc.send({"m": "done", "ok": False, "error": failure(e, filename)})


def kernel(see, _rpc):
    """Notebook mode: one globals dict shared by every cell."""
    g = {"__name__": "__main__", "__file__": "notebook.py", "__builtins__": builtins}
    while True:
        try:
            cell = _rpc.request("cell")
        except KeyboardInterrupt:  # an interrupt that arrived between cells
            continue
        except Exception:  # noqa: BLE001 - the host went away
            return
        if not isinstance(cell, dict) or cell.get("exit"):
            return
        filename = cell.get("source_name") or "cell.py"
        see.selected_address = cell.get("selected_address")
        if "args" in cell:
            see.args = cell["args"]
        see._result.clear()
        try:
            value = run_source(cell.get("source") or "", filename, g, see)
            sys.stdout.flush()
            sys.stderr.flush()
            if see._result:
                value = see._result[0]
            _rpc.send({"m": "done", "ok": True, "value": value})
        except BaseException as e:  # noqa: BLE001 - reported per cell; the kernel lives on
            try:
                sys.stdout.flush()
                sys.stderr.flush()
            except Exception:  # noqa: BLE001
                pass
            _rpc.send({"m": "done", "ok": False, "error": failure(e, filename)})


def run_source(source, filename, g, see):
    """Exec `source` in `g`; return the value of a final expression statement."""
    tree = ast.parse(source, filename)
    last = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last = tree.body.pop()
    exec(compile(tree, filename, "exec"), g)  # noqa: S102 - the user's code
    if last is not None:
        expr = ast.Expression(last.value)
        ast.copy_location(expr, last)
        return eval(compile(expr, filename, "eval"), g)  # noqa: S307
    return None


def run(init, filename, see, see_plugin):
    plugin = init.get("plugin")
    if plugin:
        entry = plugin["entry"]
        directory = os.path.dirname(entry)
        sys.path.insert(0, directory)
        sys.argv = [entry]
        with open(entry, "r", encoding="utf-8") as f:
            source = f.read()
        g = {"__name__": "__see_plugin__", "__file__": entry, "__builtins__": builtins}
        exec(compile(source, entry, "exec"), g)  # noqa: S102 - the plugin's own code
        d = plugin["dispatch"]
        kind, ident = d["kind"], d["id"]
        fn = see_plugin.handler(kind, ident)
        if fn is None:
            raise see.SeeError({"code": "not_found",
                                "message": f"the plugin registered no handler for {kind} '{ident}'",
                                "remediation": f"Register it in {os.path.basename(entry)}, e.g. @plugin.{decorator(kind)}('{ident}')."})
        ctx = see_plugin.Context(d.get("context") or {})
        if kind == "tool":
            return fn(ctx.args or {}, ctx)
        if kind == "hook":
            return fn(ctx.event)
        return fn(ctx)

    source = init.get("source") or ""
    a = see.args
    sys.argv = [filename] + ([str(x) for x in a] if isinstance(a, list) else [])
    script_dir = init.get("script_dir")
    if script_dir:
        sys.path.insert(0, script_dir)
    g = {"__name__": "__main__", "__file__": filename, "__builtins__": builtins}
    return run_source(source, filename, g, see)


def decorator(kind):
    return {"command": "command", "action": "address_action", "pass": "analysis_pass",
            "panel": "panel", "hook": "on", "tool": "tool"}.get(kind, kind)


def failure(e, filename):
    from see import SeeError
    internal = os.path.dirname(os.path.abspath(__file__)) + os.sep
    frames = [f for f in traceback.extract_tb(e.__traceback__) if not os.path.abspath(f.filename).startswith(internal)]
    stack = "".join(["Traceback (most recent call last):\n"] + traceback.format_list(frames)
                    + traceback.format_exception_only(type(e), e))
    line = None
    column = None
    if isinstance(e, SyntaxError):
        line, column = e.lineno, e.offset
        if e.filename and e.filename != filename:
            line = None
    for frame in traceback.extract_tb(e.__traceback__):
        if frame.filename == filename or (frame.filename and os.path.basename(frame.filename) == os.path.basename(filename)):
            line = frame.lineno
    if isinstance(e, SeeError):
        code, message, remediation = e.code, e.message, e.remediation
    elif isinstance(e, SyntaxError):
        code, message, remediation = "syntax_error", f"{e.msg}", None
    elif isinstance(e, KeyboardInterrupt):
        code, message, remediation = "cancelled", "script interrupted", None
    elif isinstance(e, SystemExit):
        code, message, remediation = "exception", f"SystemExit({e.code!r})", None
    else:
        code, message, remediation = "exception", str(e) or type(e).__name__, None
    return {"code": code, "message": message, "remediation": remediation, "name": type(e).__name__,
            "stack": stack, "line": line, "column": column}


if __name__ == "__main__":
    main()
