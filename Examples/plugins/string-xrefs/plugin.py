"""String Xrefs: a Python plugin for See (docs/plugins.md).

Runs in your own python3, so any installed package can be imported here.
"""
import re

import see
from see import plugin


def strings_by_function(b, limit=2000):
    """{function name: [string values]} for referenced strings."""
    users = {}
    for s in b.strings(referenced_only=True, max=limit):
        for x in b.xrefs_to(s["address"]):
            fn = x.get("from_function")
            if fn:
                users.setdefault(fn, []).append(s["value"])
    return users


def strings_in(b, address):
    """(function info, [(string address, value)]) for strings the function references."""
    fn = b.function(address)
    known = {s["address"]: s["value"] for s in b.strings(referenced_only=True)}
    out, seen = [], set()
    for x in b.xrefs_from(fn["address"]):
        to = x["to"]
        if to in known and to not in seen:
            seen.add(to)
            out.append((to, known[to]))
    return fn, out


@plugin.command("rename-by-strings")
def rename_by_strings(ctx):
    suggestions = []
    for fn, values in strings_by_function(ctx.binary).items():
        if not re.match(r"^(sub_|fn_|FUN_)", fn):
            continue
        word = re.match(r"[A-Za-z][A-Za-z0-9_]{3,24}", values[0])
        if word:
            suggestions.append((fn, "str_" + word.group(0).lower()))
    for fn, name in suggestions[:50]:
        print(f"{fn} -> {name}")
    return f"{len(suggestions)} suggestions (nothing renamed; use see.set_name to apply)"


@plugin.address_action("strings-used-here")
def strings_used_here(ctx):
    fn, found = strings_in(ctx.binary, ctx.address)
    for address, value in found:
        print(address, repr(value))
    return f"{len(found)} strings in {fn['name']}"


@plugin.analysis_pass("comment-string-users")
def comment_string_users(ctx):
    users = list(strings_by_function(ctx.binary).items())
    for i, (fn, values) in enumerate(users):
        if i % 20 == 0:
            ctx.progress(i / max(1, len(users)), fn)
        info = ctx.binary.resolve(fn)
        ctx.binary.comment(info["address"], "uses " + repr(values[0])[:80])
    return f"commented {len(users)} functions"


@plugin.panel("string-users")
def string_users(ctx):
    users = strings_by_function(ctx.binary)
    nodes = [plugin.node(fn, ctx.binary.resolve(fn)["address"], [plugin.node(v) for v in values[:20]])
             for fn, values in sorted(users.items())]
    return plugin.tree(nodes, title=f"{len(nodes)} functions use strings")


@plugin.panel("strings-here")
def strings_here(ctx):
    if not ctx.address:
        return plugin.text("Move the cursor into a function.")
    fn, found = strings_in(ctx.binary, ctx.address)
    return plugin.table(["Address", "String"], [[a, v] for a, v in found], title=fn["name"])


@plugin.on("open")
def opened(event):
    see.info("string-xrefs: opened", event.get("path"))


@plugin.on("cursor")
def cursor(event):
    pass  # see.debug("cursor at", event["address"])


@plugin.tool("strings_used_by")
def strings_used_by(args, ctx):
    fn, found = strings_in(see.binary_handle(args["binary_id"]), args["address"])
    return {"function": fn["name"], "strings": [{"address": a, "value": v} for a, v in found]}
