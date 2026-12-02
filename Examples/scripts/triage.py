# see run Examples/scripts/triage.py --binary /bin/ls -- 10
"""Largest functions, the imports each one calls, and error/usage strings (Python port of triage.js)."""
import re
import sys

import see

b = see.current() if see.binary else see.open(sys.argv[1] if len(sys.argv) > 1 else "/bin/ls")
top = int(see.args[0]) if see.binary and see.args else 10

stubs = {f["address"] for f in b.functions(include_stubs=True) if f["kind"] == "import_stub"}
fns = b.functions(sort="size")[:top]
for f in fns:
    imports = [c["name"] for c in b.callees(f["address"]) if c["address"] in stubs]
    print(f"{f['address']} {f['size']:6} {f['name']}" + (f" -> {', '.join(imports[:5])}" if imports else ""))

pattern = re.compile(r"error|usage", re.I)
{
    "functions": [f["name"] for f in fns],
    "strings": [s["value"] for s in b.strings(max=2000) if pattern.search(s["value"])][:20],
}
