#!/usr/bin/env python3
"""Regenerate App/Resources/Localizable.xcstrings from the SwiftUI string literals in the app.

SwiftUI looks up literal titles (`Text("Run")`, `Button("Save") {…}`, `.help("…")`, …) as
`LocalizedStringKey`s in the main bundle's String Catalog. SeeUI is a Swift package, so Xcode's
automatic extraction (which only covers the app target) misses them; this script collects them
instead. Keys already in the catalog keep their translations; keys no longer in the source are
marked stale (kept, as Xcode does).

Usage: Scripts/extract-strings.py [--check]
  --check  exit 1 if the catalog is out of date (for CI) instead of writing it.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = [os.path.join(ROOT, "Sources", "SeeUI"), os.path.join(ROOT, "App", "Sources")]
CATALOG = os.path.join(ROOT, "App", "Resources", "Localizable.xcstrings")

# Calls whose first unlabeled string literal is a LocalizedStringKey.
CALLS = [
    "Text", "Button", "Label", "Toggle", "Picker", "Section", "Menu", "TextField", "SecureField",
    "Stepper", "LabeledContent", "ContentUnavailableView", "GroupBox", "DisclosureGroup",
    "NavigationLink", "Link", "ProgressView", "ControlGroup", "Tab", "CommandMenu", "Slider",
    "\\.help", "\\.navigationTitle", "\\.navigationSubtitle", "\\.accessibilityLabel",
    "\\.accessibilityHint", "\\.confirmationDialog", "\\.alert", "\\.badge",
]
LITERAL = r'"((?:[^"\\\n]|\\.)*)"'
PATTERN = re.compile(r'(?<![\w.])(' + "|".join(CALLS) + r')\(\s*' + LITERAL)
# Also `prompt: Text("…")`, `title: "…"` etc. are covered by Text(…); `verbatim:` is skipped
# because the literal is then preceded by a label and doesn't match.


def interpolation_format(key: str):
    """Unescape a Swift literal. Interpolated literals (`"Cursor \\(a.hex)"`) are skipped: their
    catalog key needs a format specifier per interpolation type (%@, %lld, …), which a regex
    can't infer. They stay English until moved to a typed `String(localized:)`."""
    if "\\(" in key:
        return None
    out, i, n = [], 0, len(key)
    while i < n:
        if key.startswith("\\", i) and i + 1 < n:
            out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(key[i + 1], key[i + 1]))
            i += 2
        else:
            out.append(key[i])
            i += 1
    return "".join(out)


def collect():
    keys = {}
    for base in SOURCES:
        for dirpath, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith(".swift"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                for m in PATTERN.finditer(text):
                    raw = m.group(2)
                    if not raw.strip():
                        continue
                    key = interpolation_format(raw)
                    if key is None or not re.search(r"[A-Za-z]", key):
                        continue
                    # SF Symbol names passed as the first argument (Label("x", systemImage:) is
                    # fine; Image isn't in CALLS) — and pure identifiers like "macho-header".
                    keys.setdefault(key, set()).add(rel)
    return keys


def main():
    check = "--check" in sys.argv
    keys = collect()
    catalog = {"sourceLanguage": "en", "strings": {}, "version": "1.0"}
    if os.path.exists(CATALOG):
        with open(CATALOG, encoding="utf-8") as f:
            catalog = json.load(f)
    strings = catalog.setdefault("strings", {})
    for key, files in keys.items():
        old = strings.get(key, {})
        loc = dict(old.get("localizations", {}))
        loc.setdefault("en", {"stringUnit": {"state": "translated", "value": key}})
        strings[key] = {
            "comment": "Used in " + ", ".join(sorted(files)[:3]) + (" …" if len(files) > 3 else ""),
            "extractionState": "manual",
            "localizations": dict(sorted(loc.items())),
        }
    for key, entry in strings.items():
        if key not in keys:
            entry["extractionState"] = "stale"
    catalog["strings"] = dict(sorted(strings.items(), key=lambda kv: kv[0].lower()))
    out = json.dumps(catalog, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    current = open(CATALOG, encoding="utf-8").read() if os.path.exists(CATALOG) else ""
    if check:
        if out != current:
            print("Localizable.xcstrings is out of date: run Scripts/extract-strings.py", file=sys.stderr)
            sys.exit(1)
        return
    with open(CATALOG, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"{len(keys)} keys -> {os.path.relpath(CATALOG, ROOT)}")


if __name__ == "__main__":
    main()
