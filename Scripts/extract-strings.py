#!/usr/bin/env python3
"""Regenerate App/Resources/Localizable.xcstrings from the SwiftUI string literals in the app.

SwiftUI looks up literal titles (`Text("Run")`, `Button("Save") {…}`, `.help("…")`, …) as
`LocalizedStringKey`s in the main bundle's String Catalog. SeeUI is a Swift package, so Xcode's
automatic extraction (which only covers the app target) misses them; this script collects them
instead. Keys already in the catalog keep their translations; keys no longer in the source are
marked stale (kept, as Xcode does).

SeeUI's keys come from the Swift compiler (`-emit-localized-strings`), the same extraction Xcode
uses for app targets: every `LocalizedStringKey`, `String(localized:)` and
`String.LocalizationValue` literal, with interpolations turned into typed format specifiers
(`"P-code (\\(n) ops)"` -> `P-code (%lld ops)`). The build uses its own scratch directory
(`.build/locstrings`), so it does not invalidate the normal build. `App/Sources` (built by
Xcode) and titles looked up at run time (`presentError("…")`, `DecompilerControlsUI.alert("…")`,
`overrideEdit("…")`, `frameEdit("…")`) are collected with regular expressions.

Usage: Scripts/extract-strings.py [--check] [--regex] [--import LANG FILE]
  --check   exit 1 if the catalog is out of date (for CI) instead of writing it.
  --regex   skip the compiler and use regular expressions only (no interpolated keys).
  --import  merge FILE, a JSON object of key -> translation, into the catalog as LANG
            (for example `--import zh-Hant zh-Hant.json`). Keys not in the catalog are ignored.
  --missing LANG  print the keys that have no LANG translation, as JSON, and exit.
"""
import glob
import json
import os
import re
import shutil
import subprocess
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
# Fixed titles passed as `String` and looked up in the catalog at run time.
RUNTIME_CALLS = ["presentError", "DecompilerControlsUI\\.alert", "overrideEdit", "frameEdit"]
RUNTIME_PATTERN = re.compile(r'(?<![\w])(' + "|".join(RUNTIME_CALLS) + r')\(\s*' + LITERAL)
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


def compiler_keys():
    """Keys of SeeUI from the compiler's .stringsdata files, or None if the build failed."""
    out = os.path.join(ROOT, ".build", "locstrings-out")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    cmd = ["swift", "build", "--target", "SeeUI", "--scratch-path", os.path.join(ROOT, ".build", "locstrings"),
           "-Xswiftc", "-emit-localized-strings", "-Xswiftc", "-emit-localized-strings-path", "-Xswiftc", out]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stdout[-2000:] + r.stderr[-2000:], file=sys.stderr)
        return None
    keys = {}
    for path in sorted(glob.glob(os.path.join(out, "*.stringsdata"))):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        rel = os.path.relpath(data.get("source", ""), ROOT)
        if not rel.startswith(os.path.join("Sources", "SeeUI") + os.sep):
            continue
        for entry in data.get("tables", {}).get("Localizable", []):
            key = entry["key"]
            if re.search(r"[A-Za-z]", key):
                keys.setdefault(key, set()).add(rel)
    return keys


def collect(regex_ui=True):
    """Regex keys: App/Sources always, SeeUI too when `regex_ui` (no compiler keys)."""
    keys = {}
    for base in SOURCES:
        patterns = [RUNTIME_PATTERN] if not regex_ui and base == SOURCES[0] else [PATTERN, RUNTIME_PATTERN]
        for dirpath, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith(".swift"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, ROOT)
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                for m in (m for p in patterns for m in p.finditer(text)):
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


def import_translations(lang, path):
    with open(CATALOG, encoding="utf-8") as f:
        catalog = json.load(f)
    with open(path, encoding="utf-8") as f:
        table = json.load(f)
    n = 0
    for key, entry in catalog["strings"].items():
        value = table.get(key)
        if not value:
            continue
        loc = entry.setdefault("localizations", {})
        loc[lang] = {"stringUnit": {"state": "translated", "value": value}}
        entry["localizations"] = dict(sorted(loc.items()))
        n += 1
    with open(CATALOG, "w", encoding="utf-8") as f:
        f.write(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n")
    print(f"{n} {lang} translations -> {os.path.relpath(CATALOG, ROOT)}")


def missing(lang):
    with open(CATALOG, encoding="utf-8") as f:
        catalog = json.load(f)
    keys = [k for k, e in catalog["strings"].items()
            if e.get("extractionState") != "stale" and lang not in e.get("localizations", {})]
    print(json.dumps(keys, indent=1, ensure_ascii=False))


def main():
    if "--import" in sys.argv:
        i = sys.argv.index("--import")
        return import_translations(sys.argv[i + 1], sys.argv[i + 2])
    if "--missing" in sys.argv:
        return missing(sys.argv[sys.argv.index("--missing") + 1])
    check = "--check" in sys.argv
    ui = None if "--regex" in sys.argv else compiler_keys()
    if ui is None and "--regex" not in sys.argv:
        print("compiler extraction failed; using regular expressions", file=sys.stderr)
    keys = collect(regex_ui=ui is None)
    for key, files in (ui or {}).items():
        keys.setdefault(key, set()).update(files)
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
