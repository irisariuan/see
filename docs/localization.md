# Localization

The app's user-visible strings are in a String Catalog, `App/Resources/Localizable.xcstrings`.
English is the development language and the only language so far.

## How it works

SwiftUI looks up the string literals in titles, such as `Text("Run")`, `Button("Save") {…}`,
`.help("…")`, `Section("Function Tags")` and `ContentUnavailableView("No Template Result", …)`,
as `LocalizedStringKey`s in the main bundle. The app target bundles the catalog, so the
literals in the SeeUI package resolve against it, as the app's own literals do.

Xcode extracts strings automatically only for the app target. It does not extract them for
Swift packages, so `Scripts/extract-strings.py` collects them from `Sources/SeeUI` and
`App/Sources`:

```bash
Scripts/extract-strings.py
```

```bash
Scripts/extract-strings.py --check
```

The script adds new keys, keeps existing translations, marks keys that are no longer in the
source as stale, and records where each key is used as its comment. `--check` exits with status
1 if the catalog is out of date. Use it in CI.

## Adding a language

1. Open `App/See.xcodeproj` in Xcode, select `Localizable.xcstrings`, and add the language with
   the **+** button. You can also add it to the project's localizations.
2. Translate the strings in the catalog editor, or export them with **Product → Export
   Localizations…** and import the translated `.xcloc` files.
3. Run `cd App && xcodegen` again if the project is regenerated. The catalog is listed in
   `App/project.yml`.

## Writing code that localizes

- Prefer literal titles: `Text("Rename…")`, not `Text(someString)`. A `String` variable is shown
  verbatim.
- For text built in code, use `String(localized: "…")`, or pass a `LocalizedStringKey`.
- Strings that are not UI, such as tool names, JSON keys, log lines, addresses and identifiers,
  must not be localized.

## Limitations

- **Interpolated literals** (`Text("Cursor \(address.hex)")`) are not added to the catalog. Their
  keys need a format specifier for each interpolation type (`%@`, `%lld`), and the script cannot
  infer types. They show in English until they are moved to `String(localized:)` with a typed
  key.
- **Strings passed as `String`** are not localized. This covers AppKit menus built in code (the
  navigator's context menu for lazy tables), enum `title` properties (tool and tab names),
  status and error messages that come from the engine, and `NSAlert` text.
- Strings in the CLI, the MCP tool descriptions and the docs are English only by design.
- No translations ship yet. The catalog makes adding one a translation task, not a code change,
  for the strings it covers.
