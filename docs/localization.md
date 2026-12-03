# Localization

The app's user-visible strings are in a String Catalog, `App/Resources/Localizable.xcstrings`.
English is the development language. Traditional Chinese (`zh-Hant`) is fully translated.

## How it works

SwiftUI looks up the string literals in titles, such as `Text("Run")`, `Button("Save") {…}`,
`.help("…")`, `Section("Function Tags")` and `ContentUnavailableView("No Template Result", …)`,
as `LocalizedStringKey`s in the main bundle. The app target bundles the catalog, so the
literals in the SeeUI package resolve against it, as the app's own literals do.

Xcode extracts strings automatically only for the app target. It does not extract them for
Swift packages, so `Scripts/extract-strings.py` collects them. For `Sources/SeeUI` it builds the
package with the compiler's own extraction (`-emit-localized-strings`, in a separate scratch
directory, `.build/locstrings`), which is what Xcode does for app targets: every
`LocalizedStringKey`, `String(localized:)` and `String.LocalizationValue` literal, with each
interpolation turned into a typed format specifier (`Text("P-code (\(n) ops)")` becomes the key
`P-code (%lld ops)`). `App/Sources` and a few titles looked up at run time are collected with
regular expressions:

```bash
Scripts/extract-strings.py
```

```bash
Scripts/extract-strings.py --check
```

The script adds new keys, keeps existing translations, marks keys that are no longer in the
source as stale, and records where each key is used as its comment. `--check` exits with status
1 if the catalog is out of date. Use it in CI. `--regex` skips the build (interpolated keys are
then not collected).

Translations can also be imported from a JSON object of key → text, and the keys still missing
for a language listed:

```bash
Scripts/extract-strings.py --missing zh-Hant > missing.json
```

```bash
Scripts/extract-strings.py --import zh-Hant zh-Hant.json
```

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
- AppKit text built in code (menu items, `NSAlert` titles, text and buttons) goes through
  `L("…")` (`String(localized:)`), and `ClosureMenuItem("…")` takes a
  `String.LocalizationValue`. Use `ClosureMenuItem(verbatim:)` for names and values.
  Interpolations work as in SwiftUI: `L("Make Array at \(address.hex)")` is the key
  `Make Array at %@`.
- `presentError`, `DecompilerControlsUI.alert`, `overrideEdit` and `frameEdit` take an English
  title (it is also logged); it is looked up in the catalog when shown.
- Strings that are not UI, such as tool names, JSON keys, log lines, addresses and identifiers,
  must not be localized.

## Limitations

- **Text from the engine** (error and status messages from SeeCore/SeeAnalysis, tool output)
  is English: it is shared with the CLI and the MCP tools, which are English by design, and
  often quotes target data.
- **Enum `title` properties** (tool, tab and format names) are `String`s used by the CLI and
  tools too. Where AppKit shows one (operand formats, comment kinds), it is looked up in the
  catalog at run time, so a translation of the same English text applies, but the script does
  not collect them.
- **Interpolated values** are inserted as they are: an English noun passed in a `String`
  variable (for example the container member kind in "Open which %@?") stays English.
- Strings in the CLI, the MCP tool descriptions and the docs are English only by design.
