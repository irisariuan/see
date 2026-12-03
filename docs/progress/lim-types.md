# lim-types progress (branch claude/lim-types-57b122)

## Done (committed, SeeTypes builds, TypeTests/TypeLimitsTests/TypeLibraryTests/PreprocessorTests/DWARFTests pass)
- const/volatile/restrict: `TypeQualifiers.restrict`, parsed and printed; rendered in pseudocode
  declarations (`Sources/SeeTypes/QualifierRendering.swift`, hook `DecompilerTypeProvider.adjustOutput`
  called in `Decompiler.finish`); DWARF import keeps qualifiers (`Sources/SeeTools/DWARFTypeImport.swift`).
- Per-target `__builtin_va_list` (`DataModel.vaList`, `VaListABI`) and data model
  (`DataModel.forTarget`, PE = LLP64; `TypeArchive.dataModel(for:)`); library builder revision bumped to 3.
- Objective-C and C++ parsing (`Sources/SeeTypes/CParser+ObjCXX.swift`, `PreprocessorOptions.language`).
- Variable types keyed by storage (`VariableStorageKey`, bridge `see_arch_find_variable`, EngineSync fallback).
- Register variables retyped to other sizes (bridge `see_arch_set_variable_type`, `resizedLocals`).
- Struct recovery through globals and callers (bridge `@global:` / `@callarg:` specs, `SEE_ACCESS_ESCAPE`).
- Library constants as equates in pseudocode (`Sources/SeeTypes/LibraryEquates.swift`).
- docs/types.md and docs/type-libraries.md Limitations updated.

## Not started
- Builtin prototypes discoverable: add a listing (e.g. `list_types` option or a CLI `see types builtins`)
  over `TypeArchive.library.functions`, then drop the line from docs/types.md Limitations.
- Type libraries: Objective-C/C++ API libraries (recipes using `language`), more Windows DLLs
  (shell32, ole32, gdi32, wininet, crypt32...) and an MSVC CRT library in
  `TypeLibrarySources+Windows.swift` / `TypeLibrarySources.swift`; bump `builderRevision`.

## Next steps
1. Run the full `swift build` (app/CLI/tools) and `cd App && xcodegen` (new files were added:
   QualifierRendering.swift, LibraryEquates.swift, CParser+ObjCXX.swift, TypeLimitsTests.swift).
2. Do the two "not started" items, add tests, update both Limitations sections.
