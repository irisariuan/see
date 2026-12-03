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

- Builtin and library prototypes discoverable: `list_types` `prototypes`/`only_imported`,
  `see types list --prototypes [--imported]` (`TypeArchive.knownPrototypes`).
- Type libraries: `shell32`, `ole32`, `gdi32`, `wininet`, `crypt32`, `version`, `msvcrt`
  (`TypeLibrarySources+WindowsMore.swift`), `foundation` (Objective-C) and `cxxabi`/`cxxabi-linux`
  (C++) (`TypeLibrarySources+ObjCXX.swift`); the library builder's tolerant parser now runs the
  Objective-C/C++ front end; `builderRevision` = 4.

## Remaining (deliberate, documented in the Limitations sections)
- Dynamic-only temporaries keep their size when retyped (decompiler ties them to one varnode).
- C++ subset limits (virtual inheritance layout, specializations, function/member templates).
- Bundled libraries are hand-written subsets; 32-bit C++ mangled names (`_Znwj`) not declared.
