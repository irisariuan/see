# Swift and Objective-C metadata

See reads the runtime metadata that the Swift compiler and the Objective-C runtime keep in every
Mach-O image. It uses that metadata to list classes and types, and to name and seed functions.
Stripped binaries need this most, because the metadata survives `strip`.

| Code | Role |
| --- | --- |
| `Sources/SeeLoaders/SwiftMetadata.swift` | Public model: `SwiftMetadata`, `SwiftType`, `SwiftField`, `SwiftMethod`, `SwiftConformance`, ... |
| `Sources/SeeLoaders/SwiftMetadataParser.swift` | Parser for the `__swift5_*` sections |
| `Sources/SeeLoaders/SwiftMetadataMangling.swift` | Rewrites symbolic references so `swift_demangle` accepts the names |
| `Sources/SeeLoaders/SwiftMetadataDemangle.swift` | `swift_demangle` (through dlsym) with a cache |
| `Sources/SeeLoaders/ObjC.swift` | Objective-C classes, metaclasses, categories, protocols, properties, ivars |
| `Sources/SeeAnalysis/MetadataNaming.swift` | Names and function seeds, called from `Analyzer.run()` |
| `Sources/SeeTools/Tools+Apple.swift` | MCP tools |
| `Sources/SeeUI/SwiftTypesView.swift` | Swift type browser in the document’s Tools panel |

## Swift

`LoadedImage.swift` parses lazily. The first access parses once, behind a mutex. Images that
have no `__swift5_*` sections return an empty value right away. ELF and COFF images name the
sections `swift5_types`, `swift5_fieldmd`, ... (no leading underscores). They are read the same
way, and a synthetic ELF relocatable object covers them in `SwiftMetadataGapTests`.

### Sections

| Section | Content | Model |
| --- | --- | --- |
| `__swift5_types`, `__swift5_types2` | Relative pointers to nominal type descriptors (direct or indirect) | `types` (class, struct, enum) |
| `__swift5_protos` | Protocol descriptors | `types` (kind `protocol`) |
| `__swift5_proto` | Protocol conformance descriptors | `conformances` |
| `__swift5_fieldmd` | Field descriptors, reached through each type's `Fields` pointer | `SwiftType.fields`, `enumCases` |
| `__swift5_assocty` | Associated type witnesses | `associatedTypes` |
| `__swift5_builtin` | Builtin type layouts | `builtinTypes` |
| `__swift5_capture` | Closure capture descriptors | `captures` |
| `__swift5_mpenum` | Multi-payload enum spare-bit descriptors | `multiPayloadEnums` (mangled names) |
| `__swift5_reflstr`, `__swift5_typeref` | String and mangled-name pools | read through the pointers above |

All pointers are relative pointers. An indirect relative pointer (low bit set) points at a
pointer slot. That slot can be a bind to another image, for example `_$sSQMp`, the protocol
descriptor for `Swift.Equatable`. In that case See demangles the bound symbol name. Otherwise
See reads the slot through `LoadedImage.pointer(at:)`, which applies chained fixups and arm64e
pointers.

### Types

Every context descriptor is decoded through its parent chain (module, extension, anonymous
context, parent type), and the result is cached. A `SwiftType` carries:

- its simple, qualified (`main.Animal.Tag`) and mangled names, its module, and its parent;
- its flags and its generic signature: parameters, plus requirements such as
  `A: Swift.Hashable`, `A == B`, base-class and layout requirements;
- its type metadata accessor;
- its fields (name, flags, mangled type, demangled type);
- for an enum: payload and empty case counts, and cases with payload types (`indirect` marked);
- for a class: superclass, field counts, vtable offset, the vtable, and the method override
  table;
- for a protocol: requirements (kind, instance or static, async, default implementation),
  associated type names, and the requirement signature.

The trailing objects after a class descriptor are walked in ABI order: generic context
(parameters, requirements, type packs, conditional invertible protocols, values), resilient
superclass, foreign or singleton metadata initialisation, vtable, override table, and the ObjC
resilient class stub. For a class with a resilient superclass, `SwiftType.resilientSuperclass`
names it. The reference can be a direct or indirect type descriptor, an ObjC class name, or an
ObjC class object. When the extra class flags (the reused positive-size field) have bit 0 set,
`objcResilientClassStub` is the address of the class's ObjC stub (`...Ms`). The remaining
trailing objects (canonical prespecialisations, invertible protocols) are not read.

### Vtables and method names

A method descriptor holds flags (kind, instance, dynamic, async) and an implementation pointer.
It holds no name. Async methods point at an async function pointer. See follows that pointer
to the code. Each `SwiftMethod.label` is chosen this way:

1. If a method descriptor symbol (`...Tq`) is at the descriptor, See demangles it and drops
   the type prefix, for example `speak() -> Swift.String`. Public and open classes in
   unstripped binaries have these symbols.
2. Otherwise accessors are matched with the class's own stored `var` fields, in order. This is
   done only when the number of getters equals the number of `var` fields:
   `name.getter`, `name.setter`, `name.modify`. When the counts differ, the accessors become
   `property#N.getter`.
3. Other entries are numbered by vtable index: `init#6`, `method#7`.

An override entry points at the overridden method descriptor. When that descriptor is in the
same image, the override gets the base entry's label under the subclass name:
`main.Dog.method#7`, or `main.Dog.speak() -> Swift.String` when symbols exist. When it is a
bind, for example to an SDK class's method descriptor, its demangled name gives the real method
name even in a stripped binary.

### Conformances

Each record gives the conforming type (a direct or indirect type descriptor, or an ObjC class
by name or object), the protocol, the witness table (a pattern for generic witness tables), the
retroactive context, conditional requirements, and resilient witnesses. A resilient witness
links a requirement to its implementation. The requirement is often a bind to the protocol's
method descriptor symbol, for example `static Swift.Equatable.== infix(A, A) -> Swift.Bool`.

### Symbolic references in mangled names

Reflection mangled names embed symbolic references: a byte from `0x01` to `0x17` followed by a
32-bit relative offset. `swift_demangle` cannot read them, and textual substitution alone is
wrong. A symbolic reference fills one substitution slot. The textual mangling of a type fills
at least two slots (its identifier and the type), so the back-references that follow (`AA`,
`AB`, ...) would point at the wrong slots. `SymbolicMangling` solves this as follows:

1. It writes each distinct referenced name as an identifier in a prologue
   (`14SEE_main.Token`).
2. It replaces each reference with `So` + a back-reference to that identifier + the kind
   (`SoAAO`). This fills exactly one new slot, like the original reference.
3. It shifts every original back-reference by the length of the prologue. A small lexer finds
   the back-references. It skips identifiers (including word substitutions), standard
   substitutions, generic parameter indices, and builtins.

`SwiftDemangle.typeName` strips the prologue and the marker after demangling. As a result,
`indirect case pair(Token, Token)` demangles to `(main.Token, main.Token)`.

How each kind of reference is named:

| Byte | Target | Name |
|---|---|---|
| `0x01` | context descriptor | its qualified name |
| `0x02` | slot holding a context descriptor | the bound symbol, or the descriptor behind the pointer |
| `0x09` | accessor function (e.g. a metadata accessor `...Ma`) | the type named by the function's symbol. Without a symbol the reference shows as the address |
| `0x0a`, `0x0b` | extended existential type shape (unique; non-unique starts with a cache pointer) | `any` + the shape's existential type |
| `0x0c` | ObjC protocol | its name |

Identifiers that See writes into a mangling are encoded the way the compiler does it. A name
with non-ASCII characters becomes `00` + length + Swift punycode (`Café` → `007Caf_dma`), so
`SwiftType.mangledName` matches the symbol names in the binary.

### Naming in the analyzer

`MetadataNaming.seed` runs during the seeding phase. It runs after the symbol and ObjC names
and before recursive descent. It never replaces symbol-table, ObjC or user names.

| Address | Name | Seeds a function |
| --- | --- | --- |
| Vtable implementation | `main.Animal.name.getter`, `main.Animal.method#7` | yes |
| Override implementation | `main.Dog.speak() -> Swift.String` / `main.Dog.method#7` | yes |
| Type metadata accessor | `type metadata accessor for main.Animal` | yes |
| Protocol default implementation | `default implementation of main.P.requirement#2.method` | yes |
| Resilient witness | `protocol witness for static Swift.Equatable.== ... in conformance main.Circle : Swift.Equatable` | yes |
| Witness of a local protocol (non-resilient table) | `protocol witness for main.Shape.requirement#2.method in conformance main.Circle : main.Shape` | yes |
| Witness table | `protocol witness table for main.Circle : main.Shape` | data |
| Conformance descriptor | `protocol conformance descriptor for ...` | data |
| Type descriptor | `nominal type descriptor for main.Animal` / `protocol descriptor for ...` | data |
| Swift class object (from `__objc_classlist`) | `type metadata for main.Greeter` | data |

Function names use the `objc` source ("runtime metadata"). Data names use `auto`.

## Objective-C

`ObjCParser` reads `__objc_classlist`, `__objc_catlist`, `__objc_protolist`, `__objc_selrefs`,
`__objc_classrefs`/`__objc_superrefs` and `__objc_protorefs`. It handles relative and absolute
method lists. The existing API is unchanged: `classes`, `ObjCClass.methods`, `isCategory`,
`ivars` (names), `protocols`, and `displayName(_:)`. New fields:

- `ObjCClass`:
  - `classMethods`/`instanceMethods`, from the metaclass;
  - `properties` and `classProperties`, each with its name and attribute string, plus
    decoded type, ivar, getter, setter and flags;
  - `ivarList`, each with its name, type encoding, offset (read from the offset variable),
    size, alignment and offset variable address;
  - `swiftName`, the demangled name of a Swift class exposed to ObjC (`_TtC4main7Greeter` →
    `main.Greeter`);
  - `isSwift`;
  - `categoryClass` and `categoryName`;
  - `instanceSize` and `roFlags`.
- `ObjCMetadata.protocols`: each protocol has its required and optional instance and class
  methods (selector and types), properties, adopted protocols, and `adoptingClasses`.
  `protocolRefs` maps the `__objc_protorefs` slots.
- `classNamed(_:)` and `protocolNamed(_:)` find a class or protocol by its exact, Swift, or
  case-insensitive name.

The current linker merges categories into classes that are defined in the same image. Such
methods appear on the class, and only categories on external classes remain separate.

## App and tools

Open **Tools → Swift Types** (⌥⌘S) to browse the image's Swift types, fields, methods, and
conformances. In the **Objective-C** navigator, expand a class, category, or protocol to
inspect its members. Selecting a method with an implementation navigates to its address.

| Tool | Purpose |
| --- | --- |
| `swift_types` | Paged list. `query` filters by qualified name and `kind` by class, struct, enum or protocol. Each entry has counts and conformances |
| `swift_type` | One type, by `name` (qualified, simple or mangled) or by descriptor `address`. Returns fields, cases, generic signature, superclass, vtable (with each implementation's current name), overrides, conformances, associated types, requirements, and conformers |
| `swift_conformances` | Paged list, filtered by `type` and `protocol` |
| `objc_protocols` | Paged list, or one protocol by `name` |
| `objc_class` | Unchanged fields, plus `properties`, `class_properties`, `ivar_details`, method counts, `swift_name`, and category fields |
| `objc_classes` | Unchanged fields, plus `properties` and `swift_name` |

## Performance

The parse is linear. Contexts and mangled names are cached by address. Field types are
demangled only when they are read (`SwiftField.typeName`), and the demangler keeps its own
cache. `swift-frontend` (174 MB) parses in well under a second in release builds. The timings
are printed by `MetadataTests.swiftFrontendScale`.

## Limitations

- Method names in stripped binaries are heuristic (step 2 above). Computed properties and
  subscripts make the getter count differ from the `var` count, and the accessors then fall
  back to `property#N`.
- Private type discriminators and anonymous contexts are left out of qualified names. Types
  nested in extensions of types from other modules are shown as members of the extended type,
  without "(extension in M)".
- Generic parameter names are the demangler's `A`, `B`, ... The source names do not survive
  compilation.
- Absolute symbolic references (`0x18`-`0x1f`, pointer-sized) still become `_Unknown`. An
  accessor-function reference in a stripped binary has no name and shows as its address.
- The ELF test is a synthetic object (no Linux Swift toolchain here), so it covers the section
  names and relocated relative pointers, not the full output of a Linux compiler. Canonical
  prespecialisations and global actor isolation records are not decoded.
- Witnesses of protocols from other modules are named only when the conformance has resilient
  witnesses. A plain witness table gives no requirement order for an imported protocol.
- The prologue identifiers inside a rewritten mangling stay raw UTF-8 (the demangler accepts
  them). Only identifiers that end up in `mangledName` are punycode-encoded.
