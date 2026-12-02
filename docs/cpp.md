# C++ class recovery

See recovers C++ classes from run-time type information. It needs no symbols, so it works on
stripped binaries, but not on code built without RTTI (`-fno-rtti`, `/GR-`).

| ABI | Formats | What is parsed |
|---|---|---|
| Itanium | Mach-O, ELF (executables, shared objects, relocatable objects) | `typeinfo` objects (`__class_type_info`, `__si_class_type_info`, `__vmi_class_type_info`), typeinfo names, vtables (offset-to-top, typeinfo pointer, virtual function slots), secondary vtables, construction vtables (`_ZTC`) |
| Microsoft | PE (x86, x64, ARM64) | RTTI Complete Object Locators, Type Descriptors, Class Hierarchy Descriptors, Base Class Arrays and Descriptors, vftables |

The code is in `Sources/SeeAnalysis/CXX` (`ItaniumRTTI.swift`, `MSVCRTTI.swift`, model in
`CXXModel.swift`), types in `Sources/SeeTypes/CXXTypes.swift`.

## How classes are found

**Itanium.** A typeinfo object starts with a pointer to one of the three runtime vtables in
`__cxxabiv1` (plus 16 bytes). See finds them from `_ZTI` symbols and, when stripped, from the
loader fixups that bind or rebase that pointer, so it does not scan for byte patterns. Its name
string is demangled (`N2ns6WidgetE` → `ns::Widget`). `__si` objects add one base and `__vmi`
objects add flags and `{base, offset_flags}` pairs (offset, virtual, public).

A vtable is any pointer slot that holds a known typeinfo address and sits outside a typeinfo
object, with a plausible offset-to-top before it. Its address point is the next slot. The code
pointers after that are the virtual function slots, and they end at the next vtable's header.
Offset-to-top 0 marks the primary vtable. A negative value marks a secondary vtable for the base
subobject at that offset. A vtable inside a `_ZTC` symbol is a construction vtable.
Template instantiations and inline key functions are weak. Mach-O reaches them through
`weak-def-coalesce` binds, and See resolves those binds back to the local definition.

**Microsoft.** See scans read-only data for Complete Object Locators. On x64 a COL has signature 1
and its own RVA at +20. On x86 it has signature 0 and a Type Descriptor whose name starts with
`.?A`. The COL leads to the Type Descriptor (`.?AVWidget@ns@@`, undecorated to `ns::Widget`) and
the Class Hierarchy Descriptor. The Base Class Array lists the class and all of its bases in
pre-order. The direct bases are found by skipping each entry's `numContainedBases`, and each
base gets its `mdisp`, or `pdisp` when it is virtual. A vftable is the slot after a pointer to a
COL, and the COL's `offset` tells primary from secondary.

Methods are attributed to a class by symbol. A demangled name `Owner::member(…)` whose owner is
a recovered class becomes a method of it. Constructors and destructors record their kind: `C1`,
`C2` and `C3`, and `D0`, `D1` and `D2` on Itanium; `ctor`, `dtor`, scalar and vector deleting
destructors on MSVC.

## Names

Auto-analysis adds names only where no symbol, metadata or user name exists:

| Address | Itanium | Microsoft |
|---|---|---|
| typeinfo / Type Descriptor | `typeinfo for ns::Widget` | ``ns::Widget `RTTI Type Descriptor'`` |
| typeinfo name | `typeinfo name for ns::Widget` | — |
| vtable | `vtable for ns::Widget` (start), `vtable for ns::Widget+16` (address point) | ``ns::Widget::`vftable'`` (first slot) |
| COL / CHD | — | ``ns::Widget::`RTTI Complete Object Locator'``, ``…`RTTI Class Hierarchy Descriptor'`` |
| unnamed virtual function | `ns::Widget::vfunc_3` (primary slot 3), `ns::Widget::vfunc_16_0` (slot 0 of the vtable at +16) | same |

Classes are visited bases first, so an inherited slot keeps the name of the class that
introduced it.

### Demangling

- **Itanium** symbols and type names go through the C++ runtime's `__cxa_demangle`, which covers
  the whole grammar: templates, substitutions, structors, operators, lambdas and ABI tags.
  `CXXNames` adds structure on top of it: owner, member and signature of a demangled name,
  structor kinds, and field-safe identifiers.
- **MSVC** names go through See's own undecorator, `MSVCDemangler`. It handles qualified names
  with back-references, templates (type, integer and pointer arguments), anonymous namespaces,
  operators and special names (structors, `vftable`, `vbtable`, RTTI `R0` to `R4`, deleting
  destructors), member and global function signatures (access, static and virtual, `this`
  qualifiers, calling convention, return and parameter types with type back-references), data
  symbols and Type Descriptor names. It undecorates every symbol clang-cl emits for the test
  fixture, in `undname`'s format. The short form (`Foo::bar(int)`) is the display name for
  PE symbols everywhere.

## Types and the decompiler

For every class with a vtable the type archive holds two automatic types. They are not user
edits: they are not saved or undoable, and a user, debug-info or builtin type with the same name
wins over them.

```c
struct ns::Widget_vtbl {               // one field per primary slot
    undefined8 (*dtor_Widget)(ns::Widget *this, ...);
    undefined8 (*dtor_Widget_1)(ns::Widget *this, ...);
    undefined8 (*draw)(ns::Widget *this, ...);   // named after the method, or vfunc_N
};
struct ns::Widget {                    // padded to at least 8 pointers (RTTI has no size)
    ns::Widget_vtbl *vptr;
    ns::Other_vtbl  *vptr_16;          // one per secondary vtable
};
```

A pure virtual slot takes the name of the nearest derived class's override.

The decompiler then gets two hints:

- **`this`.** For every virtual function and every structor, the first parameter is recommended
  as `Class *` (the class that introduced the slot, or the base for a secondary-vtable thunk).
  This is a recommendation, not a locked prototype, so Ghidra still recovers the rest of the
  parameter list. A user signature on the function wins. On 32-bit MSVC, `this` is placed by
  the `__thiscall` convention (ECX). The bridge call is `see_arch_set_this_type`, applied
  through the local scope's type recommendation before each decompile.
- **vtables.** Each address point is typed as its `_vtbl` struct.

The result:

```c
int32_t ns::Base::f(int)(ns::Base *param_1, int32_t param_2)
{
  iVar1 = *(int32_t *)&param_1->field_0x8;
  uVar2 = (*param_1->vptr->g)(param_1);
  return iVar1 + param_2 + (int32_t)uVar2;
}

ns::Multi *ns::Multi::Multi()(ns::Multi *param_1)
{
  ...
  param_1->vptr = &vtable for ns::Multi+16;
  param_1->vptr_16 = &vtable for ns::Multi (ns::Other in ns::Multi)+16;
}
```

## Tools

| Tool | Returns |
|---|---|
| `cpp_classes` | Classes with typeinfo, kind, direct bases, vtable and method counts. `query` filters by name and `base` keeps the direct subclasses of a class. Paged. |
| `cpp_class` | One class: typeinfo or Type Descriptor, CHD, bases (offset, virtual, public), derived classes, every vtable with its slots (target and current name), methods and structors, and the names of its automatic types. |
| `cpp_vtable_at` | What an address is: a vtable header, address point or slot, a virtual function (every class and slot that points to it), a structor, a typeinfo or an MSVC descriptor. For a vtable it also returns the slot list. |

CLI:

```bash
see cpp ./app
```

```bash
see cpp ./app --class 'ns::Widget'
```

```bash
see cpp ./app --at 0x100004108
```

## UI

- **Navigator → C++** shows the inheritance tree. Classes without local bases are roots, and derived classes nest under them. Each class lists its vtables, which expand to slots that jump to the function, and then its methods and structors. Filtering gives a flat list of matching classes.
- **Inspector → C++** shows the owning class and vtable slot of the selected virtual function, a structor's kind, or the class behind a vtable, slot, typeinfo or RTTI descriptor. Click the class to reveal it in the navigator.

## Limits

- RTTI does not record object sizes or data members. Fields past the vptrs come from the
  decompiler or structure recovery.
- Without symbols, a stripped Itanium image's construction vtables look like extra primary
  vtables. See labels the second and later ones `construction`.
- Secondary vtables for virtual bases are not tied to a base name on Itanium, because the
  typeinfo gives the vbase offset's position, not the subobject offset.
- Classes with no virtual functions have no RTTI and are not found.
