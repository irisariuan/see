# .NET assemblies

A .NET assembly is a PE file with a CLI header (data directory 14). See opens it like any PE:
the native side (import stubs, mixed-mode C++/CLI code) is analysed as before, and the managed
side is read from the ECMA-335 metadata, decoded by a native CIL disassembler and decompiled to
C#-like pseudocode by the `cil` decompiler backend. There is no SLEIGH processor for CIL, so CIL
is never decoded as native code.

## Using it

CLI:

```
see info App.dll                        # segments, then a .NET summary
see dotnet info App.dll                 # CLI header, identity, references, streams, tables
see dotnet types App.dll --query Greeter         # with generic parameters, constraints, attributes
see dotnet methods App.dll --type Sample.Greeter # plus the type's properties and events
see dotnet disasm App.dll --method "Sample.Greeter::Greet(string)"   # all IL methods without --method
see dotnet strings App.dll              # #US literals and the methods that load them
see dotnet xrefs App.dll "System.Console::WriteLine(string)"         # or --from a method
see disasm App.dll --function "Sample.Greeter::Main()"               # generic disassembler, CIL output
see decompile App.dll --function "Sample.Greeter::Greet(string)"     # C#-like pseudocode
```

Tools (MCP, scripts, the app's agent): `dotnet_info`, `dotnet_types`, `dotnet_methods`,
`dotnet_disassemble`, `dotnet_xrefs`, `dotnet_strings`. The generic `disassemble` tool accepts
a managed method (token `0x06000001`, `Namespace.Type::Method`, `Namespace.Type::Method(params)`
or an address inside its IL body) and returns CIL instructions (`architecture: "cil"`).
`decompile` and `decompile_many` accept the same method names, tokens and addresses and return
C#-like pseudocode (`backend: "cil"`). Methods without an IL body (abstract, P/Invoke, runtime)
return an `unsupported` error; native methods of mixed-mode assemblies decompile with Ghidra or
the native backend as before.

App: the **.NET** navigator tab (⌃⌘0) lists namespaces → types → methods and fields. The
listing shows each IL body as a `.method` line followed by its instructions (IL offset,
mnemonic, resolved operand) and its exception clauses. With the cursor in an IL body, the
Pseudocode pane shows that method decompiled.

## Decompiling

`Sources/SeeDecompiler/Managed/CILBackend.swift` (`cil`), with `CILPseudocode.swift` and
`CILStructurer.swift`. IL bodies are labels, not native functions, so the `Decompiler` facade
sends every address that starts an IL body to this backend whatever backend is selected.

- Stack simulation per basic block into C# expressions with C# precedence: arithmetic,
  comparisons (`ceq`/`cgt`/`clt` folded into `==`, `!=`, `<`…, `x != null`), casts
  (`conv.*`, `castclass`, `unbox.any`), `as`, `new T[n]`, `a[i]`, `a.Length`, `typeof`,
  `default(T)`, `ref x`, `sizeof`, `stackalloc`. Values left on the stack at a block end
  become `sN` variables; values a statement could change are copied to `var tN` first (`dup`
  of a call, `x++` patterns). `brtrue`/`brfalse` test `!= null` for references and `!= 0` for
  integers; integer constants print as `true`/`false` or `'c'` where the target type is `bool`
  or `char`.
- Calls: `Type.M(args)`, `obj.M(args)`, `new T(args)`, `base(...)`/`this(...)` in constructors,
  property accessors as `obj.P` / `obj.P = v`, indexers `obj[i]`, events `obj.E += h`,
  operator methods as operators, `String.Concat` as `+`, generic method instantiations.
- Tokens: calls to methods in the assembly target their IL body, string literals their `#US`
  entry, so they are clickable; fields, types, parameters and locals carry their kinds.
- Structure: dominators and post-dominators over the block graph give `if`/`else` (and
  `else if`), natural loops as `while (c)`, `do … while (c)` or `while (true)` with `break` and
  `continue`, `switch` with grouped `case` labels and `default`, and `try`/`catch (T V_n)`/
  `catch (object ex) when (…)`/`finally`/`fault` from the method's exception clauses (`leave`
  to the continuation is implicit). Flow that does not fit prints `goto IL_xxxx;` and a label.
- Header: method attributes, modifiers, return type, parameter names, generic parameters with
  `where` constraints, and local declarations from the locals signature.

## What is parsed

- CLI header: runtime version, flags (ILONLY, 32BITREQUIRED, STRONGNAMESIGNED,
  NATIVE_ENTRYPOINT, 32BITPREFERRED), entry point token, metadata, resources, strong name and
  vtable fixup directories (`PELoader.cliHeader`).
- Metadata root (`BSJB`) and the `#~` (or `#-`), `#Strings`, `#US`, `#Blob` and `#GUID` streams.
  Row sizes are computed for every ECMA-335 table (0x00–0x2C), with 2/4-byte heap and coded
  indexes, so any table layout parses (`CLIMetadata.swift`).
- Decoded tables: Module, TypeRef (nested references as `Outer/Inner`), TypeDef (member ranges,
  base type, NestedClass enclosing type), Field, MethodDef, Param, MemberRef (parent TypeRef,
  TypeDef, TypeSpec, ModuleRef or MethodDef), TypeSpec, MethodSpec, StandAloneSig, ModuleRef,
  ImplMap (P/Invoke targets as `dll!entry`), Assembly and AssemblyRef.
- Members (`CLIMetadataMembers.swift`): Property and Event rows with their declaring type
  (PropertyMap, EventMap) and accessors (MethodSemantics: get/set, add/remove/raise, other);
  CustomAttribute rows with the attribute type, constructor and decoded value blob (fixed
  arguments typed by the constructor signature, named field/property arguments; primitives,
  strings, `typeof`, enums, boxed objects, arrays); GenericParam rows (number, name, variance,
  `class`/`struct`/`new()`) with their GenericParamConstraint types; ManifestResource rows
  (embedded data located in the CLI resources directory, or the File/AssemblyRef holding it).
  `dotnet_info` lists assembly/module attributes and resources, `dotnet_types` each type's
  generic parameters and attributes, `dotnet_methods` each method's attributes and generic
  parameters and, with `type`, the type's properties and events.
- Signatures (`CILSignatures.swift`): method, field, local-variable and call-site signatures with
  every element type (primitives as C# keywords, arrays, pointers, byrefs, generic instances
  `List<int>`, generic parameters `!0`/`!!0`, function pointers, modifiers, pinned, vararg
  sentinel).
- Method bodies (`CILDisassembler.swift`): tiny and fat headers, max stack, local signature token,
  init-locals, and small and fat exception sections (catch, filter, finally, fault).
- Instructions: every one-byte opcode and every `0xFE` two-byte opcode, with all operand kinds
  (branch targets resolved to `IL_xxxx`, switch tables, tokens resolved to readable names,
  `ldstr` to the literal, argument numbers to parameter names).

## Names and cross-references

Methods are named `Namespace.Type::Method(params)`, nested types `Namespace.Outer/Inner`. The
`dotnet-metadata` analyzer labels each IL body with that name (a label, not a function) and
makes native methods of mixed-mode assemblies functions. It adds program xrefs for `call`,
`callvirt`, `newobj`, `jmp` (code) and `ldftn` (address-of) to method bodies in the same
assembly, and for `ldstr` (read) to the string's `#US` entry, so `xrefs_to` and the app's
references view see them. The full managed reference index (calls into other assemblies, field
loads and stores, type operands) is in `LoadedImage.managedIndex` and the `dotnet_xrefs` tool.

## Limitations

- Decompiler: no type inference beyond signature types (stack temporaries `sN`/`tN` are
  undeclared), no compiler-pattern recovery (`foreach`, `using`, `lock`, `?:`, `??`,
  `async`/iterator state machines, lambdas and display classes show as the lowered code),
  ternaries become `sN` assignments, multi-block exception filters show as a label in
  `when (…)` with the filter code placed after the method, and irreducible flow uses `goto`.
  Calls into other assemblies are not clickable (they have no address in this image).
- Custom attribute enums defined in other assemblies are assumed to be `int`-backed; security
  declarations (DeclSecurity), marshalling (FieldMarshal), Constant values, ExportedType and
  File rows are counted but not decoded.
- Edit-and-continue `#-` streams are read with the `#~` layout; Ptr indirection tables
  (FieldPtr, MethodPtr, …) are not applied.
- Portable PDB tables (0x30+) in an assembly are refused with an error.
- Local variable names need a PDB; locals show as `V_n`.
- The test fixture (`Tests/SeeTests/Fixtures/DotNet/SeeSample.dll`) is generated by
  `make_sample.py` in the same folder, since no C# compiler ships with macOS; it covers loops,
  if/else, switch, try/catch/finally, properties, events, attributes, a constrained generic
  type and manifest resources. Tests: `DotNetTests.swift`, `CILDecompilerTests.swift`.
