// C ABI over the vendored Ghidra C++ engine (SLEIGH + decompiler).
//
// Design:
// - One `see_arch` per worker thread. Instances share nothing mutable, so callers can run one
//   per core. All entry points catch every C++ exception and report errors through `err`.
// - Memory is supplied as regions that point into the caller's memory-mapped image (zero copy).
//   The caller keeps those bytes alive for the lifetime of the `see_arch`.
// - Buffers returned by decode calls are owned by the `see_arch` and valid until its next call.
#pragma once
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct see_arch see_arch;

typedef struct {
    uint64_t vmaddr;        // virtual address of the first byte
    uint64_t vmsize;        // size in the address space (bytes past datasize read as zero)
    const uint8_t *data;    // file-backed bytes (may be NULL for zero-fill regions)
    uint64_t datasize;
    uint32_t writable;      // non-zero if the region is writable (read-only regions feed constant propagation)
} see_region;

/// Register processor spec directories (each containing .ldefs/.pspec/.cspec/.sla).
/// Must be called once before creating any `see_arch`. Thread-safe and idempotent.
int see_library_init(const char *const *langdirs, int count, char **err);

/// List known language ids ("AARCH64:LE:64:AppleSilicon", ...), newline separated. Free with see_free.
char *see_list_languages(void);

/// Create an architecture. `langid` is "<language id>:<compiler id>", e.g. "AARCH64:LE:64:AppleSilicon:default".
see_arch *see_arch_create(const char *langid, const see_region *regions, int nregions, char **err);
void see_arch_destroy(see_arch *arch);
void see_free(void *ptr);

// MARK: Address spaces and registers

typedef struct {
    int32_t index;
    int32_t type;           // ghidra spacetype (0 const, 1 processor/ram, 2 spacebase, 3 internal/unique, ...)
    int32_t wordsize;
    int32_t addrsize;
    const char *name;       // owned by the arch
} see_space_info;

int see_arch_space_count(see_arch *arch);
int see_arch_space(see_arch *arch, int index, see_space_info *out);
int see_arch_default_code_space(see_arch *arch);
int see_arch_pointer_size(see_arch *arch);
/// Returns register name for a varnode, or NULL. Pointer owned by the arch.
const char *see_arch_register_name(see_arch *arch, int space, uint64_t offset, int32_t size);

// MARK: Instruction decoding

enum {
    SEE_DECODE_TEXT = 1,
    SEE_DECODE_PCODE = 2,
};

enum {
    SEE_DECODE_OK = 0,
    SEE_DECODE_BAD = -1,        // undecodable bytes
    SEE_DECODE_UNMAPPED = -2,   // address not in any region
    SEE_DECODE_ERROR = -3,      // other engine error
};

typedef struct {
    int32_t space;
    int32_t size;
    uint64_t offset;
} see_varnode;

typedef struct {
    uint32_t opcode;        // ghidra OpCode (CPUI_COPY = 1 ...)
    uint32_t has_output;
    uint32_t input_start;   // index into the inputs array
    uint32_t input_count;
    see_varnode output;
} see_pcodeop;

typedef struct {
    int32_t status;         // SEE_DECODE_*
    int32_t length;         // instruction length in bytes (valid when status == OK)
    int32_t unimplemented;  // decoded but p-code semantics unavailable
    const char *mnemonic;   // owned by the arch
    const char *operands;   // owned by the arch
    const see_pcodeop *ops; // owned by the arch
    uint32_t op_count;
    const see_varnode *inputs;
    uint32_t input_count;
} see_insn;

/// Decode one instruction. `flags` is a mask of SEE_DECODE_*.
int see_decode(see_arch *arch, uint64_t addr, uint32_t flags, see_insn *out);
/// Decode one instruction at `addr` from `bytes` (`length` bytes starting at `addr`) instead of
/// the regions: for code that only exists in an emulator's memory (self-modifying, unpacked).
/// Bytes past `length` come from the regions (zero when unmapped). The SLEIGH parse cache for
/// the range is invalidated before and after, so later decodes of the image are unaffected.
int see_decode_bytes(see_arch *arch, uint64_t addr, const uint8_t *bytes, uint32_t length, uint32_t flags, see_insn *out);

// MARK: Symbols (mirrors of the Swift program database)

void see_arch_set_function(see_arch *arch, uint64_t addr, const char *name);
void see_arch_set_label(see_arch *arch, uint64_t addr, const char *name);
/// Declare a NUL-terminated string of `length` bytes (excluding terminator) at addr.
void see_arch_set_string(see_arch *arch, uint64_t addr, uint32_t length, const char *name);
/// Declare a pointer-sized data symbol (e.g. GOT slot / selector ref) at addr.
void see_arch_set_pointer(see_arch *arch, uint64_t addr, const char *name);
void see_arch_set_comment(see_arch *arch, uint64_t func, uint64_t addr, const char *text);
/** Remove every user comment previously mirrored with see_arch_set_comment. */
void see_arch_clear_comments(see_arch *arch);
/** Name the constant `value` read by the instruction at `pc` in `func` (an equate). Applied the
 *  next time `func` is decompiled, also to its negation, complement and +-1 forms. */
void see_arch_add_equate(see_arch *arch, uint64_t func, uint64_t pc, uint64_t value, const char *name);
/** Remove every equate added with see_arch_add_equate. */
void see_arch_clear_equates(see_arch *arch);
/// Mark a function as non-returning.
void see_arch_set_noreturn(see_arch *arch, uint64_t addr, int noreturn);
/// Treat the unconditional branch at addr inside func as a call followed by a return.
void see_arch_set_tail_call(see_arch *arch, uint64_t func, uint64_t addr);
/// Exception edge: after the instruction at `site` in `func`, `if (__exception_thrown()) goto
/// handler` (the landing pad or handler block becomes reachable code of the function).
void see_arch_set_exception_edge(see_arch *arch, uint64_t func, uint64_t site, uint64_t handler);

// MARK: Decompiler

enum {
    SEE_TOK_TEXT = 0,       // punctuation / plain text
    SEE_TOK_KEYWORD = 1,
    SEE_TOK_VARIABLE = 2,
    SEE_TOK_OP = 3,
    SEE_TOK_FUNCNAME = 4,
    SEE_TOK_TYPE = 5,
    SEE_TOK_FIELD = 6,
    SEE_TOK_COMMENT = 7,
    SEE_TOK_LABEL = 8,
    SEE_TOK_CONST = 9,
    SEE_TOK_NEWLINE = 10,   // starts a new line; `indent` holds the indent in characters
};

typedef struct {
    uint8_t kind;           // SEE_TOK_*
    uint8_t color;          // ghidra syntax_highlight value
    uint16_t indent;        // for SEE_TOK_NEWLINE
    uint32_t text_offset;   // into result->text
    uint32_t text_length;
    uint64_t address;       // associated instruction address, or UINT64_MAX
    uint64_t target;        // callee / referenced address, or UINT64_MAX
} see_token;

typedef struct {
    char *text;             // concatenated token text (NUL-terminated)
    uint32_t text_length;
    see_token *tokens;
    uint32_t token_count;
    char *pcode;            // optional high p-code dump (NULL unless requested)
    char *warnings;         // optional, newline separated
    // Data flow (SEE_DECOMP_DATAFLOW only; NULL / 0 otherwise). High SSA def-use graph of the
    // final function plus, per token, the varnode and p-code op the printer attached to it.
    int32_t *token_varnode;           // token_count entries: index into df_varnodes, or -1
    int32_t *token_op;                // token_count entries: index into df_ops, or -1
    struct see_df_op *df_ops;
    uint32_t df_op_count;
    int32_t *df_inputs;               // concatenated op inputs (indices into df_varnodes)
    uint32_t df_input_count;
    struct see_df_varnode *df_varnodes;
    uint32_t df_varnode_count;
} see_decomp_result;

/// One live p-code op of the high SSA graph.
typedef struct see_df_op {
    uint64_t address;       // instruction address
    uint64_t target;        // CALL: callee address, or UINT64_MAX
    uint32_t opcode;        // Ghidra OpCode
    int32_t output;         // index into df_varnodes, or -1
    uint32_t input_offset;  // into df_inputs
    uint32_t input_count;
    uint32_t order;         // sequence order within the instruction
    int32_t block;          // basic block index
} see_df_op;

enum {
    SEE_DFV_CONSTANT = 1,
    SEE_DFV_INPUT = 2,       // function input (no defining op)
    SEE_DFV_PERSIST = 4,     // global / persistent storage
    SEE_DFV_ADDRTIED = 8,
};

/// One varnode of the high SSA graph.
typedef struct see_df_varnode {
    uint64_t offset;        // storage offset (constant value for constants)
    int32_t def_op;         // defining op, or -1
    int32_t high;           // HighVariable index (same variable in the pseudocode), or -1
    int32_t param;          // parameter index when the variable is a function parameter, or -1
    uint32_t size;
    uint32_t flags;         // SEE_DFV_*
    uint32_t space;         // address space index
} see_df_varnode;

enum {
    SEE_DECOMP_HIGH_PCODE = 1,
    SEE_DECOMP_DATAFLOW = 2,
};

/// Decompile the function starting at `addr`. Returns NULL on failure with `err` set.
see_decomp_result *see_decompile(see_arch *arch, uint64_t addr, uint32_t flags, char **err);
void see_decomp_result_free(see_decomp_result *res);

/// Configure analysis limits (0 keeps the default).
void see_arch_set_limits(see_arch *arch, uint32_t max_instructions, uint32_t max_jumptable_size);

/// Set the SLEIGH context variable `name` (e.g. ARM "TMode") to `value` over [start, end) of
/// the default code space (`end` 0 = to the end of the space). Call before decoding anything:
/// the translator caches decoded instructions and context per address. Returns 0 on success.
int see_arch_set_context(see_arch *arch, const char *name, uint64_t start, uint64_t end, uint32_t value, char **err);
/// Mark [start, end) of the default data space volatile (memory-mapped I/O): the decompiler
/// keeps every access (read_volatile / write_volatile) instead of folding them.
void see_arch_set_volatile(see_arch *arch, uint64_t start, uint64_t end);

#ifdef __cplusplus
}
#endif

// MARK: Emulation support (registers by name, space ids, ABI locations)

#ifdef __cplusplus
extern "C" {
#endif

/// Look up a register by its SLEIGH name (case-sensitive, e.g. "x0", "RAX"). Returns 0 on success.
int see_arch_register_lookup(see_arch *arch, const char *name, see_varnode *out);
/// Every named register as "name\tspace\toffset\tsize\n" lines (decimal). Free with see_free.
char *see_arch_register_list(see_arch *arch);
/// The constant that LOAD/STORE p-code ops carry in input 0 to name the space with this index.
uint64_t see_arch_space_id(see_arch *arch, int index);
/// Stack pointer register (base of the stack space). Returns 0 on success.
int see_arch_stack_pointer(see_arch *arch, see_varnode *out);
/// Default return-address storage from the compiler spec (a register, or the stack space at
/// offset 0 relative to the stack pointer on entry). Returns 0 on success.
int see_arch_return_address(see_arch *arch, see_varnode *out);
/// Name of the user-defined p-code op (CALLOTHER input 0), or NULL. Pointer owned by the arch.
const char *see_arch_userop_name(see_arch *arch, uint32_t index);

#ifdef __cplusplus
}
#endif

// MARK: User types (SeeTypes): type factory, prototypes, global and variable types (appended)
//
// Types are created in the architecture's TypeFactory and live as long as the `see_arch`.
// Named types carry a caller-chosen id so a changed definition can be pushed under a new id
// with the same display name (Ghidra cannot redefine a complete structure in place).

#ifdef __cplusplus
extern "C" {
#endif

typedef struct see_dtype see_dtype;   // opaque Datatype*, owned by the arch's TypeFactory

enum {
    SEE_TYPE_VOID = 0,
    SEE_TYPE_BOOL = 1,
    SEE_TYPE_INT = 2,       // signed integer
    SEE_TYPE_UINT = 3,      // unsigned integer
    SEE_TYPE_FLOAT = 4,
    SEE_TYPE_CHAR = 5,      // character (size 1, 2 or 4)
    SEE_TYPE_UNKNOWN = 6,   // undefinedN
    SEE_TYPE_CODE = 7,      // anonymous code
};

/// A core/base data-type of the given kind and size (size is ignored for void/code).
see_dtype *see_type_base(see_arch *arch, int32_t kind, int32_t size);
/// Look up an existing type by name, and by id when `id` is non-zero. NULL when absent.
see_dtype *see_type_find(see_arch *arch, const char *name, uint64_t id);
/// Pointer to `to`; `size` 0 uses the default data pointer size.
see_dtype *see_type_pointer(see_arch *arch, see_dtype *to, int32_t size);
see_dtype *see_type_array(see_arch *arch, see_dtype *elem, int32_t count);
see_dtype *see_type_typedef(see_arch *arch, see_dtype *base, const char *name, uint64_t id, char **err);
see_dtype *see_type_enum(see_arch *arch, const char *name, uint64_t id, int32_t size, int is_signed,
                         const char *const *names, const int64_t *values, int32_t count, char **err);
/// Create an incomplete structure (or union) stub so recursive definitions can point at it.
see_dtype *see_type_declare_struct(see_arch *arch, const char *name, uint64_t id, int is_union, char **err);

typedef struct {
    const char *name;
    int32_t offset;         // byte offset (unions: 0)
    see_dtype *type;
    int32_t bit_offset;     // bitfields: least significant bit, relative to `offset`
    int32_t bit_size;       // 0 for ordinary fields
} see_field;

/// Complete a stub from see_type_declare_struct with explicit offsets, size and alignment
/// (alignment 0 derives it from the fields). Fields must be sorted by offset.
int see_type_define_struct(see_arch *arch, see_dtype *st, int32_t size, int32_t alignment,
                           const see_field *fields, int32_t count, char **err);
/// Function data-type (for function pointers). `model` NULL/"" uses the default convention.
see_dtype *see_type_function(see_arch *arch, see_dtype *ret, see_dtype *const *params, int32_t count,
                             int variadic, const char *model, char **err);
int32_t see_type_size(see_dtype *type);

/// Lock a function's prototype (model, return type, parameter types and names). Callers use it
/// for their call sites. `model` NULL/"" keeps the default calling convention.
int see_arch_set_prototype(see_arch *arch, uint64_t func, const char *model, see_dtype *ret,
                           see_dtype *const *params, const char *const *names, int32_t count,
                           int variadic, char **err);
/// Type a global: a type-locked symbol at `addr` (replaces overlapping data symbols).
int see_arch_set_global_type(see_arch *arch, uint64_t addr, see_dtype *type, const char *name, char **err);
/// Type a decompiler variable of `func` by its decompiler name (e.g. "param_1", "local_18",
/// "uVar2"). Decompiles once to find it, then locks its symbol (parameters commit the whole
/// recovered parameter list, as Ghidra's "commit params" does). The name is kept.
int see_arch_set_variable_type(see_arch *arch, uint64_t func, const char *name, see_dtype *type, char **err);
/// Recommend `type` (a pointer) for the first parameter of `func` without locking its prototype:
/// the decompiler still recovers the parameter list, and applies the type to the `this` input
/// when one is read (C++ methods). `model` names the calling convention whose first parameter
/// storage holds `this` (NULL/"": the function's own). Cheap: nothing is decompiled here.
int see_arch_set_this_type(see_arch *arch, uint64_t func, see_dtype *type, const char *model, char **err);
/// Undo every prototype, global and variable type pushed by the calls above.
void see_arch_reset_user_types(see_arch *arch);
/// Calling convention (prototype model) names, newline separated, default first. Free with see_free.
char *see_arch_model_names(see_arch *arch);

// MARK: Field access collection (struct recovery)

enum {
    SEE_ACCESS_LOAD = 1,
    SEE_ACCESS_STORE = 2,
    SEE_ACCESS_FLOAT = 4,       // value is used as / produced by floating point
    SEE_ACCESS_POINTER = 8,     // loaded value is dereferenced (or typed as a pointer)
    SEE_ACCESS_ARRAY = 16,      // variable index: `size` is the element size
    SEE_ACCESS_CALL = 32,       // pointer (plus offset) passed to a call: callee/arg_index set
    SEE_ACCESS_SIGNED = 64,     // value typed as a signed integer
    SEE_ACCESS_UNSIGNED = 128,  // value typed as an unsigned integer
    SEE_ACCESS_CHAR = 256,      // value typed as a character
    SEE_ACCESS_ESCAPE = 512,    // pointer (plus offset) stored in a global: `callee` is the global's address
};

typedef struct {
    int64_t offset;
    int32_t size;
    uint32_t flags;             // SEE_ACCESS_*
    uint64_t address;           // instruction address
    uint64_t callee;            // SEE_ACCESS_CALL: target, or UINT64_MAX when indirect
    int32_t arg_index;          // SEE_ACCESS_CALL: 0-based argument, or -1 when only `reg` is known
    int32_t reserved;
    char reg[16];               // SEE_ACCESS_CALL: register holding the pointer ("x0"), or empty
} see_access;

/// Decompile `func`, find the variable named `name`, and report every access through it
/// (pointer arithmetic with constant offsets is followed). `name` may also be "@<register>"
/// for the parameter passed in that register (e.g. "@x0"), "@global:0xADDR" for the pointer
/// loaded from a global, or "@callarg:0xSITE:N" for argument N (0-based) of the call at SITE.
/// Free `*out` with see_free.
int see_arch_collect_accesses(see_arch *arch, uint64_t func, const char *name, see_access **out,
                              int32_t *count, char **err);

#ifdef __cplusplus
}
#endif

// MARK: Decompiler controls (appended): split/merge variables, union fields, call-site and
// function overrides. Everything pushed here is undone by see_arch_reset_overrides. See
// docs/decompiler-controls.md for the model; SeeTypes.DecompilerOverrides drives it.

#ifdef __cplusplus
extern "C" {
#endif

enum {
    SEE_SYMENTRY_STORAGE = 0,   // a fixed storage location (stack slot, register) valid from `pc`
    SEE_SYMENTRY_DYNAMIC = 1,   // one varnode, found by its dynamic hash at `pc`
};

typedef struct {
    int32_t kind;           // SEE_SYMENTRY_*
    int32_t size;           // bytes; every entry of one symbol has the same size
    const char *space;      // storage: address space name ("register", "stack", "ram")
    uint64_t offset;        // storage: offset in `space`
    uint64_t pc;            // storage: first use (0 = whole function); dynamic: the hash address
    uint64_t hash;          // dynamic: the varnode's dynamic hash
} see_symentry;

/// Describe the decompiler variable `name` of `func` (decompiles once) as JSON: its type and
/// size, its symbol's storage entries, and every instance (varnode) with its dynamic hash and
/// the definition web ("group") it belongs to. Free with see_free; NULL on error.
char *see_arch_variable_info(see_arch *arch, uint64_t func, const char *name, char **err);
/// The name of the variable of `func` whose symbol is stored at (`space`, `offset`, `size`;
/// size <= 0 matches any) or, with `space` NULL, whose dynamic entry has `hash`. Free with
/// see_free; NULL (and `*err`) when there is none.
char *see_arch_find_variable(see_arch *arch, uint64_t func, const char *space, uint64_t offset, int32_t size,
                             uint64_t hash, char **err);
/// Add a name- and size-locked local symbol to `func` mapped to `entries` (several entries make
/// the decompiler merge their variables). `isolate` stops speculative merging (splits).
int see_arch_add_local_symbol(see_arch *arch, uint64_t func, const char *name, const see_symentry *entries,
                              int32_t count, int isolate, char **err);
/// Union-typed accesses made by the p-code of the instruction at `pc` in `func`, as JSON
/// ([{slot, hash, use, union, field, fields}]). Free with see_free; NULL on error.
char *see_arch_union_accesses(see_arch *arch, uint64_t func, uint64_t pc, char **err);
/// Force the union access identified by (`use`, `hash`) to read field `field` of `type`.
int see_arch_set_union_facet(see_arch *arch, uint64_t func, see_dtype *type, int32_t field, uint64_t use,
                             uint64_t hash, char **err);
/// Override the prototype used for the call at `callsite` inside `func`. With `has_proto` the
/// parameters and return type are locked; otherwise only the model (NULL/"" = default) and
/// the no-return flag apply and parameters are still recovered.
int see_arch_set_call_override(see_arch *arch, uint64_t func, uint64_t callsite, const char *model, int has_proto,
                               see_dtype *ret, see_dtype *const *params, const char *const *names, int32_t count,
                               int variadic, int noreturn, char **err);
/// Function flags: calling convention (NULL keeps), no-return and inline (-1 keeps, 0 off, 1 on).
int see_arch_set_function_flags(see_arch *arch, uint64_t func, const char *model, int32_t noreturn, int32_t inline_,
                                char **err);
/// Remove everything pushed by the calls above. Functions given flags lose them (no-return
/// off, inline off, default model): callers re-push no-return from analysis and prototypes.
void see_arch_reset_overrides(see_arch *arch);

// Stack frames (docs/stack-frames.md). Add a name- and type-locked local symbol of `func`
// at entry-relative stack `offset` (negative = locals); see_arch_reset_overrides removes it.
int see_arch_add_stack_symbol(see_arch *arch, uint64_t func, const char *name, int64_t offset, see_dtype *type, char **err);
/// The local symbols of `func` stored on the stack after decompiling it, as JSON
/// ([{name, offset, size, type, category, locked}]). Free with see_free; NULL on error.
char *see_arch_stack_variables(see_arch *arch, uint64_t func, char **err);

#ifdef __cplusplus
}
#endif
