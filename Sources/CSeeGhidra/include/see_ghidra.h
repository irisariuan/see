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
/// Mark a function as non-returning.
void see_arch_set_noreturn(see_arch *arch, uint64_t addr, int noreturn);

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
} see_decomp_result;

enum {
    SEE_DECOMP_HIGH_PCODE = 1,
};

/// Decompile the function starting at `addr`. Returns NULL on failure with `err` set.
see_decomp_result *see_decompile(see_arch *arch, uint64_t addr, uint32_t flags, char **err);
void see_decomp_result_free(see_decomp_result *res);

/// Configure analysis limits (0 keeps the default).
void see_arch_set_limits(see_arch *arch, uint32_t max_instructions, uint32_t max_jumptable_size);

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
