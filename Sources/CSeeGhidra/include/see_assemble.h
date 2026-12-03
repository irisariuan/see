// SLEIGH introspection for See's fallback assembler (Sources/SeePatch/SleighAssembler.swift).
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct see_arch see_arch;

/// One (pattern, constructor) pair of the root `instruction` table: the fixed bits a
/// constructor needs. Bits outside `mask` are operand fields (or belong to subtables).
typedef struct {
    uint32_t ctor;          // constructor id within the root table
    int32_t length;         // bytes covered by the instruction pattern (<= 16)
    uint8_t mask[16];
    uint8_t value[16];
    int32_t context_length; // bytes covered by the context pattern (<= 16)
    uint8_t cmask[16];
    uint8_t cvalue[16];
    /// Literal mnemonic pieces; 0x01 stands for a piece an operand prints. Empty when the
    /// mnemonic comes entirely from a subtable.
    char mnemonic[64];
} see_asm_pattern;

/// Patterns of the root table, deduplicated. Writes at most `cap` and returns the total.
int see_asm_patterns(see_arch *arch, see_asm_pattern *out, int cap);

/// Context register bytes at `addr`, laid out like see_asm_pattern.cmask (byte 0 = most
/// significant byte of context word 0). Returns the number of bytes written.
int see_context_bytes(see_arch *arch, uint64_t addr, uint8_t *out, int cap);

/// Forget the cached parse of `addr`, so the next see_decode re-reads the bytes there.
void see_decode_forget(see_arch *arch, uint64_t addr);

#ifdef __cplusplus
}
#endif
