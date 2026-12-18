#ifndef AEGIS_STAMP_INTERNAL_H
#define AEGIS_STAMP_INTERNAL_H

#include <stdint.h>

/* Post-link integrity stamp stored in .rodata (outside .text so stamping
 * does not alter any byte of the .text section). */
typedef struct {
    uint8_t  magic[16];
    uint64_t text_vaddr_offset;
    uint64_t text_size;
    uint64_t baseline_trap_count;
    uint8_t  expected_sha256[32];
    uint32_t sealed;
    uint32_t reserved;
} AegisIntegrityStamp;

#define AEGIS_SIG_MAGIC_INIT { 'A','E','G','I','S','_','S','I','G','_','V','1', 0, 0, 0, 0 }

#endif /* AEGIS_STAMP_INTERNAL_H */
