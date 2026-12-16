#ifndef AEGIS_VM_H
#define AEGIS_VM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Execute the virtualized license key check inside the custom Bytecode VM.
 * Returns 1 if valid, 0 otherwise. */
int aegis_vm_verify_license(const char *key);

/* Execute the virtualized 64-bit attestation MAC computation inside the Bytecode VM.
 * Combines nonce, .text SHA-256 words, and integrity flags with the embedded key. */
uint64_t aegis_vm_compute_token(uint64_t nonce,
                                uint64_t text_hash_lo,
                                uint64_t text_hash_hi,
                                uint64_t integrity_flags);

/* Returns the per-build random seed used to permute VM opcodes and mask bytecode. */
uint32_t aegis_vm_get_build_seed(void);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_VM_H */
