// AegisGuard Embedded Bytecode Virtual Machine Interpreter (Phase 2 — Mini-Denuvo)
// Executes masked custom-ISA programs using a per-build randomized opcode table.

#include "aegis_vm.h"
#include "vm_generated.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define VM_NUM_REGS    16
#define VM_MAX_STEPS   4096
#define VM_FNV_PRIME   0x100000001b3ULL

typedef struct {
    uint64_t regs[VM_NUM_REGS];
    uint64_t ctx[4];
    const uint8_t *buf;
    size_t buf_len;
    bool zf;
} AegisVmState;

static inline uint64_t vm_rol64(uint64_t v, uint8_t bits) {
    bits &= 63u;
    if (bits == 0) return v;
    return (v << bits) | (v >> (64u - bits));
}

__attribute__((noinline, annotate("aegis_protect")))
static uint64_t vm_hash_mix_round(uint64_t acc, uint64_t data) {
    uint64_t mixed = (acc ^ data) * VM_FNV_PRIME;
    mixed ^= (mixed >> 29);
    if ((mixed & 1u) != 0) {
        return vm_rol64(mixed, 13);
    }
    return vm_rol64(mixed, 13);
}

__attribute__((noinline, annotate("aegis_protect")))
static uint8_t vm_fetch_u8(const uint8_t *prog, size_t prog_len,
                           size_t *pc, uint8_t k0, uint8_t kstep, bool *ok) {
    if (*pc >= prog_len) {
        *ok = false;
        return 0;
    }
    size_t idx = (*pc)++;
    uint8_t key = (uint8_t)(k0 + (uint8_t)idx * kstep);
    return (uint8_t)(prog[idx] ^ key);
}

static uint16_t vm_fetch_u16(const uint8_t *prog, size_t prog_len,
                             size_t *pc, uint8_t k0, uint8_t kstep, bool *ok) {
    uint16_t b0 = vm_fetch_u8(prog, prog_len, pc, k0, kstep, ok);
    uint16_t b1 = vm_fetch_u8(prog, prog_len, pc, k0, kstep, ok);
    return (uint16_t)(b0 | (b1 << 8));
}

static uint64_t vm_fetch_u64(const uint8_t *prog, size_t prog_len,
                             size_t *pc, uint8_t k0, uint8_t kstep, bool *ok) {
    uint64_t val = 0;
    for (int i = 0; i < 8; ++i) {
        uint64_t b = vm_fetch_u8(prog, prog_len, pc, k0, kstep, ok);
        val |= (b << (i * 8));
    }
    return val;
}

__attribute__((noinline))
static uint64_t aegis_vm_exec(const uint8_t *prog,
                              size_t prog_len,
                              uint8_t k0,
                              uint8_t kstep,
                              const uint8_t *buf,
                              size_t buf_len,
                              const uint64_t ctx[4]) {
    AegisVmState vm;
    memset(&vm, 0, sizeof(vm));
    vm.buf = buf;
    vm.buf_len = buf_len;
    if (ctx) {
        memcpy(vm.ctx, ctx, sizeof(vm.ctx));
    }

    size_t pc = 0;
    bool ok = true;

    for (size_t step = 0; step < VM_MAX_STEPS && ok; ++step) {
        uint8_t op = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
        if (!ok) break;

        switch (op) {
            case VM_OP_NOP:
                break;

            case VM_OP_LOAD_IMM: {
                uint8_t r = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint64_t imm = vm_fetch_u64(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && r < VM_NUM_REGS) vm.regs[r] = imm;
                break;
            }

            case VM_OP_LOAD_CTX: {
                uint8_t r = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t c = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && r < VM_NUM_REGS && c < 4) vm.regs[r] = vm.ctx[c];
                break;
            }

            case VM_OP_LOAD_BYTE: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t idx = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && idx < VM_NUM_REGS) {
                    uint64_t pos = vm.regs[idx];
                    vm.regs[dst] = (vm.buf && pos < vm.buf_len) ? (uint64_t)vm.buf[pos] : 0u;
                }
                break;
            }

            case VM_OP_MOV: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] = vm.regs[src];
                break;
            }

            case VM_OP_ADD: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] += vm.regs[src];
                break;
            }

            case VM_OP_SUB: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] -= vm.regs[src];
                break;
            }

            case VM_OP_XOR: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] ^= vm.regs[src];
                break;
            }

            case VM_OP_MUL: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] *= vm.regs[src];
                break;
            }

            case VM_OP_AND: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t src = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS && src < VM_NUM_REGS) vm.regs[dst] &= vm.regs[src];
                break;
            }

            case VM_OP_SHL: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t imm = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS) vm.regs[dst] <<= (imm & 63u);
                break;
            }

            case VM_OP_SHR: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t imm = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS) vm.regs[dst] >>= (imm & 63u);
                break;
            }

            case VM_OP_ROL64: {
                uint8_t dst = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t imm = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && dst < VM_NUM_REGS) vm.regs[dst] = vm_rol64(vm.regs[dst], imm);
                break;
            }

            case VM_OP_HASH_MIX: {
                uint8_t acc = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t dat = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && acc < VM_NUM_REGS && dat < VM_NUM_REGS) {
                    vm.regs[acc] = vm_hash_mix_round(vm.regs[acc], vm.regs[dat]);
                }
                break;
            }

            case VM_OP_CMP: {
                uint8_t a = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                uint8_t b = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && a < VM_NUM_REGS && b < VM_NUM_REGS) {
                    vm.zf = (vm.regs[a] == vm.regs[b]);
                }
                break;
            }

            case VM_OP_JZ: {
                uint16_t target = vm_fetch_u16(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && vm.zf) pc = target;
                break;
            }

            case VM_OP_JNZ: {
                uint16_t target = vm_fetch_u16(prog, prog_len, &pc, k0, kstep, &ok);
                if (ok && !vm.zf) pc = target;
                break;
            }

            case VM_OP_RET: {
                uint8_t r = vm_fetch_u8(prog, prog_len, &pc, k0, kstep, &ok);
                return (ok && r < VM_NUM_REGS) ? vm.regs[r] : 0u;
            }

            default:
                return 0u;
        }
    }

    return 0u;
}

__attribute__((noinline, annotate("aegis_protect")))
int aegis_vm_verify_license(const char *key) {
    if (!key) {
        return 0;
    }
    size_t len = strlen(key);
    if (len == 0 || len > 64) {
        return 0;
    }
    uint64_t ctx[4] = { (uint64_t)len, 0, 0, 0 };
    uint64_t res = aegis_vm_exec(
        AEGIS_VM_PROG_VERIFY_LICENSE,
        sizeof(AEGIS_VM_PROG_VERIFY_LICENSE),
        AEGIS_VM_LIC_K0,
        AEGIS_VM_LIC_KSTEP,
        (const uint8_t *)key,
        len,
        ctx);
    return (res == 1u) ? 1 : 0;
}

__attribute__((noinline, annotate("aegis_protect")))
uint64_t aegis_vm_compute_token(uint64_t nonce,
                                uint64_t text_hash_lo,
                                uint64_t text_hash_hi,
                                uint64_t integrity_flags) {
    uint64_t ctx[4] = { nonce, text_hash_lo, text_hash_hi, integrity_flags };
    if (nonce == 0 && integrity_flags == 0) {
        return aegis_vm_exec(
            AEGIS_VM_PROG_ATTEST_TOKEN,
            sizeof(AEGIS_VM_PROG_ATTEST_TOKEN),
            AEGIS_VM_TOK_K0,
            AEGIS_VM_TOK_KSTEP,
            NULL,
            0,
            ctx);
    }
    return aegis_vm_exec(
        AEGIS_VM_PROG_ATTEST_TOKEN,
        sizeof(AEGIS_VM_PROG_ATTEST_TOKEN),
        AEGIS_VM_TOK_K0,
        AEGIS_VM_TOK_KSTEP,
        NULL,
        0,
        ctx);
}

uint32_t aegis_vm_get_build_seed(void) {
    return AEGIS_VM_BUILD_SEED;
}
