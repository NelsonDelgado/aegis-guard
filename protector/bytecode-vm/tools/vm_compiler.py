#!/usr/bin/env python3
"""
AegisGuard Bytecode VM Compiler (Phase 2 — Mini-Denuvo)

Generates a per-build randomized 18-opcode ISA table, compiles critical
validation and attestation-token routines into custom VM bytecode, masks
the bytecode with a per-build rolling key, and emits include/vm_generated.h.
"""

import argparse
import os
import random
import struct

OPCODES = [
    "NOP",
    "LOAD_IMM",
    "LOAD_CTX",
    "LOAD_BYTE",
    "MOV",
    "ADD",
    "SUB",
    "XOR",
    "MUL",
    "AND",
    "SHL",
    "SHR",
    "ROL64",
    "HASH_MIX",
    "CMP",
    "JZ",
    "JNZ",
    "RET",
]

MASK64 = (1 << 64) - 1
FNV_PRIME = 0x100000001B3


def rol64(val: int, bits: int) -> int:
    bits &= 63
    return ((val << bits) | (val >> (64 - bits))) & MASK64


def vm_hash_mix(acc: int, data: int) -> int:
    acc = ((acc ^ data) * FNV_PRIME) & MASK64
    acc = (acc ^ (acc >> 29)) & MASK64
    return rol64(acc, 13)


def compute_expected_license_hashes(secret_key: bytes):
    """Reference computation matching the verify_license VM bytecode program."""
    acc1 = 0xCBF29CE484222325
    acc2 = 0x9E3779B97F4A7C15
    for idx, b in enumerate(secret_key):
        acc1 = vm_hash_mix(acc1, b)
        salted = (b ^ ((idx * 37 + 19) & 0xFF)) & MASK64
        acc2 = rol64((acc2 ^ salted) & MASK64, 7)
        acc2 = (acc2 + 0x517CC1B727220A95 + idx) & MASK64
    return acc1, acc2


class VmAssembler:
    def __init__(self, opmap: dict):
        self.opmap = opmap
        self.code = bytearray()
        self.labels = {}
        self.fixups = []  # (offset_in_code, label_name)

    def label(self, name: str):
        self.labels[name] = len(self.code)

    def _op(self, name: str):
        self.code.append(self.opmap[name])

    def nop(self):
        self._op("NOP")

    def load_imm(self, reg: int, imm64: int):
        self._op("LOAD_IMM")
        self.code.append(reg)
        self.code.extend(struct.pack("<Q", imm64 & MASK64))

    def load_ctx(self, reg: int, ctx_idx: int):
        self._op("LOAD_CTX")
        self.code.append(reg)
        self.code.append(ctx_idx)

    def load_byte(self, dst: int, idx_reg: int):
        self._op("LOAD_BYTE")
        self.code.append(dst)
        self.code.append(idx_reg)

    def mov(self, dst: int, src: int):
        self._op("MOV")
        self.code.extend([dst, src])

    def add(self, dst: int, src: int):
        self._op("ADD")
        self.code.extend([dst, src])

    def sub(self, dst: int, src: int):
        self._op("SUB")
        self.code.extend([dst, src])

    def xor(self, dst: int, src: int):
        self._op("XOR")
        self.code.extend([dst, src])

    def mul(self, dst: int, src: int):
        self._op("MUL")
        self.code.extend([dst, src])

    def bit_and(self, dst: int, src: int):
        self._op("AND")
        self.code.extend([dst, src])

    def shl(self, dst: int, imm8: int):
        self._op("SHL")
        self.code.extend([dst, imm8 & 0x3F])

    def shr(self, dst: int, imm8: int):
        self._op("SHR")
        self.code.extend([dst, imm8 & 0x3F])

    def rol(self, dst: int, imm8: int):
        self._op("ROL64")
        self.code.extend([dst, imm8 & 0x3F])

    def hash_mix(self, acc_reg: int, data_reg: int):
        self._op("HASH_MIX")
        self.code.extend([acc_reg, data_reg])

    def cmp(self, reg_a: int, reg_b: int):
        self._op("CMP")
        self.code.extend([reg_a, reg_b])

    def jz(self, label_name: str):
        self._op("JZ")
        self.fixups.append((len(self.code), label_name))
        self.code.extend(b"\x00\x00")

    def jnz(self, label_name: str):
        self._op("JNZ")
        self.fixups.append((len(self.code), label_name))
        self.code.extend(b"\x00\x00")

    def ret(self, reg: int):
        self._op("RET")
        self.code.append(reg)

    def finalize(self) -> bytes:
        for off, target in self.fixups:
            if target not in self.labels:
                raise ValueError(f"Unknown VM label: {target}")
            addr = self.labels[target]
            struct.pack_into("<H", self.code, off, addr)
        return bytes(self.code)


def build_verify_license_program(opmap: dict, secret_key: bytes) -> bytes:
    """
    Compiles the license verification logic into VM bytecode.
    No plaintext characters of the license key appear in the emitted bytecode.
    Registers:
      r0 = input length (ctx[0])
      r1 = expected length (14)
      r2 = loop index i
      r3 = constant 1
      r4 = acc1 (FNV/SplitMix accumulator)
      r5 = acc2 (rotated salted accumulator)
      r6 = current byte b = buf[i]
      r7..r12 = temporaries / constants
    """
    exp_acc1, exp_acc2 = compute_expected_license_hashes(secret_key)
    asm = VmAssembler(opmap)

    # Check exact length first
    asm.load_ctx(0, 0)
    asm.load_imm(1, len(secret_key))
    asm.cmp(0, 1)
    asm.jnz("fail")

    # Initialize loop state and accumulators
    asm.load_imm(2, 0)                      # i = 0
    asm.load_imm(3, 1)                      # step = 1
    asm.load_imm(4, 0xCBF29CE484222325)     # acc1
    asm.load_imm(5, 0x9E3779B97F4A7C15)     # acc2
    asm.load_imm(9, 37)                     # salt multiplier
    asm.load_imm(10, 19)                    # salt offset
    asm.load_imm(11, 0xFF)                  # byte mask
    asm.load_imm(12, 0x517CC1B727220A95)    # golden constant

    asm.label("loop")
    asm.cmp(2, 1)
    asm.jz("check")

    asm.load_byte(6, 2)                     # r6 = buf[i]
    asm.hash_mix(4, 6)                      # acc1 = hash_mix(acc1, b)

    # salted = b ^ ((i * 37 + 19) & 0xFF)
    asm.mov(7, 2)
    asm.mul(7, 9)
    asm.add(7, 10)
    asm.bit_and(7, 11)
    asm.xor(7, 6)

    # acc2 = rol64(acc2 ^ salted, 7) + golden + i
    asm.xor(5, 7)
    asm.rol(5, 7)
    asm.add(5, 12)
    asm.add(5, 2)

    asm.add(2, 3)                           # ++i
    asm.cmp(2, 2)                           # unconditional jump via cmp r2,r2 + jz
    asm.jz("loop")

    asm.label("check")
    asm.load_imm(13, exp_acc1)
    asm.cmp(4, 13)
    asm.jnz("fail")

    asm.load_imm(14, exp_acc2)
    asm.cmp(5, 14)
    asm.jnz("fail")

    asm.load_imm(15, 1)
    asm.ret(15)

    asm.label("fail")
    asm.load_imm(15, 0)
    asm.ret(15)

    return asm.finalize()


def build_attestation_token_program(opmap: dict, session_secret: int) -> bytes:
    """
    Compiles the Phase 5-ready integrity token generator inside the Bytecode VM.
    Inputs:
      ctx[0] = server nonce
      ctx[1] = .text SHA-256 word 0
      ctx[2] = .text SHA-256 word 1
      ctx[3] = kernel / runtime-guard integrity flags
    Output:
      64-bit keyed MAC in r0
    """
    asm = VmAssembler(opmap)

    asm.load_imm(0, session_secret)
    asm.load_ctx(1, 0)  # nonce
    asm.load_ctx(2, 1)  # text hash lo
    asm.load_ctx(3, 2)  # text hash hi
    asm.load_ctx(4, 3)  # flags
    asm.load_imm(5, 4)  # 4 mixing rounds
    asm.load_imm(6, 0)  # round counter
    asm.load_imm(7, 1)  # constant 1
    asm.load_imm(8, 0xA24BAED4963EE407)

    asm.label("round")
    asm.cmp(6, 5)
    asm.jz("done")

    asm.hash_mix(0, 1)
    asm.rol(0, 17)
    asm.hash_mix(0, 2)
    asm.xor(0, 3)
    asm.hash_mix(0, 4)
    asm.add(0, 8)
    asm.rol(1, 11)
    asm.xor(2, 0)
    asm.add(6, 7)
    asm.cmp(6, 6)
    asm.jz("round")

    asm.label("done")
    asm.ret(0)
    return asm.finalize()


def mask_bytecode(raw: bytes, k0: int, kstep: int) -> bytes:
    out = bytearray(len(raw))
    for i, b in enumerate(raw):
        key_b = (k0 + (i * kstep)) & 0xFF
        out[i] = b ^ key_b
    return bytes(out)


def format_c_array(name: str, data: bytes) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), 12):
        chunk = ", ".join(f"0x{b:02x}u" for b in data[i : i + 12])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="AegisGuard Bytecode VM Compiler")
    parser.add_argument("--out", required=True, help="Output generated C header path")
    parser.add_argument(
        "--seed",
        type=lambda s: int(s, 0),
        default=None,
        help="Optional uint32 seed (defaults to AEGIS_VM_SEED env or random)",
    )
    parser.add_argument(
        "--license-key",
        default="AEGIS-PRO-2026",
        help="Secret license key compiled into hashed VM checks",
    )
    args = parser.parse_args()

    if args.seed is not None:
        seed = args.seed & 0xFFFFFFFF
    elif "AEGIS_VM_SEED" in os.environ:
        seed = int(os.environ["AEGIS_VM_SEED"], 0) & 0xFFFFFFFF
    else:
        seed = int.from_bytes(os.urandom(4), "little")

    rng = random.Random(seed)

    # Generate randomized 1-byte opcode encodings for this build
    byte_pool = list(range(1, 255))
    rng.shuffle(byte_pool)
    opmap = {op: byte_pool[i] for i, op in enumerate(OPCODES)}

    # Rolling mask keys for bytecode arrays
    lic_k0 = rng.randint(17, 240)
    lic_kstep = (rng.randint(1, 120) * 2) + 1
    tok_k0 = rng.randint(17, 240)
    tok_kstep = (rng.randint(1, 120) * 2) + 1

    # Shared session secret for Phase 2/5 token generation (fixed per protocol unless overridden)
    session_secret = 0x7A3E91C4D5B208F1

    key_bytes = args.license_key.encode("utf-8")
    if not (1 <= len(key_bytes) <= 64):
        parser.error("--license-key must be between 1 and 64 UTF-8 bytes (VM interpreter limit)")

    lic_raw = build_verify_license_program(opmap, key_bytes)
    tok_raw = build_attestation_token_program(opmap, session_secret)

    lic_enc = mask_bytecode(lic_raw, lic_k0, lic_kstep)
    tok_enc = mask_bytecode(tok_raw, tok_k0, tok_kstep)

    header = [
        "/* AUTO-GENERATED by protector/bytecode-vm/tools/vm_compiler.py — DO NOT EDIT */",
        "#ifndef AEGIS_VM_GENERATED_H",
        "#define AEGIS_VM_GENERATED_H",
        "",
        "#include <stdint.h>",
        "",
        f"#define AEGIS_VM_BUILD_SEED 0x{seed:08x}u",
        "",
        "/* Per-build randomized 1-byte opcode table */",
        "enum {",
    ]
    for op in OPCODES:
        header.append(f"    VM_OP_{op:<10s} = 0x{opmap[op]:02x}u,")
    header.extend(
        [
            "};",
            "",
            f"#define AEGIS_VM_LIC_K0    0x{lic_k0:02x}u",
            f"#define AEGIS_VM_LIC_KSTEP 0x{lic_kstep:02x}u",
            format_c_array("AEGIS_VM_PROG_VERIFY_LICENSE", lic_enc),
            "",
            f"#define AEGIS_VM_TOK_K0    0x{tok_k0:02x}u",
            f"#define AEGIS_VM_TOK_KSTEP 0x{tok_kstep:02x}u",
            format_c_array("AEGIS_VM_PROG_ATTEST_TOKEN", tok_enc),
            "",
            "#endif /* AEGIS_VM_GENERATED_H */",
            "",
        ]
    )

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header))

    print(
        f"[vm-compiler] Generated {args.out} | seed=0x{seed:08x} | "
        f"opcodes={len(OPCODES)} (randomized) | "
        f"license_prog={len(lic_enc)}B | token_prog={len(tok_enc)}B"
    )


if __name__ == "__main__":
    main()
