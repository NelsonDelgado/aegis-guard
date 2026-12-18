# Reverse engineering comparison: baseline vs. Phase 2 protected binary

This document compares the unprotected Phase 0 ELF binary (`target-app/client/aegis-client-baseline`) against the Phase 1 and Phase 2 protected build (`target-app/client/aegis-client`) compiled with Clang/LLVM 18.1.3 on Ubuntu 24.04 (`x86_64`).

## Build differences

Both binaries are built from the same `target-app/client/src/main.cpp` source file:

- `aegis-client-baseline`: compiled with `clang++ -std=c++20 -O1 -g -fno-inline`. No anti-tamper, no compiler obfuscation, and no bytecode virtualization.
- `aegis-client`: compiled with `-DAEGIS_ENABLE_RUNTIME_GUARD`, `-DAEGIS_ENABLE_BYTECODE_VM`, and `-fpass-plugin=protector/llvm-pass/libAegisObfuscator.so`, linked with `libaegis_vm.a` and `libruntime_guard.a`, then sealed with `aegis-stamp`.

## String visibility (`strings`)

| Literal string | `aegis-client-baseline` | `aegis-client` (Phase 2) | Protection mechanism |
| :--- | :--- | :--- | :--- |
| `AEGIS-PRO-2026` | 1 hit in `.rodata` | 0 hits | Removed from C++ code; verified via 128-bit hashed accumulators inside masked VM bytecode (`203` bytes) |
| `AEGIS-PROTECTED-SESSION-V2` | 1 hit in `.rodata` | 0 hits | Encrypted by `AegisObfuscator` with a per-build rolling key and decrypted onto a stack buffer at runtime |
| `AEGIS-VIP-VAULT-VERIFIED` | 1 hit in `.rodata` | 0 hits | Encrypted by `AegisObfuscator` with a per-build rolling key and decrypted onto a stack buffer at runtime |

## Control flow and instruction growth (`objdump -d`)

| Function | Baseline instructions | Protected instructions | Baseline branches/cmovs | Protected branches/cmovs | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `can_shoot()` | 11 | 74 | 3 | 20 | Flattened into a randomized 32-bit state dispatcher with two decoy states and volatile-backed opaque predicates |
| `verify_license_key()` | 36 | 77 | 8 | 17 | Flattened wrapper delegating key checks to `aegis_vm_verify_license()` and `aegis_vm_exec()` |
| `print_protected_banner()` | 7 | 38 | 2 | 2 | Allocates stack buffers and invokes `__aegis_decrypt_str()` on encrypted `.rodata` blobs |
| `aegis_vm_exec()` | N/A | 624 | N/A | N/A | Custom 18-opcode register VM executing rolling-key-masked bytecode (`4/4` annotated VM helpers flattened) |

The total `.text` section size of `aegis-client` grew from `19872` bytes (Phase 1 only) to `24240` bytes (Phase 1 + Phase 2, adding `4368` bytes for obfuscated control flow, string decryptor, and Bytecode VM), and to `32608` bytes in the current Phase 5 build (`baseline_traps=33`, adding the remote attestation client, 256-bit hash folding, and full CFF across all 4 annotated VM helpers).

## What changes in Ghidra

1. In `aegis-client-baseline`, opening `verify_license_key` in Ghidra shows a short `while` loop comparing each byte directly against the plaintext string `"AEGIS-PRO-2026"`. Opening `can_shoot` shows four sequential null and range checks.
2. In `aegis-client`, `can_shoot` decompiles into a `while (true)` loop over a `switch` on randomized 32-bit integers, with every state transition gated by `((__aegis_opaque_seed * (__aegis_opaque_seed + 1)) & 1) == 0` and unreachable decoy cases.
3. In `aegis-client`, `verify_license_key` no longer contains any license string or character comparison. The real logic sits inside a `203`-byte masked array interpreted by `aegis_vm_exec()`, whose 18 opcode values change on every build.

## How to reproduce and inspect in Ghidra

Inside the Lima VM:

```bash
make build
make test-phase2
objdump -d --disassemble=can_shoot target-app/client/aegis-client-baseline
objdump -d --disassemble=can_shoot target-app/client/aegis-client
objdump -d --disassemble=verify_license_key target-app/client/aegis-client
```

To inspect both binaries side by side in Ghidra, copy `target-app/client/aegis-client-baseline` and `target-app/client/aegis-client` into the same Ghidra project and compare the Function Graph and Decompiler views for `can_shoot`, `verify_license_key`, `print_protected_banner`, and `aegis_vm_exec`.
