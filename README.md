# AegisGuard

AegisGuard is a Linux security lab that pairs binary protection (runtime anti-tamper, LLVM obfuscation passes, and a custom bytecode VM) with Ring-0 process defense (eBPF LSM hooks in Rust/Aya, a Linux Kernel Module for VMA inspection, and remote attestation). Every layer is built and tested against a self-authored client-server application inside an isolated Linux VM.

> Scope note: The proof-of-concept tools in [`redteam-suite/`](redteam-suite/) are meant only for controlled testing against [`target-app/`](target-app/) inside the lab VM. Never run them against third-party software.

## Architecture

```mermaid
flowchart TD
    subgraph Build["Protection Pipeline (Mini-Denuvo)"]
        SRC["Target Source Code (C++20)"] --> LLVM["LLVM Obfuscation Pass (CFF + String Encryption)"]
        LLVM --> VMCOMP["Bytecode VM Compiler"]
        VMCOMP --> BIN["Protected Binary (ELF + VM + Anti-Tamper)"]
    end

    subgraph LinuxVM["Isolated Linux VM (Ring 3 + Ring 0)"]
        BIN --> PROC["Protected Process (Ring 3)"]
        PROC -- "Runtime .text SHA-256 & Anti-Debug" --> PROC
        KERNEL["Kernel Guard: eBPF LSM + LKM (Ring 0)"] -- "Blocks ptrace & /proc/pid/mem" --> EXT["External Processes / Cheats"]
        KERNEL -- "VMA & Module Inspection" --> PROC
        PROC <-- "Netlink / ioctl (Telemetry)" --> KERNEL
    end

    subgraph Server["Authoritative Server"]
        SRV["Game Server + Attestation Verifier (Rust)"]
    end

    PROC <-- "Signed Challenge-Response Heartbeat" --> SRV
```

### Main components

1. Target application ([`target-app/`](target-app/)): A minimal TCP terminal arena game built with a C++20 client and an authoritative Rust/Tokio server. It keeps sensitive runtime state (`player_hp`, `ammo`, `score`, `is_verified`) and a license verification gate in memory, without GUI dependencies, so the ELF binary stays straightforward to inspect in Ghidra and GDB.
2. Binary protector (`protector/`, Mini-Denuvo concepts):
   - Userspace `runtime-guard` computes runtime SHA-256 hashes of `.text` via `dl_iterate_phdr`, scans for software breakpoints (`0xCC` / `BRK`), runs anti-debug checks (`TracerPid` and timing), and verifies `GOT`/`PLT` integrity against `LD_PRELOAD`.
   - An LLVM pass applies Control Flow Flattening (CFF), opaque predicates, and compile-time string encryption to functions marked with `annotate("aegis_protect")`.
   - A custom bytecode VM executes critical validation logic on a small ISA whose opcode map is randomized on each build.
3. Kernel guard (`kernel-guard/`, Mini-Vanguard concepts):
   - eBPF LSM programs (`CONFIG_BPF_LSM`) written in Rust with `aya` attach to `lsm/ptrace_access_check` and `lsm/file_open`. They block external `ptrace`, `process_vm_readv`/`writev`, and `/proc/<pid>/mem` access with `-EPERM`, and send blocked-access alerts to a Rust daemon through a ring buffer.
   - A Linux Kernel Module (LKM) in C walks `task_struct` and `mm_struct` Maple Tree VMAs to spot `RWX` pages, anonymous executable memory (`VM_EXEC` with no backing file), and unauthorized shared libraries.
4. Attestation and Red Team suite ([`redteam-suite/`](redteam-suite/)):
   - Periodic challenge-response attestation binds kernel telemetry, the runtime `.text` hash, and VM-computed HMACs to the Rust server.
   - Controlled attack tools (`mem-reader`, `elf-patcher`, `ld-preload-hook`, and `shellcode-injector`) test each defense layer against the target binary.

## Roadmap

The full six-phase plan is in [`docs/plan.md`](docs/plan.md).

- [x] Phase 0: Lima Ubuntu 24.04 lab VM with BPF LSM enabled, C++20/Rust target app, and baseline Red Team PoCs (`mem-reader`, `elf-patcher`)
- [x] Phase 1: Userspace anti-tamper (`runtime-guard`: `.text` SHA-256, breakpoint scan, anti-debug, `LD_PRELOAD` and GOT checks) + `ld-preload-hook` PoC
- [x] Phase 2: Compiler obfuscation (LLVM 18 CFF, opaque predicates, and string encryption pass) and 18-opcode randomized Bytecode VM
- [x] Phase 3: Ring-0 process protection with eBPF LSM in Rust (`aya`: `ptrace_access_check`, `file_open`, `task_kill`) and real-time RingBuf telemetry daemon
- [ ] Phase 4: Linux Kernel Module (LKM) for VMA and shellcode injection inspection
- [ ] Phase 5: Cryptographic remote attestation (kernel, bytecode VM, and server)
- [ ] Phase 6: Red vs. Blue evaluation matrix, Ghidra reverse-engineering comparison, and threat model

## Repository layout

```text
aegis-guard/
├── Makefile                  # Host VM orchestration (Lima) & guest Linux build/test targets
├── docs/
│   ├── plan.md               # Full 6-phase architecture & roadmap
│   └── re-comparison.md      # Baseline vs. Phase 2 reverse-engineering metrics
├── lab/
│   ├── lima.yaml             # Ubuntu 24.04 Linux VM definition (Apple Virtualization.framework / vz)
│   └── setup-vm.sh           # Provisions Clang/LLVM 18, Rust, kernel headers, bpftool, GDB+pwndbg & BPF LSM
├── target-app/
│   ├── client/               # C++20 TCP terminal client (baseline + runtime-guard/LLVM/VM protected builds)
│   └── server/               # Rust + Tokio authoritative TCP server
├── protector/
│   ├── runtime-guard/        # Phase 1 static anti-tamper library + post-link ELF SHA-256 stamper
│   ├── llvm-pass/            # Phase 2 LLVM 18 plugin (Control Flow Flattening, opaque predicates, string encryption)
│   └── bytecode-vm/          # Phase 2 18-opcode randomized Bytecode VM compiler and C interpreter
├── kernel-guard/
│   ├── common/               # Phase 3 shared no_std ABI types (RingBuf events & kernel stats)
│   ├── ebpf-lsm/             # Phase 3 Rust/Aya eBPF LSM hooks (ptrace_access_check, file_open, task_kill)
│   ├── daemon/               # Phase 3 privileged Rust daemon (BPF maps, RingBuf alerts, Unix control socket)
│   └── scripts/              # Kernel BTF struct offset generator (/sys/kernel/btf/vmlinux)
└── redteam-suite/
    ├── mem-reader/           # Phase 0 PoC: external memory read/write (/proc/<pid>/mem & process_vm_rw)
    ├── elf-patcher/          # Phase 0 PoC: static ELF .text function patching
    ├── ld-preload-hook/      # Phase 1 PoC: libc send() interposition via LD_PRELOAD (normal & stealth)
    ├── test_phase0.sh        # Automated Phase 0 baseline validation script
    ├── test_phase1.sh        # Automated Phase 1 runtime-guard validation script
    ├── test_phase2.sh        # Automated Phase 2 LLVM pass and Bytecode VM validation script
    └── test_phase3.sh        # Automated Phase 3 Ring-0 eBPF LSM validation script
```

## Quick start (macOS host to Linux VM)

### 1. Install Lima

```bash
brew install lima
```

You can also unpack the official release tarball from [lima-vm/lima](https://github.com/lima-vm/lima/releases) into `~/.local/bin`.

### 2. Provision and boot the Linux VM

Run from the repository root:

```bash
make vm-start
```

Restart the VM once so the updated GRUB boot parameter (`lsm=...,bpf`) activates BPF LSM:

```bash
make vm-restart
make vm-status
```

Check that `bpf` appears in `/sys/kernel/security/lsm` (for example, `lockdown,capability,landlock,yama,apparmor,bpf`).

### 3. Build and run validation inside the VM

```bash
make vm-shell
# Inside the VM (/workspace/aegis-guard):
make build
make test-phase0
make test-phase1
make test-phase2
make test-phase3
```

To run the server and client interactively, open two VM terminals:

```bash
# Terminal 1 — Authoritative Rust server
make run-server

# Terminal 2 — C++20 terminal client
make run-client
```

## Validation results (Phases 0 to 3)

Results measured against the unprotected baseline binary (`aegis-client-baseline`) versus the protected stack (`aegis-client` with `runtime-guard`, LLVM obfuscation pass, Bytecode VM, and Ring-0 eBPF LSM `aegis-daemon`). See [`docs/re-comparison.md`](docs/re-comparison.md) for disassembly and string metrics.

| Attack vector or RE check | Tool | Unprotected baseline | Phases 1 to 3 protected | Remaining defense phase |
| :--- | :--- | :--- | :--- | :--- |
| Static ELF `.text` patching (`verify_license_key`) | `redteam-suite/elf-patcher` | Succeeded (`+500` VIP bonus unlocked) | Blocked (exit 42, `TEXT_HASH`) | Covered |
| Plaintext secret extraction (`AEGIS-PRO-2026` and banners) | `strings` / Ghidra | Plaintext visible in `.rodata` (3/3 hits) | 0 plaintext hits (LLVM string encryption + VM bytecode) | Covered |
| Static CFG recovery (`can_shoot`, `verify_license_key`) | `objdump` / Ghidra | Simple linear loops (`11` and `36` insns) | Flattened state machines (`75` and `78` insns) + `632`-insn randomized VM | Covered |
| `LD_PRELOAD` and libc `send()` hooking (normal and stealth) | `redteam-suite/ld-preload-hook` | Succeeded (intercepted outbound TCP) | Blocked (exit 42, `LD_PRELOAD` and `SYMBOL_HOOK`) | Phase 4 (LKM allowlist) |
| External `/proc/<pid>/mem` and `/proc/<pid>/maps` access | `redteam-suite/mem-reader` | Succeeded (`HP` to `9999`, `SCORE` to `133700`) | Blocked in Ring 0 (`EPERM` via `lsm/file_open` + RingBuf alert) | Covered |
| `process_vm_readv()` and live `gdb -p` attach | `process_vm_readv` / `gdb -p` | Succeeded | Blocked in Ring 0 (`EPERM` via `lsm/ptrace_access_check` + RingBuf alert) | Covered |
| External `SIGSTOP` process freeze | `kill -STOP` | Succeeded | Blocked in Ring 0 (`EPERM` via `lsm/task_kill` + RingBuf alert) | Covered |
