# AegisGuard — Linux Anti-Tamper & Kernel Anti-Cheat Lab

An integrated security engineering project combining **binary protection & reverse engineering defense** (*Mini-Denuvo*: runtime anti-tamper, LLVM obfuscation passes, and a custom bytecode VM) with **Ring-0 process protection** (*Mini-Vanguard*: Rust/Aya eBPF LSM hooks, a Linux Kernel Module for VMA inspection, and cryptographic remote attestation) — built and validated end-to-end against a self-authored client-server application inside an isolated Linux VM.

> **Ethical Scope:** All offensive proof-of-concept tools in [`redteam-suite/`](redteam-suite/) are strictly designed for controlled testing against our own target application ([`target-app/`](target-app/)) inside an isolated Linux lab VM. Never run them against third-party software.

---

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

### The 4 Pillars
1. **Target Application ([`target-app/`](target-app/)):** A clean, minimal TCP terminal arena game (C++20 client + Rust/Tokio authoritative server) with sensitive runtime state (`player_hp`, `ammo`, `score`, `is_verified`) and a license verification gate — intentionally free of GUI noise for clean ELF/Ghidra/GDB analysis.
2. **Binary Protector (`protector/` — *Mini-Denuvo*):**
   - Userspace `runtime-guard`: runtime `.text` SHA-256 self-hashing via `dl_iterate_phdr`, software breakpoint scanning (`0xCC` / `BRK`), anti-debug (`TracerPid`/timing), and `GOT`/`PLT` integrity checks against `LD_PRELOAD`.
   - **LLVM Pass:** selective Control Flow Flattening (CFF), opaque predicates, and compile-time string encryption on `annotate("aegis_protect")` functions.
   - **Custom Bytecode VM:** custom ISA interpreter with randomized opcode mapping per build to virtualize critical validation logic.
3. **Kernel Guard (`kernel-guard/` — *Mini-Vanguard*):**
   - **eBPF LSM (`CONFIG_BPF_LSM`) in Rust (`aya`):** kernel hooks (`lsm/ptrace_access_check`, `lsm/file_open`) that block external `ptrace`, `process_vm_readv/writev`, and `/proc/<pid>/mem` access with `-EPERM`, streaming security alerts over a ring buffer to a Rust daemon.
   - **Linux Kernel Module (LKM in C):** traverses `task_struct` / `mm_struct` VMAs (Maple Tree) to detect anonymous executable memory (`RWX` / `VM_EXEC` without backing file) and unauthorized shared libraries.
4. **Remote Attestation & Red Team Suite ([`redteam-suite/`](redteam-suite/)):**
   - Periodic challenge-response attestation tying kernel telemetry, `.text` hash, and VM-computed HMACs back to the Rust server.
   - Controlled attack PoCs (`mem-reader`, `elf-patcher`, `ld-preload-hook`, `shellcode-injector`) to objectively verify every defense layer.

---

## Roadmap Progress

See the full 6-phase engineering roadmap in [`docs/plan.md`](docs/plan.md).

- [x] **Phase 0:** Lima Ubuntu 24.04 lab VM (with BPF LSM enabled), C++20/Rust target app, and baseline Red Team PoCs (`mem-reader`, `elf-patcher`)
- [ ] **Phase 1:** Userspace Anti-Tamper (`runtime-guard`: `.text` SHA-256, breakpoint scan, anti-debug, `LD_PRELOAD` / GOT checks)
- [ ] **Phase 2:** Compiler Obfuscation (LLVM CFF + String Encryption Pass) & Custom Bytecode VM
- [ ] **Phase 3:** Ring-0 Process Protection with eBPF LSM in Rust (`aya`) + Telemetry Daemon
- [ ] **Phase 4:** Linux Kernel Module (LKM) for VMA / Shellcode Injection Inspection
- [ ] **Phase 5:** Cryptographic Remote Attestation (Kernel ↔ Bytecode VM ↔ Server)
- [ ] **Phase 6:** Red vs. Blue Evaluation Matrix, Ghidra Reverse-Engineering Comparison & Threat Model

---

## Repository Layout

```text
aegis-guard/
├── Makefile                  # Host VM orchestration (Lima) & guest Linux build/test targets
├── docs/
│   └── plan.md               # Full 6-phase architecture & roadmap
├── lab/
│   ├── lima.yaml             # Ubuntu 24.04 Linux VM definition (Apple Virtualization.framework / vz)
│   └── setup-vm.sh           # Provisions Clang/LLVM 18, Rust, kernel headers, bpftool, GDB+pwndbg & BPF LSM
├── target-app/
│   ├── client/               # C++20 TCP terminal client (clean ELF baseline)
│   └── server/               # Rust + Tokio authoritative TCP server
└── redteam-suite/
    ├── mem-reader/           # Phase 0 PoC: external memory read/write (/proc/<pid>/mem & process_vm_rw)
    ├── elf-patcher/          # Phase 0 PoC: static ELF .text function patching
    └── test_phase0.sh        # Automated Phase 0 baseline validation script
```

---

## Quick Start (macOS Host → Linux VM)

### 1. Install Lima
```bash
brew install lima
```
*(Or download the official release tarball from [lima-vm/lima](https://github.com/lima-vm/lima/releases) into `~/.local/bin`.)*

### 2. Provision and Boot the Linux Lab VM
Run from the repository root:
```bash
make vm-start
```

Restart the VM once so the updated GRUB boot parameter (`lsm=...,bpf`) activates BPF LSM:
```bash
make vm-restart
make vm-status
```
Verify that `bpf` appears in `/sys/kernel/security/lsm` (e.g., `lockdown,capability,landlock,yama,apparmor,bpf`).

### 3. Build & Validate Phase 0 Inside the VM
```bash
make vm-shell
# Inside the VM (/workspace/aegis-guard):
make build
make test-phase0
```

Or run the server and client interactively in two VM terminals:
```bash
# Terminal 1 — Authoritative Rust server
make run-server

# Terminal 2 — C++20 terminal client
make run-client
```

---

## Phase 0 Baseline Results (Unprotected Target)

| Attack Vector | Tool | Result on Unprotected Binary | Target Defense Phase |
| :--- | :--- | :--- | :--- |
| External Memory Read/Write (`/proc/<pid>/mem`) | `redteam-suite/mem-reader` | **Succeeded** — altered `HP: 100 → 9999` and `SCORE: 0 → 133700` live in memory | Phase 3 (eBPF LSM) |
| Static ELF `.text` Patching (`verify_license_key`) | `redteam-suite/elf-patcher` | **Succeeded** — patched prologue to `mov eax, 1; ret`, bypassing license check and unlocking `+500` VIP bonus | Phase 1 (`.text` Hash) & Phase 2 (LLVM/VM) |
