# Project Plan: AegisGuard — Anti-Tamper & Kernel Anti-Cheat on Linux

An integrated educational security engineering project combining **binary protection and reverse-engineering resistance** (concepts from **Denuvo**) with **kernel-level application security** (concepts from **Riot Vanguard**), built and validated in a controlled environment against a self-authored target application on Linux.

> [!IMPORTANT]
> **Ethical & Safety Scope:** All development and offensive (*Red Team*) testing is performed **exclusively against our own target application** inside an isolated Linux VM — never against third-party software or on the host OS.

---

## 1. Integrated Architecture

The system protects a client-server application/game against static tampering (*patching*), dynamic analysis (*debugging*), code injection, and external memory reading/writing.

```mermaid
flowchart TD
    subgraph Build["Protection Pipeline (Mini-Denuvo)"]
        SRC["Game Source Code (C/C++)"] --> LLVM["LLVM Obfuscation Pass (CFF + Strings)"]
        LLVM --> VMCOMP["Bytecode VM Compiler"]
        VMCOMP --> BIN["Protected Binary (ELF + VM + Anti-Tamper)"]
    end

    subgraph LinuxVM["Isolated Linux VM (Ring 3 + Ring 0)"]
        BIN --> PROC["Protected Process (Ring 3)"]
        PROC -- "Runtime .text Hash & Anti-Debug" --> PROC
        KERNEL["Kernel Guard: eBPF LSM + LKM (Ring 0)"] -- "Blocks ptrace & /proc/pid/mem" --> EXT["External Processes / Cheats"]
        KERNEL -- "VMA & Module Inspection" --> PROC
        PROC <-- "Netlink / ioctl (Telemetry)" --> KERNEL
    end

    subgraph Server["Authoritative Server"]
        SRV["Game Server + Attestation Verifier"]
    end

    PROC <-- "Signed Challenge-Response Heartbeat" --> SRV
```

### The 4 Pillars
1. **Target Application (`target-app`):** A **terminal mini-game (C++20 TCP client)** connected to an **authoritative Rust server**, holding sensitive in-memory state (`player_hp`, `ammo`, `score`, coordinates, session verification) — keeping the ELF binary clean and free of graphics-library noise for Ghidra/GDB analysis and VMA inspection.
2. **Binary Protector (`protector` — *Mini-Denuvo*):**
   - **LLVM Pass** for *Control Flow Flattening* (CFF), opaque predicates, and string encryption.
   - **Custom Bytecode Virtual Machine (VM)** to protect critical functions (e.g., integrity validation and heartbeat token generation).
   - **Runtime Anti-Tamper:** periodic hashing of the `.text` section, *GOT/PLT* verification against `LD_PRELOAD`, software breakpoint detection (`0xCC` / `BRK`), and timing anomaly checks.
3. **Kernel Guard (`kernel-guard` — *Mini-Vanguard*):**
   - **eBPF LSM (`CONFIG_BPF_LSM`) with Rust (`aya`):** Kernel hooks blocking `ptrace`, `/proc/<pid>/mem` access, and unauthorized reads/writes, managed by a **Rust** telemetry daemon.
   - **Linux Kernel Module (LKM in C):** Deep inspection of `task_struct` and `mm_struct` / `vm_area_struct` (VMAs) to detect anonymous executable pages (indicators of *shellcode* or *manual mapping*) and communicate securely with the Rust daemon via Netlink or `/dev/aegis`.
4. **Attestation & Validation Suite (`attestation` + `redteam-suite`):**
   - Cryptographic *challenge-response* protocol ensuring the client cannot simply unload the kernel guard.
   - Controlled offensive tools (memory reader, ELF patcher, `LD_PRELOAD` hook, shellcode injector) + comparative reverse-engineering analysis in **Ghidra** and **GDB**.

---

## 2. Target Repository Layout

```text
aegis-guard/
├── README.md
├── Makefile                     # Orchestrates VM commands, builds, tests, and cleanup
├── lab/
│   ├── lima.yaml                # Linux VM configuration (Ubuntu 24.04) for macOS
│   ├── qemu/                    # Optional scripts to test the LKM on a dedicated QEMU kernel
│   └── setup-vm.sh              # Installs clang/llvm, linux-headers, bpftool, gdb, pwndbg, rustup
├── target-app/
│   ├── client/                  # Terminal TCP client (C++20) with functions annotated for protection
│   └── server/                  # Authoritative TCP server + attestation verifier (Rust)
├── protector/
│   ├── llvm-pass/               # C++ LLVM Pass (Control Flow Flattening + String Encryption)
│   ├── bytecode-vm/             # Bytecode compiler + embedded VM interpreter (C/C++)
│   └── runtime-guard/           # Static anti-tamper library (.text hash, anti-debug, GOT check)
├── kernel-guard/
│   ├── ebpf-lsm/                # eBPF LSM programs in Rust (Aya) blocking ptrace, /proc/pid/mem, process_vm_rw
│   ├── lkm/                     # Linux Kernel Module in C (VMA & task_struct inspection)
│   └── daemon/                  # Userspace Rust agent loading eBPF/LKM and streaming telemetry
├── redteam-suite/
│   ├── mem-reader/              # PoC: external memory read/write (process_vm_readv / /proc/mem)
│   ├── elf-patcher/             # PoC: static byte patching in the .text section
│   ├── ld-preload-hook/         # PoC: hooking via LD_PRELOAD / GOT hijacking
│   └── shellcode-injector/      # PoC: anonymous executable memory allocation (mmap PROT_EXEC)
└── docs/
    ├── plan.md                  # This roadmap
    ├── threat-model.md          # Threat model (protections and known bypasses/limitations)
    └── re-comparison.md         # Ghidra/GDB analysis: baseline vs. protected binary
```

---

## 3. Development Stack (macOS Host → Lima Linux VM)

| Tool / Technology | Role |
| :--- | :--- |
| **Lima (`limactl`)** | Ubuntu 24.04 Linux VM defined in `lab/lima.yaml` (with `CONFIG_BPF_LSM=y` and writable `virtiofs` workspace mount) |
| **QEMU + Dedicated Linux Kernel** | Used in Phase 4 to iterate and debug the LKM with remote GDB in seconds without risking kernel panics in the main VM |
| **Rust (`cargo` + `aya`)** | Authoritative TCP server, security/telemetry daemon, eBPF LSM programs (Aya), and cryptographic attestation protocol |
| **C / C++20 + Clang/LLVM 18+** | Terminal TCP target client (clean ELF binary), LLVM obfuscation pass, bytecode VM, `runtime-guard`, and LKM |
| **Ghidra + GDB (`pwndbg`) + `readelf`** | Reverse engineering and before/after validation of each protection layer |

> [!TIP]
> **Architecture Note (x86_64 vs. ARM64):** The project supports both `x86_64` and `aarch64` Linux guests. LLVM IR, eBPF LSM, and LKM code are architecture-agnostic; architecture-specific assembly details (e.g., `0xCC` vs. `BRK #0`, `rdtsc` vs. `cntvct_el0`) are guarded with `#ifdef __x86_64__ / __aarch64__`.

---

## 4. Full 6-Phase Roadmap

### Phase 0 — Linux Lab (Lima) & Target Application (C++20 Client + Rust Server)
**Goal:** Provision an isolated Ubuntu 24.04 VM with BPF LSM enabled and build an unprotected baseline client-server app to attack and defend.
- **Deliverables:**
  - `lab/lima.yaml` + `lab/setup-vm.sh`: Ubuntu 24.04 VM with `rustup`, `clang`/`llvm-dev`, `bpftool`, `linux-headers`, `gdb` + `pwndbg`, and `lsm=...,bpf` active at boot.
  - `target-app/client` (C++20 TCP terminal game) with in-memory `PlayerState` (`player_hp`, `ammo`, `score`, `is_verified`) and `verify_license_key()`.
  - `target-app/server` (Rust + Tokio): authoritative TCP server managing sessions and reporting desync alerts.
  - Initial `redteam-suite` tools: `mem-reader` (`/proc/<pid>/mem`) and `elf-patcher` (static `.text` patching).
- **Validation Criteria:** Externally modify `player_hp`/`score` in memory and patch a conditional check in the ELF binary to bypass verification.

---

### Phase 1 — Userspace Anti-Tamper (*Mini-Denuvo* Foundation)
**Goal:** Detect static and dynamic tampering directly from inside the protected binary.
- **Deliverables:**
  - `runtime-guard`:
    - Runtime `.text` integrity verification (discovers ELF bounds via `dl_iterate_phdr` and computes SHA-256 at runtime).
    - Software breakpoint detection (scanning for trap opcodes) and `TracerPid` / `ptrace` anti-debug checks.
    - Symbol integrity checks against `LD_PRELOAD` (verifying resolved addresses belong to expected `libc` mappings).
    - Timing anomaly checks to detect single-stepping in a debugger.
- **Validation Criteria:** `elf-patcher`, `ld-preload-hook`, and GDB software breakpoints trigger immediate tamper detection.

---

### Phase 2 — Compiler Obfuscation (LLVM Pass) & Code Virtualization (Bytecode VM)
**Goal:** Significantly raise the bar against static reverse engineering in Ghidra.
- **Deliverables:**
  - **LLVM Pass (`protector/llvm-pass`):**
    - Selectively transforms functions annotated with `__attribute__((annotate("aegis_protect")))`.
    - **String Encryption:** Encrypts string literals at compile time with per-build keys and injects runtime decryption routines.
    - **Control Flow Flattening (CFF):** Converts structured `if/else/loop` blocks into a dispatcher state machine guarded by **opaque predicates**.
  - **Bytecode VM (`protector/bytecode-vm`):**
    - Custom ~15–20 opcode ISA (`VM_LOAD`, `VM_ADD`, `VM_XOR`, `VM_CMP`, `VM_JNZ`, `VM_HASH`, `VM_RET`) with randomized opcode encoding per build.
    - Embedded C interpreter executing critical validation and attestation token generation logic.
- **Validation Criteria:** Compare baseline vs. protected binaries in Ghidra and document cyclomatic complexity growth and decompilation degradation in `docs/re-comparison.md`.

---

### Phase 3 — Ring-0 Process Protection with eBPF LSM in Rust/Aya (*Mini-Vanguard* Foundation)
**Goal:** Prevent external processes at the kernel level from reading, writing, or attaching to the protected process.
- **Deliverables:**
  - Protected PID registration in a **BPF Map** managed by the privileged **Rust** `daemon`.
  - **eBPF LSM** programs written in **Rust (`aya`)** attached to:
    - `lsm/ptrace_access_check`: returns `-EPERM` when unauthorized processes attempt `ptrace` or `process_vm_readv`/`process_vm_writev`.
    - `lsm/file_open`: blocks opening `/proc/<protected_pid>/mem` and `/proc/<protected_pid>/maps` from external processes.
    - `lsm/task_kill` (optional): audits suspicious signals targeting the protected process.
  - Ring buffer (`BPF_MAP_TYPE_RINGBUF`) streaming real-time blocked access alerts (attacker PID, UID, binary, timestamp) to the Rust daemon.
- **Validation Criteria:** Running `mem-reader` or `gdb` against the protected process fails with `EPERM` and emits a structured alert in the daemon.

---

### Phase 4 — Linux Kernel Module (LKM) for Memory & Injection Inspection
**Goal:** Go deeper into Linux kernel internals (beyond eBPF limits) to detect injected code and suspicious memory regions.
- **Deliverables:**
  - **LKM in C (`kernel-guard/lkm`)**, validated first in QEMU and then in the Lima VM:
    - Walks `vm_area_struct` entries (via *Maple Tree* / `vma_iterator` on Linux 6.1+) under `mmap_read_lock`.
    - Detects critical anomalies:
      1. `RWX` memory regions (simultaneously writable and executable).
      2. Executable regions (`VM_EXEC`) **without a backing file** (`vma->vm_file == NULL`) — classic shellcode / manual mapping indicator.
      3. Shared libraries loaded from paths outside an allowlist (e.g., `/tmp/`).
    - Exposes `/dev/aegis` (or *Generic Netlink*) so the daemon can query structured integrity reports.
- **Validation Criteria:** `shellcode-injector` allocates anonymous executable memory in a test process and the LKM detects and reports the exact anomalous VMA address.

---

### Phase 5 — Cryptographic Attestation & Closing the Loop (Kernel ↔ VM ↔ Server)
**Goal:** Bind all layers together so unloading the kernel guard or spoofing the client is caught server-side.
- **Deliverables:**
  - Periodic *challenge-response* protocol (e.g., every 10 seconds):
    1. Server sends a random `nonce`.
    2. Client queries kernel integrity status from the `daemon`/kernel (VMA flags, LSM block counts, module health).
    3. The **Bytecode VM** (Phase 2) combines `nonce + hash(.text) + kernel report + session key` to compute an HMAC/signature.
    4. Server verifies the attestation response and revokes the session if invalid, delayed, or tampered.
- **Validation Criteria:** Unloading the LKM (`rmmod`) or patching the client check causes the server to reject the session on the next cycle.

---

### Phase 6 — Red vs. Blue Evaluation, Threat Model & Final Report
**Goal:** Turn the codebase into a complete, reproducible security engineering showcase.
- **Deliverables:**
  - **Automated Test Matrix:** Runs all 4 `redteam-suite` attacks against (a) unprotected baseline vs. (b) full AegisGuard stack.
  - **Reverse-Engineering Comparison (`docs/re-comparison.md`):** Ghidra CFG/decompilation comparisons and performance overhead measurements.
  - **Honest Threat Model (`docs/threat-model.md`):** Documents remaining bypass vectors (DMA/hardware cheats, hypervisors, pre-boot root compromise, symbolic execution / angr against the VM) to demonstrate realistic security engineering depth.
