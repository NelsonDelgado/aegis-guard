# AegisGuard

AegisGuard is a Linux security lab that pairs binary protection (runtime anti-tamper, LLVM obfuscation passes, and a custom bytecode VM) with Ring-0 process defense (eBPF LSM hooks in Rust/Aya, a Linux Kernel Module for VMA inspection, and remote attestation). Every layer is built and tested against a self-authored client-server application inside isolated Linux VMs, extending through an adversarial Purple Team hardening loop and a QEMU hardware/DMA and hypervisor simulation lab.

> Scope note: The proof-of-concept tools in [`redteam-suite/`](redteam-suite/) are meant only for controlled testing against [`target-app/`](target-app/) inside isolated lab VMs. Never run them against third-party software.

## Architecture

```mermaid
flowchart TD
    subgraph Build["Protection Pipeline (Mini-Denuvo)"]
        SRC["Target Source Code (C++20)"] --> LLVM["LLVM 18 Obfuscation Pass (CFF + String Encryption)"]
        LLVM --> VMCOMP["Bytecode VM Compiler (18 Randomized Opcodes)"]
        VMCOMP --> BIN["Protected Binary (ELF + VM + Runtime-Guard + .text Stamp)"]
    end

    subgraph LinuxVM["Isolated Linux VM (Ring 3 + Ring 0)"]
        BIN --> PROC["Protected Process (Ring 3)"]
        PROC -- "Runtime .text SHA-256, Breakpoints & GOT Checks" --> PROC
        KERNEL["Kernel Guard: eBPF LSM + LKM (Ring 0)"] -- "Blocks ptrace, /proc/pid/mem & SIGSTOP" --> EXT["External Processes / Cheats"]
        KERNEL -- "Maple Tree VMA & Allowlist Inspection" --> PROC
        PROC <-- "Unix Socket / /dev/aegis (Telemetry)" --> KERNEL
    end

    subgraph OutOfBand["Advanced Lab (Phase 7 — QEMU)"]
        DMA["Simulated DMA / Physical RAM Reader & Ring -1 Hypervisor"] -. "Bypass & Detection Tests (IOMMU, CPUID, RDTSC)" .-> LinuxVM
    end

    subgraph Server["Authoritative Server"]
        SRV["Game Server + Attestation Verifier (Rust)"]
    end

    PROC <-- "TCP + Signed Challenge-Response Attestation" --> SRV
```

### Main components

1. Target application ([`target-app/`](target-app/)): A minimal TCP terminal arena game built with a C++20 client and an authoritative Rust/Tokio server. It keeps sensitive runtime state (`player_hp`, `ammo`, `score`, `is_verified`) and a license verification gate in memory, without GUI dependencies, so the ELF binary stays straightforward to inspect in Ghidra and GDB.
2. Binary protector ([`protector/`](protector/), Mini-Denuvo concepts):
   - Userspace `runtime-guard` computes runtime SHA-256 hashes of `.text` via `dl_iterate_phdr`, scans for software breakpoints (`0xCC` / `BRK`), runs direct-syscall `TracerPid` and `CLOCK_MONOTONIC` timing anti-debug checks, and verifies `dlsym`/`dladdr` symbol origins against `LD_PRELOAD`.
   - An LLVM 18 pass (`libAegisObfuscator.so`) applies Control Flow Flattening (CFF), volatile-backed opaque predicates, decoy states, and compile-time string encryption to functions marked with `annotate("aegis_protect")`.
   - A custom 18-opcode bytecode VM executes license verification and integrity MAC logic using per-build randomized opcodes and rolling-key-masked bytecode.
3. Kernel guard ([`kernel-guard/`](kernel-guard/), Mini-Vanguard concepts):
   - eBPF LSM programs (`CONFIG_BPF_LSM`) written in Rust with `aya` attach to `lsm/ptrace_access_check`, `lsm/file_open`, `lsm/task_kill`, and `lsm/bprm_check_security`. They block external `ptrace`, `process_vm_readv`/`writev`, `/proc/<pid>/mem`, `/proc/<pid>/maps`, and external `SIGSTOP` with `-EPERM`, auto-protect target executables synchronously inside `execve()` at `t=0`, and stream alerts over a ring buffer to a privileged Rust daemon enforcing `SO_PEERCRED` on its Unix socket.
   - A Linux Kernel Module (LKM) in C (Phase 4) walks `task_struct` and `mm_struct` Maple Tree VMAs to detect `RWX` pages, anonymous executable memory (`VM_EXEC` with no backing file), `/memfd:` fileless mappings, and unauthorized shared libraries.
4. Attestation, expanded Red Team suite, and hardware/hypervisor lab ([`redteam-suite/`](redteam-suite/)):
   - On-demand challenge-response attestation with server-enforced TTL (Phase 5) binds kernel telemetry, 256-bit `.text` SHA-256 hashes, and VM-computed MACs to the authoritative Rust server.
   - An expanded adversarial suite (Phase 6, `redteam-suite/advanced-bypasses/`) reproduces and hardens five real-world attack vectors: daemon socket spoofing (`SO_PEERCRED`), `TracerPid:0` process-name spoofing, Ring-3 `.so` allowlist evasion (`realpath()`), fileless `memfd_create` + `dlopen` loading, and startup TOCTOU races (`lsm/bprm_check_security`).
   - A QEMU out-of-band lab (Phase 7) simulates physical-RAM DMA attacks and Ring -1 hypervisor introspection alongside IOMMU/PCI audits, `CPUID`/DMI checks, `RDTSC`+`CPUID` VM-exit timing side-channels, and server-side behavioral checks.

## Roadmap

The full eight-phase Linux plan is in [`docs/plan.md`](docs/plan.md). Planned follow-on work (Windows KMDF driver port, Raylib/SDL2 2D/3D arena game, and live telemetry dashboard) is tracked separately in [`docs/part2-roadmap.md`](docs/part2-roadmap.md).

- [x] Phase 0: Lima Ubuntu 24.04 lab VM with BPF LSM enabled, C++20/Rust target app, and baseline Red Team PoCs (`mem-reader`, `elf-patcher`)
- [x] Phase 1: Userspace anti-tamper (`runtime-guard`: `.text` SHA-256, breakpoint scan, anti-debug, `LD_PRELOAD` and GOT checks) + `ld-preload-hook` PoC
- [x] Phase 2: Compiler obfuscation (LLVM 18 CFF, opaque predicates, and string encryption pass) and 18-opcode randomized Bytecode VM
- [x] Phase 3: Ring-0 process protection with eBPF LSM in Rust (`aya`: `ptrace_access_check`, `file_open`, `task_kill`) and real-time RingBuf telemetry daemon
- [x] Phase 4: Linux Kernel Module (LKM) for Maple Tree VMA inspection (`/dev/aegis`), allowlists, and `shellcode-injector` VMA test harness
- [x] Phase 5: Cryptographic remote attestation (kernel telemetry, Bytecode VM MAC, and authoritative Rust server)
- [x] Phase 6: Expanded Red Team bypass suite (`SO_PEERCRED` socket spoofing, `TracerPid:0` name spoofing, Ring-3 `.so` allowlist evasion, `memfd_create` + `dlopen`, startup TOCTOU) and Purple Team hardening (`lsm/bprm_check_security`, `SO_PEERCRED`, `realpath()`, `make test-all`)
- [x] Phase 7: QEMU hardware/DMA physical-RAM simulation (`dma-sim`), virtual Intel VT-d IOMMU/PCIe allowlist audit, Ring -1 hypervisor detection (`hv-detect`: `CPUID`, DMI/ACPI, `RDTSC+CPUID` VM-exit timing), strict server invariants, and final threat model (`docs/threat-model.md`)

## Repository layout

```text
aegis-guard/
├── Makefile                  # Host VM orchestration (Lima) & guest Linux build/test targets
├── docs/
│   ├── plan.md               # Full 8-phase Linux architecture & implementation roadmap
│   ├── part2-roadmap.md      # Post-Phase 7 roadmap (Windows driver, 2D/3D game, live dashboard)
│   ├── re-comparison.md      # Baseline vs. Phase 2 reverse-engineering metrics
│   ├── relatorio_aegisguard.md  # Academic-style report in European Portuguese (v1.0)
│   ├── relatorio_aegisguard.pdf # Exported A4 PDF report (regenerated via `make report-pdf`)
│   ├── threat-model.md          # Phase 7: consolidated Red vs. Blue matrix and residual threat boundaries
│   └── scripts/                 # Academic PDF exporter (WeasyPrint + SVG architecture diagram)
├── lab/
│   ├── lima.yaml                # Ubuntu 24.04 Linux VM definition (Apple Virtualization.framework / vz)
│   ├── qemu/                    # Phase 7 QEMU lab (`build-initramfs.sh`, `run-qemu.sh`, `qemu_ctl.py`)
│   └── setup-vm.sh              # Provisions Clang/LLVM 18, Rust, bpf-linker, kernel headers, bpftool, GDB+pwndbg, QEMU & BPF LSM
├── target-app/
│   ├── client/               # C++20 TCP terminal client (baseline + runtime-guard/LLVM/VM protected builds)
│   └── server/               # Rust + Tokio authoritative TCP server
├── protector/
│   ├── runtime-guard/        # Phase 1 static anti-tamper library + post-link ELF SHA-256 stamper
│   ├── llvm-pass/            # Phase 2 LLVM 18 plugin (Control Flow Flattening, opaque predicates, string encryption)
│   └── bytecode-vm/          # Phase 2 18-opcode randomized Bytecode VM compiler and C interpreter
├── kernel-guard/
│   ├── common/               # Phase 3–6 shared no_std ABI types (RingBuf events & kernel stats)
│   ├── ebpf-lsm/             # Phase 3–6 Rust/Aya eBPF LSM hooks (ptrace_access_check, file_open, task_kill, bprm_check_security)
│   ├── daemon/               # Phases 3–6 privileged Rust daemon (BPF maps, RingBuf alerts, SO_PEERCRED, /dev/aegis VMA scans, ATTEST_REPORT)
│   ├── lkm/                  # Phase 4 C Linux Kernel Module (Maple Tree VMA integrity scanner -> /dev/aegis)
│   └── scripts/              # Kernel BTF struct offset generator (/sys/kernel/btf/vmlinux)
└── redteam-suite/
    ├── mem-reader/           # Phase 0 PoC: external memory read/write (/proc/<pid>/mem & process_vm_rw)
    ├── elf-patcher/          # Phase 0 PoC: static ELF .text function patching
    ├── ld-preload-hook/      # Phase 1 PoC: libc send() interposition via LD_PRELOAD (normal & stealth)
    ├── shellcode-injector/   # Phase 4 benign VMA test harness (RWX, W^X anonymous exec & /tmp library)
    ├── advanced-bypasses/    # Phase 6 Purple Team probes (SO_PEERCRED, legacy guard comparison, memfd_create + dlopen)
    ├── hw-hv-sim/            # Phase 7 QEMU physical-RAM DMA simulator (`dma-sim`) & Ring -1 hypervisor detector (`hv-detect`)
    ├── test_phase0.sh .. test_phase7.sh # Automated regression suites per phase
    ├── test_all.sh           # Consolidated Phases 0–7 validation runner (`make test-all`)
    └── demo_attacks.sh       # Side-by-side Red vs. Blue showcase (15 scenarios: before vs. after defenses)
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
make test-all       # runs Phases 0 through 7 sequentially (or individual make test-phaseN)
make demo           # 15 side-by-side Red vs. Blue scenarios (add --pause via script)
make report-pdf
```

To run the server and client interactively, open two VM terminals:

```bash
# Terminal 1 — Authoritative Rust server
make run-server

# Terminal 2 — C++20 terminal client
make run-client
```

## Validation results (Phases 0 to 7)

Results measured against the unprotected baseline binary (`aegis-client-baseline`) and pre-hardening behaviors versus the full stack (`aegis-client` with hardened `runtime-guard`, LLVM obfuscation pass, Bytecode VM, 4-hook Ring-0 eBPF LSM `aegis-daemon` with `SO_PEERCRED` and IOMMU/PCIe platform audit, Phase 4 LKM `aegis_lkm.ko`, Phase 5 remote attestation, and Phase 7 authoritative server invariants + QEMU out-of-band lab). See [`docs/re-comparison.md`](docs/re-comparison.md) for disassembly metrics and [`docs/threat-model.md`](docs/threat-model.md) for the complete trust-boundary analysis.

| Attack vector or RE check | Tool | Baseline / pre-hardening | Phases 1 to 7 hardened | Remaining boundary |
| :--- | :--- | :--- | :--- | :--- |
| Static ELF `.text` patching (and local re-stamping) | `elf-patcher` + `aegis-stamp` | Succeeded (`+500` VIP bonus unlocked) | Blocked locally (exit 42, `TEXT_HASH`) and rejected server-side if re-stamped (`ERR ATTEST_UNTRUSTED_TEXT_HASH`) | Covered |
| Plaintext secret extraction (`AEGIS-PRO-2026` and banners) | `strings` / Ghidra | Plaintext visible in `.rodata` (3/3 hits) | 0 plaintext hits (LLVM string encryption + VM bytecode) | Covered |
| Static CFG recovery (`can_shoot`, `verify_license_key`) | `objdump` / Ghidra | Simple linear loops (`11` and `36` insns) | Flattened state machines (`76` and `76` insns) + `624`-insn randomized VM (`4/4` VM helpers flattened) | Symbolic execution (`angr`, see `docs/threat-model.md`) |
| `LD_PRELOAD` hooking, `/lib/../../tmp/` traversal & `linux-vdso` spoof | `ld-preload-hook` + `legacy-guard-probe` | Intercepted `send()`; legacy allowlist missed crafted paths | Blocked (exit 42, `LD_PRELOAD\|SYMBOL_HOOK`) via `realpath()` canonicalization and exact vDSO matching | Covered |
| External `/proc/<pid>/mem` and `/proc/<pid>/maps` access | `redteam-suite/mem-reader` | Succeeded (`HP` to `9999`, `SCORE` to `133700`) | Blocked in Ring 0 (`EPERM` via `lsm/file_open` + RingBuf alert) | Covered in software; hardware DMA tested below |
| Startup TOCTOU race (`t=0` before `PROTECT`) | `test_phase6.sh` / `mem-reader` | `/proc/<pid>/mem` opened cleanly at `t=0` | Auto-protected inside `execve()` by `lsm/bprm_check_security` (`AUTO_PROTECTED`, `EPERM` at `t=0`) | Covered |
| `process_vm_readv()`, live `gdb -p`, and `TracerPid:0` name spoofing | `gdb` + `legacy-guard-probe` | Live attach succeeded; renamed `TracerPid:0` fooled legacy `strstr()` | Blocked in Ring 0 (`lsm/ptrace_access_check`) and Ring 3 (`\nTracerPid:` boundary, fail-closed, exit 42) | Covered |
| External `SIGSTOP` process freeze | `kill -STOP` | Succeeded | Blocked in Ring 0 (`EPERM` via `lsm/task_kill` + RingBuf alert) | Covered |
| Anonymous executable memory (`RWX`, `W^X`), `/tmp/` lib & fileless `memfd_create` | `shellcode-injector` + `memfd-probe` | Undetected (runs silently) | Detected in Ring 0 (`RWX\|ANON_EXEC`, `ANON_EXEC`, `UNTRUSTED_PATH`, `MEMFD`) and rejected (`ERR ATTEST_VMA_ANOMALY`) | Covered |
| Daemon socket spoofing (`UNPROTECT` / cross-PID `ATTEST_REPORT`), `rmmod`, replay | `daemon_peercred_probe.py` + `test_phase5.sh` | Legacy `0666` socket accepted unprivileged commands | Rejected by `SO_PEERCRED` (`ERR UNAUTHORIZED_PEER`, `ERR ATTEST_PID_MISMATCH`) and server attestation checks | Root key extraction / BYOVD (`docs/threat-model.md`) |
| Out-of-band physical RAM DMA tamper (QEMU `memory-backend-file` / `xp`) | `hw-hv-sim/dma-sim` | Bypassed Ring 0 with `0` alerts (`HP=9999`, `SCORE=133700`); legacy server accepted `SHOOT` | Server invariants (`AEGIS_STRICT_INVARIANTS=1`) reject `ERR INVARIANT_STATE_DESYNC`, `RATE_LIMIT`, `SPEED_HACK` -> `ERR SESSION_REVOKED` | Hardware FPGA DMA with Fog of War in Part 2 |
| Unmediated PCIe bus & rogue DMA endpoint (`QEMU edu` `1234:11e8`) | QEMU `unsafe` vs. `iommu` profiles | `0` IOMMU groups; rogue endpoint went unnoticed | `PLATFORM_AUDIT` flags `IOMMU_INACTIVE\|UNTRUSTED_PCI_DEVICE` (`ERR ATTEST_PLATFORM_UNSAFE`); virtual Intel VT-d (`2` groups) passes (`OK ATTESTED`) | Spoofed bare-metal PCI IDs (`docs/threat-model.md`) |
| Ring -1 hypervisor & stealth CPUID hiding (`-cpu max,-hypervisor`) | `hw-hv-sim/hv-detect` | Naive `--cpuid-only` returned `CLEAN_OR_NATIVE` (`hv_bit31=0`) | Multi-signal `CPUID` + DMI/ACPI (`BOCHS BXPC`) + `RDTSC+CPUID` timing (`116` cyc native vs. `6,830+` cyc VT-x) exposes stealth (`ERR ATTEST_HYPERVISOR_DETECTED`) | Compensated TSC + spoofed firmware (`docs/threat-model.md`) |
