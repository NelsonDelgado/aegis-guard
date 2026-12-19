# AegisGuard implementation plan

AegisGuard is an educational Linux security engineering project combining binary protection and reverse-engineering resistance (concepts from Denuvo) with Ring-0 process protection (concepts from Riot Vanguard). Every defense and attack is built and tested against a self-authored client-server application inside isolated Linux VMs.

> [!IMPORTANT]
> Scope note: All development and offensive Red Team testing runs exclusively against our own target application inside isolated lab VMs (Lima and QEMU), never against third-party software or on the host OS.

## 1. Integrated architecture

The system protects a terminal TCP client-server game against static patching, dynamic debugging, shared-library hooking, code injection, external memory access, and simulated out-of-band threats.

```mermaid
flowchart TD
    subgraph Build["Protection Pipeline (Mini-Denuvo)"]
        SRC["Target Source Code (C++20)"] --> LLVM["LLVM 18 Obfuscation Pass (CFF + Strings)"]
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

### The four pillars

1. Target application (`target-app/`): A minimal TCP terminal arena game (C++20 client and authoritative Rust/Tokio server) holding sensitive runtime state (`player_hp`, `ammo`, `score`, `is_verified`) and a license gate. Staying in the terminal keeps the ELF binary free of graphics-library noise for Ghidra, GDB, and VMA inspection.
2. Binary protector (`protector/`, Mini-Denuvo concepts):
   - Static `runtime-guard` library and `aegis-stamp` post-link tool for runtime `.text` SHA-256 verification via `dl_iterate_phdr`, trap-opcode breakpoint scanning (`0xCC` / `BRK`), direct-syscall `TracerPid` and `CLOCK_MONOTONIC` timing anti-debug checks, and `dlsym`/`dladdr` symbol verification against `LD_PRELOAD`.
   - LLVM 18 obfuscation pass (`libAegisObfuscator.so`) applying compile-time string encryption, Control Flow Flattening (CFF), decoy states, and volatile-backed opaque predicates to functions marked with `annotate("aegis_protect")`.
   - Custom 18-opcode register bytecode VM (`libaegis_vm.a`) with per-build randomized opcode encoding and rolling-key bytecode masking.
3. Kernel guard (`kernel-guard/`, Mini-Vanguard concepts):
   - eBPF LSM programs (`CONFIG_BPF_LSM`) written in Rust with `aya` attached to `lsm/ptrace_access_check`, `lsm/file_open`, `lsm/task_kill`, and `lsm/bprm_check_security`, managed by a privileged Rust daemon with real-time `BPF_MAP_TYPE_RINGBUF` alerts and a `SO_PEERCRED`-authenticated Unix control socket.
   - Linux Kernel Module (LKM in C) walking `task_struct` and `mm_struct` Maple Tree VMAs to detect `RWX` mappings, anonymous executable pages, `/memfd:` fileless libraries, and shared libraries loaded outside trusted paths.
4. Attestation and expanded Red Team suite (`redteam-suite/`):
   - On-demand challenge-response attestation with server-enforced TTL binding kernel telemetry, 256-bit `.text` SHA-256 digests, and VM-computed MACs to the authoritative Rust server.
   - Controlled Red Team tools covering both blocked baseline attacks and advanced bypass attempts (followed by concrete mitigations), extending into simulated DMA/hardware and hypervisor labs under QEMU.

## 2. Repository layout

```text
aegis-guard/
├── README.md
├── Makefile                         # Host VM orchestration (Lima) & guest Linux build/test targets
├── lab/
│   ├── lima.yaml                    # Ubuntu 24.04 Linux VM definition (Apple Virtualization.framework / vz)
│   ├── qemu/                        # Dedicated QEMU lab for Phase 7 DMA/hypervisor tests (planned)
│   └── setup-vm.sh                  # Installs clang/llvm 18, rustup, bpf-linker, headers, bpftool, gdb + pwndbg
├── target-app/
│   ├── client/                      # C++20 TCP client (aegis-client-baseline + protected aegis-client)
│   └── server/                      # Authoritative Rust + Tokio TCP server & attestation verifier
├── protector/
│   ├── runtime-guard/               # Phase 1: static anti-tamper library + aegis-stamp post-link tool
│   ├── llvm-pass/                   # Phase 2: LLVM 18 plugin (CFF + opaque predicates + string encryption)
│   └── bytecode-vm/                 # Phase 2: 18-opcode randomized VM compiler + embedded C interpreter
├── kernel-guard/
│   ├── common/                      # Phases 3–6: shared no_std ABI types (RingBuf events & kernel stats)
│   ├── ebpf-lsm/                    # Phases 3–6: Rust/Aya eBPF LSM hooks (ptrace, file_open, task_kill, bprm_check_security)
│   ├── daemon/                      # Phases 3–6: privileged Rust daemon (BPF maps, RingBuf alerts, SO_PEERCRED, LKM scans, ATTEST_REPORT)
│   ├── lkm/                         # Phase 4: Linux Kernel Module in C (Maple Tree VMA scanner -> /dev/aegis)
│   └── scripts/                     # BTF struct offset generator (/sys/kernel/btf/vmlinux)
├── redteam-suite/
│   ├── mem-reader/                  # Phase 0: external memory read/write (/proc/<pid>/mem & process_vm_rw)
│   ├── elf-patcher/                 # Phase 0: static ELF .text function patching
│   ├── ld-preload-hook/             # Phase 1: libc send() hooking (normal & stealth env-wipe)
│   ├── shellcode-injector/          # Phase 4: RWX, W^X anonymous exec & /tmp untrusted library harness
│   ├── advanced-bypasses/           # Phase 6: SO_PEERCRED probe, legacy guard comparison probe & memfd_create + dlopen harness
│   ├── test_phase0.sh .. test_phase6.sh # Automated regression suites per phase
│   ├── test_all.sh                  # Consolidated Phases 0–6 validation matrix (`make test-all`)
│   ├── demo_attacks.sh              # Side-by-side Red vs. Blue showcase (12 scenarios, `make demo`)
│   └── hw-hv-sim/                   # Phase 7 (planned): QEMU physical-RAM DMA reader & hypervisor timing lab
└── docs/
    ├── plan.md                      # This roadmap
    ├── part2-roadmap.md             # Post-Phase 7 roadmap (Windows driver, 2D/3D game, dashboard)
    ├── re-comparison.md             # Baseline vs. protected reverse-engineering comparison
    ├── relatorio_aegisguard.md      # Living academic-style report in European Portuguese (updated every phase)
    ├── relatorio_aegisguard.pdf     # Generated A4 PDF report (`make report-pdf`)
    ├── scripts/export_pdf.py        # Academic PDF exporter (WeasyPrint + SVG diagram)
    └── threat-model.md              # Phase 7 (planned): Red vs. Blue matrix and remaining threat boundaries
```

## 3. Development stack (macOS host to Linux VM)

| Tool or technology | Role |
| :--- | :--- |
| Lima (`limactl`) | Ubuntu 24.04 Linux VM (`x86_64` or `aarch64`) in `lab/lima.yaml` with `CONFIG_BPF_LSM=y` and writable `virtiofs` mount (Phases 0–6) |
| QEMU and dedicated Linux kernel | Planned for Phase 7 out-of-band physical-RAM DMA and Ring -1 hypervisor experiments |
| Rust (`cargo`, `aya`, `bpf-linker`) | Authoritative TCP server, privileged telemetry daemon, eBPF LSM hooks, and attestation protocol |
| C / C++20 and Clang/LLVM 18 | Target client, LLVM 18 obfuscation pass plugin, custom bytecode VM, `runtime-guard`, and LKM |
| Ghidra, GDB (`pwndbg`), `objdump`, `readelf` | Reverse engineering and before/after validation across each defense layer |

> [!TIP]
> Architecture note: The project supports both `x86_64` and `aarch64` Linux guests. LLVM IR, eBPF LSM, and LKM code are architecture-agnostic, while architecture-specific primitives (`0xCC` vs. `BRK #0`, `rdtsc` vs. `cntvct_el0`, `cpuid`) use `#ifdef __x86_64__ / __aarch64__` guards.

## 4. Full 8-phase roadmap

> [!NOTE]
> Showcase and report requirements: Every phase and attack scenario from Phase 0 through Phase 7 must be added to `redteam-suite/demo_attacks.sh` (`make demo` / `--pause`) with a live `[BEFORE]` run showing the attack succeeding, an `[AFTER]` run showing the defense blocking or detecting it, and a `[WHY]` explanation of the underlying mechanism. After each completed phase, update the living Portuguese academic report in `docs/relatorio_aegisguard.md` with both accessible plain-language explanations and full technical results.

### Phase 0 (Done): Linux lab (Lima) and unprotected target application

Goal: Provision an isolated Ubuntu 24.04 VM with BPF LSM active and build a clean baseline client-server app to attack and defend.

Delivered and validated (`make test-phase0`):
- `lab/lima.yaml` and `lab/setup-vm.sh`: Ubuntu 24.04 VM running kernel `6.8.0-155-generic` with `lockdown,capability,landlock,yama,apparmor,bpf` active, Clang/LLVM `18.1.3`, Rust `1.100.1` (+ nightly and `bpf-linker 0.13.0`), GDB `15.1` + `pwndbg`, `bpftool v7.4.0`, and kernel headers.
- `target-app/client` (`aegis-client-baseline`) and `target-app/server`: TCP terminal game with in-memory `PlayerState` (`player_hp`, `ammo`, `score`, `is_verified`) and server-side desync logging.
- `redteam-suite/mem-reader` and `redteam-suite/elf-patcher`: proved external `/proc/<pid>/mem` writes (`HP: 100 -> 9999`, `SCORE: 0 -> 133700`) and 6-byte static `.text` patching (`mov eax, 1; ret`) trivially compromise the baseline binary.

### Phase 1 (Done): Userspace anti-tamper (Mini-Denuvo foundation)

Goal: Detect static patching, shared-library hooking, and debugger breakpoints directly inside the protected binary.

Delivered and validated (`make test-phase1`):
- `protector/runtime-guard` (`libruntime_guard.a`) and `aegis-stamp`:
  - Post-link `.text` SHA-256 sealing stored in `.rodata` and verified at runtime via `dl_iterate_phdr` (ASLR/PIE-safe).
  - Software breakpoint detection combining critical function prologue inspection and `.text` trap-opcode delta against the sealed baseline (`12` legitimate `0xCC` bytes -> `13` under GDB).
  - Direct-syscall `/proc/self/status` `TracerPid` checks and `CLOCK_MONOTONIC` timing anomaly detection.
  - `LD_PRELOAD`, untrusted shared-object (`dl_iterate_phdr`), and `dlsym`/`dladdr` symbol-origin verification for `send`, `recv`, `strcmp`, `strncmp`, and `memcmp`.
- `redteam-suite/ld-preload-hook`: intercepts libc `send()` in both normal and stealth env-wipe (`AEGIS_HOOK_UNSET_ENV=1`) modes; blocked with exit `42` (`LD_PRELOAD|SYMBOL_HOOK`).

### Phase 2 (Done): Compiler obfuscation (LLVM 18 pass) and Bytecode VM

Goal: Raise the static reverse-engineering bar in Ghidra through compiler-level transformations and code virtualization.

Delivered and validated (`make test-phase2` and `docs/re-comparison.md`):
- `protector/llvm-pass/libAegisObfuscator.so`: LLVM 18 New Pass Manager plugin targeting `annotate("aegis_protect")` functions:
  - Compile-time string encryption with per-build rolling keys and stack-buffer runtime decryption (`0/3` plaintext string hits in `strings aegis-client`).
  - Control Flow Flattening with randomized 32-bit state IDs, decoy states, and volatile-backed opaque predicates `((x * (x + 1)) & 1) == 0` (`can_shoot`: `11 -> 74` instructions, `3 -> 20` branches/cmovs).
- `protector/bytecode-vm`: 18-opcode register VM (`aegis_vm_exec`, `624` instructions; `4/4` annotated VM helpers flattened) compiled with `vm_compiler.py` using per-build randomized opcodes (`18/18` opcodes change per seed) and masked bytecode for license verification (`203` bytes) and Phase 5 attestation MAC computation (`103` bytes).

### Phase 3 (Done): Ring-0 process protection with eBPF LSM in Rust/Aya (Mini-Vanguard foundation)

Goal: Block external processes in Ring 0 from attaching to or reading/writing the protected process.

Delivered and validated (`make test-phase3`):
- `kernel-guard/scripts/gen_btf_offsets.sh`: extracts exact struct offsets (`task_struct`, `file`, `dentry`, `super_block`) from `/sys/kernel/btf/vmlinux`.
- `kernel-guard/common` and `kernel-guard/ebpf-lsm`: 3 Rust/Aya eBPF LSM hooks (`lsm/ptrace_access_check`, `lsm/file_open`, `lsm/task_kill`) blocking `mem-reader`, `/proc/<pid>/mem`, `/proc/<pid>/maps`, `process_vm_readv()`, `gdb -p`, and external `SIGSTOP` with `-EPERM` while streaming events over `BPF_MAP_TYPE_RINGBUF`.
- `kernel-guard/daemon`: privileged Rust/Tokio daemon loading BTF hooks, managing `PROTECTED_PIDS`/`ALLOWED_PIDS`, printing real-time RingBuf alerts, and exposing a Unix control/telemetry socket (`PROTECT`, `UNPROTECT`, `STATS`, `PING`).

### Phase 4 (Done): Linux Kernel Module (LKM) for VMA and injection inspection

Goal: Inspect kernel memory structures beyond eBPF limits to detect code injection and suspicious memory mappings.

Delivered and validated (`make test-phase4` and Scenario 6 of `make demo`):
- `kernel-guard/lkm` (`aegis_lkm.ko` in C, validated on kernel `6.8.0-155-generic`):
  - Walks `vm_area_struct` entries via Linux 6.1+ Maple Tree (`VMA_ITERATOR` / `for_each_vma`) under `mmap_read_lock_killable`, pinning `mm->exe_file` safely via `get_file_rcu`/`fput` and filtering kernel special mappings (`[vdso]`) via `vma->vm_ops`.
  - Detects `RWX` regions (`VM_WRITE | VM_EXEC`), anonymous executable regions (`VM_EXEC` with `vm_file == NULL`, catching both `RWX` and `W^X` `mmap(RW) -> mprotect(RX)`), `/memfd:` fileless mappings, `(deleted)` mappings, and executable shared libraries outside trusted directories (`/lib/`, `/usr/lib/`, `/lib64/`, `/usr/lib64/`, `/usr/libexec/`).
  - Exposes `/dev/aegis` (mode `0600`, enforcing `CAP_SYS_ADMIN`/`CAP_SYS_PTRACE`, `AEGIS_IOC_VERSION` and `AEGIS_IOC_SCAN_VMA` over `kvzalloc`-backed `9016`-byte requests), wired into `aegis-daemon` via `LKM_STATUS` and `VMA_SCAN <pid>` commands.
- `redteam-suite/shellcode-injector`: benign self-contained VMA test harness (`--mode rwx`, `--mode wx`, `--mode untrusted-lib`) proving zero false positives on clean `aegis-client` (`38` VMAs, `7` exec) and exact address/path detection on every anomalous VMA.

### Phase 5 (Done): Cryptographic remote attestation (Kernel <-> Bytecode VM <-> Server)

Goal: Close the trust loop so unloading the kernel guard, killing the daemon, or patching and re-stamping userspace checks is caught server-side.

Delivered and validated (`make test-phase5` and Scenario 7 of `make demo`):
- `kernel-guard/daemon` (`ATTEST_REPORT <pid> <nonce>`): verifies eBPF LSM activity, `PROTECTED_PIDS` membership, `/dev/aegis` LKM presence, and live Maple Tree `VMA_SCAN` cleanliness, signing `(nonce, pid, kernel_flags)` with a keyed kernel attestation MAC.
- `target-app/client` (`--daemon-sock`, `--attest`, `--print-text-hash`, interactive `attest`): performs `CHALLENGE` -> `runtime-guard` `.text` SHA-256 -> daemon `ATTEST_REPORT` -> Phase 2 Bytecode VM `aegis_vm_compute_token()` -> `ATTEST`.
- `target-app/server` (`AEGIS_REQUIRE_ATTESTATION=1`, `AEGIS_ALLOWED_TEXT_HASHES`, `AEGIS_ATTEST_TTL_SECS`): issues single-use `/dev/urandom` 64-bit nonces (blocking replay), verifies both `kernel_mac` and `vm_mac`, validates all kernel health bits and the `.text` SHA-256 build allowlist, and revokes sessions on mismatch, unloaded LKM, unreachable daemon, or expiration.

### Phase 6 (Done): Expanded Red Team suite and Purple Team hardening loop

Goal: Go beyond happy-path tests by reproducing real adversarial bypasses discovered during pre-Phase 6 auditing (plus fileless loading and startup races), then implementing and re-verifying concrete Purple Team mitigations for every bypass inside the software threat boundary.

Delivered and validated (`make test-phase6`, `make test-all`, and Scenarios 8–12 of `make demo`):
- `redteam-suite/advanced-bypasses/` (`daemon_peercred_probe.py`, `legacy-guard-probe`, `memfd-probe`) and `redteam-suite/test_phase6.sh`:
  1. Unauthenticated daemon control socket bypass (audit finding #1): reproduced unprivileged `UNPROTECT`, `VMA_SCAN`, and cross-PID `ATTEST_REPORT` against `--insecure-legacy-socket`, then hardened `aegis-daemon` by default with Linux `SO_PEERCRED` (`peer_uid == 0` required for admin commands -> `ERR UNAUTHORIZED_PEER`; `peer_pid == target_pid || peer_uid == 0` for `ATTEST_REPORT` -> `ERR ATTEST_PID_MISMATCH`), preserving non-root self-attestation.
  2. Ring-3 `TracerPid:0` process-name spoofing (audit finding #4): reproduced GDB bypass by renaming `legacy-guard-probe` to `TracerPid:0` (`Name:\tTracerPid:0` on line 1 fooled `strstr()`), then hardened `aegis_guard_check_debugger()` with start-of-line boundary matching (`buf` start or `\n`), full `EINTR`-safe `SYS_read` loop, and fail-closed error handling (exit `42`, `DEBUGGER`).
  3. Ring-3 shared-library allowlist evasion (audit finding #5): reproduced bypasses with `/lib/../../tmp/..._libc.so` and `/tmp/..._linux-vdso.so_libc.so` (plus `AEGIS_HOOK_UNSET_ENV=1`) against `legacy-guard-probe`, then hardened `runtime_guard.c` with `realpath()` canonicalization, exact slash-free kernel vDSO name checks (`linux-vdso.so.1` / `linux-vdso64.so.1` / `linux-gate.so.1`), and canonical `libc.so*` basename verification inside trusted system directories (exit `42`, `LD_PRELOAD|SYMBOL_HOOK`).
  4. Fileless shared-library loading (`memfd_create` + `dlopen("/proc/self/fd/N")`): verified end-to-end via `memfd-probe` loading benign `libdummy_untrusted.so`; caught by Phase 4 LKM (`VMA_ANOMALY`, `memfd=1`, `MEMFD|UNTRUSTED_PATH:/memfd:aegis_memfd_test (deleted)`) and rejected server-side (`vma_clean=0`, `ERR ATTEST_VMA_ANOMALY`).
  5. Startup TOCTOU race (`t=0` before `PROTECT`): reproduced `/proc/<pid>/mem` access at `t=0` before manual `PROTECT`, then closed the window in Ring 0 with a 4th eBPF LSM hook `lsm/bprm_check_security` + `AUTO_PROTECT_INODES` BPF map (`aegis-daemon --protect-exec <bin>` / `AUTO_PROTECT_BIN`), resolving `BPRM_FILE_OFF=64`, `FILE_F_INODE_OFF=168`, and `INODE_I_INO_OFF=80` from BTF to auto-insert the new TGID inside `execve()` before the first userspace instruction runs (`AUTO_PROTECTED`, `EPERM` at `t=0`, `OK ATTESTED` with zero manual `PROTECT`).
- Consolidated regression runner `redteam-suite/test_all.sh` (`make test-all`, 7/7 phases passing) and 12-scenario side-by-side showcase in `redteam-suite/demo_attacks.sh`.

### Phase 7 (Next): Simulated DMA/hardware and hypervisor (Ring -1) lab

Goal: Explore the real-world boundary where Ring-0 anti-cheats stop being sufficient by simulating hardware/DMA memory access and Ring -1 hypervisor introspection in a controlled QEMU lab, then building realistic detection signals and server-side compensations.

Deliverables:
- Simulated DMA / out-of-band physical RAM attack (`redteam-suite/hw-hv-sim/dma-sim`):
  - Inside a QEMU Linux guest running the full AegisGuard stack (Phases 1 to 5 active), uses QEMU's out-of-band physical memory access (monitor `pmemsave`/`xp` or QEMU GDB stub outside the guest kernel) to locate and read/modify `g_player_state` (`AEGIS_ST`) directly in guest RAM without triggering any Ring-0 eBPF LSM or LKM hook.
  - Demonstrates concretely why software-only Ring-0 hooks cannot block unmediated DMA reads.
  - Mitigations and detection signals implemented:
    1. Platform IOMMU and PCIe device audit in `kernel-guard` (verifying `/sys/kernel/iommu_groups`, `intel_iommu` / `amd_iommu` boot parameters, and scanning `/sys/bus/pci/devices` against an allowlist of expected vendor/device IDs to flag unexpected PCIe DMA endpoints).
    2. Strict server-side authority and invariant checks in `target-app/server` (rejecting client-reported state mismatches, impossible action rates, and unattested claims even when client RAM is altered out of band).
- Simulated hypervisor / Ring -1 detection lab (`redteam-suite/hw-hv-sim/hv-detect`):
  - Compares native vs. virtualized/intercepting hypervisor execution in QEMU/KVM.
  - Detection signals implemented in `runtime-guard` / `kernel-guard`:
    1. `CPUID` leaf `0x1` bit 31 (hypervisor present bit) and leaf `0x40000000` hypervisor vendor string (`KVMKVMKVM`, `TCGTCGTCGTCG`, `VMwareVMware`, `VBoxVBoxVBox`), plus DMI/SMBIOS and ACPI artifact checks.
    2. `RDTSC` + `CPUID` VM-exit timing side-channel: measures cycle latency of a serializing VM-exiting `CPUID` instruction against a non-exiting arithmetic baseline (on bare metal ~100 to 250 cycles vs. ~1,000 to 5,000+ cycles under an intercepting hypervisor), documenting calibration noise and false-positive tradeoffs.
- Final honest threat model (`docs/threat-model.md`): consolidates every tested attack (blocked, mitigated after bypass, and residual out-of-scope threats such as pre-boot rootkits, malicious signed drivers, true bare-metal FPGA DMA with spoofed PCI IDs, and symbolic execution with `angr` against the VM).
