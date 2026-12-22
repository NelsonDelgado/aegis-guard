# AegisGuard threat model

This document defines the trust boundaries, attacker capabilities, validated defenses, and residual out-of-scope threats across the eight phases (Phases 0 through 7) of the AegisGuard Linux security lab.

> Scope note: Every proof-of-concept attack and defense listed below was validated exclusively against `target-app/` inside isolated Linux VMs (Lima Ubuntu 24.04 on kernel `6.8.0-155-generic` and nested QEMU `8.2.2` Q35 guests).

## 1. Protected assets and trust boundaries

AegisGuard defends four assets inside a hostile client environment:

1. **Executable integrity and embedded logic (`target-app/client`)**: `.text` code integrity, license verification (`verify_license_key`), and bytecode VM token computation (`aegis_vm_compute_token`).
2. **Runtime process state (`g_player_state`)**: in-memory client state (`player_hp`, `ammo`, `score`, `pos_x`, `pos_y`, `is_verified`) and loaded memory regions (`mm_struct` VMAs).
3. **Kernel telemetry and control plane (`kernel-guard`)**: the four Ring-0 eBPF LSM hooks, the Phase 4 Maple Tree VMA LKM (`/dev/aegis`), and the privileged Unix control socket of `aegis-daemon`.
4. **Authoritative session state (`target-app/server`)**: server-side HP, ammo, score, coordinates, VIP bonus grants, single-use attestation nonces, and allowed `.text` SHA-256 build hashes.

### Trust assumptions

- **Trusted**: the authoritative Rust server (`target-app/server`), its network boundary, and the Linux kernel / hardware platform *below* Ring 0 when Secure Boot, IOMMU, and an untampered hypervisor/bare-metal host are assumed.
- **Semi-trusted (verified continuously)**: the client host's Ring-0 kernel stack (`aegis-ebpf` + `aegis_lkm.ko` + `aegis-daemon`), checked per session via signed challenge-response attestation (`ATTEST_REPORT`) and platform/IOMMU audits.
- **Untrusted**: Ring-3 userspace on the client machine, disk copies of `aegis-client`, environment variables (`LD_PRELOAD`), sibling non-root processes, and unvalidated client-reported gameplay claims.

## 2. Attacker model

| Tier | Capabilities | Representative tools in `redteam-suite/` |
| :--- | :--- | :--- |
| T1 — Static / offline analyst | Reads and patches ELF binaries on disk, inspects `.rodata`, disassembles `.text` in Ghidra/`objdump`, re-runs `aegis-stamp`. | `elf-patcher`, `strings`, `objdump`, `aegis-stamp` |
| T2 — Same-UID Ring-3 attacker | Attaches GDB, injects `0xCC` breakpoints, preloads shared libraries (`LD_PRELOAD`, stealth env-wipe, path traversal), reads/writes `/proc/<pid>/mem` or `process_vm_readv()`, sends `SIGSTOP`, maps anonymous `RWX`/`W^X` or `memfd_create` executable memory, probes the daemon Unix socket, races `execve()` at `t=0`. | `mem-reader`, `ld-preload-hook`, `shellcode-injector`, `advanced-bypasses/` (`daemon_peercred_probe.py`, `legacy-guard-probe`, `memfd-probe`) |
| T3 — Local root (`CAP_SYS_ADMIN`) | Can run `rmmod aegis_lkm`, kill `aegis-daemon`, or launch unattested clients. (Root-level live kernel patching and daemon memory key extraction are tracked under residual threats in Section 5.) | `test_phase5.sh` (`rmmod`, killed daemon, forged/replayed `ATTEST`) |
| T4 — Out-of-band hardware / Ring -1 | Reads and writes guest physical RAM outside the Linux kernel (simulating PCIe FPGA DMA), attaches rogue PCIe devices without IOMMU, or runs the guest inside an intercepting/stealth Ring -1 hypervisor (`-cpu max,-hypervisor`). | `hw-hv-sim/dma-sim`, `hw-hv-sim/hv-detect`, QEMU Q35 + `-device edu` + `memory-backend-file` |

## 3. Consolidated Red vs. Blue matrix (Phases 0 to 7)

Status classification:
- **Blocked**: prevented before the attack takes effect.
- **Mitigated after bypass**: initially succeeded against an earlier phase (reproduced in Phase 6 Purple Team testing), then closed and re-verified.
- **Detected / compensated**: cannot be prevented purely in Ring 0, so AegisGuard exposes telemetry and enforces server-side rejection.

| # | Attack vector | Tier | Baseline / pre-hardening | Current defense (Phases 1 to 7) | Status |
| :--- | :--- | :---: | :--- | :--- | :--- |
| 1 | Static ELF `.text` patching (`verify_license_key`) | T1 | 6-byte patch made `WRONG-KEY` pass | `runtime-guard` `.text` SHA-256 via `dl_iterate_phdr` -> exit `42` (`TEXT_HASH`) | Blocked |
| 2 | Patch + local re-stamping (`aegis-stamp`) | T1 | Local Phase 1 check passed | Server `AEGIS_ALLOWED_TEXT_HASHES` allowlist + Bytecode VM MAC -> `ERR ATTEST_UNTRUSTED_TEXT_HASH` | Blocked |
| 3 | Plaintext secret extraction & static CFG recovery | T1 | `3/3` plaintext strings in `.rodata`; `can_shoot()` `11` insns | LLVM 18 string encryption (`0/3` hits), CFF + opaque predicates (`can_shoot` `76` insns), 18-opcode randomized Bytecode VM (`624` insns, `4/4` helpers flattened) | Mitigated (raises RE cost; see Section 5) |
| 4 | `LD_PRELOAD` hooking (normal & stealth env-wipe) | T2 | `libhook.so` intercepted `send()` | `dl_iterate_phdr` + `dlsym`/`dladdr` origin checks -> exit `42` (`LD_PRELOAD\|SYMBOL_HOOK`) | Blocked |
| 5 | Ring-3 `.so` allowlist evasion (`/lib/../../tmp/...` & `linux-vdso` spoof) | T2 | Legacy prefix/`strstr` check reported `CLEAN` | `realpath()` canonicalization, exact slash-free vDSO names, canonical `libc.so*` check -> exit `42` | Mitigated after bypass |
| 6 | External `/proc/<pid>/mem`, `/proc/<pid>/maps`, `process_vm_readv()` | T2 | `HP: 100 -> 9999`, `SCORE: 0 -> 133700` | Ring-0 eBPF LSM `lsm/file_open` + `lsm/ptrace_access_check` -> `-EPERM` + RingBuf alert | Blocked |
| 7 | Startup TOCTOU race (`t=0` before `PROTECT`) | T2 | `/proc/<pid>/mem` opened cleanly at `t=0` | Ring-0 `lsm/bprm_check_security` + `AUTO_PROTECT_INODES` inserts TGID inside `execve()` -> `-EPERM` at `t=0` | Mitigated after bypass |
| 8 | Live `gdb -p`, `0xCC` breakpoints & external `SIGSTOP` | T2 | Attached and froze process silently | Ring-0 `lsm/ptrace_access_check` + `lsm/task_kill` (`-EPERM`) + Ring-3 `0xCC` count delta and `TracerPid` check | Blocked |
| 9 | `TracerPid:0` process-name spoofing under GDB | T2 | Legacy `strstr()` read `Name:\tTracerPid:0` on line 1 (`tracer=0`) | Start-of-line `\nTracerPid:` boundary, `EINTR`-safe `SYS_read` loop, fail-closed -> exit `42` (`DEBUGGER`) | Mitigated after bypass |
| 10 | Anonymous executable memory (`RWX`, `W^X` `mmap->mprotect`) & `/tmp/` `.so` | T2 | Ran silently with zero alerts | Phase 4 LKM `aegis_lkm.ko` (`/dev/aegis`) Maple Tree VMA walk flags `RWX\|ANON_EXEC`, `ANON_EXEC`, `UNTRUSTED_PATH` -> `ERR ATTEST_VMA_ANOMALY` | Detected / compensated |
| 11 | Fileless shared-library loading (`memfd_create` + `dlopen`) | T2 | Ran from `/proc/self/fd/N` without touching `/tmp` | LKM flags `MEMFD\|UNTRUSTED_PATH` (`memfd=1`, `vma_clean=0`) -> `ERR ATTEST_VMA_ANOMALY` | Detected / compensated |
| 12 | Unprivileged daemon socket spoofing (`UNPROTECT`, `VMA_SCAN`, cross-PID `ATTEST_REPORT`) | T2 | Legacy `0666` socket accepted commands from any UID | Linux `SO_PEERCRED` enforces `peer_uid == 0` for admin commands (`ERR UNAUTHORIZED_PEER`) and `peer_pid == target_pid` for self-attestation (`ERR ATTEST_PID_MISMATCH`) | Mitigated after bypass |
| 13 | Unloading LKM (`rmmod`), killing daemon, MAC forgery & nonce replay | T3 | Local checks cannot stop root from unloading modules | Single-use `/dev/urandom` nonces, keyed kernel MAC, VM MAC, server TTL -> `ERR ATTEST_LKM_MISSING`, `ERR ATTEST_INVALID_KERNEL_MAC`, `ERR ATTEST_REPLAY_OR_NO_CHALLENGE` | Detected / compensated |
| 14 | Out-of-band physical RAM DMA tampering (QEMU `memory-backend-file` / `xp`) | T4 | Altered `g_player_state` (`HP=9999`, `SCORE=133700`) with `0` Ring-0 alerts and `CLEAN` `.text` | Authoritative server invariants (`AEGIS_STRICT_INVARIANTS=1`) reject state desync (`ERR INVARIANT_STATE_DESYNC`), rapid-fire (`ERR INVARIANT_RATE_LIMIT`), and teleportation (`ERR INVARIANT_SPEED_HACK`), revoking the session (`ERR SESSION_REVOKED`) | Detected / compensated |
| 15 | Unmediated PCIe bus & rogue DMA device (`QEMU edu` `1234:11e8`) | T4 | `0` IOMMU groups; rogue PCIe endpoint undetected | `aegis-daemon` `PLATFORM_AUDIT` checks `/sys/kernel/iommu_groups`, `/proc/cmdline`, and `/sys/bus/pci/devices` allowlist -> `PLATFORM_UNSAFE` / `ERR ATTEST_PLATFORM_UNSAFE`; virtual Intel VT-d (`intel_iommu=on`, `2` groups) passes (`PLATFORM_CLEAN` / `OK ATTESTED`) | Detected / compensated |
| 16 | Ring -1 hypervisor & stealth CPUID evasion (`-cpu max,-hypervisor`) | T4 | `hv-detect --cpuid-only` returned `CLEAN_OR_NATIVE` (`hv_bit31=0`) | Multi-signal detection (`CPUID` leaf `0x1`/`0x40000000`, DMI/SMBIOS, ACPI OEM tables `BOCHS BXPC`, serialized `RDTSC+CPUID` VM-exit timing) exposes stealth guests (`STEALTH_HYPERVISOR_DETECTED`) and rejects strict attestation (`ERR ATTEST_HYPERVISOR_DETECTED`) | Detected / compensated |

## 4. Empirical Ring -1 timing calibration and false-positive tradeoffs

Serialized `RDTSC` + `CPUID` measurements (200 to 300 samples, `lfence; rdtsc; cpuid(0); lfence; rdtsc` compared against a non-exiting serialized arithmetic baseline, default anomaly threshold `500` cycles) produced four distinct regimes:

| Execution environment | `CPUID` bit 31 & vendor | DMI / ACPI artifacts | Baseline median | `CPUID` median (min / p90) | Ratio | Key observation |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| Bare metal macOS (Intel Core i5-8257U) | `0` (`none`) | None | `44` cyc | `116` cyc (`112` / `118`) | `2.6×` | Tight native distribution well below `500` cyc (`CLEAN_OR_NATIVE`). |
| Lima `vz` (Apple Virtualization, hardware VT-x Ring -1) | `1` (`Apple VZ`) | `Apple Virtualization Generic Platform` | `22`–`24` cyc | `6,830`–`7,712` cyc (`6,662` / `8,632`) | `310×`–`321×` | Unconditional hardware VM-exit adds ~6,800+ cycles (`timing_anomaly=1`). |
| QEMU `8.2.2` TCG normal (`-cpu max`) | `1` (`TCGTCGTCGTCG`) | `QEMU` / `SeaBIOS` + ACPI `BOCHS BXPC` | `34` cyc | `54` cyc (`52` / `56`) | `1.6×` | Software binary translation avoids hardware VM-exits; caught by `CPUID`, DMI, and ACPI. |
| QEMU `8.2.2` TCG stealth (`-cpu max,-hypervisor`) | `0` (`none`) | `QEMU` / `SeaBIOS` + ACPI `BOCHS BXPC` | `34` cyc | `56` cyc (`54` / `58`) | `1.6×` | Naive `--cpuid-only` is bypassed; multi-signal DMI + ACPI exposes `STEALTH_HYPERVISOR_DETECTED`. |

### Calibration caveats

- **Synthetic / compensated TSC**: The QEMU TCG numbers (`54`–`56` cycles, actually *lower* than bare metal's `116` cycles) show empirically that timing-only checks are not universal. A custom Ring -1 hypervisor using Intel VT-x `IA32_TSC_ADJUST` / VMCS TSC offsetting can similarly subtract VM-exit latency from guest `RDTSC` reads, though keeping both `RDTSC` and external wall-clock / `HPET` / network RTT consistent under preemption remains difficult.
- **False positives on legitimate users**: Hard-blocking every virtualized host breaks cloud-gaming instances, enterprise VDI, and Windows VBS/WSL2/Hyper-V hosts where the OS itself runs on a Type-1 hypervisor. Because of that tradeoff, `runtime-guard` treats `AEGIS_TAMPER_HYPERVISOR` as non-fatal telemetry by default, leaving enforcement to server-side policy (`AEGIS_REJECT_HYPERVISOR=1`).

## 5. Residual and out-of-scope threats

AegisGuard is an educational security lab, not an unbreakable system. The following threats remain outside the guarantees of Phases 0 through 7:

1. **Symmetric lab keys and root-level key extraction**: `AEGIS_DAEMON_KEY` and `VM_SESSION_SECRET` are shared symmetric 64-bit keys compiled/configured for lab transparency. A persistent `root` attacker on the client can dump `aegis-daemon` memory, extract `AEGIS_DAEMON_KEY`, and forge `ATTEST_REPORT` MACs offline. Production systems mitigate this with hardware-backed asymmetric keys (TPM 2.0 Quote / EK / AIK), ephemeral ECDH session keys over mTLS, and server-side behavioral anomaly scoring.
2. **Pre-boot rootkits, SMM (Ring -2), and malicious signed drivers (BYOVD)**: Any attacker who controls UEFI/bootloader execution before `lsm=...,bpf` initializes, compromises System Management Mode (Ring -2), or loads a malicious/vulnerable signed kernel driver (`BYOVD`) shares or outranks Ring 0 and can patch kernel structures, unhook LSM callbacks, or fake VMA scan replies. Mitigating this requires UEFI Secure Boot, kernel lockdown (`confidentiality`), signed module enforcement (`CONFIG_MODULE_SIG_FORCE`), and measured boot with TPM PCR quotes.
3. **True bare-metal PCIe FPGA DMA with spoofed IDs and firmware**: While IOMMU (`intel_iommu=on` / AMD-Vi) blocks arbitrary unmapped physical memory access by unassigned PCIe endpoints and PCIe allowlists catch obvious devices (`1234:11e8`), a custom bare-metal FPGA flashing legitimate vendor/device IDs (e.g., mimicking an Intel NIC or Wi-Fi card) and hijacking an already-mapped DMA buffer or running before IOMMU setup can bypass static sysfs ID checks. Full mitigation requires IOMMU strict mode (`iommu.strict=1`), DMA remapping with Access Control Services (ACS), pre-boot DMA protection (Intel VT-d Pre-boot / Kernel DMA Protection), and server-side Fog of War (planned in `docs/part2-roadmap.md`).
4. **Symbolic execution and devirtualization of the Bytecode VM**: The Phase 2 LLVM pass and 18-opcode randomized VM raise static reverse-engineering cost significantly, but they do not provide cryptographic secrecy. Given enough time, an analyst using symbolic execution (`angr`, Triton), dynamic instrumentation traces, or custom lifter scripts can devirtualize `aegis_vm_exec` and recover the 64-bit `VM_SESSION_SECRET`.
5. **External computer-vision and hardware HID cheats**: An external capture card reading HDMI output and sending synthetic USB mouse/keyboard input through an external microcontroller never touches client RAM, ELF sections, or Ring-0 syscalls. No client-side anti-tamper or Ring-0 kernel driver can directly observe an analog/HDMI capture loop; detection depends entirely on server-side statistical telemetry, input kinematics, and Fog of War visibility culling.
