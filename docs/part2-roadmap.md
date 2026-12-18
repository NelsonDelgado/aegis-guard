# AegisGuard Part 2 roadmap (post-Phase 7)

This document captures the planned next stage after completing Phases 0 through 7 of the Linux lab (`AegisGuard` Part 1). Part 2 reuses the LLVM obfuscation pass, the custom Bytecode VM, and the authoritative Rust attestation server from Part 1, while porting the kernel layer to Windows, scaling the target into a graphical 2D/3D arena game, and packaging the telemetry into a live portfolio showcase.

> Scope note: All Windows kernel driver work and offensive proof-of-concept testing in Part 2 will run strictly inside isolated Windows VMs (Test-Signing Mode with remote WinDbg) against our own target game, never on a host OS or against third-party software.

## Objectives

1. Port the Ring-0 defense stack from Linux (eBPF LSM + LKM) to Windows x64 (`PE` binaries and a KMDF `.sys` kernel driver) for direct architectural comparison.
2. Replace the terminal client with a lightweight graphical 2D/3D arena game so rendering-hook, overlay, input-injection, and server-side Fog of War defenses can be tested realistically.
3. Build a real-time web telemetry dashboard and reproducible demonstration package suitable for security engineering portfolios and technical write-ups.
4. Maintain the side-by-side before/after attack demonstration pattern (`[BEFORE]` attack succeeding, `[AFTER]` defense blocking or detecting it, and `[WHY]` technical explanation) for every new graphical and Windows kernel scenario.

## Planned milestones

### Milestone 2.1: Graphical 2D/3D arena game and server-side Fog of War

- Target client (`C++20` with Raylib or SDL2, built with `clang-cl` / LLVM so the Part 1 LLVM obfuscation pass and Bytecode VM keep working on Windows `PE x64` binaries without heavy engine bloat).
- Server-side authority upgrades in `target-app/server` (Rust + Tokio):
  - Visibility culling (Fog of War): the server only transmits entity coordinates within line of sight so even out-of-band DMA memory readers cannot reveal occluded players.
  - Server-side physics, movement velocity, fire-rate, and hit-validation checks.

### Milestone 2.2: Windows Ring-0 driver (`aegis-driver.sys`)

- Developed and debugged inside a dedicated Windows 11 VM (Test-Signing Mode + WinDbg kernel debugging on the Windows workstation).
- Kernel driver in C or `windows-drivers-rs` implementing Windows equivalents of Part 1 Linux defenses:
  - `ObRegisterCallbacks` to strip `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, and `PROCESS_VM_OPERATION` handles targeting the protected game process.
  - `PsSetLoadImageNotifyRoutine` to audit and flag unsigned or non-allowlisted DLL injections.
  - VAD (Virtual Address Descriptor) tree inspection to spot manually mapped executable memory (Windows counterpart to the Phase 4 Linux Maple Tree VMA walker).
  - IOCTL telemetry channel connecting `aegis-driver.sys` to the Rust userspace daemon and remote attestation loop.
- Port `runtime-guard` to Windows `PE` sections (`.text` SHA-256 via `GetModuleInformation` / PE headers, IAT hook verification, `IsDebuggerPresent` / `NtQueryInformationProcess`, and `0xCC` breakpoint scanning).

### Milestone 2.3: Graphical Red Team PoCs and live portfolio dashboard

- Expanded Windows/graphics Red Team PoCs (run strictly against our own game inside the VM):
  - External `OpenProcess` + `ReadProcessMemory` / `WriteProcessMemory` cheat (blocked by `ObRegisterCallbacks`).
  - DLL injection and `SwapBuffers` / overlay ESP hook (detected by image-load callbacks, IAT checks, and VAD inspection).
  - Synthetic mouse/keyboard input injection via `SendInput` (flagged by input-origin flags and server-side trajectory checks).
- Live telemetry dashboard:
  - Lightweight web UI connected via WebSockets to the Rust server and daemon displaying Ring-0 blocked events, VMA/VAD scan results, attestation heartbeat status, and live session revocations.
- Portfolio deliverables:
  - Side-by-side Linux vs. Windows kernel anti-cheat architecture comparison.
  - Before-and-after Ghidra/WinDbg walkthroughs and recorded live attack/defense demonstrations.
