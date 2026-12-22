#!/usr/bin/env bash
# AegisGuard Interactive Red vs. Blue Showcase (Phases 0-7, 15 scenarios)
# Runs every attack first against the UNPROTECTED/LEGACY baseline (showing it succeed),
# then against the PROTECTED/HARDENED AegisGuard stack (showing how and why it fails).
#
# Usage:
#   make demo                                      # run all scenarios continuously
#   bash redteam-suite/demo_attacks.sh --pause     # pause for Enter between scenarios
set -euo pipefail

PAUSE=0
if [ "${1:-}" = "--pause" ]; then
  PAUSE=1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
BASELINE_BIN="./target-app/client/aegis-client-baseline"
PROTECTED_BIN="./target-app/client/aegis-client"
MEM_READER="./redteam-suite/mem-reader/mem-reader"
ELF_PATCHER="./redteam-suite/elf-patcher/elf-patcher"
STAMP_BIN="./protector/runtime-guard/aegis-stamp"
HOOK_SO="./redteam-suite/ld-preload-hook/libhook.so"
HARNESS_BIN="./redteam-suite/shellcode-injector/shellcode-injector"
DUMMY_SO="./redteam-suite/shellcode-injector/libdummy_untrusted.so"
LEGACY_PROBE="./redteam-suite/advanced-bypasses/legacy-guard-probe"
MEMFD_PROBE="./redteam-suite/advanced-bypasses/memfd-probe"
PEERCRED_PROBE="./redteam-suite/advanced-bypasses/src/daemon_peercred_probe.py"
LKM_KO="./kernel-guard/lkm/aegis_lkm.ko"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"
DMA_SIM="./redteam-suite/hw-hv-sim/dma-sim/dma-sim"
HV_DETECT="./redteam-suite/hw-hv-sim/hv-detect/hv-detect"
QEMU_CTL="python3 lab/qemu/qemu_ctl.py"
QEMU_DIR="/tmp/aegis-qemu"

# ANSI colors (disabled automatically when output is not a TTY unless forced)
if [ -t 1 ]; then
  BOLD=$'\033[1m'
  RED=$'\033[31m'
  GREEN=$'\033[32m'
  YELLOW=$'\033[33m'
  CYAN=$'\033[36m'
  DIM=$'\033[2m'
  RESET=$'\033[0m'
else
  BOLD=""; RED=""; GREEN=""; YELLOW=""; CYAN=""; DIM=""; RESET=""
fi

TMP_DIR="$(mktemp -d /tmp/aegis-demo.XXXXXX)"
chmod 755 "${TMP_DIR}"
SERVER_PID=""
STRICT_SERVER_PID=""
DAEMON_PID=""
ACTIVE_CLIENT_PID=""
HARNESS_PID=""
QEMU_PID=""
QEMU_MON_SOCK=""
LOADED_LKM=0
PRELOADED_LKM=0
if lsmod | grep -q '^aegis_lkm '; then
  PRELOADED_LKM=1
fi
TMP_UNTRUSTED_LIB="/tmp/libaegis_demo_untrusted_$$.so"
TMP_TRAVERSAL_LIB="/tmp/aegis_demo_$$_libc.so"
TMP_VDSO_LIB="/tmp/aegis_demo_$$_linux-vdso.so_libc.so"

wait_for_log() {
  local pattern="$1" file="$2" retries="${3:-30}" label="${4:-process}"
  for _ in $(seq 1 "${retries}"); do
    if grep -q "${pattern}" "${file}" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "[demo] ERROR: Timed out waiting for ${label}:" >&2
  cat "${file}" 2>/dev/null >&2 || true
  exit 1
}

cleanup() {
  if [ -n "${QEMU_MON_SOCK}" ] && [ -S "${QEMU_MON_SOCK}" ]; then
    ${QEMU_CTL} monitor --mon "${QEMU_MON_SOCK}" --cmd "quit" >/dev/null 2>&1 || true
  fi
  if [ -n "${QEMU_PID}" ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
    sleep 0.2
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
  for p in "${HARNESS_PID}" "${ACTIVE_CLIENT_PID}" "${STRICT_SERVER_PID}"; do
    if [ -n "${p}" ] && kill -0 "${p}" 2>/dev/null; then
      kill "${p}" 2>/dev/null || true
      wait "${p}" 2>/dev/null || true
    fi
  done
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [ "${PRELOADED_LKM}" -eq 1 ] && ! lsmod | grep -q '^aegis_lkm '; then
    sudo insmod "${LKM_KO}" || true
  elif [ "${LOADED_LKM}" -eq 1 ] && lsmod | grep -q '^aegis_lkm '; then
    sudo rmmod aegis_lkm || true
  fi
  rm -f "${TMP_UNTRUSTED_LIB}" "${TMP_TRAVERSAL_LIB}" "${TMP_VDSO_LIB}"
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "[demo] ERROR: 'bpf' is not active in /sys/kernel/security/lsm ($(cat /sys/kernel/security/lsm))." >&2
  exit 1
fi

maybe_pause() {
  if [ "${PAUSE}" -eq 1 ]; then
    printf "\n%sPress Enter to continue to the next scenario...%s" "${DIM}" "${RESET}"
    read -r _
  fi
}

banner() {
  printf "\n%s========================================================================%s\n" "${CYAN}${BOLD}" "${RESET}"
  printf "%s %s%s\n" "${CYAN}${BOLD}" "$1" "${RESET}"
  printf "%s========================================================================%s\n" "${CYAN}${BOLD}" "${RESET}"
}

phase_before() {
  printf "\n%s[BEFORE — UNPROTECTED BASELINE] Attack SUCCEEDS:%s\n" "${RED}${BOLD}" "${RESET}"
}

phase_after() {
  printf "\n%s[AFTER  — AEGISGUARD ACTIVE]    Attack BLOCKED / DEFEATED:%s\n" "${GREEN}${BOLD}" "${RESET}"
}

explain() {
  printf "\n%s[WHY]%s %s\n" "${YELLOW}${BOLD}" "${RESET}" "$1"
}

# Start authoritative Rust server once for all scenarios
PORT=17790
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

printf "%s\n" "${BOLD}AegisGuard — Red vs. Blue Side-by-Side Attack & Defense Showcase${RESET}"
printf "Kernel: %s | Active LSMs: %s\n" "$(uname -r)" "$(cat /sys/kernel/security/lsm)"

# ============================================================================
# SCENARIO 1: Static ELF .text Patching
# ============================================================================
banner "SCENARIO 1/15 — Static ELF .text Patching (verify_license_key bypass)"

phase_before
"${ELF_PATCHER}" "${BASELINE_BIN}" "${TMP_DIR}/baseline.patched" verify_license_key | sed 's/^/  /'
printf "  Running patched baseline with WRONG-KEY:\n"
"${TMP_DIR}/baseline.patched" --check-license WRONG-KEY | sed 's/^/  /'

phase_after
"${ELF_PATCHER}" "${PROTECTED_BIN}" "${TMP_DIR}/protected.patched" verify_license_key | sed 's/^/  /'
printf "  Running patched protected client with WRONG-KEY:\n"
set +e
OUT="$("${TMP_DIR}/protected.patched" --check-license WRONG-KEY 2>&1)"
RC=$?
set -e
printf "%s\n" "${OUT}" | sed 's/^/  /'
printf "  Exit code: %d\n" "${RC}"

explain "Without integrity checks, replacing 6 bytes of verify_license_key() with 'mov eax, 1; ret' makes any key pass. With Phase 1 runtime-guard, aegis-stamp seals the expected .text SHA-256 into .rodata; at startup the binary locates its own PIE .text via dl_iterate_phdr, detects the hash mismatch (TEXT_HASH), and exits 42 before running the patched check."
maybe_pause

# ============================================================================
# SCENARIO 2: LD_PRELOAD / GOT-PLT Hooking (Normal + Stealth Env-Wipe)
# ============================================================================
banner "SCENARIO 2/15 — LD_PRELOAD & libc GOT/PLT Hooking (Stealth Mode)"

phase_before
printf "  Running baseline with LD_PRELOAD=libhook.so (intercepts libc send()):\n"
BASE_HOOK="$(printf "ping\nquit\n" | LD_PRELOAD="${HOOK_SO}" "${BASELINE_BIN}" --host 127.0.0.1 --port "${PORT}" --player demo_hook 2>&1)"
printf "%s\n" "${BASE_HOOK}" | grep "ld-preload-hook" | head -n 3 | sed 's/^/  /'

phase_after
printf "  Running protected client with STEALTH LD_PRELOAD (clears LD_PRELOAD env var before main()):\n"
set +e
PROT_HOOK="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${HOOK_SO}" "${PROTECTED_BIN}" --guard-status 2>&1)"
RC=$?
set -e
printf "%s\n" "${PROT_HOOK}" | sed 's/^/  /'
printf "  Exit code: %d\n" "${RC}"

explain "Even when the attacker wipes the LD_PRELOAD environment variable inside a constructor before main(), runtime-guard walks every loaded ELF object via dl_iterate_phdr (flagging libraries outside /lib and /usr/lib) and resolves send/recv/strcmp via dlsym + dladdr to prove send() lives in libhook.so instead of libc.so (LD_PRELOAD|SYMBOL_HOOK, exit 42)."
maybe_pause

# ============================================================================
# SCENARIO 3: Static Reverse Engineering (Strings & CFG Obfuscation + Bytecode VM)
# ============================================================================
banner "SCENARIO 3/15 — Static Reverse Engineering (Strings, CFG & Virtualization)"

phase_before
printf "  Searching baseline .rodata for secret strings:\n"
for s in "AEGIS-PRO-2026" "AEGIS-PROTECTED-SESSION-V2" "AEGIS-VIP-VAULT-VERIFIED"; do
  HITS="$(strings "${BASELINE_BIN}" | grep -c "${s}" || true)"
  printf "    %-28s -> %s plaintext hit(s) in .rodata\n" "'${s}'" "${HITS}"
done
B_SHOOT="$(objdump -d --disassemble=can_shoot "${BASELINE_BIN}" | grep -cE '^[[:space:]]+[0-9a-f]+:')"
printf "  Baseline can_shoot() size: %s instructions (clean linear if/else)\n" "${B_SHOOT}"

phase_after
printf "  Searching Phase 2 protected binary for the same secret strings:\n"
for s in "AEGIS-PRO-2026" "AEGIS-PROTECTED-SESSION-V2" "AEGIS-VIP-VAULT-VERIFIED"; do
  HITS="$(strings "${PROTECTED_BIN}" | grep -c "${s}" || true)"
  printf "    %-28s -> %s plaintext hit(s)\n" "'${s}'" "${HITS}"
done
P_SHOOT="$(objdump -d --disassemble=can_shoot "${PROTECTED_BIN}" | grep -cE '^[[:space:]]+[0-9a-f]+:')"
P_VM="$(objdump -d --disassemble=aegis_vm_exec "${PROTECTED_BIN}" | grep -cE '^[[:space:]]+[0-9a-f]+:')"
printf "  Protected can_shoot() size: %s instructions (LLVM CFF + opaque predicates)\n" "${P_SHOOT}"
printf "  Embedded Bytecode VM aegis_vm_exec(): %s instructions (18 randomized opcodes)\n" "${P_VM}"

explain "Phase 2's LLVM 18 pass encrypts string literals with a per-build rolling key (decrypted onto stack buffers only at runtime) and flattens annotated functions into randomized 32-bit switch dispatchers guarded by volatile-backed opaque predicates. The license key check itself never appears in native C++ code: it runs as hashed 128-bit checks inside masked bytecode on our 18-opcode VM."
maybe_pause

# ============================================================================
# SCENARIO 4: External Memory Read/Write (/proc/<pid>/mem + process_vm_readv)
# ============================================================================
banner "SCENARIO 4/15 — External Memory Tampering (/proc/pid/mem & process_vm_readv)"

phase_before
FIFO1="${TMP_DIR}/c1.in"
mkfifo "${FIFO1}"
"${BASELINE_BIN}" --host 127.0.0.1 --port "${PORT}" --player unprotected_victim < "${FIFO1}" > "${TMP_DIR}/c1.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 3>"${FIFO1}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c1.log" 30 "baseline client"

"${MEM_READER}" "${ACTIVE_CLIENT_PID}" --set-hp 9999 --set-score 133700 | grep -E "Found|player_hp|score|overwritten" | sed 's/^/  /'
printf "local\nquit\n" >&3
exec 3>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
printf "  Victim client saw live memory change:\n"
grep "\[LOCAL\]" "${TMP_DIR}/c1.log" | sed 's/^/    /'

phase_after
FIFO2="${TMP_DIR}/c2.in"
mkfifo "${FIFO2}"
"${PROTECTED_BIN}" --host 127.0.0.1 --port "${PORT}" --player protected_hero --info < "${FIFO2}" > "${TMP_DIR}/c2.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 4>"${FIFO2}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c2.log" 30 "protected client"

SOCK="${TMP_DIR}/daemon.sock"
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${ACTIVE_CLIENT_PID}" </dev/null > "${TMP_DIR}/daemon.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon.log" 50 "aegis-daemon"

printf "  Running mem-reader against Ring-0 protected PID=%d:\n" "${ACTIVE_CLIENT_PID}"
set +e
"${MEM_READER}" "${ACTIVE_CLIENT_PID}" --set-hp 9999 --set-score 133700 2>&1 | sed 's/^/  /'
python3 -c "import os; os.open('/proc/${ACTIVE_CLIENT_PID}/mem', os.O_RDONLY)" 2>&1 | tail -n 1 | sed 's/^/  Direct \/proc\/pid\/mem: /'
set -e

sleep 0.2
printf "  Live Ring-0 alerts received by aegis-daemon (BPF RingBuf):\n"
grep "\[ALERT\]" "${TMP_DIR}/daemon.log" | sed 's/^/    /'

explain "Userspace defenses alone cannot stop another process from opening /proc/<pid>/mem. With Phase 3 eBPF LSM active, the Linux kernel runs our Rust/Aya lsm/file_open and lsm/ptrace_access_check hooks in Ring 0, returning -EPERM before memory is read and streaming attacker PID/UID/comm over BPF_MAP_TYPE_RINGBUF."
maybe_pause

# ============================================================================
# SCENARIO 5: Live GDB Attach + Software Breakpoint (0xCC) + SIGSTOP Freeze
# ============================================================================
banner "SCENARIO 5/15 — GDB Debugging, 0xCC Breakpoints & External SIGSTOP"

phase_before
printf "  Launching unprotected baseline under GDB with 'break verify_license_key':\n"
GDB_BASE="$(gdb -nx -q -batch -ex "break verify_license_key" -ex "run --check-license WRONG-KEY" -ex "continue" "${BASELINE_BIN}" 2>&1)"
printf "%s\n" "${GDB_BASE}" | grep -E "Breakpoint 1|hit Breakpoint|LICENSE_DENIED" | head -n 4 | sed 's/^/  /'

phase_after
printf "  5a) Attempting live 'gdb -p %d' attach against Ring-0 protected process:\n" "${ACTIVE_CLIENT_PID}"
set +e
GDB_ATTACH="$(gdb -nx -q -batch -p "${ACTIVE_CLIENT_PID}" -ex "quit" 2>&1)"
set -e
printf "%s\n" "${GDB_ATTACH}" | grep -iE "Could not attach|ptrace" | head -n 2 | sed 's/^/  /'

printf "  5b) Attempting external 'kill -STOP %d':\n" "${ACTIVE_CLIENT_PID}"
set +e
env kill -STOP "${ACTIVE_CLIENT_PID}" 2>&1 | sed 's/^/  /'
set -e

printf "  5c) Launching protected binary under GDB with 'break verify_license_key' (0xCC):\n"
set +e
GDB_BP="$(gdb -nx -q -batch -ex "break verify_license_key" -ex "run --check-license AEGIS-PRO-2026" "${PROTECTED_BIN}" 2>&1)"
set -e
printf "%s\n" "${GDB_BP}" | grep "AEGIS-GUARD" | sed 's/^/  /'

sleep 0.2
printf "  Latest Ring-0 alerts in aegis-daemon:\n"
grep "\[ALERT\]" "${TMP_DIR}/daemon.log" | tail -n 2 | sed 's/^/    /'

printf "local\nquit\n" >&4
exec 4>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
printf "  Protected client exited cleanly with untouched state:\n"
grep "\[LOCAL\]" "${TMP_DIR}/c2.log" | tail -n 1 | sed 's/^/    /'

explain "Live GDB attach and external SIGSTOP are blocked in Ring 0 by lsm/ptrace_access_check and lsm/task_kill (-EPERM). Even if an attacker starts the binary directly under GDB before PID registration, Ring-3 runtime-guard detects TracerPid != 0, the injected 0xCC trap byte count delta, and the resulting .text SHA-256 mismatch (exit 42)."
maybe_pause

# ============================================================================
# SCENARIO 6: Anonymous Executable Memory (RWX & W^X) + Untrusted /tmp Library
# ============================================================================
banner "SCENARIO 6/15 — Anonymous Executable Memory (RWX / W^X) & Untrusted Library"

phase_before
printf "  Without Phase 4 LKM VMA inspection, anonymous executable code runs silently:\n"
"${HARNESS_BIN}" --mode rwx --hold-sec 1 | sed 's/^/    /'
"${HARNESS_BIN}" --mode wx --hold-sec 1 | sed 's/^/    /'
printf "  Even W^X (mmap RW -> mprotect RX) leaves zero RWX pages, evading naive RWX-only checks.\n"

phase_after
if ! lsmod | grep -q '^aegis_lkm '; then
  sudo insmod "${LKM_KO}"
  LOADED_LKM=1
fi

query_daemon() {
  sudo python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
f = s.makefile("r", encoding="utf-8")
print(f.readline().strip())
s.close()
' "${SOCK}" "$1"
}

printf "  6a) Scanning RWX anonymous executable mapping via /dev/aegis (Maple Tree walk):\n"
"${HARNESS_BIN}" --mode rwx --hold-sec 15 > "${TMP_DIR}/h_rwx.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/h_rwx.log" 30 "rwx harness"
query_daemon "VMA_SCAN ${HARNESS_PID}" | sed 's/^/    /'
kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""

printf "  6b) Scanning W^X staged anonymous executable mapping (rwx=0, anon_exec=1):\n"
"${HARNESS_BIN}" --mode wx --hold-sec 15 > "${TMP_DIR}/h_wx.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/h_wx.log" 30 "wx harness"
query_daemon "VMA_SCAN ${HARNESS_PID}" | sed 's/^/    /'
kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""

printf "  6c) Scanning shared library loaded from untrusted /tmp/ path:\n"
cp "${DUMMY_SO}" "${TMP_UNTRUSTED_LIB}"
"${HARNESS_BIN}" --mode untrusted-lib --lib "${TMP_UNTRUSTED_LIB}" --hold-sec 15 > "${TMP_DIR}/h_lib.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/h_lib.log" 30 "untrusted-lib harness"
query_daemon "VMA_SCAN ${HARNESS_PID}" | sed 's/^/    /'
kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""

explain "eBPF LSM blocks external access, but cannot walk the kernel's mm_struct Maple Tree directly. Our Phase 4 LKM (aegis_lkm.ko -> /dev/aegis) iterates every vm_area_struct under mmap_read_lock(), flagging RWX pages, any anonymous VM_EXEC page (catching W^X staging too), and executable libraries whose d_path() falls outside trusted system directories (/lib, /usr/lib)."
maybe_pause

# ============================================================================
# SCENARIO 7: Re-Stamping & Killed Kernel Guard vs. Phase 5 Remote Attestation
# ============================================================================
banner "SCENARIO 7/15 — Re-Stamped Client & Unloaded LKM vs. Remote Attestation"

phase_before
RESTAMPED_BIN="${TMP_DIR}/aegis-client-restamped"
"${ELF_PATCHER}" "${PROTECTED_BIN}" "${RESTAMPED_BIN}" verify_license_key >/dev/null
"${STAMP_BIN}" "${RESTAMPED_BIN}" >/dev/null
printf "  Without Phase 5 server attestation, patching + re-stamping defeats local Phase 1 alone:\n"
"${RESTAMPED_BIN}" --check-license WRONG-KEY | sed 's/^/    /'

phase_after
STRICT_PORT=17796
OFFICIAL_HASH="$("${PROTECTED_BIN}" --print-text-hash)"
AEGIS_BIND="127.0.0.1:${STRICT_PORT}" \
AEGIS_REQUIRE_ATTESTATION=1 \
AEGIS_ALLOWED_TEXT_HASHES="${OFFICIAL_HASH}" \
  "${SERVER_BIN}" > "${TMP_DIR}/strict_server.log" 2>&1 &
STRICT_SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/strict_server.log" 30 "strict aegis-server"

printf "  7a) Re-stamped tampered client attempts Phase 5 ATTEST:\n"
FIFO_R="${TMP_DIR}/cr.in"
mkfifo "${FIFO_R}"
"${RESTAMPED_BIN}" --host 127.0.0.1 --port "${STRICT_PORT}" --player cheater --daemon-sock "${SOCK}" < "${FIFO_R}" > "${TMP_DIR}/cr.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 5>"${FIFO_R}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/cr.log" 30 "restamped client"
query_daemon "PROTECT ${ACTIVE_CLIENT_PID}" >/dev/null
printf "attest\nreload\nquit\n" >&5
exec 5>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep -E "ERR ATTEST_|ERR ATTESTATION_" "${TMP_DIR}/cr.log" | sed 's/^/    /'

printf "  7b) Clean official client WITH eBPF LSM + LKM + Bytecode VM passes ATTEST:\n"
FIFO_OK="${TMP_DIR}/cok.in"
mkfifo "${FIFO_OK}"
"${PROTECTED_BIN}" --host 127.0.0.1 --port "${STRICT_PORT}" --player legit_hero --daemon-sock "${SOCK}" < "${FIFO_OK}" > "${TMP_DIR}/cok.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 6>"${FIFO_OK}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/cok.log" 30 "legit client"
query_daemon "PROTECT ${ACTIVE_CLIENT_PID}" >/dev/null
printf "attest\nshoot\n" >&6
sleep 0.3
grep -E "OK ATTESTED|OK HIT" "${TMP_DIR}/cok.log" | sed 's/^/    /'

printf "  7c) Attacker unloads LKM (rmmod aegis_lkm) mid-session -> re-attestation revoked:\n"
sudo rmmod aegis_lkm
LOADED_LKM=0
printf "attest\nreload\nquit\n" >&6
exec 6>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep -E "ERR ATTEST_LKM_MISSING|ERR ATTESTATION_REQUIRED" "${TMP_DIR}/cok.log" | sed 's/^/    /'

explain "Local integrity checks can always be re-stamped by a determined attacker with disk access, and root can unload a kernel module. Phase 5 closes the trust loop: the Rust server issues a single-use random nonce, verifies a daemon-signed kernel health MAC (eBPF + PID protected + LKM active + VMA clean), verifies the Bytecode VM MAC, and enforces a server-side .text SHA-256 build allowlist before permitting gameplay."
maybe_pause

# ============================================================================
# SCENARIO 8: Daemon Socket Spoofing vs. SO_PEERCRED (Phase 6 Purple Team)
# ============================================================================
banner "SCENARIO 8/15 — Daemon Socket Spoofing (UNPROTECT / ATTEST_REPORT) vs. SO_PEERCRED"

if ! lsmod | grep -q '^aegis_lkm '; then
  sudo insmod "${LKM_KO}"
  LOADED_LKM=1
fi

stop_demo_daemon() {
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  DAEMON_PID=""
  sudo rm -f "${SOCK}"
}

FIFO_S8="${TMP_DIR}/c8.in"
mkfifo "${FIFO_S8}"
"${PROTECTED_BIN}" --host 127.0.0.1 --port "${STRICT_PORT}" --player p6_demo_victim --daemon-sock "${SOCK}" < "${FIFO_S8}" > "${TMP_DIR}/c8.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 7>"${FIFO_S8}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c8.log" 30 "scenario 8 client"

phase_before
stop_demo_daemon
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${ACTIVE_CLIENT_PID}" --insecure-legacy-socket </dev/null > "${TMP_DIR}/daemon_s8_legacy.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_s8_legacy.log" 50 "legacy daemon"
printf "  Unprivileged attacker queries 0666 legacy socket without SO_PEERCRED:\n"
python3 "${PEERCRED_PROBE}" --socket "${SOCK}" --target-pid "${ACTIVE_CLIENT_PID}" --expect-bypass

phase_after
stop_demo_daemon
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${ACTIVE_CLIENT_PID}" </dev/null > "${TMP_DIR}/daemon_s8_hard.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_s8_hard.log" 50 "hardened daemon"
printf "  Same unprivileged attacker against Phase 6 hardened SO_PEERCRED daemon:\n"
python3 "${PEERCRED_PROBE}" --socket "${SOCK}" --target-pid "${ACTIVE_CLIENT_PID}" --expect-blocked
printf "  Meanwhile, legitimate non-root client self-attestation still succeeds:\n"
printf "attest\nquit\n" >&7
exec 7>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep "OK ATTESTED" "${TMP_DIR}/c8.log" | sed 's/^/    /'

explain "In Phases 3-5 the daemon socket was world-writable (0666) without peer authentication, letting any local process strip Ring-0 protection via UNPROTECT or forge a signed kernel MAC for a clean victim PID. Phase 6 enforces Linux SO_PEERCRED on every Unix socket connection: admin commands require peer_uid == 0 (ERR UNAUTHORIZED_PEER), and ATTEST_REPORT requires peer_pid == target_pid or root (ERR ATTEST_PID_MISMATCH)."
maybe_pause

# ============================================================================
# SCENARIO 9: TracerPid:0 Process-Name Spoofing vs. Hardened /proc Parser
# ============================================================================
banner "SCENARIO 9/15 — TracerPid:0 Process-Name Spoofing vs. Hardened /proc Parser"

phase_before
cp "${LEGACY_PROBE}" "${TMP_DIR}/TracerPid:0"
chmod +x "${TMP_DIR}/TracerPid:0"
printf "  Running legacy Ring-3 check renamed to 'TracerPid:0' under GDB:\n"
gdb -nx -q -batch -ex "run --check-debugger" "${TMP_DIR}/TracerPid:0" 2>&1 | grep "LEGACY-PROBE" | sed 's/^/    /'

phase_after
cp "${PROTECTED_BIN}" "${TMP_DIR}/TracerPid:0"
chmod +x "${TMP_DIR}/TracerPid:0"
printf "  Running Phase 6 hardened aegis-client renamed to 'TracerPid:0' under GDB:\n"
set +e
GDB_SPOOF_OUT="$(gdb -nx -q -batch -ex "run --guard-status" "${TMP_DIR}/TracerPid:0" 2>&1)"
set -e
printf "%s\n" "${GDB_SPOOF_OUT}" | grep -E "AEGIS-GUARD|exited with code" | sed 's/^/    /'

explain "Because /proc/self/status puts 'Name:\\t<comm>' on line 1, renaming the binary to 'TracerPid:0' tricked the legacy strstr(buf, \"TracerPid:\") scan into reading 0 even while GDB was attached. Phase 6 requires a start-of-line boundary (buf start or '\\n'), retries SYS_read on EINTR, and fails closed if /proc/self/status is unreadable."
maybe_pause

# ============================================================================
# SCENARIO 10: Ring-3 .so Allowlist Evasion vs. realpath() Canonicalization
# ============================================================================
banner "SCENARIO 10/15 — Ring-3 .so Allowlist Evasion vs. realpath() Canonicalization"

cp "${HOOK_SO}" "${TMP_TRAVERSAL_LIB}"
cp "${HOOK_SO}" "${TMP_VDSO_LIB}"
TRAVERSAL_PATH="/lib/../..${TMP_TRAVERSAL_LIB}"

phase_before
printf "  Legacy prefix/strstr allowlist with LD_PRELOAD=%s (stealth env-wipe):\n" "${TRAVERSAL_PATH}"
AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TRAVERSAL_PATH}" "${LEGACY_PROBE}" --check-preload 2>&1 | grep -E "LEGACY-PROBE|ld-preload" | sed 's/^/    /'
printf "  Legacy allowlist with LD_PRELOAD=%s:\n" "${TMP_VDSO_LIB}"
AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TMP_VDSO_LIB}" "${LEGACY_PROBE}" --check-preload 2>&1 | grep -E "LEGACY-PROBE|ld-preload" | sed 's/^/    /'

phase_after
printf "  Hardened Phase 6 aegis-client with LD_PRELOAD=%s:\n" "${TRAVERSAL_PATH}"
set +e
OUT_TRAV="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TRAVERSAL_PATH}" "${PROTECTED_BIN}" --guard-status 2>&1)"
RC_TRAV=$?
set -e
printf "%s\n" "${OUT_TRAV}" | grep -E "AEGIS-GUARD|ld-preload" | sed 's/^/    /'
printf "    Exit code: %d\n" "${RC_TRAV}"

explain "The legacy Ring-3 check matched raw string prefixes ('/lib/') and loose substrings ('linux-vdso', 'libc.so'), so '/lib/../tmp/evil_libc.so' bypassed both dl_iterate_phdr and dladdr checks. Phase 6 canonicalizes every shared-object path with realpath(), permits vDSO only by exact slash-free kernel name (e.g. linux-vdso.so.1), and verifies that libc symbols resolve to a canonical libc.so* inside /lib or /usr/lib."
maybe_pause

# ============================================================================
# SCENARIO 11: Fileless memfd_create + dlopen vs. LKM & Remote Attestation
# ============================================================================
banner "SCENARIO 11/15 — Fileless memfd_create + dlopen vs. LKM & Remote Attestation"

phase_before
printf "  Loading benign shared library purely from anonymous RAM via memfd_create + dlopen(/proc/self/fd/N):\n"
FIFO_S11="${TMP_DIR}/memfd11.in"
mkfifo "${FIFO_S11}"
"${MEMFD_PROBE}" --lib "${DUMMY_SO}" --wait-stdin --attest 127.0.0.1 "${STRICT_PORT}" "${SOCK}" "${OFFICIAL_HASH}" < "${FIFO_S11}" > "${TMP_DIR}/memfd11.log" 2>&1 &
HARNESS_PID=$!
exec 8>"${FIFO_S11}"
wait_for_log "^READY " "${TMP_DIR}/memfd11.log" 30 "memfd probe"
grep "^READY " "${TMP_DIR}/memfd11.log" | sed 's/^/    /'
printf "    (No malicious .so file was loaded from disk — code ran straight from memfd RAM.)\n"

phase_after
query_daemon "PROTECT ${HARNESS_PID}" >/dev/null
printf "  11a) LKM Maple Tree VMA scan detects executable memfd mapping:\n"
query_daemon "VMA_SCAN ${HARNESS_PID}" | sed 's/^/    /'
printf "  11b) Process attempts Phase 5 remote attestation -> rejected server-side:\n"
printf "go\n" >&8
exec 8>&-
wait "${HARNESS_PID}" || true
HARNESS_PID=""
grep -E "^(DAEMON_REPORT|SERVER_ATTEST) " "${TMP_DIR}/memfd11.log" | sed 's/^/    /'

explain "Fileless dlopen() over memfd_create() avoids touching /tmp on disk, but the kernel still creates an executable file-backed VMA whose d_path() begins with '/memfd:'. Phase 4's LKM flags AEGIS_VMA_FLAG_MEMFD (memfd=1, vma_clean=0), and Phase 5's server refuses gameplay with ERR ATTEST_VMA_ANOMALY."
maybe_pause

# ============================================================================
# SCENARIO 12: Startup TOCTOU Race (t=0) vs. Ring-0 lsm/bprm_check_security
# ============================================================================
banner "SCENARIO 12/15 — Startup TOCTOU Window (t=0) vs. lsm/bprm_check_security"

phase_before
FIFO_T1="${TMP_DIR}/toctou1.in"
mkfifo "${FIFO_T1}"
"${PROTECTED_BIN}" --host 127.0.0.1 --port "${STRICT_PORT}" --player p6_toctou_before --daemon-sock "${SOCK}" < "${FIFO_T1}" > "${TMP_DIR}/toctou1.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 9>"${FIFO_T1}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/toctou1.log" 30 "toctou before client"
printf "  Without --protect-exec, target PID=%d is exposed at t=0 before manual PROTECT:\n" "${ACTIVE_CLIENT_PID}"
python3 -c "import os, sys; fd=os.open(f'/proc/{sys.argv[1]}/mem', os.O_RDONLY); os.close(fd); print(f'    Opened /proc/{sys.argv[1]}/mem cleanly before userspace PROTECT arrived!')" "${ACTIVE_CLIENT_PID}"
printf "quit\n" >&9
exec 9>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""

phase_after
stop_demo_daemon
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-exec "${PROTECTED_BIN}" </dev/null > "${TMP_DIR}/daemon_s12.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_s12.log" 50 "bprm daemon"

FIFO_T2="${TMP_DIR}/toctou2.in"
mkfifo "${FIFO_T2}"
"${PROTECTED_BIN}" --host 127.0.0.1 --port "${STRICT_PORT}" --player p6_toctou_after --daemon-sock "${SOCK}" < "${FIFO_T2}" > "${TMP_DIR}/toctou2.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 9>"${FIFO_T2}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/toctou2.log" 30 "toctou after client"

printf "  Launched aegis-client PID=%d with ZERO manual PROTECT call; immediate mem-reader at t=0:\n" "${ACTIVE_CLIENT_PID}"
set +e
"${MEM_READER}" "${ACTIVE_CLIENT_PID}" 2>&1 | sed 's/^/    /'
set -e
sleep 0.2
printf "  Ring-0 bprm_check_security auto-protection event & block alerts:\n"
grep -E "AUTO_PROTECTED|BLOCKED" "${TMP_DIR}/daemon_s12.log" | tail -n 3 | sed 's/^/    /'
printf "  Daemon STATS: %s\n" "$(query_daemon "STATS")"
printf "quit\n" >&9
exec 9>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""

explain "Registering a PID from userspace after launch leaves a startup TOCTOU race window where an external reader can attach before PROTECT arrives. Phase 6 adds a 4th Ring-0 eBPF LSM hook (lsm/bprm_check_security) that inspects bprm->file->f_inode->i_ino inside execve() and inserts the new TGID into PROTECTED_PIDS synchronously before the first userspace instruction runs."
maybe_pause

# ============================================================================
# PHASE 7 QEMU LAB SETUP (Scenarios 13-15)
# ============================================================================
stop_demo_qemu() {
  if [ -n "${QEMU_MON_SOCK}" ] && [ -S "${QEMU_MON_SOCK}" ]; then
    ${QEMU_CTL} monitor --mon "${QEMU_MON_SOCK}" --cmd "quit" >/dev/null 2>&1 || true
  fi
  if [ -n "${QEMU_PID}" ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
    sleep 0.2
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
  QEMU_PID=""
  QEMU_MON_SOCK=""
}

bash lab/qemu/build-initramfs.sh "${QEMU_DIR}" >/dev/null

RAM_Q1="${TMP_DIR}/demo_q1.ram"
SER_Q1="${TMP_DIR}/demo_q1.ser"
MON_Q1="${TMP_DIR}/demo_q1.mon"
QEMU_MON_SOCK="${MON_Q1}"
bash lab/qemu/run-qemu.sh \
  --profile unsafe --out-dir "${QEMU_DIR}" --ram-mb 512 \
  --ram-file "${RAM_Q1}" --serial-sock "${SER_Q1}" --mon-sock "${MON_Q1}" \
  > "${TMP_DIR}/demo_q1.log" 2>&1 &
QEMU_PID=$!
${QEMU_CTL} wait-boot --serial "${SER_Q1}" --timeout 120 >/dev/null

${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '
insmod /aegis/aegis_lkm.ko
HASH="$(/aegis/aegis-client --print-text-hash)"
/aegis/aegis-daemon --ebpf /aegis/aegis-ebpf --socket /tmp/aegis.sock --protect-exec /aegis/aegis-client >/tmp/daemon.log 2>&1 &
for _ in $(seq 1 60); do grep -q "READY — Ring-0" /tmp/daemon.log && break; sleep 0.2; done
AEGIS_BIND=127.0.0.1:7771 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/s1.log 2>&1 &
AEGIS_BIND=127.0.0.1:7772 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_STRICT_INVARIANTS=1 AEGIS_MIN_SHOT_INTERVAL_MS=200 AEGIS_MAX_MOVE_STEP=10 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/s2.log 2>&1 &
AEGIS_BIND=127.0.0.1:7773 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REQUIRE_PLATFORM_CLEAN=1 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/s3.log 2>&1 &
AEGIS_BIND=127.0.0.1:7774 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REJECT_HYPERVISOR=1 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/s4.log 2>&1 &
for f in s1 s2 s3 s4; do for _ in $(seq 1 40); do grep -q "listening on" "/tmp/${f}.log" && break; sleep 0.1; done; done
' >/dev/null

# ============================================================================
# SCENARIO 13: Out-of-Band Physical RAM DMA Tampering vs. Server Invariants
# ============================================================================
banner "SCENARIO 13/15 — Out-of-Band Physical RAM DMA (QEMU) vs. Server Invariants"

phase_before
printf "  Inside QEMU guest (eBPF LSM + LKM + Attestation active), software mem-reader is blocked,\n"
printf "  but EXTERNAL dma-sim writes directly to guest physical RAM with ZERO Ring-0 alerts:\n"
${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '
mkfifo /tmp/d13a.in
/aegis/aegis-client --host 127.0.0.1 --port 7771 --player dma_demo --daemon-sock /tmp/aegis.sock --attest </tmp/d13a.in >/tmp/d13a.log 2>&1 &
echo $! > /tmp/d13a.pid
exec 3>/tmp/d13a.in
for _ in $(seq 1 60); do grep -q "OK ATTESTED" /tmp/d13a.log && break; sleep 0.2; done
/aegis/mem-reader "$(cat /tmp/d13a.pid)" 2>&1 || true
' | sed 's/^/    /'
"${DMA_SIM}" --ram-file "${RAM_Q1}" --expect-hp 100 --set-hp 9999 --set-ammo 99 --set-score 133700 | sed 's/^/    /'
${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 30 --cmd '
printf "local\nguard\nshoot\nquit\n" >&3
exec 3>&-
wait "$(cat /tmp/d13a.pid)" 2>/dev/null || true
grep -E "\[LOCAL\]|STATUS: CLEAN|OK HIT" /tmp/d13a.log | tail -n 4
' | sed 's/^/    /'

phase_after
printf "  Same DMA write against Phase 7 strict server (AEGIS_STRICT_INVARIANTS=1) + behavioral checks:\n"
${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '
mkfifo /tmp/d13b.in
/aegis/aegis-client --host 127.0.0.1 --port 7772 --player dma_strict --daemon-sock /tmp/aegis.sock --attest </tmp/d13b.in >/tmp/d13b.log 2>&1 &
echo $! > /tmp/d13b.pid
exec 4>/tmp/d13b.in
for _ in $(seq 1 60); do grep -q "OK ATTESTED" /tmp/d13b.log && break; sleep 0.2; done
' >/dev/null
"${DMA_SIM}" --ram-file "${RAM_Q1}" --expect-hp 100 --set-hp 9999 --set-ammo 99 --set-score 133700 | grep "DMA-WRITE" | sed 's/^/    /'
${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 30 --cmd '
printf "shoot\nshoot\nquit\n" >&4
exec 4>&-
wait "$(cat /tmp/d13b.pid)" 2>/dev/null || true
grep -E "ERR INVARIANT_|ERR SESSION_REVOKED" /tmp/d13b.log
printf "shoot\nshoot\nmove 50 50\nquit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7772 --player speed_test --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep -E "ERR INVARIANT_"
' | sed 's/^/    /'

explain "Unmediated physical RAM / PCIe DMA writes bypass the CPU MMU and never invoke Linux syscalls or LSM hooks, so Ring-0 stays silent (0 new alerts) and .text stays CLEAN. Phase 7 proves this hardware boundary directly in QEMU and compensates at the authoritative server with strict state-desync rejection (ERR INVARIANT_STATE_DESYNC -> SESSION_REVOKED), shot cooldown enforcement (ERR INVARIANT_RATE_LIMIT), and movement-velocity bounds (ERR INVARIANT_SPEED_HACK)."
maybe_pause

# ============================================================================
# SCENARIO 14: Unprotected PCIe Bus & Rogue DMA Device vs. Virtual Intel VT-d IOMMU
# ============================================================================
banner "SCENARIO 14/15 — Unmediated PCIe Bus & Rogue Device vs. Virtual Intel VT-d IOMMU"

phase_before
printf "  QEMU profile=unsafe (no IOMMU, rogue PCIe DMA device edu 1234:11e8 attached):\n"
${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '
/aegis/aegis-daemon --audit-platform-only || true
printf "quit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7773 --player plat_bad --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep "ERR ATTEST_"
' | sed 's/^/    /'

# Also run Scenario 15 stealth test on QEMU 1 before shutting it down to avoid a 3rd boot
S15_STEALTH_BEFORE="$(${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '/aegis/hv-detect --cpuid-only')"
S15_STEALTH_AFTER="$(${QEMU_CTL} exec --serial "${SER_Q1}" --timeout 45 --cmd '
/aegis/hv-detect --samples 200 || true
printf "quit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7774 --player hv_bad --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep "ERR ATTEST_"
')"

stop_demo_qemu

phase_after
SER_Q2="${TMP_DIR}/demo_q2.ser"
MON_Q2="${TMP_DIR}/demo_q2.mon"
QEMU_MON_SOCK="${MON_Q2}"
bash lab/qemu/run-qemu.sh \
  --profile iommu --out-dir "${QEMU_DIR}" --ram-mb 512 \
  --serial-sock "${SER_Q2}" --mon-sock "${MON_Q2}" \
  > "${TMP_DIR}/demo_q2.log" 2>&1 &
QEMU_PID=$!
${QEMU_CTL} wait-boot --serial "${SER_Q2}" --timeout 120 >/dev/null

printf "  QEMU profile=iommu (Intel VT-d IOMMU active, intel_iommu=on, clean PCIe allowlist):\n"
${QEMU_CTL} exec --serial "${SER_Q2}" --timeout 60 --cmd '
insmod /aegis/aegis_lkm.ko
HASH="$(/aegis/aegis-client --print-text-hash)"
/aegis/aegis-daemon --ebpf /aegis/aegis-ebpf --socket /tmp/aegis.sock --protect-exec /aegis/aegis-client >/tmp/daemon.log 2>&1 &
for _ in $(seq 1 60); do grep -q "READY — Ring-0" /tmp/daemon.log && break; sleep 0.2; done
AEGIS_BIND=127.0.0.1:7775 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REQUIRE_PLATFORM_CLEAN=1 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/s5.log 2>&1 &
for _ in $(seq 1 40); do grep -q "listening on" /tmp/s5.log && break; sleep 0.1; done
/aegis/aegis-daemon --audit-platform-only
printf "quit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7775 --player plat_ok --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep "OK ATTESTED"
' | sed 's/^/    /'
stop_demo_qemu

explain "Without an active IOMMU, any PCIe bus-mastering card can read or write arbitrary host physical RAM. Phase 7 adds platform telemetry in aegis-daemon auditing /sys/kernel/iommu_groups, /proc/cmdline, and /sys/bus/pci/devices against a vendor:device allowlist — rejecting unsafe hosts (1234:11e8 + IOMMU_INACTIVE -> ERR ATTEST_PLATFORM_UNSAFE) while passing VT-d isolated guests (PLATFORM_CLEAN -> OK ATTESTED)."
maybe_pause

# ============================================================================
# SCENARIO 15: Ring -1 Hypervisor Stealth Evasion vs. Multi-Signal Detection
# ============================================================================
banner "SCENARIO 15/15 — Ring -1 Hypervisor Stealth (-hypervisor) vs. Multi-Signal Detection"

phase_before
printf "  QEMU launched with '-cpu max,-hypervisor' hides CPUID leaf 0x1 bit 31, fooling naive CPUID-only checks:\n"
printf "%s\n" "${S15_STEALTH_BEFORE}" | sed 's/^/    /'

phase_after
printf "  15a) Multi-signal hv-detect inside stealth QEMU (exposes QEMU DMI + BOCHS ACPI + rejects ATTEST):\n"
printf "%s\n" "${S15_STEALTH_AFTER}" | sed 's/^/    /'
printf "  15b) Hardware VT-x Ring -1 reference on Lima vz (real VM-exit cycle spike vs. ~116 cyc bare metal):\n"
"${HV_DETECT}" --samples 200 2>&1 | sed 's/^/    /' || true

explain "Single-signal CPUID bit-31 checks are trivially bypassed by Ring -1 hypervisors ('-cpu max,-hypervisor'). Phase 7 combines CPUID leaf 0x40000000, DMI/SMBIOS, ACPI OEM headers (BOCHS BXPC), and serialized RDTSC+CPUID VM-exit timing (~116 cycles bare metal vs. ~6,800-7,700 cycles under Apple VZ hardware VT-x) so stealth hypervisors are caught and rejected when AEGIS_REJECT_HYPERVISOR=1."

printf "\n%s========================================================================%s\n" "${GREEN}${BOLD}" "${RESET}"
printf "%s Demo complete (ALL 8 PHASES: 0-7, 15 Red vs. Blue scenarios validated)!%s\n" "${GREEN}${BOLD}" "${RESET}"
printf "%s========================================================================%s\n" "${GREEN}${BOLD}" "${RESET}"
