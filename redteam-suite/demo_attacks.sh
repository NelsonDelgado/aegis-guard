#!/usr/bin/env bash
# AegisGuard Interactive Red vs. Blue Showcase (Phases 0-5, expanding in Phases 6-7)
# Runs every attack first against the UNPROTECTED baseline binary (showing it succeed),
# then against the PROTECTED AegisGuard stack (showing how and why it fails).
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
LKM_KO="./kernel-guard/lkm/aegis_lkm.ko"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"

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
LOADED_LKM=0
PRELOADED_LKM=0
if lsmod | grep -q '^aegis_lkm '; then
  PRELOADED_LKM=1
fi
TMP_UNTRUSTED_LIB="/tmp/libaegis_demo_untrusted_$$.so"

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
  rm -f "${TMP_UNTRUSTED_LIB}"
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
banner "SCENARIO 1/7 — Static ELF .text Patching (verify_license_key bypass)"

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
banner "SCENARIO 2/7 — LD_PRELOAD & libc GOT/PLT Hooking (Stealth Mode)"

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
banner "SCENARIO 3/7 — Static Reverse Engineering (Strings, CFG & Virtualization)"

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
banner "SCENARIO 4/7 — External Memory Tampering (/proc/pid/mem & process_vm_readv)"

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
banner "SCENARIO 5/7 — GDB Debugging, 0xCC Breakpoints & External SIGSTOP"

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
banner "SCENARIO 6/7 — Anonymous Executable Memory (RWX / W^X) & Untrusted Library"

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
  python3 -c '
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
banner "SCENARIO 7/7 — Re-Stamped Client & Unloaded LKM vs. Remote Attestation"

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

printf "\n%s========================================================================%s\n" "${GREEN}${BOLD}" "${RESET}"
printf "%s Demo complete (Phases 0-5). Upcoming Phases 6-7 will add advanced%s\n" "${GREEN}${BOLD}" "${RESET}"
printf "%s Purple Team bypasses and QEMU DMA/hypervisor simulation labs.%s\n" "${GREEN}${BOLD}" "${RESET}"
printf "%s========================================================================%s\n" "${GREEN}${BOLD}" "${RESET}"
