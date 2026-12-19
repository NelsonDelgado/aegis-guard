#!/usr/bin/env bash
# Phase 6 Automated Validation: Advanced Red Team -> Purple Team Hardening Loop
#   1. Daemon Unix socket SO_PEERCRED isolation (UNPROTECT / VMA_SCAN / cross-PID ATTEST_REPORT)
#   2. Ring-3 TracerPid:0 process-name spoofing under GDB vs. start-of-line parser
#   3. Ring-3 .so allowlist evasion (/lib/../tmp/... & linux-vdso spoof) vs. realpath() canonicalization
#   4. Fileless memfd_create + dlopen vs. Phase 4 LKM Maple Tree & Phase 5 Remote Attestation
#   5. Startup TOCTOU window (t=0) vs. Ring-0 lsm/bprm_check_security auto-protection
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
CLIENT_BIN="./target-app/client/aegis-client"
MEM_READER="./redteam-suite/mem-reader/mem-reader"
HOOK_SO="./redteam-suite/ld-preload-hook/libhook.so"
DUMMY_SO="./redteam-suite/shellcode-injector/libdummy_untrusted.so"
LEGACY_PROBE="./redteam-suite/advanced-bypasses/legacy-guard-probe"
MEMFD_PROBE="./redteam-suite/advanced-bypasses/memfd-probe"
PEERCRED_PROBE="./redteam-suite/advanced-bypasses/src/daemon_peercred_probe.py"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"
LKM_KO="./kernel-guard/lkm/aegis_lkm.ko"

TMP_DIR="$(mktemp -d /tmp/aegis-phase6.XXXXXX)"
chmod 755 "${TMP_DIR}"
SOCK="${TMP_DIR}/daemon.sock"
PORT=17797

TMP_TRAVERSAL_LIB="/tmp/aegis_p6_$$_libc.so"
TMP_VDSO_LIB="/tmp/aegis_p6_$$_linux-vdso.so_libc.so"

SERVER_PID=""
DAEMON_PID=""
ACTIVE_CLIENT_PID=""
MEMFD_PID=""
LOADED_LKM=0

cleanup() {
  for p in "${MEMFD_PID}" "${ACTIVE_CLIENT_PID}" "${SERVER_PID}"; do
    if [ -n "${p}" ] && kill -0 "${p}" 2>/dev/null; then
      kill "${p}" 2>/dev/null || true
      wait "${p}" 2>/dev/null || true
    fi
  done
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [ "${LOADED_LKM}" -eq 1 ] && lsmod | grep -q '^aegis_lkm '; then
    sudo rmmod aegis_lkm || true
  fi
  rm -f "${TMP_TRAVERSAL_LIB}" "${TMP_VDSO_LIB}"
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

wait_for_log() {
  local pattern="$1" file="$2" retries="${3:-40}" label="${4:-process}"
  for _ in $(seq 1 "${retries}"); do
    if grep -q "${pattern}" "${file}" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "[FAIL] Timed out waiting for ${label}:" >&2
  cat "${file}" 2>/dev/null >&2 || true
  exit 1
}

stop_daemon() {
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  DAEMON_PID=""
  sudo rm -f "${SOCK}"
}

send_daemon_root() {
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

if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "[FAIL] 'bpf' is not active in /sys/kernel/security/lsm" >&2
  exit 1
fi

echo "================================================================"
echo " AegisGuard — Phase 6 Validation (Purple Team Hardening Loop)"
echo "================================================================"

OFFICIAL_HASH="$("${CLIENT_BIN}" --print-text-hash)"

if lsmod | grep -q '^aegis_lkm '; then
  sudo rmmod aegis_lkm
fi
sudo insmod "${LKM_KO}"
LOADED_LKM=1

AEGIS_BIND="127.0.0.1:${PORT}" \
AEGIS_REQUIRE_ATTESTATION=1 \
AEGIS_ALLOWED_TEXT_HASHES="${OFFICIAL_HASH}" \
  "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

# ----------------------------------------------------------------------------
# TEST 1/5: Daemon Unix Socket SO_PEERCRED Bypass -> Hardening
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 1/5] Daemon Unix socket spoofing (UNPROTECT / ATTEST_REPORT) vs. SO_PEERCRED..."

FIFO1="${TMP_DIR}/c1.in"
mkfifo "${FIFO1}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player p6_victim --daemon-sock "${SOCK}" < "${FIFO1}" > "${TMP_DIR}/c1.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 3>"${FIFO1}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c1.log" 30 "victim client"

# 1a) BEFORE: legacy insecure socket allows unprivileged UNPROTECT & cross-PID ATTEST_REPORT
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${ACTIVE_CLIENT_PID}" --insecure-legacy-socket </dev/null > "${TMP_DIR}/daemon_legacy.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_legacy.log" 50 "legacy daemon"

python3 "${PEERCRED_PROBE}" --socket "${SOCK}" --target-pid "${ACTIVE_CLIENT_PID}" --expect-bypass
echo "  Confirmed [BEFORE]: legacy socket accepted unprivileged ATTEST_REPORT, VMA_SCAN & UNPROTECT."
stop_daemon

# 1b) AFTER: default hardened daemon enforces SO_PEERCRED
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${ACTIVE_CLIENT_PID}" </dev/null > "${TMP_DIR}/daemon_hard.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_hard.log" 50 "hardened daemon"

python3 "${PEERCRED_PROBE}" --socket "${SOCK}" --target-pid "${ACTIVE_CLIENT_PID}" --expect-blocked
# Confirm legitimate non-root client self-attestation still succeeds
printf "attest\nshoot\nquit\n" >&3
exec 3>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep -q "OK ATTESTED" "${TMP_DIR}/c1.log"
grep -q "OK HIT .* ATTESTED=1" "${TMP_DIR}/c1.log"
echo "  PASS [AFTER]: SO_PEERCRED blocked unprivileged UNPROTECT/VMA_SCAN/cross-PID ATTEST_REPORT while legitimate self-attestation passed."

# ----------------------------------------------------------------------------
# TEST 2/5: Ring-3 TracerPid:0 Process-Name Spoofing -> Start-of-Line Parser
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 2/5] Ring-3 TracerPid:0 process-name spoofing under GDB..."

cp "${LEGACY_PROBE}" "${TMP_DIR}/TracerPid:0"
chmod +x "${TMP_DIR}/TracerPid:0"
LEGACY_GDB_OUT="$(gdb -nx -q -batch -ex "run --check-debugger" "${TMP_DIR}/TracerPid:0" 2>&1)"
echo "${LEGACY_GDB_OUT}" | grep -q "tracer_pid=0 status=CLEAN"
echo "  Confirmed [BEFORE]: legacy strstr() parser was fooled by Name:\\tTracerPid:0 under GDB (status=CLEAN)."

cp "${CLIENT_BIN}" "${TMP_DIR}/TracerPid:0"
chmod +x "${TMP_DIR}/TracerPid:0"
set +e
HARD_GDB_OUT="$(gdb -nx -q -batch -ex "run --guard-status" "${TMP_DIR}/TracerPid:0" 2>&1)"
set -e
echo "${HARD_GDB_OUT}" | grep -q "DEBUGGER"
echo "${HARD_GDB_OUT}" | grep -q "exited with code 052"
echo "  PASS [AFTER]: hardened start-of-line parser ignored Name:\\tTracerPid:0 and caught real GDB TracerPid (exit 42)."

# ----------------------------------------------------------------------------
# TEST 3/5: Ring-3 .so Allowlist Evasion -> realpath() Canonicalization
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 3/5] Ring-3 .so allowlist evasion (/lib/../tmp/... & linux-vdso spoof)..."

cp "${HOOK_SO}" "${TMP_TRAVERSAL_LIB}"
cp "${HOOK_SO}" "${TMP_VDSO_LIB}"

TRAVERSAL_PATH="/lib/../..${TMP_TRAVERSAL_LIB}"
LEGACY_TRAV_OUT="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TRAVERSAL_PATH}" "${LEGACY_PROBE}" --check-preload 2>&1)"
echo "${LEGACY_TRAV_OUT}" | grep -q "preload_check flags=0x0 status=CLEAN"
LEGACY_VDSO_OUT="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TMP_VDSO_LIB}" "${LEGACY_PROBE}" --check-preload 2>&1)"
echo "${LEGACY_VDSO_OUT}" | grep -q "preload_check flags=0x0 status=CLEAN"
echo "  Confirmed [BEFORE]: legacy prefix/strstr allowlist missed both ${TRAVERSAL_PATH} and ${TMP_VDSO_LIB}."

set +e
HARD_TRAV_OUT="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TRAVERSAL_PATH}" "${CLIENT_BIN}" --guard-status 2>&1)"
RC_TRAV=$?
HARD_VDSO_OUT="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${TMP_VDSO_LIB}" "${CLIENT_BIN}" --guard-status 2>&1)"
RC_VDSO=$?
set -e
test "${RC_TRAV}" -eq 42
test "${RC_VDSO}" -eq 42
echo "${HARD_TRAV_OUT}" | grep -q "LD_PRELOAD"
echo "${HARD_TRAV_OUT}" | grep -q "SYMBOL_HOOK"
echo "${HARD_VDSO_OUT}" | grep -q "LD_PRELOAD"
echo "${HARD_VDSO_OUT}" | grep -q "SYMBOL_HOOK"
echo "  PASS [AFTER]: realpath() canonicalization + exact vDSO check caught both evasions (exit 42, LD_PRELOAD|SYMBOL_HOOK)."

# ----------------------------------------------------------------------------
# TEST 4/5: Fileless memfd_create + dlopen vs. LKM & Remote Attestation
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 4/5] Fileless memfd_create + dlopen vs. Phase 4 LKM & Phase 5 Attestation..."

FIFO_M="${TMP_DIR}/memfd.in"
mkfifo "${FIFO_M}"
"${MEMFD_PROBE}" --lib "${DUMMY_SO}" --wait-stdin --attest 127.0.0.1 "${PORT}" "${SOCK}" "${OFFICIAL_HASH}" < "${FIFO_M}" > "${TMP_DIR}/memfd.log" 2>&1 &
MEMFD_PID=$!
exec 4>"${FIFO_M}"
wait_for_log "^READY " "${TMP_DIR}/memfd.log" 30 "memfd-probe"

grep -q "RESULT=7" "${TMP_DIR}/memfd.log"
send_daemon_root "PROTECT ${MEMFD_PID}" | grep -q "^OK PROTECTED "
VMA_OUT="$(send_daemon_root "VMA_SCAN ${MEMFD_PID}")"
echo "  LKM VMA_SCAN: ${VMA_OUT}"
echo "${VMA_OUT}" | grep -q "^VMA_ANOMALY "
echo "${VMA_OUT}" | grep -q "memfd=1"
echo "${VMA_OUT}" | grep -q "MEMFD"

# Unblock memfd-probe to request ATTEST_REPORT + ATTEST from server
printf "go\n" >&4
exec 4>&-
wait "${MEMFD_PID}" || true
MEMFD_PID=""

grep -q "DAEMON_REPORT ATTEST_REPORT .*vma_clean=0" "${TMP_DIR}/memfd.log"
grep -q "SERVER_ATTEST ERR ATTEST_VMA_ANOMALY" "${TMP_DIR}/memfd.log"
echo "  PASS: memfd_create + dlopen caught by LKM (memfd=1, vma_clean=0) and rejected server-side (ERR ATTEST_VMA_ANOMALY)."

# ----------------------------------------------------------------------------
# TEST 5/5: Startup TOCTOU Race (t=0) vs. Ring-0 lsm/bprm_check_security
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 5/5] Startup TOCTOU window (t=0) vs. lsm/bprm_check_security auto-protection..."

# 5a) BEFORE: without --protect-exec, target launched at t=0 is exposed before manual PROTECT
FIFO_B="${TMP_DIR}/toctou_before.in"
mkfifo "${FIFO_B}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player p6_toctou_before --daemon-sock "${SOCK}" < "${FIFO_B}" > "${TMP_DIR}/toctou_before.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 5>"${FIFO_B}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/toctou_before.log" 30 "toctou before client"

python3 -c "import os, sys; fd=os.open(f'/proc/{sys.argv[1]}/mem', os.O_RDONLY); os.close(fd)" "${ACTIVE_CLIENT_PID}"
echo "  Confirmed [BEFORE]: without bprm_check_security, /proc/${ACTIVE_CLIENT_PID}/mem opened cleanly at t=0."
printf "quit\n" >&5
exec 5>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
stop_daemon

# 5b) AFTER: daemon with --protect-exec auto-protects aegis-client inside execve() at t=0
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-exec "${CLIENT_BIN}" </dev/null > "${TMP_DIR}/daemon_bprm.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon_bprm.log" 50 "bprm daemon"

FIFO_A="${TMP_DIR}/toctou_after.in"
mkfifo "${FIFO_A}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player p6_toctou_after --daemon-sock "${SOCK}" < "${FIFO_A}" > "${TMP_DIR}/toctou_after.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 6>"${FIFO_A}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/toctou_after.log" 30 "toctou after client"

# Zero manual PROTECT calls — immediate memory read at t=0 must fail with EPERM!
set +e
MEM_OUT="$("${MEM_READER}" "${ACTIVE_CLIENT_PID}" 2>&1)"
MEM_RC=$?
set -e
test "${MEM_RC}" -ne 0
echo "${MEM_OUT}" | grep -qiE "Permission denied|EPERM|Failed"

sleep 0.2
grep -q "action=AUTO_PROTECTED hook=bprm_check_security.*target_pid=${ACTIVE_CLIENT_PID}" "${TMP_DIR}/daemon_bprm.log"
STATS_OUT="$(send_daemon_root "STATS")"
echo "  Daemon STATS: ${STATS_OUT}"
echo "${STATS_OUT}" | grep -q "auto_protected=1"

# Even remote attestation succeeds immediately with zero manual PROTECT!
printf "attest\nquit\n" >&6
exec 6>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep -q "OK ATTESTED" "${TMP_DIR}/toctou_after.log"
echo "  PASS [AFTER]: lsm/bprm_check_security auto-protected PID at execve (t=0), blocked mem-reader in Ring 0, and passed ATTEST with zero manual PROTECT."

echo ""
echo "================================================================"
echo " ALL PHASE 6 PURPLE TEAM VALIDATION CHECKS PASSED! (5/5)"
echo "================================================================"
