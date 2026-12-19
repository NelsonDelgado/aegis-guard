#!/usr/bin/env bash
# Phase 4 Automated Validation:
#   1. Loads kernel-guard/lkm/aegis_lkm.ko (Maple Tree VMA scanner -> /dev/aegis)
#   2. Verifies LKM_STATUS via aegis-daemon Unix socket
#   3. Scans a clean protected aegis-client process -> expects VMA_CLEAN (zero false positives)
#   4. Scans VMA harness in --mode rwx -> expects VMA_ANOMALY with RWX|ANON_EXEC at exact mmap address
#   5. Scans VMA harness in --mode wx  -> expects VMA_ANOMALY with ANON_EXEC (rwx=0) at exact mprotect address
#   6. Scans VMA harness in --mode untrusted-lib (/tmp/libaegis_dummy_untrusted.so) -> expects UNTRUSTED_PATH
#   7. Unloads aegis_lkm cleanly and verifies /dev/aegis is removed
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

LKM_KO="./kernel-guard/lkm/aegis_lkm.ko"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"
SERVER_BIN="./target-app/server/target/debug/aegis-server"
CLIENT_BIN="./target-app/client/aegis-client"
HARNESS_BIN="./redteam-suite/shellcode-injector/shellcode-injector"
DUMMY_SO="./redteam-suite/shellcode-injector/libdummy_untrusted.so"

TMP_DIR="$(mktemp -d /tmp/aegis-phase4.XXXXXX)"
chmod 755 "${TMP_DIR}"
SOCK="${TMP_DIR}/daemon.sock"
TMP_LIB="/tmp/libaegis_dummy_untrusted_$$.so"

SERVER_PID=""
DAEMON_PID=""
CLIENT_PID=""
HARNESS_PID=""
LOADED_LKM=0

cleanup() {
  for p in "${HARNESS_PID}" "${CLIENT_PID}" "${SERVER_PID}"; do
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
  rm -f "${TMP_LIB}"
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

wait_for_log() {
  local pattern="$1" file="$2" retries="${3:-30}" label="${4:-process}"
  for _ in $(seq 1 "${retries}"); do
    if grep -q "${pattern}" "${file}" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: Timed out waiting for ${label}:" >&2
  cat "${file}" 2>/dev/null >&2 || true
  exit 1
}

send_cmd() {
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

echo "=== Phase 4 Test: LKM Maple Tree VMA Integrity Scanner (/dev/aegis) ==="

# Ensure clean LKM state before loading
if lsmod | grep -q '^aegis_lkm '; then
  sudo rmmod aegis_lkm
fi

echo "[1/6] Loading ${LKM_KO} into Linux kernel $(uname -r)..."
sudo insmod "${LKM_KO}"
LOADED_LKM=1

if [ ! -c /dev/aegis ]; then
  echo "FAIL: /dev/aegis character device was not created!" >&2
  exit 1
fi
echo "  PASS: /dev/aegis created ($(ls -l /dev/aegis))"

echo "[2/6] Starting aegis-daemon and verifying LKM_STATUS..."
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" </dev/null > "${TMP_DIR}/daemon.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon.log" 50 "aegis-daemon"

LKM_ST="$(send_cmd "LKM_STATUS")"
echo "  LKM_STATUS -> ${LKM_ST}"
echo "${LKM_ST}" | grep -q "OK LKM_ACTIVE version=0x00010000"

echo "[3/6] Scanning clean protected aegis-client (expecting VMA_CLEAN, zero false positives)..."
PORT=17794
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

FIFO="${TMP_DIR}/client.in"
mkfifo "${FIFO}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player phase4_clean < "${FIFO}" > "${TMP_DIR}/client.log" 2>&1 &
CLIENT_PID=$!
exec 3>"${FIFO}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/client.log" 30 "aegis-client"

CLEAN_RES="$(send_cmd "VMA_SCAN ${CLIENT_PID}")"
echo "  VMA_SCAN(clean) -> ${CLEAN_RES}"
echo "${CLEAN_RES}" | grep -q "^VMA_CLEAN pid=${CLIENT_PID} "

printf "quit\n" >&3
exec 3>&-
wait "${CLIENT_PID}" || true
CLIENT_PID=""
echo "  PASS: Clean client reported zero VMA anomalies."

echo "[4/6] Scanning RWX anonymous executable mapping (--mode rwx)..."
"${HARNESS_BIN}" --mode rwx --hold-sec 20 > "${TMP_DIR}/rwx.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/rwx.log" 30 "rwx harness"
RWX_LINE="$(cat "${TMP_DIR}/rwx.log")"
RWX_ADDR="$(echo "${RWX_LINE}" | sed -n 's/.*ADDR=\(0x[0-9a-fA-F]*\).*/\1/p')"
echo "  Harness: ${RWX_LINE}"

RWX_RES="$(send_cmd "VMA_SCAN ${HARNESS_PID}")"
echo "  VMA_SCAN(rwx) -> ${RWX_RES}"
echo "${RWX_RES}" | grep -q "^VMA_ANOMALY pid=${HARNESS_PID} "
echo "${RWX_RES}" | grep -q "rwx=1 anon_exec=1"
echo "${RWX_RES}" | grep -q "${RWX_ADDR}-.*:RWX|ANON_EXEC:<anonymous>"

kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""
echo "  PASS: RWX anonymous mapping detected at exact address ${RWX_ADDR}."

echo "[5/6] Scanning W^X staged anonymous executable mapping (mmap RW -> mprotect RX)..."
"${HARNESS_BIN}" --mode wx --hold-sec 20 > "${TMP_DIR}/wx.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/wx.log" 30 "wx harness"
WX_LINE="$(cat "${TMP_DIR}/wx.log")"
WX_ADDR="$(echo "${WX_LINE}" | sed -n 's/.*ADDR=\(0x[0-9a-fA-F]*\).*/\1/p')"
echo "  Harness: ${WX_LINE}"

WX_RES="$(send_cmd "VMA_SCAN ${HARNESS_PID}")"
echo "  VMA_SCAN(wx) -> ${WX_RES}"
echo "${WX_RES}" | grep -q "^VMA_ANOMALY pid=${HARNESS_PID} "
echo "${WX_RES}" | grep -q "rwx=0 anon_exec=1"
echo "${WX_RES}" | grep -q "${WX_ADDR}-.*:ANON_EXEC:<anonymous>"

kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""
echo "  PASS: W^X anonymous executable mapping detected despite rwx=0 at ${WX_ADDR}."

echo "[6/6] Scanning untrusted shared library loaded from /tmp/ (--mode untrusted-lib)..."
cp "${DUMMY_SO}" "${TMP_LIB}"
"${HARNESS_BIN}" --mode untrusted-lib --lib "${TMP_LIB}" --hold-sec 20 > "${TMP_DIR}/lib.log" 2>&1 &
HARNESS_PID=$!
wait_for_log "^READY " "${TMP_DIR}/lib.log" 30 "untrusted-lib harness"
LIB_LINE="$(cat "${TMP_DIR}/lib.log")"
echo "  Harness: ${LIB_LINE}"

LIB_RES="$(send_cmd "VMA_SCAN ${HARNESS_PID}")"
echo "  VMA_SCAN(untrusted-lib) -> ${LIB_RES}"
echo "${LIB_RES}" | grep -q "^VMA_ANOMALY pid=${HARNESS_PID} "
echo "${LIB_RES}" | grep -q "untrusted=1"
echo "${LIB_RES}" | grep -q "UNTRUSTED_PATH:${TMP_LIB}"

kill "${HARNESS_PID}" 2>/dev/null || true
wait "${HARNESS_PID}" || true
HARNESS_PID=""
echo "  PASS: Untrusted library ${TMP_LIB} flagged by LKM allowlist."

echo ""
echo "Daemon VMA alerts logged:"
grep "\[VMA-ALERT\]" "${TMP_DIR}/daemon.log" | sed 's/^/  /'

# Verify clean unload removes /dev/aegis
sudo rmmod aegis_lkm
LOADED_LKM=0
if [ -e /dev/aegis ]; then
  echo "FAIL: /dev/aegis still exists after rmmod!" >&2
  exit 1
fi
echo ""
echo "=== ALL PHASE 4 CHECKS PASSED ==="
