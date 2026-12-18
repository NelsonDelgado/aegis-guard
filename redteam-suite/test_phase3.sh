#!/usr/bin/env bash
# Automated Phase 3 validation script (run inside the Linux VM).
# Verifies Ring-0 eBPF LSM protection against:
#   1. mem-reader scanning /proc/<pid>/maps -> blocked with EPERM (lsm/file_open).
#   2. Direct open("/proc/<pid>/mem") -> blocked with EPERM (lsm/file_open / ptrace_access_check).
#   3. Direct process_vm_readv() syscall -> blocked with EPERM (lsm/ptrace_access_check).
#   4. gdb -p <pid> attach -> blocked with EPERM (lsm/ptrace_access_check).
#   5. External SIGSTOP + real-time RingBuf alerts & STATS counters in aegis-daemon.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
CLIENT_BIN="./target-app/client/aegis-client"
MEM_READER="./redteam-suite/mem-reader/mem-reader"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"

TMP_DIR="$(mktemp -d /tmp/aegis-phase3.XXXXXX)"
chmod 755 "${TMP_DIR}"
SERVER_PID=""
CLIENT_PID=""
DAEMON_PID=""

cleanup() {
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [ -n "${CLIENT_PID}" ] && kill -0 "${CLIENT_PID}" 2>/dev/null; then
    kill "${CLIENT_PID}" 2>/dev/null || true
    wait "${CLIENT_PID}" 2>/dev/null || true
  fi
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "================================================================"
echo " AegisGuard — Phase 3 Validation (Ring-0 eBPF LSM + Daemon)"
echo "================================================================"

# Verify BPF LSM is active
if ! grep -qw bpf /sys/kernel/security/lsm; then
  echo "[FAIL] 'bpf' is not active in /sys/kernel/security/lsm ($(cat /sys/kernel/security/lsm))."
  exit 1
fi
echo "Active kernel LSMs: $(cat /sys/kernel/security/lsm)"

wait_for_log() {
  local pattern="$1" file="$2" retries="${3:-30}" label="${4:-process}"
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

# Start authoritative Rust server
PORT=17780
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

# Start protected aegis-client over FIFO so it stays alive
FIFO="${TMP_DIR}/client.in"
mkfifo "${FIFO}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player ring0_hero --info < "${FIFO}" > "${TMP_DIR}/client.log" 2>&1 &
CLIENT_PID=$!
exec 3>"${FIFO}"

wait_for_log "\[LOCAL\]" "${TMP_DIR}/client.log" 30 "aegis-client"

STATE_ADDR="$(grep '&g_player_state=' "${TMP_DIR}/client.log" | awk '{print $3}')"
echo "Protected target running: PID=${CLIENT_PID}, &g_player_state=${STATE_ADDR}"

# Start privileged aegis-daemon (loads eBPF LSM hooks and protects CLIENT_PID)
SOCK="${TMP_DIR}/aegis-daemon.sock"
sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" --protect-pid "${CLIENT_PID}" </dev/null > "${TMP_DIR}/daemon.log" 2>&1 &
DAEMON_PID=$!

wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon.log" 50 "aegis-daemon"
echo "aegis-daemon active and protecting PID=${CLIENT_PID}."

echo ""
echo "[TEST 1/5] mem-reader (/proc/<pid>/maps + /proc/<pid>/mem) Blocked by Kernel"
echo "----------------------------------------------------------------"
set +e
MEM_OUT="$("${MEM_READER}" "${CLIENT_PID}" --set-hp 9999 2>&1)"
RC=$?
set -e
echo "${MEM_OUT}"
if [ "${RC}" -ne 0 ] && echo "${MEM_OUT}" | grep -q "Operation not permitted"; then
  echo "[PASS] TEST 1: mem-reader blocked with EPERM (errno=1)."
else
  echo "[FAIL] TEST 1: Expected EPERM blocking mem-reader, got rc=${RC}."
  exit 1
fi

echo ""
echo "[TEST 2/5] Direct open('/proc/<pid>/mem') Blocked by lsm/file_open"
echo "----------------------------------------------------------------"
set +e
OPEN_OUT="$(python3 -c "import os; os.open('/proc/${CLIENT_PID}/mem', os.O_RDONLY)" 2>&1)"
RC=$?
set -e
echo "${OPEN_OUT}"
if [ "${RC}" -ne 0 ] && echo "${OPEN_OUT}" | grep -q "Operation not permitted"; then
  echo "[PASS] TEST 2: Direct /proc/${CLIENT_PID}/mem open blocked with EPERM."
else
  echo "[FAIL] TEST 2: Expected EPERM on direct /proc/pid/mem open, got rc=${RC}."
  exit 1
fi

echo ""
echo "[TEST 3/5] Direct process_vm_readv() Blocked by lsm/ptrace_access_check"
echo "----------------------------------------------------------------"
set +e
VMRW_OUT="$(python3 - "${CLIENT_PID}" "${STATE_ADDR}" <<'PYEOF' 2>&1
import ctypes, os, sys

pid = int(sys.argv[1])
addr = int(sys.argv[2], 16)

class Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]

libc = ctypes.CDLL("libc.so.6", use_errno=True)
buf = ctypes.create_string_buffer(64)
local = Iovec(ctypes.addressof(buf), 64)
remote = Iovec(addr, 64)

n = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
err = ctypes.get_errno()
if n < 0:
    print(f"process_vm_readv failed: {os.strerror(err)} (errno={err})")
    sys.exit(err)
print(f"UNEXPECTED SUCCESS: read {n} bytes")
sys.exit(0)
PYEOF
)"
RC=$?
set -e
echo "${VMRW_OUT}"
if [ "${RC}" -eq 1 ] && echo "${VMRW_OUT}" | grep -q "Operation not permitted"; then
  echo "[PASS] TEST 3: process_vm_readv() blocked by lsm/ptrace_access_check with EPERM."
else
  echo "[FAIL] TEST 3: Expected EPERM (errno=1) from process_vm_readv, got rc=${RC}."
  exit 1
fi

echo ""
echo "[TEST 4/5] GDB Attach (gdb -p <pid>) Blocked by lsm/ptrace_access_check"
echo "----------------------------------------------------------------"
set +e
GDB_OUT="$(gdb -nx -q -batch -p "${CLIENT_PID}" -ex "quit" 2>&1)"
set -e
echo "${GDB_OUT}" | grep -iE "Could not attach|ptrace|permitted|attach" | head -n 5
if echo "${GDB_OUT}" | grep -qiE "Could not attach to process|Operation not permitted"; then
  echo "[PASS] TEST 4: GDB attach blocked in Ring 0 with EPERM."
else
  echo "[FAIL] TEST 4: Expected GDB attach to fail."
  echo "${GDB_OUT}"
  exit 1
fi

echo ""
echo "[TEST 5/5] External SIGSTOP Blocked + RingBuf Alerts & Daemon Telemetry"
echo "----------------------------------------------------------------"
set +e
KILL_OUT="$(env kill -STOP "${CLIENT_PID}" 2>&1)"
RC=$?
set -e
echo "${KILL_OUT:-"(no output)"}"
if [ "${RC}" -eq 0 ] || ! echo "${KILL_OUT}" | grep -qi "Operation not permitted"; then
  echo "[FAIL] TEST 5: Expected EPERM blocking external SIGSTOP (rc=${RC})."
  exit 1
fi

# Give RingBuf consumer a moment to flush all events
sleep 0.3

# Query STATS via daemon Unix control socket (read full line until '\n')
STATS_OUT="$(python3 - "${SOCK}" <<'PYEOF'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b"STATS\n")
f = s.makefile("r", encoding="utf-8")
print(f.readline().strip())
s.close()
PYEOF
)"
echo "Daemon socket telemetry: ${STATS_OUT}"
python3 - "${STATS_OUT}" <<'PYEOF'
import sys
line = sys.argv[1]
kv = dict(p.split("=", 1) for p in line.split()[1:] if "=" in p)
assert int(kv.get("blocked_ptrace", "0")) >= 2, line
assert int(kv.get("blocked_proc_mem", "0")) >= 1, line
assert int(kv.get("blocked_proc_maps", "0")) >= 1, line
assert int(kv.get("blocked_signals", "0")) >= 1, line
PYEOF

# Confirm protected client is still healthy and untampered
printf "guard\nlocal\nshoot\nquit\n" >&3
exec 3>&-
wait "${CLIENT_PID}" || true
CLIENT_PID=""

echo ""
echo "--- aegis-daemon live RingBuf alerts ---"
cat "${TMP_DIR}/daemon.log"

if grep -q "STATUS: CLEAN" "${TMP_DIR}/client.log" \
   && grep -q "HP=100" "${TMP_DIR}/client.log" \
   && grep -q "HP=85" "${TMP_DIR}/client.log" \
   && grep -q "hook=ptrace_access_check" "${TMP_DIR}/daemon.log" \
   && grep -q "hook=file_open(/proc/mem)" "${TMP_DIR}/daemon.log" \
   && grep -q "hook=file_open(/proc/maps)" "${TMP_DIR}/daemon.log" \
   && grep -q "hook=task_kill" "${TMP_DIR}/daemon.log"; then
  echo "[PASS] TEST 5: All 3 Ring-0 LSM hooks (4 event channels) emitted real-time RingBuf alerts and client stayed untampered."
else
  echo "[FAIL] TEST 5: Missing expected RingBuf alerts or client state mismatch."
  cat "${TMP_DIR}/client.log"
  exit 1
fi

echo ""
echo "================================================================"
echo " ALL PHASE 3 RING-0 eBPF LSM CHECKS PASSED!"
echo " mem-reader, /proc/pid/mem, process_vm_readv, gdb -p, and SIGSTOP"
echo " are now blocked in Ring 0 with real-time daemon telemetry."
echo "================================================================"
