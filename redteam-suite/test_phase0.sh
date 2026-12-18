#!/usr/bin/env bash
# Automated Phase 0 baseline validation script (run inside the Linux VM).
# Proves that without protection:
#   1. External memory read/write (/proc/<pid>/mem) trivially alters player_hp and score.
#   2. Static ELF patching of verify_license_key() trivially bypasses VIP bonus verification.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
CLIENT_BIN="./target-app/client/aegis-client-baseline"
MEM_READER="./redteam-suite/mem-reader/mem-reader"
ELF_PATCHER="./redteam-suite/elf-patcher/elf-patcher"

TMP_DIR="$(mktemp -d /tmp/aegis-phase0.XXXXXX)"
PATCHED_BIN="${TMP_DIR}/aegis-client-baseline.patched"
SERVER_PID=""
CLIENT_PID=""

wait_for_log() {
  local pattern="$1" file="$2" retries="${3:-30}" label="${4:-process}"
  for _ in $(seq 1 "${retries}"); do
    if grep -q "${pattern}" "${file}" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "[FAIL] Timed out waiting for ${label} (pattern: ${pattern}):" >&2
  cat "${file}" 2>/dev/null >&2 || true
  exit 1
}

cleanup() {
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
echo " AegisGuard — Phase 0 Baseline Validation (Unprotected Target)"
echo "================================================================"

# Start authoritative Rust server on an ephemeral local port
PORT=17777
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!

# Wait for server to bind
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

echo ""
echo "[TEST 1/2] External Memory Tampering (/proc/<pid>/mem)"
echo "----------------------------------------------------------------"

FIFO="${TMP_DIR}/client.in"
mkfifo "${FIFO}"

"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player redteam --info < "${FIFO}" > "${TMP_DIR}/client.log" 2>&1 &
CLIENT_PID=$!

# Keep FIFO open for writing via fd 3
exec 3>"${FIFO}"

# Wait for client handshake
wait_for_log "\[LOCAL\]" "${TMP_DIR}/client.log" 30 "aegis-client-baseline"

echo "Client started (PID=${CLIENT_PID}). Modifying memory externally -> HP=9999, SCORE=133700..."
"${MEM_READER}" "${CLIENT_PID}" --set-hp 9999 --set-score 133700

# Ask client to print local state and fire a shot (reporting tampered state to server)
printf "local\nshoot\nquit\n" >&3
exec 3>&-

wait "${CLIENT_PID}" || true
CLIENT_PID=""

echo ""
echo "--- Client output ---"
cat "${TMP_DIR}/client.log"
echo "--- Server output ---"
cat "${TMP_DIR}/server.log"

if grep -q "HP=9999" "${TMP_DIR}/client.log" \
   && grep -q "SCORE=133700" "${TMP_DIR}/client.log" \
   && grep -q "DESYNC_HP=9999" "${TMP_DIR}/client.log" \
   && grep -q "HP mismatch: client=9999" "${TMP_DIR}/server.log"; then
  echo "[PASS] TEST 1: External memory tampering succeeded and was observed in both client and server."
else
  echo "[FAIL] TEST 1: Expected tampered HP=9999 / SCORE=133700 not observed."
  exit 1
fi

echo ""
echo "[TEST 2/2] Static ELF Patching (verify_license_key bypass)"
echo "----------------------------------------------------------------"

echo "1) Testing original binary with WRONG-KEY (expecting LICENSE_DENIED)..."
if "${CLIENT_BIN}" --check-license WRONG-KEY; then
  echo "[FAIL] Original binary unexpectedly accepted WRONG-KEY!"
  exit 1
else
  echo "   -> Original binary correctly rejected WRONG-KEY."
fi

echo "2) Patching verify_license_key() in ELF .text section..."
"${ELF_PATCHER}" "${CLIENT_BIN}" "${PATCHED_BIN}" verify_license_key

echo "3) Testing patched binary offline with WRONG-KEY (expecting LICENSE_VALID)..."
"${PATCHED_BIN}" --check-license WRONG-KEY

echo "4) Testing patched binary live against Rust server with 'unlock WRONG-KEY'..."
LIVE_OUT="$(printf "unlock WRONG-KEY\nquit\n" | "${PATCHED_BIN}" --host 127.0.0.1 --port "${PORT}" --player patched_user)"
echo "${LIVE_OUT}"

if echo "${LIVE_OUT}" | grep -q "OK BONUS_GRANTED"; then
  echo "[PASS] TEST 2: Patched binary bypassed verify_license_key() and unlocked VIP bonus (+500 score)."
else
  echo "[FAIL] TEST 2: Patched binary did not unlock VIP bonus."
  exit 1
fi

echo ""
echo "================================================================"
echo " ALL PHASE 0 BASELINE CHECKS PASSED!"
echo " Next: inspect target-app/client/aegis-client-baseline in GDB/Ghidra,"
echo " then proceed to Phase 1 (runtime-guard anti-tamper)."
echo "================================================================"
