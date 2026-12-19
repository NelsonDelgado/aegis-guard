#!/usr/bin/env bash
# Phase 5 Automated Validation: Cryptographic Remote Attestation
#   1. Unattested client blocked on SHOOT / CLAIM_BONUS (ERR ATTESTATION_REQUIRED)
#   2. Clean protected client + eBPF LSM + LKM + Bytecode VM passes ATTEST -> SHOOT & CLAIM_BONUS succeed
#   3. Unloading LKM (rmmod aegis_lkm) causes server to reject ATTEST (ERR ATTEST_LKM_MISSING) and revoke session
#   4. Stopping/unreaching aegis-daemon causes server to reject ATTEST (ERR ATTEST_INVALID_KERNEL_MAC)
#   5. Patched + re-stamped client (bypassing local Phase 1 alone) rejected by server .text allowlist (ERR ATTEST_UNTRUSTED_TEXT_HASH)
#   6. Raw TCP forged MAC & nonce replay rejected (ERR ATTEST_INVALID_KERNEL_MAC / ERR ATTEST_REPLAY_OR_NO_CHALLENGE)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
CLIENT_BIN="./target-app/client/aegis-client"
ELF_PATCHER="./redteam-suite/elf-patcher/elf-patcher"
STAMP_BIN="./protector/runtime-guard/aegis-stamp"
EBPF_OBJ="./kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf"
DAEMON_BIN="./kernel-guard/daemon/target/debug/aegis-daemon"
LKM_KO="./kernel-guard/lkm/aegis_lkm.ko"

TMP_DIR="$(mktemp -d /tmp/aegis-phase5.XXXXXX)"
chmod 755 "${TMP_DIR}"
SOCK="${TMP_DIR}/daemon.sock"
PORT=17795

SERVER_PID=""
DAEMON_PID=""
ACTIVE_CLIENT_PID=""
LOADED_LKM=0

cleanup() {
  if [ -n "${ACTIVE_CLIENT_PID}" ] && kill -0 "${ACTIVE_CLIENT_PID}" 2>/dev/null; then
    kill "${ACTIVE_CLIENT_PID}" 2>/dev/null || true
    wait "${ACTIVE_CLIENT_PID}" 2>/dev/null || true
  fi
  if [ -n "${DAEMON_PID}" ] && sudo kill -0 "${DAEMON_PID}" 2>/dev/null; then
    sudo kill -TERM "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [ "${LOADED_LKM}" -eq 1 ] && lsmod | grep -q '^aegis_lkm '; then
    sudo rmmod aegis_lkm || true
  fi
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
  echo "[FAIL] Timed out waiting for ${label}:" >&2
  cat "${file}" 2>/dev/null >&2 || true
  exit 1
}

send_daemon() {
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

echo "================================================================"
echo " AegisGuard — Phase 5 Validation (Cryptographic Remote Attestation)"
echo "================================================================"

# Extract official build .text SHA-256 digest
OFFICIAL_HASH="$("${CLIENT_BIN}" --print-text-hash)"
echo "Official aegis-client .text SHA-256: ${OFFICIAL_HASH}"

# Load LKM + start eBPF LSM daemon + start strict attestation server
if lsmod | grep -q '^aegis_lkm '; then
  sudo rmmod aegis_lkm
fi
sudo insmod "${LKM_KO}"
LOADED_LKM=1

sudo "${DAEMON_BIN}" --ebpf "${EBPF_OBJ}" --socket "${SOCK}" </dev/null > "${TMP_DIR}/daemon.log" 2>&1 &
DAEMON_PID=$!
wait_for_log "READY — Ring-0 eBPF LSM protection active" "${TMP_DIR}/daemon.log" 50 "aegis-daemon"

AEGIS_BIND="127.0.0.1:${PORT}" \
AEGIS_REQUIRE_ATTESTATION=1 \
AEGIS_ALLOWED_TEXT_HASHES="${OFFICIAL_HASH}" \
  "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

echo ""
echo "[TEST 1/6] Unattested session blocked before ATTEST..."
FIFO1="${TMP_DIR}/c1.in"
mkfifo "${FIFO1}"
"${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player p5_hero --daemon-sock "${SOCK}" < "${FIFO1}" > "${TMP_DIR}/c1.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 3>"${FIFO1}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c1.log" 30 "aegis-client (c1)"

# Client starts unverified (ATTEST_REQUIRED=1); also test raw server gate via status/reload
printf "reload\n" >&3
sleep 0.2
grep -q "ERR ATTESTATION_REQUIRED" "${TMP_DIR}/c1.log"
echo "  PASS: Unattested client blocked with ERR ATTESTATION_REQUIRED."

echo ""
echo "[TEST 2/6] Full remote attestation (eBPF LSM + LKM VMA + Bytecode VM + .text allowlist)..."
send_daemon "PROTECT ${ACTIVE_CLIENT_PID}" | sed 's/^/  daemon: /'
printf "attest\nshoot\nunlock AEGIS-PRO-2026\n" >&3
sleep 0.4
grep -q "OK ATTESTED" "${TMP_DIR}/c1.log"
grep -q "OK HIT .* ATTESTED=1" "${TMP_DIR}/c1.log"
grep -q "OK BONUS_GRANTED .* SCORE=525" "${TMP_DIR}/c1.log"
echo "  PASS: Attestation succeeded; SHOOT and VIP CLAIM_BONUS unlocked."

echo ""
echo "[TEST 3/6] Unloading LKM (rmmod aegis_lkm) triggers server revocation..."
sudo rmmod aegis_lkm
LOADED_LKM=0
printf "attest\nreload\n" >&3
sleep 0.4
grep -q "ERR ATTEST_LKM_MISSING" "${TMP_DIR}/c1.log"
# After failed re-attestation, session is revoked and subsequent RELOAD fails again
test "$(grep -c "ERR ATTESTATION_REQUIRED" "${TMP_DIR}/c1.log")" -ge 2
echo "  PASS: Unloading LKM caught server-side (ERR ATTEST_LKM_MISSING) and revoked session."

printf "quit\n" >&3
exec 3>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""

echo ""
echo "[TEST 4/6] Stopped / unreachable aegis-daemon rejected by server..."
OUT_NODAEMON="$(printf "attest\nreload\nquit\n" | "${CLIENT_BIN}" --host 127.0.0.1 --port "${PORT}" --player p5_nodaemon --daemon-sock "${TMP_DIR}/missing.sock" 2>&1)"
echo "${OUT_NODAEMON}" | grep -q "ERR ATTEST_INVALID_KERNEL_MAC"
echo "${OUT_NODAEMON}" | grep -q "ERR ATTESTATION_REQUIRED"
echo "  PASS: Missing daemon rejected with ERR ATTEST_INVALID_KERNEL_MAC."

echo ""
echo "[TEST 5/6] Patched + re-stamped binary (bypassing Phase 1 alone) rejected by server .text allowlist..."
sudo insmod "${LKM_KO}"
LOADED_LKM=1
RESTAMPED_BIN="${TMP_DIR}/aegis-client-restamped"
"${ELF_PATCHER}" "${CLIENT_BIN}" "${RESTAMPED_BIN}" verify_license_key >/dev/null
"${STAMP_BIN}" "${RESTAMPED_BIN}" >/dev/null
# Prove local Phase 1 alone is bypassed by re-stamping!
"${RESTAMPED_BIN}" --check-license WRONG-KEY | grep -q "LICENSE_VALID"
echo "  Confirmed: re-stamped binary bypassed local Phase 1 check with WRONG-KEY."

FIFO2="${TMP_DIR}/c2.in"
mkfifo "${FIFO2}"
"${RESTAMPED_BIN}" --host 127.0.0.1 --port "${PORT}" --player p5_cheater --daemon-sock "${SOCK}" < "${FIFO2}" > "${TMP_DIR}/c2.log" 2>&1 &
ACTIVE_CLIENT_PID=$!
exec 4>"${FIFO2}"
wait_for_log "\[LOCAL\]" "${TMP_DIR}/c2.log" 30 "restamped client (c2)"
send_daemon "PROTECT ${ACTIVE_CLIENT_PID}" | grep -q "^OK PROTECTED "
printf "attest\nreload\nquit\n" >&4
exec 4>&-
wait "${ACTIVE_CLIENT_PID}" || true
ACTIVE_CLIENT_PID=""
grep -q "ERR ATTEST_UNTRUSTED_TEXT_HASH" "${TMP_DIR}/c2.log"
grep -q "ERR ATTESTATION_REQUIRED" "${TMP_DIR}/c2.log"
echo "  PASS: Re-stamped tampered client rejected by server (ERR ATTEST_UNTRUSTED_TEXT_HASH)."

echo ""
echo "[TEST 6/6] Raw TCP forged ATTEST & nonce replay rejected..."
python3 - "${PORT}" "${OFFICIAL_HASH}" <<'PY'
import socket, sys
port = int(sys.argv[1])
official = sys.argv[2]
s = socket.create_connection(("127.0.0.1", port), timeout=5)
f = s.makefile("rw", encoding="utf-8", newline="\n")
banner = f.readline().strip()
f.write("HELLO raw_attacker\n"); f.flush()
welcome = f.readline().strip()
assert "ATTEST_REQUIRED=1" in welcome, welcome

# Direct CLAIM_BONUS without attestation must fail
f.write("CLAIM_BONUS AEGIS-PRO-2026\n"); f.flush()
r0 = f.readline().strip()
assert r0 == "ERR ATTESTATION_REQUIRED", r0

# Request challenge and send forged MACs
f.write("CHALLENGE\n"); f.flush()
ch = f.readline().strip()
nonce = ch.split("NONCE=")[1].strip()
f.write(f"ATTEST {nonce} 9999 {official} 0x000000000000000f 0xdeadbeefcafebabe 0x1122334455667788\n"); f.flush()
r1 = f.readline().strip()
assert r1 == "ERR ATTEST_INVALID_KERNEL_MAC", r1

# Replaying the same nonce immediately must fail as replay
f.write(f"ATTEST {nonce} 9999 {official} 0x000000000000000f 0xdeadbeefcafebabe 0x1122334455667788\n"); f.flush()
r2 = f.readline().strip()
assert r2 == "ERR ATTEST_REPLAY_OR_NO_CHALLENGE", r2

f.write("QUIT\n"); f.flush()
s.close()
print("  PASS: Raw TCP spoofing, forged MAC, and nonce replay all rejected.")
PY

echo ""
echo "--- Server attestation log excerpt ---"
grep -E "\[ATTEST-|ATTESTATION_REQUIRED" "${TMP_DIR}/server.log" | sed 's/^/  /'

echo ""
echo "================================================================"
echo " ALL PHASE 5 REMOTE ATTESTATION CHECKS PASSED!"
echo "================================================================"
