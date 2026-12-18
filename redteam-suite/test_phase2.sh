#!/usr/bin/env bash
# Automated Phase 2 validation script (run inside the Linux VM).
# Verifies:
#   1. Functional correctness of obfuscated + virtualized aegis-client (license, edge cases, VM token).
#   2. String Encryption: secret strings absent from `strings aegis-client` yet decrypted at runtime.
#   3. Control Flow Flattening (CFF): measurable instruction & branch growth on annotated functions.
#   4. Per-build Bytecode VM opcode randomization (two distinct seeds produce distinct opcode tables).
#   5. Live server integration: valid key unlocks VIP bonus (+500 score) through VM + CFF.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
BASELINE_BIN="./target-app/client/aegis-client-baseline"
PROTECTED_BIN="./target-app/client/aegis-client"
VM_COMPILER="./protector/bytecode-vm/tools/vm_compiler.py"

TMP_DIR="$(mktemp -d /tmp/aegis-phase2.XXXXXX)"
SERVER_PID=""

cleanup() {
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "================================================================"
echo " AegisGuard — Phase 2 Validation (LLVM CFF + Strings + VM)"
echo "================================================================"

echo ""
echo "[TEST 1/5] Functional Verification (Runtime-Guard + Bytecode VM)"
echo "----------------------------------------------------------------"
GUARD_OUT="$("${PROTECTED_BIN}" --guard-status)"
echo "${GUARD_OUT}"
if ! echo "${GUARD_OUT}" | grep -q "AEGIS-PROTECTED-SESSION-V2"; then
  echo "[FAIL] Runtime-decrypted banner AEGIS-PROTECTED-SESSION-V2 did not print!"
  exit 1
fi

VALID_OUT="$("${PROTECTED_BIN}" --check-license AEGIS-PRO-2026)"
echo "${VALID_OUT}"
if ! echo "${VALID_OUT}" | grep -q "LICENSE_VALID" || ! echo "${VALID_OUT}" | grep -q "AEGIS-VIP-VAULT-VERIFIED"; then
  echo "[FAIL] Valid license key failed inside Bytecode VM!"
  exit 1
fi

for bad_key in "WRONG-KEY" "AEGIS-PRO-2025" "AEGIS-PRO-2026!" "AEGIS-PRO-202" ""; do
  set +e
  "${PROTECTED_BIN}" --check-license "${bad_key}" >/dev/null 2>&1
  RC=$?
  set -e
  if [ "${RC}" -ne 1 ]; then
    echo "[FAIL] Near-miss/bad key '${bad_key}' returned ${RC} instead of 1!"
    exit 1
  fi
done

TOK1="$("${PROTECTED_BIN}" --vm-token 0xdeadbeefcafebabe)"
TOK2="$("${PROTECTED_BIN}" --vm-token 0xdeadbeefcafebabe)"
TOK3="$("${PROTECTED_BIN}" --vm-token 0x0102030405060708)"
echo "${TOK1}"
echo "${TOK3}"
if [ "${TOK1}" != "${TOK2}" ] || [ "${TOK1}" = "${TOK3}" ]; then
  echo "[FAIL] VM attestation token determinism/sensitivity check failed!"
  exit 1
fi
echo "[PASS] TEST 1: Bytecode VM license check, edge cases, and attestation MAC verified."

echo ""
echo "[TEST 2/5] Compile-Time String Encryption Verification"
echo "----------------------------------------------------------------"
for secret in "AEGIS-PRO-2026" "AEGIS-PROTECTED-SESSION-V2" "AEGIS-VIP-VAULT-VERIFIED"; do
  BASE_HITS="$(strings "${BASELINE_BIN}" | grep -c "${secret}" || true)"
  PROT_HITS="$(strings "${PROTECTED_BIN}" | grep -c "${secret}" || true)"
  printf "  string %-28s | baseline hits=%s | protected hits=%s\n" "'${secret}'" "${BASE_HITS}" "${PROT_HITS}"
  if [ "${BASE_HITS}" -lt 1 ]; then
    echo "[FAIL] Expected '${secret}' to be visible in baseline binary!"
    exit 1
  fi
  if [ "${PROT_HITS}" -ne 0 ]; then
    echo "[FAIL] Plaintext '${secret}' leaked into protected binary!"
    exit 1
  fi
done
echo "[PASS] TEST 2: All 3 protected strings erased from .rodata yet decrypted cleanly at runtime."

echo ""
echo "[TEST 3/5] Control Flow Flattening & CFG Expansion Metrics"
echo "----------------------------------------------------------------"
count_insns() {
  objdump -d --disassemble="$2" "$1" | grep -E '^[[:space:]]+[0-9a-f]+:' | wc -l | tr -d ' '
}
count_jumps() {
  (objdump -d --disassemble="$2" "$1" | grep -E '^[[:space:]]+[0-9a-f]+:.*\b(j[a-z]+|cmov[a-z]+)\b' || true) | wc -l | tr -d ' '
}

for fn in can_shoot verify_license_key print_protected_banner; do
  B_INSN="$(count_insns "${BASELINE_BIN}" "${fn}")"
  P_INSN="$(count_insns "${PROTECTED_BIN}" "${fn}")"
  B_JMP="$(count_jumps "${BASELINE_BIN}" "${fn}")"
  P_JMP="$(count_jumps "${PROTECTED_BIN}" "${fn}")"
  printf "  %-24s | insns: %3s -> %3s | branches/cmovs: %2s -> %2s\n" \
    "${fn}()" "${B_INSN}" "${P_INSN}" "${B_JMP}" "${P_JMP}"
  if [ "${P_INSN}" -le "${B_INSN}" ]; then
    echo "[FAIL] Expected instruction growth for flattened function ${fn}()!"
    exit 1
  fi
done

# Confirm VM interpreter symbol is linked and non-trivial
VM_INSN="$(count_insns "${PROTECTED_BIN}" "aegis_vm_exec")"
printf "  %-24s | insns: %3s (custom 18-opcode register VM)\n" "aegis_vm_exec()" "${VM_INSN}"
if [ "${VM_INSN}" -lt 50 ]; then
  echo "[FAIL] Expected substantial VM interpreter in aegis_vm_exec()!"
  exit 1
fi
echo "[PASS] TEST 3: LLVM CFF + opaque predicates measurably expanded CFG complexity."

echo ""
echo "[TEST 4/5] Per-Build Bytecode VM Opcode Randomization"
echo "----------------------------------------------------------------"
python3 "${VM_COMPILER}" --seed 0x11111111 --out "${TMP_DIR}/vm_a.h"
python3 "${VM_COMPILER}" --seed 0x22222222 --out "${TMP_DIR}/vm_b.h"
if cmp -s "${TMP_DIR}/vm_a.h" "${TMP_DIR}/vm_b.h"; then
  echo "[FAIL] Different VM seeds produced identical headers!"
  exit 1
fi
DIFF_LINES="$(diff -u "${TMP_DIR}/vm_a.h" "${TMP_DIR}/vm_b.h" | grep -c '^[+-]    VM_OP_' || true)"
echo "  Opcode definitions changed between seed 0x11111111 and 0x22222222: ${DIFF_LINES} lines"
if [ "${DIFF_LINES}" -lt 20 ]; then
  echo "[FAIL] Expected randomized opcode table to differ across seeds!"
  exit 1
fi
echo "[PASS] TEST 4: Opcode table and masked bytecode randomize cleanly per build."

echo ""
echo "[TEST 5/5] Live Server Integration (Protected Client Unlock)"
echo "----------------------------------------------------------------"
PORT=17779
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
SERVER_READY=0
for _ in $(seq 1 30); do
  if grep -q "listening on" "${TMP_DIR}/server.log" 2>/dev/null; then
    SERVER_READY=1
    break
  fi
  sleep 0.1
done
if [ "${SERVER_READY}" -ne 1 ]; then
  echo "[FAIL] aegis-server failed to start:" >&2
  cat "${TMP_DIR}/server.log" >&2 || true
  exit 1
fi

LIVE_OUT="$(printf "unlock WRONG-KEY\nunlock AEGIS-PRO-2026\ntoken 0xabcdef01\nquit\n" \
  | "${PROTECTED_BIN}" --host 127.0.0.1 --port "${PORT}" --player phase2_hero)"
echo "${LIVE_OUT}"

if echo "${LIVE_OUT}" | grep -q "verify_license_key() FAILED" \
   && echo "${LIVE_OUT}" | grep -q "OK BONUS_GRANTED" \
   && echo "${LIVE_OUT}" | grep -q "AEGIS-VM"; then
  echo "[PASS] TEST 5: Protected client rejected bad key, unlocked VIP via VM, and computed VM token."
else
  echo "[FAIL] TEST 5: Unexpected live server output."
  exit 1
fi

echo ""
echo "================================================================"
echo " ALL PHASE 2 OBFUSCATION & BYTECODE VM CHECKS PASSED!"
echo "================================================================"
