#!/usr/bin/env bash
# Automated Phase 1 validation script (run inside the Linux VM).
# Verifies that runtime-guard detects:
#   1. Clean execution passes (STATUS: CLEAN).
#   2. Static ELF patching via elf-patcher -> TEXT_HASH mismatch (exit 42).
#   3. LD_PRELOAD GOT/PLT hooking (normal and stealth env-wipe) -> LD_PRELOAD + SYMBOL_HOOK (exit 42).
#   4. GDB attach + software breakpoint (0xCC) -> TEXT_HASH + BREAKPOINT + DEBUGGER (exit 42).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SERVER_BIN="./target-app/server/target/debug/aegis-server"
BASELINE_BIN="./target-app/client/aegis-client-baseline"
PROTECTED_BIN="./target-app/client/aegis-client"
ELF_PATCHER="./redteam-suite/elf-patcher/elf-patcher"
HOOK_SO="./redteam-suite/ld-preload-hook/libhook.so"

TMP_DIR="$(mktemp -d /tmp/aegis-phase1.XXXXXX)"
PATCHED_BIN="${TMP_DIR}/aegis-client.patched"
SERVER_PID=""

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

cleanup() {
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "================================================================"
echo " AegisGuard — Phase 1 Validation (Userspace Runtime-Guard)"
echo "================================================================"

echo ""
echo "[TEST 1/4] Clean Protected Binary Integrity Check"
echo "----------------------------------------------------------------"
"${PROTECTED_BIN}" --guard-status
"${PROTECTED_BIN}" --check-license AEGIS-PRO-2026
set +e
"${PROTECTED_BIN}" --check-license WRONG-KEY
RC=$?
set -e
if [ "${RC}" -ne 1 ]; then
  echo "[FAIL] Expected exit 1 for WRONG-KEY on clean protected binary, got ${RC}."
  exit 1
fi
echo "[PASS] TEST 1: Clean protected binary verified cleanly."

echo ""
echo "[TEST 2/4] Static ELF Patching Blocked (.text SHA-256)"
echo "----------------------------------------------------------------"
"${ELF_PATCHER}" "${PROTECTED_BIN}" "${PATCHED_BIN}" verify_license_key
set +e
PATCH_OUT="$("${PATCHED_BIN}" --check-license WRONG-KEY 2>&1)"
RC=$?
set -e
echo "${PATCH_OUT}"
if [ "${RC}" -eq 42 ] && echo "${PATCH_OUT}" | grep -q "TEXT_HASH"; then
  echo "[PASS] TEST 2: Static patch immediately detected (TEXT_HASH, exit 42)."
else
  echo "[FAIL] TEST 2: Expected exit 42 with TEXT_HASH, got exit ${RC}."
  exit 1
fi

echo ""
echo "[TEST 3/4] LD_PRELOAD & Symbol Interposition Blocked"
echo "----------------------------------------------------------------"
PORT=17778
AEGIS_BIND="127.0.0.1:${PORT}" "${SERVER_BIN}" > "${TMP_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_for_log "listening on" "${TMP_DIR}/server.log" 30 "aegis-server"

echo "3a) Confirming libhook.so intercepts send() on UNPROTECTED baseline..."
BASE_HOOK_OUT="$(printf "ping\nquit\n" | LD_PRELOAD="${HOOK_SO}" "${BASELINE_BIN}" --host 127.0.0.1 --port "${PORT}" --player hooktest 2>&1)"
echo "${BASE_HOOK_OUT}" | grep "ld-preload-hook" | head -n 3
if ! echo "${BASE_HOOK_OUT}" | grep -q "Intercepted libc send()"; then
  echo "[FAIL] TEST 3a: libhook.so did not intercept send() on baseline binary."
  exit 1
fi

echo "3b) Testing LD_PRELOAD against PROTECTED binary..."
set +e
HOOK_OUT="$(LD_PRELOAD="${HOOK_SO}" "${PROTECTED_BIN}" --guard-status 2>&1)"
RC=$?
set -e
echo "${HOOK_OUT}"
if [ "${RC}" -ne 42 ] || ! echo "${HOOK_OUT}" | grep -q "SYMBOL_HOOK" || ! echo "${HOOK_OUT}" | grep -q "LD_PRELOAD"; then
  echo "[FAIL] TEST 3b: Expected exit 42 with LD_PRELOAD and SYMBOL_HOOK, got exit ${RC}."
  exit 1
fi

echo "3c) Testing STEALTH LD_PRELOAD (clears LD_PRELOAD env var before main())..."
set +e
STEALTH_OUT="$(AEGIS_HOOK_UNSET_ENV=1 LD_PRELOAD="${HOOK_SO}" "${PROTECTED_BIN}" --guard-status 2>&1)"
RC=$?
set -e
echo "${STEALTH_OUT}"
if [ "${RC}" -ne 42 ] || ! echo "${STEALTH_OUT}" | grep -q "SYMBOL_HOOK" || ! echo "${STEALTH_OUT}" | grep -q "untrusted shared object"; then
  echo "[FAIL] TEST 3c: Stealth LD_PRELOAD was not caught by dl_iterate_phdr + dladdr checks."
  exit 1
fi
echo "[PASS] TEST 3: Both standard and stealth LD_PRELOAD hooks detected (exit 42)."

echo ""
echo "[TEST 4/4] GDB Debugger + Software Breakpoint (0xCC) Detection"
echo "----------------------------------------------------------------"
set +e
GDB_OUT="$(gdb -nx -q -batch \
  -ex "set pagination off" \
  -ex "break verify_license_key" \
  -ex "run --check-license AEGIS-PRO-2026" \
  "${PROTECTED_BIN}" 2>&1)"
set -e
echo "${GDB_OUT}"
if echo "${GDB_OUT}" | grep -q "DEBUGGER" \
   && echo "${GDB_OUT}" | grep -q "BREAKPOINT" \
   && echo "${GDB_OUT}" | grep -q "TEXT_HASH" \
   && echo "${GDB_OUT}" | grep -q "exit 42"; then
  echo "[PASS] TEST 4: GDB attach + 0xCC breakpoint triggered DEBUGGER + BREAKPOINT + TEXT_HASH (exit 42)."
else
  echo "[FAIL] TEST 4: Expected DEBUGGER, BREAKPOINT, and TEXT_HASH in GDB run."
  exit 1
fi

echo ""
echo "================================================================"
echo " ALL PHASE 1 RUNTIME-GUARD CHECKS PASSED!"
echo " Static patch, LD_PRELOAD (normal & stealth), and GDB breakpoints"
echo " are now detected in userspace."
echo "================================================================"
