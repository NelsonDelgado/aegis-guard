#!/usr/bin/env bash
# AegisGuard Consolidated Regression Suite (Phases 0-7)
# Runs every phase validation script in sequence and prints a Red vs. Blue summary matrix.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

PHASES=(
  "Phase 0|Unprotected Baseline (Memory Tamper & Static Patch)|redteam-suite/test_phase0.sh"
  "Phase 1|Ring-3 Runtime Guard (SHA-256, 0xCC, TracerPid, LD_PRELOAD)|redteam-suite/test_phase1.sh"
  "Phase 2|LLVM 18 Obfuscation Pass & 18-Opcode Bytecode VM|redteam-suite/test_phase2.sh"
  "Phase 3|Ring-0 eBPF LSM (ptrace, /proc/mem, process_vm_readv, kill)|redteam-suite/test_phase3.sh"
  "Phase 4|LKM Maple Tree VMA Scanner (RWX, W^X, /tmp Libs)|redteam-suite/test_phase4.sh"
  "Phase 5|Cryptographic Remote Attestation (Kernel + VM + Server)|redteam-suite/test_phase5.sh"
  "Phase 6|Purple Team Hardening (SO_PEERCRED, Parser, realpath, memfd, bprm)|redteam-suite/test_phase6.sh"
  "Phase 7|QEMU Lab (DMA Physical RAM, VT-d IOMMU/PCIe, Ring -1 HV, Invariants)|redteam-suite/test_phase7.sh"
)

RESULTS=()
FAILURES=0

echo "========================================================================"
echo " AegisGuard — Full Validation Suite (Phases 0 through 7)"
echo " Kernel: $(uname -r) | LSMs: $(cat /sys/kernel/security/lsm)"
echo "========================================================================"

for entry in "${PHASES[@]}"; do
  IFS='|' read -r label desc script <<< "${entry}"
  echo ""
  echo ">>> Running ${label}: ${desc} (${script})"
  start_ts="$(date +%s)"
  if bash "${script}"; then
    end_ts="$(date +%s)"
    RESULTS+=("${label}|PASS|$((end_ts - start_ts))s|${desc}")
  else
    end_ts="$(date +%s)"
    RESULTS+=("${label}|FAIL|$((end_ts - start_ts))s|${desc}")
    FAILURES=$((FAILURES + 1))
  fi
done

echo ""
echo "========================================================================"
echo " AegisGuard — Consolidated Test Summary (Phases 0-7)"
echo "========================================================================"
printf "  %-8s  %-6s  %-5s  %s\n" "PHASE" "STATUS" "TIME" "COVERAGE"
printf "  %-8s  %-6s  %-5s  %s\n" "--------" "------" "-----" "------------------------------------------------------------"
for row in "${RESULTS[@]}"; do
  IFS='|' read -r label status elapsed desc <<< "${row}"
  printf "  %-8s  %-6s  %-5s  %s\n" "${label}" "${status}" "${elapsed}" "${desc}"
done
echo "========================================================================"

if [ "${FAILURES}" -ne 0 ]; then
  echo " RESULT: ${FAILURES} phase(s) FAILED."
  exit 1
fi

echo " RESULT: ALL 8 PHASES (0-7) PASSED!"
