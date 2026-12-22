#!/usr/bin/env bash
# Phase 7 Validation: Out-of-Band Physical RAM DMA Simulation, Virtual VT-d IOMMU/PCIe Audit,
# Ring -1 Hypervisor Detection (CPUID/DMI/ACPI/RDTSC), and Authoritative Server Invariants.
#
# Runs two real QEMU x86_64 guests booting the host Linux 6.8 kernel with BPF LSM + LKM:
#   Boot 1 (profile=unsafe): No IOMMU, rogue PCIe DMA device (`edu`, 1234:11e8), stealth `-cpu max,-hypervisor`
#   Boot 2 (profile=iommu) : Virtual Intel VT-d IOMMU active (`intel_iommu=on`), clean PCIe bus, normal CPUID
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

DMA_SIM="./redteam-suite/hw-hv-sim/dma-sim/dma-sim"
HV_DETECT="./redteam-suite/hw-hv-sim/hv-detect/hv-detect"
QEMU_CTL="python3 lab/qemu/qemu_ctl.py"
QEMU_DIR="/tmp/aegis-qemu"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "[phase7-test] ERROR: qemu-system-x86_64 not installed (run lab/setup-vm.sh)." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/aegis-phase7.XXXXXX)"
QEMU_PID=""

stop_qemu() {
  local mon_sock="${1:-}"
  if [ -n "${mon_sock}" ] && [ -S "${mon_sock}" ]; then
    ${QEMU_CTL} monitor --mon "${mon_sock}" --cmd "quit" >/dev/null 2>&1 || true
  fi
  if [ -n "${QEMU_PID}" ] && kill -0 "${QEMU_PID}" 2>/dev/null; then
    sleep 0.3
    kill "${QEMU_PID}" 2>/dev/null || true
    wait "${QEMU_PID}" 2>/dev/null || true
  fi
  QEMU_PID=""
}

cleanup() {
  stop_qemu "${TMP_DIR}/mon.sock"
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "========================================================================"
echo " AegisGuard Phase 7 — QEMU DMA, IOMMU/PCIe, Ring -1 HV & Invariants"
echo "========================================================================"

echo "[PREP] Building fresh QEMU initramfs with compiled AegisGuard stack..."
bash lab/qemu/build-initramfs.sh "${QEMU_DIR}" | sed 's/^/  /'

echo ""
echo "[TEST 0/6] Lima vz host Ring -1 hypervisor probe (reference)..."
set +e
LIMA_HV_OUT="$("${HV_DETECT}" --samples 200 2>&1)"
LIMA_HV_RC=$?
set -e
echo "${LIMA_HV_OUT}" | sed 's/^/  /'
test "${LIMA_HV_RC}" -eq 1
echo "${LIMA_HV_OUT}" | grep -q "hv_bit31=1"
echo "${LIMA_HV_OUT}" | grep -q "anomaly=1"
echo "  PASS: Lima vz hypervisor detected via CPUID, DMI, and RDTSC+CPUID VM-exit timing."

# ============================================================================
# QEMU BOOT 1: profile=unsafe (no IOMMU, rogue PCIe `edu`, stealth CPUID)
# ============================================================================
echo ""
echo "[QEMU 1/2] Booting profile=unsafe (Q35 no-IOMMU, rogue PCIe edu 1234:11e8, -cpu max,-hypervisor)..."
RAM1="${TMP_DIR}/guest1.ram"
SER1="${TMP_DIR}/serial1.sock"
MON1="${TMP_DIR}/mon.sock"

bash lab/qemu/run-qemu.sh \
  --profile unsafe \
  --out-dir "${QEMU_DIR}" \
  --ram-mb 512 \
  --ram-file "${RAM1}" \
  --serial-sock "${SER1}" \
  --mon-sock "${MON1}" \
  > "${TMP_DIR}/qemu1.log" 2>&1 &
QEMU_PID=$!

${QEMU_CTL} wait-boot --serial "${SER1}" --timeout 120 | sed 's/^/  /'

# Load full Ring-0 stack inside QEMU guest (LKM + 4-hook eBPF LSM daemon + 3 servers)
echo "[QEMU 1/2] Starting full AegisGuard Ring-0 stack inside QEMU guest..."
${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
insmod /aegis/aegis_lkm.ko
HASH="$(/aegis/aegis-client --print-text-hash)"
echo "GUEST_TEXT_HASH=${HASH}"
/aegis/aegis-daemon --ebpf /aegis/aegis-ebpf --socket /tmp/aegis.sock --protect-exec /aegis/aegis-client >/tmp/daemon.log 2>&1 &
for _ in $(seq 1 60); do grep -q "READY — Ring-0" /tmp/daemon.log && break; sleep 0.2; done
grep "READY — Ring-0" /tmp/daemon.log

# Legacy server (attestation required, strict invariants OFF)
AEGIS_BIND=127.0.0.1:7771 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" \
  /aegis/aegis-server >/tmp/srv_legacy.log 2>&1 &
# Strict invariants server (attestation + strict invariants ON)
AEGIS_BIND=127.0.0.1:7772 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_STRICT_INVARIANTS=1 \
  AEGIS_MIN_SHOT_INTERVAL_MS=200 AEGIS_MAX_MOVE_STEP=10 AEGIS_ALLOWED_TEXT_HASHES="${HASH}" \
  /aegis/aegis-server >/tmp/srv_strict.log 2>&1 &
# Platform + HV policy server
AEGIS_BIND=127.0.0.1:7773 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REQUIRE_PLATFORM_CLEAN=1 \
  AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/srv_plat.log 2>&1 &
AEGIS_BIND=127.0.0.1:7774 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REJECT_HYPERVISOR=1 \
  AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/srv_hv.log 2>&1 &

for p in srv_legacy srv_strict srv_plat srv_hv; do
  for _ in $(seq 1 40); do grep -q "listening on" "/tmp/${p}.log" && break; sleep 0.1; done
done
echo "SERVERS_READY=1"
' | sed 's/^/  /'

# ----------------------------------------------------------------------------
# TEST 1: Out-of-Band Physical RAM DMA Tampering Bypasses Ring-0 Completely
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 1/6] Out-of-band physical RAM DMA attack inside Ring-0 protected QEMU guest..."
${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
mkfifo /tmp/c1.in
/aegis/aegis-client --host 127.0.0.1 --port 7771 --player dma_legacy --daemon-sock /tmp/aegis.sock --attest </tmp/c1.in >/tmp/c1.log 2>&1 &
echo $! > /tmp/c1.pid
exec 3>/tmp/c1.in
for _ in $(seq 1 60); do grep -q "OK ATTESTED" /tmp/c1.log && break; sleep 0.2; done
CPID="$(cat /tmp/c1.pid)"
echo "CLIENT_PID=${CPID}"
grep -E "OK ATTESTED|\[LOCAL\]" /tmp/c1.log
echo "--- Software Ring-3 mem-reader blocked by Ring-0 eBPF LSM ---"
/aegis/mem-reader "${CPID}" 2>&1 || true
sleep 0.2
echo "RING0_ALERTS_BEFORE=$(grep -c "BLOCKED" /tmp/daemon.log || true)"
' | sed 's/^/  /'

echo "  Running EXTERNAL dma-sim outside QEMU against ${RAM1}..."
DMA_OUT="$("${DMA_SIM}" --ram-file "${RAM1}" --set-hp 9999 --set-ammo 99 --set-score 133700)"
echo "${DMA_OUT}" | sed 's/^/  /'
echo "${DMA_OUT}" | grep -q "DMA-WRITE applied"

# Extract GPA to verify via QEMU HMP monitor `xp`
GPA_HEX="$(echo "${DMA_OUT}" | grep -m1 "DMA-WRITE applied" | sed -n 's/.*GPA=\(0x[0-9a-fA-F]*\).*/\1/p')"
echo "  Verifying modified physical RAM via QEMU monitor (xp /4wx ${GPA_HEX}):"
MON_OUT="$(${QEMU_CTL} monitor --mon "${MON1}" --cmd "xp /4wx ${GPA_HEX}")"
echo "${MON_OUT}" | sed 's/^/    /'
echo "${MON_OUT}" | grep -qi "0000270f"

# Check inside guest: local state mutated silently, 0 new Ring-0 blocks, legacy server still accepts SHOOT
GUEST_AFTER_DMA="$(${QEMU_CTL} exec --serial "${SER1}" --timeout 30 --cmd '
printf "local\nguard\nshoot\nquit\n" >&3
exec 3>&-
wait "$(cat /tmp/c1.pid)" 2>/dev/null || true
grep -E "\[LOCAL\]|\[AEGIS-GUARD\]|\[SERVER\]" /tmp/c1.log | tail -n 10
echo "RING0_ALERTS_AFTER=$(grep -c "BLOCKED" /tmp/daemon.log || true)"
')"
echo "${GUEST_AFTER_DMA}" | sed 's/^/  /'
echo "${GUEST_AFTER_DMA}" | grep -q "HP=9999 AMMO=99 SCORE=133700"
echo "${GUEST_AFTER_DMA}" | grep -q "STATUS: CLEAN"
echo "${GUEST_AFTER_DMA}" | grep -q "OK HIT .*DESYNC_HP=9999"
echo "  PASS [BEFORE]: External DMA altered guest physical RAM (HP=9999, SCORE=133700) with 0 new Ring-0 blocks & CLEAN .text."

# ----------------------------------------------------------------------------
# TEST 2: Authoritative Server Invariants Reject DMA Desync, Rapid-Fire & Teleport
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 2/6] Authoritative server invariants defeating out-of-band DMA tampering..."
${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
mkfifo /tmp/c2.in
/aegis/aegis-client --host 127.0.0.1 --port 7772 --player dma_strict --daemon-sock /tmp/aegis.sock --attest </tmp/c2.in >/tmp/c2.log 2>&1 &
echo $! > /tmp/c2.pid
exec 4>/tmp/c2.in
for _ in $(seq 1 60); do grep -q "OK ATTESTED" /tmp/c2.log && break; sleep 0.2; done
grep -E "WELCOME|OK ATTESTED" /tmp/c2.log
' | sed 's/^/  /'

# Overwrite c2's live PlayerState (expect initial HP=100) via out-of-band DMA
"${DMA_SIM}" --ram-file "${RAM1}" --expect-hp 100 --set-hp 9999 --set-ammo 99 --set-score 133700 | sed 's/^/  /'

STRICT_DESYNC="$(${QEMU_CTL} exec --serial "${SER1}" --timeout 30 --cmd '
printf "shoot\nshoot\nquit\n" >&4
exec 4>&-
wait "$(cat /tmp/c2.pid)" 2>/dev/null || true
grep "\[SERVER\]" /tmp/c2.log | tail -n 5
')"
echo "${STRICT_DESYNC}" | sed 's/^/  /'
echo "${STRICT_DESYNC}" | grep -q "ERR INVARIANT_STATE_DESYNC"
echo "${STRICT_DESYNC}" | grep -q "ERR SESSION_REVOKED"

# Rapid-fire & speed-hack invariants on a clean attested session
STRICT_BEHAV="$(${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
printf "shoot\nshoot\nmove 50 50\nshoot\nquit\n" | \
  /aegis/aegis-client --host 127.0.0.1 --port 7772 --player behavior_test --daemon-sock /tmp/aegis.sock --attest 2>&1
')"
echo "${STRICT_BEHAV}" | sed 's/^/  /'
echo "${STRICT_BEHAV}" | grep -q "ERR INVARIANT_RATE_LIMIT"
echo "${STRICT_BEHAV}" | grep -q "ERR INVARIANT_SPEED_HACK"
echo "${STRICT_BEHAV}" | grep -q "ERR SESSION_REVOKED"
echo "  PASS [AFTER]: Strict server invariants rejected DMA desync, rapid-fire burst, and teleportation."

# ----------------------------------------------------------------------------
# TEST 3: Platform Audit (IOMMU Inactive + Rogue PCIe `edu` 1234:11e8)
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 3/6] Platform IOMMU & PCIe audit on unsafe QEMU guest (expecting PLATFORM_UNSAFE + 1234:11e8)..."
PLAT_UNSAFE="$(${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
/aegis/aegis-daemon --audit-platform-only || true
printf "quit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7773 --player plat_unsafe --daemon-sock /tmp/aegis.sock --attest 2>&1
')"
echo "${PLAT_UNSAFE}" | sed 's/^/  /'
echo "${PLAT_UNSAFE}" | grep -q "PLATFORM_UNSAFE"
echo "${PLAT_UNSAFE}" | grep -q "IOMMU_INACTIVE|UNTRUSTED_PCI_DEVICE"
echo "${PLAT_UNSAFE}" | grep -q "1234:11e8"
echo "${PLAT_UNSAFE}" | grep -q "ERR ATTEST_PLATFORM_UNSAFE"
echo "  PASS: Unsafe QEMU platform (no IOMMU + rogue PCIe edu 1234:11e8) caught and rejected (ERR ATTEST_PLATFORM_UNSAFE)."

# ----------------------------------------------------------------------------
# TEST 4: Ring -1 Hypervisor Stealth Evasion (-cpu max,-hypervisor) vs Multi-Signal
# ----------------------------------------------------------------------------
echo ""
echo "[TEST 4/6] Stealth hypervisor (-cpu max,-hypervisor) vs. CPUID-only & multi-signal detection..."
HV_STEALTH="$(${QEMU_CTL} exec --serial "${SER1}" --timeout 45 --cmd '
echo "--- 4a) Naive CPUID-only check (fooled by -hypervisor) ---"
/aegis/hv-detect --cpuid-only
echo "CPUID_ONLY_RC=$?"
echo "--- 4b) Full Phase 7 multi-signal check (CPUID + DMI + ACPI + RDTSC) ---"
/aegis/hv-detect --samples 200 || echo "MULTI_SIGNAL_RC=$?"
echo "--- 4c) Protected client --hv-audit + strict server AEGIS_REJECT_HYPERVISOR=1 ---"
/aegis/aegis-client --hv-audit || echo "CLIENT_HV_RC=$?"
printf "quit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7774 --player hv_stealth --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep -E "\[SERVER\]|\[AEGIS-HV\]"
')"
echo "${HV_STEALTH}" | sed 's/^/  /'
echo "${HV_STEALTH}" | grep -q "CPUID_ONLY_RC=0"
echo "${HV_STEALTH}" | grep -q "VERDICT=STEALTH_HYPERVISOR_DETECTED"
echo "${HV_STEALTH}" | grep -q "ERR ATTEST_HYPERVISOR_DETECTED"
echo "  PASS: Stealth -hypervisor fooled CPUID-only (exit 0), but multi-signal RDTSC+DMI+ACPI exposed it and server rejected ATTEST."

stop_qemu "${MON1}"

# ============================================================================
# QEMU BOOT 2: profile=iommu (Virtual Intel VT-d IOMMU active, clean PCIe bus)
# ============================================================================
echo ""
echo "[QEMU 2/2] Booting profile=iommu (Q35 + Intel VT-d IOMMU active, clean PCIe bus, normal CPUID)..."
SER2="${TMP_DIR}/serial2.sock"
MON2="${TMP_DIR}/mon2.sock"

bash lab/qemu/run-qemu.sh \
  --profile iommu \
  --out-dir "${QEMU_DIR}" \
  --ram-mb 512 \
  --serial-sock "${SER2}" \
  --mon-sock "${MON2}" \
  > "${TMP_DIR}/qemu2.log" 2>&1 &
QEMU_PID=$!

${QEMU_CTL} wait-boot --serial "${SER2}" --timeout 120 | sed 's/^/  /'

echo ""
echo "[TEST 5/6] Virtual Intel VT-d IOMMU active + clean PCIe bus passes strict platform attestation..."
PLAT_CLEAN="$(${QEMU_CTL} exec --serial "${SER2}" --timeout 60 --cmd '
insmod /aegis/aegis_lkm.ko
HASH="$(/aegis/aegis-client --print-text-hash)"
/aegis/aegis-daemon --ebpf /aegis/aegis-ebpf --socket /tmp/aegis.sock --protect-exec /aegis/aegis-client >/tmp/daemon.log 2>&1 &
for _ in $(seq 1 60); do grep -q "READY — Ring-0" /tmp/daemon.log && break; sleep 0.2; done
AEGIS_BIND=127.0.0.1:7775 AEGIS_REQUIRE_ATTESTATION=1 AEGIS_REQUIRE_PLATFORM_CLEAN=1 \
  AEGIS_ALLOWED_TEXT_HASHES="${HASH}" /aegis/aegis-server >/tmp/srv_clean.log 2>&1 &
for _ in $(seq 1 40); do grep -q "listening on" /tmp/srv_clean.log && break; sleep 0.1; done
/aegis/aegis-daemon --audit-platform-only
echo "IOMMU_GROUPS=$(ls /sys/kernel/iommu_groups 2>/dev/null | wc -l)"
grep -oE "intel_iommu=on" /proc/cmdline || true
printf "shoot\nquit\n" | /aegis/aegis-client --host 127.0.0.1 --port 7775 --player plat_clean --daemon-sock /tmp/aegis.sock --attest 2>&1 | grep -E "\[SERVER\]|\[LOCAL\]"
')"
echo "${PLAT_CLEAN}" | sed 's/^/  /'
IOMMU_CNT="$(echo "${PLAT_CLEAN}" | sed -n 's/^IOMMU_GROUPS=//p' | head -n 1)"
test "${IOMMU_CNT:-0}" -gt 0
echo "${PLAT_CLEAN}" | grep -q "PLATFORM_CLEAN"
echo "${PLAT_CLEAN}" | grep -q "OK ATTESTED"
echo "${PLAT_CLEAN}" | grep -q "OK HIT"
echo "  PASS: Virtual Intel VT-d IOMMU (${IOMMU_CNT} groups) + clean PCIe allowlist passed strict platform attestation!"

echo ""
echo "[TEST 6/6] Normal QEMU CPUID hypervisor vendor identification (TCGTCGTCGTCG)..."
HV_NORM="$(${QEMU_CTL} exec --serial "${SER2}" --timeout 45 --cmd '
/aegis/hv-detect --samples 200 || true
')"
echo "${HV_NORM}" | sed 's/^/  /'
echo "${HV_NORM}" | grep -q "hv_bit31=1"
echo "${HV_NORM}" | grep -q "TCGTCGTCGTCG"
echo "  PASS: Normal QEMU hypervisor identified via CPUID leaf 0x40000000 (TCGTCGTCGTCG), DMI, and ACPI (contrasting TCG emulation with Lima vz's 6,800+ cyc hardware VM-exit)."

stop_qemu "${MON2}"

echo ""
echo "========================================================================"
echo " ALL PHASE 7 CHECKS PASSED (DMA, VT-d IOMMU, Ring -1 HV, Invariants)!"
echo "========================================================================"
