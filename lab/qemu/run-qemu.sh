#!/usr/bin/env bash
# Launch the Phase 7 AegisGuard QEMU x86_64 lab guest.
#
# Profiles:
#   --profile unsafe : Q35 without IOMMU, rogue PCIe DMA test device (`-device edu`, 1234:11e8),
#                      stealth hypervisor CPUID (`-cpu max,-hypervisor`), shared physical RAM file
#   --profile iommu  : Q35 with virtual Intel VT-d IOMMU (`-device intel-iommu,intremap=on`),
#                      kernel `intel_iommu=on iommu=pt`, clean PCIe allowlist, normal CPUID
set -euo pipefail

PROFILE="unsafe"
OUT_DIR="/tmp/aegis-qemu"
RAM_MB="512"
RAM_FILE=""
SERIAL_SOCK=""
MON_SOCK=""
INTERACTIVE=0
PID_FILE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)      PROFILE="$2"; shift 2 ;;
    --out-dir)      OUT_DIR="$2"; shift 2 ;;
    --ram-mb)       RAM_MB="$2"; shift 2 ;;
    --ram-file)     RAM_FILE="$2"; shift 2 ;;
    --serial-sock)  SERIAL_SOCK="$2"; shift 2 ;;
    --mon-sock)     MON_SOCK="$2"; shift 2 ;;
    --pid-file)     PID_FILE="$2"; shift 2 ;;
    --interactive)  INTERACTIVE=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--profile unsafe|iommu] [--out-dir DIR] [--ram-file PATH] [--serial-sock PATH] [--mon-sock PATH] [--pid-file PATH] [--interactive]"
      exit 0
      ;;
    *)
      echo "[run-qemu] Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

KERNEL="${OUT_DIR}/vmlinuz"
INITRD="${OUT_DIR}/initramfs.cpio.gz"

if [ ! -f "${KERNEL}" ] || [ ! -f "${INITRD}" ]; then
  echo "[run-qemu] ERROR: missing ${KERNEL} or ${INITRD}. Run lab/qemu/build-initramfs.sh first." >&2
  exit 1
fi

BASE_APPEND="console=ttyS0 nokaslr quiet panic=-1 lsm=lockdown,capability,landlock,yama,apparmor,bpf"

QEMU_ARGS=(
  -nographic
  -nodefaults
  -no-reboot
  -smp 2
  -m "${RAM_MB}M"
  -kernel "${KERNEL}"
  -initrd "${INITRD}"
)

if [ "${PROFILE}" = "unsafe" ]; then
  # Unprotected platform: no IOMMU, rogue PCIe DMA device `edu` (1234:11e8),
  # and `-hypervisor` stealth mode hiding CPUID leaf 0x1 bit 31.
  QEMU_ARGS+=(
    -M q35,accel=tcg
    -cpu max,-hypervisor
    -device edu
    -append "${BASE_APPEND}"
  )
elif [ "${PROFILE}" = "iommu" ]; then
  # Hardened platform: virtual Intel VT-d IOMMU enabled, clean PCIe bus, normal CPUID.
  QEMU_ARGS+=(
    -M q35,accel=tcg,kernel-irqchip=split
    -cpu max
    -device intel-iommu,intremap=on
    -append "${BASE_APPEND} intel_iommu=on iommu=pt"
  )
else
  echo "[run-qemu] ERROR: unknown profile '${PROFILE}' (expected 'unsafe' or 'iommu')." >&2
  exit 1
fi

if [ -n "${RAM_FILE}" ]; then
  rm -f "${RAM_FILE}"
  QEMU_ARGS+=(
    -object "memory-backend-file,id=ram0,size=${RAM_MB}M,mem-path=${RAM_FILE},share=on"
    -machine "memory-backend=ram0"
  )
fi

if [ "${INTERACTIVE}" -eq 1 ]; then
  QEMU_ARGS+=(-serial mon:stdio)
else
  if [ -n "${SERIAL_SOCK}" ]; then
    rm -f "${SERIAL_SOCK}"
    QEMU_ARGS+=(-serial "unix:${SERIAL_SOCK},server=on,wait=off")
  else
    QEMU_ARGS+=(-serial stdio)
  fi
  if [ -n "${MON_SOCK}" ]; then
    rm -f "${MON_SOCK}"
    QEMU_ARGS+=(-monitor "unix:${MON_SOCK},server=on,wait=off")
  fi
fi

if [ -n "${PID_FILE}" ]; then
  QEMU_ARGS+=(-pidfile "${PID_FILE}")
fi

exec qemu-system-x86_64 "${QEMU_ARGS[@]}"
