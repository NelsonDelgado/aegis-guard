#!/usr/bin/env bash
# Build a minimal Linux initramfs containing BusyBox + the compiled AegisGuard
# stack (client, server, daemon, eBPF LSM object, LKM, mem-reader, hv-detect)
# so QEMU can boot directly with the host VM's own kernel (/boot/vmlinuz-*)
# with exact BTF and LKM vermagic compatibility.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${1:-/tmp/aegis-qemu}"
INITRD_PATH="${OUT_DIR}/initramfs.cpio.gz"
KERNEL_OUT="${OUT_DIR}/vmlinuz"
KVER="$(uname -r)"
HOST_KERNEL="/boot/vmlinuz-${KVER}"

mkdir -p "${OUT_DIR}"

if [ ! -x /usr/bin/busybox ]; then
  echo "[qemu-initramfs] ERROR: /usr/bin/busybox not found (install busybox-static)." >&2
  exit 1
fi

if [ ! -f "${KERNEL_OUT}" ] || [ "${HOST_KERNEL}" -nt "${KERNEL_OUT}" ]; then
  echo "[qemu-initramfs] Caching host kernel ${HOST_KERNEL} -> ${KERNEL_OUT}..."
  sudo cp "${HOST_KERNEL}" "${KERNEL_OUT}"
  sudo chmod 644 "${KERNEL_OUT}"
fi

STAGE="$(mktemp -d /tmp/aegis-initrd-stage.XXXXXX)"
trap 'rm -rf "${STAGE}"' EXIT

mkdir -p "${STAGE}"/{bin,sbin,etc,proc,sys,dev,tmp,run,var/tmp,usr/bin,usr/sbin,usr/lib,usr/lib64,aegis}
# Match Ubuntu's merged-/usr layout so realpath() resolves shared libraries into /usr/lib/...
ln -s usr/lib "${STAGE}/lib"
ln -s usr/lib64 "${STAGE}/lib64"

cp /usr/bin/busybox "${STAGE}/bin/busybox"
chmod 755 "${STAGE}/bin/busybox"

for app in sh ash mount umount mkdir sleep cat ls grep sed awk ip insmod rmmod lsmod \
           kill ps id chmod mkfifo tail head wc tr cut uname dmesg poweroff reboot \
           sync seq mktemp date printf test '[' true false echo cp rm mv touch find \
           xargs sort uniq clear reset env stty; do
  ln -sf /bin/busybox "${STAGE}/bin/${app}"
done

# Copy AegisGuard binaries & kernel artifacts
BINS=(
  "${ROOT_DIR}/target-app/client/aegis-client"
  "${ROOT_DIR}/target-app/client/aegis-client-baseline"
  "${ROOT_DIR}/target-app/server/target/debug/aegis-server"
  "${ROOT_DIR}/kernel-guard/daemon/target/debug/aegis-daemon"
  "${ROOT_DIR}/redteam-suite/mem-reader/mem-reader"
  "${ROOT_DIR}/redteam-suite/hw-hv-sim/hv-detect/hv-detect"
)

for bin in "${BINS[@]}"; do
  if [ ! -x "${bin}" ]; then
    echo "[qemu-initramfs] ERROR: missing compiled binary: ${bin} (run 'make build' first)." >&2
    exit 1
  fi
  cp "${bin}" "${STAGE}/aegis/"
done

cp "${ROOT_DIR}/kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf" "${STAGE}/aegis/aegis-ebpf"
cp "${ROOT_DIR}/kernel-guard/lkm/aegis_lkm.ko" "${STAGE}/aegis/aegis_lkm.ko"

# Copy required shared libraries preserving canonical paths under /usr/lib*
copy_lib() {
  local src="$1"
  [ -e "${src}" ] || return 0
  local real
  real="$(readlink -f "${src}")"
  # Place inside stage using realpath under /usr/lib or /lib -> /usr/lib
  local dst_rel="${real#/}"
  case "${dst_rel}" in
    lib/*)   dst_rel="usr/${dst_rel}" ;;
    lib64/*) dst_rel="usr/${dst_rel}" ;;
  esac
  mkdir -p "${STAGE}/$(dirname "${dst_rel}")"
  if [ ! -e "${STAGE}/${dst_rel}" ]; then
    cp -a "${real}" "${STAGE}/${dst_rel}"
  fi
  # Also preserve the symlink path ldd reported if different from realpath
  local link_rel="${src#/}"
  case "${link_rel}" in
    lib/*)   link_rel="usr/${link_rel}" ;;
    lib64/*) link_rel="usr/${link_rel}" ;;
  esac
  if [ "${link_rel}" != "${dst_rel}" ]; then
    mkdir -p "${STAGE}/$(dirname "${link_rel}")"
    ln -sf "/${dst_rel}" "${STAGE}/${link_rel}"
  fi
}

for bin in "${BINS[@]}"; do
  while read -r lib; do
    [ -n "${lib}" ] && copy_lib "${lib}"
  done < <(ldd "${bin}" 2>/dev/null | grep -oE '/[^ ]+' | sort -u)
done

# Minimal /etc/passwd and /etc/group for clean UID/GID resolution
cat > "${STAGE}/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/tmp:/bin/sh
EOF
cat > "${STAGE}/etc/group" <<'EOF'
root:x:0:
nogroup:x:65534:
EOF

# Minimal deterministic /init script (boots in ~8-12s under QEMU TCG)
cat > "${STAGE}/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/aegis

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || true
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true

# Silence noisy kernel printk messages on serial console
echo 1 > /proc/sys/kernel/printk 2>/dev/null || true

# Enable loopback networking for local TCP client <-> server
ip link set lo up 2>/dev/null || true
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

# Allow same-UID ptrace before eBPF LSM activates (matches Phase 0-6 lab)
echo 0 > /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || true

echo "AEGIS_QEMU_BOOT_OK kernel=$(uname -r) lsm=$(cat /sys/kernel/security/lsm 2>/dev/null)"

stty -echo </dev/ttyS0 2>/dev/null || true
export PS1='AEGIS_PROMPT# '
exec /bin/sh </dev/ttyS0 >/dev/ttyS0 2>&1
EOF
chmod 755 "${STAGE}/init"

echo "[qemu-initramfs] Packing ${INITRD_PATH}..."
(cd "${STAGE}" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "${INITRD_PATH}")
ls -lh "${INITRD_PATH}"
