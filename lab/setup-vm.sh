#!/usr/bin/env bash
# Provisioning script for the AegisGuard Ubuntu 24.04 Linux Lab VM.
# Supports:
#   --system : root-level packages, kernel headers, bpftool, GRUB BPF LSM boot parameter
#   --user   : rustup (stable + nightly + rust-src), pwndbg, shell convenience
#   --all    : run both (default when invoked manually inside the VM)
set -euo pipefail

MODE="${1:---all}"

log() {
  printf '\n[aegis-setup] %s\n' "$*"
}

setup_system() {
  log "Updating apt repositories and installing core build/RE/kernel packages..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    git \
    jq \
    file \
    xxd \
    strace \
    ltrace \
    binutils \
    elfutils \
    build-essential \
    cmake \
    ninja-build \
    pkg-config \
    python3 \
    python3-pip \
    python3-venv \
    python3-markdown \
    weasyprint \
    fonts-liberation \
    clang \
    llvm \
    llvm-dev \
    lld \
    libclang-dev \
    gdb \
    libelf-dev \
    libbpf-dev \
    zlib1g-dev \
    libssl-dev \
    zstd \
    netcat-openbsd \
    busybox-static \
    qemu-system-x86 \
    pciutils \
    linux-tools-common \
    linux-tools-generic

  # Install kernel-version-matched headers and tools separately so a missing
  # minor-version package never blocks installation of the core toolchain above.
  apt-get install -y --no-install-recommends \
    "linux-headers-$(uname -r)" \
    "linux-tools-$(uname -r)" || {
      log "Specific linux-headers/tools-$(uname -r) package unavailable; ensuring generic packages..."
      apt-get install -y --no-install-recommends linux-headers-generic linux-tools-common linux-tools-generic
    }

  # Ensure bpftool is reachable on PATH if installed under /usr/lib/linux-tools
  if ! command -v bpftool >/dev/null 2>&1; then
    BPFTOOL_BIN="$(find /usr/lib/linux-tools* -name bpftool 2>/dev/null | head -n 1 || true)"
    if [ -n "${BPFTOOL_BIN}" ]; then
      ln -sf "${BPFTOOL_BIN}" /usr/local/bin/bpftool
    fi
  fi

  # Configure GRUB to enable BPF LSM (CONFIG_BPF_LSM=y requires `bpf` in lsm=...)
  log "Checking active Linux Security Modules (/sys/kernel/security/lsm)..."
  CURRENT_LSM="$(cat /sys/kernel/security/lsm 2>/dev/null || echo 'lockdown,capability,yama,apparmor')"
  if echo ",${CURRENT_LSM}," | grep -q ",bpf,"; then
    log "BPF LSM is already active: ${CURRENT_LSM}"
  else
    NEW_LSM="${CURRENT_LSM},bpf"
    log "Adding bpf to GRUB LSM boot list: ${NEW_LSM}"
    mkdir -p /etc/default/grub.d
    cat > /etc/default/grub.d/99-aegis-bpf-lsm.cfg <<EOF
# Managed by AegisGuard lab/setup-vm.sh
GRUB_CMDLINE_LINUX="\${GRUB_CMDLINE_LINUX} lsm=${NEW_LSM}"
EOF
    if command -v update-grub >/dev/null 2>&1; then
      update-grub
      log "GRUB updated. Reboot the VM once (limactl stop aegis && limactl start aegis) to activate BPF LSM."
    else
      log "WARNING: update-grub not found; verify kernel boot parameters manually."
    fi
  fi

  # For Phase 0 Red Team baseline tests, allow same-UID ptrace/mem access (ptrace_scope=0)
  # In Phase 3, our eBPF LSM module will enforce strict Ring-0 protection regardless of ptrace_scope!
  log "Setting kernel.yama.ptrace_scope=0 for Phase 0 baseline lab (documented in docs/plan.md)..."
  cat > /etc/sysctl.d/99-aegis-lab.conf <<EOF
# Phase 0 baseline lab: allows same-UID /proc/<pid>/mem & ptrace testing before Phase 3 eBPF LSM is active
kernel.yama.ptrace_scope = 0
EOF
  sysctl -p /etc/sysctl.d/99-aegis-lab.conf || true
}

setup_user() {
  log "Installing Rust toolchain via rustup (stable + nightly + rust-src for Aya eBPF)..."
  if [ ! -x "${HOME}/.cargo/bin/rustup" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  fi

  export PATH="${HOME}/.cargo/bin:${PATH}"
  rustup toolchain install nightly --profile minimal
  rustup component add rust-src --toolchain nightly

  # Install prebuilt bpf-linker for Rust/Aya eBPF compilation
  if [ ! -x "${HOME}/.cargo/bin/bpf-linker" ]; then
    log "Installing bpf-linker v0.13.0 for Aya eBPF..."
    ARCH_TRIPLE="$(uname -m)-unknown-linux-musl"
    TMP_BPF_TAR="/tmp/bpf-linker-$$.tar.zst"
    if curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-${ARCH_TRIPLE}.tar.zst" -o "${TMP_BPF_TAR}" \
      && tar --zstd -xf "${TMP_BPF_TAR}" -C "${HOME}/.cargo/bin"; then
      log "bpf-linker installed."
    else
      log "WARNING: bpf-linker download skipped; install manually before Phase 3."
    fi
    rm -f "${TMP_BPF_TAR}"
  fi

  # Install pwndbg (lightweight GDB enhancement for Phase 0+ RE) if not already installed
  if [ ! -d "${HOME}/.local/share/pwndbg" ]; then
    log "Installing pwndbg for GDB..."
    mkdir -p "${HOME}/.local/share"
    if git clone --depth 1 https://github.com/pwndbg/pwndbg.git "${HOME}/.local/share/pwndbg"; then
      (cd "${HOME}/.local/share/pwndbg" && ./setup.sh) || log "pwndbg setup skipped/partial; plain gdb still works."
    else
      log "Could not clone pwndbg (network issue?); plain gdb is ready."
    fi
  fi

  # Add workspace jump & cargo PATH to ~/.bashrc
  if ! grep -q "AEGIS_GUARD_ENV" "${HOME}/.bashrc" 2>/dev/null; then
    cat >> "${HOME}/.bashrc" <<'EOF'

# AEGIS_GUARD_ENV
export PATH="${HOME}/.cargo/bin:${PATH}"
if [ -d /workspace/aegis-guard ] && [ "${PWD}" = "${HOME}" ]; then
  cd /workspace/aegis-guard
fi
EOF
  fi

  log "User toolchain ready."
}

print_diagnostics() {
  log "=== AegisGuard VM Diagnostics ==="
  printf "Kernel:      %s (%s)\n" "$(uname -r)" "$(uname -m)"
  printf "LSM stack:   %s\n" "$(cat /sys/kernel/security/lsm 2>/dev/null || echo unavailable)"
  printf "ptrace_scope:%s\n" "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo unavailable)"
  printf "clang++:     %s\n" "$(clang++ --version 2>/dev/null | head -n 1 || echo missing)"
  printf "llvm-config: %s\n" "$(llvm-config --version 2>/dev/null || echo missing)"
  printf "gdb:         %s\n" "$(gdb --version 2>/dev/null | head -n 1 || echo missing)"
  printf "bpftool:     %s\n" "$(bpftool version 2>/dev/null | head -n 1 || echo missing)"
  printf "rustc:       %s\n" "$("${HOME}/.cargo/bin/rustc" --version 2>/dev/null || rustc --version 2>/dev/null || echo missing)"
  printf "cargo:       %s\n" "$("${HOME}/.cargo/bin/cargo" --version 2>/dev/null || cargo --version 2>/dev/null || echo missing)"
  printf "=================================\n"
}

case "${MODE}" in
  --system)
    setup_system
    ;;
  --user)
    setup_user
    print_diagnostics
    ;;
  --all)
    if [ "$(id -u)" -eq 0 ]; then
      setup_system
      if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        log "Running user-level setup for ${SUDO_USER}..."
        su - "${SUDO_USER}" -c "bash '$0' --user"
      else
        log "WARNING: Running --all as root without SUDO_USER; run '$0 --user' as your regular user for Rust/pwndbg."
        print_diagnostics
      fi
    else
      sudo bash "$0" --system
      setup_user
      print_diagnostics
    fi
    ;;
  *)
    echo "Usage: $0 [--system | --user | --all]" >&2
    exit 1
    ;;
esac
