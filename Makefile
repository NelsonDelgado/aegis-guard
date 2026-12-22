VM_NAME ?= aegis
VM_WORKSPACE := /workspace/aegis-guard
UNAME_S := $(shell uname -s)
LIMACTL ?= $(shell command -v limactl 2>/dev/null || echo $(HOME)/.local/bin/limactl)

ifeq ($(origin CXX),default)
CXX := clang++
endif
ifeq ($(origin CC),default)
CC := clang
endif
AR ?= ar
PYTHON ?= python3
LLVM_CONFIG ?= llvm-config
CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)

CXXFLAGS := -std=c++20 -O1 -g -fno-inline -Wall -Wextra -Wpedantic
CFLAGS   := -std=c11 -O2 -g -Wall -Wextra

GUARD_DIR       := protector/runtime-guard
GUARD_LIB       := $(GUARD_DIR)/libruntime_guard.a
GUARD_STAMP     := $(GUARD_DIR)/aegis-stamp
GUARD_OBJS      := $(GUARD_DIR)/src/sha256.o $(GUARD_DIR)/src/runtime_guard.o

LLVM_PASS_DIR   := protector/llvm-pass
LLVM_PASS_SO    := $(LLVM_PASS_DIR)/libAegisObfuscator.so

VM_DIR          := protector/bytecode-vm
VM_COMPILER     := $(VM_DIR)/tools/vm_compiler.py
VM_GEN_HDR      := $(VM_DIR)/include/vm_generated.h
VM_OBJ          := $(VM_DIR)/src/aegis_vm.o
VM_LIB          := $(VM_DIR)/libaegis_vm.a

CLIENT_BASELINE := target-app/client/aegis-client-baseline
CLIENT_BIN      := target-app/client/aegis-client
SERVER_MANIFEST := target-app/server/Cargo.toml
SERVER_BIN      := target-app/server/target/debug/aegis-server

MEM_READER_BIN  := redteam-suite/mem-reader/mem-reader
ELF_PATCHER_BIN := redteam-suite/elf-patcher/elf-patcher
HOOK_SO         := redteam-suite/ld-preload-hook/libhook.so
HARNESS_BIN     := redteam-suite/shellcode-injector/shellcode-injector
DUMMY_SO        := redteam-suite/shellcode-injector/libdummy_untrusted.so
LEGACY_PROBE    := redteam-suite/advanced-bypasses/legacy-guard-probe
MEMFD_PROBE     := redteam-suite/advanced-bypasses/memfd-probe
DMA_SIM_BIN     := redteam-suite/hw-hv-sim/dma-sim/dma-sim
HV_DETECT_BIN   := redteam-suite/hw-hv-sim/hv-detect/hv-detect

BTF_OFFSETS_RS  := kernel-guard/ebpf-lsm/src/btf_offsets.rs
BTF_VMLINUX     := $(wildcard /sys/kernel/btf/vmlinux)
EBPF_MANIFEST   := kernel-guard/ebpf-lsm/Cargo.toml
EBPF_OBJ        := kernel-guard/ebpf-lsm/target/bpfel-unknown-none/release/aegis-ebpf
DAEMON_MANIFEST := kernel-guard/daemon/Cargo.toml
DAEMON_BIN      := kernel-guard/daemon/target/debug/aegis-daemon
LKM_DIR         := kernel-guard/lkm
LKM_KO          := $(LKM_DIR)/aegis_lkm.ko

.PHONY: help vm-start vm-stop vm-restart vm-shell vm-status vm-delete \
        build build-runtime-guard build-llvm-pass build-bytecode-vm \
        build-client-baseline build-client build-server build-redteam \
        build-ebpf build-daemon build-lkm build-kernel-guard \
        run-server run-client run-daemon demo report-pdf \
        test-phase0 test-phase1 test-phase2 test-phase3 test-phase4 test-phase5 test-phase6 test-phase7 test-all clean

help:
	@echo "AegisGuard — Makefile targets:"
	@echo ""
	@echo "  [macOS Host — Lima VM management]"
	@echo "    make vm-start      Create (if needed) and start Lima VM '$(VM_NAME)'"
	@echo "    make vm-stop       Stop Lima VM '$(VM_NAME)'"
	@echo "    make vm-restart    Stop and start Lima VM (applies GRUB BPF LSM change)"
	@echo "    make vm-shell      Open interactive shell in VM at $(VM_WORKSPACE)"
	@echo "    make vm-status     Show VM status and Linux kernel LSM diagnostics"
	@echo "    make vm-delete     Delete Lima VM '$(VM_NAME)'"
	@echo ""
	@echo "  [Linux Guest — Build & Run]"
	@echo "    make build         Build full Phase 0–6 stack (LLVM pass, Bytecode VM, runtime-guard, eBPF LSM, LKM, daemon, target-app, Red Team)"
	@echo "    make run-server    Run authoritative Rust TCP server on 127.0.0.1:7777"
	@echo "    make run-client    Run protected C++20 terminal client connecting to 127.0.0.1:7777"
	@echo "    make run-daemon    Run privileged Ring-0 eBPF LSM daemon (requires sudo)"
	@echo "    make test-phase0   Run Phase 0 validation (memory tamper + static patch on unprotected baseline)"
	@echo "    make test-phase1   Run Phase 1 validation (runtime-guard vs. elf-patcher, LD_PRELOAD, GDB)"
	@echo "    make test-phase2   Run Phase 2 validation (LLVM CFF, String Encryption, Bytecode VM randomization)"
	@echo "    make test-phase3   Run Phase 3 validation (Ring-0 eBPF LSM blocking mem-reader, gdb, process_vm_readv)"
	@echo "    make test-phase4   Run Phase 4 validation (LKM Maple Tree VMA scanner: RWX, W^X, untrusted /tmp lib)"
	@echo "    make test-phase5   Run Phase 5 validation (Cryptographic remote attestation: Kernel + VM + Server)"
	@echo "    make test-phase6   Run Phase 6 validation (Purple Team: SO_PEERCRED, TracerPid spoof, realpath, memfd, bprm_check)"
	@echo "    make test-phase7   Run Phase 7 validation (QEMU DMA physical-RAM lab, VT-d IOMMU/PCIe audit, Ring -1 hv-detect, server invariants)"
	@echo "    make test-all      Run full consolidated validation suite across Phases 0–7"
	@echo "    make demo          Run side-by-side Red vs. Blue showcase (15 scenarios: before vs. after defenses)"
	@echo "    make report-pdf    Export docs/relatorio_aegisguard.md to academic A4 PDF (docs/relatorio_aegisguard.pdf)"
	@echo "    make clean         Remove compiled binaries and build artifacts"

# ---------------------------------------------------------------------------
# macOS Host targets (Lima)
# ---------------------------------------------------------------------------
vm-start:
	@if $(LIMACTL) list -q | grep -qx "$(VM_NAME)"; then \
		$(LIMACTL) start "$(VM_NAME)"; \
	else \
		$(LIMACTL) start --tty=false --name="$(VM_NAME)" "--set=.mounts[0].location=\"$(CURDIR)\"" lab/lima.yaml; \
	fi

vm-stop:
	$(LIMACTL) stop "$(VM_NAME)"

vm-restart: vm-stop vm-start

vm-shell:
	$(LIMACTL) shell --workdir "$(VM_WORKSPACE)" "$(VM_NAME)"

vm-status:
	@$(LIMACTL) list
	@echo ""
	@$(LIMACTL) shell --workdir "$(VM_WORKSPACE)" "$(VM_NAME)" -- bash -lc \
		'echo "Kernel: $$(uname -r) ($$(uname -m))"; echo "LSM:    $$(cat /sys/kernel/security/lsm)"; echo "Yama:   $$(cat /proc/sys/kernel/yama/ptrace_scope)"'

vm-delete:
	$(LIMACTL) delete -f "$(VM_NAME)"

# ---------------------------------------------------------------------------
# Linux Guest build targets (Phases 0–5)
# ---------------------------------------------------------------------------
build: build-runtime-guard build-llvm-pass build-bytecode-vm build-client-baseline build-client build-server build-redteam build-kernel-guard

# --- Phase 1: runtime-guard ---
build-runtime-guard: $(GUARD_LIB) $(GUARD_STAMP)

$(GUARD_DIR)/src/sha256.o: $(GUARD_DIR)/src/sha256.c $(GUARD_DIR)/src/sha256.h
	$(CC) $(CFLAGS) -I $(GUARD_DIR)/include -c $(GUARD_DIR)/src/sha256.c -o $@

$(GUARD_DIR)/src/runtime_guard.o: $(GUARD_DIR)/src/runtime_guard.c $(GUARD_DIR)/include/aegis_guard.h $(GUARD_DIR)/src/sha256.h $(GUARD_DIR)/src/stamp_internal.h
	$(CC) $(CFLAGS) -I $(GUARD_DIR)/include -c $(GUARD_DIR)/src/runtime_guard.c -o $@

$(GUARD_LIB): $(GUARD_OBJS)
	@echo "[build] Archiving $(GUARD_LIB)..."
	$(AR) rcs $@ $^

$(GUARD_STAMP): $(GUARD_DIR)/tools/aegis_stamp.c $(GUARD_DIR)/src/sha256.c $(GUARD_DIR)/src/sha256.h $(GUARD_DIR)/src/stamp_internal.h
	@echo "[build] Compiling $(GUARD_STAMP)..."
	$(CC) $(CFLAGS) $(GUARD_DIR)/tools/aegis_stamp.c $(GUARD_DIR)/src/sha256.c -o $@

# --- Phase 2: LLVM 18 Obfuscation Pass Plugin ---
build-llvm-pass: $(LLVM_PASS_SO)

$(LLVM_PASS_SO): $(LLVM_PASS_DIR)/src/AegisObfuscator.cpp
	@echo "[build] Compiling LLVM 18 Obfuscation Pass ($(LLVM_PASS_SO))..."
	$(CXX) -shared -fPIC $$($(LLVM_CONFIG) --cxxflags) -Wall -Wextra -Wno-unused-parameter \
		$(LLVM_PASS_DIR)/src/AegisObfuscator.cpp -o $@

# --- Phase 2: Custom Bytecode VM ---
build-bytecode-vm: $(VM_LIB)

$(VM_GEN_HDR): $(VM_COMPILER)
	@echo "[build] Compiling Bytecode VM programs with randomized opcodes..."
	$(PYTHON) $(VM_COMPILER) --out $@

$(VM_OBJ): $(VM_DIR)/src/aegis_vm.c $(VM_DIR)/include/aegis_vm.h $(VM_GEN_HDR) $(LLVM_PASS_SO)
	@echo "[build] Compiling Bytecode VM interpreter with LLVM Obfuscation Pass..."
	$(CC) $(CFLAGS) -fpass-plugin=$(LLVM_PASS_SO) -I $(VM_DIR)/include -c $(VM_DIR)/src/aegis_vm.c -o $@

$(VM_LIB): $(VM_OBJ)
	@echo "[build] Archiving $(VM_LIB)..."
	$(AR) rcs $@ $^

# --- Target App: Baseline & Protected Clients + Server ---
build-client-baseline: $(CLIENT_BASELINE)

$(CLIENT_BASELINE): target-app/client/src/main.cpp target-app/client/src/protocol.hpp target-app/client/src/game_state.hpp
	@echo "[build] Compiling unprotected baseline client ($(CLIENT_BASELINE))..."
	$(CXX) $(CXXFLAGS) -I target-app/client/src target-app/client/src/main.cpp -o $@

build-client: $(CLIENT_BIN)

$(CLIENT_BIN): target-app/client/src/main.cpp target-app/client/src/protocol.hpp target-app/client/src/game_state.hpp \
               $(GUARD_LIB) $(GUARD_STAMP) $(LLVM_PASS_SO) $(VM_LIB)
	@echo "[build] Compiling Phase 1+2 protected client (LLVM CFF + String Encryption + Bytecode VM + Runtime-Guard)..."
	$(CXX) $(CXXFLAGS) -DAEGIS_ENABLE_RUNTIME_GUARD -DAEGIS_ENABLE_BYTECODE_VM \
		-fpass-plugin=$(LLVM_PASS_SO) \
		-I target-app/client/src -I $(GUARD_DIR)/include -I $(VM_DIR)/include \
		target-app/client/src/main.cpp $(VM_LIB) $(GUARD_LIB) -ldl -o $@
	@echo "[build] Sealing $(CLIENT_BIN) .text SHA-256 stamp..."
	./$(GUARD_STAMP) $@

build-server:
	@echo "[build] Compiling target-app/server (Rust + Tokio)..."
	$(CARGO) build --manifest-path $(SERVER_MANIFEST)

# --- Red Team Suite & Validation Harnesses ---
build-redteam: $(MEM_READER_BIN) $(ELF_PATCHER_BIN) $(HOOK_SO) $(HARNESS_BIN) $(DUMMY_SO) $(LEGACY_PROBE) $(MEMFD_PROBE) $(DMA_SIM_BIN) $(HV_DETECT_BIN)

$(MEM_READER_BIN): redteam-suite/mem-reader/src/main.c
	@echo "[build] Compiling redteam-suite/mem-reader..."
	$(CC) $(CFLAGS) redteam-suite/mem-reader/src/main.c -o $@

$(ELF_PATCHER_BIN): redteam-suite/elf-patcher/src/main.c
	@echo "[build] Compiling redteam-suite/elf-patcher..."
	$(CC) $(CFLAGS) redteam-suite/elf-patcher/src/main.c -o $@

$(HOOK_SO): redteam-suite/ld-preload-hook/src/hook.c
	@echo "[build] Compiling redteam-suite/ld-preload-hook/libhook.so..."
	$(CC) $(CFLAGS) -shared -fPIC redteam-suite/ld-preload-hook/src/hook.c -ldl -o $@

$(HARNESS_BIN): redteam-suite/shellcode-injector/src/main.c
	@echo "[build] Compiling redteam-suite/shellcode-injector (Phase 4 VMA test harness)..."
	$(CC) $(CFLAGS) redteam-suite/shellcode-injector/src/main.c -ldl -o $@

$(DUMMY_SO): redteam-suite/shellcode-injector/src/dummy_lib.c
	@echo "[build] Compiling redteam-suite/shellcode-injector/libdummy_untrusted.so..."
	$(CC) $(CFLAGS) -shared -fPIC redteam-suite/shellcode-injector/src/dummy_lib.c -o $@

$(LEGACY_PROBE): redteam-suite/advanced-bypasses/src/legacy_guard_probe.c $(GUARD_DIR)/src/runtime_guard.c $(GUARD_DIR)/src/sha256.c $(GUARD_DIR)/include/aegis_guard.h $(GUARD_DIR)/src/sha256.h $(GUARD_DIR)/src/stamp_internal.h
	@echo "[build] Compiling Phase 6 legacy runtime-guard comparison probe ($(LEGACY_PROBE))..."
	$(CC) $(CFLAGS) -DAEGIS_LEGACY_PHASE1_CHECKS -I $(GUARD_DIR)/include \
		redteam-suite/advanced-bypasses/src/legacy_guard_probe.c \
		$(GUARD_DIR)/src/runtime_guard.c $(GUARD_DIR)/src/sha256.c -ldl -o $@

$(MEMFD_PROBE): redteam-suite/advanced-bypasses/src/memfd_probe.c
	@echo "[build] Compiling Phase 6 memfd_create + dlopen probe ($(MEMFD_PROBE))..."
	$(CC) $(CFLAGS) redteam-suite/advanced-bypasses/src/memfd_probe.c -ldl -o $@

$(DMA_SIM_BIN): redteam-suite/hw-hv-sim/dma-sim/src/main.c
	@echo "[build] Compiling Phase 7 out-of-band physical RAM DMA simulator ($(DMA_SIM_BIN))..."
	$(CC) $(CFLAGS) redteam-suite/hw-hv-sim/dma-sim/src/main.c -o $@

$(HV_DETECT_BIN): redteam-suite/hw-hv-sim/hv-detect/src/main.c
	@echo "[build] Compiling Phase 7 Ring -1 hypervisor detector ($(HV_DETECT_BIN))..."
	$(CC) $(CFLAGS) redteam-suite/hw-hv-sim/hv-detect/src/main.c -o $@

# --- Phase 3 & 4: Ring-0 eBPF LSM (Rust/Aya), LKM (C Maple Tree) & Daemon ---
build-kernel-guard: build-ebpf build-daemon build-lkm

build-lkm: $(LKM_KO)

$(LKM_KO): $(LKM_DIR)/src/aegis_lkm.c $(LKM_DIR)/include/aegis_lkm_uapi.h $(LKM_DIR)/Makefile
	@echo "[build] Compiling Phase 4 Linux Kernel Module ($(LKM_KO))..."
	$(MAKE) -C $(LKM_DIR)

$(BTF_OFFSETS_RS): kernel-guard/scripts/gen_btf_offsets.sh $(BTF_VMLINUX)
	@echo "[build] Generating kernel BTF struct offsets ($(BTF_OFFSETS_RS))..."
	bash kernel-guard/scripts/gen_btf_offsets.sh $@

build-ebpf: $(BTF_OFFSETS_RS)
	@echo "[build] Compiling Phase 3 eBPF LSM programs (Rust nightly + bpf-linker)..."
	PATH="$(HOME)/.cargo/bin:$(PATH)" $(CARGO) +nightly build \
		--manifest-path $(EBPF_MANIFEST) \
		--target bpfel-unknown-none \
		-Z build-std=core \
		--release

build-daemon:
	@echo "[build] Compiling Phase 3-5 userspace Rust daemon (aegis-daemon)..."
	$(CARGO) build --manifest-path $(DAEMON_MANIFEST)

run-server: build-server
	./$(SERVER_BIN)

run-client: build-client
	./$(CLIENT_BIN)

run-daemon: build-kernel-guard
	sudo -E ./$(DAEMON_BIN) --ebpf $(EBPF_OBJ)

test-phase0: build-client-baseline build-server build-redteam
	bash redteam-suite/test_phase0.sh

test-phase1: build-runtime-guard build-llvm-pass build-bytecode-vm build-client-baseline build-client build-server build-redteam
	bash redteam-suite/test_phase1.sh

test-phase2: build-runtime-guard build-llvm-pass build-bytecode-vm build-client-baseline build-client build-server build-redteam
	bash redteam-suite/test_phase2.sh

test-phase3: build
	bash redteam-suite/test_phase3.sh

test-phase4: build
	bash redteam-suite/test_phase4.sh

test-phase5: build
	bash redteam-suite/test_phase5.sh

test-phase6: build
	bash redteam-suite/test_phase6.sh

test-phase7: build
	bash redteam-suite/test_phase7.sh

test-all: build
	bash redteam-suite/test_all.sh

demo: build
	bash redteam-suite/demo_attacks.sh

report-pdf:
ifeq ($(UNAME_S),Darwin)
	$(LIMACTL) shell --workdir "$(VM_WORKSPACE)" "$(VM_NAME)" -- make report-pdf
else
	$(PYTHON) docs/scripts/export_pdf.py --input docs/relatorio_aegisguard.md --output docs/relatorio_aegisguard.pdf
endif

clean:
	rm -f $(GUARD_OBJS) $(GUARD_LIB) $(GUARD_STAMP) \
	      $(LLVM_PASS_SO) $(VM_GEN_HDR) $(VM_OBJ) $(VM_LIB) \
	      $(BTF_OFFSETS_RS) \
	      $(CLIENT_BASELINE) $(CLIENT_BASELINE).patched \
	      $(CLIENT_BIN) $(CLIENT_BIN).patched \
	      $(MEM_READER_BIN) $(ELF_PATCHER_BIN) $(HOOK_SO) $(HARNESS_BIN) $(DUMMY_SO) \
	      $(LEGACY_PROBE) $(MEMFD_PROBE) $(DMA_SIM_BIN) $(HV_DETECT_BIN)
	rm -rf $(VM_DIR)/tools/__pycache__
	$(MAKE) -C $(LKM_DIR) clean 2>/dev/null || true
	$(CARGO) clean --manifest-path $(SERVER_MANIFEST) 2>/dev/null || true
	$(CARGO) clean --manifest-path $(EBPF_MANIFEST) 2>/dev/null || true
	$(CARGO) clean --manifest-path $(DAEMON_MANIFEST) 2>/dev/null || true
