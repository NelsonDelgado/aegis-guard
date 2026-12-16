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
CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)

CXXFLAGS := -std=c++20 -O1 -g -fno-inline -Wall -Wextra -Wpedantic
CFLAGS   := -std=c11 -O2 -g -Wall -Wextra

GUARD_DIR       := protector/runtime-guard
GUARD_LIB       := $(GUARD_DIR)/libruntime_guard.a
GUARD_STAMP     := $(GUARD_DIR)/aegis-stamp
GUARD_OBJS      := $(GUARD_DIR)/src/sha256.o $(GUARD_DIR)/src/runtime_guard.o

CLIENT_BASELINE := target-app/client/aegis-client-baseline
CLIENT_BIN      := target-app/client/aegis-client
SERVER_MANIFEST := target-app/server/Cargo.toml
SERVER_BIN      := target-app/server/target/debug/aegis-server

MEM_READER_BIN  := redteam-suite/mem-reader/mem-reader
ELF_PATCHER_BIN := redteam-suite/elf-patcher/elf-patcher
HOOK_SO         := redteam-suite/ld-preload-hook/libhook.so

.PHONY: help vm-start vm-stop vm-restart vm-shell vm-status vm-delete \
        build build-runtime-guard build-client-baseline build-client build-server build-redteam \
        run-server run-client test-phase0 test-phase1 clean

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
	@echo "    make build         Build runtime-guard, baseline & protected clients, server, and Red Team PoCs"
	@echo "    make run-server    Run authoritative Rust TCP server on 127.0.0.1:7777"
	@echo "    make run-client    Run protected C++20 terminal client connecting to 127.0.0.1:7777"
	@echo "    make test-phase0   Run Phase 0 validation (memory tamper + static patch on unprotected baseline)"
	@echo "    make test-phase1   Run Phase 1 validation (runtime-guard vs. elf-patcher, LD_PRELOAD, GDB)"
	@echo "    make clean         Remove compiled binaries and build artifacts"

# ---------------------------------------------------------------------------
# macOS Host targets (Lima)
# ---------------------------------------------------------------------------
vm-start:
	@if $(LIMACTL) list -q | grep -qx "$(VM_NAME)"; then \
		$(LIMACTL) start "$(VM_NAME)"; \
	else \
		$(LIMACTL) start --tty=false --name="$(VM_NAME)" --set='.mounts[0].location="$(CURDIR)"' lab/lima.yaml; \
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
# Linux Guest build targets (Phase 0 + Phase 1)
# ---------------------------------------------------------------------------
build: build-runtime-guard build-client-baseline build-client build-server build-redteam

build-runtime-guard: $(GUARD_LIB) $(GUARD_STAMP)

$(GUARD_DIR)/src/sha256.o: $(GUARD_DIR)/src/sha256.c $(GUARD_DIR)/src/sha256.h
	$(CC) $(CFLAGS) -I $(GUARD_DIR)/include -c $(GUARD_DIR)/src/sha256.c -o $@

$(GUARD_DIR)/src/runtime_guard.o: $(GUARD_DIR)/src/runtime_guard.c $(GUARD_DIR)/include/aegis_guard.h $(GUARD_DIR)/src/sha256.h
	$(CC) $(CFLAGS) -I $(GUARD_DIR)/include -c $(GUARD_DIR)/src/runtime_guard.c -o $@

$(GUARD_LIB): $(GUARD_OBJS)
	@echo "[build] Archiving $(GUARD_LIB)..."
	$(AR) rcs $@ $^

$(GUARD_STAMP): $(GUARD_DIR)/tools/aegis_stamp.c $(GUARD_DIR)/src/sha256.c $(GUARD_DIR)/src/sha256.h
	@echo "[build] Compiling $(GUARD_STAMP)..."
	$(CC) $(CFLAGS) $(GUARD_DIR)/tools/aegis_stamp.c $(GUARD_DIR)/src/sha256.c -o $@

build-client-baseline: $(CLIENT_BASELINE)

$(CLIENT_BASELINE): target-app/client/src/main.cpp target-app/client/src/protocol.hpp target-app/client/src/game_state.hpp
	@echo "[build] Compiling unprotected baseline client ($(CLIENT_BASELINE))..."
	$(CXX) $(CXXFLAGS) -I target-app/client/src target-app/client/src/main.cpp -o $@

build-client: $(CLIENT_BIN)

$(CLIENT_BIN): target-app/client/src/main.cpp target-app/client/src/protocol.hpp target-app/client/src/game_state.hpp $(GUARD_LIB) $(GUARD_STAMP)
	@echo "[build] Compiling Phase 1 protected client ($(CLIENT_BIN))..."
	$(CXX) $(CXXFLAGS) -DAEGIS_ENABLE_RUNTIME_GUARD -I target-app/client/src -I $(GUARD_DIR)/include \
		target-app/client/src/main.cpp $(GUARD_LIB) -ldl -o $@
	@echo "[build] Sealing $(CLIENT_BIN) .text SHA-256 stamp..."
	./$(GUARD_STAMP) $@

build-server:
	@echo "[build] Compiling target-app/server (Rust + Tokio)..."
	$(CARGO) build --manifest-path $(SERVER_MANIFEST)

build-redteam: $(MEM_READER_BIN) $(ELF_PATCHER_BIN) $(HOOK_SO)

$(MEM_READER_BIN): redteam-suite/mem-reader/src/main.c
	@echo "[build] Compiling redteam-suite/mem-reader..."
	$(CC) $(CFLAGS) redteam-suite/mem-reader/src/main.c -o $@

$(ELF_PATCHER_BIN): redteam-suite/elf-patcher/src/main.c
	@echo "[build] Compiling redteam-suite/elf-patcher..."
	$(CC) $(CFLAGS) redteam-suite/elf-patcher/src/main.c -o $@

$(HOOK_SO): redteam-suite/ld-preload-hook/src/hook.c
	@echo "[build] Compiling redteam-suite/ld-preload-hook/libhook.so..."
	$(CC) $(CFLAGS) -shared -fPIC redteam-suite/ld-preload-hook/src/hook.c -ldl -o $@

run-server: build-server
	./$(SERVER_BIN)

run-client: build-client
	./$(CLIENT_BIN)

test-phase0: build-client-baseline build-server build-redteam
	bash redteam-suite/test_phase0.sh

test-phase1: build
	bash redteam-suite/test_phase1.sh

clean:
	rm -f $(GUARD_OBJS) $(GUARD_LIB) $(GUARD_STAMP) \
	      $(CLIENT_BASELINE) $(CLIENT_BASELINE).patched \
	      $(CLIENT_BIN) $(CLIENT_BIN).patched \
	      $(MEM_READER_BIN) $(ELF_PATCHER_BIN) $(HOOK_SO)
	$(CARGO) clean --manifest-path $(SERVER_MANIFEST) 2>/dev/null || true
