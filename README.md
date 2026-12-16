# AegisGuard — Anti-Tamper & Kernel Anti-Cheat Lab (Linux)

Projeto educacional integrado que combina **proteção de binários e engenharia reversa** (*Mini-Denuvo*: runtime anti-tamper, LLVM Obfuscation Pass e Bytecode VM) com **segurança de processos em Ring 0** (*Mini-Vanguard*: eBPF LSM em Rust/Aya + Módulo de Kernel Linux + Remote Attestation), validado contra uma aplicação-alvo própria dentro de uma VM Linux isolada.

> **Âmbito Ético:** Todos os testes ofensivos (`redteam-suite/`) destinam-se **exclusivamente** à aplicação-alvo própria (`target-app/`) executada na VM Linux do laboratório.

---

## Estrutura do Repositório

```text
aegis-guard/
├── Makefile                  # Orquestração da VM (host) e builds/testes (guest Linux)
├── docs/
│   └── plan.md               # Plano completo de 6 fases
├── lab/
│   ├── lima.yaml             # VM Ubuntu 24.04 (Apple Virtualization.framework / vz)
│   └── setup-vm.sh           # Provisiona Clang/LLVM, Rust, bpftool, headers, GDB+pwndbg e BPF LSM
├── target-app/
│   ├── client/               # Cliente terminal TCP em C++20 (binário ELF limpo para RE)
│   └── server/               # Servidor autoritativo TCP em Rust (Tokio)
└── redteam-suite/
    ├── mem-reader/           # PoC Fase 0: leitura/escrita de memória (/proc/<pid>/mem)
    └── elf-patcher/          # PoC Fase 0: patching estático de bytes em secção .text
```

---

## Arranque Rápido (Fase 0)

### 1. Instalar o Lima no macOS (se ainda não estiver instalado)

```bash
brew install lima
```

### 2. Criar e iniciar a VM Linux

```bash
make vm-start
```

Após o provisionamento inicial, reinicia a VM uma vez para ativar o parâmetro de boot `lsm=...,bpf` no kernel:

```bash
make vm-restart
make vm-status
```

### 3. Compilar e validar a Fase 0 dentro da VM

```bash
make vm-shell
# Dentro da VM (/workspace/aegis-guard):
make build
make test-phase0
```

Ou executar interativamente em dois terminais da VM:

```bash
# Terminal 1 — Servidor autoritativo Rust
make run-server

# Terminal 2 — Cliente C++20
make run-client
```
