# Plano de Projeto: AegisGuard — Anti-Tamper & Kernel Anti-Cheat em Linux

Um projeto educacional integrado que combina **proteção de binários e engenharia reversa** (conceitos do **Denuvo**) com **segurança de aplicações a nível de kernel** (conceitos do **Riot Vanguard**), construído e validado de forma controlada sobre uma aplicação-alvo própria em Linux.

> [!IMPORTANT]
> **Âmbito Ético e Seguro:** Todo o desenvolvimento e os testes ofensivos (*Red Team*) serão feitos **exclusivamente contra a tua própria aplicação-alvo** dentro de uma VM Linux isolada — nunca contra software de terceiros nem no teu sistema anfitrião (macOS).

---

## 1. Arquitetura Integrada

O sistema protege uma aplicação/jogo cliente-servidor contra adulteração estática (*patching*), análise dinâmica (*debugging*), injeção de código e leitura/escrita externa de memória.

```mermaid
flowchart TD
    subgraph Build["Pipeline de Protecao (Mini-Denuvo)"]
        SRC["Codigo-Fonte do Jogo (C/C++)"] --> LLVM["LLVM Obfuscation Pass (CFF + Strings)"]
        LLVM --> VMCOMP["Compilador de Bytecode VM"]
        VMCOMP --> BIN["Binario Protegido (ELF + VM + Anti-Tamper)"]
    end

    subgraph LinuxVM["VM Linux Isolada (Ring 3 + Ring 0)"]
        BIN --> PROC["Processo Protegido (Ring 3)"]
        PROC -- "Runtime .text Hash & Anti-Debug" --> PROC
        KERNEL["Kernel Guard: eBPF LSM + LKM (Ring 0)"] -- "Bloqueia ptrace e /proc/pid/mem" --> EXT["Processos Externos / Cheats"]
        KERNEL -- "Inspecao de VMAs e Modulos" --> PROC
        PROC <-- "Netlink / ioctl (Telemetria)" --> KERNEL
    end

    subgraph Server["Servidor Autoritativo"]
        SRV["Game Server + Attestation Verifier"]
    end

    PROC <-- "Challenge-Response Heartbeat Assinado" --> SRV
```

### Os 4 Pilares do Projeto
1. **Aplicação-Alvo (`target-app`):** Mini-jogo em **terminal (cliente TCP em C++20)** ligado a um **servidor autoritativo em Rust**, com estado sensível em memória (vida, munição, pontuação, coordenadas, validação de sessão) — mantendo o binário ELF limpo e sem ruído gráfico para análise em Ghidra/GDB e inspeção de VMAs.
2. **Protetor de Binários (`protector` — *Mini-Denuvo*):**
   - **LLVM Pass** para *Control Flow Flattening* (CFF), predicados opacos e encriptação de strings.
   - **Máquina Virtual de Bytecode (VM)** própria para proteger funções críticas (ex.: geração do *heartbeat* e validação de integridade).
   - **Anti-Tamper em runtime:** hashing periódico da secção `.text`, verificação de *GOT/PLT* contra `LD_PRELOAD` e deteção de *breakpoints* (`0xCC` / `BRK`) e anomalias de tempo.
3. **Guarda de Kernel (`kernel-guard` — *Mini-Vanguard*):**
   - **eBPF LSM (`CONFIG_BPF_LSM`) com Rust (`aya`):** Hooks no kernel para bloquear `ptrace`, leitura/escrita em `/proc/<pid>/mem` e execuções não autorizadas, geridos por um daemon de telemetria em **Rust**.
   - **Módulo de Kernel Linux (LKM em C):** Inspeção profunda de `task_struct` e `mm_struct` / `vm_area_struct` (VMAs) para detetar páginas executáveis anónimas (sinal de *shellcode* ou *manual mapping*) e comunicação segura com o daemon Rust via Netlink ou `/dev/aegis`.
4. **Attestation & Suite de Validação (`attestation` + `redteam-suite`):**
   - Protocolo *challenge-response* criptográfico para garantir que o cliente não desligou o módulo de kernel.
   - Ferramentas de ataque controladas (leitor de memória, *patcher* ELF, injetor `LD_PRELOAD` e injetor de *shellcode*) + análise comparativa no **Ghidra** e **GDB**.

---

## 2. Estrutura Sugerida para a Nova Pasta de Projeto

```text
aegis-guard/
├── README.md
├── Makefile                     # Orquestra builds na VM, testes e limpeza
├── lab/
│   ├── lima.yaml                # Configuracao da VM Linux (Ubuntu/Debian) para macOS
│   ├── qemu/                    # Scripts opcionais para testar LKM num kernel QEMU dedicado
│   └── setup-vm.sh              # Instala clang/llvm, linux-headers, bpftool, gdb, pwndbg
├── target-app/
│   ├── client/                  # Mini-jogo cliente em terminal TCP (C++20) com funcoes marcadas para protecao
│   └── server/                  # Servidor autoritativo TCP + verificador de attestation (Rust)
├── protector/
│   ├── llvm-pass/               # LLVM Pass em C++ (Control Flow Flattening + String Encryption)
│   ├── bytecode-vm/             # Compilador de bytecode + interpretador VM embutido (C/C++)
│   └── runtime-guard/           # Biblioteca estatica de anti-tamper (.text hash, anti-debug, GOT check)
├── kernel-guard/
│   ├── ebpf-lsm/                # Programas eBPF LSM em Rust (Aya) para bloquear ptrace, /proc/pid/mem, process_vm_rw
│   ├── lkm/                     # Modulo de Kernel Linux em C (inspecao de VMAs e task_struct)
│   └── daemon/                  # Agente userspace em Rust que carrega eBPF/LKM e gere telemetria
├── redteam-suite/
│   ├── mem-reader/              # PoC: leitura/escrita externa de memoria (process_vm_readv / /proc/mem)
│   ├── elf-patcher/             # PoC: patching estatico de bytes na seccao .text
│   ├── ld-preload-hook/         # PoC: hooking via LD_PRELOAD / GOT hijacking
│   └── shellcode-injector/      # PoC: alocacao de memoria anonima executavel (mmap PROT_EXEC)
└── docs/
    ├── threat-model.md          # Modelo de ameacas (o que protege e limitacoes conhecidas)
    └── re-comparison.md         # Analise no Ghidra/GDB: binario original vs. protegido
```

---

## 3. Ambiente de Desenvolvimento e Stack Fechada (macOS → Lima VM Linux)

Como estás em **macOS**, o código fica na tua pasta local no Mac e é montado automaticamente dentro de uma VM Linux gerida pelo **Lima**:

| Ferramenta / Tecnologia | Função |
| :--- | :--- |
| **Lima (`limactl`)** | VM Linux Ubuntu 24.04 declarada em `lab/lima.yaml` (com `CONFIG_BPF_LSM=y` e montagem automática do projeto) para desenvolvimento diário |
| **QEMU + Kernel Linux dedicado** | Usado na Fase 4 para testar o módulo de kernel (LKM) com GDB remoto em segundos, sem risco de *kernel panic* na VM principal |
| **Rust (`cargo` + `aya`)** | Servidor autoritativo TCP, daemon de segurança/telemetria, programas eBPF LSM (Aya) e protocolo criptográfico de *attestation* |
| **C / C++20 + Clang/LLVM 18+** | Cliente-alvo em terminal TCP (binário ELF limpo), *LLVM Obfuscation Pass*, *Bytecode VM*, `runtime-guard` e LKM |
| **Ghidra + GDB (`pwndbg`) + `readelf`** | Engenharia reversa e validação antes/depois de cada camada de proteção |

> [!TIP]
> **Nota sobre Arquitetura (Apple Silicon vs. Intel):** Se o teu Mac for Apple Silicon (M1/M2/M3/M4), a VM Linux nativa será **ARM64 (`aarch64`)**. Quase todo o projeto funciona nativamente em ARM64 (LLVM IR é independente de arquitetura, eBPF/LSM e LKM funcionam igual!). Apenas detalhes específicos de Assembly (como `0xCC` vs. `BRK #0` para breakpoints, ou `rdtsc` vs. `cntvct_el0`) terão um `#ifdef __x86_64__ / __aarch64__`.

---

## 4. Roadmap Completo (6 Fases)

### Fase 0 — Laboratório (Lima) e Aplicação-Alvo (C++ Terminal TCP + Rust Server)
**Objetivo:** Ter a VM Linux no Lima pronta e uma aplicação cliente-servidor vulnerável de base (*baseline*) para atacar e proteger.
- **Entregáveis:**
  - `lab/lima.yaml` + `lab/setup-vm.sh`: VM Ubuntu 24.04 no Lima com `rustup` (+ `bpf-linker`), `clang`, `llvm-dev`, `bpftool`, `linux-headers`, `gdb` + `pwndbg` e `lsm=...,bpf` ativo nos parâmetros de boot.
  - `target-app/client` (C++20, terminal TCP): mini-jogo em consola (ex.: combate/arena por comandos com estado em memória `player_hp`, `ammo`, `score`, `is_verified`).
  - `target-app/server` (Rust + Tokio): servidor TCP autoritativo que aceita sessões e valida jogadas.
  - Primeiro teste da `redteam-suite`: ferramenta simples que lê/altera `player_hp` via `/proc/<pid>/mem` e um *patch* simples feito no Ghidra para provar que sem proteção é trivial adulterar.
- **Conceitos aprendidos:** Layout de memória ELF (`.text`, `.data`, `.rodata`, `.got`, `.plt`), `/proc/<pid>/maps`, uso básico de GDB e Ghidra.
- **Critério de validação:** Consegues alterar a pontuação/vida em memória a partir de fora e fazer *patch* a uma verificação condicional no binário.

---

### Fase 1 — Anti-Tamper em Userspace (Base do *Mini-Denuvo*)
**Objetivo:** Detetar adulteração estática e dinâmica diretamente a partir do binário protegido.
- **Entregáveis:**
  - `runtime-guard`:
    - Verificação de integridade da secção `.text` em memória (lê os seus próprios limites ELF via `dl_iterate_phdr` e calcula SHA-256 em tempo de execução).
    - Deteção de *software breakpoints* (varrimento de opcodes de trap) e deteção básica de `TracerPid` / `ptrace`.
    - Verificação de integridade de símbolos críticos contra `LD_PRELOAD` (comparar o endereço resolvido da função com o mapeamento esperado da `libc`).
    - Verificação de anomalias de tempo (detetar execução passo-a-passo num debugger).
- **Conceitos aprendidos:** Carregamento dinâmico ELF, `dl_iterate_phdr`, *dynamic linker*, *software breakpoints* e limitações reais das proteções puramente em Ring 3.
- **Critério de validação:** O `elf-patcher`, o `ld-preload-hook` e um breakpoint no GDB disparam deteção imediata de adulteração.

---

### Fase 2 — Ofuscação por Compilador (LLVM Pass) e Virtualização de Código (VM)
**Objetivo:** Dificultar seriamente a engenharia reversa estática no Ghidra (o coração técnico do Denuvo).
- **Entregáveis:**
  - **LLVM Pass (`protector/llvm-pass`):**
    - Aplica-se seletivamente a funções marcadas com `__attribute__((annotate("aegis_protect")))`.
    - **String Encryption:** Encripta strings literais na compilação (XOR/ChaCha leve com chave gerada por build) e injeta código de desencriptação em runtime.
    - **Control Flow Flattening (CFF):** Transforma blocos `if/else/loop` numa máquina de estados controlada por um `switch` gigante + variável de estado ofuscada com **predicados opacos**.
  - **Bytecode VM (`protector/bytecode-vm`):**
    - Desenhar um *Instruction Set Architecture* (ISA) próprio de ~15–20 opcodes (ex.: `VM_LOAD`, `VM_ADD`, `VM_XOR`, `VM_CMP`, `VM_JNZ`, `VM_HASH`, `VM_RET`) com tabela de opcodes randomizada por compilação.
    - Escrever o interpretador em C e mover a lógica de validação crítica / construção do token de integridade para correr dentro desta VM.
- **Conceitos aprendidos:** LLVM Intermediate Representation (IR), Control Flow Graphs (CFG), *decompilation breaking*, arquitetura de máquinas virtuais baseadas em *stack* ou registos.
- **Critério de validação:** Abrir o binário antes e depois no Ghidra e documentar em `docs/re-comparison.md` o aumento de complexidade ciclomática, perda de legibilidade do pseudo-C e ocultação da lógica dentro do loop da VM.

---

### Fase 3 — Proteção de Processo em Ring 0 com eBPF LSM em Rust/Aya (Base do *Mini-Vanguard*)
**Objetivo:** Impedir no kernel que processos externos leiam, escrevam ou façam *attach* ao processo protegido.
- **Entregáveis:**
  - Registo seguro do PID do cliente protegido num **BPF Map** gerido pelo `daemon` privilegiado em **Rust**.
  - Programas **eBPF LSM** escritos em **Rust (`aya`)** anexados a:
    - `lsm/ptrace_access_check`: retorna `-EPERM` se qualquer processo não autorizado tentar anexar debugger ou chamar `process_vm_readv`/`process_vm_writev`.
    - `lsm/file_open`: bloqueia abertura de `/proc/<protected_pid>/mem` e `/proc/<protected_pid>/maps` por processos externos.
    - `lsm/task_kill` (opcional): audita sinais suspeitos enviados ao processo.
  - Ring buffer (`BPF_MAP_TYPE_RINGBUF`) que envia eventos de tentativa de acesso bloqueados em tempo real para o `daemon` Rust (quem tentou atacar, PID, UID, executável, timestamp).
- **Conceitos aprendidos:** Linux Security Modules (LSM), verificador eBPF, CO-RE (*Compile Once – Run Everywhere* com BTF), comunicação kernel→userspace de alta performance.
- **Critério de validação:** Mesmo correndo o `mem-reader` ou `gdb` contra o processo protegido, o kernel bloqueia o acesso com `EPERM` e gera um alerta estruturado no `daemon`.

---

### Fase 4 — Módulo de Kernel Linux (LKM) para Inspeção de Memória e Injeção
**Objetivo:** Ir mais fundo nos *internals* do kernel Linux (onde eBPF tem limites) para detetar injeção de código e memória suspeita.
- **Entregáveis:**
  - Um **LKM em C (`kernel-guard/lkm`)** testado primeiro em QEMU e depois na VM:
    - Percorre a lista de `vm_area_struct` (via *Maple Tree* nos kernels Linux 6.1+) da `mm_struct` do processo protegido.
    - Deteta anomalias críticas:
      1. Regiões de memória com permissões `RWX` (escrita + execução simultâneas).
      2. Regiões executáveis (`VM_EXEC`) **sem ficheiro associado** (`vma->vm_file == NULL`) — indicador clássico de *shellcode* ou injeção manual.
      3. Bibliotecas `.so` carregadas a partir de caminhos fora da *allowlist* (ex.: `/tmp/`).
    - Expõe um dispositivo `/dev/aegis` (ou socket *Generic Netlink*) para o `daemon` pedir relatórios de integridade assinados/estruturados.
- **Conceitos aprendidos:** Estruturas internas do kernel (`task_struct`, `mm_struct`, `vma_iterator` / Maple Tree), sincronização segura no kernel (`mmap_read_lock`), gestão de erros sem causar *kernel panic*, debugging de kernel com `dmesg` e GDB+QEMU.
- **Critério de validação:** O `shellcode-injector` aloca memória anónima executável dentro do processo de teste e o LKM deteta e reporta o endereço exato da VMA anómala.

---

### Fase 5 — Attestation Criptográfica & Fecho do Ciclo (Kernel ↔ VM ↔ Servidor)
**Objetivo:** Unir todas as camadas para que não seja trivial simplesmente desligar o módulo de kernel ou emular o cliente.
- **Entregáveis:**
  - Protocolo *challenge-response* periódico (ex.: a cada 10 segundos):
    1. O servidor envia um `nonce` aleatório.
    2. O cliente consulta o estado de integridade junto do `daemon`/kernel (flags de VMA, contagem de bloqueios LSM, estado do módulo).
    3. A função protegida pela **Bytecode VM** (Fase 2) combina `nonce + hash(.text) + relatório do kernel + chave de sessão` e calcula a assinatura/HMAC.
    4. O servidor verifica a resposta e revoga a sessão caso falhe, atrase ou falte integridade.
- **Conceitos aprendidos:** *Remote Attestation*, encadeamento de confiança (*chain of trust*), análise de superfície de ataque entre fronteiras de privilégio (Ring 0 ↔ Ring 3 ↔ Rede).
- **Critério de validação:** Descarregar o módulo de kernel (`rmmod`) ou *patchar* a verificação no cliente faz o servidor rejeitar a sessão no ciclo seguinte.

---

### Fase 6 — Avaliação "Red vs. Blue", Threat Model e Relatório Final
**Objetivo:** Transformar o código num trabalho de engenharia de segurança completo e demonstrável.
- **Entregáveis:**
  - **Matriz de Testes Automatizados:** Execução dos 4 ataques da `redteam-suite` contra (a) binário desprotegido vs. (b) binário com AegisGuard ativo.
  - **Documentação de Engenharia Reversa (`docs/re-comparison.md`):** Screenshots e análise comparativa do Ghidra (CFG normal vs. CFF, função normal vs. Bytecode VM, impacto na performance/overhead).
  - **Threat Model Honesto (`docs/threat-model.md`):** Documentar também o que *ainda* poderia contornar o sistema (ex.: DMA/hardware cheats, hipervisores, root comprometido antes do boot, análise simbólica com angr/Triton contra a VM) — demonstrar que conheces as limitações reais de DRM e anti-cheat é o que mais impressiona avaliadores e recrutadores técnicos.

---

## 5. Como Começar Hoje (Primeiros Passos)

1. Cria a pasta do novo projeto (ex.: `aegis-guard`) e abre-a como workspace.
2. No macOS, instala o Lima:
   ```bash
   brew install lima
   ```
3. Copia este plano para `docs/plan.md` no novo repositório (se quiseres manter referência versionada).
4. Arranca pela **Fase 0**: criar `lab/lima.yaml`, subir a VM (`limactl start --name=aegis lab/lima.yaml`), compilar o `target-app` (cliente C++ + servidor Rust) e validar o primeiro ataque de leitura/escrita de memória.
