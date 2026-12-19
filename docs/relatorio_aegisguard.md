# AegisGuard: Arquitetura de Anti-Tamper e Anti-Cheat em Kernel Linux

**Relatório Técnico Evolutivo (Fases 0 a 6 concluídas; Fase 7 em desenvolvimento)**

**Autor:** Nelson Delgado, n.º 123525  
**Área:** Tecnologias Digitais e Segurança da Informação  
**Âmbito:** Projeto técnico independente de engenharia de segurança em ambiente laboratorial isolado  
**Repositório:** `https://github.com/NelsonDelgado/aegis-guard`  
**Ano Letivo:** 2026/2027  

| Versão | Data / Marco | Fases documentadas | Estado |
| :--- | :--- | :--- | :--- |
| v0.3 | Conclusão da Fase 3 | Fases 0, 1, 2 e 3 (validadas em laboratório) | Concluída |
| v0.4 | Conclusão da Fase 4 | Acrescenta LKM (Maple Tree VMA `/dev/aegis`) e validação de `RWX`, `W^X` e bibliotecas não confiáveis | Concluída |
| v0.5 | Conclusão da Fase 5 | Acrescenta atestação remota criptográfica (Servidor Rust ↔ VM de bytecode ↔ Telemetria de kernel) e auditoria técnica pré-Fase 6 | Concluída |
| v0.6 | Conclusão da Fase 6 | Acrescenta suite Red Team/Purple Team (5 bypasses reais, `SO_PEERCRED`, parser `/proc`, `realpath()`, `memfd_create` e `lsm/bprm_check_security`), `make test-all` e 12 cenários em `make demo` | Atual |
| v1.0 (prevista) | Conclusão da Fase 7 | Acrescenta laboratório QEMU (DMA/hipervisor) e modelo de ameaças final | Planeada |

---

## Resumo

Os programas que correm no computador de um utilizador, como videojogos competitivos ou aplicações com licenciamento pago, operam num ambiente hostil. Quem controla a máquina pode abrir o ficheiro do programa, ler os seus segredos, alterar valores na memória RAM enquanto a aplicação corre ou anexar ferramentas de depuração para manipular regras críticas. Para responder a este problema, a indústria combina duas famílias de mecanismos: proteção de binários contra engenharia reversa e adulteração (conhecida como *anti-tamper*, cujo exemplo mais conhecido é o Denuvo) e proteção ao nível do núcleo do sistema operativo (conhecida como *kernel anti-cheat*, como o Riot Vanguard).

O projeto **AegisGuard** estuda, constrói e valida estas duas camadas num laboratório controlado em Linux, sempre contra uma aplicação cliente-servidor de autoria própria dentro de máquinas virtuais isoladas. A metodologia segue ciclos iterativos de ataque e defesa: primeiro executa-se um ataque real contra o programa desprotegido para observar a falha; depois implementa-se a camada defensiva correspondente; por fim repete-se exatamente o mesmo ataque para comprovar o bloqueio ou a deteção.

Este documento acompanha a evolução do projeto fase a fase. Foi escrito para dois perfis de leitura em simultâneo. Cada capítulo abre com uma explicação em linguagem corrente, apoiada em analogias do dia a dia, para que qualquer pessoa sem formação em informática compreenda o que está em causa. De seguida apresenta o detalhe técnico completo, com arquitetura, estruturas internas do sistema Linux, métricas reais de engenharia reversa e resultados experimentais das Fases 0 a 6. Até ao momento foram concluídas sete etapas: a criação do laboratório e dos ataques de base (Fase 0), a autoproteção em espaço de utilizador (Fase 1), a ofuscação de compilador e máquina virtual de bytecode (Fase 2), o bloqueio de acessos externos no kernel através de eBPF LSM em Rust (Fase 3), o módulo de kernel Linux em C para inspeção de áreas de memória virtual via Maple Tree (Fase 4), o protocolo de atestação remota criptográfica entre servidor, VM de bytecode e telemetria de kernel (Fase 5) e o ciclo adversário Purple Team com cinco provas de conceito de evasão e respetivo endurecimento em Ring 3 e Ring 0 (Fase 6). A Fase 7 irá estender o sistema à simulação de ataques de hardware e hipervisor em QEMU.

**Palavras-chave:** Anti-Tamper, Anti-Cheat, Segurança em Linux, Engenharia Reversa, LLVM, Máquina Virtual de Bytecode, eBPF LSM, Red Team, Defesa em Profundidade.

---

## Acrónimos e Abreviaturas

Para facilitar a leitura tanto a público não técnico como a leitores especializados, a tabela seguinte reúne os acrónimos utilizados ao longo do relatório e o seu significado prático.

| Acrónimo | Significado | Explicação simples |
| :--- | :--- | :--- |
| API | Application Programming Interface | Conjunto de funções que um programa chama para pedir tarefas a outro programa ou ao sistema operativo |
| ASLR | Address Space Layout Randomization | Técnica do sistema operativo que coloca o programa em endereços de memória diferentes a cada arranque |
| BTF | BPF Type Format | Metadados internos do kernel Linux que descrevem a posição exata de cada campo nas suas estruturas |
| CFF | Control Flow Flattening | Técnica de ofuscação que desfaz a ordem normal do código e o transforma num labirinto de saltos |
| CFG | Control Flow Graph | Mapa visual dos caminhos e decisões que uma função pode seguir durante a execução |
| CPU | Central Processing Unit | Processador principal do computador, responsável por executar as instruções dos programas |
| DMA | Direct Memory Access | Acesso direto à memória RAM por dispositivos físicos (como placas PCIe), sem passar pelo processador |
| eBPF | Extended Berkeley Packet Filter | Tecnologia que permite correr programas verificados e seguros dentro do kernel Linux |
| ELF | Executable and Linkable Format | Formato padrão dos ficheiros executáveis e bibliotecas em sistemas Linux |
| GDB | GNU Debugger | Ferramenta usada para pausar programas, inspecionar a memória passo a passo e alterar o seu comportamento |
| GOT / PLT | Global Offset Table / Procedure Linkage Table | Tabelas internas de um programa Linux que indicam onde estão funções externas, como as da biblioteca C |
| IOMMU | Input-Output Memory Management Unit | Componente de hardware que restringe que zonas da RAM um dispositivo externo pode ler ou escrever |
| IR | Intermediate Representation | Linguagem intermédia que um compilador usa antes de gerar o código final do processador |
| ISA | Instruction Set Architecture | Conjunto de instruções compreendidas por um processador (real ou virtual) |
| LKM | Linux Kernel Module | Módulo de código carregado diretamente no núcleo do sistema operativo |
| LLVM | Low Level Virtual Machine | Infraestrutura moderna de compilação usada neste projeto (Clang/LLVM 18) |
| LSM | Linux Security Module | Quadro oficial do kernel Linux que permite aprovar ou bloquear operações sensíveis do sistema |
| MAC | Message Authentication Code | Código criptográfico que prova que uma mensagem não foi alterada e veio de uma fonte legítima |
| PIE | Position-Independent Executable | Executável compilado para poder funcionar em qualquer endereço de memória escolhido pelo sistema |
| PID | Process Identifier | Número único atribuído pelo sistema operativo a cada programa em execução |
| PoC | Proof of Concept | Prova de conceito: pequeno programa criado para demonstrar de forma controlada um ataque ou defesa |
| RAM | Random Access Memory | Memória volátil onde os programas guardam dados e instruções enquanto estão a correr |
| RE | Reverse Engineering (Engenharia Reversa) | Processo de analisar um programa já compilado para perceber como funciona internamente |
| Ring 0 / 3 / -1 | Anéis de privilégio do processador | Níveis de autoridade: Ring 3 (aplicações comuns), Ring 0 (kernel), Ring -1 (hipervisor) |
| RWX | Read, Write, Execute | Permissões de memória que permitem ler, escrever e executar código na mesma zona (risco elevado) |
| SHA-256 | Secure Hash Algorithm 256-bit | Algoritmo que gera uma «impressão digital» única de 32 bytes para qualquer bloco de dados |
| TCP | Transmission Control Protocol | Protocolo de rede fiável usado para comunicação entre o cliente e o servidor |
| TOCTOU | Time-of-Check to Time-of-Use | Condição de corrida em que um estado muda entre o instante em que é verificado e o instante em que é usado |
| VM | Virtual Machine (Máquina Virtual) | Tanto um computador simulado (Lima/QEMU) como um interpretador interno de código ofuscado |
| VMA | Virtual Memory Area | Região contígua da memória virtual de um processo, com permissões e origem próprias |

---

## Índice

- Resumo  
- Acrónimos e Abreviaturas  
1. Introdução  
   1.1. Objetivos  
   1.2. Questão de investigação e âmbito ético  
2. Estado da arte e enquadramento teórico  
   2.1. Como funciona um programa na memória (visão acessível e visão técnica)  
   2.2. Anéis de privilégio: Ring 3, Ring 0 e Ring -1  
   2.3. Anti-tamper e anti-cheat na indústria  
3. Metodologia e caracterização do ambiente experimental  
   3.1. Abordagem iterativa Red Team vs. Blue Team  
   3.2. Arquitetura do laboratório e ferramentas  
4. Identificação e análise do problema  
   4.1. Superfície de ataque do cliente desprotegido  
   4.2. Análise de risco inicial  
5. Proposta de arquitetura da solução técnica  
   5.1. Visão geral dos quatro pilares  
   5.2. Principais decisões de engenharia e justificação  
   5.3. Faseamento do projeto (Fases 0 a 7)  
6. Implementação e resultados por fase  
   6.1. Fase 0: Laboratório Linux, aplicação-alvo e ataques de base  
   6.2. Fase 1: Autoproteção em espaço de utilizador (`runtime-guard`)  
   6.3. Fase 2: Ofuscação em compilação (LLVM 18) e máquina virtual de bytecode  
   6.4. Fase 3: Proteção em Ring 0 com eBPF LSM em Rust/Aya  
   6.5. Fase 4: Módulo de kernel Linux (LKM) para inspeção Maple Tree VMA  
   6.6. Fase 5: Atestação remota criptográfica (Kernel, VM de Bytecode e Servidor)  
   6.7. Fase 6: Suite Red Team avançada e ciclo Purple Team  
   6.8. Fase em desenvolvimento (Fase 7)  
7. Aplicação a casos simulados: demonstração Antes vs. Depois  
8. Avaliação da solução, indicadores e reavaliação de risco  
   8.1. Métricas de engenharia reversa e desempenho  
   8.2. Matriz consolidada de validação (Fases 0 a 6)  
   8.3. Reavaliação qualitativa do risco  
9. Limitações atuais e fronteiras de confiança  
10. Conclusões preliminares  
Referências  

---

## 1. Introdução

Quando um utilizador instala um programa no seu computador, existe uma diferença fundamental face a um serviço que corre apenas na nuvem: o programa está fisicamente nas mãos de quem o executa. Se esse utilizador decidir fazer batota num jogo online ou contornar a verificação de uma licença paga, pode abrir o ficheiro executável, ler a sua lógica interna ou alterar diretamente valores na memória RAM, como a vida de uma personagem ou a sua pontuação.

Explicado de forma simples, proteger uma aplicação instalada na máquina do utilizador assemelha-se a enviar um cofre fechado para casa de alguém e esperar que essa pessoa só o abra segundo as regras acordadas, mesmo tendo todas as ferramentas de serralharia disponíveis na garagem. Não é possível impedir fisicamente que alguém tente abrir o cofre, mas é possível tornar a tarefa demorada, detetar qualquer marca de arrombamento e colocar um mecanismo de vigilância que avisa o remetente caso o cofre tenha sido violado.

No domínio técnico da engenharia de segurança, este desafio divide-se em duas áreas complementares. A primeira é o **anti-tamper** (proteção contra adulteração e engenharia reversa), que dificulta a leitura do código compilado e verifica se o executável foi modificado. A segunda é o **anti-cheat ao nível do kernel**, que atua dentro do núcleo do sistema operativo para impedir que programas externos leiam a memória da aplicação protegida, suspendam a sua execução ou injetem código malicioso.

O projeto **AegisGuard** nasceu para construir estas defesas a partir do zero em Linux, testando cada camada com ataques reais desenvolvidos no próprio laboratório. Em vez de tratar a segurança de binários e a segurança do kernel apenas na teoria, o trabalho produz código funcional, provas de conceito ofensivas e testes automatizados que mostram, lado a lado, o comportamento do sistema antes e depois de cada proteção.

### 1.1. Objetivos

O projeto organiza-se em torno de cinco objetivos concretos:

1. Construir uma aplicação cliente-servidor controlada (um jogo de arena em terminal) que sirva de alvo realista, simples de auditar e livre de ruído gráfico.
2. Implementar uma cadeia de proteção em espaço de utilizador (Ring 3) que combine deteção de adulteração em tempo de execução, ofuscação automática no compilador LLVM 18 e execução de lógica crítica numa máquina virtual de bytecode própria.
3. Desenvolver mecanismos de proteção no núcleo do sistema operativo Linux (Ring 0) através de ganchos eBPF LSM e de um módulo de kernel (LKM) capaz de inspecionar a memória interna dos processos.
4. Validar cada camada de defesa através de uma suite Red Team dedicada e de uma demonstração interativa (`make demo`) que comprova o sucesso do ataque sem proteção e o seu bloqueio após a mitigação.
5. Documentar de forma honesta o que estas defesas conseguem bloquear, onde podem ser contornadas (Fases 6 e 7) e qual é o limite físico das proteções puramente baseadas em software.

### 1.2. Questão de investigação e âmbito ético

A questão central que orienta o desenvolvimento do AegisGuard é a seguinte:

> *Como combinar proteção de binários em espaço de utilizador, mecanismos de segurança no kernel Linux e verificação no servidor para elevar o custo de adulteração de uma aplicação cliente-servidor, identificando com rigor os limites reais de cada camada?*

No plano ético e legal, o âmbito é estritamente delimitado. Todo o código ofensivo presente na diretoria `redteam-suite/` foi concebido exclusivamente para atuar sobre a aplicação `target-app/`, da nossa própria autoria, dentro de máquinas virtuais Linux isoladas (Lima e QEMU). Nenhuma ferramenta é testada contra software comercial de terceiros nem contra o sistema operativo anfitrião (macOS). Esta separação reproduz a disciplina exigida em testes de intrusão autorizados e em investigação académica de segurança [1].

---

## 2. Estado da arte e enquadramento teórico

### 2.1. Como funciona um programa na memória (visão acessível e visão técnica)

#### Explicação simples

Para perceber como funciona um ataque a um programa, ajuda pensar numa receita de cozinha guardada num caderno. Quando o programa está guardado no disco do computador, é apenas o caderno fechado. Quando o utilizador clica para o abrir, o sistema operativo copia as páginas da receita para uma mesa de trabalho muito rápida chamada memória RAM. Nessa mesa, uma parte contém as instruções passo a passo (o que o programa deve fazer) e outra parte contém os ingredientes e anotações temporárias (como os pontos de vida do jogador ou as munições disponíveis).

Um atacante pode atuar em dois momentos distintos. No ataque **estático**, abre o caderno ainda no disco e rasura uma linha da receita, por exemplo substituindo a verificação «só entra se tiver bilhete válido» por «entra sempre». No ataque **dinâmico**, espera que o programa esteja em cima da mesa (na RAM) e altera diretamente o papel onde está escrita a pontuação, mudando `0` para `133700` enquanto a aplicação continua a correr normalmente.

#### Detalhe técnico

Em sistemas Linux, os executáveis seguem o formato **ELF** (*Executable and Linkable Format*) [2]. Um binário ELF divide-se em secções e segmentos com permissões distintas aplicadas pela unidade de gestão de memória do processador (MMU):

- `.text`: contém o código-máquina executável (permissões de leitura e execução, `R-X`). Alterar bytes nesta secção permite desativar verificações de licença ou saltar funções inteiras.
- `.rodata`: armazena constantes de apenas leitura (`R--`), como cadeias de texto literais (`"AEGIS-PRO-2026"`). Sem proteção, qualquer ferramenta como `strings` ou o descompilador Ghidra lê estes valores em segundos.
- `.data` e `.bss`: guardam variáveis globais mutáveis (`RW-`), como a estrutura `g_player_state` que armazena o estado do jogador em tempo de execução.
- `.got` e `.plt`: tabelas usadas pela ligação dinâmica (*dynamic linking*) para resolver funções externas pertencentes a bibliotecas partilhadas, como `send()` da `libc`. Se um atacante injetar uma biblioteca própria antes da `libc` (através da variável `LD_PRELOAD`), o programa passa a chamar o código do atacante sem se aperceber.

Para dificultar previsões de endereços, o Linux aplica **ASLR** (*Address Space Layout Randomization*) a executáveis compilados como **PIE** (*Position-Independent Executable*). Ainda assim, em Linux, o sistema de ficheiros virtual `/proc/<pid>/maps` e `/proc/<pid>/mem`, bem como as chamadas de sistema `ptrace` e `process_vm_readv`/`process_vm_writev`, permitem que um processo externo com permissões equivalentes descubra exatamente onde o alvo está mapeado e leia ou reescreva a sua memória [3].

### 2.2. Anéis de privilégio: Ring 3, Ring 0 e Ring -1

#### Explicação simples

Um computador moderno não dá o mesmo nível de poder a todos os programas. Podemos imaginar um edifício de escritórios com três níveis de segurança:

- **Ring 3 (espaço de utilizador):** são os escritórios normais onde trabalham as aplicações do dia a dia (o navegador, o jogo, o leitor de texto). Se dois programas estão no mesmo piso, ambos têm poderes semelhantes. Um programa de defesa neste piso pode vigiar a sua própria porta, mas um atacante no mesmo piso tem ferramentas parecidas.
- **Ring 0 (núcleo ou kernel):** é a sala central de segurança e gestão do edifício. O sistema operativo vive aqui. Só o kernel decide quem pode abrir portas, quem pode olhar para o escritório do vizinho ou quem pode parar outro processo. Colocar uma defesa em Ring 0 significa dar ordens diretas ao segurança central do edifício.
- **Ring -1 (hipervisor):** está ainda abaixo do edifício, como a infraestrutura que cria e controla o próprio prédio virtual. Um hipervisor consegue observar tudo o que acontece dentro da máquina virtual sem que o kernel lá dentro se aperceba facilmente.

#### Detalhe técnico

Na arquitetura `x86_64`, os modos de execução do processador impõem isolamento por hardware através de anéis de privilégio (*Current Privilege Level*, CPL). O código em **Ring 3** não pode executar instruções privilegiadas nem aceder diretamente à memória física ou às estruturas do kernel (`task_struct`, `mm_struct`). Toda a interação com recursos do sistema passa por chamadas de sistema (*syscalls*).

Em **Ring 0**, o kernel Linux expõe o quadro **LSM** (*Linux Security Modules*), que coloca pontos de controlo (*hooks*) nos caminhos críticos do kernel antes de uma operação ser autorizada [4]. Desde o Linux 5.7, a funcionalidade **eBPF LSM** (`CONFIG_BPF_LSM`) permite anexar programas verificados em tempo de carregamento diretamente a estes ganchos sem compilar nem carregar código C não verificado no kernel [5]. O verificador do kernel (*BPF verifier*) garante antes da execução que o programa termina sempre, não acede a memória inválida e não provoca *kernel panics*.

Quando a defesa precisa de percorrer estruturas internas complexas que o verificador eBPF restringe, como a árvore de regiões de memória virtual (**Maple Tree** introduzida no Linux 6.1 em `mm_struct`), recorre-se a um **LKM** (*Linux Kernel Module*). Acima (ou abaixo, na hierarquia de privilégio) do Ring 0 situam-se os ataques fora de banda: **hipervisores em Ring -1** (extensões Intel VT-x / AMD-V) e **dispositivos DMA** (*Direct Memory Access*) ligados ao barramento PCIe, capazes de ler e escrever diretamente na RAM física sem invocar o kernel.

### 2.3. Anti-tamper e anti-cheat na indústria

No ecossistema real de segurança de aplicações, dois modelos ilustram o espectro que o AegisGuard procura reproduzir em escala pedagógica:

- **Modelo Anti-Tamper (conceitos do Denuvo):** foca-se em tornar a análise estática e a modificação do binário economicamente inviáveis. Combina verificações contínuas de integridade sobre o próprio código, deteção de depuradores, ofuscação do grafo de controlo (*Control Flow Flattening*, predicados opacos) e virtualização de funções críticas numa máquina virtual proprietária com conjunto de instruções único por compilação.
- **Modelo Kernel Anti-Cheat (conceitos do Riot Vanguard):** parte do princípio de que uma defesa confinada a Ring 3 não consegue impedir cheats com privilégios equivalentes ou superiores. Move a vigilância para Ring 0 através de controladores de núcleo que bloqueiam acessos `OpenProcess`/memória, validam a integridade das regiões carregadas e enviam telemetria assinada para um servidor autoritativo, que tem a palavra final sobre a sessão do jogador.

A lição central da literatura de segurança é que nenhuma destas camadas basta isoladamente. Um binário ofuscado sem proteção de kernel continua vulnerável à leitura e alteração direta da RAM. Um bloqueio de kernel sem proteção do executável ou sem verificação no servidor pode ser contornado modificando o ficheiro em disco antes de arrancar ou desligando o serviço de proteção. A força do desenho está na sobreposição das camadas, princípio conhecido como defesa em profundidade.

---

## 3. Metodologia e caracterização do ambiente experimental

### 3.1. Abordagem iterativa Red Team vs. Blue Team

O desenvolvimento do AegisGuard segue um ciclo empírico de quatro passos aplicado em todas as fases:

1. **Estabelecer o alvo e o risco:** definir exatamente qual o ativo em causa (por exemplo, a verificação de licença ou a variável `player_hp` em memória).
2. **Construir a prova de conceito ofensiva (Red Team):** escrever uma ferramenta mínima que explore a falha sobre o executável desprotegido (`aegis-client-baseline`) e confirmar que o ataque funciona.
3. **Implementar a contramedida (Blue Team):** construir a defesa correspondente em código próprio (Ring 3, compilador, VM ou Ring 0) e integrá-la no binário protegido (`aegis-client`) ou no serviço de kernel (`aegis-daemon`).
4. **Validar em regressão e demonstração:** executar testes automatizados por fase (`make test-phase0` até `make test-phase6` e `make test-all`) e integrar o cenário no guião visual `redteam-suite/demo_attacks.sh` (`make demo`), garantindo que nenhuma fase nova quebra as defesas anteriores.

### 3.2. Arquitetura do laboratório e ferramentas

Todo o desenvolvimento decorre num anfitrião macOS Intel (`x86_64`) que orquestra uma máquina virtual Linux Ubuntu 24.04 isolada através do **Lima** (`limactl v2.3.1`) [8], recorrendo à Apple Virtualization Framework (`vz`) com partilha de ficheiros via `virtiofs`. Para a fase dedicada a simulação de acesso físico à RAM (DMA) e hipervisor em Ring -1 (Fase 7), o plano inclui um laboratório dedicado em QEMU.

| Componente do laboratório | Especificação verificada | Papel no projeto |
| :--- | :--- | :--- |
| Máquina anfitriã | macOS 15 (`x86_64`), 8 CPUs, 8 GB RAM | Edição de código, controlo de versões Git e gestão da VM |
| Máquina virtual principal | Lima (`aegis`), Ubuntu 24.04 `x86_64`, 4 vCPUs, 3 GiB RAM, 30 GiB disco | Ambiente Linux isolado para compilação, ataques Red Team e testes de kernel |
| Kernel Linux ativo | `6.8.0-155-generic x86_64` | Suporte nativo a BTF (`/sys/kernel/btf/vmlinux`), `BPF_MAP_TYPE_RINGBUF` e eBPF LSM |
| LSMs ativos no arranque | `lockdown,capability,landlock,yama,apparmor,bpf` | Permite anexar ganchos eBPF LSM em Ring 0 (ativado via GRUB) |
| Compilador C/C++ e Pass | Clang / LLVM `18.1.3` | Compilação do cliente C++20, `runtime-guard` e plugin `libAegisObfuscator.so` |
| Toolchain Rust | `rustc 1.100.1` (estável), `1.102.0-nightly` (LLVM 23.1.7), `bpf-linker 0.13.0` | Servidor TCP Tokio, `aegis-daemon` (`aya 0.16.0`) e bytecode BPF (`aya-ebpf 0.3.0`) |
| Análise e engenharia reversa | GDB `15.1` + `pwndbg`, `objdump`, `readelf`, `strings`, `bpftool v7.4.0`, Ghidra (estação Windows na LAN) | Inspeção de binários, comparação antes/depois e verificação de mapas/programas BPF |

---

## 4. Identificação e análise do problema

### 4.1. Superfície de ataque do cliente desprotegido

A aplicação-alvo `target-app/` simula um jogo de arena multijogador em modo de terminal. O cliente em C++20 liga-se por TCP ao servidor autoritativo em Rust (`127.0.0.1:7777`) e mantém na sua memória uma estrutura global `g_player_state` marcada pela assinatura `"AEGIS_ST"`, contendo os campos `player_hp` (100), `ammo` (10), `score` (0) e `is_verified` (0 ou 1). Inclui também a função `verify_license_key()`, que valida a chave `"AEGIS-PRO-2026"` para desbloquear um bónus VIP de `+500` pontos.

Sem nenhuma camada de proteção, a inspeção do binário `aegis-client-baseline` revelou cinco vulnerabilidades imediatas:

1. **Adulteração estática de código:** os símbolos de função e o código-máquina em `.text` estão totalmente expostos. Substituir os primeiros 6 bytes de `verify_license_key()` pelas instruções `mov eax, 1; ret` obriga a função a aceitar qualquer chave falsa.
2. **Exposição de segredos em texto limpo:** tanto a chave de licença como mensagens internas aparecem legíveis na secção `.rodata` com um simples comando `strings`.
3. **Fluxo de controlo trivial:** funções como `can_shoot()` e `verify_license_key()` descompilam no Ghidra quase exatamente como o código-fonte original, facilitando a criação de *patches* cirúrgicos.
4. **Interceção de bibliotecas dinâmicas (`LD_PRELOAD`):** como o cliente invoca `send()` da biblioteca padrão `libc`, uma biblioteca partilhada maliciosa pré-carregada intercetou e leu todo o tráfego de rede antes de sair do processo.
5. **Leitura e escrita externa na memória RAM:** qualquer processo do mesmo utilizador conseguiu abrir `/proc/<pid>/maps` e `/proc/<pid>/mem`, usar `process_vm_writev()`, anexar o depurador `gdb -p` ou congelar o processo com `SIGSTOP`, alterando a vida para `9999` e a pontuação para `133700`.

### 4.2. Análise de risco inicial

A avaliação qualitativa seguinte utiliza uma escala de 1 a 5 para a probabilidade (P) e para o impacto (I) sobre o cliente desprotegido da Fase 0. O nível de risco resulta do produto P × I: 1 a 4 (baixo), 5 a 9 (médio), 10 a 16 (alto) e 20 a 25 (crítico). Os valores refletem o cenário laboratorial com o cliente sem defesas e sem validação criptográfica de sessão.

| ID | Risco identificado (estado inicial, Fase 0) | Prob. (P) | Impacto (I) | Nível (P × I) | Fundamento técnico |
| :--- | :--- | :---: | :---: | :---: | :--- |
| R1 | Alteração estática do executável (bypass de licença em `.text`) | 5 | 4 | 20 (crítico) | Exige apenas 6 bytes com `elf-patcher`; sem verificação de integridade do código |
| R2 | Leitura e escrita direta na RAM via `/proc/<pid>/mem` ou `process_vm_writev` | 5 | 5 | 25 (crítico) | Com `ptrace_scope=0` e sem proteção em Ring 0, qualquer processo do utilizador altera o estado do jogo |
| R3 | Extração de segredos e engenharia reversa estática (`.rodata` e CFG) | 5 | 3 | 15 (alto) | Chave `"AEGIS-PRO-2026"` visível em texto limpo; funções lineares no Ghidra |
| R4 | Interceção de chamadas da `libc` via `LD_PRELOAD` (hooking de rede) | 4 | 4 | 16 (alto) | Sem validação de bibliotecas carregadas nem da origem real dos símbolos resolvidos |
| R5 | Anexação de depurador (`gdb -p`), pontos de paragem (`0xCC`) e congelamento (`SIGSTOP`) | 4 | 4 | 16 (alto) | Permite inspecionar e alterar registos e variáveis ao vivo sem qualquer reação do cliente |
| R6 | Injeção de código em memória anónima (`RWX` / W^X / `memfd_create`) | 3 | 5 | 15 (alto) | Sem inspeção de regiões virtuais (VMA) no kernel nem lista branca de bibliotecas |
| R7 | Execução com defesa desligada ou binário resselado (ausência de atestação remota) | 4 | 5 | 20 (crítico) | O servidor ainda não exige prova criptográfica do estado do binário e do kernel |
| R8 | Acesso fora de banda à RAM (DMA simulado ou hipervisor em Ring -1) | 2 | 5 | 10 (alto) | Contorna completamente ganchos de software em Ring 0; exige mitigação de hardware e autoridade do servidor |

---

## 5. Proposta de arquitetura da solução técnica

### 5.1. Visão geral dos quatro pilares

Para responder progressivamente aos riscos R1 a R8, a arquitetura do AegisGuard combina quatro pilares que se reforçam mutuamente:

1. **Aplicação-alvo (`target-app/`):** cliente C++20 e servidor autoritativo Rust/Tokio. Manter a interface em terminal elimina dezenas de megabytes de bibliotecas gráficas, permitindo medir com precisão cada alteração no binário ELF.
2. **Protetor de binários (`protector/`, Fases 1 e 2):** integra a biblioteca estática `runtime-guard` (selagem SHA-256 pós-ligação, deteção de *breakpoints*, anti-depuração e verificação de `LD_PRELOAD`/GOT), o plugin LLVM 18 `libAegisObfuscator.so` (cifra de strings e *Control Flow Flattening*) e a máquina virtual de bytecode `libaegis_vm.a` com 18 *opcodes* aleatorizados por compilação.
3. **Guarda de kernel (`kernel-guard/`, Fases 3, 4 e 6):** combina quatro ganchos eBPF LSM escritos em Rust/Aya (`lsm/ptrace_access_check`, `lsm/file_open`, `lsm/task_kill` e `lsm/bprm_check_security`) geridos pelo serviço `aegis-daemon` (autenticado via `SO_PEERCRED`) com o módulo de kernel LKM em C (`aegis_lkm.ko`, `/dev/aegis`) que percorre as áreas de memória virtual (Maple Tree) do processo protegido.
4. **Atestação, Red Team avançado e laboratório fora de banda (Fases 5 a 7):** fecha o ciclo de confiança com o servidor através de desafios criptográficos assinados dentro da VM de bytecode, testa evasões deliberadas (*Purple Team*) e avalia a fronteira de hardware/DMA e hipervisores em QEMU.

```mermaid
flowchart TD
    subgraph Build["Cadeia de Protecao (Fases 1 e 2 - Mini-Denuvo)"]
        SRC["Codigo-Fonte do Cliente (C++20)"] --> LLVM["Pass LLVM 18 (CFF + Cifra de Strings)"]
        LLVM --> VMCOMP["Compilador da VM (18 Opcodes Aleatorios)"]
        VMCOMP --> BIN["Binario Protegido (ELF + VM + Runtime-Guard + Selo .text)"]
    end

    subgraph LinuxVM["VM Linux Isolada (Ring 3 + Ring 0)"]
        BIN --> PROC["Processo Protegido (Ring 3)"]
        PROC -- "SHA-256 de .text, Breakpoints e GOT/PLT" --> PROC
        KERNEL["Guarda de Kernel: eBPF LSM + LKM (Ring 0)"] -- "Bloqueia ptrace, /proc/pid/mem e SIGSTOP" --> EXT["Processos Externos / Red Team"]
        KERNEL -- "Inspecao Maple Tree VMA (/dev/aegis)" --> PROC
        PROC <-- "Socket Unix / /dev/aegis (Telemetria)" --> KERNEL
    end

    subgraph OutOfBand["Laboratorio Avancado (Fase 7 - QEMU)"]
        DMA["DMA Simulado (RAM Fisica) e Hipervisor Ring -1"] -. "Testes de Bypass e Detecao (IOMMU, CPUID, RDTSC)" .-> LinuxVM
    end

    subgraph Server["Servidor Autoritativo"]
        SRV["Servidor de Jogo + Verificador de Atestacao (Rust)"]
    end

    PROC <-- "Protocolo TCP + Atestacao Assinada" --> SRV
```

*Figura 1: Arquitetura global do AegisGuard, ilustrando o fluxo desde a compilação protegida até à defesa em Ring 0, atestação remota e laboratório fora de banda.*

### 5.2. Principais decisões de engenharia e justificação

A tabela seguinte documenta as principais opções arquiteturais tomadas até à Fase 6, comparando cada escolha com a alternativa descartada.

| Decisão adotada | Alternativa considerada | Justificação técnica |
| :--- | :--- | :--- |
| Aplicação-alvo em terminal (C++20 + Rust TCP) | Jogo gráfico 2D/3D com motor completo desde a Fase 0 | Mantém o executável ELF compacto (`33 184` B de `.text` na Fase 6), sem ruído de bibliotecas gráficas no Ghidra, GDB ou na lista de VMAs. A evolução para jogo 2D/3D fica reservada para a Parte 2. |
| eBPF LSM em Rust/Aya para bloqueio em Ring 0 (Fases 3 e 6) | Fazer todo o bloqueio de `ptrace`, `/proc` e `execve` num módulo LKM em C | Os programas eBPF LSM são verificados pelo kernel antes de correrem, preservam códigos de erro de LSMs anteriores (`prev_ret`), agregam contadores via `PerCpuArray` e permitem auto-proteger executáveis no próprio `execve()` (`lsm/bprm_check_security`). O LKM em C fica reservado para a inspeção Maple Tree VMA (Fase 4). |
| Autenticação `SO_PEERCRED` sobre socket Unix `0666` (Fase 6) | Fechar o socket em `0600` (apenas `root`) ou confiar no PID declarado no texto | O cliente corre sem privilégios de `root` e precisa de pedir `ATTEST_REPORT` para si próprio. Validar `peer_uid` e `peer_pid` diretamente junto do kernel via `SO_PEERCRED` restringe comandos administrativos a `root` e impede pedidos `ATTEST_REPORT` em nome de terceiros sem exigir `setuid` no cliente. |
| Travessia Maple Tree (`for_each_vma`) via LKM `/dev/aegis` com `kvzalloc` | Ler `/proc/<pid>/maps` a partir do daemon em espaço de utilizador | Um leitor em espaço de utilizador pode ser enganado por *hooks* ou competir com bloqueios do próprio eBPF; no kernel, `mmap_read_lock_killable` sobre `mm_struct` lê diretamente o estado real das VMAs, alocando o pedido (`9 016` B) com `kvzalloc` para preservar a *stack* do kernel. |
| Extração automática de deslocamentos via BTF (`gen_btf_offsets.sh`) | Valores fixos (*hardcoded*) retirados de uma versão única do kernel | As estruturas `task_struct`, `file`, `dentry` e `super_block` variam entre compilações do kernel Linux. Ler `/sys/kernel/btf/vmlinux` no momento da compilação (com dependência direta no `Makefile`) garante portabilidade entre kernels. |
| Plugin LLVM 18 com anotação explícita `annotate("aegis_protect")` | Ofuscar cegamente 100% do binário, incluindo bibliotecas de sistema | Permite concentrar o custo de desempenho e a complexidade apenas nas funções sensíveis do cliente (`can_shoot`, `verify_license_key`, `print_protected_banner`) e da VM (`4/4` auxiliares achatados), mantendo o resto do programa estável e mensurável. |
| VM de bytecode com tabela de 18 *opcodes* aleatória por build | Conjunto fixo de instruções virtuais | Obriga um analista a reaprender o mapeamento de instruções em cada nova compilação do binário e impede a reutilização direta de descompiladores estáticos. |
| Dois executáveis lado a lado (`aegis-client-baseline` e `aegis-client`) | Substituir o binário desprotegido pelo protegido | Permite comparar objetivamente o mesmo ataque antes e depois da defesa, tanto nos testes automatizados como no Ghidra e na demonstração `make demo`. |
| Duplo MAC na atestação (MAC do daemon em Ring 0 + MAC da VM de bytecode + lista branca `.text` no servidor) | Confiar apenas num selo local ou num único token do cliente | Impede que resselar localmente o binário, desligar o `aegis-daemon`, descarregar o LKM ou repetir pacotes antigos passe pela validação do servidor (cobrindo os 256 bits completos de `.text`). |

### 5.3. Faseamento do projeto (Fases 0 a 7)

| Fase | Foco principal | Riscos endereçados | Estado atual |
| :---: | :--- | :--- | :---: |
| 0 | Laboratório Lima Ubuntu 24.04, aplicação-alvo e ataques de base (`mem-reader`, `elf-patcher`) | Referência (baseline) | Concluída |
| 1 | Autoproteção em Ring 3 (`runtime-guard`: SHA-256, *breakpoints*, anti-debug, `LD_PRELOAD`/GOT) | R1, R4, R5 | Concluída |
| 2 | Ofuscação em compilação (LLVM 18: CFF + cifra de strings) e VM de bytecode (18 *opcodes*) | R3 | Concluída |
| 3 | Proteção em Ring 0 com eBPF LSM em Rust/Aya (`ptrace`, `file_open`, `task_kill`) e daemon RingBuf | R2, R5 | Concluída |
| 4 | Módulo de kernel LKM em C (inspeção Maple Tree VMA `/dev/aegis`, lista branca) e harness de validação | R6 | Concluída |
| 5 | Atestação remota criptográfica (Servidor Rust ↔ VM de bytecode ↔ Telemetria de kernel) | R1 (resselagem), R7 | Concluída |
| 6 | Suite Red Team avançada (`SO_PEERCRED`, `TracerPid:0`, `realpath()`, `memfd_create`, `bprm_check_security`) e ciclo Purple Team | R1, R2, R4, R5, R6, R7 | Concluída |
| 7 | Laboratório QEMU de DMA físico simulado e deteção de hipervisor em Ring -1 + modelo de ameaças | R8 | Próxima fase |

---

## 6. Implementação e resultados por fase

Cada subsecção seguinte documenta uma fase concluída com duas leituras complementares: primeiro explica o conceito em termos simples; depois detalha a implementação técnica e os resultados medidos em laboratório.

### 6.1. Fase 0: Laboratório Linux, aplicação-alvo e ataques de base

#### Explicação simples

Antes de construir fechaduras e alarmes, era necessário construir a casa e demonstrar que, sem trancas, qualquer pessoa entra facilmente. Na Fase 0 criou-se uma máquina virtual Linux isolada (um «computador de testes» dentro do MacBook) e construiu-se um pequeno jogo cliente-servidor em modo de texto. O jogador liga-se ao servidor, dispara, recarrega, cura-se e pode introduzir uma chave VIP para ganhar 500 pontos extra.

Para provar o perigo real de um programa sem defesas, construíram-se duas pequenas ferramentas de ataque. A primeira abre o ficheiro do jogo no disco e altera seis pequenos bytes para que o programa aceite qualquer chave inventada. A segunda espera que o jogo esteja a correr, procura na memória RAM o local onde estão guardados a vida e os pontos do jogador e reescreve esses valores para `9999` de vida e `133700` pontos. Ambos os ataques funcionaram à primeira tentativa.

#### Detalhe técnico e implementação

- **Aprovisionamento do laboratório:** `lab/lima.yaml` e `lab/setup-vm.sh` configuram uma VM Ubuntu 24.04 (`x86_64`) com kernel `6.8.0-155-generic`, ativando o parâmetro de arranque `lsm=...,bpf` no GRUB. A pasta do projeto é montada de forma portável em `/workspace/aegis-guard` via `virtiofs`, sem caminhos fixos do utilizador anfitrião.
- **Aplicação-alvo (`target-app/`):**
    - O servidor (`target-app/server/src/main.rs`, Rust + Tokio) escuta em `127.0.0.1:7777` e processa os comandos `HELLO`, `STATUS`, `SHOOT`, `RELOAD`, `HEAL`, `CLAIM_BONUS`, `PING` e `QUIT`. Mantém o estado autoritativo no servidor e regista avisos quando o cliente reporta valores inconsistentes (`HP mismatch`, `SCORE mismatch`).
    - O cliente (`target-app/client/src/main.cpp`, C++20) mantém `g_player_state` em `.data` com o marcador `"AEGIS_ST"` e implementa `verify_license_key()` e `can_shoot()`.
- **Ferramentas Red Team de base:**
    - `redteam-suite/mem-reader/src/main.c`: lê `/proc/<pid>/maps` para localizar segmentos graváveis privados (`rw-p`), pesquisa o padrão `"AEGIS_ST"` através de `/proc/<pid>/mem` (ou `process_vm_readv`/`process_vm_writev` com a opção `--vm-rw`) e modifica `player_hp` e `score`.
    - `redteam-suite/elf-patcher/src/main.c`: analisa os cabeçalhos ELF64 e a tabela de símbolos `.symtab`, calcula o deslocamento em ficheiro da função alvo e escreve `b8 01 00 00 00 c3` (`mov eax, 1; ret`).

#### Validação experimental (`make test-phase0`)

| Teste executado | Alvo | Resultado observado |
| :--- | :--- | :--- |
| Escrita externa em memória (`mem-reader`) | `aegis-client-baseline` | Sucesso: `HP` alterado de `100` para `9999` e `SCORE` de `0` para `133700`; servidor registou dessincronização |
| Adulteração estática de `.text` (`elf-patcher`) | `aegis-client-baseline` | Sucesso: 6 bytes reescritos em `verify_license_key()`; chave falsa `WRONG-KEY` aceite e bónus `+500` desbloqueado |
| Análise estática em Ghidra (estação Windows na LAN) | `aegis-client-baseline` | Sucesso: string `"AEGIS-PRO-2026"` e lógica linear de `verify_license_key()` totalmente legíveis |

---

### 6.2. Fase 1: Autoproteção em espaço de utilizador (`runtime-guard`)

#### Explicação simples

Na Fase 1 instalou-se o primeiro conjunto de alarmes dentro do próprio programa. Em vez de confiar cegamente no ambiente, o cliente passou a fazer quatro verificações antes e durante a execução:

1. **Selo de integridade (impressão digital):** no final da compilação, calcula-se uma «impressão digital» matemática única (SHA-256) de todo o código do programa e grava-se esse selo no interior do executável. Sempre que o programa arranca, volta a calcular a sua própria impressão digital. Se alguém tiver alterado sequer um único byte do código, os valores não batem certo e o programa encerra de imediato.
2. **Deteção de pausas forçadas (*breakpoints*):** quando um atacante usa um depurador para pausar uma função a meio, o depurador coloca uma marca especial (`0xCC`) sobre a instrução. O programa conta quantas dessas marcas existem no seu código e verifica o início das funções críticas; se surgir uma marca extra, sabe que está a ser depurado.
3. **Deteção de espionagem e lentidão suspeita:** o programa pergunta diretamente ao sistema se existe algum depurador anexado e mede com um cronómetro de altíssima precisão quanto tempo demora um pequeno cálculo. Se alguém pausar o programa passo a passo, o tempo dispara e denuncia a interferência.
4. **Verificação de peças falsas (`LD_PRELOAD`):** antes de enviar dados pela rede, o cliente verifica se todas as bibliotecas carregadas vêm de pastas oficiais do sistema e se funções críticas como `send()` pertencem realmente à biblioteca padrão do Linux, e não a uma biblioteca falsa injetada por um atacante.

#### Detalhe técnico e implementação

Foram criados dois componentes em `protector/runtime-guard/`: a biblioteca estática `libruntime_guard.a` (`include/aegis_guard.h`, `src/sha256.c`, `src/runtime_guard.c`) e a ferramenta de selagem pós-ligação `aegis-stamp` (`tools/aegis_stamp.c`).

- **Verificação de `.text` compatível com PIE/ASLR:** o utilitário `aegis-stamp` calcula o SHA-256 da secção `.text` do executável já ligado, conta o número legítimo de bytes `0xCC` existentes no compilado (usados pelo compilador para alinhamento) e grava a estrutura `g_aegis_integrity_stamp` na secção `.rodata`. Em tempo de execução, `runtime-guard` percorre os cabeçalhos de programa do próprio processo via `dl_iterate_phdr`, soma `dlpi_addr` ao endereço virtual relativo de `.text`, recalcula o SHA-256 e compara com o selo lido através de ponteiro `const volatile` (evitando otimizações indevidas do compilador).
- **Deteção de *breakpoints* (`0xCC`):** combina a verificação do primeiro byte das funções críticas registadas com a contagem total de opcodes de armadilha em `.text` face à referência selada (`12` bytes legítimos na Fase 1, passando a `13` assim que o GDB insere um `break`).
- **Anti-depuração por syscall direta e temporização:** para evitar que um hook em `libc` falsifique `fopen("/proc/self/status")`, a leitura de `TracerPid` utiliza `syscall(SYS_openat)` e `syscall(SYS_read)` diretamente. Em paralelo, mede o tempo monotónico via `clock_gettime(CLOCK_MONOTONIC)` sobre um laço aritmético fixo de `4096` iterações (cerca de `14–55 µs` numa execução limpa em VM, com limiar conservador de `100 ms` para detetar execução passo a passo).
- **Defesa contra `LD_PRELOAD` (incluindo modo furtivo):** para testar limites reais, foi construída a ferramenta `redteam-suite/ld-preload-hook/src/hook.c` (`libhook.so`), que intercetava `libc send()` e suportava um modo furtivo (`AEGIS_HOOK_UNSET_ENV=1`) que apagava a variável de ambiente `LD_PRELOAD` num construtor antes de `main()`. O `runtime-guard` vence ambos os modos ao inspecionar todas as bibliotecas carregadas via `dl_iterate_phdr` (sinalizando origens fora de `/lib` e `/usr/lib`) e ao confirmar com `dlsym` e `dladdr` se `send`, `recv`, `strcmp`, `strncmp` e `memcmp` residem efetivamente na `libc`.

#### Validação experimental (`make test-phase1`)

| Cenário testado | Comportamento observado em `aegis-client` | Código de saída |
| :--- | :--- | :---: |
| Execução limpa (`--guard-status`) | `STATUS: CLEAN` (`timing=14–55 µs`, hash válido, opcodes `0xCC` de base intactos) | `0` |
| Adulteração estática de `verify_license_key()` (`elf-patcher`) | Detetado `TEXT_HASH`; execução abortada antes da verificação adulterada | `42` |
| Injeção `LD_PRELOAD=libhook.so` (modo normal) | Detetado <code>LD_PRELOAD&#124;SYMBOL_HOOK</code> (`send` apontava para `libhook.so`) | `42` |
| Injeção `LD_PRELOAD=libhook.so` com `AEGIS_HOOK_UNSET_ENV=1` (furtivo) | Detetado <code>LD_PRELOAD&#124;SYMBOL_HOOK</code> via `dl_iterate_phdr` e `dladdr` | `42` |
| Depuração com GDB (`break verify_license_key`) | Detetado <code>TEXT_HASH&#124;BREAKPOINT&#124;DEBUGGER</code> (`0xCC` subiu `+1` byte) | `42` |

---

### 6.3. Fase 2: Ofuscação em compilação (LLVM 18) e máquina virtual de bytecode

#### Explicação simples

Na Fase 1 o programa aprendeu a detetar se alguém lhe mexeu no código. Contudo, um analista paciente ainda conseguia abrir o ficheiro no Ghidra, ler a chave `"AEGIS-PRO-2026"` diretamente e perceber com clareza onde estava cada verificação. A Fase 2 resolve este problema de leitura através de três truques complementares:

1. **Mensagens cifradas até ao último instante:** em vez de guardar textos sensíveis legíveis dentro do ficheiro, o compilador cifra-os automaticamente durante a criação do programa. No ficheiro final só ficam bytes sem sentido aparente. O texto real só é decifrado na memória temporária (*stack*) no momento exato em que é necessário.
2. **Labirinto de código (*Control Flow Flattening*):** uma função que antes era lida de cima para baixo em poucos passos é partida em blocos misturados, colocados dentro de um grande ciclo com um número de estado aleatório e caminhos falsos (*decoys*) que nunca chegam a ser seguidos, mas que obrigam quem analisa o código a perder tempo a decifrar a lógica.
3. **Um «computador dentro do computador» (Máquina Virtual de Bytecode):** em vez de verificar a licença em instruções normais do processador Intel, essa lógica foi traduzida para uma língua privada inventada para o projeto. A cada nova compilação do programa, o dicionário dessa língua (os 18 códigos de instrução) é baralhado de novo. Além disso, a chave real deixa de existir em qualquer sítio do programa; a máquina virtual verifica apenas o resultado matemático (um resumo de 128 bits) do texto introduzido.

#### Detalhe técnico e implementação

A Fase 2 introduziu dois módulos novos sob `protector/`:

- **Plugin de compilação LLVM 18 (`protector/llvm-pass/src/AegisObfuscator.cpp` → `libAegisObfuscator.so`):**
    - Regista-se no *New Pass Manager* do LLVM 18 [6] através de `registerOptimizerLastEPCallback`, atuando sobre as funções anotadas com `__attribute__((annotate("aegis_protect")))`: `can_shoot`, `verify_license_key` e `print_protected_banner` no cliente, bem como as 4 funções auxiliares críticas em `aegis_vm.c` (`vm_hash_mix_round`, `vm_fetch_u8`, `aegis_vm_verify_license` e `aegis_vm_compute_token`, todas as `4/4` achatadas com CFF).
    - **Cifra de literais em compilação:** substitui constantes globais de texto em `.rodata` por blocos cifrados com chave rotativa por compilação e injeta chamadas a `__aegis_decrypt_str`, que descodifica a cadeia para um buffer local na *stack*.
    - **Control Flow Flattening (CFF) com predicados opacos:** despromove valores PHI e registos SSA entre blocos em duas passagens (`DemotePHIToStack` seguido de `DemoteRegToStack`), atribui identificadores determinísticos ou aleatórios de 32 bits a cada bloco básico, cria um distribuidor central `switch` dentro de um ciclo infinito, adiciona dois estados falsos (*decoys*) e protege cada transição com o predicado opaco matematicamente sempre verdadeiro `((x * (x + 1)) & 1) == 0`, alimentado por uma semente `volatile` (`__aegis_opaque_seed`) que impede o otimizador de o eliminar.
- **Máquina Virtual de Bytecode (`protector/bytecode-vm/`):**
    - `tools/vm_compiler.py` gera a cada compilação uma permutação aleatória dos 18 *opcodes* da ISA virtual (`18/18` opcodes mudam quando a semente muda) e produz bytecode mascarado com chave rotativa em cabeçalho C gerado automaticamente.
    - `src/aegis_vm.c` (`libaegis_vm.a`, função `aegis_vm_exec` com `624` instruções `x86_64`) interpreta o bytecode sobre 16 registos virtuais de 64 bits para dois programas: `verify_license` (`203` bytes, validação por duplo acumulador de 128 bits sem qualquer string da chave) e `compute_attestation_token` (`103` bytes, usado na atestação remota da Fase 5).

#### Validação experimental (`make test-phase2` e `docs/re-comparison.md`)

A comparação direta entre `aegis-client-baseline` e `aegis-client` produziu os seguintes resultados objetivos:

- **Visibilidade de segredos (`strings`):** `3/3` literais visíveis na baseline (`AEGIS-PRO-2026`, `AEGIS-PROTECTED-SESSION-V2`, `AEGIS-VIP-VAULT-VERIFIED`) contra `0/3` ocorrências em texto limpo no binário protegido.
- **Crescimento de complexidade estrutural (`objdump -d`):** `can_shoot()` passou de `11` para `74` instruções (`3` para `20` ramos/saltos condicionais); `verify_license_key()` passou de `36` para `77` instruções (`8` para `17` ramos), delegando a validação real para `aegis_vm_verify_license()` e `aegis_vm_exec()` (`624` instruções interpretando `203` bytes de bytecode mascarado); `print_protected_banner()` passou de `7` para `38` instruções.
- **Tamanho da secção `.text`:** aumentou de `19 872` bytes (apenas Fase 1) para `24 240` bytes (Fase 1 + Fase 2, acréscimo de `4 368` bytes), para `32 608` bytes na Fase 5 e para `33 184` bytes no build consolidado atual (Fases 1–6 com `runtime-guard` endurecido, `4/4` auxiliares da VM achatados e `baseline_traps=36`). Todos os testes funcionais e de regressão das fases anteriores continuaram a passar.

---

### 6.4. Fase 3: Proteção em Ring 0 com eBPF LSM em Rust/Aya

#### Explicação simples

Mesmo com todas as proteções das Fases 1 e 2, havia uma fraqueza grave: o programa protegido vivia no mesmo «piso» (Ring 3) que um atacante. Se o atacante lançasse a ferramenta `mem-reader` para ler e reescrever a vida do jogador na RAM, ou se anexasse o depurador `gdb -p` depois de o jogo já estar a correr, ou ainda se congelasse o jogo com o sinal `SIGSTOP` para o inspecionar com calma, o cliente em Ring 3 não tinha autoridade para dizer «não» ao sistema operativo.

A Fase 3 subiu a defesa para o núcleo do Linux (Ring 0). Passou a existir um vigia privilegiado dentro do próprio kernel (`aegis-ebpf`), gerido por um serviço de fundo (`aegis-daemon`). Assim que o cliente arranca, o seu identificador de processo (PID) é inscrito numa lista protegida dentro do kernel. A partir desse instante, sempre que qualquer outro programa tenta abrir a memória do cliente, anexar um depurador ou congelar o processo, o próprio kernel recusa o pedido na hora com «Operação não permitida» (`EPERM`) e envia um alerta em tempo real ao serviço de monitorização indicando quem tentou o ataque.

#### Detalhe técnico e implementação

A arquitetura da Fase 3 divide-se em quatro componentes sob `kernel-guard/`:

1. **Gerador de deslocamentos BTF (`kernel-guard/scripts/gen_btf_offsets.sh`):** utiliza `bpftool btf dump file /sys/kernel/btf/vmlinux format c` e `clang` para extrair automaticamente os deslocamentos exatos das estruturas do kernel ativo (`kernel-guard/ebpf-lsm/src/btf_offsets.rs`): `TASK_STRUCT_TGID_OFF = 2492`, `FILE_F_PATH_DENTRY_OFF = 160`, `DENTRY_D_PARENT_OFF = 24`, `DENTRY_D_NAME_PTR_OFF = 40`, `DENTRY_D_SB_OFF = 112`, `SUPER_BLOCK_S_MAGIC_OFF = 96` e `PROC_SUPER_MAGIC = 0x9fa0`.
2. **ABI partilhada `no_std` (`kernel-guard/common`):** define as estruturas binárias `AegisSecurityEvent` (`56` bytes, enviada pelo *ring buffer* do kernel para o espaço de utilizador) e `AegisKernelStats` (`40` bytes, contadores por CPU agregados no daemon).
3. **Ganchos eBPF LSM em Rust/Aya (`kernel-guard/ebpf-lsm`, `aya-ebpf 0.3.0`) [7]:**
    - `lsm/ptrace_access_check`: inspeciona o `tgid` do processo-alvo; se constar no mapa `PROTECTED_PIDS` e o processo chamador não for o próprio nem estiver em `ALLOWED_PIDS`, devolve `-EPERM` (`-1`), bloqueando `ptrace`, `gdb -p`, `process_vm_readv` e `process_vm_writev`.
    - `lsm/file_open`: verifica se o ficheiro pertence ao sistema de ficheiros `procfs` (`s_magic == 0x9fa0`), lê o nome da entrada (`mem` ou `maps`) e interpreta o diretório pai numérico como PID. Se esse PID estiver protegido e o acesso vier de um processo externo, devolve `-EPERM`.
    - `lsm/task_kill`: intercetando sinais enviados ao processo protegido, bloqueia com `-EPERM` tentativas externas de congelamento ou armadilha (`SIGSTOP`, `SIGTSTP`, `SIGTRAP`) e audita outros sinais.
    - Todos os eventos são publicados em tempo real num mapa `BPF_MAP_TYPE_RINGBUF` (`EVENTS`, `256 KiB`) com PID, TID e UID de origem, PID alvo, nome do processo (`comm`), tipo de evento e decisão tomada, atualizando contadores livres de corridas SMP num mapa `PerCpuArray` (`STATS`).
4. **Serviço privilegiado de gestão (`kernel-guard/daemon`, Rust/Tokio + `aya 0.16.0`) [7]:** carrega o objeto BPF compilado (`bpfel-unknown-none`), anexa os três programas LSM ao kernel via BTF, consome eventos do RingBuf com impressão imediata no registo, limpa periodicamente PIDs terminados dos mapas BPF e expõe um socket Unix de controlo que aceita `PROTECT <pid>`, `UNPROTECT <pid>`, `STATS` e `PING`.

Um pormenor técnico relevante durante a validação foi o verificador do kernel Linux exigir que programas `lsm/*` devolvam estritamente valores no intervalo `[-4095, 0]`. A leitura explícita do parâmetro anterior `prev_ret: i64` e a preservação exata de códigos de erro de LSMs anteriores dentro desse intervalo (com retorno `0` ou `-1` para decisões próprias) garantiu tanto a aprovação pelo verificador BPF como a não interferência com o AppArmor ou Yama.

#### Validação experimental (`make test-phase3`)

Todos os vetores externos testados contra o cliente registado em `PROTECTED_PIDS` foram bloqueados diretamente em Ring 0:

| Vetor de ataque externo | Gancho eBPF LSM acionado | Resultado observado | Alerta RingBuf |
| :--- | :--- | :--- | :--- |
| `mem-reader` via `/proc/<pid>/maps` | `lsm/file_open` | Bloqueado (`Operation not permitted`) | `action=BLOCKED hook=file_open(/proc/maps)` (`comm=mem-reader`) |
| Abertura direta de `/proc/<pid>/mem` | `lsm/file_open` | Bloqueado (`PermissionError / EPERM`) | `action=BLOCKED hook=file_open(/proc/mem)` |
| Leitura direta via `process_vm_readv()` | `lsm/ptrace_access_check` | Bloqueado (`EPERM`) | `action=BLOCKED hook=ptrace_access_check` |
| Anexação ao vivo `gdb -nx -batch -p <pid>` | `lsm/ptrace_access_check` | Bloqueado (`Could not attach to process`) | `action=BLOCKED hook=ptrace_access_check` (`comm=gdb`) |
| Congelamento externo `kill -STOP <pid>` | `lsm/task_kill` | Bloqueado (`Operation not permitted`) | `action=BLOCKED hook=task_kill` (`detail=19`) |

No final da bateria automatizada, o comando `STATS` sobre o socket Unix do daemon confirmou exatamente os contadores registados em Ring 0: `blocked_ptrace=2 blocked_proc_mem=1 blocked_proc_maps=1 blocked_signals=1 audited_signals=0`.

---

### 6.5. Fase 4: Módulo de kernel Linux (LKM) para inspeção Maple Tree VMA

#### Explicação simples

Na Fase 3, o vigia eBPF trancou as portas para impedir que processos externos lessem a memória do jogo ou anexassem depuradores. No entanto, trancar as portas não basta se alguém conseguir introduzir código não autorizado dentro da memória do próprio processo. Por exemplo, um atacante pode reservar um bloco de memória «sem nome» (anónimo), escrever lá instruções próprias e mandar o processador executá-las, ou carregar uma biblioteca falsa guardada numa pasta temporária como `/tmp/`.

Para detetar isso, seria necessário abrir o livro interno de registos de memória do kernel (chamado *Maple Tree*) e inspecionar cada região executável do processo. O verificador do eBPF não permite percorrer livremente esta estrutura, pelo que na Fase 4 foi construído um módulo de kernel dedicado em linguagem C (`aegis_lkm.ko`).

Em termos simples, este módulo funciona como um auditor interno que entra na sala do processo e confere uma lista de verificação rigorosa:

1. Existe alguma zona de memória onde se pode escrever e executar código ao mesmo tempo (`RWX`)? Se sim, dispara alerta.
2. Existe alguma zona executável anónima, sem ficheiro oficial no disco (mesmo que o atacante tenha primeiro escrito e depois retirado a permissão de escrita, técnica conhecida por `W^X`)? Se sim, dispara alerta.
3. Todas as bibliotecas com código executável vêm do próprio executável ou das pastas oficiais do sistema (`/lib`, `/usr/lib`)? Qualquer biblioteca carregada de `/tmp/`, de memória sem ficheiro (`/memfd:`) ou já apagada do disco (`(deleted)`) é assinalada de imediato.

#### Detalhe técnico e implementação

A Fase 4 adicionou três blocos ao projeto, mantendo a separação entre o módulo de núcleo, o daemon privilegiado e o ambiente de validação:

- **Módulo de kernel LKM (`kernel-guard/lkm/src/aegis_lkm.c` e `include/aegis_lkm_uapi.h` → `aegis_lkm.ko`):**
    - Regista o dispositivo de carácter `/dev/aegis` (`miscdevice`, permissões `0600`, propriedade de `root`, com verificação explícita de `CAP_SYS_ADMIN` ou `CAP_SYS_PTRACE`) e duas chamadas `ioctl`: `AEGIS_IOC_VERSION` (`0x00010000`) e `AEGIS_IOC_SCAN_VMA`.
    - Para evitar sobrecarregar a *stack* reduzida do kernel Linux, o manipulador `aegis_dev_ioctl` lê apenas o `pid` de entrada via `get_user` e aloca a estrutura `struct aegis_vma_scan_req` (`9 016` bytes, até 32 anomalias detalhadas) através de `kvzalloc`/`kvfree`.
    - Localiza a tarefa-alvo de forma segura com `rcu_read_lock()`, `find_vpid()`, `pid_task()` e `get_task_struct()`, copia o nome do processo com `get_task_comm()`, obtém `mm_struct` via `get_task_mm()`, fixa a referência ao executável principal através de `get_file_rcu(&mm->exe_file)` (libertada com `fput` no final, contornando o facto de `get_mm_exe_file` não estar exportado no kernel `6.8.0-155-generic`) e percorre todas as VMAs sob `mmap_read_lock_killable(mm)` com o iterador da Maple Tree (`VMA_ITERATOR(vmi, mm, 0); for_each_vma(vmi, vma)`) [9].
    - Ignora mapeamentos especiais legítimos do próprio kernel (como `[vdso]`, distinguíveis por `vma->vm_ops != NULL` e `mm->context.vdso`), evitando falsos positivos em processos limpos.
    - Para cada VMA com `VM_EXEC`: marca `AEGIS_VMA_FLAG_RWX` quando `VM_WRITE` também está ativo; marca `AEGIS_VMA_FLAG_ANON_EXEC` quando `vma->vm_file == NULL`; e, para VMAs com ficheiro, resolve o caminho canónico via `d_path()`, assinalando `AEGIS_VMA_FLAG_MEMFD` (prefixo exato `/memfd:`), `AEGIS_VMA_FLAG_DELETED` (`(deleted)`) ou `AEGIS_VMA_FLAG_UNTRUSTED_PATH` para origens fora da lista branca (`/usr/lib/`, `/lib/`, `/usr/lib64/`, `/lib64/`, `/usr/libexec/` e o inode de `mm->exe_file`).
- **Integração no `aegis-daemon` (`kernel-guard/daemon/src/lkm.rs` e `main.rs`):**
    - Reproduz exatamente a ABI binária em Rust `#[repr(C)]` com verificações em tempo de compilação (`assert!(size_of::<AegisVmaFinding>() == 280)` e `size_of::<AegisVmaScanReq>() == 9016`), executando as chamadas `ioctl` bloqueantes via `tokio::task::spawn_blocking`.
    - Expõe dois novos comandos no socket Unix: `LKM_STATUS` (confirma se `/dev/aegis` está carregado e devolve a versão ABI) e `VMA_SCAN <pid>` (executa a inspeção Maple Tree no kernel, emite `[VMA-ALERT]` no registo do daemon e devolve `VMA_CLEAN` ou `VMA_ANOMALY` com endereços e caminhos exatos).
- **Harness controlado de validação (`redteam-suite/shellcode-injector/`):**
    - Para validar as regras do LKM sem recorrer a injeção remota nem a *payloads* maliciosos, o programa cria no seu próprio processo três cenários controlados: `--mode rwx` (`mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` com uma rotina benigna que devolve `42`), `--mode wx` (`mmap(RW)` seguido de `mprotect(RX)` para testar evasão `W^X`) e `--mode untrusted-lib` (`dlopen()` sobre `libdummy_untrusted.so` copiada para `/tmp/`).

#### Validação experimental (`make test-phase4`)

O carregamento do módulo (`sudo insmod aegis_lkm.ko`), a inspeção via `aegis-daemon` e a remoção final (`sudo rmmod aegis_lkm`) foram validados em `6.8.0-155-generic`:

| Cenário testado (`test_phase4.sh`) | Processo inspecionado | Resultado de `VMA_SCAN` via `/dev/aegis` |
| :--- | :--- | :--- |
| Cliente protegido limpo | `aegis-client` (`38` VMAs, `7` executáveis) | `VMA_CLEAN` (`rwx=0 anon_exec=0 untrusted=0 memfd=0 deleted=0`); zero falsos positivos |
| Página anónima `RWX` (`--mode rwx`) | `shellcode-injector` (`23` VMAs, `5` executáveis) | `VMA_ANOMALY` (`rwx=1 anon_exec=1`), endereço exato <code>RWX&#124;ANON_EXEC:&lt;anonymous&gt;</code> |
| Página anónima `W^X` (`mmap RW → mprotect RX`) | `shellcode-injector` (`23` VMAs, `5` executáveis) | `VMA_ANOMALY` (`rwx=0 anon_exec=1`), endereço exato `ANON_EXEC:<anonymous>` |
| Biblioteca carregada de `/tmp/` (`--mode untrusted-lib`) | `shellcode-injector` (`27` VMAs, `5` executáveis) | `VMA_ANOMALY` (`untrusted=1`), `UNTRUSTED_PATH:/tmp/libaegis_dummy_untrusted_*.so` |
| Remoção do módulo (`rmmod aegis_lkm`) | Kernel Linux | `/dev/aegis` removido de forma limpa sem avisos no kernel |

---

### 6.6. Fase 5: Atestação remota criptográfica (Kernel, VM de Bytecode e Servidor)

#### Explicação simples

Até à Fase 4, todas as defesas funcionavam dentro do computador do utilizador. Isso deixava em aberto duas manobras óbvias para quem tem controlo total sobre a sua própria máquina:

1. **Resselar um ficheiro adulterado:** um atacante modifica `verify_license_key()` no disco e corre novamente a ferramenta de selagem (`aegis-stamp`) para gravar uma nova «impressão digital» falsa dentro do executável. Para o próprio programa, tudo parece bater certo.
2. **Desligar a segurança antes de jogar:** como o utilizador pode ter permissões de administrador (`root`), pode simplesmente desligar o serviço `aegis-daemon` ou remover o módulo de kernel `aegis_lkm` com `rmmod`.

A Fase 5 fecha esta brecha transferindo a palavra final para o **servidor remoto**, que o atacante não controla. Podemos pensar neste mecanismo como uma inspeção surpresa por videoconferência: antes de autorizar qualquer jogada (`SHOOT` ou `CLAIM_BONUS`), o servidor envia um código aleatório único (como pedir para mostrar o jornal do dia). O cliente tem de reunir, no momento, a sua impressão digital de código (`.text` SHA-256), um relatório assinado pelo vigia de kernel confirmando que o eBPF LSM e o módulo LKM estão ativos e que a memória VMA está limpa, e calcular um selo criptográfico dentro da máquina virtual de bytecode da Fase 2. Se o servidor vir uma impressão digital desconhecida (binário resselado), falta do módulo LKM, daemon desligado ou um código repetido de uma sessão anterior, recusa imediatamente a sessão.

#### Detalhe técnico e implementação

O protocolo de atestação foi implementado de ponta a ponta sobre o servidor Rust, o `aegis-daemon` e o cliente C++20:

- **Telemetria assinada em Ring 0 (`kernel-guard/daemon/src/main.rs`):**
    - Novo comando `ATTEST_REPORT <pid> <nonce_hex>` no socket Unix. O daemon verifica se o PID consta de `PROTECTED_PIDS`, confirma se o eBPF LSM está ativo e abre `/dev/aegis` uma única vez (`attest_scan_pid_vmas`) via `spawn_blocking` para validar a versão ABI do LKM e executar o `VMA_SCAN` ao vivo sem condição de corrida TOCTOU.
    - Constrói a máscara de estado de 64 bits `kernel_flags`: bit 0 (`EBPF_ACTIVE`), bit 1 (`PID_PROTECTED`), bit 2 (`LKM_ACTIVE`), bit 3 (`VMA_CLEAN`) e bits 16..31 com o contador acumulado de bloqueios em Ring 0 (agregado do `PerCpuArray`). Assina `(nonce, pid, kernel_flags)` com um MAC de 4 rondas baseado em mistura FNV-1a (`0x0100_0000_01b3`) e chave `AEGIS_DAEMON_KEY`, devolvendo `flags` e `kmac`.
- **Execução no cliente (`target-app/client/src/main.cpp`):**
    - Adicionados os argumentos `--daemon-sock`, `--attest`, `--print-text-hash` e o comando interativo `attest`.
    - Ao executar `perform_remote_attestation()`, o cliente pede `CHALLENGE` ao servidor, corre `aegis_guard_check_all()`, lê o SHA-256 em tempo real de `.text` (`aegis_guard_get_text_hash`), solicita `ATTEST_REPORT` ao `aegis-daemon`, combina os bits de kernel com os bits do `runtime-guard`, dobra os 256 bits completos do digest `.text` em `(h0, h1)` e invoca `aegis_vm_compute_token(nonce, h0, h1, combined_flags)` dentro da VM de bytecode de 18 *opcodes* aleatórios.
    - Envia `ATTEST <nonce> <pid> <sha256_text> <combined_flags> <vm_mac> <kernel_mac>` ao servidor.
- **Verificador autoritativo (`target-app/server/src/main.rs`):**
    - Ativado em modo estrito com `AEGIS_REQUIRE_ATTESTATION=1`, lista branca de compilações oficiais `AEGIS_ALLOWED_TEXT_HASHES` (em modo *fail-closed* caso contenha entradas malformadas) e validade temporal configurável (`AEGIS_ATTEST_TTL_SECS`, padrão `300 s`). Sem atestação válida (ou após expiração), `SHOOT`, `RELOAD`, `HEAL` e `CLAIM_BONUS` são rejeitados com `ERR ATTESTATION_REQUIRED` ou `ERR ATTESTATION_EXPIRED`.
    - Cada desafio `CHALLENGE` gera um `nonce` aleatório de 64 bits via `/dev/urandom`, consumido uma única vez e registado em `used_nonces` com janela limitada (bloqueando ataques de repetição com `ERR ATTEST_REPLAY_OR_NO_CHALLENGE`).
    - Valida em sequência: integridade de `kernel_mac`, ausência de alertas em `runtime-guard`, estado integral do kernel (`EBPF_ACTIVE | PID_PROTECTED | LKM_ACTIVE | VMA_CLEAN`), pertença do SHA-256 `.text` à lista branca oficial e correspondência exata do `vm_mac` com a computação de referência da VM de bytecode sobre os 256 bits de `.text`.

#### Validação experimental (`make test-phase5`)

Todos os 6 testes automatizados passaram sobre a compilação selada (`.text` com `32 608` bytes, `baseline_traps=33`, SHA-256 oficial `89e068d14dfbcd5d...`):

| Teste automatizado (`test_phase5.sh`) | Condição simulada | Decisão do servidor Rust |
| :--- | :--- | :--- |
| 1. Sessão não atestada | Cliente tenta `RELOAD` / `CLAIM_BONUS` antes de `ATTEST` | Bloqueado (`ERR ATTESTATION_REQUIRED`) |
| 2. Atestação completa válida | Cliente oficial + eBPF LSM + LKM + VMA limpa + VM MAC | Aceite (`OK ATTESTED COUNT=1`); `SHOOT` e `CLAIM_BONUS` desbloqueados (`SCORE=525`) |
| 3. Remoção do LKM a meio da sessão | `sudo rmmod aegis_lkm` seguido de nova atestação | Rejeitado (`ERR ATTEST_LKM_MISSING`) e sessão revogada (`ERR ATTESTATION_REQUIRED`) |
| 4. Daemon desligado / inalcançável | Socket do `aegis-daemon` ausente | Rejeitado (`ERR ATTEST_INVALID_KERNEL_MAC`) |
| 5. Binário adulterado e resselado | `elf-patcher` + `aegis-stamp` (passou Fase 1 local com `WRONG-KEY`) | Rejeitado pela lista branca `.text` (`ERR ATTEST_UNTRUSTED_TEXT_HASH`) |
| 6. Forja de MAC e repetição de nonce | Cliente TCP em Python envia MAC falso e repete o mesmo nonce | Rejeitado (`ERR ATTEST_INVALID_KERNEL_MAC` e `ERR ATTEST_REPLAY_OR_NO_CHALLENGE`) |

---

### 6.7. Fase 6: Suite Red Team avançada e ciclo Purple Team

#### Explicação simples

Nas Fases 1 a 5 montámos fechaduras, alarmes e um sistema de verificação remota. Contudo, em engenharia de segurança não basta testar se a porta fecha quando alguém empurra de frente: é preciso procurar frestas nas dobradiças e tentar enganar os próprios mecanismos de vigilância. Esse ciclo em que a equipa ofensiva (*Red Team*) encontra uma forma real de contornar a defesa e a equipa defensiva (*Blue Team*) corrige a falha e volta a testar chama-se trabalho **Purple Team**.

Na Fase 6 testaram-se cinco truques reais contra o próprio AegisGuard e corrigiu-se cada um deles:

1. **Enganar a portaria do vigia de kernel (`SO_PEERCRED`):** o canal de comunicação local do `aegis-daemon` estava aberto a qualquer programa da máquina, sem confirmar quem falava do outro lado. Um atacante sem permissões de administrador podia simplesmente enviar `UNPROTECT` para desligar a proteção do jogo ou pedir um certificado assinado em nome de outro processo limpo. A correção obrigou o daemon a perguntar diretamente ao kernel Linux quem é o dono e qual é o número (PID) de quem ligou ao canal: comandos administrativos passaram a exigir `root` e cada processo só pode pedir atestação para si próprio.
2. **Disfarçar o nome do programa de «estou limpo» (`TracerPid:0`):** o ficheiro de estado do processo no Linux tem o nome do programa na primeira linha e o número do depurador várias linhas abaixo. Como o código antigo procurava o texto `"TracerPid:"` em qualquer sítio do ficheiro, bastava renomear o executável para `TracerPid:0` para o programa ler a primeira linha e achar que não estava sob GDB. A correção exige que `TracerPid:` apareça rigorosamente no início de uma linha e falha de forma segura caso a leitura falhe.
3. **Truques de atalhos nas pastas de bibliotecas (`realpath()`):** a lista branca em espaço de utilizador aceitava qualquer caminho que começasse por `/lib/` ou que contivesse palavras como `libc.so` ou `linux-vdso.so`. Um atacante conseguia carregar uma biblioteca maliciosa de `/tmp/` usando um atalho como `/lib/../../tmp/falsa_libc.so` e enganar tanto a verificação de pastas como a verificação de símbolos. A correção resolve primeiro o caminho real completo com `realpath()`, só aceita o nome exato do `vDSO` do kernel (sem barras) e exige que o ficheiro resolvido da `libc` resida de facto em `/lib` ou `/usr/lib`.
4. **Carregar bibliotecas apenas em RAM sem tocar no disco (`memfd_create` + `dlopen`):** um atacante pode criar um ficheiro invisível apenas na memória RAM e carregá-lo como biblioteca partilhada através de `/proc/self/fd/N`, evitando gravar ficheiros em `/tmp/`. Validámos de ponta a ponta que o módulo LKM da Fase 4 deteta este truque pelo caminho `/memfd:` no kernel (`memfd=1`, `vma_clean=0`) e leva o servidor da Fase 5 a recusar a sessão com `ERR ATTEST_VMA_ANOMALY`.
5. **Atacar nos primeiros milissegundos antes de a proteção ligar (corrida TOCTOU em `t=0`):** antes da Fase 6, o programa arrancava primeiro e só momentos depois o `aegis-daemon` recebia o seu PID via `PROTECT`. Nessa janela inicial, um atacante conseguia abrir `/proc/<pid>/mem`. A correção adicionou um quarto gancho eBPF LSM (`lsm/bprm_check_security`) que atua dentro do próprio `execve()` do kernel: assim que o executável autorizado arranca, o kernel inscreve o seu PID em `PROTECTED_PIDS` antes mesmo de correr a primeira instrução em espaço de utilizador.

#### Detalhe técnico e implementação

A Fase 6 atuou simultaneamente sobre o kernel (`kernel-guard/`), a biblioteca de autoproteção (`protector/runtime-guard/`), a suite ofensiva (`redteam-suite/advanced-bypasses/`) e os guiões de regressão:

- **Quarto gancho eBPF LSM `lsm/bprm_check_security` (`kernel-guard/ebpf-lsm`, `common`, `scripts/gen_btf_offsets.sh`):**
    - `gen_btf_offsets.sh` foi estendido (com escrita atómica via ficheiro temporário) para extrair do `/sys/kernel/btf/vmlinux` três novos deslocamentos validados no kernel `6.8.0-155-generic`: `BPRM_FILE_OFF = 64` (`linux_binprm.file`), `FILE_F_INODE_OFF = 168` (`file.f_inode`) e `INODE_I_INO_OFF = 80` (`inode.i_ino`).
    - Em `kernel-guard/ebpf-lsm/src/main.rs` foi criado o mapa `AUTO_PROTECT_INODES: HashMap<u64, u8>` e o programa `#[lsm(hook = "bprm_check_security")]`. Sempre que `execve()` executa um ficheiro cujo `i_ino` conste no mapa, o gancho insere de imediato o `tgid` atual em `PROTECTED_PIDS`, incrementa `AegisKernelStats.auto_protected` (`PerCpuArray`) e publica um evento `ACTION_AUTO_PROTECTED` (`HOOK_BPRM_CHECK = 5`) no `EVENTS` RingBuf, eliminando a janela TOCTOU no arranque.
    - O `aegis-daemon` ganhou a opção `--protect-exec <binário>` (repetível) e o comando de socket `AUTO_PROTECT_BIN <caminho>`, que calculam o `st_ino` canónico e o inscrevem em `AUTO_PROTECT_INODES`.
- **Autenticação de pares via `SO_PEERCRED` (`kernel-guard/daemon/src/main.rs`):**
    - Cada ligação ao socket Unix lê `stream.peer_cred()` fornecida pelo kernel (`uid`, `pid`). No modo predefinido (seguro), `PROTECT`, `UNPROTECT`, `VMA_SCAN` e `AUTO_PROTECT_BIN` exigem `peer_uid == 0` (caso contrário devolvem `ERR UNAUTHORIZED_PEER`), enquanto `ATTEST_REPORT <pid> <nonce>` exige `peer_pid == Some(pid) || peer_uid == 0` (caso contrário devolve `ERR ATTEST_PID_MISMATCH`).
    - Apenas para efeitos de demonstração comparativa `[BEFORE]` em laboratório existe a flag explícita `--insecure-legacy-socket`.
- **Endurecimento de `runtime-guard` (`protector/runtime-guard/src/runtime_guard.c`):**
    - `aegis_guard_check_debugger()` passou a ler `/proc/self/status` num ciclo completo com tolerância a `EINTR`, adotando política *fail-closed* caso a abertura, leitura ou campo `TracerPid:` falhem, e exigindo fronteira de início de linha (`scan == buf || *(scan - 1) == '\n'`) para anular `Name:\tTracerPid:0`.
    - `is_trusted_library_path()` e a auditoria `dlsym`/`dladdr` passaram a aceitar o `vDSO` apenas por nome exato sem barras (`linux-vdso.so.1`, `linux-vdso64.so.1`, `linux-gate.so.1`), a canonizar cada caminho via `realpath()` verificando os prefixos `/lib/`, `/lib64/`, `/usr/lib/` e `/usr/lib64/`, e a validar o nome-base canónico `libc.so` para símbolos críticos.
    - Um binário isolado de laboratório (`legacy-guard-probe`, compilado com `-DAEGIS_LEGACY_PHASE1_CHECKS`) reproduz o comportamento antigo apenas nos testes `[BEFORE]`, sem enfraquecer o executável oficial `aegis-client`.
- **Suite Purple Team e regressão consolidada (`redteam-suite/advanced-bypasses/`, `test_phase6.sh`, `test_all.sh`):**
    - `daemon_peercred_probe.py`: valida a exploração e o bloqueio de `ATTEST_REPORT`, `VMA_SCAN` e `UNPROTECT` a partir de um processo sem privilégios.
    - `legacy-guard-probe`: demonstra os dois bypasses de Ring 3 (`TracerPid:0` sob GDB e travessia `/lib/../../tmp/..._libc.so` + `/tmp/..._linux-vdso.so_libc.so`) antes da mitigação.
    - `memfd-probe`: cria um descritor em RAM via `memfd_create("aegis_memfd_test", MFD_CLOEXEC)`, carrega a biblioteca benigna `libdummy_untrusted.so` (`aegis_dummy_ping() == 7`) com `dlopen("/proc/self/fd/N", RTLD_NOW)` e executa o fluxo de atestação contra o daemon e o servidor.
    - `redteam-suite/test_all.sh` (`make test-all`): executa sequencialmente as Fases 0 a 6 e apresenta uma matriz consolidada de resultados e tempos.

#### Validação experimental (`make test-phase6` e `make test-all`)

Os cinco cenários Purple Team confirmaram primeiro o sucesso da evasão sobre o comportamento anterior e depois o bloqueio ou deteção sobre o sistema endurecido:

| Cenário Purple Team (`test_phase6.sh`) | Antes (comportamento legado) | Depois (pilha Fase 6 endurecida) |
| :--- | :--- | :--- |
| 1. Spoofing no socket Unix (`UNPROTECT` / `ATTEST_REPORT`) | Processo sem `root` obteve `kmac` de outro PID, correu `VMA_SCAN` e executou `UNPROTECT` | `SO_PEERCRED` rejeitou com `ERR ATTEST_PID_MISMATCH` e `ERR UNAUTHORIZED_PEER`; auto-atestação do cliente passou (`OK ATTESTED`) |
| 2. Spoofing de nome `TracerPid:0` sob GDB | `legacy-guard-probe` renomeado para `TracerPid:0` reportou `tracer_pid=0 status=CLEAN` sob GDB | Parser de início de linha em `aegis-client` detetou o GDB real (`DEBUGGER`, código de saída `42`) |
| 3. Evasão `.so` (`/lib/../../tmp/..._libc.so` e `linux-vdso`) | `legacy-guard-probe` reportou `flags=0x0 status=CLEAN` nos dois caminhos com `AEGIS_HOOK_UNSET_ENV=1` | `realpath()` e verificação exata do `vDSO` em `aegis-client` bloquearam ambos (<code>LD_PRELOAD&#124;SYMBOL_HOOK</code>, saída `42`) |
| 4. Carregamento sem ficheiro (`memfd_create` + `dlopen`) | Biblioteca correu em RAM via `/proc/self/fd/N` (`RESULT=7`) sem tocar em `/tmp/` | LKM reportou `VMA_ANOMALY` (`memfd=1`, <code>MEMFD&#124;UNTRUSTED_PATH:/memfd:aegis_memfd_test</code>); servidor rejeitou (`ERR ATTEST_VMA_ANOMALY`) |
| 5. Corrida TOCTOU no arranque (`t=0`) | Sem `--protect-exec`, `/proc/<pid>/mem` abriu sem erro antes de `PROTECT` | `lsm/bprm_check_security` auto-protegeu no `execve()` (`AUTO_PROTECTED`, `auto_protected=1`), bloqueou `mem-reader` em `t=0` (`EPERM`) e passou `ATTEST` sem `PROTECT` manual |

A execução integral de `make test-all` concluiu com **7/7 fases aprovadas (Fases 0 a 6)** em `17 s` totais dentro da VM Lima (`6.8.0-155-generic`).

---

### 6.8. Fase em desenvolvimento (Fase 7)

Resta uma fase final do plano Linux (`docs/plan.md`) antes da entrega da versão `v1.0` do relatório:

- **Fase 7 (próxima — Fronteira física e hipervisores):** laboratório QEMU dedicado para simulação de acesso físico à RAM fora de banda (DMA) e deteção de hipervisores em Ring -1 (`CPUID`, DMI, canal lateral de temporização `RDTSC` + `CPUID`, auditoria IOMMU/PCIe e autoridade estrita do servidor), culminando no modelo de ameaças final (`docs/threat-model.md`).

---

## 7. Aplicação a casos simulados: demonstração Antes vs. Depois

Para permitir que tanto utilizadores não técnicos como avaliadores técnicos observem de forma imediata o efeito de cada defesa, o projeto inclui o guião interativo `redteam-suite/demo_attacks.sh` (executável com `make demo` ou com pausas pedagógicas através de `bash redteam-suite/demo_attacks.sh --pause`).

O guião arranca o servidor autoritativo e percorre sequencialmente **doze cenários reais** (Fases 0 a 6). Em cada cenário executa primeiro o ataque contra `aegis-client-baseline` ou contra o comportamento anterior à respetiva mitigação (`[BEFORE]`), mostrando o comprometimento, e logo de seguida repete o mesmo cenário contra a pilha endurecida (`[AFTER]`), terminando com uma explicação curta do motivo técnico (`[WHY]`).

| Cenário na demonstração (`make demo`) | Antes (Baseline / Comportamento legado) | Depois (Pilha AegisGuard Fases 1-6) | Mecanismo decisivo |
| :--- | :--- | :--- | :--- |
| 1. Patch estático em `verify_license_key()` | `WRONG-KEY` aceite (6 bytes alterados) | Bloqueado com código de saída `42` (`TEXT_HASH`) | Selo SHA-256 de `.text` verificado via `dl_iterate_phdr` |
| 2. Hooking `LD_PRELOAD` furtivo (`AEGIS_HOOK_UNSET_ENV=1`) | `libhook.so` intercetou `send()` na rede | Bloqueado com código de saída `42` (<code>LD_PRELOAD&#124;SYMBOL_HOOK</code>) | Inspeção de objetos carregados e origem de símbolos via `dlsym`/`dladdr` |
| 3. Engenharia reversa estática (`strings` + `objdump`) | 3/3 strings visíveis; `can_shoot()` com 11 instruções lineares | 0/3 strings visíveis; `can_shoot()` com 76 instruções CFF + VM de 624 instruções | Pass LLVM 18 (cifra + CFF + predicados opacos) e VM de bytecode |
| 4. Leitura e escrita na RAM (`mem-reader`) | `HP: 100 → 9999` e `SCORE: 0 → 133700` | Bloqueado em Ring 0 com `EPERM` + alerta RingBuf | Ganchos `lsm/file_open` (`procfs`) e `lsm/ptrace_access_check` |
| 5. Depuração ao vivo (`gdb -p`), `0xCC` e `SIGSTOP` | GDB anexado e processo congelado sem erro | Bloqueado em Ring 0 (`EPERM`) e Ring 3 (exit `42`) + alerta RingBuf | Ganchos `lsm/ptrace_access_check`, `lsm/task_kill` e `runtime-guard` |
| 6. Memória anónima executável (`RWX` / `W^X`) e `.so` em `/tmp/` | Código anónimo corre sem erro; `W^X` não deixa páginas `RWX` | Detetado em Ring 0 (<code>RWX&#124;ANON_EXEC</code>, `ANON_EXEC`, `UNTRUSTED_PATH`) com endereço exato | LKM `aegis_lkm.ko` (`/dev/aegis`) com travessia Maple Tree e `d_path()` |
| 7. Binário resselado e remoção do LKM (`rmmod`) | Patch + `aegis-stamp` contornam Fase 1 local (`WRONG-KEY` aceite) | Rejeitado no servidor (`ERR ATTEST_UNTRUSTED_TEXT_HASH` e `ERR ATTEST_LKM_MISSING`) | Atestação remota Fase 5 (nonce único, MAC do kernel, VM MAC e lista branca `.text`) |
| 8. Spoofing no socket Unix (`UNPROTECT` / `ATTEST_REPORT`) | Socket legado `0666` aceitou `UNPROTECT`, `VMA_SCAN` e `ATTEST_REPORT` sem `root` | Rejeitado (`ERR ATTEST_PID_MISMATCH`, `ERR UNAUTHORIZED_PEER`); cliente legítimo passou | Autenticação de pares `SO_PEERCRED` no `aegis-daemon` (Fase 6) |
| 9. Spoofing de nome `TracerPid:0` sob GDB | Parser legado `strstr()` devolveu `tracer_pid=0` sob GDB | Detetado GDB real (`DEBUGGER`, saída `42`) mesmo com binário chamado `TracerPid:0` | Verificação de início de linha `\nTracerPid:` e leitura *fail-closed* (Fase 6) |
| 10. Evasão à lista branca `.so` (`/lib/../../tmp/...` e `linux-vdso`) | Verificação legada por prefixo/substring reportou `CLEAN` | Bloqueado com código de saída `42` (<code>LD_PRELOAD&#124;SYMBOL_HOOK</code>) | Canonização via `realpath()`, nome `vDSO` exato e `libc.so*` canónico (Fase 6) |
| 11. Carregamento sem ficheiro (`memfd_create` + `dlopen`) | Biblioteca benigna correu em RAM via `/proc/self/fd/N` (`RESULT=7`) | Detetado pelo LKM (`memfd=1`, `vma_clean=0`) e rejeitado (`ERR ATTEST_VMA_ANOMALY`) | Regra `/memfd:` do LKM Maple Tree ligada à atestação remota (Fases 4–6) |
| 12. Corrida TOCTOU no arranque (`t=0`) | `/proc/<pid>/mem` abriu sem erro antes de `PROTECT` | Bloqueado em `t=0` com `EPERM` e alerta `AUTO_PROTECTED` sem `PROTECT` manual | Quarto gancho `lsm/bprm_check_security` + mapa `AUTO_PROTECT_INODES` (Fase 6) |

Ficou definido como regra permanente do projeto que todos os cenários da Fase 7 serão igualmente incorporados nesta demonstração comparativa à medida que forem implementados.

---

## 8. Avaliação da solução, indicadores e reavaliação de risco

### 8.1. Métricas de engenharia reversa e desempenho

A tabela seguinte resume os indicadores objetivos recolhidos nas Fases 0 a 6 sobre o mesmo código-fonte do cliente (`target-app/client/src/main.cpp`), compilado com Clang/LLVM `18.1.3` em Ubuntu 24.04 (`x86_64`), o módulo de kernel `aegis_lkm.ko`, os quatro ganchos eBPF LSM e o servidor de atestação em Rust.

| Indicador medido | Baseline (Fase 0) | Protegido (Fases 1-6) | Interpretação técnica |
| :--- | :--- | :--- | :--- |
| Strings sensíveis em texto limpo (`.rodata`) | `3 / 3` | `0 / 3` | Eliminação de literais diretos na inspeção com `strings` e Ghidra |
| Instruções em `can_shoot()` | `11` (`3` ramos) | `76` (`20` ramos) | Aumento de `6,9×` em instruções devido ao CFF e predicados opacos |
| Instruções em `verify_license_key()` | `36` (`8` ramos) | `76` + `624` (`aegis_vm_exec`) | Lógica crítica movida para interpretador virtual com 18 opcodes variáveis e `4/4` auxiliares VM achatados |
| Instruções em `print_protected_banner()` | `7` (`2` ramos) | `38` (`2` ramos) | Adição da rotina de decifragem em *stack* (`__aegis_decrypt_str`) |
| Dimensão total da secção `.text` | N/A (Fase 1: `19 872` B) | `33 184` B (Fase 6) | Inclui `runtime-guard` endurecido (`realpath`/parser `/proc`), CFF, VM de bytecode e atestação (`baseline_traps=36`) |
| Falsos positivos na inspeção LKM VMA | N/A | `0` em `38` VMAs (`7` executáveis) | `[vdso]`, executável principal e bibliotecas em `/lib` e `/usr/lib` validados sem ruído |
| Tempo da rotina de temporização anti-debug | N/A | `14–55 µs` (execução limpa em VM) | Sobrecarga desprezável no arranque do cliente em utilização normal (`CLOCK_MONOTONIC`) |
| Taxa de bloqueio/deteção na suite consolidada | `0%` (baseline) | `100%` (`7/7` fases, `12/12` cenários) | Validado em regressão por `make test-all` (`test_phase0.sh`–`test_phase6.sh`) e `make demo` |

### 8.2. Matriz consolidada de validação (Fases 0 a 6)

| Vetor de ataque | Ferramenta PoC | Estado inicial / legado | Estado após Fase 6 | Fronteira residual |
| :--- | :--- | :---: | :---: | :--- |
| Patch estático ELF `.text` (e resselagem local) | `elf-patcher` + `aegis-stamp` | Comprometido | Bloqueado em Ring 3 (saída `42`) e no servidor (`ERR ATTEST_UNTRUSTED_TEXT_HASH`) | Coberto |
| Extração de segredos e CFG | `strings` / Ghidra | Comprometido | Mitigado (LLVM + VM de 18 opcodes) | Fase 7: análise de limites perante execução simbólica |
| Hooking `LD_PRELOAD`, `/lib/../../tmp/` e `linux-vdso` spoof | `ld-preload-hook` + `legacy-guard-probe` | Comprometido (incl. evasão legada) | Bloqueado em Ring 3 (saída `42`, `realpath()` e `vDSO` exato) | Coberto |
| Leitura/escrita `/proc/<pid>/mem` e `maps` | `mem-reader` | Comprometido | Bloqueado em Ring 0 (`EPERM` via `lsm/file_open`) | Fase 7: comparação com acesso DMA físico fora de banda |
| Janela TOCTOU no arranque (`t=0` antes de `PROTECT`) | `test_phase6.sh` / `mem-reader` | `/proc/<pid>/mem` abriu em `t=0` | Auto-protegido em `execve()` por `lsm/bprm_check_security` (`AUTO_PROTECTED`, `EPERM`) | Coberto |
| `process_vm_readv()`, `gdb -p` e spoofing `TracerPid:0` | PoC syscall / GDB + `legacy-guard-probe` | Comprometido (incl. bypass `TracerPid:0`) | Bloqueado em Ring 0 (`lsm/ptrace_access_check`) e Ring 3 (`\nTracerPid:`, *fail-closed*) | Coberto |
| Congelamento externo `SIGSTOP` | `kill -STOP` | Comprometido | Bloqueado em Ring 0 (`EPERM` via `lsm/task_kill`) | Coberto |
| Memória anónima (`RWX`, `W^X`), `/tmp/` e `memfd_create` | `shellcode-injector` + `memfd-probe` | Sem deteção | Detetado em Ring 0 (LKM Maple Tree: `RWX`, `ANON_EXEC`, `UNTRUSTED_PATH`, `MEMFD`) e rejeitado (`ERR ATTEST_VMA_ANOMALY`) | Coberto |
| Spoofing no socket Unix (`UNPROTECT` / `ATTEST_REPORT`), `rmmod`, replay | `daemon_peercred_probe.py` + `test_phase5.sh` | Socket legado aceitou sem `root` | Bloqueado por `SO_PEERCRED` (`ERR UNAUTHORIZED_PEER`, `ERR ATTEST_PID_MISMATCH`) e servidor Rust | Fase 7: extração de chaves por `root` persistente / Ring -1 |

### 8.3. Reavaliação qualitativa do risco

Mantendo exatamente a escala da secção 4.2 (P × I, de 1 a 25), a tabela abaixo compara o risco inicial (Fase 0) com o risco residual após a conclusão das Fases 1 a 6.

| ID | Risco | Inicial (Fase 0) | Após Fase 6 | Fundamento da redução (ou motivo da manutenção) |
| :--- | :--- | :---: | :---: | :--- |
| R1 | Alteração estática em `.text` (incluindo resselagem) | 5 × 4 = 20 (crítico) | 1 × 3 = 3 (baixo) | Selo SHA-256 local aliado à lista branca `.text` no servidor e MAC da VM (256 bits) impede até binários resselados |
| R2 | Leitura/escrita externa na RAM (`proc`/`vm_rw`/TOCTOU) | 5 × 5 = 25 (crítico) | 1 × 3 = 3 (baixo) | Bloqueado em Ring 0 desde `t=0` por `lsm/bprm_check_security` + `file_open` + `ptrace_access_check`, com `SO_PEERCRED` a impedir `UNPROTECT` externo |
| R3 | Extração de segredos e RE estática | 5 × 3 = 15 (alto) | 2 × 2 = 4 (baixo) | Zero literais em `.rodata`, CFF com predicados opacos (cliente + `4/4` VM) e VM de 18 opcodes aleatórios por compilação |
| R4 | Hooking `LD_PRELOAD` / GOT e evasão de lista branca | 4 × 4 = 16 (alto) | 1 × 3 = 3 (baixo) | Canonização `realpath()`, validação exata de `vDSO` e `libc.so*` em Ring 3 combinada com a lista branca `d_path()` do LKM em Ring 0 |
| R5 | Depuração ao vivo (`gdb -p`, `0xCC`, `TracerPid:0`, `SIGSTOP`) | 4 × 4 = 16 (alto) | 1 × 3 = 3 (baixo) | Cobertura dupla em Ring 3 (`0xCC`, `\nTracerPid:` *fail-closed*, timing) e Ring 0 (`ptrace_access_check`, `task_kill`, `bprm_check_security`) |
| R6 | Injeção em memória anónima (`RWX` / `W^X` / `memfd:`) | 3 × 5 = 15 (alto) | 1 × 3 = 3 (baixo) | LKM `/dev/aegis` deteta e valida de ponta a ponta `RWX`, `W^X`, `/tmp/`, `/memfd:` (`memfd_create` + `dlopen`) e `(deleted)`, rejeitando no servidor (`ERR ATTEST_VMA_ANOMALY`) |
| R7 | Execução com daemon/LKM desligado, spoofing de socket ou replay | 4 × 5 = 20 (crítico) | 1 × 3 = 3 (baixo) | Atestação remota com nonce único, MAC do daemon protegido por `SO_PEERCRED` (sem spoofing entre PIDs) e MAC da VM |
| R8 | Ataques fora de banda (DMA físico / hipervisor Ring -1) | 2 × 5 = 10 (alto) | 2 × 5 = 10 (alto) | Fora do alcance de Ring 0 puro; será estudado e mitigado parcialmente na Fase 7 (IOMMU, `CPUID`/`RDTSC`, autoridade do servidor) |

---

## 9. Limitações atuais e fronteiras de confiança

Um relatório técnico rigoroso precisa de declarar claramente o que o sistema ainda não resolve e aquilo que nenhum software de defesa consegue eliminar por completo:

- **Chaves simétricas em laboratório:** na implementação atual das Fases 5 e 6, a chave do daemon (`AEGIS_DAEMON_KEY`) e o segredo da VM de bytecode são chaves simétricas embutidas para fins pedagógicos. Num produto comercial em produção, a atestação usaria provisionamento de chaves por sessão com TLS mútuo e raiz de confiança em hardware (TPM 2.0) para dificultar a extração da chave por um atacante com privilégios `root` persistentes.
- **Privilégio `root` local e auto-proteção por inode:** embora `SO_PEERCRED` bloqueie qualquer processo sem privilégios e `lsm/bprm_check_security` elimine a janela TOCTOU para o binário oficial registado em `AUTO_PROTECT_INODES`, um atacante que já detenha privilégios `root` persistentes no sistema pode descarregar módulos ou alterar políticas antes do arranque (o que continua a ser detetado no servidor na atestação, mas não pode ser impedido localmente sem Secure Boot e cadeia de confiança assinada).
- **Limites inerentes da ofuscação em espaço de utilizador:** ofuscação de compilador e máquinas virtuais de bytecode não criam sigilo matemático absoluto; aumentam o custo em horas de engenharia reversa. Ferramentas de análise simbólica (como `angr`) ou rastreamento dinâmico dedicado conseguem, com esforço suficiente, reconstruir a lógica virtualizada.
- **Fronteira física (DMA e hipervisores):** qualquer defesa que corra em Ring 0 depende da integridade do kernel e do hardware subjacente. Leituras diretas à RAM por dispositivos DMA sem isolamento IOMMU ou introspeção feita por um hipervisor em Ring -1 permanecem invisíveis aos ganchos LSM tradicionais, reforçando a necessidade de manter a autoridade crítica de negócio no servidor.

---

## 10. Conclusões preliminares

Nas sete etapas já concluídas (Fases 0 a 6), o projeto AegisGuard completou não só a arquitetura de defesa em profundidade em Linux, unindo proteção de binários em Ring 3, bloqueio e inspeção de memória em Ring 0 e verificação criptográfica no servidor autoritativo, como também um ciclo real de validação adversária (*Purple Team*).

Os resultados experimentais mostram como cada camada cobre o ponto cego da anterior e como a auditoria ofensiva fortalece o sistema. O `runtime-guard` (Fase 1) travou o patch estático e o hooking furtivo. O plugin LLVM 18 e a máquina virtual de bytecode (Fase 2) removeram os segredos em texto limpo e ofuscaram o fluxo de controlo no Ghidra. Os ganchos eBPF LSM em Rust/Aya (Fase 3) bloquearam em Ring 0 o acesso externo à RAM, o `gdb -p` e o `SIGSTOP`, enquanto o módulo LKM `aegis_lkm.ko` (Fase 4) percorreu a Maple Tree de `mm_struct` para detetar páginas `RWX`, `W^X`, bibliotecas em `/tmp/` e mapeamentos `/memfd:` sem falsos positivos. A atestação remota (Fase 5) fechou o ciclo de confiança no servidor. Por fim, a Fase 6 provou cinco evasões reais e endureceu cada camada correspondente com `SO_PEERCRED`, análise estrita de `/proc/self/status`, canonização `realpath()`, validação de `memfd_create` e auto-proteção no `execve()` via `lsm/bprm_check_security`, atingindo 100% de aprovação em `make test-all` (Fases 0–6) e nos 12 cenários de `make demo`.

Resta apenas a Fase 7 (laboratório QEMU dedicado à fronteira física de DMA e hipervisores em Ring -1 e modelo de ameaças final), que encerrará a Parte 1 e produzirá a versão `v1.0` deste relatório.

---

## Referências

[1] K. Scarfone, M. Souppaya, A. Cody e A. Orebaugh, «Technical Guide to Information Security Testing and Assessment (NIST SP 800-115)», National Institute of Standards and Technology, 2008. [Em linha]. Disponível em: https://doi.org/10.6028/NIST.SP.800-115

[2] Tool Interface Standard (TIS) Committee, «Executable and Linking Format (ELF) Specification», v1.2, e System V Application Binary Interface (AMD64 Architecture Processor Supplement). [Em linha]. Disponível em: https://refspecs.linuxfoundation.org/elf/elf.pdf

[3] M. Kerrisk, «Linux Programmer's Manual: proc(5), ptrace(2), process_vm_readv(2), dl_iterate_phdr(3)», Linux man-pages project. [Em linha]. Disponível em: https://man7.org/linux/man-pages/

[4] The Linux Kernel Development Community, «Linux Security Modules (LSM) and Kernel Security Documentation», kernel.org. [Em linha]. Disponível em: https://docs.kernel.org/security/lsm.html

[5] The Linux Kernel Development Community, «LSM BPF Programs and BPF Type Format (BTF) Documentation», kernel.org. [Em linha]. Disponível em: https://docs.kernel.org/bpf/prog_lsm.html

[6] LLVM Project, «Writing an LLVM Pass (New Pass Manager)», llvm.org, versão 18. [Em linha]. Disponível em: https://llvm.org/docs/WritingAnLLVMNewPMPass.html

[7] Aya Project, «Aya: eBPF library for Rust (aya and aya-ebpf documentation)». [Em linha]. Disponível em: https://aya-rs.dev/book/

[8] Lima Project, «Lima: Linux virtual machines on macOS». [Em linha]. Disponível em: https://lima-vm.io/docs/

[9] The Linux Kernel Development Community, «Maple Tree and Memory Management APIs (`vma_iterator`, `mmap_read_lock`)», kernel.org. [Em linha]. Disponível em: https://docs.kernel.org/core-api/maple_tree.html
