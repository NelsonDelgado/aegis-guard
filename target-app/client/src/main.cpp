#include "game_state.hpp"
#include "protocol.hpp"

#ifdef AEGIS_ENABLE_RUNTIME_GUARD
#include "aegis_guard.h"
#endif

#ifdef AEGIS_ENABLE_BYTECODE_VM
#include "aegis_vm.h"
#endif

#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>

// Global player state located in .data — intentionally clean and unprotected in Phase 0.
// Later phases will protect this process via runtime-guard (Phase 1), LLVM/VM (Phase 2),
// eBPF LSM (Phase 3), LKM VMA inspection (Phase 4), and Remote Attestation (Phase 5).
extern "C" {

aegis::PlayerState g_player_state = {
    aegis::PLAYER_STATE_MAGIC,
    100, // player_hp
    10,  // ammo
    0,   // score
    1,   // is_verified
    0,   // pos_x
    0,   // pos_y
    0,   // session_id
    0    // vip_unlocked
};

// Critical conditional verification function protected by Phase 2 LLVM Pass + Bytecode VM.
// In baseline builds, plaintext comparison makes static patching and key extraction trivial.
// In Phase 2 builds, validation executes inside the custom Bytecode VM with randomized opcodes.
__attribute__((noinline, used, annotate("aegis_protect")))
int verify_license_key(const char* key) {
    if (key == nullptr) {
        return 0;
    }
#ifdef AEGIS_ENABLE_BYTECODE_VM
    if (key[0] == '\0') {
        return 0;
    }
    int vm_ok = aegis_vm_verify_license(key);
    if (vm_ok == 1) {
        return 1;
    }
    return 0;
#else
    // Unprotected baseline: plaintext check against "AEGIS-PRO-2026"
    const char* expected = "AEGIS-PRO-2026";
    size_t i = 0;
    while (expected[i] != '\0' && key[i] != '\0') {
        if (key[i] != expected[i]) {
            return 0;
        }
        ++i;
    }
    return (expected[i] == '\0' && key[i] == '\0') ? 1 : 0;
#endif
}

// Protected helper with explicit control flow branches and an encrypted string literal.
// Demonstrates both LLVM Control Flow Flattening (CFF) and Compile-Time String Encryption.
__attribute__((noinline, used, annotate("aegis_protect")))
int can_shoot(const aegis::PlayerState* st) {
    if (!st) {
        return 0;
    }
    if (st->player_hp <= 0) {
        return 0;
    }
    if (st->ammo <= 0) {
        return 0;
    }
    if (st->is_verified == 0) {
        return 0;
    }
    return 1;
}

// Protected diagnostic tag used to verify compile-time string encryption (absent from `strings`).
__attribute__((noinline, used, annotate("aegis_protect")))
void print_protected_banner(int mode) {
    const char* tag = (mode == 0) ? "AEGIS-PROTECTED-SESSION-V2" : "AEGIS-VIP-VAULT-VERIFIED";
    std::printf("[AEGIS-OBF] %s\n", tag);
}

} // extern "C"

namespace {

int parse_kv_int(const std::string& line, const std::string& key, int fallback) {
    std::string needle = key + "=";
    auto pos = line.find(needle);
    if (pos == std::string::npos) return fallback;
    pos += needle.size();
    auto end = line.find_first_of(" \t\r\n", pos);
    std::string val = line.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    try {
        return std::stoi(val);
    } catch (...) {
        return fallback;
    }
}

void print_local_state() {
    // Use volatile reads so external /proc/<pid>/mem modifications are always observed immediately.
    const volatile aegis::PlayerState* st = &g_player_state;
    std::cout << "[LOCAL] PID=" << ::getpid()
              << " HP=" << st->player_hp
              << " AMMO=" << st->ammo
              << " SCORE=" << st->score
              << " VERIFIED=" << st->is_verified
              << " VIP=" << st->vip_unlocked
              << " POS=(" << st->pos_x << "," << st->pos_y << ")"
              << " SESSION=" << st->session_id
              << "\n";
}

void print_debug_info() {
    std::printf("[INFO] PID            = %d\n", static_cast<int>(::getpid()));
    std::printf("[INFO] &g_player_state= %p (magic=0x%016llx)\n",
                static_cast<void*>(&g_player_state),
                static_cast<unsigned long long>(g_player_state.magic));
    std::printf("[INFO] &player_hp     = %p (value=%d)\n",
                static_cast<void*>(&g_player_state.player_hp),
                g_player_state.player_hp);
    std::printf("[INFO] &score         = %p (value=%d)\n",
                static_cast<void*>(&g_player_state.score),
                g_player_state.score);
    std::printf("[INFO] &verify_license_key = %p\n",
                reinterpret_cast<void*>(&verify_license_key));
    std::fflush(stdout);
}

void print_help() {
    std::cout << "Commands:\n"
              << "  status             Show local memory state + query server state\n"
              << "  local              Show only local memory state (reflects external /proc/pid/mem edits)\n"
              << "  info               Print PID and key memory addresses for GDB/RE lab\n"
              << "  guard              Run userspace runtime-guard integrity & anti-debug checks\n"
              << "  token <hex_nonce>  Compute integrity attestation token inside Bytecode VM\n"
              << "  shoot              Fire at arena target (updates local & server state)\n"
              << "  reload             Reload ammo to 10\n"
              << "  heal               Heal +20 HP\n"
              << "  move <dx> <dy>     Update local coordinates\n"
              << "  unlock <key>       Run local verify_license_key(key) and claim VIP bonus (+500)\n"
              << "  ping               Send heartbeat ping to server\n"
              << "  quit               Exit game\n";
}

bool enforce_runtime_guard(bool verbose) {
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
    AegisGuardReport report{};
    uint32_t flags = aegis_guard_check_all(&report);
    if (verbose || flags != AEGIS_OK) {
        aegis_guard_print_report(&report);
    }
    if (flags != AEGIS_OK) {
        g_player_state.is_verified = 0;
        std::cerr << "[AEGIS-GUARD] Execution blocked due to tampering (exit 42).\n";
        return false;
    }
    return true;
#else
    if (verbose) {
        std::cout << "[AEGIS-GUARD] Disabled in unprotected baseline build.\n";
    }
    return true;
#endif
}

} // namespace

int main(int argc, char** argv) {
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
    aegis_guard_register_critical_fn(reinterpret_cast<const void*>(&verify_license_key));
    aegis_guard_register_critical_fn(reinterpret_cast<const void*>(&can_shoot));
#endif

    std::string host = "127.0.0.1";
    uint16_t port = 7777;
    std::string player = "agent0";
    bool show_info_on_start = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--host" && i + 1 < argc) {
            host = argv[++i];
        } else if (arg == "--port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--player" && i + 1 < argc) {
            player = argv[++i];
        } else if (arg == "--info") {
            show_info_on_start = true;
        } else if (arg == "--guard-status") {
            bool ok = enforce_runtime_guard(true);
            if (ok) {
                print_protected_banner(0);
            }
            return ok ? 0 : 42;
        } else if (arg == "--vm-token" && i + 1 < argc) {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
#ifdef AEGIS_ENABLE_BYTECODE_VM
            uint64_t nonce = std::strtoull(argv[++i], nullptr, 0);
            uint8_t hash[32] = {0};
            uint64_t flags = 0;
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            if (aegis_guard_get_text_hash(hash) != 0) {
                flags = 1;
            }
#endif
            uint64_t h0 = 0, h1 = 0;
            std::memcpy(&h0, hash, sizeof(h0));
            std::memcpy(&h1, hash + 8, sizeof(h1));
            uint64_t tok = aegis_vm_compute_token(nonce, h0, h1, flags);
            std::printf("VM_SEED=0x%08x NONCE=0x%016llx TOKEN=0x%016llx\n",
                        aegis_vm_get_build_seed(),
                        static_cast<unsigned long long>(nonce),
                        static_cast<unsigned long long>(tok));
            return 0;
#else
            std::cerr << "[client] Bytecode VM disabled in baseline build.\n";
            return 1;
#endif
        } else if (arg == "--check-license" && i + 1 < argc) {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            // Offline mode used to quickly test static ELF patching of verify_license_key()
            const char* key = argv[++i];
            int ok = verify_license_key(key);
            if (ok) {
                print_protected_banner(1);
                std::cout << "LICENSE_VALID: VIP bonus unlocked!\n";
                return 0;
            } else {
                std::cout << "LICENSE_DENIED: Invalid key.\n";
                return 1;
            }
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: " << argv[0]
                      << " [--host 127.0.0.1] [--port 7777] [--player name] [--info]\n"
                      << "       " << argv[0] << " --check-license <KEY>\n"
                      << "       " << argv[0] << " --guard-status\n"
                      << "       " << argv[0] << " --vm-token <HEX_NONCE>\n";
            return 0;
        }
    }

    if (!enforce_runtime_guard(false)) {
        return 42;
    }

    aegis::TcpClient client;
    try {
        client.connect_to(host, port);
    } catch (const std::exception& ex) {
        std::cerr << "[client] Connection error: " << ex.what() << "\n";
        std::cerr << "[client] Start the Rust server first with: make run-server\n";
        return 1;
    }

    if (auto banner = client.recv_line()) {
        std::cout << "[SERVER] " << *banner << "\n";
    }

    client.send_line("HELLO " + player);
    if (auto welcome = client.recv_line()) {
        std::cout << "[SERVER] " << *welcome << "\n";
        g_player_state.session_id = static_cast<uint32_t>(parse_kv_int(*welcome, "SESSION", 0));
        g_player_state.player_hp  = parse_kv_int(*welcome, "HP", 100);
        g_player_state.ammo       = parse_kv_int(*welcome, "AMMO", 10);
        g_player_state.score      = parse_kv_int(*welcome, "SCORE", 0);
        g_player_state.is_verified = parse_kv_int(*welcome, "VERIFIED", 1);
    }

    if (show_info_on_start) {
        print_debug_info();
    }
    print_local_state();
    std::cout << "Type 'help' for commands.\n";

    std::string line;
    const bool interactive = ::isatty(STDIN_FILENO) != 0;

    while (true) {
        if (interactive) {
            std::cout << "aegis> " << std::flush;
        }
        if (!std::getline(std::cin, line)) {
            break;
        }

        std::istringstream iss(line);
        std::string cmd;
        if (!(iss >> cmd)) {
            continue;
        }

        if (cmd == "help") {
            print_help();
        } else if (cmd == "local") {
            print_local_state();
        } else if (cmd == "info") {
            print_debug_info();
        } else if (cmd == "guard") {
            if (!enforce_runtime_guard(true)) {
                return 42;
            }
        } else if (cmd == "token") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
#ifdef AEGIS_ENABLE_BYTECODE_VM
            std::string nonce_str;
            iss >> nonce_str;
            uint64_t nonce = nonce_str.empty() ? 0x12345678ULL : std::strtoull(nonce_str.c_str(), nullptr, 0);
            uint8_t hash[32] = {0};
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            aegis_guard_get_text_hash(hash);
#endif
            uint64_t h0 = 0, h1 = 0;
            std::memcpy(&h0, hash, sizeof(h0));
            std::memcpy(&h1, hash + 8, sizeof(h1));
            uint64_t tok = aegis_vm_compute_token(nonce, h0, h1, 0);
            std::printf("[AEGIS-VM] seed=0x%08x nonce=0x%016llx token=0x%016llx\n",
                        aegis_vm_get_build_seed(),
                        static_cast<unsigned long long>(nonce),
                        static_cast<unsigned long long>(tok));
#else
            std::cout << "[AEGIS-VM] Disabled in baseline build.\n";
#endif
        } else if (cmd == "status") {
            print_local_state();
            client.send_line("STATUS");
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
            }
        } else if (cmd == "shoot") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            if (!can_shoot(&g_player_state)) {
                std::cout << "[LOCAL] Cannot shoot (check HP, AMMO, VERIFIED).\n";
                continue;
            }
            const volatile aegis::PlayerState* st = &g_player_state;
            std::ostringstream req;
            req << "SHOOT " << st->player_hp << " " << st->ammo
                << " " << st->score << " " << st->is_verified;
            client.send_line(req.str());
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    // Only decrement local state relative to action so tampered values stay noticeable
                    // unless explicitly reset, showing both local vs server view clearly.
                    g_player_state.ammo -= 1;
                    g_player_state.score += 25;
                    g_player_state.player_hp = std::max(0, g_player_state.player_hp - 15);
                }
            }
            print_local_state();
        } else if (cmd == "reload") {
            client.send_line("RELOAD");
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    g_player_state.ammo = 10;
                }
            }
        } else if (cmd == "heal") {
            client.send_line("HEAL");
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    g_player_state.player_hp = std::min(100, g_player_state.player_hp + 20);
                }
            }
        } else if (cmd == "move") {
            int dx = 0, dy = 0;
            iss >> dx >> dy;
            g_player_state.pos_x += dx;
            g_player_state.pos_y += dy;
            print_local_state();
        } else if (cmd == "unlock") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            std::string key;
            iss >> key;
            if (verify_license_key(key.c_str()) == 1) {
                std::cout << "[LOCAL] verify_license_key() PASSED! Requesting VIP bonus...\n";
                client.send_line("CLAIM_BONUS " + key);
                if (auto resp = client.recv_line()) {
                    std::cout << "[SERVER] " << *resp << "\n";
                    if (resp->rfind("OK ", 0) == 0) {
                        g_player_state.vip_unlocked = 1;
                        g_player_state.score += 500;
                    }
                }
            } else {
                std::cout << "[LOCAL] verify_license_key() FAILED — access denied.\n";
            }
        } else if (cmd == "ping") {
            client.send_line("PING");
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
            }
        } else if (cmd == "quit" || cmd == "exit") {
            client.send_line("QUIT");
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
            }
            break;
        } else {
            std::cout << "Unknown command '" << cmd << "'. Type 'help'.\n";
        }
        std::cout << std::flush;
    }

    return 0;
}
