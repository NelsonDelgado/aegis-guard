#include "game_state.hpp"
#include "protocol.hpp"

#ifdef AEGIS_ENABLE_RUNTIME_GUARD
#include "aegis_guard.h"
#endif

#ifdef AEGIS_ENABLE_BYTECODE_VM
#include "aegis_vm.h"
#endif

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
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

static inline uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64u - r));
}

void fold_sha256_to_words(const uint8_t hash[32], uint64_t* out_h0, uint64_t* out_h1) {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    std::memcpy(&w0, hash + 0, sizeof(w0));
    std::memcpy(&w1, hash + 8, sizeof(w1));
    std::memcpy(&w2, hash + 16, sizeof(w2));
    std::memcpy(&w3, hash + 24, sizeof(w3));
    *out_h0 = w0 ^ rotl64(w2, 13);
    *out_h1 = w1 ^ rotl64(w3, 29);
}

int32_t saturating_add_i32(int32_t a, int32_t b) {
    int64_t sum = static_cast<int64_t>(a) + static_cast<int64_t>(b);
    if (sum > std::numeric_limits<int32_t>::max()) return std::numeric_limits<int32_t>::max();
    if (sum < std::numeric_limits<int32_t>::min()) return std::numeric_limits<int32_t>::min();
    return static_cast<int32_t>(sum);
}

std::string sanitize_token(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            out.push_back(c);
        }
    }
    return out.empty() ? "agent0" : out;
}

bool parse_u64_strict(const std::string& s, uint64_t* out) {
    if (s.empty()) return false;
    errno = 0;
    char* end = nullptr;
    unsigned long long val = std::strtoull(s.c_str(), &end, 0);
    if (errno != 0 || end == s.c_str() || *end != '\0') {
        return false;
    }
    *out = static_cast<uint64_t>(val);
    return true;
}

size_t find_kv_token(const std::string& line, const std::string& key) {
    std::string needle = key + "=";
    size_t pos = 0;
    while ((pos = line.find(needle, pos)) != std::string::npos) {
        if (pos == 0 || line[pos - 1] == ' ' || line[pos - 1] == '\t') {
            return pos + needle.size();
        }
        pos += 1;
    }
    return std::string::npos;
}

int parse_kv_int(const std::string& line, const std::string& key, int fallback) {
    auto pos = find_kv_token(line, key);
    if (pos == std::string::npos) return fallback;
    auto end = line.find_first_of(" \t\r\n", pos);
    std::string val = line.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    try {
        return std::stoi(val);
    } catch (...) {
        return fallback;
    }
}

std::string parse_kv_str(const std::string& line, const std::string& key) {
    auto pos = find_kv_token(line, key);
    if (pos == std::string::npos) return "";
    auto end = line.find_first_of(" \t\r\n", pos);
    return line.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
}

bool query_daemon_attest_report(const std::string& sock_path,
                                pid_t pid,
                                uint64_t nonce,
                                uint64_t* out_flags,
                                uint64_t* out_kmac) {
    *out_flags = 0;
    *out_kmac = 0;

    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        return false;
    }
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }

    char req[128];
    int n = std::snprintf(req, sizeof(req), "ATTEST_REPORT %d 0x%016llx\n",
                          static_cast<int>(pid),
                          static_cast<unsigned long long>(nonce));
    if (n <= 0 || n >= static_cast<int>(sizeof(req))) {
        ::close(fd);
        return false;
    }

    size_t sent = 0;
    while (sent < static_cast<size_t>(n)) {
#ifdef MSG_NOSIGNAL
        const int send_flags = MSG_NOSIGNAL;
#else
        const int send_flags = 0;
#endif
        ssize_t w = ::send(fd, req + sent, static_cast<size_t>(n) - sent, send_flags);
        if (w < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (w == 0) {
            ::close(fd);
            return false;
        }
        sent += static_cast<size_t>(w);
    }

    std::string reply;
    char buf[512];
    while (reply.size() < 4096) {
        ssize_t got = ::recv(fd, buf, sizeof(buf), 0);
        if (got < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return false;
        }
        if (got == 0) break;
        reply.append(buf, static_cast<size_t>(got));
        if (reply.find('\n') != std::string::npos) break;
    }
    ::close(fd);
    if (reply.empty()) return false;

    auto nl = reply.find('\n');
    if (nl != std::string::npos) {
        reply.resize(nl);
    }
    while (!reply.empty() && reply.back() == '\r') {
        reply.pop_back();
    }
    if (reply.rfind("ATTEST_REPORT ", 0) != 0) {
        return false;
    }

    std::string flags_s = parse_kv_str(reply, "flags");
    std::string kmac_s = parse_kv_str(reply, "kmac");
    if (!parse_u64_strict(flags_s, out_flags) || !parse_u64_strict(kmac_s, out_kmac)) {
        return false;
    }
    return true;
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
              << "  hv                 Run Phase 7 Ring -1 hypervisor detection (CPUID, DMI, RDTSC)\n"
              << "  attest             Run Phase 5 cryptographic remote attestation (Kernel + VM + Server)\n"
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

bool perform_remote_attestation(aegis::TcpClient& client, const std::string& daemon_sock) {
    try {
        client.send_line("CHALLENGE");
    } catch (const std::exception& ex) {
        std::cerr << "[ATTEST] Failed to send CHALLENGE: " << ex.what() << "\n";
        return false;
    }
    auto ch_line = client.recv_line();
    if (!ch_line) {
        std::cerr << "[ATTEST] Failed to receive CHALLENGE from server.\n";
        return false;
    }
    std::string nonce_s = parse_kv_str(*ch_line, "NONCE");
    uint64_t nonce = 0;
    if (!parse_u64_strict(nonce_s, &nonce)) {
        std::cerr << "[ATTEST] Invalid server challenge: " << *ch_line << "\n";
        return false;
    }

    uint32_t guard_flags = 0;
    uint8_t text_hash[32] = {0};
    char hash_hex[65] = {0};
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
    AegisGuardReport report{};
    guard_flags = aegis_guard_check_all(&report);
    AegisHypervisorReport hv_rep{};
    if (aegis_guard_check_hypervisor(&hv_rep) != AEGIS_OK) {
        guard_flags |= AEGIS_TAMPER_HYPERVISOR;
    }
    if (aegis_guard_get_text_hash(text_hash) != 0) {
        guard_flags |= AEGIS_TAMPER_TEXT_HASH;
    }
    aegis_guard_format_hash(text_hash, hash_hex);
#else
    std::memset(hash_hex, '0', 64);
    hash_hex[64] = '\0';
#endif

    uint64_t kernel_flags = 0;
    uint64_t kernel_mac = 0;
    bool daemon_ok = query_daemon_attest_report(
        daemon_sock, ::getpid(), nonce, &kernel_flags, &kernel_mac);
    if (!daemon_ok) {
        std::cout << "[ATTEST] Kernel daemon unreachable at " << daemon_sock
                  << " (sending unverified telemetry to server).\n";
    }

    uint64_t combined_flags = (kernel_flags & ~0xFF00ULL) | (static_cast<uint64_t>(guard_flags & 0xFFu) << 8);
    uint64_t h0 = 0, h1 = 0;
    fold_sha256_to_words(text_hash, &h0, &h1);

    uint64_t vm_mac = 0;
#ifdef AEGIS_ENABLE_BYTECODE_VM
    vm_mac = aegis_vm_compute_token(nonce, h0, h1, combined_flags);
#endif

    char req[320];
    std::snprintf(req, sizeof(req),
                  "ATTEST 0x%016llx %d %s 0x%016llx 0x%016llx 0x%016llx",
                  static_cast<unsigned long long>(nonce),
                  static_cast<int>(::getpid()),
                  hash_hex,
                  static_cast<unsigned long long>(combined_flags),
                  static_cast<unsigned long long>(vm_mac),
                  static_cast<unsigned long long>(kernel_mac));
    try {
        client.send_line(req);
    } catch (const std::exception& ex) {
        std::cerr << "[ATTEST] Failed to send ATTEST: " << ex.what() << "\n";
        g_player_state.is_verified = 0;
        return false;
    }
    auto resp = client.recv_line();
    if (!resp) {
        std::cerr << "[ATTEST] Server closed connection during ATTEST.\n";
        g_player_state.is_verified = 0;
        return false;
    }
    std::cout << "[SERVER] " << *resp << "\n";
    if (resp->rfind("OK ATTESTED", 0) == 0) {
        g_player_state.is_verified = 1;
        return true;
    }
    g_player_state.is_verified = 0;
    return false;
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
    std::string daemon_sock = "/tmp/aegis-daemon.sock";
    if (const char* env_sock = std::getenv("AEGIS_DAEMON_SOCK")) {
        if (env_sock[0] != '\0') daemon_sock = env_sock;
    }
    bool show_info_on_start = false;
    bool auto_attest = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--host" && i + 1 < argc) {
            host = argv[++i];
        } else if (arg == "--port" && i + 1 < argc) {
            try {
                int parsed_port = std::stoi(argv[++i]);
                if (parsed_port < 1 || parsed_port > 65535) {
                    std::cerr << "[client] Invalid port (must be 1..65535).\n";
                    return 1;
                }
                port = static_cast<uint16_t>(parsed_port);
            } catch (...) {
                std::cerr << "[client] Invalid --port value.\n";
                return 1;
            }
        } else if (arg == "--player" && i + 1 < argc) {
            player = sanitize_token(argv[++i]);
        } else if (arg == "--daemon-sock" && i + 1 < argc) {
            daemon_sock = argv[++i];
        } else if (arg == "--attest") {
            auto_attest = true;
        } else if (arg == "--info") {
            show_info_on_start = true;
        } else if (arg == "--print-text-hash") {
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            uint8_t hash[32] = {0};
            if (aegis_guard_get_text_hash(hash) != 0) {
                std::cerr << "[client] Failed to compute .text SHA-256.\n";
                return 1;
            }
            char hex[65] = {0};
            aegis_guard_format_hash(hash, hex);
            std::cout << hex << "\n";
            return 0;
#else
            std::cerr << "[client] runtime-guard disabled in baseline build.\n";
            return 1;
#endif
        } else if (arg == "--guard-status") {
            bool ok = enforce_runtime_guard(true);
            if (ok) {
                print_protected_banner(0);
            }
            return ok ? 0 : 42;
        } else if (arg == "--hv-audit") {
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            AegisHypervisorReport hv{};
            uint32_t hv_flags = aegis_guard_check_hypervisor(&hv);
            aegis_guard_print_hv_report(&hv);
            return hv_flags == AEGIS_OK ? 0 : 1;
#else
            std::cerr << "[client] runtime-guard disabled in baseline build.\n";
            return 1;
#endif
        } else if (arg == "--vm-token" && i + 1 < argc) {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
#ifdef AEGIS_ENABLE_BYTECODE_VM
            uint64_t nonce = 0;
            if (!parse_u64_strict(argv[++i], &nonce)) {
                std::cerr << "[client] Invalid --vm-token nonce.\n";
                return 1;
            }
            uint8_t hash[32] = {0};
            uint64_t flags = 0;
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            if (aegis_guard_get_text_hash(hash) != 0) {
                flags = static_cast<uint64_t>(AEGIS_TAMPER_TEXT_HASH) << 8;
            }
#endif
            uint64_t h0 = 0, h1 = 0;
            fold_sha256_to_words(hash, &h0, &h1);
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
                      << " [--host 127.0.0.1] [--port 7777] [--player name] [--daemon-sock /tmp/aegis-daemon.sock] [--attest] [--info]\n"
                      << "       " << argv[0] << " --check-license <KEY>\n"
                      << "       " << argv[0] << " --guard-status\n"
                      << "       " << argv[0] << " --print-text-hash\n"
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
    } else {
        std::cerr << "[client] Server closed connection before banner.\n";
        return 1;
    }

    bool server_requires_attest = false;
    try {
        client.send_line("HELLO " + player);
    } catch (const std::exception& ex) {
        std::cerr << "[client] Failed to send HELLO: " << ex.what() << "\n";
        return 1;
    }
    if (auto welcome = client.recv_line()) {
        std::cout << "[SERVER] " << *welcome << "\n";
        g_player_state.session_id = static_cast<uint32_t>(parse_kv_int(*welcome, "SESSION", 0));
        g_player_state.player_hp  = parse_kv_int(*welcome, "HP", 100);
        g_player_state.ammo       = parse_kv_int(*welcome, "AMMO", 10);
        g_player_state.score      = parse_kv_int(*welcome, "SCORE", 0);
        g_player_state.is_verified = parse_kv_int(*welcome, "VERIFIED", 1);
        server_requires_attest = (parse_kv_int(*welcome, "ATTEST_REQUIRED", 0) == 1);
    } else {
        std::cerr << "[client] Server closed connection after HELLO.\n";
        return 1;
    }

    if (show_info_on_start) {
        print_debug_info();
    }
    if (auto_attest) {
        perform_remote_attestation(client, daemon_sock);
    } else if (server_requires_attest) {
        std::cout << "[ATTEST] Server requires remote attestation. Register PID=" << ::getpid()
                  << " and run 'attest' (or launch with --attest).\n";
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
        } else if (cmd == "hv") {
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            AegisHypervisorReport hv{};
            aegis_guard_check_hypervisor(&hv);
            aegis_guard_print_hv_report(&hv);
#else
            std::cout << "[AEGIS-HV] Disabled in unprotected baseline build.\n";
#endif
        } else if (cmd == "attest") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            perform_remote_attestation(client, daemon_sock);
        } else if (cmd == "token") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
#ifdef AEGIS_ENABLE_BYTECODE_VM
            std::string nonce_str;
            iss >> nonce_str;
            uint64_t nonce = 0x12345678ULL;
            if (!nonce_str.empty() && !parse_u64_strict(nonce_str, &nonce)) {
                std::cout << "[AEGIS-VM] Invalid nonce.\n";
                continue;
            }
            uint8_t hash[32] = {0};
            uint64_t flags = 0;
#ifdef AEGIS_ENABLE_RUNTIME_GUARD
            if (aegis_guard_get_text_hash(hash) != 0) {
                flags = static_cast<uint64_t>(AEGIS_TAMPER_TEXT_HASH) << 8;
            }
#endif
            uint64_t h0 = 0, h1 = 0;
            fold_sha256_to_words(hash, &h0, &h1);
            uint64_t tok = aegis_vm_compute_token(nonce, h0, h1, flags);
            std::printf("[AEGIS-VM] seed=0x%08x nonce=0x%016llx token=0x%016llx\n",
                        aegis_vm_get_build_seed(),
                        static_cast<unsigned long long>(nonce),
                        static_cast<unsigned long long>(tok));
#else
            std::cout << "[AEGIS-VM] Disabled in baseline build.\n";
#endif
        } else if (cmd == "status") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            print_local_state();
            try {
                client.send_line("STATUS");
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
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
            try {
                client.send_line(req.str());
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    // Only decrement local state relative to action so tampered values stay noticeable
                    // unless explicitly reset, showing both local vs server view clearly.
                    g_player_state.ammo = saturating_add_i32(g_player_state.ammo, -1);
                    g_player_state.score = saturating_add_i32(g_player_state.score, 25);
                    g_player_state.player_hp = std::max(0, saturating_add_i32(g_player_state.player_hp, -15));
                }
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
            }
            print_local_state();
        } else if (cmd == "reload") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            try {
                client.send_line("RELOAD");
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    g_player_state.ammo = 10;
                }
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
            }
        } else if (cmd == "heal") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            try {
                client.send_line("HEAL");
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    g_player_state.player_hp = std::min(100, saturating_add_i32(g_player_state.player_hp, 20));
                }
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
            }
        } else if (cmd == "move") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            int dx = 0, dy = 0;
            iss >> dx >> dy;
            std::ostringstream req;
            req << "MOVE " << dx << " " << dy;
            try {
                client.send_line(req.str());
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
                if (resp->rfind("OK ", 0) == 0) {
                    g_player_state.pos_x = saturating_add_i32(g_player_state.pos_x, dx);
                    g_player_state.pos_y = saturating_add_i32(g_player_state.pos_y, dy);
                }
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
            }
            print_local_state();
        } else if (cmd == "unlock") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            std::string key;
            iss >> key;
            if (verify_license_key(key.c_str()) == 1) {
                std::cout << "[LOCAL] verify_license_key() PASSED! Requesting VIP bonus...\n";
                try {
                    client.send_line("CLAIM_BONUS " + sanitize_token(key));
                } catch (const std::exception& ex) {
                    std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                    break;
                }
                if (auto resp = client.recv_line()) {
                    std::cout << "[SERVER] " << *resp << "\n";
                    if (resp->rfind("OK ", 0) == 0) {
                        g_player_state.vip_unlocked = 1;
                        g_player_state.score = saturating_add_i32(g_player_state.score, 500);
                    }
                } else {
                    std::cerr << "[client] Server closed connection.\n";
                    break;
                }
            } else {
                std::cout << "[LOCAL] verify_license_key() FAILED — access denied.\n";
            }
        } else if (cmd == "ping") {
            if (!enforce_runtime_guard(false)) {
                return 42;
            }
            try {
                client.send_line("PING");
            } catch (const std::exception& ex) {
                std::cerr << "[client] Connection lost: " << ex.what() << "\n";
                break;
            }
            if (auto resp = client.recv_line()) {
                std::cout << "[SERVER] " << *resp << "\n";
            } else {
                std::cerr << "[client] Server closed connection.\n";
                break;
            }
        } else if (cmd == "quit" || cmd == "exit") {
            try {
                client.send_line("QUIT");
                if (auto resp = client.recv_line()) {
                    std::cout << "[SERVER] " << *resp << "\n";
                }
            } catch (...) {
            }
            break;
        } else {
            std::cout << "Unknown command '" << cmd << "'. Type 'help'.\n";
        }
        std::cout << std::flush;
    }

    return 0;
}
