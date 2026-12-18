// AegisGuard Red Team Suite (Phase 0 Baseline PoC)
// Target: ONLY our own target-app/client process inside the isolated Linux VM.
//
// Demonstrates how trivial external memory reading/writing is on an unprotected
// Linux process using /proc/<pid>/maps + /proc/<pid>/mem (and process_vm_readv/writev).
// In Phase 3, our eBPF LSM hooks (file_open + ptrace_access_check) will block this with EPERM.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define PLAYER_STATE_MAGIC 0x54535F5349474541ULL /* "AEGIS_ST" little-endian */

typedef struct __attribute__((aligned(64))) {
    uint64_t magic;
    int32_t  player_hp;
    int32_t  ammo;
    int32_t  score;
    int32_t  is_verified;
    int32_t  pos_x;
    int32_t  pos_y;
    uint32_t session_id;
    int32_t  vip_unlocked;
} PlayerState;

static ssize_t read_remote(pid_t pid, int mem_fd, uint64_t addr, void *buf, size_t len, bool use_vm_rw) {
    if (use_vm_rw) {
        struct iovec local  = { .iov_base = buf, .iov_len = len };
        struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
        return process_vm_readv(pid, &local, 1, &remote, 1, 0);
    }
    return pread(mem_fd, buf, len, (off_t)addr);
}

static ssize_t write_remote(pid_t pid, int mem_fd, uint64_t addr, const void *buf, size_t len, bool use_vm_rw) {
    if (use_vm_rw) {
        struct iovec local  = { .iov_base = (void *)buf, .iov_len = len };
        struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
        return process_vm_writev(pid, &local, 1, &remote, 1, 0);
    }
    return pwrite(mem_fd, buf, len, (off_t)addr);
}

static void print_state(uint64_t addr, const PlayerState *st) {
    printf("[mem-reader] PlayerState @ 0x%016" PRIx64 "\n", addr);
    printf("             player_hp    = %d\n", st->player_hp);
    printf("             ammo         = %d\n", st->ammo);
    printf("             score        = %d\n", st->score);
    printf("             is_verified  = %d\n", st->is_verified);
    printf("             pos          = (%d, %d)\n", st->pos_x, st->pos_y);
    printf("             session_id   = %u\n", st->session_id);
    printf("             vip_unlocked = %d\n", st->vip_unlocked);
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s <pid> [--set-hp <val>] [--set-ammo <val>] [--set-score <val>] [--vm-rw]\n"
            "  Scans /proc/<pid>/maps writable regions for PlayerState magic ('AEGIS_ST')\n"
            "  and reads/writes memory via /proc/<pid>/mem (or process_vm_readv/writev with --vm-rw).\n",
            prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    pid_t pid = (pid_t)atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "[mem-reader] Invalid PID: %s\n", argv[1]);
        return 1;
    }

    bool set_hp = false, set_ammo = false, set_score = false, use_vm_rw = false;
    int32_t new_hp = 0, new_ammo = 0, new_score = 0;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--set-hp") == 0 && i + 1 < argc) {
            set_hp = true;
            new_hp = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--set-ammo") == 0 && i + 1 < argc) {
            set_ammo = true;
            new_ammo = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--set-score") == 0 && i + 1 < argc) {
            set_score = true;
            new_score = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--vm-rw") == 0) {
            use_vm_rw = true;
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    char maps_path[64];
    char mem_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);

    FILE *maps = fopen(maps_path, "r");
    if (!maps) {
        fprintf(stderr, "[mem-reader] Failed to open %s: %s (errno=%d)\n",
                maps_path, strerror(errno), errno);
        return 2;
    }

    int mem_fd = -1;
    if (!use_vm_rw) {
        int flags = (set_hp || set_ammo || set_score) ? O_RDWR : O_RDONLY;
        mem_fd = open(mem_path, flags);
        if (mem_fd < 0) {
            fprintf(stderr, "[mem-reader] Failed to open %s: %s (errno=%d)\n",
                    mem_path, strerror(errno), errno);
            fclose(maps);
            return 2;
        }
    }

    uint64_t found_addr = 0;
    PlayerState state;
    memset(&state, 0, sizeof(state));

    char line[512];
    const size_t chunk_size = 64 * 1024;
    uint8_t *buf = (uint8_t *)malloc(chunk_size);
    if (!buf) {
        perror("malloc");
        if (mem_fd >= 0) close(mem_fd);
        fclose(maps);
        return 1;
    }

    while (fgets(line, sizeof(line), maps) && found_addr == 0) {
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        char pathname[256] = {0};

        int n = sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &start, &end, perms, pathname);
        if (n < 3) continue;

        /* Only scan readable+writable private mappings (e.g., .data, .bss, [heap]) */
        if (perms[0] != 'r' || perms[1] != 'w' || perms[3] != 'p') continue;
        if (strstr(pathname, "[vvar]") || strstr(pathname, "[vdso]") || strstr(pathname, "[vsyscall]")) {
            continue;
        }
        /* Skip giant mappings > 64 MB for speed */
        if (end <= start || (end - start) > (64ULL * 1024 * 1024)) continue;

        for (uint64_t addr = start; addr < end && found_addr == 0; addr += chunk_size) {
            size_t to_read = (size_t)((end - addr) < chunk_size ? (end - addr) : chunk_size);
            ssize_t got = read_remote(pid, mem_fd, addr, buf, to_read, use_vm_rw);
            if (got < 0) {
                if (use_vm_rw && errno == EPERM) {
                    fprintf(stderr, "[mem-reader] process_vm_readv blocked: %s (errno=%d)\n",
                            strerror(errno), errno);
                    free(buf);
                    fclose(maps);
                    return 3;
                }
                break;
            }
            if (got == 0) {
                break;
            }

            if ((size_t)got < sizeof(PlayerState)) continue;

            for (size_t off = 0; off + sizeof(PlayerState) <= (size_t)got; off += 8) {
                uint64_t val = 0;
                memcpy(&val, buf + off, sizeof(val));
                if (val == PLAYER_STATE_MAGIC) {
                    PlayerState candidate;
                    memcpy(&candidate, buf + off, sizeof(candidate));
                    /* Basic sanity check to avoid matching read-only constants elsewhere */
                    if (candidate.is_verified == 0 || candidate.is_verified == 1) {
                        found_addr = addr + off;
                        state = candidate;
                        break;
                    }
                }
            }
        }
    }

    free(buf);
    fclose(maps);

    if (found_addr == 0) {
        fprintf(stderr, "[mem-reader] Could not find PlayerState magic in PID %d.\n", pid);
        if (mem_fd >= 0) close(mem_fd);
        return 4;
    }

    printf("[mem-reader] Found target struct via %s!\n",
           use_vm_rw ? "process_vm_readv/writev" : "/proc/<pid>/mem");
    print_state(found_addr, &state);

    if (set_hp || set_ammo || set_score) {
        if (set_hp)    state.player_hp = new_hp;
        if (set_ammo)  state.ammo      = new_ammo;
        if (set_score) state.score     = new_score;

        ssize_t written = write_remote(pid, mem_fd, found_addr, &state, sizeof(state), use_vm_rw);
        if (written != (ssize_t)sizeof(state)) {
            fprintf(stderr, "[mem-reader] Write failed: %s (errno=%d)\n",
                    strerror(errno), errno);
            if (mem_fd >= 0) close(mem_fd);
            return 5;
        }

        PlayerState verify;
        memset(&verify, 0, sizeof(verify));
        if (read_remote(pid, mem_fd, found_addr, &verify, sizeof(verify), use_vm_rw) == (ssize_t)sizeof(verify)) {
            printf("[mem-reader] Memory overwritten successfully! New state:\n");
            print_state(found_addr, &verify);
        }
    }

    if (mem_fd >= 0) close(mem_fd);
    return 0;
}
