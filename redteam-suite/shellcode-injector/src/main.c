/*
 * AegisGuard Phase 4 — Benign Self-Contained VMA Anomaly Test Harness
 *
 * Strictly for validating kernel-guard/lkm (/dev/aegis Maple Tree VMA scanner)
 * inside the isolated lab VM. Does NOT touch remote processes or run exploit
 * payloads: it allocates a benign anonymous executable page in its OWN process
 * (containing a trivial "return 42" function) or dlopen()s a benign dummy .so
 * so the LKM can verify RWX, W^X (anonymous VM_EXEC), and untrusted-path rules.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

typedef int (*benign_fn_t)(void);

/* Writes a minimal benign function returning 42 into buf. */
static size_t write_return_42_stub(uint8_t *buf) {
#if defined(__x86_64__)
    /* mov eax, 42 ; ret */
    static const uint8_t code[] = {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
    memcpy(buf, code, sizeof(code));
    return sizeof(code);
#elif defined(__aarch64__)
    /* mov w0, #42 ; ret */
    static const uint32_t code[] = {0x52800540U, 0xd65f03c0U};
    memcpy(buf, code, sizeof(code));
    return sizeof(code);
#else
#error "Unsupported architecture for benign return-42 stub"
#endif
}

int main(int argc, char **argv) {
    const char *mode = "rwx";
    const char *lib_path = NULL;
    int hold_sec = 30;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib_path = argv[++i];
        } else if (strcmp(argv[i], "--hold-sec") == 0 && i + 1 < argc) {
            hold_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s --mode <rwx|wx|untrusted-lib> [--lib <path>] [--hold-sec <N>]\n", argv[0]);
            return 0;
        }
    }

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
    void *mapped = NULL;
    void *dl_handle = NULL;
    int call_result = 0;

    if (strcmp(mode, "rwx") == 0) {
        mapped = mmap(NULL, page_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapped == MAP_FAILED) {
            perror("mmap(RWX)");
            return 1;
        }
        write_return_42_stub((uint8_t *)mapped);
        __builtin___clear_cache((char *)mapped, (char *)mapped + 64);
        benign_fn_t fn = (benign_fn_t)mapped;
        call_result = fn();
        printf("READY PID=%d MODE=rwx ADDR=0x%lx RESULT=%d\n",
               (int)getpid(), (unsigned long)mapped, call_result);
        fflush(stdout);
    } else if (strcmp(mode, "wx") == 0) {
        /* W^X staging: map RW first, write benign stub, then mprotect to RX */
        mapped = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapped == MAP_FAILED) {
            perror("mmap(RW)");
            return 1;
        }
        write_return_42_stub((uint8_t *)mapped);
        if (mprotect(mapped, page_sz, PROT_READ | PROT_EXEC) != 0) {
            perror("mprotect(RX)");
            munmap(mapped, page_sz);
            return 1;
        }
        __builtin___clear_cache((char *)mapped, (char *)mapped + 64);
        benign_fn_t fn = (benign_fn_t)mapped;
        call_result = fn();
        printf("READY PID=%d MODE=wx ADDR=0x%lx RESULT=%d\n",
               (int)getpid(), (unsigned long)mapped, call_result);
        fflush(stdout);
    } else if (strcmp(mode, "untrusted-lib") == 0) {
        if (!lib_path) {
            fprintf(stderr, "Mode 'untrusted-lib' requires --lib <path>\n");
            return 1;
        }
        dl_handle = dlopen(lib_path, RTLD_NOW);
        if (!dl_handle) {
            fprintf(stderr, "dlopen(%s) failed: %s\n", lib_path, dlerror());
            return 1;
        }
        benign_fn_t ping_fn = (benign_fn_t)dlsym(dl_handle, "aegis_dummy_ping");
        if (ping_fn) {
            call_result = ping_fn();
        }
        printf("READY PID=%d MODE=untrusted-lib LIB=%s RESULT=%d\n",
               (int)getpid(), lib_path, call_result);
        fflush(stdout);
    } else {
        fprintf(stderr, "Unknown mode: %s (expected rwx, wx, or untrusted-lib)\n", mode);
        return 1;
    }

    for (int elapsed = 0; !g_stop && elapsed < hold_sec * 10; elapsed++) {
        usleep(100000);
    }

    if (mapped) {
        munmap(mapped, page_sz);
    }
    if (dl_handle) {
        dlclose(dl_handle);
    }
    return 0;
}
