#define _GNU_SOURCE
#include "aegis_guard.h"
#include "sha256.h"
#include "stamp_internal.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <link.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

__attribute__((used, aligned(8)))
const AegisIntegrityStamp g_aegis_integrity_stamp = {
    .magic = AEGIS_SIG_MAGIC_INIT,
    .text_vaddr_offset = 0,
    .text_size = 0,
    .baseline_trap_count = 0,
    .expected_sha256 = { 0 },
    .sealed = 0,
    .reserved = 0
};

#define MAX_CRITICAL_FNS 16
static const void *g_critical_fns[MAX_CRITICAL_FNS];
static size_t g_critical_fn_count = 0;

void aegis_guard_register_critical_fn(const void *fn_ptr) {
    if (!fn_ptr || g_critical_fn_count >= MAX_CRITICAL_FNS) {
        return;
    }
    for (size_t i = 0; i < g_critical_fn_count; ++i) {
        if (g_critical_fns[i] == fn_ptr) {
            return;
        }
    }
    g_critical_fns[g_critical_fn_count++] = fn_ptr;
}

static void append_detail(AegisGuardReport *report, const char *msg) {
    if (!report || !msg || msg[0] == '\0') return;
    size_t cur = strlen(report->detail);
    if (cur >= sizeof(report->detail) - 2) return;
    if (cur > 0) {
        snprintf(report->detail + cur, sizeof(report->detail) - cur, "; %s", msg);
    } else {
        snprintf(report->detail, sizeof(report->detail), "%s", msg);
    }
}

/* Read the stamped header via a volatile pointer so the compiler never
 * constant-folds `sealed == 0` before post-link stamping. */
static void load_stamp(AegisIntegrityStamp *out) {
    const volatile uint8_t *src = (const volatile uint8_t *)&g_aegis_integrity_stamp;
    uint8_t *dst = (uint8_t *)out;
    for (size_t i = 0; i < sizeof(AegisIntegrityStamp); ++i) {
        dst[i] = src[i];
    }
}

/* Locate main executable load bias via dl_iterate_phdr (handles PIE/ASLR). */
typedef struct {
    uintptr_t load_bias;
    bool      found;
} MainExeLookup;

static int find_main_exe_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    MainExeLookup *lookup = (MainExeLookup *)data;
    if (info->dlpi_name != NULL && info->dlpi_name[0] == '\0') {
        lookup->load_bias = (uintptr_t)info->dlpi_addr;
        lookup->found = true;
        return 1; /* stop iteration */
    }
    return 0;
}

static bool get_text_bounds(const AegisIntegrityStamp *stamp, const uint8_t **out_ptr, size_t *out_size) {
    if (!stamp->sealed || stamp->text_size == 0) {
        return false;
    }
    MainExeLookup lookup = { 0, false };
    dl_iterate_phdr(find_main_exe_cb, &lookup);
    if (!lookup.found) {
        return false;
    }
    *out_ptr = (const uint8_t *)(lookup.load_bias + (uintptr_t)stamp->text_vaddr_offset);
    *out_size = (size_t)stamp->text_size;
    return true;
}

/* Constant-time 32-byte digest comparison */
static int ct_memcmp32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

uint32_t aegis_guard_check_text_integrity(AegisGuardReport *report) {
    AegisIntegrityStamp stamp;
    load_stamp(&stamp);

    if (report) {
        memcpy(report->expected_text_hash, stamp.expected_sha256, 32);
    }

    if (!stamp.sealed || stamp.text_size == 0) {
        if (report) {
            report->flags |= AEGIS_TAMPER_UNSEALED;
            append_detail(report, "binary not sealed by aegis-stamp");
        }
        return AEGIS_TAMPER_UNSEALED;
    }

    const uint8_t *text_ptr = NULL;
    size_t text_size = 0;
    if (!get_text_bounds(&stamp, &text_ptr, &text_size)) {
        if (report) {
            report->flags |= AEGIS_TAMPER_TEXT_HASH;
            append_detail(report, "failed to resolve .text via dl_iterate_phdr");
        }
        return AEGIS_TAMPER_TEXT_HASH;
    }

    uint8_t live_hash[32];
    aegis_sha256_oneshot(text_ptr, text_size, live_hash);

    if (report) {
        report->text_vaddr = (uint64_t)(uintptr_t)text_ptr;
        report->text_size = (uint64_t)text_size;
        memcpy(report->computed_text_hash, live_hash, 32);
    }

    if (ct_memcmp32(live_hash, stamp.expected_sha256) != 0) {
        if (report) {
            report->flags |= AEGIS_TAMPER_TEXT_HASH;
            append_detail(report, ".text SHA-256 mismatch (static patch or runtime code modification)");
        }
        return AEGIS_TAMPER_TEXT_HASH;
    }

    return AEGIS_OK;
}

int aegis_guard_get_text_hash(uint8_t out_hash[32]) {
    AegisIntegrityStamp stamp;
    load_stamp(&stamp);
    const uint8_t *text_ptr = NULL;
    size_t text_size = 0;
    if (!get_text_bounds(&stamp, &text_ptr, &text_size)) {
        memset(out_hash, 0, 32);
        return -1;
    }
    aegis_sha256_oneshot(text_ptr, text_size, out_hash);
    return 0;
}

static uint64_t count_trap_opcodes(const uint8_t *buf, size_t len) {
    uint64_t count = 0;
#if defined(__x86_64__) || defined(__i386__)
    for (size_t i = 0; i < len; ++i) {
        if (buf[i] == 0xCCu) {
            ++count;
        }
    }
#elif defined(__aarch64__)
    for (size_t i = 0; i + 4 <= len; i += 4) {
        uint32_t insn = 0;
        memcpy(&insn, buf + i, 4);
        /* AArch64 BRK #imm16 matches (insn & 0xFFE0001F) == 0xD4200000 */
        if ((insn & 0xFFE0001Fu) == 0xD4200000u) {
            ++count;
        }
    }
#else
    (void)buf;
    (void)len;
#endif
    return count;
}

uint32_t aegis_guard_check_breakpoints(AegisGuardReport *report) {
    uint32_t flags = AEGIS_OK;

    /* 1. Check prologues of registered critical functions for immediate trap opcodes */
    for (size_t i = 0; i < g_critical_fn_count; ++i) {
        const volatile uint8_t *fn = (const volatile uint8_t *)g_critical_fns[i];
#if defined(__x86_64__) || defined(__i386__)
        if (fn[0] == 0xCCu || fn[1] == 0xCCu || fn[2] == 0xCCu || fn[3] == 0xCCu) {
            flags |= AEGIS_TAMPER_BREAKPOINT;
            if (report) {
                append_detail(report, "software breakpoint (0xCC) found in critical function prologue");
            }
            break;
        }
#elif defined(__aarch64__)
        uint32_t insn = 0;
        uint8_t insn_bytes[4] = { fn[0], fn[1], fn[2], fn[3] };
        memcpy(&insn, insn_bytes, 4);
        if ((insn & 0xFFE0001Fu) == 0xD4200000u) {
            flags |= AEGIS_TAMPER_BREAKPOINT;
            if (report) {
                append_detail(report, "software breakpoint (BRK) found in critical function prologue");
            }
            break;
        }
#endif
    }

    /* 2. Compare total trap opcode count across .text against stamped baseline */
    AegisIntegrityStamp stamp;
    load_stamp(&stamp);
    const uint8_t *text_ptr = NULL;
    size_t text_size = 0;
    if (get_text_bounds(&stamp, &text_ptr, &text_size)) {
        uint64_t live_traps = count_trap_opcodes(text_ptr, text_size);
        if (report) {
            report->baseline_traps = stamp.baseline_trap_count;
            report->live_traps = live_traps;
        }
        if (live_traps != stamp.baseline_trap_count) {
            flags |= AEGIS_TAMPER_BREAKPOINT;
            if (report) {
                char msg[96];
                snprintf(msg, sizeof(msg), "trap opcode count changed in .text (%" PRIu64 " -> %" PRIu64 ")",
                         stamp.baseline_trap_count, live_traps);
                append_detail(report, msg);
            }
        }
    }

    if (report) {
        report->flags |= flags;
    }
    return flags;
}

uint32_t aegis_guard_check_debugger(AegisGuardReport *report) {
    /* Read /proc/self/status via direct Linux syscalls to bypass libc open/fopen hooks */
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/status", O_RDONLY, 0);
    if (fd < 0) {
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
        return AEGIS_OK;
#else
        if (report) {
            report->flags |= AEGIS_TAMPER_DEBUGGER;
            append_detail(report, "failed to open /proc/self/status (fail-closed)");
        }
        return AEGIS_TAMPER_DEBUGGER;
#endif
    }

    char buf[4096];
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = syscall(SYS_read, fd, buf + total, (sizeof(buf) - 1) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            total = 0;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    syscall(SYS_close, fd);

    if (total == 0) {
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
        return AEGIS_OK;
#else
        if (report) {
            report->flags |= AEGIS_TAMPER_DEBUGGER;
            append_detail(report, "failed to read /proc/self/status (fail-closed)");
        }
        return AEGIS_TAMPER_DEBUGGER;
#endif
    }
    buf[total] = '\0';

    const char *needle = "TracerPid:";
    const char *p = NULL;
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
    /* Legacy Phase 1-5 behavior (vulnerable to Name:\tTracerPid:0 spoofing) */
    p = strstr(buf, needle);
#else
    /* Phase 6 hardened check: require start-of-line boundary so Name:\tTracerPid:0
     * on line 1 can never spoof the real TracerPid field. */
    const char *scan = buf;
    while ((scan = strstr(scan, needle)) != NULL) {
        if (scan == buf || *(scan - 1) == '\n') {
            p = scan;
            break;
        }
        scan += 1;
    }
#endif
    if (!p) {
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
        return AEGIS_OK;
#else
        if (report) {
            report->flags |= AEGIS_TAMPER_DEBUGGER;
            append_detail(report, "TracerPid field missing from /proc/self/status (fail-closed)");
        }
        return AEGIS_TAMPER_DEBUGGER;
#endif
    }
    p += strlen(needle);
    while (*p == ' ' || *p == '\t') {
        ++p;
    }

    int32_t tracer = atoi(p);
    if (report) {
        report->tracer_pid = tracer;
    }

    if (tracer != 0) {
        if (report) {
            char msg[64];
            snprintf(msg, sizeof(msg), "debugger attached (TracerPid=%d)", tracer);
            report->flags |= AEGIS_TAMPER_DEBUGGER;
            append_detail(report, msg);
        }
        return AEGIS_TAMPER_DEBUGGER;
    }

    return AEGIS_OK;
}

typedef struct {
    bool suspicious_so_found;
    char offending_so[160];
} SharedObjAudit;

#ifndef AEGIS_LEGACY_PHASE1_CHECKS
static bool is_trusted_canonical_dir(const char *resolved) {
    if (!resolved || resolved[0] != '/') return false;
    if (strncmp(resolved, "/lib/", 5) == 0) return true;
    if (strncmp(resolved, "/lib64/", 7) == 0) return true;
    if (strncmp(resolved, "/usr/lib/", 9) == 0) return true;
    if (strncmp(resolved, "/usr/lib64/", 11) == 0) return true;
    return false;
}

static bool is_exact_vdso_name(const char *name) {
    return strcmp(name, "linux-vdso.so.1") == 0 ||
           strcmp(name, "linux-vdso64.so.1") == 0 ||
           strcmp(name, "linux-gate.so.1") == 0;
}
#endif

static bool is_trusted_library_path(const char *name) {
    if (!name || name[0] == '\0') return true; /* main executable */
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
    /* Legacy Phase 1-5 behavior (vulnerable to /tmp/linux-vdso.so and /lib/../tmp/...) */
    if (strstr(name, "linux-vdso.so") != NULL) return true;
    if (strncmp(name, "/lib/", 5) == 0) return true;
    if (strncmp(name, "/lib64/", 7) == 0) return true;
    if (strncmp(name, "/usr/lib/", 9) == 0) return true;
    if (strncmp(name, "/usr/lib64/", 11) == 0) return true;
    return false;
#else
    /* Phase 6 hardened check: exact kernel vDSO name (no slashes) or realpath()
     * canonicalization proving the resolved file lives inside trusted system dirs. */
    if (is_exact_vdso_name(name)) return true;
    char resolved[PATH_MAX];
    if (realpath(name, resolved) == NULL) {
        return false;
    }
    return is_trusted_canonical_dir(resolved);
#endif
}

static int audit_loaded_objects_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    SharedObjAudit *audit = (SharedObjAudit *)data;
    if (!is_trusted_library_path(info->dlpi_name)) {
        audit->suspicious_so_found = true;
        snprintf(audit->offending_so, sizeof(audit->offending_so), "%s", info->dlpi_name);
        return 1;
    }
    return 0;
}

uint32_t aegis_guard_check_preload_and_got(AegisGuardReport *report) {
    uint32_t flags = AEGIS_OK;

    /* 1. Check LD_PRELOAD environment variable */
    const char *preload = getenv("LD_PRELOAD");
    if (preload != NULL && preload[0] != '\0') {
        flags |= AEGIS_TAMPER_LD_PRELOAD;
        if (report) {
            char msg[160];
            snprintf(msg, sizeof(msg), "LD_PRELOAD set (%s)", preload);
            append_detail(report, msg);
        }
    }

    /* 2. Walk loaded ELF shared objects via dl_iterate_phdr for untrusted libraries */
    SharedObjAudit audit;
    memset(&audit, 0, sizeof(audit));
    dl_iterate_phdr(audit_loaded_objects_cb, &audit);
    if (audit.suspicious_so_found) {
        flags |= AEGIS_TAMPER_LD_PRELOAD;
        if (report) {
            char msg[192];
            snprintf(msg, sizeof(msg), "untrusted shared object loaded (%s)", audit.offending_so);
            append_detail(report, msg);
        }
    }

    /* 3. Verify critical libc symbols resolve inside canonical system libc.so */
    static const char *critical_libc_syms[] = {
        "send", "recv", "strcmp", "strncmp", "memcmp"
    };

    for (size_t i = 0; i < sizeof(critical_libc_syms) / sizeof(critical_libc_syms[0]); ++i) {
        const char *sym = critical_libc_syms[i];
        void *addr = dlsym(RTLD_DEFAULT, sym);
        if (!addr) continue;

        Dl_info dli;
        memset(&dli, 0, sizeof(dli));
        if (dladdr(addr, &dli) != 0 && dli.dli_fname != NULL) {
            bool symbol_ok = false;
#ifdef AEGIS_LEGACY_PHASE1_CHECKS
            symbol_ok = (strstr(dli.dli_fname, "libc.so") != NULL);
#else
            char resolved[PATH_MAX];
            if (realpath(dli.dli_fname, resolved) != NULL && is_trusted_canonical_dir(resolved)) {
                const char *base = strrchr(resolved, '/');
                if (base && strncmp(base + 1, "libc.so", 7) == 0) {
                    symbol_ok = true;
                }
            }
#endif
            if (!symbol_ok) {
                flags |= AEGIS_TAMPER_SYMBOL_HOOK;
                if (report) {
                    char msg[192];
                    snprintf(msg, sizeof(msg), "symbol '%s' hooked by %s", sym, dli.dli_fname);
                    append_detail(report, msg);
                }
                break;
            }
        }
    }

    if (report) {
        report->flags |= flags;
    }
    return flags;
}

uint32_t aegis_guard_check_timing(AegisGuardReport *report) {
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) {
        return AEGIS_OK;
    }

    /* Short deterministic arithmetic block (normally < 100 us; > 100 ms implies single-stepping/pause) */
    volatile uint64_t acc = 0x9e3779b97f4a7c15ULL;
    for (int i = 0; i < 4096; ++i) {
        acc ^= (acc << 7) ^ (uint64_t)i;
        acc += 0x517cc1b727220a95ULL;
    }
    (void)acc;

    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) {
        return AEGIS_OK;
    }

    int64_t sec_diff = (int64_t)t1.tv_sec - (int64_t)t0.tv_sec;
    int64_t nsec_diff = (int64_t)t1.tv_nsec - (int64_t)t0.tv_nsec;
    int64_t total_ns = sec_diff * 1000000000LL + nsec_diff;
    uint64_t elapsed_ns = total_ns > 0 ? (uint64_t)total_ns : 0ULL;

    if (report) {
        report->timing_ns = elapsed_ns;
    }

    /* Conservative 100 ms threshold avoids false positives under VM scheduling jitter */
    if (elapsed_ns > 100000000ULL) {
        if (report) {
            char msg[96];
            snprintf(msg, sizeof(msg), "timing anomaly detected (%" PRIu64 " ms)",
                     (uint64_t)(elapsed_ns / 1000000ULL));
            report->flags |= AEGIS_TAMPER_TIMING;
            append_detail(report, msg);
        }
        return AEGIS_TAMPER_TIMING;
    }

    return AEGIS_OK;
}

uint32_t aegis_guard_check_all(AegisGuardReport *report) {
    AegisGuardReport local;
    AegisGuardReport *r = report ? report : &local;
    memset(r, 0, sizeof(*r));

    aegis_guard_check_text_integrity(r);
    aegis_guard_check_breakpoints(r);
    aegis_guard_check_debugger(r);
    aegis_guard_check_preload_and_got(r);
    aegis_guard_check_timing(r);

    return r->flags;
}

void aegis_guard_format_hash(const uint8_t hash[32], char hex_out[65]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex_out[i * 2]     = hex[(hash[i] >> 4) & 0x0f];
        hex_out[i * 2 + 1] = hex[hash[i] & 0x0f];
    }
    hex_out[64] = '\0';
}

void aegis_guard_print_report(const AegisGuardReport *report) {
    if (!report) return;

    char live_hex[65];
    char exp_hex[65];
    aegis_guard_format_hash(report->computed_text_hash, live_hex);
    aegis_guard_format_hash(report->expected_text_hash, exp_hex);

    if (report->flags == AEGIS_OK) {
        printf("[AEGIS-GUARD] STATUS: CLEAN\n");
    } else {
        printf("[AEGIS-GUARD] TAMPER DETECTED! flags=0x%02x (", report->flags);
        bool first = true;
        if (report->flags & AEGIS_TAMPER_UNSEALED)    { printf("%sUNSEALED", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_TEXT_HASH)   { printf("%sTEXT_HASH", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_BREAKPOINT)  { printf("%sBREAKPOINT", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_DEBUGGER)    { printf("%sDEBUGGER", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_LD_PRELOAD)  { printf("%sLD_PRELOAD", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_SYMBOL_HOOK) { printf("%sSYMBOL_HOOK", first ? "" : "|"); first = false; }
        if (report->flags & AEGIS_TAMPER_TIMING)      { printf("%sTIMING", first ? "" : "|"); first = false; }
        printf(")\n");
        if (report->detail[0] != '\0') {
            printf("[AEGIS-GUARD] DETAIL: %s\n", report->detail);
        }
    }

    printf("[AEGIS-GUARD] .text @ 0x%016" PRIx64 " (%" PRIu64 " bytes) | traps=%" PRIu64 "/%" PRIu64 " | TracerPid=%d | timing=%" PRIu64 " us\n",
           report->text_vaddr,
           report->text_size,
           report->live_traps,
           report->baseline_traps,
           report->tracer_pid,
           (uint64_t)(report->timing_ns / 1000ULL));
    printf("[AEGIS-GUARD] .text SHA-256: %s\n", live_hex);
    if (report->flags & AEGIS_TAMPER_TEXT_HASH) {
        printf("[AEGIS-GUARD] Expected     : %s\n", exp_hex);
    }
    fflush(stdout);
}
