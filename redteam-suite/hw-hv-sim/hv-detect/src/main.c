/*
 * AegisGuard Phase 7 — Ring -1 Hypervisor Detection & VM-Exit Timing Lab (hv-detect)
 *
 * Portable C11 probe (Linux x86_64/aarch64 and macOS x86_64/arm64) combining:
 *   1. CPUID leaf 0x1 ECX bit 31 (hypervisor present) + leaf 0x40000000 vendor string
 *   2. DMI / SMBIOS and ACPI / firmware artifact inspection
 *   3. Serialized RDTSC + CPUID VM-exit cycle latency side-channel vs. non-exiting baseline
 *
 * Modes:
 *   hv-detect [--cpuid-only] [--samples N] [--threshold-cycles N] [--json]
 *
 * Exit code:
 *   0 = clean / no hypervisor detected under active mode
 *   1 = hypervisor detected (or stealth hypervisor exposed)
 */
#if defined(__linux__)
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

typedef struct {
    int      cpuid_hv_present;
    char     hv_vendor[16];
    int      dmi_hv_artifact;
    int      acpi_hv_artifact;
    char     dmi_summary[256];
    char     acpi_summary[160];
    uint64_t base_min;
    uint64_t base_median;
    uint64_t cpuid_min;
    uint64_t cpuid_median;
    uint64_t cpuid_p90;
    uint64_t cpuid_trimmed_mean;
    double   timing_ratio;
    int      timing_anomaly;
    int      stealth_suspected;
    int      detected;
} HvProbeResult;

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

#if defined(__linux__)
static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool matches_hv_keyword(const char *s) {
    static const char *const kws[] = {
        "qemu", "kvm", "bochs", "vmware", "virtualbox", "vbox",
        "xen", "hyper-v", "microsoft corporation", "parallels",
        "apple virtualization", "seabios", "ovmf", "edk ii", "bhyve"
    };
    if (!s || !s[0]) return false;
    for (size_t i = 0; i < sizeof(kws) / sizeof(kws[0]); ++i) {
        if (str_contains_ci(s, kws[i])) {
            return true;
        }
    }
    return false;
}

static void trim_ws(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' '  || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static bool read_text_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    trim_ws(buf);
    return buf[0] != '\0';
}
#endif

#if defined(__x86_64__)
static inline uint64_t rdtsc_serialized(void) {
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__(
        "lfence\n\t"
        "rdtsc\n\t"
        "lfence\n\t"
        : "=a"(lo), "=d"(hi)
        :
        : "memory"
    );
    return ((uint64_t)hi << 32) | lo;
}

static void run_cpuid_and_timing(HvProbeResult *res, int samples, uint64_t threshold_cycles) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        if ((ecx & (1u << 31)) != 0u) {
            res->cpuid_hv_present = 1;
            unsigned int hv_eax = 0, hv_ebx = 0, hv_ecx = 0, hv_edx = 0;
            __cpuid(0x40000000u, hv_eax, hv_ebx, hv_ecx, hv_edx);
            (void)hv_eax;
            memcpy(res->hv_vendor + 0, &hv_ebx, 4);
            memcpy(res->hv_vendor + 4, &hv_ecx, 4);
            memcpy(res->hv_vendor + 8, &hv_edx, 4);
            res->hv_vendor[12] = '\0';
            for (int i = 0; i < 12; ++i) {
                unsigned char ch = (unsigned char)res->hv_vendor[i];
                if (ch != 0 && (ch < 32 || ch > 126)) {
                    res->hv_vendor[i] = '?';
                }
            }
        }
    }

    if (samples < 20) samples = 20;
    if (samples > 5000) samples = 5000;

    uint64_t *base = (uint64_t *)calloc((size_t)samples, sizeof(uint64_t));
    uint64_t *cpuid_lat = (uint64_t *)calloc((size_t)samples, sizeof(uint64_t));
    if (!base || !cpuid_lat) {
        free(base);
        free(cpuid_lat);
        return;
    }

    /* Warmup */
    for (int i = 0; i < 32; ++i) {
        unsigned int a = 0, b = 0, c = 0, d = 0;
        __cpuid(0, a, b, c, d);
        (void)a;
    }

    for (int i = 0; i < samples; ++i) {
        uint64_t t0 = rdtsc_serialized();
        volatile uint64_t acc = (uint64_t)i * 17ULL + 3ULL;
        (void)acc;
        uint64_t t1 = rdtsc_serialized();
        base[i] = (t1 >= t0) ? (t1 - t0) : 0;

        uint32_t a = 0, b = 0, c = 0, d = 0;
        uint64_t c0 = rdtsc_serialized();
        __asm__ __volatile__(
            "cpuid"
            : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
            : "a"(0u), "c"(0u)
            : "memory"
        );
        uint64_t c1 = rdtsc_serialized();
        cpuid_lat[i] = (c1 >= c0) ? (c1 - c0) : 0;
    }

    qsort(base, (size_t)samples, sizeof(uint64_t), cmp_u64);
    qsort(cpuid_lat, (size_t)samples, sizeof(uint64_t), cmp_u64);

    res->base_min = base[0];
    res->base_median = base[samples / 2];
    res->cpuid_min = cpuid_lat[0];
    res->cpuid_median = cpuid_lat[samples / 2];
    res->cpuid_p90 = cpuid_lat[(samples * 9) / 10];

    int trim = samples / 10;
    uint64_t sum = 0;
    int count = 0;
    for (int i = trim; i < samples - trim; ++i) {
        sum += cpuid_lat[i];
        ++count;
    }
    res->cpuid_trimmed_mean = count > 0 ? (sum / (uint64_t)count) : res->cpuid_median;

    uint64_t denom = res->base_median > 0 ? res->base_median : 1;
    res->timing_ratio = (double)res->cpuid_median / (double)denom;
    if (res->cpuid_median >= threshold_cycles) {
        res->timing_anomaly = 1;
    }

    free(base);
    free(cpuid_lat);
}
#endif

static void inspect_dmi_and_acpi(HvProbeResult *res) {
#if defined(__linux__)
    static const struct {
        const char *label;
        const char *path;
    } dmi_files[] = {
        { "sys_vendor",     "/sys/class/dmi/id/sys_vendor" },
        { "product_name",   "/sys/class/dmi/id/product_name" },
        { "bios_vendor",    "/sys/class/dmi/id/bios_vendor" },
        { "board_vendor",   "/sys/class/dmi/id/board_vendor" },
        { "chassis_vendor", "/sys/class/dmi/id/chassis_vendor" },
    };

    char val[128];
    for (size_t i = 0; i < sizeof(dmi_files) / sizeof(dmi_files[0]); ++i) {
        if (read_text_file(dmi_files[i].path, val, sizeof(val))) {
            if (matches_hv_keyword(val)) {
                res->dmi_hv_artifact = 1;
                size_t cur = strlen(res->dmi_summary);
                if (cur < sizeof(res->dmi_summary) - 2) {
                    snprintf(res->dmi_summary + cur, sizeof(res->dmi_summary) - cur,
                             "%s%s=%s", cur > 0 ? "; " : "", dmi_files[i].label, val);
                }
            }
        }
    }

    /* Inspect ACPI table OEM IDs (bytes 10..15 of ACPI SDT headers, e.g., BOCHS, QEMU, VBOX) */
    DIR *dir = opendir("/sys/firmware/acpi/tables");
    if (dir) {
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (strcmp(de->d_name, "DSDT") != 0 && strcmp(de->d_name, "FACP") != 0 &&
                strcmp(de->d_name, "APIC") != 0 && strcmp(de->d_name, "MCFG") != 0) {
                continue;
            }
            char path[256];
            snprintf(path, sizeof(path), "/sys/firmware/acpi/tables/%s", de->d_name);
            int fd = open(path, O_RDONLY);
            if (fd < 0) continue;
            unsigned char hdr[36];
            ssize_t n = read(fd, hdr, sizeof(hdr));
            close(fd);
            if (n >= 24) {
                char oem[16];
                memcpy(oem, hdr + 10, 14);
                oem[14] = '\0';
                for (int k = 0; k < 14; ++k) {
                    if (oem[k] == '\0') oem[k] = ' ';
                }
                if (matches_hv_keyword(oem)) {
                    res->acpi_hv_artifact = 1;
                    size_t cur = strlen(res->acpi_summary);
                    if (cur < sizeof(res->acpi_summary) - 2) {
                        snprintf(res->acpi_summary + cur, sizeof(res->acpi_summary) - cur,
                                 "%s%s:%s", cur > 0 ? "; " : "", de->d_name, oem);
                    }
                }
            }
        }
        closedir(dir);
    }
#else
    (void)res;
#endif
}

int main(int argc, char **argv) {
    bool cpuid_only = false;
    bool json_out = false;
    int samples = 200;
    uint64_t threshold_cycles = 500ULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cpuid-only") == 0) {
            cpuid_only = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_out = true;
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            samples = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--threshold-cycles") == 0 && i + 1 < argc) {
            threshold_cycles = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s [--cpuid-only] [--samples N] [--threshold-cycles N] [--json]\n", argv[0]);
            return 0;
        }
    }

    HvProbeResult res;
    memset(&res, 0, sizeof(res));

#if defined(__x86_64__)
    run_cpuid_and_timing(&res, samples, threshold_cycles);
#endif
    if (!cpuid_only) {
        inspect_dmi_and_acpi(&res);
    }

    if (cpuid_only) {
        res.detected = res.cpuid_hv_present ? 1 : 0;
    } else {
        int firmware_hv = res.dmi_hv_artifact || res.acpi_hv_artifact;
        res.detected = (res.cpuid_hv_present || firmware_hv || res.timing_anomaly) ? 1 : 0;
        res.stealth_suspected = (!res.cpuid_hv_present && (firmware_hv || res.timing_anomaly)) ? 1 : 0;
    }

    if (json_out) {
        printf("{\"mode\":\"%s\",\"detected\":%d,\"stealth_suspected\":%d,\"cpuid_hv_present\":%d,\"hv_vendor\":\"%s\",\"dmi_hv_artifact\":%d,\"acpi_hv_artifact\":%d,\"timing_anomaly\":%d,\"base_min\":%" PRIu64 ",\"base_median\":%" PRIu64 ",\"cpuid_min\":%" PRIu64 ",\"cpuid_median\":%" PRIu64 ",\"cpuid_p90\":%" PRIu64 ",\"cpuid_trimmed_mean\":%" PRIu64 ",\"timing_ratio\":%.2f,\"dmi\":\"%s\",\"acpi\":\"%s\"}\n",
               cpuid_only ? "cpuid-only" : "multi-signal",
               res.detected,
               res.stealth_suspected,
               res.cpuid_hv_present,
               res.hv_vendor[0] ? res.hv_vendor : "none",
               res.dmi_hv_artifact,
               res.acpi_hv_artifact,
               res.timing_anomaly,
               res.base_min,
               res.base_median,
               res.cpuid_min,
               res.cpuid_median,
               res.cpuid_p90,
               res.cpuid_trimmed_mean,
               res.timing_ratio,
               res.dmi_summary[0] ? res.dmi_summary : "none",
               res.acpi_summary[0] ? res.acpi_summary : "none");
    } else {
        printf("[hv-detect] MODE=%s VERDICT=%s\n",
               cpuid_only ? "cpuid-only" : "multi-signal",
               res.detected ? (res.stealth_suspected ? "STEALTH_HYPERVISOR_DETECTED" : "HYPERVISOR_DETECTED")
                            : "CLEAN_OR_NATIVE");
        printf("[hv-detect] CPUID    : hv_bit31=%d vendor='%s'\n",
               res.cpuid_hv_present,
               res.hv_vendor[0] ? res.hv_vendor : "none");
        if (!cpuid_only) {
            printf("[hv-detect] DMI      : artifact=%d (%s)\n",
                   res.dmi_hv_artifact,
                   res.dmi_summary[0] ? res.dmi_summary : "none");
            printf("[hv-detect] ACPI     : artifact=%d (%s)\n",
                   res.acpi_hv_artifact,
                   res.acpi_summary[0] ? res.acpi_summary : "none");
            printf("[hv-detect] TIMING   : samples=%d base_med=%" PRIu64 " cyc | cpuid(min=%" PRIu64 " med=%" PRIu64 " p90=%" PRIu64 " mean=%" PRIu64 ") cyc | ratio=%.1fx | threshold=%" PRIu64 " cyc | anomaly=%d\n",
                   samples,
                   res.base_median,
                   res.cpuid_min,
                   res.cpuid_median,
                   res.cpuid_p90,
                   res.cpuid_trimmed_mean,
                   res.timing_ratio,
                   threshold_cycles,
                   res.timing_anomaly);
        }
    }

    return res.detected ? 1 : 0;
}
