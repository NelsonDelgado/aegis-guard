#ifndef AEGIS_GUARD_H
#define AEGIS_GUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bitmask flags returned by aegis_guard_* checks */
#define AEGIS_OK                 0u
#define AEGIS_TAMPER_UNSEALED    (1u << 0)
#define AEGIS_TAMPER_TEXT_HASH   (1u << 1)
#define AEGIS_TAMPER_BREAKPOINT  (1u << 2)
#define AEGIS_TAMPER_DEBUGGER    (1u << 3)
#define AEGIS_TAMPER_LD_PRELOAD  (1u << 4)
#define AEGIS_TAMPER_SYMBOL_HOOK (1u << 5)
#define AEGIS_TAMPER_TIMING      (1u << 6)
#define AEGIS_TAMPER_HYPERVISOR  (1u << 7) /* Phase 7: non-fatal telemetry flag unless policy enforces */

typedef struct {
    uint32_t detected;            /* 1 if any hypervisor signal fired */
    uint32_t cpuid_hv_present;    /* CPUID leaf 0x1 ECX bit 31 */
    uint32_t dmi_hv_artifact;     /* DMI/SMBIOS or ACPI hypervisor signature found */
    uint32_t timing_anomaly;      /* RDTSC+CPUID VM-exit latency exceeded threshold */
    uint32_t stealth_suspected;   /* !cpuid_hv_present && (dmi_hv_artifact || timing_anomaly) */
    uint64_t baseline_median_cyc; /* Non-exiting RDTSC serialized baseline (cycles) */
    uint64_t cpuid_min_cyc;       /* Min serialized RDTSC+CPUID latency (cycles) */
    uint64_t cpuid_median_cyc;    /* Median serialized RDTSC+CPUID latency (cycles) */
    uint64_t cpuid_p90_cyc;       /* 90th percentile RDTSC+CPUID latency (cycles) */
    double   timing_ratio;        /* cpuid_median / max(baseline_median, 1) */
    char     hv_vendor[16];       /* CPUID leaf 0x40000000 vendor string (if present) */
    char     dmi_summary[160];    /* Matched DMI/ACPI artifact summary */
} AegisHypervisorReport;

typedef struct {
    uint32_t flags;
    uint8_t  computed_text_hash[32];
    uint8_t  expected_text_hash[32];
    uint64_t text_vaddr;
    uint64_t text_size;
    uint64_t baseline_traps;
    uint64_t live_traps;
    int32_t  tracer_pid;
    uint64_t timing_ns;
    char     detail[256];
} AegisGuardReport;

/* Register a critical function address to inspect for prologue software breakpoints */
void aegis_guard_register_critical_fn(const void *fn_ptr);

/* Individual anti-tamper checks */
uint32_t aegis_guard_check_text_integrity(AegisGuardReport *report);
uint32_t aegis_guard_check_breakpoints(AegisGuardReport *report);
uint32_t aegis_guard_check_debugger(AegisGuardReport *report);
uint32_t aegis_guard_check_preload_and_got(AegisGuardReport *report);
uint32_t aegis_guard_check_timing(AegisGuardReport *report);

/* Run all Phase 1 userspace anti-tamper checks and populate report */
uint32_t aegis_guard_check_all(AegisGuardReport *report);

/* Phase 7 Ring -1 hypervisor detection (non-fatal telemetry; not part of aegis_guard_check_all) */
uint32_t aegis_guard_check_hypervisor(AegisHypervisorReport *report);
void aegis_guard_print_hv_report(const AegisHypervisorReport *report);

/* Helper utilities */
void aegis_guard_format_hash(const uint8_t hash[32], char hex_out[65]);
void aegis_guard_print_report(const AegisGuardReport *report);

/* Copies the live computed .text SHA-256 hash (used later by Phase 5 Remote Attestation) */
int aegis_guard_get_text_hash(uint8_t out_hash[32]);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_GUARD_H */
