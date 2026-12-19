/* AegisGuard Phase 6 Purple Team Regression Probe (Legacy Ring-3 Checks)
 *
 * Compiled with -DAEGIS_LEGACY_PHASE1_CHECKS to reproduce the pre-Phase 6
 * runtime-guard behavior side-by-side against the hardened aegis-client binary.
 * Used exclusively in our isolated lab test suite (test_phase6.sh / demo_attacks.sh).
 */

#include "aegis_guard.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    AegisGuardReport report;
    memset(&report, 0, sizeof(report));

    if (argc >= 2 && strcmp(argv[1], "--check-debugger") == 0) {
        uint32_t flags = aegis_guard_check_debugger(&report);
        printf("[LEGACY-PROBE] debugger_check flags=0x%x tracer_pid=%d status=%s detail=%s\n",
               flags,
               report.tracer_pid,
               flags == AEGIS_OK ? "CLEAN" : "TAMPER",
               report.detail[0] ? report.detail : "none");
        return flags == AEGIS_OK ? 0 : 42;
    }

    if (argc >= 2 && strcmp(argv[1], "--check-preload") == 0) {
        uint32_t flags = aegis_guard_check_preload_and_got(&report);
        printf("[LEGACY-PROBE] preload_check flags=0x%x status=%s detail=%s\n",
               flags,
               flags == AEGIS_OK ? "CLEAN" : "TAMPER",
               report.detail[0] ? report.detail : "none");
        return flags == AEGIS_OK ? 0 : 42;
    }

    fprintf(stderr, "Usage: %s [--check-debugger | --check-preload]\n", argv[0]);
    return 1;
}
