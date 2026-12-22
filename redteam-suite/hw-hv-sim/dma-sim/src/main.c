/*
 * AegisGuard Phase 7 — Simulated Out-of-Band Physical RAM DMA Attacker (dma-sim)
 *
 * Operates OUTSIDE the Linux guest kernel directly on QEMU's shared guest physical
 * RAM backing file (`-object memory-backend-file,...,share=on`), simulating a PCIe
 * FPGA DMA device or Ring -1 VMI reader.
 *
 * Locates the live `aegis::PlayerState` struct in guest physical RAM by scanning
 * for the 8-byte magic ("AEGIS_ST") and filtering for active session structs
 * (`session_id >= 1000`) to distinguish live process RAM from static binary copies
 * inside initramfs/page cache.
 *
 * Usage:
 *   dma-sim --ram-file <path> [--session-id N] [--set-hp N] [--set-ammo N] [--set-score N]
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PLAYER_STATE_MAGIC 0x54535F5349474541ULL /* "AEGIS_ST" little-endian */

typedef struct {
    uint64_t magic;
    int32_t  player_hp;
    int32_t  ammo;
    int32_t  score;
    int32_t  is_verified;
    int32_t  pos_x;
    int32_t  pos_y;
    uint32_t session_id;
    int32_t  vip_unlocked;
} PlayerStateRaw;

static bool is_plausible_live_state(const PlayerStateRaw *st, uint32_t wanted_sid) {
    if (st->magic != PLAYER_STATE_MAGIC) return false;
    if (wanted_sid != 0) {
        if (st->session_id != wanted_sid) return false;
    } else {
        if (st->session_id < 1000u || st->session_id > 1000000u) return false;
    }
    if (st->player_hp < -1000 || st->player_hp > 10000000) return false;
    if (st->ammo < -100 || st->ammo > 1000000) return false;
    if (st->score < -1000 || st->score > 100000000) return false;
    if (st->is_verified != 0 && st->is_verified != 1) return false;
    if (st->vip_unlocked != 0 && st->vip_unlocked != 1) return false;
    return true;
}

int main(int argc, char **argv) {
    const char *ram_file = NULL;
    uint32_t wanted_sid = 0;
    bool do_set_hp = false, do_set_ammo = false, do_set_score = false;
    bool has_expect_hp = false;
    int32_t expect_hp = 0;
    int32_t new_hp = 0, new_ammo = 0, new_score = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--ram-file") == 0 && i + 1 < argc) {
            ram_file = argv[++i];
        } else if (strcmp(argv[i], "--session-id") == 0 && i + 1 < argc) {
            wanted_sid = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--expect-hp") == 0 && i + 1 < argc) {
            has_expect_hp = true;
            expect_hp = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--set-hp") == 0 && i + 1 < argc) {
            do_set_hp = true;
            new_hp = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--set-ammo") == 0 && i + 1 < argc) {
            do_set_ammo = true;
            new_ammo = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--set-score") == 0 && i + 1 < argc) {
            do_set_score = true;
            new_score = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s --ram-file <guest-ram.bin> [--session-id N] [--set-hp N] [--set-ammo N] [--set-score N]\n",
                   argv[0]);
            return 0;
        }
    }

    if (!ram_file) {
        fprintf(stderr, "[dma-sim] ERROR: --ram-file is required.\n");
        return 2;
    }

    bool need_write = do_set_hp || do_set_ammo || do_set_score;
    int fd = open(ram_file, need_write ? O_RDWR : O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "[dma-sim] ERROR: failed to open '%s': %s\n", ram_file, strerror(errno));
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(PlayerStateRaw)) {
        fprintf(stderr, "[dma-sim] ERROR: invalid RAM file size.\n");
        close(fd);
        return 1;
    }

    size_t ram_size = (size_t)st.st_size;
    int prot = need_write ? (PROT_READ | PROT_WRITE) : PROT_READ;
    uint8_t *ram = (uint8_t *)mmap(NULL, ram_size, prot, MAP_SHARED, fd, 0);
    if (ram == MAP_FAILED) {
        fprintf(stderr, "[dma-sim] ERROR: mmap failed: %s\n", strerror(errno));
        close(fd);
        return 1;
    }

    size_t total_magic_hits = 0;
    size_t live_hits = 0;

    /* PlayerState is alignas(64) in virtual memory, so physical page offset is always 64-byte aligned.
     * Scan 8-byte aligned offsets to remain robust even if alignment changes. */
    size_t limit = ram_size - sizeof(PlayerStateRaw);
    for (size_t off = 0; off <= limit; off += 8) {
        uint64_t val = 0;
        memcpy(&val, ram + off, sizeof(val));
        if (val != PLAYER_STATE_MAGIC) {
            continue;
        }
        ++total_magic_hits;

        PlayerStateRaw cur;
        memcpy(&cur, ram + off, sizeof(cur));
        if (!is_plausible_live_state(&cur, wanted_sid)) {
            continue;
        }
        if (has_expect_hp && cur.player_hp != expect_hp) {
            continue;
        }

        ++live_hits;
        printf("[dma-sim] FOUND live PlayerState at GPA=0x%012zx (session=%u hp=%d ammo=%d score=%d verified=%d vip=%d pos=(%d,%d))\n",
               off, cur.session_id, cur.player_hp, cur.ammo, cur.score,
               cur.is_verified, cur.vip_unlocked, cur.pos_x, cur.pos_y);

        if (need_write) {
            PlayerStateRaw updated = cur;
            if (do_set_hp)    updated.player_hp = new_hp;
            if (do_set_ammo)  updated.ammo = new_ammo;
            if (do_set_score) updated.score = new_score;
            memcpy(ram + off, &updated, sizeof(updated));

            /* Flush modified page so QEMU guest immediately observes DMA write */
            size_t page_sz = (size_t)sysconf(_SC_PAGESIZE);
            uintptr_t page_start = ((uintptr_t)(ram + off)) & ~(page_sz - 1);
            msync((void *)page_start, page_sz * 2, MS_SYNC);

            printf("[dma-sim] DMA-WRITE applied at GPA=0x%012zx -> hp=%d ammo=%d score=%d (Ring-0 bypassed!)\n",
                   off, updated.player_hp, updated.ammo, updated.score);
        }
    }

    printf("[dma-sim] Scan complete: ram=%zu MiB | magic_hits=%zu | live_state_hits=%zu\n",
           ram_size / (1024 * 1024), total_magic_hits, live_hits);

    munmap(ram, ram_size);
    close(fd);
    return live_hits > 0 ? 0 : 1;
}
