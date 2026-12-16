#pragma once

#include <cstdint>

namespace aegis {

// Recognizable magic signature ("AEGIS_ST") placed at the start of PlayerState
// so Phase 0 memory scanners (/proc/<pid>/mem) can locate the struct dynamically
// just like Cheat Engine, without relying on debug symbols.
constexpr uint64_t PLAYER_STATE_MAGIC = 0x54535F5349474541ULL; // ASCII "AEGIS_ST" in little-endian

struct alignas(64) PlayerState {
    uint64_t magic;
    int32_t  player_hp;
    int32_t  ammo;
    int32_t  score;
    int32_t  is_verified;
    int32_t  pos_x;
    int32_t  pos_y;
    uint32_t session_id;
    int32_t  vip_unlocked;
};

} // namespace aegis
