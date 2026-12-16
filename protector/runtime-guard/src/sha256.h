#ifndef AEGIS_SHA256_H
#define AEGIS_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} AegisSha256Ctx;

void aegis_sha256_init(AegisSha256Ctx *ctx);
void aegis_sha256_update(AegisSha256Ctx *ctx, const uint8_t *data, size_t len);
void aegis_sha256_final(AegisSha256Ctx *ctx, uint8_t hash[32]);
void aegis_sha256_oneshot(const uint8_t *data, size_t len, uint8_t hash[32]);

#endif /* AEGIS_SHA256_H */
