#ifndef SS2022_BLAKE3_H
#define SS2022_BLAKE3_H

#include "ss2022/common.h"

constexpr size_t SS_BLAKE3_OUT_LEN = 32;
constexpr size_t SS_BLAKE3_KEY_LEN = 32;
constexpr size_t SS_BLAKE3_BLOCK_LEN = 64;
constexpr size_t SS_BLAKE3_CHUNK_LEN = 1024;
constexpr size_t SS_BLAKE3_MAX_DEPTH = 54;

typedef struct {
    uint32_t cv[8];
    uint64_t chunk_counter;
    uint8_t buf[SS_BLAKE3_BLOCK_LEN];
    uint8_t buf_len;
    uint8_t blocks_compressed;
    uint8_t flags;
} ss_blake3_chunk_state_t;

typedef struct {
    uint32_t key[8];
    ss_blake3_chunk_state_t chunk;
    uint8_t cv_stack_len;
    uint8_t cv_stack[(SS_BLAKE3_MAX_DEPTH + 1) * SS_BLAKE3_OUT_LEN];
} ss_blake3_hasher_t;

void ss_blake3_init(ss_blake3_hasher_t *self);
void ss_blake3_init_keyed(ss_blake3_hasher_t *self, const uint8_t key[static SS_BLAKE3_KEY_LEN]);
void ss_blake3_init_derive_key(ss_blake3_hasher_t *self, const char *context, size_t context_len);
void ss_blake3_update(ss_blake3_hasher_t *self, const uint8_t *input, size_t input_len);
void ss_blake3_finalize(const ss_blake3_hasher_t *self, uint8_t *out, size_t out_len);
void ss_blake3_clear(ss_blake3_hasher_t *self);

void ss_blake3_derive_key(const char *context, size_t context_len,
                          const uint8_t *material, size_t material_len,
                          uint8_t *out, size_t out_len);

#endif /* SS2022_BLAKE3_H */
