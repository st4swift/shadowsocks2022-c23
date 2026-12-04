#include "ss2022/blake3.h"

#include <string.h>

static constexpr uint32_t BLAKE3_IV[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
};

static constexpr uint8_t MSG_SCHEDULE[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

enum : uint8_t {
    B3_FLAG_CHUNK_START         = 1U << 0,
    B3_FLAG_CHUNK_END           = 1U << 1,
    B3_FLAG_PARENT              = 1U << 2,
    B3_FLAG_ROOT                = 1U << 3,
    B3_FLAG_KEYED_HASH          = 1U << 4,
    B3_FLAG_DERIVE_KEY_CONTEXT  = 1U << 5,
    B3_FLAG_DERIVE_KEY_MATERIAL = 1U << 6,
};

typedef struct {
    uint32_t input_cv[8];
    uint8_t block[SS_BLAKE3_BLOCK_LEN];
    uint8_t block_len;
    uint64_t counter;
    uint8_t flags;
} b3_output_t;

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline void b3_g(uint32_t state[16], size_t a, size_t b, size_t c, size_t d,
                        uint32_t mx, uint32_t my) {
    state[a] = state[a] + state[b] + mx;
    state[d] = rotr32(state[d] ^ state[a], 16U);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 12U);
    state[a] = state[a] + state[b] + my;
    state[d] = rotr32(state[d] ^ state[a], 8U);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 7U);
}

static void b3_compress(const uint32_t cv[8], const uint8_t block[SS_BLAKE3_BLOCK_LEN],
                        uint8_t block_len, uint64_t counter, uint8_t flags,
                        uint32_t out[16]) {
    uint32_t m[16];
    for (size_t i = 0; i < 16; ++i) {
        m[i] = ss_load_le32(block + i * 4);
    }

    uint32_t state[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        (uint32_t)counter,
        (uint32_t)(counter >> 32U),
        (uint32_t)block_len,
        (uint32_t)flags,
    };

    for (size_t r = 0; r < 7; ++r) {
        const uint8_t *s = MSG_SCHEDULE[r];
        b3_g(state, 0, 4, 8,  12, m[s[0]],  m[s[1]]);
        b3_g(state, 1, 5, 9,  13, m[s[2]],  m[s[3]]);
        b3_g(state, 2, 6, 10, 14, m[s[4]],  m[s[5]]);
        b3_g(state, 3, 7, 11, 15, m[s[6]],  m[s[7]]);

        b3_g(state, 0, 5, 10, 15, m[s[8]],  m[s[9]]);
        b3_g(state, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b3_g(state, 2, 7, 8,  13, m[s[12]], m[s[13]]);
        b3_g(state, 3, 4, 9,  14, m[s[14]], m[s[15]]);
    }

    for (size_t i = 0; i < 8; ++i) {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    memcpy(out, state, sizeof(state));
}

static void b3_words_to_bytes(const uint32_t words[8], uint8_t out[SS_BLAKE3_OUT_LEN]) {
    for (size_t i = 0; i < 8; ++i) {
        ss_store_le32(out + i * 4, words[i]);
    }
}

static void b3_bytes_to_words(const uint8_t bytes[SS_BLAKE3_OUT_LEN], uint32_t out[8]) {
    for (size_t i = 0; i < 8; ++i) {
        out[i] = ss_load_le32(bytes + i * 4);
    }
}

static void b3_chunk_init(ss_blake3_chunk_state_t *c, const uint32_t key[8],
                          uint64_t chunk_counter, uint8_t flags) {
    memcpy(c->cv, key, 8 * sizeof(uint32_t));
    c->chunk_counter = chunk_counter;
    memset(c->buf, 0, sizeof(c->buf));
    c->buf_len = 0;
    c->blocks_compressed = 0;
    c->flags = flags;
}

static size_t b3_chunk_len(const ss_blake3_chunk_state_t *c) {
    return SS_BLAKE3_BLOCK_LEN * (size_t)c->blocks_compressed + (size_t)c->buf_len;
}

static uint8_t b3_chunk_start_flag(const ss_blake3_chunk_state_t *c) {
    return (c->blocks_compressed == 0) ? B3_FLAG_CHUNK_START : 0U;
}

static void b3_chunk_update(ss_blake3_chunk_state_t *c, const uint8_t *input, size_t input_len) {
    while (input_len > 0) {
        if (c->buf_len == SS_BLAKE3_BLOCK_LEN) {
            uint32_t out[16];
            uint8_t block_flags = c->flags | b3_chunk_start_flag(c);
            b3_compress(c->cv, c->buf, SS_BLAKE3_BLOCK_LEN, c->chunk_counter, block_flags, out);
            memcpy(c->cv, out, 8 * sizeof(uint32_t));
            c->blocks_compressed++;
            memset(c->buf, 0, sizeof(c->buf));
            c->buf_len = 0;
        }
        size_t want = SS_BLAKE3_BLOCK_LEN - (size_t)c->buf_len;
        size_t take = (input_len < want) ? input_len : want;
        memcpy(c->buf + c->buf_len, input, take);
        c->buf_len = (uint8_t)(c->buf_len + take);
        input += take;
        input_len -= take;
    }
}

static b3_output_t b3_chunk_output(const ss_blake3_chunk_state_t *c) {
    b3_output_t out = {};
    memcpy(out.input_cv, c->cv, sizeof(out.input_cv));
    memcpy(out.block, c->buf, SS_BLAKE3_BLOCK_LEN);
    out.block_len = c->buf_len;
    out.counter = c->chunk_counter;
    out.flags = c->flags | b3_chunk_start_flag(c) | B3_FLAG_CHUNK_END;
    return out;
}

static void b3_output_chaining_value(const b3_output_t *o, uint8_t cv_out[SS_BLAKE3_OUT_LEN]) {
    uint32_t words[16];
    b3_compress(o->input_cv, o->block, o->block_len, o->counter, o->flags, words);
    b3_words_to_bytes(words, cv_out);
}

static void b3_output_root_bytes(const b3_output_t *o, uint8_t *out, size_t out_len) {
    uint64_t output_block_counter = 0;
    while (out_len > 0) {
        uint32_t words[16];
        b3_compress(o->input_cv, o->block, o->block_len, output_block_counter,
                    o->flags | B3_FLAG_ROOT, words);
        uint8_t block_bytes[64];
        for (size_t i = 0; i < 16; ++i) {
            ss_store_le32(block_bytes + i * 4, words[i]);
        }
        size_t take = (out_len < 64) ? out_len : 64;
        memcpy(out, block_bytes, take);
        ss_memzero(block_bytes, sizeof(block_bytes));
        ss_memzero(words, sizeof(words));
        out += take;
        out_len -= take;
        output_block_counter++;
    }
}

static b3_output_t b3_parent_output(const uint8_t left_cv[SS_BLAKE3_OUT_LEN],
                                    const uint8_t right_cv[SS_BLAKE3_OUT_LEN],
                                    const uint32_t key[8], uint8_t flags) {
    b3_output_t out = {};
    memcpy(out.input_cv, key, sizeof(out.input_cv));
    memcpy(out.block, left_cv, SS_BLAKE3_OUT_LEN);
    memcpy(out.block + SS_BLAKE3_OUT_LEN, right_cv, SS_BLAKE3_OUT_LEN);
    out.block_len = SS_BLAKE3_BLOCK_LEN;
    out.counter = 0;
    out.flags = flags | B3_FLAG_PARENT;
    return out;
}

static void b3_parent_cv(const uint8_t left_cv[SS_BLAKE3_OUT_LEN],
                         const uint8_t right_cv[SS_BLAKE3_OUT_LEN],
                         const uint32_t key[8], uint8_t flags,
                         uint8_t out_cv[SS_BLAKE3_OUT_LEN]) {
    b3_output_t o = b3_parent_output(left_cv, right_cv, key, flags);
    b3_output_chaining_value(&o, out_cv);
}

static void b3_hasher_push_cv(ss_blake3_hasher_t *self, const uint8_t cv[SS_BLAKE3_OUT_LEN]) {
    memcpy(self->cv_stack + (size_t)self->cv_stack_len * SS_BLAKE3_OUT_LEN, cv, SS_BLAKE3_OUT_LEN);
    self->cv_stack_len++;
}

static const uint8_t *b3_hasher_pop_cv(ss_blake3_hasher_t *self) {
    self->cv_stack_len--;
    return self->cv_stack + (size_t)self->cv_stack_len * SS_BLAKE3_OUT_LEN;
}

static void b3_hasher_add_chunk_cv(ss_blake3_hasher_t *self, uint8_t new_cv[SS_BLAKE3_OUT_LEN],
                                   uint64_t total_chunks) {
    while ((total_chunks & 1ULL) == 0ULL) {
        const uint8_t *left = b3_hasher_pop_cv(self);
        uint8_t parent[SS_BLAKE3_OUT_LEN];
        b3_parent_cv(left, new_cv, self->key, self->chunk.flags, parent);
        memcpy(new_cv, parent, SS_BLAKE3_OUT_LEN);
        total_chunks >>= 1U;
    }
    b3_hasher_push_cv(self, new_cv);
}

static void b3_init_internal(ss_blake3_hasher_t *self, const uint32_t key[8], uint8_t flags) {
    *self = (ss_blake3_hasher_t){};
    memcpy(self->key, key, 8 * sizeof(uint32_t));
    b3_chunk_init(&self->chunk, key, 0, flags);
}

void ss_blake3_init(ss_blake3_hasher_t *self) {
    b3_init_internal(self, BLAKE3_IV, 0U);
}

void ss_blake3_init_keyed(ss_blake3_hasher_t *self, const uint8_t key[static SS_BLAKE3_KEY_LEN]) {
    uint32_t key_words[8];
    b3_bytes_to_words(key, key_words);
    b3_init_internal(self, key_words, B3_FLAG_KEYED_HASH);
    ss_memzero(key_words, sizeof(key_words));
}

void ss_blake3_init_derive_key(ss_blake3_hasher_t *self, const char *context, size_t context_len) {
    ss_blake3_hasher_t ctx_hasher;
    b3_init_internal(&ctx_hasher, BLAKE3_IV, B3_FLAG_DERIVE_KEY_CONTEXT);
    ss_blake3_update(&ctx_hasher, (const uint8_t *)context, context_len);
    uint8_t context_key[SS_BLAKE3_KEY_LEN];
    ss_blake3_finalize(&ctx_hasher, context_key, sizeof(context_key));
    ss_blake3_clear(&ctx_hasher);

    uint32_t context_key_words[8];
    b3_bytes_to_words(context_key, context_key_words);
    b3_init_internal(self, context_key_words, B3_FLAG_DERIVE_KEY_MATERIAL);
    ss_memzero(context_key, sizeof(context_key));
    ss_memzero(context_key_words, sizeof(context_key_words));
}

void ss_blake3_update(ss_blake3_hasher_t *self, const uint8_t *input, size_t input_len) {
    while (input_len > 0) {
        if (b3_chunk_len(&self->chunk) == SS_BLAKE3_CHUNK_LEN) {
            b3_output_t chunk_out = b3_chunk_output(&self->chunk);
            uint8_t chunk_cv[SS_BLAKE3_OUT_LEN];
            b3_output_chaining_value(&chunk_out, chunk_cv);
            uint64_t total_chunks = self->chunk.chunk_counter + 1ULL;
            b3_hasher_add_chunk_cv(self, chunk_cv, total_chunks);
            b3_chunk_init(&self->chunk, self->key, total_chunks, self->chunk.flags);
        }

        size_t want = SS_BLAKE3_CHUNK_LEN - b3_chunk_len(&self->chunk);
        size_t take = (input_len < want) ? input_len : want;
        b3_chunk_update(&self->chunk, input, take);
        input += take;
        input_len -= take;
    }
}

void ss_blake3_finalize(const ss_blake3_hasher_t *self, uint8_t *out, size_t out_len) {
    b3_output_t output = b3_chunk_output(&self->chunk);
    size_t parent_nodes_remaining = (size_t)self->cv_stack_len;
    while (parent_nodes_remaining > 0) {
        parent_nodes_remaining--;
        const uint8_t *left_cv = self->cv_stack + parent_nodes_remaining * SS_BLAKE3_OUT_LEN;
        uint8_t right_cv[SS_BLAKE3_OUT_LEN];
        b3_output_chaining_value(&output, right_cv);
        output = b3_parent_output(left_cv, right_cv, self->key, self->chunk.flags);
    }
    b3_output_root_bytes(&output, out, out_len);
}

void ss_blake3_clear(ss_blake3_hasher_t *self) {
    if (self != nullptr) {
        ss_memzero(self, sizeof(*self));
    }
}

void ss_blake3_derive_key(const char *context, size_t context_len,
                          const uint8_t *material, size_t material_len,
                          uint8_t *out, size_t out_len) {
    ss_blake3_hasher_t h;
    ss_blake3_init_derive_key(&h, context, context_len);
    ss_blake3_update(&h, material, material_len);
    ss_blake3_finalize(&h, out, out_len);
    ss_blake3_clear(&h);
}
