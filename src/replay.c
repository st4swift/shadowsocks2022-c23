#include "ss2022/replay.h"

#include <stdlib.h>
#include <string.h>

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30U;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27U;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31U;
    return x;
}

static uint64_t hash_salt(const ss_salt_filter_t *f, const uint8_t *salt, size_t len) {
    uint64_t h = f->hash_key[0] ^ ((uint64_t)len * 0x9E3779B97F4A7C15ULL);
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)salt[i];
        h *= 0x100000001B3ULL;
    }
    return mix64(h ^ f->hash_key[1]);
}

static size_t next_pow2(size_t v) {
    size_t p = 64;
    while (p < v && p < (SIZE_MAX / 2)) {
        p <<= 1U;
    }
    return p;
}

static ss_err_t salt_table_init(ss_salt_table_t *t, size_t cap) {
    cap = next_pow2(cap);
    t->slots = calloc(cap, sizeof(ss_salt_slot_t));
    if (t->slots == nullptr) {
        return SS_ERR_NOMEM;
    }
    t->cap = cap;
    t->count = 0;
    return SS_OK;
}

static void salt_table_free(ss_salt_table_t *t) {
    if (t->slots != nullptr) {
        ss_memzero(t->slots, t->cap * sizeof(ss_salt_slot_t));
        free(t->slots);
    }
    *t = (ss_salt_table_t){};
}

static void salt_table_clear(ss_salt_table_t *t) {
    if (t->slots != nullptr && t->count > 0) {
        memset(t->slots, 0, t->cap * sizeof(ss_salt_slot_t));
        t->count = 0;
    }
}

static bool salt_table_contains(const ss_salt_filter_t *f, const ss_salt_table_t *t,
                                const uint8_t *salt, size_t salt_len) {
    if (t->slots == nullptr || t->count == 0) {
        return false;
    }
    size_t mask = t->cap - 1;
    size_t idx = (size_t)hash_salt(f, salt, salt_len) & mask;
    for (size_t probe = 0; probe < t->cap; ++probe) {
        const ss_salt_slot_t *s = &t->slots[idx];
        if (!s->occupied) {
            return false;
        }
        if (s->len == salt_len && memcmp(s->salt, salt, salt_len) == 0) {
            return true;
        }
        idx = (idx + 1) & mask;
    }
    return false;
}

static ss_err_t salt_table_grow(const ss_salt_filter_t *f, ss_salt_table_t *t) {
    size_t new_cap = 0;
    if (ckd_mul(&new_cap, t->cap, (size_t)2)) {
        return SS_ERR_NOMEM;
    }
    ss_salt_slot_t *new_slots = calloc(new_cap, sizeof(ss_salt_slot_t));
    if (new_slots == nullptr) {
        return SS_ERR_NOMEM;
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < t->cap; ++i) {
        if (!t->slots[i].occupied) {
            continue;
        }
        size_t idx = (size_t)hash_salt(f, t->slots[i].salt, t->slots[i].len) & mask;
        while (new_slots[idx].occupied) {
            idx = (idx + 1) & mask;
        }
        new_slots[idx] = t->slots[i];
    }
    ss_memzero(t->slots, t->cap * sizeof(ss_salt_slot_t));
    free(t->slots);
    t->slots = new_slots;
    t->cap = new_cap;
    return SS_OK;
}

static ss_err_t salt_table_insert(const ss_salt_filter_t *f, ss_salt_table_t *t,
                                  const uint8_t *salt, size_t salt_len) {
    if ((t->count + 1) * 10 >= t->cap * 7) {
        ss_err_t err = salt_table_grow(f, t);
        if (err != SS_OK) {
            return err;
        }
    }
    size_t mask = t->cap - 1;
    size_t idx = (size_t)hash_salt(f, salt, salt_len) & mask;
    while (t->slots[idx].occupied) {
        if (t->slots[idx].len == salt_len && memcmp(t->slots[idx].salt, salt, salt_len) == 0) {
            return SS_ERR_REPLAY;
        }
        idx = (idx + 1) & mask;
    }
    memcpy(t->slots[idx].salt, salt, salt_len);
    t->slots[idx].len = (uint8_t)salt_len;
    t->slots[idx].occupied = true;
    t->count++;
    return SS_OK;
}

ss_err_t ss_salt_filter_init(ss_salt_filter_t *f,
                             size_t initial_cap,
                             size_t max_entries_per_gen,
                             uint64_t now_ms) {
    if (f == nullptr || max_entries_per_gen == 0) {
        return SS_ERR_INVALID_ARG;
    }
    *f = (ss_salt_filter_t){};
    uint8_t rnd[16];
    ss_err_t err = ss_random_bytes(rnd, sizeof(rnd));
    if (err != SS_OK) {
        return err;
    }
    f->hash_key[0] = ss_load_be64(rnd);
    f->hash_key[1] = ss_load_be64(rnd + 8);
    ss_memzero(rnd, sizeof(rnd));

    err = salt_table_init(&f->gens[0], initial_cap);
    if (err != SS_OK) {
        return err;
    }
    err = salt_table_init(&f->gens[1], initial_cap);
    if (err != SS_OK) {
        salt_table_free(&f->gens[0]);
        return err;
    }
    f->active = 0;
    f->max_entries_per_gen = max_entries_per_gen;
    f->last_rotate_ms = now_ms;
    return SS_OK;
}

void ss_salt_filter_free(ss_salt_filter_t *f) {
    if (f == nullptr) {
        return;
    }
    salt_table_free(&f->gens[0]);
    salt_table_free(&f->gens[1]);
    ss_memzero(f, sizeof(*f));
}

void ss_salt_filter_tick(ss_salt_filter_t *f, uint64_t now_ms) {
    if (f == nullptr) {
        return;
    }
    if (now_ms < f->last_rotate_ms) {
        f->last_rotate_ms = now_ms;
        return;
    }
    uint64_t elapsed = now_ms - f->last_rotate_ms;
    if (elapsed >= SS_SALT_ROTATE_MS * 2ULL) {
        salt_table_clear(&f->gens[0]);
        salt_table_clear(&f->gens[1]);
        f->active = 0;
        f->last_rotate_ms = now_ms;
    } else if (elapsed >= SS_SALT_ROTATE_MS) {
        f->active ^= 1U;
        salt_table_clear(&f->gens[f->active]);
        f->last_rotate_ms = now_ms;
    }
}

bool ss_salt_filter_contains(const ss_salt_filter_t *f,
                             const uint8_t *salt, size_t salt_len) {
    if (f == nullptr || salt == nullptr || salt_len == 0 || salt_len > SS_MAX_SALT_LEN) {
        return false;
    }
    return salt_table_contains(f, &f->gens[0], salt, salt_len) ||
           salt_table_contains(f, &f->gens[1], salt, salt_len);
}

ss_err_t ss_salt_filter_check_and_add(ss_salt_filter_t *f,
                                      const uint8_t *salt, size_t salt_len,
                                      uint64_t now_ms) {
    if (f == nullptr || salt == nullptr || salt_len == 0 || salt_len > SS_MAX_SALT_LEN) {
        return SS_ERR_INVALID_ARG;
    }
    ss_salt_filter_tick(f, now_ms);
    if (ss_salt_filter_contains(f, salt, salt_len)) {
        return SS_ERR_REPLAY;
    }
    ss_salt_table_t *cur = &f->gens[f->active];
    if (cur->count >= f->max_entries_per_gen) {
        return SS_ERR_LIMIT;
    }
    return salt_table_insert(f, cur, salt, salt_len);
}

void ss_replay_window_init(ss_replay_window_t *w) {
    if (w == nullptr) {
        return;
    }
    *w = (ss_replay_window_t){};
}

static bool window_bit_get(const ss_replay_window_t *w, uint64_t diff) {
    size_t word = (size_t)(diff / 64ULL);
    uint64_t bit = 1ULL << (diff % 64ULL);
    return (w->bitmap[word] & bit) != 0ULL;
}

static void window_bit_set(ss_replay_window_t *w, uint64_t diff) {
    size_t word = (size_t)(diff / 64ULL);
    uint64_t bit = 1ULL << (diff % 64ULL);
    w->bitmap[word] |= bit;
}

static void window_shift_left(ss_replay_window_t *w, uint64_t shift) {
    if (shift >= SS_UDP_REPLAY_WINDOW_BITS) {
        memset(w->bitmap, 0, sizeof(w->bitmap));
        return;
    }
    size_t word_shift = (size_t)(shift / 64ULL);
    unsigned int bit_shift = (unsigned int)(shift % 64ULL);

    for (size_t i = SS_UDP_REPLAY_WINDOW_WORDS; i-- > 0;) {
        uint64_t val = 0;
        if (i >= word_shift) {
            val = w->bitmap[i - word_shift] << bit_shift;
            if (bit_shift > 0 && i > word_shift) {
                val |= w->bitmap[i - word_shift - 1] >> (64U - bit_shift);
            }
        }
        w->bitmap[i] = val;
    }
}

bool ss_replay_window_check(const ss_replay_window_t *w, uint64_t packet_id) {
    if (w == nullptr) {
        return false;
    }
    if (!w->initialized) {
        return true;
    }
    if (packet_id > w->max_id) {
        return true;
    }
    uint64_t diff = w->max_id - packet_id;
    if (diff >= SS_UDP_REPLAY_WINDOW_BITS) {
        return false;
    }
    return !window_bit_get(w, diff);
}

bool ss_replay_window_accept(ss_replay_window_t *w, uint64_t packet_id) {
    if (w == nullptr) {
        return false;
    }
    if (!w->initialized) {
        w->initialized = true;
        w->max_id = packet_id;
        memset(w->bitmap, 0, sizeof(w->bitmap));
        w->bitmap[0] = 1ULL;
        return true;
    }
    if (packet_id > w->max_id) {
        uint64_t shift = packet_id - w->max_id;
        window_shift_left(w, shift);
        w->max_id = packet_id;
        w->bitmap[0] |= 1ULL;
        return true;
    }
    uint64_t diff = w->max_id - packet_id;
    if (diff >= SS_UDP_REPLAY_WINDOW_BITS) {
        return false;
    }
    if (window_bit_get(w, diff)) {
        return false;
    }
    window_bit_set(w, diff);
    return true;
}
