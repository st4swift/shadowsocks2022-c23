#ifndef SS2022_REPLAY_H
#define SS2022_REPLAY_H

#include "ss2022/common.h"

constexpr uint64_t SS_SALT_ROTATE_MS = 30'000ULL;
constexpr size_t SS_UDP_REPLAY_WINDOW_BITS = 2048;
constexpr size_t SS_UDP_REPLAY_WINDOW_WORDS = SS_UDP_REPLAY_WINDOW_BITS / 64;

typedef struct {
    uint8_t salt[SS_MAX_SALT_LEN];
    uint8_t len;
    bool occupied;
} ss_salt_slot_t;

typedef struct {
    ss_salt_slot_t *slots;
    size_t cap;
    size_t count;
} ss_salt_table_t;

typedef struct {
    ss_salt_table_t gens[2];
    size_t active;
    size_t max_entries_per_gen;
    uint64_t last_rotate_ms;
    uint64_t hash_key[2];
} ss_salt_filter_t;

typedef struct {
    bool initialized;
    uint64_t max_id;
    uint64_t bitmap[SS_UDP_REPLAY_WINDOW_WORDS];
} ss_replay_window_t;

[[nodiscard]] ss_err_t ss_salt_filter_init(ss_salt_filter_t *f,
                                           size_t initial_cap,
                                           size_t max_entries_per_gen,
                                           uint64_t now_ms);
void ss_salt_filter_free(ss_salt_filter_t *f);
void ss_salt_filter_tick(ss_salt_filter_t *f, uint64_t now_ms);
[[nodiscard]] bool ss_salt_filter_contains(const ss_salt_filter_t *f,
                                           const uint8_t *salt, size_t salt_len);
[[nodiscard]] ss_err_t ss_salt_filter_check_and_add(ss_salt_filter_t *f,
                                                    const uint8_t *salt, size_t salt_len,
                                                    uint64_t now_ms);

void ss_replay_window_init(ss_replay_window_t *w);
[[nodiscard]] bool ss_replay_window_check(const ss_replay_window_t *w, uint64_t packet_id);
[[nodiscard]] bool ss_replay_window_accept(ss_replay_window_t *w, uint64_t packet_id);

#endif /* SS2022_REPLAY_H */
