#ifndef SS2022_BUFFER_H
#define SS2022_BUFFER_H

#include "ss2022/common.h"

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} ss_reader_t;

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t pos;
} ss_writer_t;

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t head;
    size_t tail;
} ss_bytebuf_t;

static inline ss_reader_t ss_reader_init(const uint8_t *data, size_t len) {
    return (ss_reader_t){.data = data, .len = len, .pos = 0};
}

static inline size_t ss_reader_remaining(const ss_reader_t *r) {
    return (r->pos <= r->len) ? (r->len - r->pos) : 0;
}

[[nodiscard]] ss_err_t ss_read_u8(ss_reader_t *r, uint8_t *out);
[[nodiscard]] ss_err_t ss_read_u16be(ss_reader_t *r, uint16_t *out);
[[nodiscard]] ss_err_t ss_read_u64be(ss_reader_t *r, uint64_t *out);
[[nodiscard]] ss_err_t ss_read_bytes(ss_reader_t *r, uint8_t *out, size_t n);
[[nodiscard]] ss_err_t ss_read_slice(ss_reader_t *r, const uint8_t **out, size_t n);
[[nodiscard]] ss_err_t ss_read_skip(ss_reader_t *r, size_t n);

static inline ss_writer_t ss_writer_init(uint8_t *data, size_t cap) {
    return (ss_writer_t){.data = data, .cap = cap, .pos = 0};
}

static inline size_t ss_writer_remaining(const ss_writer_t *w) {
    return (w->pos <= w->cap) ? (w->cap - w->pos) : 0;
}

[[nodiscard]] ss_err_t ss_write_u8(ss_writer_t *w, uint8_t v);
[[nodiscard]] ss_err_t ss_write_u16be(ss_writer_t *w, uint16_t v);
[[nodiscard]] ss_err_t ss_write_u64be(ss_writer_t *w, uint64_t v);
[[nodiscard]] ss_err_t ss_write_bytes(ss_writer_t *w, const uint8_t *src, size_t n);
[[nodiscard]] ss_err_t ss_write_zeros(ss_writer_t *w, size_t n);

[[nodiscard]] ss_err_t ss_bytebuf_init(ss_bytebuf_t *b, size_t initial_cap);
void ss_bytebuf_free(ss_bytebuf_t *b);
void ss_bytebuf_reset(ss_bytebuf_t *b);

static inline size_t ss_bytebuf_len(const ss_bytebuf_t *b) {
    return b->tail - b->head;
}

static inline const uint8_t *ss_bytebuf_read_ptr(const ss_bytebuf_t *b) {
    return b->data + b->head;
}

static inline uint8_t *ss_bytebuf_write_ptr(ss_bytebuf_t *b) {
    return b->data + b->tail;
}

static inline size_t ss_bytebuf_writable(const ss_bytebuf_t *b) {
    return b->cap - b->tail;
}

void ss_bytebuf_compact(ss_bytebuf_t *b);
void ss_bytebuf_consume(ss_bytebuf_t *b, size_t n);
[[nodiscard]] ss_err_t ss_bytebuf_reserve(ss_bytebuf_t *b, size_t extra, size_t max_cap);
[[nodiscard]] ss_err_t ss_bytebuf_append(ss_bytebuf_t *b, const uint8_t *src, size_t n, size_t max_cap);

#endif /* SS2022_BUFFER_H */
