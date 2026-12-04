#include "ss2022/buffer.h"

#include <stdlib.h>
#include <string.h>

ss_err_t ss_read_u8(ss_reader_t *r, uint8_t *out) {
    if (r == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < 1) {
        return SS_ERR_BOUNDS;
    }
    *out = r->data[r->pos++];
    return SS_OK;
}

ss_err_t ss_read_u16be(ss_reader_t *r, uint16_t *out) {
    if (r == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < 2) {
        return SS_ERR_BOUNDS;
    }
    *out = ss_load_be16(r->data + r->pos);
    r->pos += 2;
    return SS_OK;
}

ss_err_t ss_read_u64be(ss_reader_t *r, uint64_t *out) {
    if (r == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < 8) {
        return SS_ERR_BOUNDS;
    }
    *out = ss_load_be64(r->data + r->pos);
    r->pos += 8;
    return SS_OK;
}

ss_err_t ss_read_bytes(ss_reader_t *r, uint8_t *out, size_t n) {
    if (r == nullptr || (out == nullptr && n > 0)) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < n) {
        return SS_ERR_BOUNDS;
    }
    if (n > 0) {
        memcpy(out, r->data + r->pos, n);
        r->pos += n;
    }
    return SS_OK;
}

ss_err_t ss_read_slice(ss_reader_t *r, const uint8_t **out, size_t n) {
    if (r == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < n) {
        return SS_ERR_BOUNDS;
    }
    *out = r->data + r->pos;
    r->pos += n;
    return SS_OK;
}

ss_err_t ss_read_skip(ss_reader_t *r, size_t n) {
    if (r == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_reader_remaining(r) < n) {
        return SS_ERR_BOUNDS;
    }
    r->pos += n;
    return SS_OK;
}

ss_err_t ss_write_u8(ss_writer_t *w, uint8_t v) {
    if (w == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_writer_remaining(w) < 1) {
        return SS_ERR_BOUNDS;
    }
    w->data[w->pos++] = v;
    return SS_OK;
}

ss_err_t ss_write_u16be(ss_writer_t *w, uint16_t v) {
    if (w == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_writer_remaining(w) < 2) {
        return SS_ERR_BOUNDS;
    }
    ss_store_be16(w->data + w->pos, v);
    w->pos += 2;
    return SS_OK;
}

ss_err_t ss_write_u64be(ss_writer_t *w, uint64_t v) {
    if (w == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_writer_remaining(w) < 8) {
        return SS_ERR_BOUNDS;
    }
    ss_store_be64(w->data + w->pos, v);
    w->pos += 8;
    return SS_OK;
}

ss_err_t ss_write_bytes(ss_writer_t *w, const uint8_t *src, size_t n) {
    if (w == nullptr || (src == nullptr && n > 0)) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_writer_remaining(w) < n) {
        return SS_ERR_BOUNDS;
    }
    if (n > 0) {
        memcpy(w->data + w->pos, src, n);
        w->pos += n;
    }
    return SS_OK;
}

ss_err_t ss_write_zeros(ss_writer_t *w, size_t n) {
    if (w == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_writer_remaining(w) < n) {
        return SS_ERR_BOUNDS;
    }
    if (n > 0) {
        memset(w->data + w->pos, 0, n);
        w->pos += n;
    }
    return SS_OK;
}

ss_err_t ss_bytebuf_init(ss_bytebuf_t *b, size_t initial_cap) {
    if (b == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *b = (ss_bytebuf_t){};
    if (initial_cap == 0) {
        return SS_OK;
    }
    b->data = malloc(initial_cap);
    if (b->data == nullptr) {
        return SS_ERR_NOMEM;
    }
    b->cap = initial_cap;
    return SS_OK;
}

void ss_bytebuf_free(ss_bytebuf_t *b) {
    if (b == nullptr) {
        return;
    }
    if (b->data != nullptr) {
        ss_memzero(b->data, b->cap);
        free(b->data);
    }
    *b = (ss_bytebuf_t){};
}

void ss_bytebuf_reset(ss_bytebuf_t *b) {
    if (b == nullptr) {
        return;
    }
    b->head = 0;
    b->tail = 0;
}

void ss_bytebuf_compact(ss_bytebuf_t *b) {
    if (b == nullptr || b->head == 0) {
        return;
    }
    size_t len = ss_bytebuf_len(b);
    if (len == 0) {
        b->head = 0;
        b->tail = 0;
        return;
    }
    memmove(b->data, b->data + b->head, len);
    b->head = 0;
    b->tail = len;
}

void ss_bytebuf_consume(ss_bytebuf_t *b, size_t n) {
    if (b == nullptr) {
        return;
    }
    size_t len = ss_bytebuf_len(b);
    if (n >= len) {
        b->head = 0;
        b->tail = 0;
    } else {
        b->head += n;
        if (b->head >= b->cap / 2) {
            ss_bytebuf_compact(b);
        }
    }
}

ss_err_t ss_bytebuf_reserve(ss_bytebuf_t *b, size_t extra, size_t max_cap) {
    if (b == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ss_bytebuf_writable(b) >= extra) {
        return SS_OK;
    }
    ss_bytebuf_compact(b);
    if (ss_bytebuf_writable(b) >= extra) {
        return SS_OK;
    }

    size_t cur_len = ss_bytebuf_len(b);
    size_t needed = 0;
    if (ckd_add(&needed, cur_len, extra) || needed > max_cap) {
        return SS_ERR_LIMIT;
    }

    size_t new_cap = (b->cap == 0) ? 4096 : b->cap;
    while (new_cap < needed) {
        if (ckd_mul(&new_cap, new_cap, (size_t)2) || new_cap > max_cap) {
            new_cap = max_cap;
            break;
        }
    }
    if (new_cap < needed) {
        return SS_ERR_LIMIT;
    }

    uint8_t *new_data = malloc(new_cap);
    if (new_data == nullptr) {
        return SS_ERR_NOMEM;
    }
    if (cur_len > 0 && b->data != nullptr) {
        memcpy(new_data, b->data + b->head, cur_len);
    }
    if (b->data != nullptr) {
        ss_memzero(b->data, b->cap);
        free(b->data);
    }
    b->data = new_data;
    b->cap = new_cap;
    b->head = 0;
    b->tail = cur_len;
    return SS_OK;
}

ss_err_t ss_bytebuf_append(ss_bytebuf_t *b, const uint8_t *src, size_t n, size_t max_cap) {
    if (b == nullptr || (src == nullptr && n > 0)) {
        return SS_ERR_INVALID_ARG;
    }
    if (n == 0) {
        return SS_OK;
    }
    ss_err_t err = ss_bytebuf_reserve(b, n, max_cap);
    if (err != SS_OK) {
        return err;
    }
    memcpy(b->data + b->tail, src, n);
    b->tail += n;
    return SS_OK;
}
