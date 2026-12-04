#include "ss2022/json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t depth;
    char *err_buf;
    size_t err_cap;
} json_parser_t;

static void set_err(json_parser_t *p, const char *msg) {
    if (p->err_buf != nullptr && p->err_cap > 0 && p->err_buf[0] == '\0') {
        snprintf(p->err_buf, p->err_cap, "JSON error at byte %zu: %s", p->pos, msg);
    }
}

static void skip_ws(json_parser_t *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static ss_json_t *json_alloc(ss_json_type_t type) {
    ss_json_t *v = calloc(1, sizeof(ss_json_t));
    if (v != nullptr) {
        v->type = type;
    }
    return v;
}

void ss_json_free(ss_json_t *v) {
    if (v == nullptr) {
        return;
    }
    switch (v->type) {
        case SS_JSON_STRING:
            if (v->str.ptr != nullptr) {
                ss_memzero(v->str.ptr, v->str.len);
                free(v->str.ptr);
            }
            break;
        case SS_JSON_ARRAY:
            for (size_t i = 0; i < v->arr.len; ++i) {
                ss_json_free(v->arr.items[i]);
            }
            free(v->arr.items);
            break;
        case SS_JSON_OBJECT:
            for (size_t i = 0; i < v->obj.len; ++i) {
                free(v->obj.entries[i].key);
                ss_json_free(v->obj.entries[i].val);
            }
            free(v->obj.entries);
            break;
        default:
            break;
    }
    free(v);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static ss_err_t parse_raw_string(json_parser_t *p, char **out_str, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        set_err(p, "expected '\"'");
        return SS_ERR_CONFIG;
    }
    p->pos++;

    size_t cap = 64;
    size_t len = 0;
    char *buf = malloc(cap);
    if (buf == nullptr) {
        return SS_ERR_NOMEM;
    }

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            buf[len] = '\0';
            *out_str = buf;
            if (out_len != nullptr) {
                *out_len = len;
            }
            return SS_OK;
        }
        if (c < 0x20U) {
            set_err(p, "unescaped control character in string");
            goto fail;
        }
        if (len + 8 >= cap) {
            size_t new_cap = 0;
            if (ckd_mul(&new_cap, cap, (size_t)2) || new_cap > (1U << 20)) {
                set_err(p, "string too long");
                goto fail;
            }
            char *nb = realloc(buf, new_cap);
            if (nb == nullptr) {
                free(buf);
                return SS_ERR_NOMEM;
            }
            buf = nb;
            cap = new_cap;
        }
        if (c == '\\') {
            if (p->pos >= p->len) {
                set_err(p, "unterminated escape");
                goto fail;
            }
            char esc = p->src[p->pos++];
            switch (esc) {
                case '"':  buf[len++] = '"';  break;
                case '\\': buf[len++] = '\\'; break;
                case '/':  buf[len++] = '/';  break;
                case 'b':  buf[len++] = '\b'; break;
                case 'f':  buf[len++] = '\f'; break;
                case 'n':  buf[len++] = '\n'; break;
                case 'r':  buf[len++] = '\r'; break;
                case 't':  buf[len++] = '\t'; break;
                case 'u': {
                    if (p->pos + 4 > p->len) {
                        set_err(p, "short \\u escape");
                        goto fail;
                    }
                    uint32_t cp = 0;
                    for (size_t i = 0; i < 4; ++i) {
                        int hv = hex_val(p->src[p->pos++]);
                        if (hv < 0) {
                            set_err(p, "invalid hex in \\u escape");
                            goto fail;
                        }
                        cp = (cp << 4U) | (uint32_t)hv;
                    }
                    if (cp == 0 || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                        set_err(p, "unsupported NUL or surrogate codepoint");
                        goto fail;
                    }
                    if (cp < 0x80U) {
                        buf[len++] = (char)cp;
                    } else if (cp < 0x800U) {
                        buf[len++] = (char)(0xC0U | (cp >> 6U));
                        buf[len++] = (char)(0x80U | (cp & 0x3FU));
                    } else {
                        buf[len++] = (char)(0xE0U | (cp >> 12U));
                        buf[len++] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
                        buf[len++] = (char)(0x80U | (cp & 0x3FU));
                    }
                    break;
                }
                default:
                    set_err(p, "invalid escape sequence");
                    goto fail;
            }
        } else {
            buf[len++] = (char)c;
        }
    }

    set_err(p, "unterminated string");
fail:
    ss_memzero(buf, cap);
    free(buf);
    return SS_ERR_CONFIG;
}

static ss_err_t parse_value(json_parser_t *p, ss_json_t **out);

static ss_err_t parse_array(json_parser_t *p, ss_json_t **out) {
    p->pos++; /* '[' */
    skip_ws(p);

    ss_json_t *arr = json_alloc(SS_JSON_ARRAY);
    if (arr == nullptr) {
        return SS_ERR_NOMEM;
    }

    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        *out = arr;
        return SS_OK;
    }

    size_t cap = 8;
    arr->arr.items = calloc(cap, sizeof(ss_json_t *));
    if (arr->arr.items == nullptr) {
        ss_json_free(arr);
        return SS_ERR_NOMEM;
    }

    while (true) {
        skip_ws(p);
        ss_json_t *elem = nullptr;
        ss_err_t err = parse_value(p, &elem);
        if (err != SS_OK) {
            ss_json_free(arr);
            return err;
        }
        if (arr->arr.len >= cap) {
            size_t new_cap = 0;
            if (ckd_mul(&new_cap, cap, (size_t)2)) {
                ss_json_free(elem);
                ss_json_free(arr);
                return SS_ERR_NOMEM;
            }
            ss_json_t **ni = realloc(arr->arr.items, new_cap * sizeof(ss_json_t *));
            if (ni == nullptr) {
                ss_json_free(elem);
                ss_json_free(arr);
                return SS_ERR_NOMEM;
            }
            arr->arr.items = ni;
            cap = new_cap;
        }
        arr->arr.items[arr->arr.len++] = elem;

        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == ']') {
            p->pos++;
            *out = arr;
            return SS_OK;
        }
        set_err(p, "expected ',' or ']' in array");
        ss_json_free(arr);
        return SS_ERR_CONFIG;
    }
}

static ss_err_t parse_object(json_parser_t *p, ss_json_t **out) {
    p->pos++; /* '{' */
    skip_ws(p);

    ss_json_t *obj = json_alloc(SS_JSON_OBJECT);
    if (obj == nullptr) {
        return SS_ERR_NOMEM;
    }

    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        *out = obj;
        return SS_OK;
    }

    size_t cap = 8;
    obj->obj.entries = calloc(cap, sizeof(ss_json_kv_t));
    if (obj->obj.entries == nullptr) {
        ss_json_free(obj);
        return SS_ERR_NOMEM;
    }

    while (true) {
        skip_ws(p);
        char *key = nullptr;
        ss_err_t err = parse_raw_string(p, &key, nullptr);
        if (err != SS_OK) {
            ss_json_free(obj);
            return err;
        }
        skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            set_err(p, "expected ':' after object key");
            ss_json_free(obj);
            return SS_ERR_CONFIG;
        }
        p->pos++;
        skip_ws(p);

        ss_json_t *val = nullptr;
        err = parse_value(p, &val);
        if (err != SS_OK) {
            free(key);
            ss_json_free(obj);
            return err;
        }

        if (obj->obj.len >= cap) {
            size_t new_cap = 0;
            if (ckd_mul(&new_cap, cap, (size_t)2)) {
                free(key);
                ss_json_free(val);
                ss_json_free(obj);
                return SS_ERR_NOMEM;
            }
            ss_json_kv_t *ne = realloc(obj->obj.entries, new_cap * sizeof(ss_json_kv_t));
            if (ne == nullptr) {
                free(key);
                ss_json_free(val);
                ss_json_free(obj);
                return SS_ERR_NOMEM;
            }
            obj->obj.entries = ne;
            cap = new_cap;
        }
        obj->obj.entries[obj->obj.len++] = (ss_json_kv_t){.key = key, .val = val};

        skip_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->pos < p->len && p->src[p->pos] == '}') {
            p->pos++;
            *out = obj;
            return SS_OK;
        }
        set_err(p, "expected ',' or '}' in object");
        ss_json_free(obj);
        return SS_ERR_CONFIG;
    }
}

static ss_err_t parse_number(json_parser_t *p, ss_json_t **out) {
    size_t start = p->pos;
    if (p->src[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
        set_err(p, "invalid number");
        return SS_ERR_CONFIG;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    bool is_float = false;
    if (p->pos < p->len && p->src[p->pos] == '.') {
        is_float = true;
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            set_err(p, "invalid fractional number");
            return SS_ERR_CONFIG;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }
    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        is_float = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            set_err(p, "invalid exponent");
            return SS_ERR_CONFIG;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    size_t nlen = p->pos - start;
    if (nlen >= 64) {
        set_err(p, "number literal too long");
        return SS_ERR_CONFIG;
    }
    char tmp[64];
    memcpy(tmp, p->src + start, nlen);
    tmp[nlen] = '\0';

    errno = 0;
    char *endptr = nullptr;
    if (!is_float) {
        long long val = strtoll(tmp, &endptr, 10);
        if (errno != 0 || endptr != tmp + nlen) {
            set_err(p, "integer overflow");
            return SS_ERR_CONFIG;
        }
        ss_json_t *v = json_alloc(SS_JSON_INT);
        if (v == nullptr) return SS_ERR_NOMEM;
        v->i = (int64_t)val;
        *out = v;
        return SS_OK;
    } else {
        double val = strtod(tmp, &endptr);
        if (errno != 0 || endptr != tmp + nlen) {
            set_err(p, "invalid float");
            return SS_ERR_CONFIG;
        }
        ss_json_t *v = json_alloc(SS_JSON_DOUBLE);
        if (v == nullptr) return SS_ERR_NOMEM;
        v->d = val;
        *out = v;
        return SS_OK;
    }
}

static ss_err_t parse_value(json_parser_t *p, ss_json_t **out) {
    skip_ws(p);
    if (p->pos >= p->len) {
        set_err(p, "unexpected end of input");
        return SS_ERR_CONFIG;
    }
    if (p->depth >= SS_JSON_MAX_DEPTH) {
        set_err(p, "maximum nesting depth exceeded");
        return SS_ERR_CONFIG;
    }

    char c = p->src[p->pos];
    if (c == '{') {
        p->depth++;
        ss_err_t err = parse_object(p, out);
        p->depth--;
        return err;
    }
    if (c == '[') {
        p->depth++;
        ss_err_t err = parse_array(p, out);
        p->depth--;
        return err;
    }
    if (c == '"') {
        char *s = nullptr;
        size_t slen = 0;
        ss_err_t err = parse_raw_string(p, &s, &slen);
        if (err != SS_OK) return err;
        ss_json_t *v = json_alloc(SS_JSON_STRING);
        if (v == nullptr) {
            ss_memzero(s, slen);
            free(s);
            return SS_ERR_NOMEM;
        }
        v->str.ptr = s;
        v->str.len = slen;
        *out = v;
        return SS_OK;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_number(p, out);
    }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        ss_json_t *v = json_alloc(SS_JSON_BOOL);
        if (v == nullptr) return SS_ERR_NOMEM;
        v->b = true;
        *out = v;
        return SS_OK;
    }
    if (p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        ss_json_t *v = json_alloc(SS_JSON_BOOL);
        if (v == nullptr) return SS_ERR_NOMEM;
        v->b = false;
        *out = v;
        return SS_OK;
    }
    if (p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        ss_json_t *v = json_alloc(SS_JSON_NULL);
        if (v == nullptr) return SS_ERR_NOMEM;
        *out = v;
        return SS_OK;
    }

    set_err(p, "unexpected token");
    return SS_ERR_CONFIG;
}

ss_err_t ss_json_parse(const char *input, size_t len,
                       ss_json_t **out, char *err_buf, size_t err_cap) {
    if (input == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = nullptr;
    if (err_buf != nullptr && err_cap > 0) {
        err_buf[0] = '\0';
    }
    json_parser_t p = {
        .src = input,
        .len = len,
        .pos = 0,
        .depth = 0,
        .err_buf = err_buf,
        .err_cap = err_cap,
    };
    ss_json_t *root = nullptr;
    ss_err_t err = parse_value(&p, &root);
    if (err != SS_OK) {
        return err;
    }
    skip_ws(&p);
    if (p.pos != p.len) {
        set_err(&p, "trailing characters after JSON value");
        ss_json_free(root);
        return SS_ERR_CONFIG;
    }
    *out = root;
    return SS_OK;
}

const ss_json_t *ss_json_obj_get(const ss_json_t *obj, const char *key) {
    if (obj == nullptr || obj->type != SS_JSON_OBJECT || key == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < obj->obj.len; ++i) {
        if (strcmp(obj->obj.entries[i].key, key) == 0) {
            return obj->obj.entries[i].val;
        }
    }
    return nullptr;
}
