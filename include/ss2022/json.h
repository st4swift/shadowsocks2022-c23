#ifndef SS2022_JSON_H
#define SS2022_JSON_H

#include "ss2022/common.h"

constexpr size_t SS_JSON_MAX_DEPTH = 32;

typedef enum : uint8_t {
    SS_JSON_NULL = 0,
    SS_JSON_BOOL,
    SS_JSON_INT,
    SS_JSON_DOUBLE,
    SS_JSON_STRING,
    SS_JSON_ARRAY,
    SS_JSON_OBJECT,
} ss_json_type_t;

typedef struct ss_json ss_json_t;

typedef struct {
    char *key;
    ss_json_t *val;
} ss_json_kv_t;

struct ss_json {
    ss_json_type_t type;
    union {
        bool b;
        int64_t i;
        double d;
        struct {
            char *ptr;
            size_t len;
        } str;
        struct {
            ss_json_t **items;
            size_t len;
        } arr;
        struct {
            ss_json_kv_t *entries;
            size_t len;
        } obj;
    };
};

[[nodiscard]] ss_err_t ss_json_parse(const char *input, size_t len,
                                     ss_json_t **out, char *err_buf, size_t err_cap);
void ss_json_free(ss_json_t *v);

[[nodiscard]] const ss_json_t *ss_json_obj_get(const ss_json_t *obj, const char *key);

#endif /* SS2022_JSON_H */
