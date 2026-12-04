#ifndef SS2022_COMMON_H
#define SS2022_COMMON_H

#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>

static_assert(__STDC_VERSION__ > 201710L, "C23 compiler is required (-std=c23)");

constexpr size_t SS_MAX_KEY_LEN = 32;
constexpr size_t SS_MAX_SALT_LEN = 32;
constexpr size_t SS_AEAD_TAG_LEN = 16;
constexpr size_t SS_AEAD_NONCE_LEN = 12;
constexpr size_t SS_XCHACHA_NONCE_LEN = 24;
constexpr size_t SS_UDP_SEPARATE_HDR_LEN = 16;
constexpr size_t SS_UDP_SESSION_ID_LEN = 8;
constexpr size_t SS_MAX_PADDING_LEN = 900;
constexpr size_t SS_MAX_CHUNK_LEN = 65535;
constexpr int64_t SS_MAX_TIMESTAMP_DIFF_SEC = 30;
constexpr size_t SS_MAX_DOMAIN_LEN = 255;
constexpr size_t SS_MAX_UDP_PACKET_LEN = 65507;

typedef enum : int32_t {
    SS_OK = 0,
    SS_ERR_INVALID_ARG = -1,
    SS_ERR_NOMEM = -2,
    SS_ERR_BOUNDS = -3,
    SS_ERR_CRYPTO = -4,
    SS_ERR_AUTH = -5,
    SS_ERR_PROTOCOL = -6,
    SS_ERR_TIMESTAMP = -7,
    SS_ERR_REPLAY = -8,
    SS_ERR_PADDING = -9,
    SS_ERR_CONFIG = -10,
    SS_ERR_IO = -11,
    SS_ERR_AGAIN = -12,
    SS_ERR_EOF = -13,
    SS_ERR_LIMIT = -14,
    SS_ERR_UNSUPPORTED = -15,
} ss_err_t;

typedef enum : uint8_t {
    SS_CIPHER_NONE = 0,
    SS_CIPHER_AES_128_GCM = 1,
    SS_CIPHER_AES_256_GCM = 2,
    SS_CIPHER_CHACHA20_POLY1305 = 3,
} ss_cipher_t;

typedef enum : uint8_t {
    SS_MODE_TCP_ONLY = 1,
    SS_MODE_UDP_ONLY = 2,
    SS_MODE_TCP_AND_UDP = 3,
} ss_mode_t;

[[nodiscard]] const char *ss_err_str(ss_err_t err);
[[nodiscard]] const char *ss_cipher_name(ss_cipher_t cipher);
[[nodiscard]] ss_cipher_t ss_cipher_from_name(const char *name);
[[nodiscard]] size_t ss_cipher_key_len(ss_cipher_t cipher);
[[nodiscard]] size_t ss_cipher_salt_len(ss_cipher_t cipher);

void ss_memzero(void *ptr, size_t len);
[[nodiscard]] bool ss_consttime_eq(const void *a, const void *b, size_t len);
[[nodiscard]] ss_err_t ss_random_bytes(uint8_t *out, size_t len);

[[nodiscard]] int64_t ss_unix_time_sec(void);
[[nodiscard]] uint64_t ss_monotonic_ms(void);

static inline uint16_t ss_load_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static inline uint32_t ss_load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline uint64_t ss_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56U) |
           ((uint64_t)p[1] << 48U) |
           ((uint64_t)p[2] << 40U) |
           ((uint64_t)p[3] << 32U) |
           ((uint64_t)p[4] << 24U) |
           ((uint64_t)p[5] << 16U) |
           ((uint64_t)p[6] << 8U) |
           ((uint64_t)p[7]);
}

static inline void ss_store_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8U) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void ss_store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static inline void ss_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56U) & 0xFFU);
    p[1] = (uint8_t)((v >> 48U) & 0xFFU);
    p[2] = (uint8_t)((v >> 40U) & 0xFFU);
    p[3] = (uint8_t)((v >> 32U) & 0xFFU);
    p[4] = (uint8_t)((v >> 24U) & 0xFFU);
    p[5] = (uint8_t)((v >> 16U) & 0xFFU);
    p[6] = (uint8_t)((v >> 8U) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

#endif /* SS2022_COMMON_H */
