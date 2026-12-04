#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define __STDC_WANT_LIB_EXT1__ 1
#endif

#include "ss2022/common.h"

#ifdef __APPLE__
#include <CommonCrypto/CommonRandom.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#else
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <string.h>
#include <time.h>
#endif

const char *ss_err_str(ss_err_t err) {
    switch (err) {
        case SS_OK:              return "ok";
        case SS_ERR_INVALID_ARG: return "invalid argument";
        case SS_ERR_NOMEM:       return "out of memory";
        case SS_ERR_BOUNDS:      return "buffer bounds exceeded";
        case SS_ERR_CRYPTO:      return "cryptographic error";
        case SS_ERR_AUTH:        return "authentication failed";
        case SS_ERR_PROTOCOL:    return "protocol violation";
        case SS_ERR_TIMESTAMP:   return "timestamp out of range";
        case SS_ERR_REPLAY:      return "replay detected";
        case SS_ERR_PADDING:     return "invalid padding";
        case SS_ERR_CONFIG:      return "configuration error";
        case SS_ERR_IO:          return "i/o error";
        case SS_ERR_AGAIN:       return "would block";
        case SS_ERR_EOF:         return "end of stream";
        case SS_ERR_LIMIT:       return "resource limit reached";
        case SS_ERR_UNSUPPORTED: return "unsupported operation";
    }
    return "unknown error";
}

const char *ss_cipher_name(ss_cipher_t cipher) {
    switch (cipher) {
        case SS_CIPHER_AES_128_GCM:       return "2022-blake3-aes-128-gcm";
        case SS_CIPHER_AES_256_GCM:       return "2022-blake3-aes-256-gcm";
        case SS_CIPHER_CHACHA20_POLY1305: return "2022-blake3-chacha20-poly1305";
        case SS_CIPHER_NONE:              return "none";
    }
    return "unknown";
}

ss_cipher_t ss_cipher_from_name(const char *name) {
    if (name == nullptr) {
        return SS_CIPHER_NONE;
    }
    if (strcmp(name, "2022-blake3-aes-128-gcm") == 0) {
        return SS_CIPHER_AES_128_GCM;
    }
    if (strcmp(name, "2022-blake3-aes-256-gcm") == 0) {
        return SS_CIPHER_AES_256_GCM;
    }
    if (strcmp(name, "2022-blake3-chacha20-poly1305") == 0) {
        return SS_CIPHER_CHACHA20_POLY1305;
    }
    return SS_CIPHER_NONE;
}

size_t ss_cipher_key_len(ss_cipher_t cipher) {
    switch (cipher) {
        case SS_CIPHER_AES_128_GCM:       return 16;
        case SS_CIPHER_AES_256_GCM:       return 32;
        case SS_CIPHER_CHACHA20_POLY1305: return 32;
        case SS_CIPHER_NONE:              return 0;
    }
    return 0;
}

size_t ss_cipher_salt_len(ss_cipher_t cipher) {
    return ss_cipher_key_len(cipher);
}

void ss_memzero(void *ptr, size_t len) {
    if (ptr == nullptr || len == 0) {
        return;
    }
#ifdef __APPLE__
    (void)memset_s(ptr, len, 0, len);
#else
    OPENSSL_cleanse(ptr, len);
#endif
}

bool ss_consttime_eq(const void *a, const void *b, size_t len) {
    if (len == 0) {
        return true;
    }
    if (a == nullptr || b == nullptr) {
        return false;
    }
#ifdef __APPLE__
    const volatile uint8_t *pa = a;
    const volatile uint8_t *pb = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
#else
    return CRYPTO_memcmp(a, b, len) == 0;
#endif
}

ss_err_t ss_random_bytes(uint8_t *out, size_t len) {
    if (out == nullptr && len > 0) {
        return SS_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return SS_OK;
    }
#ifdef __APPLE__
    if (CCRandomGenerateBytes(out, len) != kCCSuccess) {
        return SS_ERR_CRYPTO;
    }
    return SS_OK;
#else
    if (len > (size_t)INT32_MAX) {
        return SS_ERR_INVALID_ARG;
    }
    if (RAND_bytes(out, (int)len) != 1) {
        return SS_ERR_CRYPTO;
    }
    return SS_OK;
#endif
}

int64_t ss_unix_time_sec(void) {
    struct timespec ts = {};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return (int64_t)time(nullptr);
    }
    return (int64_t)ts.tv_sec;
}

uint64_t ss_monotonic_ms(void) {
    struct timespec ts = {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1'000'000ULL;
}
