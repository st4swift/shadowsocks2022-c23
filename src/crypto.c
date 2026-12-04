#include "ss2022/crypto.h"
#include "ss2022/blake3.h"

#include <string.h>

static constexpr char SESSION_SUBKEY_CONTEXT[] = "shadowsocks 2022 session subkey";

static bool nonce_inc_le96(uint8_t nonce[static SS_AEAD_NONCE_LEN]) {
    uint16_t carry = 1U;
    for (size_t i = 0; i < SS_AEAD_NONCE_LEN; ++i) {
        uint16_t sum = (uint16_t)nonce[i] + carry;
        nonce[i] = (uint8_t)(sum & 0xFFU);
        carry = sum >> 8U;
        if (carry == 0U) {
            return true;
        }
    }
    return false;
}

void ss_derive_session_subkey(const uint8_t *psk, size_t psk_len,
                              const uint8_t *salt, size_t salt_len,
                              uint8_t *subkey_out, size_t subkey_len) {
    ss_blake3_hasher_t h;
    ss_blake3_init_derive_key(&h, SESSION_SUBKEY_CONTEXT, sizeof(SESSION_SUBKEY_CONTEXT) - 1);
    ss_blake3_update(&h, psk, psk_len);
    ss_blake3_update(&h, salt, salt_len);
    ss_blake3_finalize(&h, subkey_out, subkey_len);
    ss_blake3_clear(&h);
}

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32U - n));
}

static inline void chacha_qr(uint32_t s[16], size_t a, size_t b, size_t c, size_t d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16U);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12U);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8U);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7U);
}

void ss_hchacha20(const uint8_t key[static 32],
                  const uint8_t nonce16[static 16],
                  uint8_t subkey_out[static 32]) {
    uint32_t s[16] = {
        0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U,
        ss_load_le32(key + 0),  ss_load_le32(key + 4),
        ss_load_le32(key + 8),  ss_load_le32(key + 12),
        ss_load_le32(key + 16), ss_load_le32(key + 20),
        ss_load_le32(key + 24), ss_load_le32(key + 28),
        ss_load_le32(nonce16 + 0),  ss_load_le32(nonce16 + 4),
        ss_load_le32(nonce16 + 8),  ss_load_le32(nonce16 + 12),
    };

    for (size_t i = 0; i < 10; ++i) {
        chacha_qr(s, 0, 4, 8,  12);
        chacha_qr(s, 1, 5, 9,  13);
        chacha_qr(s, 2, 6, 10, 14);
        chacha_qr(s, 3, 7, 11, 15);

        chacha_qr(s, 0, 5, 10, 15);
        chacha_qr(s, 1, 6, 11, 12);
        chacha_qr(s, 2, 7, 8,  13);
        chacha_qr(s, 3, 4, 9,  14);
    }

    for (size_t i = 0; i < 4; ++i) {
        ss_store_le32(subkey_out + i * 4, s[i]);
        ss_store_le32(subkey_out + 16 + i * 4, s[12 + i]);
    }
    ss_memzero(s, sizeof(s));
}

#ifdef __APPLE__
/* ============================================================================
 * macOS Native Zero-External-Dependency Backend
 *   - AES-128/256 ECB via hardware-accelerated CommonCrypto (libSystem)
 *   - Constant-time AES-GCM (NIST SP 800-38D) over CommonCrypto AES
 *   - Constant-time ChaCha20-Poly1305 (RFC 8439) & XChaCha20-Poly1305
 * ============================================================================ */

static void chacha20_block(const uint8_t key[static 32],
                           uint32_t counter,
                           const uint8_t nonce[static 12],
                           uint8_t out[static 64]) {
    uint32_t init[16] = {
        0x61707865U, 0x3320646EU, 0x79622D32U, 0x6B206574U,
        ss_load_le32(key + 0),  ss_load_le32(key + 4),
        ss_load_le32(key + 8),  ss_load_le32(key + 12),
        ss_load_le32(key + 16), ss_load_le32(key + 20),
        ss_load_le32(key + 24), ss_load_le32(key + 28),
        counter,
        ss_load_le32(nonce + 0),
        ss_load_le32(nonce + 4),
        ss_load_le32(nonce + 8),
    };
    uint32_t s[16];
    memcpy(s, init, sizeof(s));

    for (size_t i = 0; i < 10; ++i) {
        chacha_qr(s, 0, 4, 8,  12);
        chacha_qr(s, 1, 5, 9,  13);
        chacha_qr(s, 2, 6, 10, 14);
        chacha_qr(s, 3, 7, 11, 15);

        chacha_qr(s, 0, 5, 10, 15);
        chacha_qr(s, 1, 6, 11, 12);
        chacha_qr(s, 2, 7, 8,  13);
        chacha_qr(s, 3, 4, 9,  14);
    }

    for (size_t i = 0; i < 16; ++i) {
        ss_store_le32(out + i * 4, s[i] + init[i]);
    }
    ss_memzero(s, sizeof(s));
    ss_memzero(init, sizeof(init));
}

static void chacha20_xor(const uint8_t key[static 32],
                         uint32_t counter,
                         const uint8_t nonce[static 12],
                         const uint8_t *in,
                         uint8_t *out,
                         size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, ks);
        size_t take = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < take; ++i) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += take;
    }
    ss_memzero(ks, sizeof(ks));
}

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} poly1305_ctx_t;

static void poly1305_init(poly1305_ctx_t *st, const uint8_t key32[static 32]) {
    uint32_t t0 = ss_load_le32(key32 + 0);
    uint32_t t1 = ss_load_le32(key32 + 4);
    uint32_t t2 = ss_load_le32(key32 + 8);
    uint32_t t3 = ss_load_le32(key32 + 12);

    st->r[0] = t0 & 0x03FFFFFFU;
    st->r[1] = ((t0 >> 26U) | (t1 << 6U)) & 0x03FFFF03U;
    st->r[2] = ((t1 >> 20U) | (t2 << 12U)) & 0x03FFC0FFU;
    st->r[3] = ((t2 >> 14U) | (t3 << 18U)) & 0x03F03FFFU;
    st->r[4] = (t3 >> 8U) & 0x000FFFFFU;

    memset(st->h, 0, sizeof(st->h));
    st->pad[0] = ss_load_le32(key32 + 16);
    st->pad[1] = ss_load_le32(key32 + 20);
    st->pad[2] = ss_load_le32(key32 + 24);
    st->pad[3] = ss_load_le32(key32 + 28);
}

static void poly1305_block(poly1305_ctx_t *st, const uint8_t block[static 16], uint32_t hibit) {
    uint32_t t0 = ss_load_le32(block + 0);
    uint32_t t1 = ss_load_le32(block + 4);
    uint32_t t2 = ss_load_le32(block + 8);
    uint32_t t3 = ss_load_le32(block + 12);

    uint64_t h0 = (uint64_t)st->h[0] + (t0 & 0x03FFFFFFU);
    uint64_t h1 = (uint64_t)st->h[1] + (((t0 >> 26U) | (t1 << 6U)) & 0x03FFFFFFU);
    uint64_t h2 = (uint64_t)st->h[2] + (((t1 >> 20U) | (t2 << 12U)) & 0x03FFFFFFU);
    uint64_t h3 = (uint64_t)st->h[3] + (((t2 >> 14U) | (t3 << 18U)) & 0x03FFFFFFU);
    uint64_t h4 = (uint64_t)st->h[4] + (t3 >> 8U) + hibit;

    uint64_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint64_t s1 = r1 * 5ULL, s2 = r2 * 5ULL, s3 = r3 * 5ULL, s4 = r4 * 5ULL;

    uint64_t d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    uint64_t d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    uint64_t d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    uint64_t d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    uint64_t d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

    uint64_t c = d0 >> 26U; st->h[0] = (uint32_t)(d0 & 0x03FFFFFFULL);
    d1 += c; c = d1 >> 26U; st->h[1] = (uint32_t)(d1 & 0x03FFFFFFULL);
    d2 += c; c = d2 >> 26U; st->h[2] = (uint32_t)(d2 & 0x03FFFFFFULL);
    d3 += c; c = d3 >> 26U; st->h[3] = (uint32_t)(d3 & 0x03FFFFFFULL);
    d4 += c; c = d4 >> 26U; st->h[4] = (uint32_t)(d4 & 0x03FFFFFFULL);
    st->h[0] += (uint32_t)(c * 5ULL);
    c = st->h[0] >> 26U;
    st->h[0] &= 0x03FFFFFFU;
    st->h[1] += (uint32_t)c;
}

static void poly1305_update_padded(poly1305_ctx_t *st, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off + 16 <= len) {
        poly1305_block(st, data + off, 1U << 24U);
        off += 16;
    }
    if (off < len) {
        uint8_t blk[16] = {};
        memcpy(blk, data + off, len - off);
        poly1305_block(st, blk, 1U << 24U);
        ss_memzero(blk, sizeof(blk));
    }
}

static void poly1305_finish(poly1305_ctx_t *st, uint8_t tag[static 16]) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26U; h1 &= 0x03FFFFFFU;
    h2 += c; c = h2 >> 26U; h2 &= 0x03FFFFFFU;
    h3 += c; c = h3 >> 26U; h3 &= 0x03FFFFFFU;
    h4 += c; c = h4 >> 26U; h4 &= 0x03FFFFFFU;
    h0 += c * 5U; c = h0 >> 26U; h0 &= 0x03FFFFFFU;
    h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26U; g0 &= 0x03FFFFFFU;
    uint32_t g1 = h1 + c;  c = g1 >> 26U; g1 &= 0x03FFFFFFU;
    uint32_t g2 = h2 + c;  c = g2 >> 26U; g2 &= 0x03FFFFFFU;
    uint32_t g3 = h3 + c;  c = g3 >> 26U; g3 &= 0x03FFFFFFU;
    uint32_t g4 = h4 + c - (1U << 26U);

    uint32_t mask = (g4 >> 31U) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    uint64_t f0 = ((uint64_t)h0 | ((uint64_t)h1 << 26U)) & 0xFFFFFFFFULL;
    uint64_t f1 = (((uint64_t)h1 >> 6U) | ((uint64_t)h2 << 20U)) & 0xFFFFFFFFULL;
    uint64_t f2 = (((uint64_t)h2 >> 12U) | ((uint64_t)h3 << 14U)) & 0xFFFFFFFFULL;
    uint64_t f3 = (((uint64_t)h3 >> 18U) | ((uint64_t)h4 << 8U)) & 0xFFFFFFFFULL;

    f0 += st->pad[0];
    f1 += st->pad[1] + (f0 >> 32U);
    f2 += st->pad[2] + (f1 >> 32U);
    f3 += st->pad[3] + (f2 >> 32U);

    ss_store_le32(tag + 0,  (uint32_t)f0);
    ss_store_le32(tag + 4,  (uint32_t)f1);
    ss_store_le32(tag + 8,  (uint32_t)f2);
    ss_store_le32(tag + 12, (uint32_t)f3);
    ss_memzero(st, sizeof(*st));
}

static void store_le64(uint8_t *p, uint64_t v) {
    ss_store_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    ss_store_le32(p + 4, (uint32_t)(v >> 32U));
}

static void chacha20_poly1305_mac(const uint8_t key[static 32],
                                  const uint8_t nonce[static 12],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *ct, size_t ct_len,
                                  uint8_t tag[static 16]) {
    uint8_t otk[64];
    chacha20_block(key, 0, nonce, otk);
    poly1305_ctx_t p;
    poly1305_init(&p, otk);
    ss_memzero(otk, sizeof(otk));

    if (aad_len > 0) {
        poly1305_update_padded(&p, aad, aad_len);
    }
    if (ct_len > 0) {
        poly1305_update_padded(&p, ct, ct_len);
    }
    uint8_t lens[16];
    store_le64(lens, (uint64_t)aad_len);
    store_le64(lens + 8, (uint64_t)ct_len);
    poly1305_block(&p, lens, 1U << 24U);
    poly1305_finish(&p, tag);
}

static void gf128_mul(uint8_t x[static 16], const uint8_t h[static 16]) {
    uint64_t z_hi = 0, z_lo = 0;
    uint64_t v_hi = ss_load_be64(h);
    uint64_t v_lo = ss_load_be64(h + 8);

    for (size_t byte = 0; byte < 16; ++byte) {
        uint8_t b = x[byte];
        for (unsigned int bit = 0; bit < 8; ++bit) {
            uint64_t mask = 0ULL - (uint64_t)((b >> (7U - bit)) & 1U);
            z_hi ^= v_hi & mask;
            z_lo ^= v_lo & mask;
            uint64_t lsb = v_lo & 1ULL;
            v_lo = (v_lo >> 1U) | (v_hi << 63U);
            v_hi = (v_hi >> 1U) ^ ((0ULL - lsb) & 0xE100000000000000ULL);
        }
    }
    ss_store_be64(x, z_hi);
    ss_store_be64(x + 8, z_lo);
}

static void ghash_compute(const uint8_t h[static 16],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *ct, size_t ct_len,
                          uint8_t y[static 16]) {
    memset(y, 0, 16);
    size_t off = 0;
    while (off < aad_len) {
        size_t take = (aad_len - off < 16) ? (aad_len - off) : 16;
        for (size_t i = 0; i < take; ++i) {
            y[i] ^= aad[off + i];
        }
        gf128_mul(y, h);
        off += take;
    }
    off = 0;
    while (off < ct_len) {
        size_t take = (ct_len - off < 16) ? (ct_len - off) : 16;
        for (size_t i = 0; i < take; ++i) {
            y[i] ^= ct[off + i];
        }
        gf128_mul(y, h);
        off += take;
    }
    uint8_t len_blk[16];
    ss_store_be64(len_blk, (uint64_t)aad_len * 8ULL);
    ss_store_be64(len_blk + 8, (uint64_t)ct_len * 8ULL);
    for (size_t i = 0; i < 16; ++i) {
        y[i] ^= len_blk[i];
    }
    gf128_mul(y, h);
}

static ss_err_t aes_ecb_cryptor_blocks(CCCryptorRef ref,
                                       const uint8_t *in,
                                       uint8_t *out,
                                       size_t len) {
    size_t moved = 0;
    CCCryptorStatus st = CCCryptorUpdate(ref, in, len, out, len, &moved);
    return (st == kCCSuccess && moved == len) ? SS_OK : SS_ERR_CRYPTO;
}

static ss_err_t aes_gcm_gctr(CCCryptorRef aes_enc,
                             const uint8_t j0[static 16],
                             const uint8_t *in,
                             uint8_t *out,
                             size_t len) {
    if (len == 0) {
        return SS_OK;
    }
    uint32_t ctr = ((uint32_t)j0[12] << 24U) | ((uint32_t)j0[13] << 16U) |
                   ((uint32_t)j0[14] << 8U) | (uint32_t)j0[15];

    uint8_t cb_batch[16 * 64];
    uint8_t ks_batch[16 * 64];
    size_t off = 0;

    while (off < len) {
        size_t rem = len - off;
        size_t blocks = (rem + 15) / 16;
        if (blocks > 64) {
            blocks = 64;
        }
        for (size_t b = 0; b < blocks; ++b) {
            ctr++;
            uint8_t *dst = cb_batch + b * 16;
            memcpy(dst, j0, 12);
            dst[12] = (uint8_t)((ctr >> 24U) & 0xFFU);
            dst[13] = (uint8_t)((ctr >> 16U) & 0xFFU);
            dst[14] = (uint8_t)((ctr >> 8U) & 0xFFU);
            dst[15] = (uint8_t)(ctr & 0xFFU);
        }
        ss_err_t err = aes_ecb_cryptor_blocks(aes_enc, cb_batch, ks_batch, blocks * 16);
        if (err != SS_OK) {
            ss_memzero(ks_batch, sizeof(ks_batch));
            return err;
        }
        size_t take = (rem < blocks * 16) ? rem : (blocks * 16);
        for (size_t i = 0; i < take; ++i) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks_batch[i]);
        }
        off += take;
    }
    ss_memzero(ks_batch, sizeof(ks_batch));
    return SS_OK;
}

ss_err_t ss_aead_stream_init(ss_aead_stream_t *s, ss_cipher_t cipher,
                             const uint8_t *subkey, size_t subkey_len,
                             bool encrypt) {
    if (s == nullptr || subkey == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (cipher == SS_CIPHER_NONE || subkey_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }

    *s = (ss_aead_stream_t){};
    s->cipher = cipher;
    s->encrypt = encrypt;
    s->key_len = subkey_len;
    memcpy(s->key, subkey, subkey_len);

    if (cipher == SS_CIPHER_AES_128_GCM || cipher == SS_CIPHER_AES_256_GCM) {
        CCCryptorStatus st = CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode,
                                             subkey, subkey_len, nullptr, &s->aes_enc);
        if (st != kCCSuccess) {
            ss_memzero(s, sizeof(*s));
            return SS_ERR_CRYPTO;
        }
        uint8_t zero[16] = {};
        if (aes_ecb_cryptor_blocks(s->aes_enc, zero, s->ghash_h, 16) != SS_OK) {
            CCCryptorRelease(s->aes_enc);
            ss_memzero(s, sizeof(*s));
            return SS_ERR_CRYPTO;
        }
    }
    return SS_OK;
}

void ss_aead_stream_free(ss_aead_stream_t *s) {
    if (s == nullptr) {
        return;
    }
    if (s->aes_enc != nullptr) {
        CCCryptorRelease(s->aes_enc);
    }
    ss_memzero(s, sizeof(*s));
}

ss_err_t ss_aead_stream_seal(ss_aead_stream_t *s,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct_out) {
    if (s == nullptr || !s->encrypt || ct_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if ((pt == nullptr && pt_len > 0) || s->exhausted) {
        return SS_ERR_CRYPTO;
    }

    if (s->cipher == SS_CIPHER_AES_128_GCM || s->cipher == SS_CIPHER_AES_256_GCM) {
        if (s->aes_enc == nullptr) {
            return SS_ERR_INVALID_ARG;
        }
        uint8_t j0[16] = {};
        memcpy(j0, s->nonce, 12);
        j0[15] = 1;

        ss_err_t err = aes_gcm_gctr(s->aes_enc, j0, pt, ct_out, pt_len);
        if (err != SS_OK) {
            return err;
        }
        uint8_t s_tag[16];
        ghash_compute(s->ghash_h, nullptr, 0, ct_out, pt_len, s_tag);
        uint8_t e_j0[16];
        err = aes_ecb_cryptor_blocks(s->aes_enc, j0, e_j0, 16);
        if (err != SS_OK) {
            ss_memzero(s_tag, sizeof(s_tag));
            return err;
        }
        for (size_t i = 0; i < 16; ++i) {
            ct_out[pt_len + i] = (uint8_t)(s_tag[i] ^ e_j0[i]);
        }
        ss_memzero(s_tag, sizeof(s_tag));
        ss_memzero(e_j0, sizeof(e_j0));
    } else if (s->cipher == SS_CIPHER_CHACHA20_POLY1305) {
        if (pt_len > 0) {
            chacha20_xor(s->key, 1, s->nonce, pt, ct_out, pt_len);
        }
        chacha20_poly1305_mac(s->key, s->nonce, nullptr, 0, ct_out, pt_len, ct_out + pt_len);
    } else {
        return SS_ERR_UNSUPPORTED;
    }

    if (!nonce_inc_le96(s->nonce)) {
        s->exhausted = true;
    }
    return SS_OK;
}

ss_err_t ss_aead_stream_open(ss_aead_stream_t *s,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t *pt_out) {
    if (s == nullptr || s->encrypt || ct == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ct_len < SS_AEAD_TAG_LEN || s->exhausted) {
        return SS_ERR_AUTH;
    }
    size_t pt_len = ct_len - SS_AEAD_TAG_LEN;
    if (pt_out == nullptr && pt_len > 0) {
        return SS_ERR_INVALID_ARG;
    }

    if (s->cipher == SS_CIPHER_AES_128_GCM || s->cipher == SS_CIPHER_AES_256_GCM) {
        if (s->aes_enc == nullptr) {
            return SS_ERR_INVALID_ARG;
        }
        uint8_t j0[16] = {};
        memcpy(j0, s->nonce, 12);
        j0[15] = 1;

        uint8_t s_tag[16];
        ghash_compute(s->ghash_h, nullptr, 0, ct, pt_len, s_tag);
        uint8_t e_j0[16];
        ss_err_t err = aes_ecb_cryptor_blocks(s->aes_enc, j0, e_j0, 16);
        if (err != SS_OK) {
            ss_memzero(s_tag, sizeof(s_tag));
            return err;
        }
        uint8_t expected[16];
        for (size_t i = 0; i < 16; ++i) {
            expected[i] = (uint8_t)(s_tag[i] ^ e_j0[i]);
        }
        ss_memzero(s_tag, sizeof(s_tag));
        ss_memzero(e_j0, sizeof(e_j0));

        bool valid = ss_consttime_eq(expected, ct + pt_len, 16);
        ss_memzero(expected, sizeof(expected));
        if (!valid) {
            if (pt_len > 0) ss_memzero(pt_out, pt_len);
            return SS_ERR_AUTH;
        }
        err = aes_gcm_gctr(s->aes_enc, j0, ct, pt_out, pt_len);
        if (err != SS_OK) {
            if (pt_len > 0) ss_memzero(pt_out, pt_len);
            return err;
        }
    } else if (s->cipher == SS_CIPHER_CHACHA20_POLY1305) {
        uint8_t expected[16];
        chacha20_poly1305_mac(s->key, s->nonce, nullptr, 0, ct, pt_len, expected);
        bool valid = ss_consttime_eq(expected, ct + pt_len, 16);
        ss_memzero(expected, sizeof(expected));
        if (!valid) {
            if (pt_len > 0) ss_memzero(pt_out, pt_len);
            return SS_ERR_AUTH;
        }
        if (pt_len > 0) {
            chacha20_xor(s->key, 1, s->nonce, ct, pt_out, pt_len);
        }
    } else {
        return SS_ERR_UNSUPPORTED;
    }

    if (!nonce_inc_le96(s->nonce)) {
        s->exhausted = true;
    }
    return SS_OK;
}

ss_err_t ss_aes_ecb_block(const uint8_t *key, size_t key_len,
                          bool encrypt,
                          const uint8_t in[static 16],
                          uint8_t out[static 16]) {
    if (key == nullptr || (key_len != 16 && key_len != 32)) {
        return SS_ERR_INVALID_ARG;
    }
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(encrypt ? kCCEncrypt : kCCDecrypt,
                                 kCCAlgorithmAES, kCCOptionECBMode,
                                 key, key_len, nullptr,
                                 in, 16, out, 16, &moved);
    return (st == kCCSuccess && moved == 16) ? SS_OK : SS_ERR_CRYPTO;
}

ss_err_t ss_xchacha20_poly1305_seal(const uint8_t key[static 32],
                                    const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *pt, size_t pt_len,
                                    uint8_t *ct_out) {
    if ((aad == nullptr && aad_len > 0) || (pt == nullptr && pt_len > 0) || ct_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    uint8_t subkey[32];
    ss_hchacha20(key, nonce, subkey);
    uint8_t ietf_nonce[12] = {};
    memcpy(ietf_nonce + 4, nonce + 16, 8);

    if (pt_len > 0) {
        chacha20_xor(subkey, 1, ietf_nonce, pt, ct_out, pt_len);
    }
    chacha20_poly1305_mac(subkey, ietf_nonce, aad, aad_len, ct_out, pt_len, ct_out + pt_len);

    ss_memzero(subkey, sizeof(subkey));
    ss_memzero(ietf_nonce, sizeof(ietf_nonce));
    return SS_OK;
}

ss_err_t ss_xchacha20_poly1305_open(const uint8_t key[static 32],
                                    const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ct, size_t ct_len,
                                    uint8_t *pt_out) {
    if ((aad == nullptr && aad_len > 0) || ct == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ct_len < SS_AEAD_TAG_LEN) {
        return SS_ERR_AUTH;
    }
    size_t pt_len = ct_len - SS_AEAD_TAG_LEN;
    if (pt_out == nullptr && pt_len > 0) {
        return SS_ERR_INVALID_ARG;
    }

    uint8_t subkey[32];
    ss_hchacha20(key, nonce, subkey);
    uint8_t ietf_nonce[12] = {};
    memcpy(ietf_nonce + 4, nonce + 16, 8);

    uint8_t expected[16];
    chacha20_poly1305_mac(subkey, ietf_nonce, aad, aad_len, ct, pt_len, expected);
    bool valid = ss_consttime_eq(expected, ct + pt_len, 16);
    ss_memzero(expected, sizeof(expected));

    if (!valid) {
        if (pt_len > 0) ss_memzero(pt_out, pt_len);
        ss_memzero(subkey, sizeof(subkey));
        ss_memzero(ietf_nonce, sizeof(ietf_nonce));
        return SS_ERR_AUTH;
    }

    if (pt_len > 0) {
        chacha20_xor(subkey, 1, ietf_nonce, ct, pt_out, pt_len);
    }
    ss_memzero(subkey, sizeof(subkey));
    ss_memzero(ietf_nonce, sizeof(ietf_nonce));
    return SS_OK;
}

#else
/* ============================================================================
 * Linux / OpenSSL 3.x Backend (Debian 13 x86_64)
 * ============================================================================ */

static const EVP_CIPHER *evp_for_cipher(ss_cipher_t cipher) {
    switch (cipher) {
        case SS_CIPHER_AES_128_GCM:       return EVP_aes_128_gcm();
        case SS_CIPHER_AES_256_GCM:       return EVP_aes_256_gcm();
        case SS_CIPHER_CHACHA20_POLY1305: return EVP_chacha20_poly1305();
        case SS_CIPHER_NONE:              return nullptr;
    }
    return nullptr;
}

ss_err_t ss_aead_stream_init(ss_aead_stream_t *s, ss_cipher_t cipher,
                             const uint8_t *subkey, size_t subkey_len,
                             bool encrypt) {
    if (s == nullptr || subkey == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    const EVP_CIPHER *evp = evp_for_cipher(cipher);
    if (evp == nullptr || subkey_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }

    *s = (ss_aead_stream_t){};
    s->evp = EVP_CIPHER_CTX_new();
    if (s->evp == nullptr) {
        return SS_ERR_NOMEM;
    }

    int ok = 0;
    if (encrypt) {
        ok = EVP_EncryptInit_ex(s->evp, evp, nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(s->evp, EVP_CTRL_AEAD_SET_IVLEN, (int)SS_AEAD_NONCE_LEN, nullptr) == 1 &&
             EVP_EncryptInit_ex(s->evp, nullptr, nullptr, subkey, nullptr) == 1;
    } else {
        ok = EVP_DecryptInit_ex(s->evp, evp, nullptr, nullptr, nullptr) == 1 &&
             EVP_CIPHER_CTX_ctrl(s->evp, EVP_CTRL_AEAD_SET_IVLEN, (int)SS_AEAD_NONCE_LEN, nullptr) == 1 &&
             EVP_DecryptInit_ex(s->evp, nullptr, nullptr, subkey, nullptr) == 1;
    }
    if (!ok) {
        EVP_CIPHER_CTX_free(s->evp);
        *s = (ss_aead_stream_t){};
        return SS_ERR_CRYPTO;
    }

    s->cipher = cipher;
    s->encrypt = encrypt;
    return SS_OK;
}

void ss_aead_stream_free(ss_aead_stream_t *s) {
    if (s == nullptr) {
        return;
    }
    if (s->evp != nullptr) {
        EVP_CIPHER_CTX_free(s->evp);
    }
    ss_memzero(s, sizeof(*s));
}

ss_err_t ss_aead_stream_seal(ss_aead_stream_t *s,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *ct_out) {
    if (s == nullptr || s->evp == nullptr || !s->encrypt || ct_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (pt == nullptr && pt_len > 0) {
        return SS_ERR_INVALID_ARG;
    }
    if (s->exhausted || pt_len > (size_t)INT32_MAX) {
        return SS_ERR_CRYPTO;
    }

    if (EVP_EncryptInit_ex(s->evp, nullptr, nullptr, nullptr, s->nonce) != 1) {
        return SS_ERR_CRYPTO;
    }

    int outl = 0;
    if (pt_len > 0) {
        if (EVP_EncryptUpdate(s->evp, ct_out, &outl, pt, (int)pt_len) != 1 || (size_t)outl != pt_len) {
            return SS_ERR_CRYPTO;
        }
    }

    int finl = 0;
    if (EVP_EncryptFinal_ex(s->evp, ct_out + pt_len, &finl) != 1 || finl != 0) {
        return SS_ERR_CRYPTO;
    }

    if (EVP_CIPHER_CTX_ctrl(s->evp, EVP_CTRL_AEAD_GET_TAG, (int)SS_AEAD_TAG_LEN, ct_out + pt_len) != 1) {
        return SS_ERR_CRYPTO;
    }

    if (!nonce_inc_le96(s->nonce)) {
        s->exhausted = true;
    }
    return SS_OK;
}

ss_err_t ss_aead_stream_open(ss_aead_stream_t *s,
                             const uint8_t *ct, size_t ct_len,
                             uint8_t *pt_out) {
    if (s == nullptr || s->evp == nullptr || s->encrypt || ct == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ct_len < SS_AEAD_TAG_LEN || s->exhausted) {
        return SS_ERR_AUTH;
    }
    size_t pt_len = ct_len - SS_AEAD_TAG_LEN;
    if ((pt_out == nullptr && pt_len > 0) || pt_len > (size_t)INT32_MAX) {
        return SS_ERR_INVALID_ARG;
    }

    if (EVP_DecryptInit_ex(s->evp, nullptr, nullptr, nullptr, s->nonce) != 1) {
        return SS_ERR_CRYPTO;
    }

    int outl = 0;
    if (pt_len > 0) {
        if (EVP_DecryptUpdate(s->evp, pt_out, &outl, ct, (int)pt_len) != 1 || (size_t)outl != pt_len) {
            ss_memzero(pt_out, pt_len);
            return SS_ERR_CRYPTO;
        }
    }

    uint8_t tag[SS_AEAD_TAG_LEN];
    memcpy(tag, ct + pt_len, SS_AEAD_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(s->evp, EVP_CTRL_AEAD_SET_TAG, (int)SS_AEAD_TAG_LEN, tag) != 1) {
        if (pt_len > 0) {
            ss_memzero(pt_out, pt_len);
        }
        return SS_ERR_CRYPTO;
    }

    int finl = 0;
    int ret = EVP_DecryptFinal_ex(s->evp, (pt_len > 0) ? (pt_out + pt_len) : tag, &finl);
    ss_memzero(tag, sizeof(tag));
    if (ret != 1 || finl != 0) {
        if (pt_len > 0) {
            ss_memzero(pt_out, pt_len);
        }
        return SS_ERR_AUTH;
    }

    if (!nonce_inc_le96(s->nonce)) {
        s->exhausted = true;
    }
    return SS_OK;
}

ss_err_t ss_aes_ecb_block(const uint8_t *key, size_t key_len,
                          bool encrypt,
                          const uint8_t in[static 16],
                          uint8_t out[static 16]) {
    const EVP_CIPHER *evp = nullptr;
    if (key_len == 16) {
        evp = EVP_aes_128_ecb();
    } else if (key_len == 32) {
        evp = EVP_aes_256_ecb();
    } else {
        return SS_ERR_INVALID_ARG;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        return SS_ERR_NOMEM;
    }

    int ok = 0;
    int outl = 0;
    int finl = 0;
    if (encrypt) {
        ok = EVP_EncryptInit_ex(ctx, evp, nullptr, key, nullptr) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_EncryptUpdate(ctx, out, &outl, in, 16) == 1 &&
             EVP_EncryptFinal_ex(ctx, out + outl, &finl) == 1 &&
             (outl + finl) == 16;
    } else {
        ok = EVP_DecryptInit_ex(ctx, evp, nullptr, key, nullptr) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_DecryptUpdate(ctx, out, &outl, in, 16) == 1 &&
             EVP_DecryptFinal_ex(ctx, out + outl, &finl) == 1 &&
             (outl + finl) == 16;
    }

    EVP_CIPHER_CTX_free(ctx);
    return ok ? SS_OK : SS_ERR_CRYPTO;
}

ss_err_t ss_xchacha20_poly1305_seal(const uint8_t key[static 32],
                                    const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *pt, size_t pt_len,
                                    uint8_t *ct_out) {
    if ((aad == nullptr && aad_len > 0) || (pt == nullptr && pt_len > 0) || ct_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (aad_len > (size_t)INT32_MAX || pt_len > (size_t)INT32_MAX) {
        return SS_ERR_INVALID_ARG;
    }

    uint8_t subkey[32];
    ss_hchacha20(key, nonce, subkey);

    uint8_t ietf_nonce[12] = {};
    memcpy(ietf_nonce + 4, nonce + 16, 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        ss_memzero(subkey, sizeof(subkey));
        return SS_ERR_NOMEM;
    }

    ss_err_t err = SS_ERR_CRYPTO;
    int outl = 0;
    int finl = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, subkey, ietf_nonce) == 1) {
        bool ok = true;
        if (aad_len > 0) {
            ok = EVP_EncryptUpdate(ctx, nullptr, &outl, aad, (int)aad_len) == 1;
        }
        if (ok && pt_len > 0) {
            ok = EVP_EncryptUpdate(ctx, ct_out, &outl, pt, (int)pt_len) == 1 && (size_t)outl == pt_len;
        }
        if (ok &&
            EVP_EncryptFinal_ex(ctx, ct_out + pt_len, &finl) == 1 && finl == 0 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)SS_AEAD_TAG_LEN, ct_out + pt_len) == 1) {
            err = SS_OK;
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    ss_memzero(subkey, sizeof(subkey));
    ss_memzero(ietf_nonce, sizeof(ietf_nonce));
    return err;
}

ss_err_t ss_xchacha20_poly1305_open(const uint8_t key[static 32],
                                    const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                    const uint8_t *aad, size_t aad_len,
                                    const uint8_t *ct, size_t ct_len,
                                    uint8_t *pt_out) {
    if ((aad == nullptr && aad_len > 0) || ct == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (ct_len < SS_AEAD_TAG_LEN) {
        return SS_ERR_AUTH;
    }
    size_t pt_len = ct_len - SS_AEAD_TAG_LEN;
    if ((pt_out == nullptr && pt_len > 0) || aad_len > (size_t)INT32_MAX || pt_len > (size_t)INT32_MAX) {
        return SS_ERR_INVALID_ARG;
    }

    uint8_t subkey[32];
    ss_hchacha20(key, nonce, subkey);

    uint8_t ietf_nonce[12] = {};
    memcpy(ietf_nonce + 4, nonce + 16, 8);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        ss_memzero(subkey, sizeof(subkey));
        return SS_ERR_NOMEM;
    }

    ss_err_t err = SS_ERR_AUTH;
    uint8_t tag[SS_AEAD_TAG_LEN];
    memcpy(tag, ct + pt_len, SS_AEAD_TAG_LEN);

    int outl = 0;
    int finl = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, subkey, ietf_nonce) == 1) {
        bool ok = true;
        if (aad_len > 0) {
            ok = EVP_DecryptUpdate(ctx, nullptr, &outl, aad, (int)aad_len) == 1;
        }
        if (ok && pt_len > 0) {
            ok = EVP_DecryptUpdate(ctx, pt_out, &outl, ct, (int)pt_len) == 1 && (size_t)outl == pt_len;
        }
        if (ok &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)SS_AEAD_TAG_LEN, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, (pt_len > 0) ? (pt_out + pt_len) : tag, &finl) == 1 && finl == 0) {
            err = SS_OK;
        }
    }

    if (err != SS_OK && pt_len > 0) {
        ss_memzero(pt_out, pt_len);
    }
    EVP_CIPHER_CTX_free(ctx);
    ss_memzero(tag, sizeof(tag));
    ss_memzero(subkey, sizeof(subkey));
    ss_memzero(ietf_nonce, sizeof(ietf_nonce));
    return err;
}
#endif /* __APPLE__ */

ss_err_t ss_aead_oneshot_seal(ss_cipher_t cipher,
                              const uint8_t *key, size_t key_len,
                              const uint8_t nonce[static SS_AEAD_NONCE_LEN],
                              const uint8_t *pt, size_t pt_len,
                              uint8_t *ct_out) {
    ss_aead_stream_t s;
    ss_err_t err = ss_aead_stream_init(&s, cipher, key, key_len, true);
    if (err != SS_OK) {
        return err;
    }
    memcpy(s.nonce, nonce, SS_AEAD_NONCE_LEN);
    err = ss_aead_stream_seal(&s, pt, pt_len, ct_out);
    ss_aead_stream_free(&s);
    return err;
}

ss_err_t ss_aead_oneshot_open(ss_cipher_t cipher,
                              const uint8_t *key, size_t key_len,
                              const uint8_t nonce[static SS_AEAD_NONCE_LEN],
                              const uint8_t *ct, size_t ct_len,
                              uint8_t *pt_out) {
    ss_aead_stream_t s;
    ss_err_t err = ss_aead_stream_init(&s, cipher, key, key_len, false);
    if (err != SS_OK) {
        return err;
    }
    memcpy(s.nonce, nonce, SS_AEAD_NONCE_LEN);
    err = ss_aead_stream_open(&s, ct, ct_len, pt_out);
    ss_aead_stream_free(&s);
    return err;
}
