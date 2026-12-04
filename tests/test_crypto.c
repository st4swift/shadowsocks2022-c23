#include "ss2022/base64.h"
#include "ss2022/blake3.h"
#include "ss2022/common.h"
#include "ss2022/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(EXIT_FAILURE);                                                  \
        }                                                                        \
    } while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; ++i) {
        unsigned int b = 0;
        CHECK(sscanf(hex + i * 2, "%2x", &b) == 1);
        out[i] = (uint8_t)b;
    }
}

static void test_blake3_vectors(void) {
    /* Empty input */
    uint8_t out[64] = {};
    uint8_t exp[64] = {};
    ss_blake3_hasher_t h;
    ss_blake3_init(&h);
    ss_blake3_finalize(&h, out, 32);
    hex_to_bytes("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", exp, 32);
    CHECK(memcmp(out, exp, 32) == 0);

    /* 1025-byte multi-chunk official vector (input[i] = i % 251) */
    uint8_t input[1025];
    for (size_t i = 0; i < sizeof(input); ++i) {
        input[i] = (uint8_t)(i % 251);
    }

    /* Standard hash (64-byte XOF check) */
    ss_blake3_init(&h);
    ss_blake3_update(&h, input, 300);
    ss_blake3_update(&h, input + 300, sizeof(input) - 300);
    ss_blake3_finalize(&h, out, 64);
    hex_to_bytes("d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
                 "f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bf",
                 exp, 64);
    CHECK(memcmp(out, exp, 64) == 0);

    /* Keyed hash official vector */
    static constexpr char test_key_str[] = "whats the Elvish word for friend";
    static_assert(sizeof(test_key_str) - 1 == 32);
    ss_blake3_init_keyed(&h, (const uint8_t *)test_key_str);
    ss_blake3_update(&h, input, sizeof(input));
    ss_blake3_finalize(&h, out, 64);
    hex_to_bytes("357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"
                 "362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1c",
                 exp, 64);
    CHECK(memcmp(out, exp, 64) == 0);

    /* derive_key official vector */
    static constexpr char ctx[] = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    ss_blake3_derive_key(ctx, sizeof(ctx) - 1, input, sizeof(input), out, 64);
    hex_to_bytes("effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"
                 "5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852",
                 exp, 64);
    CHECK(memcmp(out, exp, 64) == 0);
}

static void test_hchacha20_and_xchacha20_poly1305(void) {
    /* RFC draft-irtf-cfrg-xchacha Section 2.2.1 HChaCha20 test vector */
    uint8_t key[32];
    uint8_t nonce16[16];
    uint8_t subkey[32];
    uint8_t exp_subkey[32];
    hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32);
    hex_to_bytes("000000090000004a0000000031415927", nonce16, 16);
    hex_to_bytes("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc", exp_subkey, 32);

    ss_hchacha20(key, nonce16, subkey);
    CHECK(memcmp(subkey, exp_subkey, 32) == 0);

    /* RFC draft-irtf-cfrg-xchacha Appendix A.3.1 AEAD_XChaCha20_Poly1305 test vector */
    uint8_t aead_key[32];
    uint8_t aead_nonce[24];
    uint8_t aad[12];
    hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", aead_key, 32);
    hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657", aead_nonce, 24);
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad, 12);
    static constexpr char msg[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    size_t msg_len = sizeof(msg) - 1;
    uint8_t ct[256] = {};
    uint8_t pt[256] = {};

    CHECK(ss_xchacha20_poly1305_seal(aead_key, aead_nonce, aad, sizeof(aad),
                                     (const uint8_t *)msg, msg_len, ct) == SS_OK);
    uint8_t exp_ct_prefix[4] = {0xbd, 0x6d, 0x17, 0x9d};
    CHECK(memcmp(ct, exp_ct_prefix, 4) == 0);
    CHECK(ss_xchacha20_poly1305_open(aead_key, aead_nonce, aad, sizeof(aad),
                                     ct, msg_len + SS_AEAD_TAG_LEN, pt) == SS_OK);
    CHECK(memcmp(pt, msg, msg_len) == 0);

    /* Tamper check */
    ct[0] ^= 0x01;
    CHECK(ss_xchacha20_poly1305_open(aead_key, aead_nonce, aad, sizeof(aad),
                                     ct, msg_len + SS_AEAD_TAG_LEN, pt) == SS_ERR_AUTH);
}

static void test_base64(void) {
    uint8_t raw[32];
    for (size_t i = 0; i < sizeof(raw); ++i) {
        raw[i] = (uint8_t)(i * 7 + 3);
    }
    char enc[64] = {};
    size_t enc_len = 0;
    CHECK(ss_base64_encode(raw, 16, enc, sizeof(enc), &enc_len) == SS_OK);
    CHECK(enc_len == 24);
    uint8_t dec[32] = {};
    size_t dec_len = 0;
    CHECK(ss_base64_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == SS_OK);
    CHECK(dec_len == 16 && memcmp(raw, dec, 16) == 0);

    CHECK(ss_base64_encode(raw, 32, enc, sizeof(enc), &enc_len) == SS_OK);
    CHECK(enc_len == 44);
    CHECK(ss_base64_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == SS_OK);
    CHECK(dec_len == 32 && memcmp(raw, dec, 32) == 0);

    /* Reject malformed base64 */
    CHECK(ss_base64_decode("abc", 3, dec, sizeof(dec), &dec_len) != SS_OK);
    CHECK(ss_base64_decode("ab=a", 4, dec, sizeof(dec), &dec_len) != SS_OK);
    CHECK(ss_base64_decode("!!!!", 4, dec, sizeof(dec), &dec_len) != SS_OK);
}

static void test_aead_streams_and_ecb(void) {
    ss_cipher_t ciphers[] = {
        SS_CIPHER_AES_128_GCM,
        SS_CIPHER_AES_256_GCM,
        SS_CIPHER_CHACHA20_POLY1305,
    };
    for (size_t i = 0; i < 3; ++i) {
        ss_cipher_t c = ciphers[i];
        size_t klen = ss_cipher_key_len(c);
        uint8_t psk[SS_MAX_KEY_LEN] = {};
        uint8_t salt[SS_MAX_SALT_LEN] = {};
        uint8_t subkey[SS_MAX_KEY_LEN] = {};
        CHECK(ss_random_bytes(psk, klen) == SS_OK);
        CHECK(ss_random_bytes(salt, klen) == SS_OK);
        ss_derive_session_subkey(psk, klen, salt, klen, subkey, klen);

        ss_aead_stream_t enc, dec;
        CHECK(ss_aead_stream_init(&enc, c, subkey, klen, true) == SS_OK);
        CHECK(ss_aead_stream_init(&dec, c, subkey, klen, false) == SS_OK);

        for (int n = 0; n < 300; ++n) {
            uint8_t msg[32];
            snprintf((char *)msg, sizeof(msg), "chunk-%04d", n);
            uint8_t ct[32 + SS_AEAD_TAG_LEN];
            uint8_t pt[32] = {};
            CHECK(ss_aead_stream_seal(&enc, msg, 10, ct) == SS_OK);
            CHECK(ss_aead_stream_open(&dec, ct, 10 + SS_AEAD_TAG_LEN, pt) == SS_OK);
            CHECK(memcmp(msg, pt, 10) == 0);
        }

        ss_aead_stream_free(&enc);
        ss_aead_stream_free(&dec);

        if (c == SS_CIPHER_AES_128_GCM || c == SS_CIPHER_AES_256_GCM) {
            uint8_t blk[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
            uint8_t enc_blk[16] = {};
            uint8_t dec_blk[16] = {};
            CHECK(ss_aes_ecb_block(psk, klen, true, blk, enc_blk) == SS_OK);
            CHECK(memcmp(blk, enc_blk, 16) != 0);
            CHECK(ss_aes_ecb_block(psk, klen, false, enc_blk, dec_blk) == SS_OK);
            CHECK(memcmp(blk, dec_blk, 16) == 0);
        }
    }
}

static void test_nist_aes_gcm_vectors(void) {
    uint8_t pt[64];
    uint8_t iv[12];
    hex_to_bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                 "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
                 pt, 64);
    hex_to_bytes("cafebabefacedbaddecaf888", iv, 12);

    /* NIST SP 800-38D Test Case 3: AES-128-GCM (64B plaintext, empty AAD) */
    uint8_t k128[16], exp128[80], ct128[80], dec128[64];
    hex_to_bytes("feffe9928665731c6d6a8f9467308308", k128, 16);
    hex_to_bytes("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                 "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
                 "4d5c2af327cd64a62cf35abd2ba6fab4",
                 exp128, 80);
    CHECK(ss_aead_oneshot_seal(SS_CIPHER_AES_128_GCM, k128, 16, iv, pt, 64, ct128) == SS_OK);
    CHECK(memcmp(ct128, exp128, 80) == 0);
    CHECK(ss_aead_oneshot_open(SS_CIPHER_AES_128_GCM, k128, 16, iv, ct128, 80, dec128) == SS_OK);
    CHECK(memcmp(dec128, pt, 64) == 0);

    /* NIST SP 800-38D Test Case 15: AES-256-GCM (64B plaintext, empty AAD) */
    uint8_t k256[32], exp256[80], ct256[80], dec256[64];
    hex_to_bytes("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", k256, 32);
    hex_to_bytes("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                 "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
                 "b094dac5d93471bdec1a502270e3cc6c",
                 exp256, 80);
    CHECK(ss_aead_oneshot_seal(SS_CIPHER_AES_256_GCM, k256, 32, iv, pt, 64, ct256) == SS_OK);
    CHECK(memcmp(ct256, exp256, 80) == 0);
    CHECK(ss_aead_oneshot_open(SS_CIPHER_AES_256_GCM, k256, 32, iv, ct256, 80, dec256) == SS_OK);
    CHECK(memcmp(dec256, pt, 64) == 0);

    /* Tamper check */
    ct256[79] ^= 0x80;
    CHECK(ss_aead_oneshot_open(SS_CIPHER_AES_256_GCM, k256, 32, iv, ct256, 80, dec256) == SS_ERR_AUTH);
}

int main(void) {
    test_blake3_vectors();
    test_nist_aes_gcm_vectors();
    test_hchacha20_and_xchacha20_poly1305();
    test_base64();
    test_aead_streams_and_ecb();
    printf("test_crypto: ALL PASSED\n");
    return EXIT_SUCCESS;
}
