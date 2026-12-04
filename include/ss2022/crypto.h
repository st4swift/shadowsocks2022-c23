#ifndef SS2022_CRYPTO_H
#define SS2022_CRYPTO_H

#include "ss2022/common.h"

#ifdef __APPLE__
#include <CommonCrypto/CommonCryptor.h>
#else
#include <openssl/evp.h>
#endif

typedef struct {
    ss_cipher_t cipher;
#ifdef __APPLE__
    CCCryptorRef aes_enc;
    uint8_t key[SS_MAX_KEY_LEN];
    size_t key_len;
    uint8_t ghash_h[16];
#else
    EVP_CIPHER_CTX *evp;
#endif
    uint8_t nonce[SS_AEAD_NONCE_LEN];
    bool encrypt;
    bool exhausted;
} ss_aead_stream_t;

void ss_derive_session_subkey(const uint8_t *psk, size_t psk_len,
                              const uint8_t *salt, size_t salt_len,
                              uint8_t *subkey_out, size_t subkey_len);

[[nodiscard]] ss_err_t ss_aead_stream_init(ss_aead_stream_t *s, ss_cipher_t cipher,
                                           const uint8_t *subkey, size_t subkey_len,
                                           bool encrypt);
void ss_aead_stream_free(ss_aead_stream_t *s);

[[nodiscard]] ss_err_t ss_aead_stream_seal(ss_aead_stream_t *s,
                                           const uint8_t *pt, size_t pt_len,
                                           uint8_t *ct_out);

[[nodiscard]] ss_err_t ss_aead_stream_open(ss_aead_stream_t *s,
                                           const uint8_t *ct, size_t ct_len,
                                           uint8_t *pt_out);

[[nodiscard]] ss_err_t ss_aead_oneshot_seal(ss_cipher_t cipher,
                                            const uint8_t *key, size_t key_len,
                                            const uint8_t nonce[static SS_AEAD_NONCE_LEN],
                                            const uint8_t *pt, size_t pt_len,
                                            uint8_t *ct_out);

[[nodiscard]] ss_err_t ss_aead_oneshot_open(ss_cipher_t cipher,
                                            const uint8_t *key, size_t key_len,
                                            const uint8_t nonce[static SS_AEAD_NONCE_LEN],
                                            const uint8_t *ct, size_t ct_len,
                                            uint8_t *pt_out);

[[nodiscard]] ss_err_t ss_aes_ecb_block(const uint8_t *key, size_t key_len,
                                        bool encrypt,
                                        const uint8_t in[static 16],
                                        uint8_t out[static 16]);

void ss_hchacha20(const uint8_t key[static 32],
                  const uint8_t nonce16[static 16],
                  uint8_t subkey_out[static 32]);

[[nodiscard]] ss_err_t ss_xchacha20_poly1305_seal(const uint8_t key[static 32],
                                                  const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                                  const uint8_t *aad, size_t aad_len,
                                                  const uint8_t *pt, size_t pt_len,
                                                  uint8_t *ct_out);

[[nodiscard]] ss_err_t ss_xchacha20_poly1305_open(const uint8_t key[static 32],
                                                  const uint8_t nonce[static SS_XCHACHA_NONCE_LEN],
                                                  const uint8_t *aad, size_t aad_len,
                                                  const uint8_t *ct, size_t ct_len,
                                                  uint8_t *pt_out);

#endif /* SS2022_CRYPTO_H */
