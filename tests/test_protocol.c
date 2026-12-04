#include "ss2022/buffer.h"
#include "ss2022/common.h"
#include "ss2022/crypto.h"
#include "ss2022/protocol.h"
#include "ss2022/replay.h"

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

static void test_tcp_headers_and_padding(void) {
    int64_t now = 1'700'000'000LL;
    uint8_t fixed[SS_TCP_REQ_FIXED_HDR_PT_LEN];
    ss_writer_t w = ss_writer_init(fixed, sizeof(fixed));
    CHECK(ss_write_u8(&w, SS_HDR_TYPE_CLIENT) == SS_OK);
    CHECK(ss_write_u64be(&w, (uint64_t)now) == SS_OK);
    CHECK(ss_write_u16be(&w, 64) == SS_OK);

    uint16_t var_len = 0;
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now, &var_len) == SS_OK);
    CHECK(var_len == 64);
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now + 30, &var_len) == SS_OK);
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now - 30, &var_len) == SS_OK);
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now + 31, &var_len) == SS_ERR_TIMESTAMP);
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now - 31, &var_len) == SS_ERR_TIMESTAMP);

    fixed[0] = SS_HDR_TYPE_SERVER;
    CHECK(ss_tcp_decode_req_fixed_hdr(fixed, now, &var_len) == SS_ERR_PROTOCOL);

    /* Variable header: valid with padding=0 and non-empty initial payload */
    uint8_t var_buf[1200];
    w = ss_writer_init(var_buf, sizeof(var_buf));
    ss_addr_t target = {.atyp = SS_ATYP_DOMAIN, .port = 443, .domain_len = 11};
    memcpy(target.domain, "example.com", 12);
    CHECK(ss_addr_encode(&w, &target) == SS_OK);
    CHECK(ss_write_u16be(&w, 0) == SS_OK);
    CHECK(ss_write_bytes(&w, (const uint8_t *)"GET /", 5) == SS_OK);

    ss_addr_t parsed = {};
    const uint8_t *pl = nullptr;
    size_t pl_len = 0;
    CHECK(ss_tcp_decode_req_var_hdr(var_buf, w.pos, &parsed, &pl, &pl_len) == SS_OK);
    CHECK(parsed.atyp == SS_ATYP_DOMAIN && parsed.port == 443 && strcmp(parsed.domain, "example.com") == 0);
    CHECK(pl_len == 5 && memcmp(pl, "GET /", 5) == 0);

    /* SIP022 rule: empty payload AND padding_len == 0 MUST be rejected */
    w = ss_writer_init(var_buf, sizeof(var_buf));
    CHECK(ss_addr_encode(&w, &target) == SS_OK);
    CHECK(ss_write_u16be(&w, 0) == SS_OK);
    CHECK(ss_tcp_decode_req_var_hdr(var_buf, w.pos, &parsed, &pl, &pl_len) == SS_ERR_PADDING);

    /* Valid: empty payload with padding_len == 900 */
    w = ss_writer_init(var_buf, sizeof(var_buf));
    CHECK(ss_addr_encode(&w, &target) == SS_OK);
    CHECK(ss_write_u16be(&w, 900) == SS_OK);
    CHECK(ss_write_zeros(&w, 900) == SS_OK);
    CHECK(ss_tcp_decode_req_var_hdr(var_buf, w.pos, &parsed, &pl, &pl_len) == SS_OK);
    CHECK(pl_len == 0);

    /* Invalid: padding_len == 901 (> 900) */
    w = ss_writer_init(var_buf, sizeof(var_buf));
    CHECK(ss_addr_encode(&w, &target) == SS_OK);
    CHECK(ss_write_u16be(&w, 901) == SS_OK);
    CHECK(ss_write_zeros(&w, 901) == SS_OK);
    CHECK(ss_tcp_decode_req_var_hdr(var_buf, w.pos, &parsed, &pl, &pl_len) == SS_ERR_PADDING);
}

static void test_udp_roundtrip(void) {
    ss_cipher_t ciphers[] = {
        SS_CIPHER_AES_128_GCM,
        SS_CIPHER_AES_256_GCM,
        SS_CIPHER_CHACHA20_POLY1305,
    };
    int64_t now = 1'700'000'000LL;

    for (size_t i = 0; i < 3; ++i) {
        ss_cipher_t c = ciphers[i];
        size_t klen = ss_cipher_key_len(c);
        uint8_t psk[SS_MAX_KEY_LEN] = {};
        uint8_t cli_sid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint8_t srv_sid[8] = {8, 7, 6, 5, 4, 3, 2, 1};
        CHECK(ss_random_bytes(psk, klen) == SS_OK);

        ss_addr_t dst = {.atyp = SS_ATYP_IPV4, .port = 53, .ipv4 = {8, 8, 8, 8}};
        static constexpr uint8_t payload[] = "hello-sip022-udp";

        /* Craft a C2S packet as a client would */
        uint8_t pt[256] = {};
        ss_writer_t w = ss_writer_init(pt, sizeof(pt));
        if (c == SS_CIPHER_CHACHA20_POLY1305) {
            CHECK(ss_write_bytes(&w, cli_sid, 8) == SS_OK);
            CHECK(ss_write_u64be(&w, 42) == SS_OK);
        }
        CHECK(ss_write_u8(&w, SS_HDR_TYPE_CLIENT) == SS_OK);
        CHECK(ss_write_u64be(&w, (uint64_t)now) == SS_OK);
        CHECK(ss_write_u16be(&w, 7) == SS_OK);
        CHECK(ss_write_zeros(&w, 7) == SS_OK);
        CHECK(ss_addr_encode(&w, &dst) == SS_OK);
        CHECK(ss_write_bytes(&w, payload, sizeof(payload) - 1) == SS_OK);

        uint8_t raw[512] = {};
        size_t raw_len = 0;
        if (c == SS_CIPHER_AES_128_GCM || c == SS_CIPHER_AES_256_GCM) {
            uint8_t sep[16];
            memcpy(sep, cli_sid, 8);
            ss_store_be64(sep + 8, 42);
            CHECK(ss_aes_ecb_block(psk, klen, true, sep, raw) == SS_OK);
            uint8_t subkey[SS_MAX_KEY_LEN] = {};
            ss_derive_session_subkey(psk, klen, cli_sid, 8, subkey, klen);
            CHECK(ss_aead_oneshot_seal(c, subkey, klen, sep + 4, pt, w.pos, raw + 16) == SS_OK);
            raw_len = 16 + w.pos + SS_AEAD_TAG_LEN;
        } else {
            CHECK(ss_random_bytes(raw, 24) == SS_OK);
            CHECK(ss_xchacha20_poly1305_seal(psk, raw, nullptr, 0, pt, w.pos, raw + 24) == SS_OK);
            raw_len = 24 + w.pos + SS_AEAD_TAG_LEN;
        }

        uint8_t scratch[512] = {};
        ss_udp_c2s_packet_t decoded = {};
        CHECK(ss_udp_decode_c2s(c, psk, klen, raw, raw_len, now, scratch, sizeof(scratch), &decoded) == SS_OK);
        CHECK(memcmp(decoded.session_id, cli_sid, 8) == 0);
        CHECK(decoded.packet_id == 42);
        CHECK(decoded.target.atyp == SS_ATYP_IPV4 && decoded.target.port == 53);
        CHECK(decoded.payload_len == sizeof(payload) - 1);
        CHECK(memcmp(decoded.payload, payload, decoded.payload_len) == 0);

        /* Expired timestamp rejected */
        CHECK(ss_udp_decode_c2s(c, psk, klen, raw, raw_len, now + 60, scratch, sizeof(scratch), &decoded) == SS_ERR_TIMESTAMP);

        /* Encode S2C and check it succeeds */
        uint8_t s2c[512] = {};
        size_t s2c_len = 0;
        CHECK(ss_udp_encode_s2c(c, psk, klen, nullptr, srv_sid, 0, cli_sid, now,
                                &dst, payload, sizeof(payload) - 1, s2c, sizeof(s2c), &s2c_len) == SS_OK);
        CHECK(s2c_len > SS_AEAD_TAG_LEN + 20);
    }
}

static void test_replay_filters(void) {
    /* Salt filter */
    ss_salt_filter_t f;
    CHECK(ss_salt_filter_init(&f, 64, 1024, 1000) == SS_OK);
    uint8_t s1[16] = {1};
    uint8_t s2[16] = {2};
    CHECK(ss_salt_filter_check_and_add(&f, s1, 16, 1000) == SS_OK);
    CHECK(ss_salt_filter_check_and_add(&f, s1, 16, 1000) == SS_ERR_REPLAY);
    /* Still detected after 35s (one rotation -> previous generation) */
    CHECK(ss_salt_filter_check_and_add(&f, s1, 16, 36'000) == SS_ERR_REPLAY);
    CHECK(ss_salt_filter_check_and_add(&f, s2, 16, 36'000) == SS_OK);
    /* Evicted after another 35s (> 60s old) */
    CHECK(ss_salt_filter_check_and_add(&f, s1, 16, 71'000) == SS_OK);
    CHECK(ss_salt_filter_check_and_add(&f, s2, 16, 71'000) == SS_ERR_REPLAY);
    ss_salt_filter_free(&f);

    /* UDP 2048-bit sliding window */
    ss_replay_window_t w;
    ss_replay_window_init(&w);
    CHECK(ss_replay_window_accept(&w, 0));
    CHECK(!ss_replay_window_accept(&w, 0));
    CHECK(ss_replay_window_accept(&w, 100));
    CHECK(ss_replay_window_accept(&w, 50));
    CHECK(!ss_replay_window_accept(&w, 50));
    CHECK(ss_replay_window_accept(&w, 2500));
    CHECK(!ss_replay_window_accept(&w, 100));   /* too old: 2500 - 100 >= 2048 */
    CHECK(ss_replay_window_accept(&w, 453));    /* 2500 - 453 = 2047 (edge inside) */
    CHECK(!ss_replay_window_accept(&w, 452));   /* 2500 - 452 = 2048 (edge outside) */
}

int main(void) {
    test_tcp_headers_and_padding();
    test_udp_roundtrip();
    test_replay_filters();
    printf("test_protocol: ALL PASSED\n");
    return EXIT_SUCCESS;
}
