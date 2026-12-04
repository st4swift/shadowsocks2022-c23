#include "ss2022/config.h"
#include "ss2022/json.h"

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

int main(void) {
    static constexpr char valid_multi[] =
        "{"
        "  \"log_level\": \"debug\","
        "  \"dns_threads\": 2,"
        "  \"max_connections\": 512,"
        "  \"servers\": ["
        "    {\"server\": \"127.0.0.1\", \"server_port\": 8388, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"AAAAAAAAAAAAAAAAAAAAAA==\", \"mode\": \"tcp_and_udp\"},"
        "    {\"server\": \"::1\", \"server_port\": 8389, \"method\": \"2022-blake3-aes-256-gcm\", \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\", \"mode\": \"tcp_only\"},"
        "    {\"server\": \"0.0.0.0\", \"server_port\": 8390, \"method\": \"2022-blake3-chacha20-poly1305\", \"password\": \"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\", \"mode\": \"udp_only\"}"
        "  ]"
        "}";

    ss_config_t cfg = {};
    char err[256] = {};
    CHECK(ss_config_load_json(valid_multi, sizeof(valid_multi) - 1, &cfg, err, sizeof(err)) == SS_OK);
    CHECK(cfg.server_count == 3);
    CHECK(cfg.servers[0].cipher == SS_CIPHER_AES_128_GCM && cfg.servers[0].mode == SS_MODE_TCP_AND_UDP);
    CHECK(cfg.servers[1].cipher == SS_CIPHER_AES_256_GCM && cfg.servers[1].mode == SS_MODE_TCP_ONLY);
    CHECK(cfg.servers[2].cipher == SS_CIPHER_CHACHA20_POLY1305 && cfg.servers[2].mode == SS_MODE_UDP_ONLY);
    ss_config_free(&cfg);

    /* Reject conflicting ports */
    static constexpr char conflict_ports[] =
        "{\"servers\":["
        "  {\"server\":\"0.0.0.0\",\"server_port\":9000,\"method\":\"2022-blake3-aes-128-gcm\",\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"mode\":\"tcp_and_udp\"},"
        "  {\"server\":\"127.0.0.1\",\"server_port\":9000,\"method\":\"2022-blake3-aes-128-gcm\",\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\",\"mode\":\"tcp_only\"}"
        "]}";
    CHECK(ss_config_load_json(conflict_ports, sizeof(conflict_ports) - 1, &cfg, err, sizeof(err)) == SS_ERR_CONFIG);

    /* Reject wrong PSK length for AES-256-GCM (16B instead of 32B) */
    static constexpr char bad_psk[] =
        "{\"servers\":["
        "  {\"server\":\"127.0.0.1\",\"server_port\":9001,\"method\":\"2022-blake3-aes-256-gcm\",\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\"}"
        "]}";
    CHECK(ss_config_load_json(bad_psk, sizeof(bad_psk) - 1, &cfg, err, sizeof(err)) == SS_ERR_CONFIG);

    /* Reject excessive JSON nesting depth */
    char deep[128] = {};
    for (int i = 0; i < 40; ++i) deep[i] = '[';
    for (int i = 0; i < 40; ++i) deep[40 + i] = ']';
    ss_json_t *j = nullptr;
    CHECK(ss_json_parse(deep, 80, &j, err, sizeof(err)) == SS_ERR_CONFIG);
    CHECK(j == nullptr);

    printf("test_config: ALL PASSED\n");
    return EXIT_SUCCESS;
}
