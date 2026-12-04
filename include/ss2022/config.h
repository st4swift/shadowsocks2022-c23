#ifndef SS2022_CONFIG_H
#define SS2022_CONFIG_H

#include "ss2022/common.h"
#include "ss2022/log.h"

constexpr size_t SS_MAX_SERVERS = 256;
constexpr size_t SS_MAX_CONFIG_FILE_BYTES = 1'048'576;

typedef struct {
    char listen_addr[64];
    uint16_t listen_port;
    ss_cipher_t cipher;
    uint8_t psk[SS_MAX_KEY_LEN];
    size_t psk_len;
    ss_mode_t mode;
    uint32_t tcp_timeout_sec;
    uint32_t udp_timeout_sec;
} ss_server_entry_t;

typedef struct {
    ss_log_level_t log_level;
    char user[64];
    char group[64];
    uint32_t dns_threads;
    uint32_t max_connections;
    uint32_t max_udp_sessions;
    uint32_t handshake_timeout_sec;
    uint32_t default_tcp_timeout_sec;
    uint32_t default_udp_timeout_sec;
    ss_server_entry_t *servers;
    size_t server_count;
} ss_config_t;

[[nodiscard]] ss_err_t ss_config_load_json(const char *json_text, size_t json_len,
                                           ss_config_t *out, char *err_buf, size_t err_cap);

[[nodiscard]] ss_err_t ss_config_load_file(const char *path, ss_config_t *out,
                                           char *err_buf, size_t err_cap);

void ss_config_free(ss_config_t *cfg);

#endif /* SS2022_CONFIG_H */
