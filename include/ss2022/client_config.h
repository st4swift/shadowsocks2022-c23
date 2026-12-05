#ifndef SS2022_CLIENT_CONFIG_H
#define SS2022_CLIENT_CONFIG_H

#include "ss2022/common.h"
#include "ss2022/log.h"

constexpr size_t SS_MAX_BYPASS_CIDRS = 64;

typedef struct {
    char server_host[256];
    uint16_t server_port;
    ss_cipher_t cipher;
    uint8_t psk[SS_MAX_KEY_LEN];
    size_t psk_len;

    ss_log_level_t log_level;
    uint32_t tcp_timeout_sec;
    uint32_t udp_timeout_sec;
    uint32_t max_connections;
    uint32_t max_udp_sessions;
    char bind_interface[32];

    bool socks5_enabled;
    char socks5_addr[64];
    uint16_t socks5_port;

    bool tun_enabled;
    bool tun_ipv6_enabled;
    char tun_name[32];
    char tun_ipv4[32];
    char tun_peer_ipv4[32];
    char tun_netmask[32];
    char tun_ipv6[64];
    uint8_t tun_ipv6_prefix;
    uint16_t tun_mtu;
    bool tun_auto_route;
    char tun_dns_server[32];
    char tun_bypass_gateway[32];
    char tun_bypass_gateway6[64];
    char bypass_cidrs[SS_MAX_BYPASS_CIDRS][48];
    size_t bypass_cidr_count;
} ss_client_config_t;

[[nodiscard]] ss_err_t ss_client_config_load_json(const char *json_text, size_t json_len,
                                                  ss_client_config_t *out,
                                                  char *err_buf, size_t err_cap);

[[nodiscard]] ss_err_t ss_client_config_load_file(const char *path,
                                                  ss_client_config_t *out,
                                                  char *err_buf, size_t err_cap);

void ss_client_config_free(ss_client_config_t *cfg);

#endif /* SS2022_CLIENT_CONFIG_H */
