#ifndef SS2022_UTUN_H
#define SS2022_UTUN_H

#include "ss2022/client_config.h"
#include "ss2022/common.h"

typedef struct {
    int fd;
    char ifname[32];
    uint16_t mtu;
    bool routes_v4_installed;
    bool routes_v6_installed;
    char orig_ifname[32];
    char orig_gw4[64];
    char orig_gw6[64];
    unsigned int orig_ifindex;
    char server_ip4[64];
    char server_ip6[64];
    char bypass_cidrs[SS_MAX_BYPASS_CIDRS][48];
    size_t bypass_cidr_count;
} ss_utun_t;

[[nodiscard]] ss_err_t ss_utun_open(const char *requested_name, ss_utun_t *out);
[[nodiscard]] ss_err_t ss_utun_configure(ss_utun_t *tun,
                                         const char *local_ip4,
                                         const char *peer_ip4,
                                         const char *netmask4,
                                         const char *local_ip6,
                                         uint8_t prefix6,
                                         uint16_t mtu);

[[nodiscard]] ss_err_t ss_utun_detect_default_route(bool ipv6,
                                                    const char *preferred_if,
                                                    char *ifname_out, size_t ifname_cap,
                                                    char *gw_out, size_t gw_cap,
                                                    unsigned int *ifindex_out);

[[nodiscard]] bool ss_utun_parse_netstat_default(const char *netstat_output,
                                                 bool ipv6,
                                                 const char *preferred_if,
                                                 char *ifname_out, size_t ifname_cap,
                                                 char *gw_out, size_t gw_cap);

[[nodiscard]] ss_err_t ss_utun_setup_routes(ss_utun_t *tun,
                                            const char *server_ip,
                                            const char *orig_gw4,
                                            const char *orig_gw6,
                                            bool enable_ipv6,
                                            const char (*bypass_cidrs)[48],
                                            size_t bypass_count);

void ss_utun_teardown_routes(ss_utun_t *tun);
void ss_utun_close(ss_utun_t *tun);

[[nodiscard]] ss_err_t ss_utun_read(int fd, uint8_t *ip_pkt, size_t cap, size_t *out_len);
[[nodiscard]] ss_err_t ss_utun_write(int fd, const uint8_t *ip_pkt, size_t len);

[[nodiscard]] ss_err_t ss_macos_bind_socket_if(int fd, int family, unsigned int ifindex);

#endif /* SS2022_UTUN_H */
