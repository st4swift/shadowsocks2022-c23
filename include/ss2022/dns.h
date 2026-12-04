#ifndef SS2022_DNS_H
#define SS2022_DNS_H

#include "ss2022/common.h"

#include <sys/socket.h>

typedef enum : uint8_t {
    SS_DNS_TCP = 1,
    SS_DNS_UDP = 2,
} ss_dns_kind_t;

typedef struct ss_dns_result {
    ss_dns_kind_t kind;
    uint64_t owner_id;
    size_t port_idx;
    uint8_t udp_session_id[SS_UDP_SESSION_ID_LEN];
    bool ok;
    struct sockaddr_storage addr;
    socklen_t addr_len;
    uint8_t *udp_payload;
    size_t udp_payload_len;
    struct ss_dns_result *next;
} ss_dns_result_t;

typedef struct ss_dns_pool ss_dns_pool_t;

[[nodiscard]] ss_err_t ss_dns_pool_create(uint32_t num_threads, ss_dns_pool_t **out);
void ss_dns_pool_destroy(ss_dns_pool_t *pool);

[[nodiscard]] int ss_dns_pool_eventfd(const ss_dns_pool_t *pool);

[[nodiscard]] ss_err_t ss_dns_resolve_tcp(ss_dns_pool_t *pool,
                                          uint64_t conn_id,
                                          const char *host,
                                          uint16_t port);

[[nodiscard]] ss_err_t ss_dns_resolve_udp(ss_dns_pool_t *pool,
                                          size_t port_idx,
                                          const uint8_t session_id[static SS_UDP_SESSION_ID_LEN],
                                          const char *host,
                                          uint16_t port,
                                          const uint8_t *payload,
                                          size_t payload_len);

[[nodiscard]] ss_dns_result_t *ss_dns_poll_results(ss_dns_pool_t *pool);
void ss_dns_result_free(ss_dns_result_t *res);

#endif /* SS2022_DNS_H */
