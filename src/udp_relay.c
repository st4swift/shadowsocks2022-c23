#define _POSIX_C_SOURCE 200809L

#include "ss2022/log.h"
#include "ss2022/server.h"

#ifdef __linux__
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr size_t SS_UDP_HASH_BUCKETS = 1024;

static size_t udp_session_bucket(const uint8_t sid[static SS_UDP_SESSION_ID_LEN], size_t n_buckets) {
    uint64_t v = ss_load_be64(sid);
    v ^= v >> 33U;
    v *= 0xFF51AFD7ED558CCDULL;
    v ^= v >> 33U;
    return (size_t)(v & (n_buckets - 1));
}

static void udp_lru_detach(ss_port_ctx_t *port, ss_udp_session_t *s) {
    if (s->lru_prev != nullptr) {
        s->lru_prev->lru_next = s->lru_next;
    } else if (port->udp_lru_head == s) {
        port->udp_lru_head = s->lru_next;
    }
    if (s->lru_next != nullptr) {
        s->lru_next->lru_prev = s->lru_prev;
    } else if (port->udp_lru_tail == s) {
        port->udp_lru_tail = s->lru_prev;
    }
    s->lru_prev = nullptr;
    s->lru_next = nullptr;
}

static void udp_lru_push_front(ss_port_ctx_t *port, ss_udp_session_t *s) {
    s->lru_prev = nullptr;
    s->lru_next = port->udp_lru_head;
    if (port->udp_lru_head != nullptr) {
        port->udp_lru_head->lru_prev = s;
    } else {
        port->udp_lru_tail = s;
    }
    port->udp_lru_head = s;
}

static ss_udp_session_t *udp_find_session(ss_port_ctx_t *port,
                                          const uint8_t sid[static SS_UDP_SESSION_ID_LEN]) {
    if (port->udp_buckets == nullptr) {
        return nullptr;
    }
    size_t b = udp_session_bucket(sid, port->udp_bucket_count);
    for (ss_udp_session_t *s = port->udp_buckets[b]; s != nullptr; s = s->hash_next) {
        if (!s->closed && memcmp(s->client_session_id, sid, SS_UDP_SESSION_ID_LEN) == 0) {
            return s;
        }
    }
    return nullptr;
}

static void udp_session_close(ss_udp_session_t *s) {
    if (s == nullptr || s->closed) {
        return;
    }
    s->closed = true;
    ss_port_ctx_t *port = s->port;
    ss_server_t *srv = s->srv;

    ss_epoll_del_and_close(srv, &s->remote_w);

    size_t b = udp_session_bucket(s->client_session_id, port->udp_bucket_count);
    ss_udp_session_t **pp = &port->udp_buckets[b];
    while (*pp != nullptr) {
        if (*pp == s) {
            *pp = s->hash_next;
            break;
        }
        pp = &(*pp)->hash_next;
    }
    s->hash_next = nullptr;

    udp_lru_detach(port, s);
    if (port->udp_session_count > 0) {
        port->udp_session_count--;
    }
    if (srv->total_udp_sessions > 0) {
        srv->total_udp_sessions--;
    }

    s->dead_next = srv->dead_udp_head;
    srv->dead_udp_head = s;
}

static ss_err_t udp_rotate_server_session(ss_udp_session_t *s) {
    ss_err_t err = ss_random_bytes(s->server_session_id, SS_UDP_SESSION_ID_LEN);
    if (err != SS_OK) {
        return err;
    }
    s->server_packet_id = 0;
    if (s->port->cfg.cipher == SS_CIPHER_AES_128_GCM ||
        s->port->cfg.cipher == SS_CIPHER_AES_256_GCM) {
        ss_derive_session_subkey(s->port->cfg.psk, s->port->cfg.psk_len,
                                 s->server_session_id, SS_UDP_SESSION_ID_LEN,
                                 s->server_subkey, s->port->cfg.psk_len);
    }
    return SS_OK;
}

static ss_udp_session_t *udp_create_session(ss_port_ctx_t *port,
                                            const uint8_t client_sid[static SS_UDP_SESSION_ID_LEN],
                                            const struct sockaddr_storage *cli_addr,
                                            socklen_t cli_len,
                                            uint64_t now_ms) {
    ss_server_t *srv = port->srv;
    if (srv->total_udp_sessions >= srv->cfg.max_udp_sessions) {
        if (port->udp_lru_tail != nullptr) {
            udp_session_close(port->udp_lru_tail);
        } else {
            return nullptr;
        }
    }

    bool dual = true;
    int rfd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (rfd >= 0) {
        int zero = 0;
        if (setsockopt(rfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0) {
            close(rfd);
            rfd = -1;
        }
    }
    if (rfd < 0) {
        dual = false;
        rfd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (rfd < 0) {
            return nullptr;
        }
    }

    ss_udp_session_t *s = calloc(1, sizeof(ss_udp_session_t));
    if (s == nullptr) {
        close(rfd);
        return nullptr;
    }

    s->srv = srv;
    s->port = port;
    memcpy(s->client_session_id, client_sid, SS_UDP_SESSION_ID_LEN);
    s->client_addr = *cli_addr;
    s->client_addr_len = cli_len;
    s->remote_ipv6_dual = dual;
    s->last_active_ms = now_ms;
    ss_replay_window_init(&s->replay);

    if (udp_rotate_server_session(s) != SS_OK) {
        close(rfd);
        free(s);
        return nullptr;
    }

    s->remote_w = (ss_io_watcher_t){
        .kind = SS_IO_UDP_REMOTE,
        .dead = false,
        .fd = rfd,
        .events = 0,
        .owner = s,
    };
    if (ss_epoll_add(srv, &s->remote_w, EPOLLIN) != SS_OK) {
        close(rfd);
        ss_memzero(s, sizeof(*s));
        free(s);
        return nullptr;
    }

    size_t b = udp_session_bucket(client_sid, port->udp_bucket_count);
    s->hash_next = port->udp_buckets[b];
    port->udp_buckets[b] = s;
    udp_lru_push_front(port, s);
    port->udp_session_count++;
    srv->total_udp_sessions++;
    return s;
}

static void udp_send_to_sockaddr(ss_udp_session_t *s,
                                 const struct sockaddr *sa,
                                 socklen_t sa_len,
                                 const uint8_t *payload,
                                 size_t payload_len) {
    if (s->remote_ipv6_dual && sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        struct sockaddr_in6 sin6 = {};
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = sin->sin_port;
        sin6.sin6_addr.s6_addr[10] = 0xFF;
        sin6.sin6_addr.s6_addr[11] = 0xFF;
        memcpy(sin6.sin6_addr.s6_addr + 12, &sin->sin_addr, 4);
        ssize_t ignored = sendto(s->remote_w.fd, payload, payload_len, 0,
                                 (const struct sockaddr *)&sin6, sizeof(sin6));
        (void)ignored;
        return;
    }
    if (!s->remote_ipv6_dual && sa->sa_family == AF_INET6) {
        return;
    }
    ssize_t ignored = sendto(s->remote_w.fd, payload, payload_len, 0, sa, sa_len);
    (void)ignored;
}

ss_err_t ss_udp_port_init(ss_port_ctx_t *port) {
    port->udp_buckets = calloc(SS_UDP_HASH_BUCKETS, sizeof(ss_udp_session_t *));
    if (port->udp_buckets == nullptr) {
        return SS_ERR_NOMEM;
    }
    port->udp_bucket_count = SS_UDP_HASH_BUCKETS;
    return SS_OK;
}

void ss_udp_port_free(ss_port_ctx_t *port) {
    while (port->udp_lru_head != nullptr) {
        udp_session_close(port->udp_lru_head);
    }
    free(port->udp_buckets);
    port->udp_buckets = nullptr;
    port->udp_bucket_count = 0;
}

void ss_udp_listen_event(ss_port_ctx_t *port) {
    uint8_t raw_buf[65536];
    uint8_t scratch[65536];
    const ss_server_entry_t *pcfg = &port->cfg;

    for (size_t iter = 0; iter < 64; ++iter) {
        struct sockaddr_storage cli_addr = {};
        socklen_t cli_len = sizeof(cli_addr);
        ssize_t n = recvfrom(port->udp_listen_w.fd, raw_buf, sizeof(raw_buf), 0,
                             (struct sockaddr *)&cli_addr, &cli_len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            continue;
        }

        ss_udp_c2s_packet_t pkt = {};
        ss_err_t err = ss_udp_decode_c2s(pcfg->cipher, pcfg->psk, pcfg->psk_len,
                                         raw_buf, (size_t)n, ss_unix_time_sec(),
                                         scratch, sizeof(scratch), &pkt);
        if (err != SS_OK) {
            SS_LOGD("port %u udp drop invalid packet: %s",
                    (unsigned)pcfg->listen_port, ss_err_str(err));
            continue;
        }

        uint64_t now_ms = ss_monotonic_ms();
        ss_udp_session_t *sess = udp_find_session(port, pkt.session_id);
        if (sess == nullptr) {
            sess = udp_create_session(port, pkt.session_id, &cli_addr, cli_len, now_ms);
            if (sess == nullptr) {
                continue;
            }
            (void)ss_replay_window_accept(&sess->replay, pkt.packet_id);
        } else {
            if (!ss_replay_window_accept(&sess->replay, pkt.packet_id)) {
                SS_LOGD("port %u udp replay packet_id=%llu dropped",
                        (unsigned)pcfg->listen_port, (unsigned long long)pkt.packet_id);
                continue;
            }
            sess->client_addr = cli_addr;
            sess->client_addr_len = cli_len;
            sess->last_active_ms = now_ms;
            udp_lru_detach(port, sess);
            udp_lru_push_front(port, sess);
        }

        if (pkt.target.atyp == SS_ATYP_IPV4 || pkt.target.atyp == SS_ATYP_IPV6) {
            struct sockaddr_storage dst = {};
            socklen_t dst_len = 0;
            if (ss_addr_to_sockaddr(&pkt.target, &dst, &dst_len) == SS_OK) {
                udp_send_to_sockaddr(sess, (const struct sockaddr *)&dst, dst_len,
                                     pkt.payload, pkt.payload_len);
            }
        } else if (pkt.target.atyp == SS_ATYP_DOMAIN) {
            (void)ss_dns_resolve_udp(port->srv->dns, port->index, pkt.session_id,
                                     pkt.target.domain, pkt.target.port,
                                     pkt.payload, pkt.payload_len);
        }
    }
    ss_memzero(scratch, 256);
}

void ss_udp_remote_event(ss_udp_session_t *sess) {
    if (sess->closed) {
        return;
    }
    ss_port_ctx_t *port = sess->port;
    const ss_server_entry_t *pcfg = &port->cfg;
    uint8_t recv_buf[65536];
    uint8_t out_buf[65536];

    for (size_t iter = 0; iter < 32; ++iter) {
        struct sockaddr_storage src_sa = {};
        socklen_t src_len = sizeof(src_sa);
        ssize_t n = recvfrom(sess->remote_w.fd, recv_buf, sizeof(recv_buf), 0,
                             (struct sockaddr *)&src_sa, &src_len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        ss_addr_t src_addr = {};
        if (ss_addr_from_sockaddr((const struct sockaddr *)&src_sa, &src_addr) != SS_OK) {
            continue;
        }

        if (sess->server_packet_id == UINT64_MAX) {
            if (udp_rotate_server_session(sess) != SS_OK) {
                break;
            }
        }

        const uint8_t *subkey_ptr =
            (pcfg->cipher == SS_CIPHER_AES_128_GCM || pcfg->cipher == SS_CIPHER_AES_256_GCM)
                ? sess->server_subkey
                : nullptr;

        size_t out_len = 0;
        ss_err_t err = ss_udp_encode_s2c(pcfg->cipher, pcfg->psk, pcfg->psk_len,
                                         subkey_ptr, sess->server_session_id,
                                         sess->server_packet_id, sess->client_session_id,
                                         ss_unix_time_sec(), &src_addr,
                                         recv_buf, (size_t)n,
                                         out_buf, sizeof(out_buf), &out_len);
        if (err != SS_OK) {
            continue;
        }
        sess->server_packet_id++;
        sess->last_active_ms = ss_monotonic_ms();
        udp_lru_detach(port, sess);
        udp_lru_push_front(port, sess);

        ssize_t ignored = sendto(port->udp_listen_w.fd, out_buf, out_len, 0,
                                 (const struct sockaddr *)&sess->client_addr,
                                 sess->client_addr_len);
        (void)ignored;
    }
}

void ss_udp_dns_done(ss_server_t *srv, const ss_dns_result_t *res) {
    if (!res->ok || res->port_idx >= srv->port_count) {
        return;
    }
    ss_port_ctx_t *port = &srv->ports[res->port_idx];
    ss_udp_session_t *sess = udp_find_session(port, res->udp_session_id);
    if (sess == nullptr) {
        return;
    }
    udp_send_to_sockaddr(sess, (const struct sockaddr *)&res->addr, res->addr_len,
                         res->udp_payload, res->udp_payload_len);
}

void ss_udp_sweep_timeouts(ss_server_t *srv, uint64_t now_ms) {
    for (size_t i = 0; i < srv->port_count; ++i) {
        ss_port_ctx_t *port = &srv->ports[i];
        uint64_t limit_ms = (uint64_t)port->cfg.udp_timeout_sec * 1000ULL;
        while (port->udp_lru_tail != nullptr) {
            ss_udp_session_t *s = port->udp_lru_tail;
            if (now_ms > s->last_active_ms && (now_ms - s->last_active_ms) >= limit_ms) {
                udp_session_close(s);
            } else {
                break;
            }
        }
    }
}

void ss_udp_free_dead(ss_server_t *srv) {
    ss_udp_session_t *s = srv->dead_udp_head;
    srv->dead_udp_head = nullptr;
    while (s != nullptr) {
        ss_udp_session_t *next = s->dead_next;
        ss_memzero(s, sizeof(*s));
        free(s);
        s = next;
    }
}
#endif /* __linux__ */
