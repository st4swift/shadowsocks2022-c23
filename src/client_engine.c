#include "ss2022/client.h"
#include "ss2022/buffer.h"
#include "ss2022/crypto.h"
#include "ss2022/log.h"
#include "ss2022/protocol.h"
#include "ss2022/replay.h"
#include "ss2022/tun_stack.h"
#include "ss2022/utun.h"

#ifdef __APPLE__
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static constexpr size_t CLI_TCP_BUF_MAX = 262'144;
static constexpr size_t CLI_TCP_HARD_CAP = CLI_TCP_BUF_MAX + SS_MAX_CHUNK_LEN + 256;
static constexpr size_t CLI_UDP_BUCKETS = 512;

typedef enum : uint8_t {
    KQ_IO_TUN = 1,
    KQ_IO_SOCKS_LISTEN,
    KQ_IO_SOCKS_CLIENT,
    KQ_IO_SOCKS_UDP,
    KQ_IO_TUNNEL_REMOTE,
    KQ_IO_UDP_REMOTE,
} kq_io_kind_t;

typedef struct {
    kq_io_kind_t kind;
    bool dead;
    bool rd_enabled;
    bool wr_enabled;
    int fd;
    void *owner;
} kq_watcher_t;

typedef enum : uint8_t {
    TUNNEL_OWNER_SOCKS5 = 1,
    TUNNEL_OWNER_TUN = 2,
} tunnel_owner_kind_t;

typedef enum : uint8_t {
    SOCKS_ST_GREETING = 0,
    SOCKS_ST_REQUEST,
    SOCKS_ST_RELAY,
    SOCKS_ST_UDP_ASSOC,
} socks_state_t;

typedef enum : uint8_t {
    S2C_READ_SALT = 0,
    S2C_READ_FIXED_HDR,
    S2C_READ_FIRST_CHUNK,
    S2C_READ_CHUNK_LEN,
    S2C_READ_CHUNK_PAYLOAD,
} s2c_state_t;

typedef struct ss_client_ctx ss_client_ctx_t;
typedef struct ss_tunnel ss_tunnel_t;
typedef struct ss_udp_flow ss_udp_flow_t;

struct ss_tunnel {
    ss_client_ctx_t *cli;
    tunnel_owner_kind_t owner_kind;
    bool closed;

    /* Local endpoint: either SOCKS5 socket OR TUN TCB */
    kq_watcher_t local_w;
    socks_state_t socks_st;
    ss_tun_tcp_t *tun_tcb;

    /* Remote Shadowsocks server TCP connection */
    kq_watcher_t remote_w;
    bool remote_connecting;
    bool req_hdr_sent;
    bool local_eof;
    bool remote_eof;
    bool local_wr_shutdown;
    bool remote_wr_shutdown;

    ss_addr_t target;
    uint8_t req_salt[SS_MAX_SALT_LEN];
    ss_aead_stream_t enc_stream;
    ss_aead_stream_t dec_stream;
    s2c_state_t s2c_state;
    uint16_t s2c_pending_len;

    ss_bytebuf_t local_in;   /* plaintext from SOCKS5/TUN awaiting SIP022 encrypt */
    ss_bytebuf_t to_server;  /* SIP022 ciphertext awaiting send to server */
    ss_bytebuf_t from_server;/* SIP022 ciphertext read from server */
    ss_bytebuf_t to_local;   /* plaintext awaiting send to SOCKS5 */

    /* Optional SOCKS5 UDP associate relay socket */
    kq_watcher_t socks_udp_w;
    struct sockaddr_storage socks_udp_peer;
    socklen_t socks_udp_peer_len;
    bool socks_udp_peer_known;

    uint64_t last_active_ms;
    ss_tunnel_t *prev;
    ss_tunnel_t *next;
    ss_tunnel_t *dead_next;
};

struct ss_udp_flow {
    ss_client_ctx_t *cli;
    bool is_tun;
    ss_tun_ip_t tun_src_ip;
    uint16_t tun_src_port;
    ss_tunnel_t *socks_owner;

    uint8_t client_sid[SS_UDP_SESSION_ID_LEN];
    uint8_t client_subkey[SS_MAX_KEY_LEN];
    uint64_t next_pkt_id;

    bool has_srv_sid;
    uint8_t srv_sid[SS_UDP_SESSION_ID_LEN];
    ss_replay_window_t replay;

    kq_watcher_t remote_w;
    bool closed;
    uint64_t last_active_ms;

    ss_udp_flow_t *hash_next;
    ss_udp_flow_t *list_prev;
    ss_udp_flow_t *list_next;
    ss_udp_flow_t *dead_next;
};

struct ss_client_ctx {
    ss_client_config_t cfg;
    int kq;
    bool running;

    struct sockaddr_storage server_sa;
    socklen_t server_sa_len;
    char server_ip_str[64];
    unsigned int bind_ifindex;

    /* TUN */
    bool tun_active;
    bool tun_is_test_sock;
    ss_utun_t utun;
    struct sockaddr_un tun_test_peer;
    socklen_t tun_test_peer_len;
    bool tun_test_peer_valid;
    kq_watcher_t tun_w;
    ss_tun_stack_t tun_stack;

    /* SOCKS5 */
    kq_watcher_t socks_listen_w;

    /* Active TCP tunnels & UDP flows */
    ss_tunnel_t *tun_head;
    ss_tunnel_t *tun_tail;
    size_t tunnel_count;
    ss_tunnel_t *dead_tun_head;

    ss_udp_flow_t **udp_buckets;
    ss_udp_flow_t *udp_head;
    ss_udp_flow_t *udp_tail;
    size_t udp_count;
    ss_udp_flow_t *dead_udp_head;
};

/* --- kqueue helpers --- */
static void kq_set_events(ss_client_ctx_t *cli, kq_watcher_t *w, bool want_rd, bool want_wr) {
    if (w == nullptr || w->dead || w->fd < 0) {
        return;
    }
    struct kevent kev[2];
    int n = 0;
    if (want_rd != w->rd_enabled) {
        uint16_t fl = want_rd ? (uint16_t)(EV_ADD | EV_ENABLE) : (uint16_t)EV_DELETE;
        EV_SET(&kev[n++], (uintptr_t)w->fd, EVFILT_READ, fl, 0, 0, w);
        w->rd_enabled = want_rd;
    }
    if (want_wr != w->wr_enabled) {
        uint16_t fl = want_wr ? (uint16_t)(EV_ADD | EV_ENABLE) : (uint16_t)EV_DELETE;
        EV_SET(&kev[n++], (uintptr_t)w->fd, EVFILT_WRITE, fl, 0, 0, w);
        w->wr_enabled = want_wr;
    }
    if (n > 0) {
        (void)kevent(cli->kq, kev, n, nullptr, 0, nullptr);
    }
}

static void kq_close_watcher(ss_client_ctx_t *cli, kq_watcher_t *w) {
    if (w == nullptr) {
        return;
    }
    w->dead = true;
    if (w->fd >= 0) {
        struct kevent kev[2];
        int n = 0;
        if (w->rd_enabled) {
            EV_SET(&kev[n++], (uintptr_t)w->fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
            w->rd_enabled = false;
        }
        if (w->wr_enabled) {
            EV_SET(&kev[n++], (uintptr_t)w->fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
            w->wr_enabled = false;
        }
        if (n > 0) {
            (void)kevent(cli->kq, kev, n, nullptr, 0, nullptr);
        }
        close(w->fd);
        w->fd = -1;
    }
}

static void set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
}

static void set_tcp_nodelay(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/* --- Forward declarations --- */
static void tunnel_close(ss_tunnel_t *t);
static void tunnel_update_interest(ss_tunnel_t *t);
static void tunnel_encrypt_c2s(ss_tunnel_t *t);
static void tunnel_flush_server(ss_tunnel_t *t);
static void tunnel_decrypt_s2c(ss_tunnel_t *t);
static void tunnel_flush_local(ss_tunnel_t *t);
static void udp_flow_close(ss_udp_flow_t *u);

/* --- TUN raw packet writer --- */
static void tun_write_ip_cb(void *ctx, const uint8_t *pkt, size_t len) {
    ss_client_ctx_t *cli = ctx;
    if (!cli->tun_active || cli->tun_w.fd < 0 || pkt == nullptr || len == 0) {
        return;
    }
    if (cli->tun_is_test_sock) {
        if (!cli->tun_test_peer_valid) {
            return;
        }
        uint8_t frame[4 + 2048];
        if (len + 4 > sizeof(frame)) {
            return;
        }
        uint32_t af = htonl(((pkt[0] >> 4U) == 6U) ? (uint32_t)AF_INET6 : (uint32_t)AF_INET);
        memcpy(frame, &af, 4);
        memcpy(frame + 4, pkt, len);
        (void)sendto(cli->tun_w.fd, frame, len + 4, 0,
                     (const struct sockaddr *)&cli->tun_test_peer, cli->tun_test_peer_len);
    } else {
        (void)ss_utun_write(cli->tun_w.fd, pkt, len);
    }
}

/* --- SIP022 TCP Tunnel Core --- */
static ss_tunnel_t *tunnel_alloc(ss_client_ctx_t *cli, tunnel_owner_kind_t kind) {
    if (cli->tunnel_count >= cli->cfg.max_connections) {
        SS_LOGW("max_connections (%u) reached", cli->cfg.max_connections);
        return nullptr;
    }
    ss_tunnel_t *t = calloc(1, sizeof(ss_tunnel_t));
    if (t == nullptr) {
        return nullptr;
    }
    t->cli = cli;
    t->owner_kind = kind;
    t->local_w.fd = -1;
    t->local_w.dead = true;
    t->remote_w.fd = -1;
    t->remote_w.dead = true;
    t->socks_udp_w.fd = -1;
    t->socks_udp_w.dead = true;
    t->last_active_ms = ss_monotonic_ms();

    if (ss_bytebuf_init(&t->local_in, 4096) != SS_OK ||
        ss_bytebuf_init(&t->to_server, 4096) != SS_OK ||
        ss_bytebuf_init(&t->from_server, 4096) != SS_OK ||
        ss_bytebuf_init(&t->to_local, 4096) != SS_OK) {
        ss_bytebuf_free(&t->local_in);
        ss_bytebuf_free(&t->to_server);
        ss_bytebuf_free(&t->from_server);
        ss_bytebuf_free(&t->to_local);
        free(t);
        return nullptr;
    }

    t->prev = cli->tun_tail;
    if (cli->tun_tail != nullptr) {
        cli->tun_tail->next = t;
    } else {
        cli->tun_head = t;
    }
    cli->tun_tail = t;
    cli->tunnel_count++;
    return t;
}

static ss_err_t tunnel_connect_server(ss_tunnel_t *t, const ss_addr_t *target) {
    ss_client_ctx_t *cli = t->cli;
    t->target = *target;

    int rfd = socket(cli->server_sa.ss_family, SOCK_STREAM, 0);
    if (rfd < 0) {
        return SS_ERR_IO;
    }
    set_nonblock_cloexec(rfd);
    set_tcp_nodelay(rfd);
    if (cli->bind_ifindex != 0) {
        (void)ss_macos_bind_socket_if(rfd, cli->server_sa.ss_family, cli->bind_ifindex);
    }

    int rc = connect(rfd, (const struct sockaddr *)&cli->server_sa, cli->server_sa_len);
    if (rc != 0 && errno != EINPROGRESS) {
        close(rfd);
        return SS_ERR_IO;
    }

    t->remote_w = (kq_watcher_t){
        .kind = KQ_IO_TUNNEL_REMOTE,
        .dead = false,
        .fd = rfd,
        .owner = t,
    };
    t->remote_connecting = (rc != 0);
    t->s2c_state = S2C_READ_SALT;

    if (!t->remote_connecting) {
        tunnel_encrypt_c2s(t);
        tunnel_flush_server(t);
    }
    tunnel_update_interest(t);
    return SS_OK;
}

static void tunnel_check_half_close(ss_tunnel_t *t) {
    if (t->closed) {
        return;
    }
    bool c2s_done = t->local_eof &&
                    ss_bytebuf_len(&t->local_in) == 0 &&
                    ss_bytebuf_len(&t->to_server) == 0;
    bool s2c_done = t->remote_eof &&
                    ss_bytebuf_len(&t->from_server) == 0 &&
                    ss_bytebuf_len(&t->to_local) == 0;

    if (c2s_done && t->remote_w.fd >= 0 && !t->remote_connecting && !t->remote_wr_shutdown) {
        (void)shutdown(t->remote_w.fd, SHUT_WR);
        t->remote_wr_shutdown = true;
    }
    if (s2c_done && !t->local_wr_shutdown) {
        t->local_wr_shutdown = true;
        if (t->owner_kind == TUNNEL_OWNER_SOCKS5 && t->local_w.fd >= 0) {
            (void)shutdown(t->local_w.fd, SHUT_WR);
        } else if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
            ss_tun_tcp_close_write(t->tun_tcb, ss_monotonic_ms());
        }
    }
    if (c2s_done && s2c_done) {
        if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
            /* Keep TCB alive for FIN-ACK handshake, detach tunnel cleanly */
            t->tun_tcb->app_ctx = nullptr;
            t->tun_tcb = nullptr;
        }
        tunnel_close(t);
    }
}

static void tunnel_encrypt_c2s(ss_tunnel_t *t) {
    if (t->closed || t->remote_connecting) {
        return;
    }
    const ss_client_config_t *cfg = &t->cli->cfg;
    size_t salt_len = ss_cipher_salt_len(cfg->cipher);

    if (!t->req_hdr_sent) {
        if (ss_random_bytes(t->req_salt, salt_len) != SS_OK) {
            tunnel_close(t);
            return;
        }
        uint8_t subkey[SS_MAX_KEY_LEN] = {};
        ss_derive_session_subkey(cfg->psk, cfg->psk_len, t->req_salt, salt_len, subkey, cfg->psk_len);
        ss_err_t err = ss_aead_stream_init(&t->enc_stream, cfg->cipher, subkey, cfg->psk_len, true);
        ss_memzero(subkey, sizeof(subkey));
        if (err != SS_OK) {
            tunnel_close(t);
            return;
        }

        size_t init_len = ss_bytebuf_len(&t->local_in);
        if (init_len > 32'768) {
            init_len = 32'768;
        }
        uint16_t pad_len = 0;
        if (init_len == 0) {
            uint8_t rnd = 0;
            (void)ss_random_bytes(&rnd, 1);
            pad_len = (uint16_t)(16U + (rnd % 64U)); /* SIP022: non-zero padding when no init payload */
        }

        uint8_t *var_pt = malloc(300 + pad_len + init_len);
        if (var_pt == nullptr) {
            tunnel_close(t);
            return;
        }
        size_t var_pt_len = 0;
        err = ss_tcp_encode_req_var_hdr(var_pt, 300 + pad_len + init_len,
                                        &t->target, pad_len,
                                        init_len > 0 ? ss_bytebuf_read_ptr(&t->local_in) : nullptr,
                                        init_len, &var_pt_len);
        if (err != SS_OK) {
            free(var_pt);
            tunnel_close(t);
            return;
        }

        uint8_t fixed_pt[SS_TCP_REQ_FIXED_HDR_PT_LEN];
        err = ss_tcp_encode_req_fixed_hdr(fixed_pt, ss_unix_time_sec(), (uint16_t)var_pt_len);
        if (err != SS_OK) {
            ss_memzero(var_pt, var_pt_len);
            free(var_pt);
            tunnel_close(t);
            return;
        }

        size_t total_ct = salt_len + (SS_TCP_REQ_FIXED_HDR_PT_LEN + SS_AEAD_TAG_LEN) +
                          (var_pt_len + SS_AEAD_TAG_LEN);
        if (ss_bytebuf_reserve(&t->to_server, total_ct, CLI_TCP_HARD_CAP) != SS_OK) {
            ss_memzero(var_pt, var_pt_len);
            free(var_pt);
            tunnel_close(t);
            return;
        }

        uint8_t *dst = ss_bytebuf_write_ptr(&t->to_server);
        memcpy(dst, t->req_salt, salt_len);
        dst += salt_len;

        err = ss_aead_stream_seal(&t->enc_stream, fixed_pt, sizeof(fixed_pt), dst);
        if (err == SS_OK) {
            dst += sizeof(fixed_pt) + SS_AEAD_TAG_LEN;
            err = ss_aead_stream_seal(&t->enc_stream, var_pt, var_pt_len, dst);
        }
        ss_memzero(fixed_pt, sizeof(fixed_pt));
        ss_memzero(var_pt, var_pt_len);
        free(var_pt);
        if (err != SS_OK) {
            tunnel_close(t);
            return;
        }

        t->to_server.tail += total_ct;
        if (init_len > 0) {
            ss_bytebuf_consume(&t->local_in, init_len);
        }
        t->req_hdr_sent = true;
    }

    while (!t->closed && ss_bytebuf_len(&t->local_in) > 0 &&
           ss_bytebuf_len(&t->to_server) < CLI_TCP_BUF_MAX) {
        size_t take = ss_bytebuf_len(&t->local_in);
        if (take > 32'768) {
            take = 32'768;
        }
        size_t total_ct = (2 + SS_AEAD_TAG_LEN) + (take + SS_AEAD_TAG_LEN);
        if (ss_bytebuf_reserve(&t->to_server, total_ct, CLI_TCP_HARD_CAP) != SS_OK) {
            tunnel_close(t);
            return;
        }
        uint8_t len_pt[2];
        ss_store_be16(len_pt, (uint16_t)take);
        uint8_t *dst = ss_bytebuf_write_ptr(&t->to_server);

        ss_err_t err = ss_aead_stream_seal(&t->enc_stream, len_pt, 2, dst);
        if (err == SS_OK) {
            err = ss_aead_stream_seal(&t->enc_stream, ss_bytebuf_read_ptr(&t->local_in),
                                      take, dst + 2 + SS_AEAD_TAG_LEN);
        }
        if (err != SS_OK) {
            tunnel_close(t);
            return;
        }
        t->to_server.tail += total_ct;
        ss_bytebuf_consume(&t->local_in, take);
    }

    if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
        size_t used = ss_bytebuf_len(&t->local_in) + ss_bytebuf_len(&t->to_server);
        uint16_t wnd = (used >= CLI_TCP_BUF_MAX)
                           ? 0
                           : (uint16_t)((CLI_TCP_BUF_MAX - used > 65535) ? 65535 : (CLI_TCP_BUF_MAX - used));
        ss_tun_tcp_set_rcv_wnd(t->tun_tcb, wnd);
    }
}

static void tunnel_flush_server(ss_tunnel_t *t) {
    while (!t->closed && t->remote_w.fd >= 0 && !t->remote_connecting &&
           ss_bytebuf_len(&t->to_server) > 0) {
        ssize_t n = send(t->remote_w.fd, ss_bytebuf_read_ptr(&t->to_server),
                         ss_bytebuf_len(&t->to_server), 0);
        if (n > 0) {
            ss_bytebuf_consume(&t->to_server, (size_t)n);
            t->last_active_ms = ss_monotonic_ms();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        tunnel_close(t);
        return;
    }
    tunnel_check_half_close(t);
}

static bool tunnel_local_can_accept_more(const ss_tunnel_t *t) {
    if (t->owner_kind == TUNNEL_OWNER_SOCKS5) {
        return ss_bytebuf_len(&t->to_local) < CLI_TCP_BUF_MAX;
    }
    if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
        return ss_tun_tcp_send_space(t->tun_tcb) >= SS_MAX_CHUNK_LEN;
    }
    return false;
}

static void tunnel_decrypt_s2c(ss_tunnel_t *t) {
    const ss_client_config_t *cfg = &t->cli->cfg;
    size_t salt_len = ss_cipher_salt_len(cfg->cipher);
    bool blocked_by_local = false;

    while (!t->closed) {
        size_t avail = ss_bytebuf_len(&t->from_server);
        const uint8_t *raw = ss_bytebuf_read_ptr(&t->from_server);

        if (t->s2c_state == S2C_READ_SALT) {
            if (avail < salt_len) break;
            uint8_t subkey[SS_MAX_KEY_LEN] = {};
            ss_derive_session_subkey(cfg->psk, cfg->psk_len, raw, salt_len, subkey, cfg->psk_len);
            ss_err_t err = ss_aead_stream_init(&t->dec_stream, cfg->cipher, subkey, cfg->psk_len, false);
            ss_memzero(subkey, sizeof(subkey));
            if (err != SS_OK) {
                tunnel_close(t);
                return;
            }
            ss_bytebuf_consume(&t->from_server, salt_len);
            t->s2c_state = S2C_READ_FIXED_HDR;
            continue;
        }

        if (t->s2c_state == S2C_READ_FIXED_HDR) {
            size_t pt_len = 1 + 8 + salt_len + 2;
            size_t need = pt_len + SS_AEAD_TAG_LEN;
            if (avail < need) break;
            uint8_t pt[1 + 8 + SS_MAX_SALT_LEN + 2];
            if (ss_aead_stream_open(&t->dec_stream, raw, need, pt) != SS_OK) {
                SS_LOGW("SIP022 response header auth failed");
                tunnel_close(t);
                return;
            }
            ss_bytebuf_consume(&t->from_server, need);
            uint16_t first_len = 0;
            ss_err_t err = ss_tcp_decode_resp_fixed_hdr(pt, pt_len, ss_unix_time_sec(),
                                                        t->req_salt, salt_len, &first_len);
            ss_memzero(pt, sizeof(pt));
            if (err != SS_OK) {
                SS_LOGW("SIP022 response header invalid: %s", ss_err_str(err));
                tunnel_close(t);
                return;
            }
            t->s2c_pending_len = first_len;
            t->s2c_state = S2C_READ_FIRST_CHUNK;
            continue;
        }

        if (!tunnel_local_can_accept_more(t)) {
            blocked_by_local = true;
            break;
        }

        if (t->s2c_state == S2C_READ_CHUNK_LEN) {
            size_t need = 2 + SS_AEAD_TAG_LEN;
            if (avail < need) break;
            uint8_t len_pt[2];
            if (ss_aead_stream_open(&t->dec_stream, raw, need, len_pt) != SS_OK) {
                tunnel_close(t);
                return;
            }
            ss_bytebuf_consume(&t->from_server, need);
            uint16_t clen = ss_load_be16(len_pt);
            if (clen == 0) {
                tunnel_close(t);
                return;
            }
            t->s2c_pending_len = clen;
            t->s2c_state = S2C_READ_CHUNK_PAYLOAD;
            continue;
        }

        /* S2C_READ_FIRST_CHUNK or S2C_READ_CHUNK_PAYLOAD */
        size_t need = (size_t)t->s2c_pending_len + SS_AEAD_TAG_LEN;
        if (avail < need) break;

        if (t->owner_kind == TUNNEL_OWNER_SOCKS5) {
            if (ss_bytebuf_reserve(&t->to_local, t->s2c_pending_len, CLI_TCP_HARD_CAP) != SS_OK) {
                tunnel_close(t);
                return;
            }
            uint8_t *dst = ss_bytebuf_write_ptr(&t->to_local);
            if (ss_aead_stream_open(&t->dec_stream, raw, need, dst) != SS_OK) {
                tunnel_close(t);
                return;
            }
            t->to_local.tail += t->s2c_pending_len;
        } else if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
            if (ss_tun_tcp_send_space(t->tun_tcb) < t->s2c_pending_len) {
                blocked_by_local = true;
                break;
            }
            uint8_t *plain = malloc(t->s2c_pending_len);
            if (plain == nullptr) {
                tunnel_close(t);
                return;
            }
            if (ss_aead_stream_open(&t->dec_stream, raw, need, plain) != SS_OK) {
                ss_memzero(plain, t->s2c_pending_len);
                free(plain);
                tunnel_close(t);
                return;
            }
            ss_err_t serr = ss_tun_tcp_send(t->tun_tcb, plain, t->s2c_pending_len, ss_monotonic_ms());
            ss_memzero(plain, t->s2c_pending_len);
            free(plain);
            if (serr != SS_OK) {
                tunnel_close(t);
                return;
            }
        }

        ss_bytebuf_consume(&t->from_server, need);
        t->s2c_state = S2C_READ_CHUNK_LEN;
    }

    if (!t->closed && t->remote_eof) {
        if (!blocked_by_local && ss_bytebuf_len(&t->from_server) > 0) {
            tunnel_close(t);
            return;
        }
        tunnel_check_half_close(t);
    }
}

static void tunnel_flush_local(ss_tunnel_t *t) {
    if (t->owner_kind != TUNNEL_OWNER_SOCKS5) {
        return;
    }
    while (!t->closed && t->local_w.fd >= 0 && ss_bytebuf_len(&t->to_local) > 0) {
        ssize_t n = send(t->local_w.fd, ss_bytebuf_read_ptr(&t->to_local),
                         ss_bytebuf_len(&t->to_local), 0);
        if (n > 0) {
            ss_bytebuf_consume(&t->to_local, (size_t)n);
            t->last_active_ms = ss_monotonic_ms();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        tunnel_close(t);
        return;
    }
    tunnel_check_half_close(t);
}

static void tunnel_update_interest(ss_tunnel_t *t) {
    if (t->closed) {
        return;
    }
    if (t->owner_kind == TUNNEL_OWNER_SOCKS5 && t->local_w.fd >= 0) {
        bool want_rd = !t->local_eof &&
                       (t->socks_st != SOCKS_ST_RELAY ||
                        (ss_bytebuf_len(&t->local_in) < CLI_TCP_BUF_MAX &&
                         ss_bytebuf_len(&t->to_server) < CLI_TCP_BUF_MAX));
        bool want_wr = ss_bytebuf_len(&t->to_local) > 0 && !t->local_wr_shutdown;
        kq_set_events(t->cli, &t->local_w, want_rd, want_wr);
    }
    if (t->remote_w.fd >= 0) {
        if (t->remote_connecting) {
            kq_set_events(t->cli, &t->remote_w, false, true);
        } else {
            bool want_rd = !t->remote_eof &&
                           ss_bytebuf_len(&t->from_server) < CLI_TCP_BUF_MAX &&
                           tunnel_local_can_accept_more(t);
            bool want_wr = ss_bytebuf_len(&t->to_server) > 0 && !t->remote_wr_shutdown;
            kq_set_events(t->cli, &t->remote_w, want_rd, want_wr);
        }
    }
}

static void tunnel_close(ss_tunnel_t *t) {
    if (t == nullptr || t->closed) {
        return;
    }
    t->closed = true;
    ss_client_ctx_t *cli = t->cli;

    kq_close_watcher(cli, &t->local_w);
    kq_close_watcher(cli, &t->remote_w);
    kq_close_watcher(cli, &t->socks_udp_w);

    if (t->owner_kind == TUNNEL_OWNER_TUN && t->tun_tcb != nullptr) {
        ss_tun_tcp_t *tcb = t->tun_tcb;
        t->tun_tcb = nullptr;
        tcb->app_ctx = nullptr;
        ss_tun_tcp_abort(tcb);
    }

    /* Close any SOCKS5 UDP flow owned by this control connection */
    for (ss_udp_flow_t *u = cli->udp_head; u != nullptr; ) {
        ss_udp_flow_t *next = u->list_next;
        if (!u->is_tun && u->socks_owner == t) {
            udp_flow_close(u);
        }
        u = next;
    }

    if (t->prev != nullptr) t->prev->next = t->next;
    else cli->tun_head = t->next;
    if (t->next != nullptr) t->next->prev = t->prev;
    else cli->tun_tail = t->prev;
    if (cli->tunnel_count > 0) cli->tunnel_count--;

    t->dead_next = cli->dead_tun_head;
    cli->dead_tun_head = t;
}

static void free_dead_tunnels(ss_client_ctx_t *cli) {
    ss_tunnel_t *t = cli->dead_tun_head;
    cli->dead_tun_head = nullptr;
    while (t != nullptr) {
        ss_tunnel_t *next = t->dead_next;
        ss_aead_stream_free(&t->enc_stream);
        ss_aead_stream_free(&t->dec_stream);
        ss_bytebuf_free(&t->local_in);
        ss_bytebuf_free(&t->to_server);
        ss_bytebuf_free(&t->from_server);
        ss_bytebuf_free(&t->to_local);
        ss_memzero(t, sizeof(*t));
        free(t);
        t = next;
    }
}

static void handle_tunnel_remote_event(ss_tunnel_t *t, int16_t filter, uint16_t flags) {
    if (t->closed) {
        return;
    }
    if (t->remote_connecting) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(t->remote_w.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            SS_LOGD("connect to Shadowsocks server failed: %s", strerror(so_err));
            tunnel_close(t);
            return;
        }
        t->remote_connecting = false;
        t->last_active_ms = ss_monotonic_ms();
        tunnel_encrypt_c2s(t);
        if (!t->closed) tunnel_flush_server(t);
        if (!t->closed) tunnel_update_interest(t);
        return;
    }

    if (filter == EVFILT_READ) {
        while (!t->closed && !t->remote_eof && ss_bytebuf_len(&t->from_server) < CLI_TCP_BUF_MAX) {
            if (ss_bytebuf_reserve(&t->from_server, 16'384, CLI_TCP_HARD_CAP) != SS_OK) {
                tunnel_close(t);
                return;
            }
            size_t space = ss_bytebuf_writable(&t->from_server);
            if (space > 32'768) space = 32'768;
            ssize_t n = recv(t->remote_w.fd, ss_bytebuf_write_ptr(&t->from_server), space, 0);
            if (n > 0) {
                t->from_server.tail += (size_t)n;
                t->last_active_ms = ss_monotonic_ms();
                continue;
            }
            if (n == 0) {
                t->remote_eof = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            tunnel_close(t);
            return;
        }
        if (!t->closed) tunnel_decrypt_s2c(t);
        if (!t->closed) tunnel_flush_local(t);
    } else if (filter == EVFILT_WRITE) {
        tunnel_flush_server(t);
        if (!t->closed) {
            tunnel_encrypt_c2s(t);
            if (!t->closed) tunnel_flush_server(t);
        }
    }

    if (!t->closed && (flags & EV_EOF) != 0 && filter == EVFILT_READ && !t->remote_eof) {
        t->remote_eof = true;
        tunnel_decrypt_s2c(t);
    }
    if (!t->closed) {
        tunnel_update_interest(t);
    }
}

/* --- SIP022 UDP Client Session Manager --- */
static size_t udp_bucket_key(bool is_tun, const ss_tun_ip_t *ip, uint16_t port, uintptr_t owner) {
    uint64_t h = 0xCBF29CE484222325ULL;
    if (is_tun && ip != nullptr) {
        h ^= ip->ver;
        size_t len = (ip->ver == 6U) ? 16U : 4U;
        for (size_t i = 0; i < len; ++i) {
            h ^= ip->bytes[i];
            h *= 0x100000001B3ULL;
        }
        h ^= port;
    } else {
        h ^= ((uint64_t)owner ^ 0xA5A5A5A5ULL);
    }
    h ^= h >> 33U;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33U;
    return (size_t)(h & (CLI_UDP_BUCKETS - 1));
}

static ss_udp_flow_t *udp_get_or_create(ss_client_ctx_t *cli, bool is_tun,
                                        const ss_tun_ip_t *src_ip, uint16_t src_port,
                                        ss_tunnel_t *socks_owner) {
    size_t b = udp_bucket_key(is_tun, src_ip, src_port, (uintptr_t)socks_owner);
    for (ss_udp_flow_t *u = cli->udp_buckets[b]; u != nullptr; u = u->hash_next) {
        if (u->closed || u->is_tun != is_tun) continue;
        if (is_tun && src_ip != nullptr &&
            u->tun_src_port == src_port && ss_tun_ip_eq(&u->tun_src_ip, src_ip)) {
            u->last_active_ms = ss_monotonic_ms();
            return u;
        }
        if (!is_tun && u->socks_owner == socks_owner) {
            u->last_active_ms = ss_monotonic_ms();
            return u;
        }
    }

    if (cli->udp_count >= cli->cfg.max_udp_sessions && cli->udp_head != nullptr) {
        udp_flow_close(cli->udp_head);
    }

    int rfd = socket(cli->server_sa.ss_family, SOCK_DGRAM, 0);
    if (rfd < 0) {
        return nullptr;
    }
    set_nonblock_cloexec(rfd);
    if (cli->bind_ifindex != 0) {
        (void)ss_macos_bind_socket_if(rfd, cli->server_sa.ss_family, cli->bind_ifindex);
    }
    if (connect(rfd, (const struct sockaddr *)&cli->server_sa, cli->server_sa_len) != 0) {
        close(rfd);
        return nullptr;
    }

    ss_udp_flow_t *u = calloc(1, sizeof(ss_udp_flow_t));
    if (u == nullptr) {
        close(rfd);
        return nullptr;
    }
    u->cli = cli;
    u->is_tun = is_tun;
    if (is_tun && src_ip != nullptr) {
        u->tun_src_ip = *src_ip;
    }
    u->tun_src_port = src_port;
    u->socks_owner = socks_owner;
    u->last_active_ms = ss_monotonic_ms();
    ss_replay_window_init(&u->replay);

    if (ss_random_bytes(u->client_sid, SS_UDP_SESSION_ID_LEN) != SS_OK) {
        close(rfd);
        free(u);
        return nullptr;
    }
    if (cli->cfg.cipher == SS_CIPHER_AES_128_GCM || cli->cfg.cipher == SS_CIPHER_AES_256_GCM) {
        ss_derive_session_subkey(cli->cfg.psk, cli->cfg.psk_len,
                                 u->client_sid, SS_UDP_SESSION_ID_LEN,
                                 u->client_subkey, cli->cfg.psk_len);
    }

    u->remote_w = (kq_watcher_t){
        .kind = KQ_IO_UDP_REMOTE,
        .dead = false,
        .fd = rfd,
        .owner = u,
    };
    kq_set_events(cli, &u->remote_w, true, false);

    u->hash_next = cli->udp_buckets[b];
    cli->udp_buckets[b] = u;
    u->list_prev = cli->udp_tail;
    if (cli->udp_tail != nullptr) cli->udp_tail->list_next = u;
    else cli->udp_head = u;
    cli->udp_tail = u;
    cli->udp_count++;
    return u;
}

static void udp_flow_send(ss_udp_flow_t *u, const ss_addr_t *target,
                          const uint8_t *payload, size_t payload_len) {
    ss_client_ctx_t *cli = u->cli;
    const ss_client_config_t *cfg = &cli->cfg;
    uint8_t out_buf[65536];
    size_t out_len = 0;

    const uint8_t *subkey = (cfg->cipher == SS_CIPHER_AES_128_GCM ||
                             cfg->cipher == SS_CIPHER_AES_256_GCM)
                                ? u->client_subkey
                                : nullptr;

    if (ss_udp_encode_c2s(cfg->cipher, cfg->psk, cfg->psk_len, subkey,
                          u->client_sid, u->next_pkt_id, ss_unix_time_sec(),
                          target, payload, payload_len,
                          out_buf, sizeof(out_buf), &out_len) != SS_OK) {
        return;
    }
    u->next_pkt_id++;
    u->last_active_ms = ss_monotonic_ms();
    (void)send(u->remote_w.fd, out_buf, out_len, 0);
}

static void handle_udp_remote_event(ss_udp_flow_t *u) {
    if (u->closed) {
        return;
    }
    ss_client_ctx_t *cli = u->cli;
    const ss_client_config_t *cfg = &cli->cfg;
    uint8_t raw[65536];
    uint8_t scratch[65536];

    for (size_t iter = 0; iter < 32; ++iter) {
        ssize_t n = recv(u->remote_w.fd, raw, sizeof(raw), 0);
        if (n <= 0) {
            break;
        }
        ss_udp_s2c_packet_t pkt = {};
        if (ss_udp_decode_s2c(cfg->cipher, cfg->psk, cfg->psk_len, raw, (size_t)n,
                              ss_unix_time_sec(), u->client_sid,
                              scratch, sizeof(scratch), &pkt) != SS_OK) {
            continue;
        }

        if (!u->has_srv_sid || memcmp(u->srv_sid, pkt.server_session_id, SS_UDP_SESSION_ID_LEN) != 0) {
            memcpy(u->srv_sid, pkt.server_session_id, SS_UDP_SESSION_ID_LEN);
            u->has_srv_sid = true;
            ss_replay_window_init(&u->replay);
        }
        if (!ss_replay_window_accept(&u->replay, pkt.packet_id)) {
            continue;
        }
        u->last_active_ms = ss_monotonic_ms();

        if (u->is_tun) {
            if (pkt.src.atyp == SS_ATYP_IPV4 && u->tun_src_ip.ver == 4U) {
                uint32_t src_ip_be = 0;
                memcpy(&src_ip_be, pkt.src.ipv4, 4);
                ss_tun_ip_t src = ss_tun_ip_v4(src_ip_be);
                ss_tun_send_udp(&cli->tun_stack, &src, pkt.src.port,
                                &u->tun_src_ip, u->tun_src_port,
                                pkt.payload, pkt.payload_len);
            } else if (pkt.src.atyp == SS_ATYP_IPV6 && u->tun_src_ip.ver == 6U) {
                ss_tun_ip_t src = ss_tun_ip_v6(pkt.src.ipv6);
                ss_tun_send_udp(&cli->tun_stack, &src, pkt.src.port,
                                &u->tun_src_ip, u->tun_src_port,
                                pkt.payload, pkt.payload_len);
            }
        } else if (u->socks_owner != nullptr && !u->socks_owner->closed &&
                   u->socks_owner->socks_udp_w.fd >= 0 &&
                   u->socks_owner->socks_udp_peer_known) {
            uint8_t s5[65536];
            ss_writer_t w = ss_writer_init(s5, sizeof(s5));
            if (ss_write_u8(&w, 0) == SS_OK &&
                ss_write_u8(&w, 0) == SS_OK &&
                ss_write_u8(&w, 0) == SS_OK &&
                ss_addr_encode(&w, &pkt.src) == SS_OK &&
                ss_write_bytes(&w, pkt.payload, pkt.payload_len) == SS_OK) {
                (void)sendto(u->socks_owner->socks_udp_w.fd, s5, w.pos, 0,
                             (const struct sockaddr *)&u->socks_owner->socks_udp_peer,
                             u->socks_owner->socks_udp_peer_len);
            }
        }
    }
}

static void udp_flow_close(ss_udp_flow_t *u) {
    if (u == nullptr || u->closed) {
        return;
    }
    u->closed = true;
    ss_client_ctx_t *cli = u->cli;
    kq_close_watcher(cli, &u->remote_w);

    size_t b = udp_bucket_key(u->is_tun, &u->tun_src_ip, u->tun_src_port, (uintptr_t)u->socks_owner);
    ss_udp_flow_t **pp = &cli->udp_buckets[b];
    while (*pp != nullptr) {
        if (*pp == u) {
            *pp = u->hash_next;
            break;
        }
        pp = &(*pp)->hash_next;
    }
    if (u->list_prev != nullptr) u->list_prev->list_next = u->list_next;
    else cli->udp_head = u->list_next;
    if (u->list_next != nullptr) u->list_next->list_prev = u->list_prev;
    else cli->udp_tail = u->list_prev;
    if (cli->udp_count > 0) cli->udp_count--;

    u->dead_next = cli->dead_udp_head;
    cli->dead_udp_head = u;
}

static void free_dead_udp(ss_client_ctx_t *cli) {
    ss_udp_flow_t *u = cli->dead_udp_head;
    cli->dead_udp_head = nullptr;
    while (u != nullptr) {
        ss_udp_flow_t *next = u->dead_next;
        ss_memzero(u, sizeof(*u));
        free(u);
        u = next;
    }
}

/* --- TUN Stack Callbacks --- */
static bool tun_on_tcp_open(void *ctx, ss_tun_tcp_t *tcb, const ss_tun_ip_t *dst_ip, uint16_t dst_port) {
    ss_client_ctx_t *cli = ctx;
    ss_tunnel_t *t = tunnel_alloc(cli, TUNNEL_OWNER_TUN);
    if (t == nullptr) {
        return false;
    }
    t->tun_tcb = tcb;
    tcb->app_ctx = t;

    ss_addr_t target = {.port = dst_port};
    if (dst_ip->ver == 4U) {
        target.atyp = SS_ATYP_IPV4;
        memcpy(target.ipv4, dst_ip->bytes, 4);
    } else if (dst_ip->ver == 6U) {
        target.atyp = SS_ATYP_IPV6;
        memcpy(target.ipv6, dst_ip->bytes, 16);
    } else {
        t->tun_tcb = nullptr;
        tcb->app_ctx = nullptr;
        tunnel_close(t);
        return false;
    }

    if (tunnel_connect_server(t, &target) != SS_OK) {
        t->tun_tcb = nullptr;
        tcb->app_ctx = nullptr;
        tunnel_close(t);
        return false;
    }
    return true;
}

static void tun_on_tcp_data(void *ctx, ss_tun_tcp_t *tcb, const uint8_t *data, size_t len) {
    (void)ctx;
    ss_tunnel_t *t = tcb->app_ctx;
    if (t == nullptr || t->closed) {
        return;
    }
    if (ss_bytebuf_append(&t->local_in, data, len, CLI_TCP_HARD_CAP) != SS_OK) {
        tunnel_close(t);
        return;
    }
    t->last_active_ms = ss_monotonic_ms();
    tunnel_encrypt_c2s(t);
    if (!t->closed) tunnel_flush_server(t);
    if (!t->closed) tunnel_update_interest(t);
}

static void tun_on_tcp_fin(void *ctx, ss_tun_tcp_t *tcb) {
    (void)ctx;
    ss_tunnel_t *t = tcb->app_ctx;
    if (t == nullptr || t->closed) {
        return;
    }
    t->local_eof = true;
    tunnel_encrypt_c2s(t);
    if (!t->closed) tunnel_flush_server(t);
    if (!t->closed) tunnel_update_interest(t);
}

static void tun_on_tcp_writable(void *ctx, ss_tun_tcp_t *tcb) {
    (void)ctx;
    ss_tunnel_t *t = tcb->app_ctx;
    if (t == nullptr || t->closed) {
        return;
    }
    tunnel_decrypt_s2c(t);
    if (!t->closed) tunnel_update_interest(t);
}

static void tun_on_tcp_close(void *ctx, ss_tun_tcp_t *tcb) {
    (void)ctx;
    ss_tunnel_t *t = tcb->app_ctx;
    if (t == nullptr) {
        return;
    }
    t->tun_tcb = nullptr;
    tcb->app_ctx = nullptr;
    tunnel_close(t);
}

static void tun_on_udp_packet(void *ctx, const ss_tun_ip_t *src_ip, uint16_t src_port,
                              const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                              const uint8_t *payload, size_t payload_len) {
    ss_client_ctx_t *cli = ctx;
    ss_udp_flow_t *u = udp_get_or_create(cli, true, src_ip, src_port, nullptr);
    if (u == nullptr) {
        return;
    }
    ss_addr_t target = {.port = dst_port};
    if (dst_ip->ver == 4U) {
        target.atyp = SS_ATYP_IPV4;
        memcpy(target.ipv4, dst_ip->bytes, 4);
    } else if (dst_ip->ver == 6U) {
        target.atyp = SS_ATYP_IPV6;
        memcpy(target.ipv6, dst_ip->bytes, 16);
    } else {
        return;
    }
    udp_flow_send(u, &target, payload, payload_len);
}

static void handle_tun_read_event(ss_client_ctx_t *cli) {
    uint8_t pkt[4096];
    uint64_t now = ss_monotonic_ms();
    for (size_t iter = 0; iter < 64; ++iter) {
        size_t pkt_len = 0;
        if (cli->tun_is_test_sock) {
            uint8_t frame[4 + 4096];
            struct sockaddr_un peer = {};
            socklen_t peer_len = sizeof(peer);
            ssize_t n = recvfrom(cli->tun_w.fd, frame, sizeof(frame), 0,
                                 (struct sockaddr *)&peer, &peer_len);
            if (n <= 4) {
                break;
            }
            cli->tun_test_peer = peer;
            cli->tun_test_peer_len = peer_len;
            cli->tun_test_peer_valid = true;
            pkt_len = (size_t)n - 4;
            memcpy(pkt, frame + 4, pkt_len);
        } else {
            ss_err_t err = ss_utun_read(cli->tun_w.fd, pkt, sizeof(pkt), &pkt_len);
            if (err != SS_OK) {
                break;
            }
        }
        ss_tun_stack_input(&cli->tun_stack, pkt, pkt_len, now);
    }
}

/* --- SOCKS5 Server (CONNECT + UDP ASSOCIATE) --- */
static void socks5_send_reply(ss_tunnel_t *t, uint8_t rep, uint32_t bind_ip_be, uint16_t bind_port) {
    uint8_t resp[10] = {0x05, rep, 0x00, 0x01};
    memcpy(resp + 4, &bind_ip_be, 4);
    ss_store_be16(resp + 8, bind_port);
    (void)ss_bytebuf_append(&t->to_local, resp, sizeof(resp), CLI_TCP_HARD_CAP);
}

static void handle_socks_udp_event(ss_tunnel_t *t) {
    if (t->closed || t->socks_udp_w.fd < 0) {
        return;
    }
    uint8_t buf[65536];
    for (size_t iter = 0; iter < 32; ++iter) {
        struct sockaddr_storage peer = {};
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(t->socks_udp_w.fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &plen);
        if (n <= 4) {
            break;
        }
        /* RFC 1928 UDP header: RSV(2)=0, FRAG(1)=0, ATYP, ADDR, PORT, DATA */
        if (buf[0] != 0 || buf[1] != 0 || buf[2] != 0) {
            continue;
        }
        ss_reader_t r = ss_reader_init(buf + 3, (size_t)n - 3);
        ss_addr_t target = {};
        if (ss_addr_decode(&r, &target) != SS_OK) {
            continue;
        }
        size_t payload_len = ss_reader_remaining(&r);
        const uint8_t *payload = nullptr;
        if (ss_read_slice(&r, &payload, payload_len) != SS_OK) {
            continue;
        }
        t->socks_udp_peer = peer;
        t->socks_udp_peer_len = plen;
        t->socks_udp_peer_known = true;
        t->last_active_ms = ss_monotonic_ms();

        ss_udp_flow_t *u = udp_get_or_create(t->cli, false, nullptr, 0, t);
        if (u != nullptr) {
            udp_flow_send(u, &target, payload, payload_len);
        }
    }
}

static void process_socks5_input(ss_tunnel_t *t) {
    while (!t->closed) {
        size_t avail = ss_bytebuf_len(&t->local_in);
        const uint8_t *buf = ss_bytebuf_read_ptr(&t->local_in);

        if (t->socks_st == SOCKS_ST_GREETING) {
            if (avail < 2) break;
            if (buf[0] != 0x05) {
                tunnel_close(t);
                return;
            }
            size_t nmethods = buf[1];
            if (avail < 2 + nmethods) break;
            bool has_noauth = false;
            for (size_t i = 0; i < nmethods; ++i) {
                if (buf[2 + i] == 0x00) has_noauth = true;
            }
            ss_bytebuf_consume(&t->local_in, 2 + nmethods);
            if (!has_noauth) {
                uint8_t reject[2] = {0x05, 0xFF};
                (void)ss_bytebuf_append(&t->to_local, reject, 2, CLI_TCP_HARD_CAP);
                tunnel_flush_local(t);
                tunnel_close(t);
                return;
            }
            uint8_t ok[2] = {0x05, 0x00};
            (void)ss_bytebuf_append(&t->to_local, ok, 2, CLI_TCP_HARD_CAP);
            t->socks_st = SOCKS_ST_REQUEST;
            continue;
        }

        if (t->socks_st == SOCKS_ST_REQUEST) {
            if (avail < 7) break;
            if (buf[0] != 0x05 || buf[2] != 0x00) {
                tunnel_close(t);
                return;
            }
            uint8_t cmd = buf[1];
            ss_reader_t r = ss_reader_init(buf + 3, avail - 3);
            ss_addr_t target = {};
            ss_err_t err = ss_addr_decode(&r, &target);
            if (err == SS_ERR_BOUNDS) {
                break; /* wait for more bytes */
            }
            if (err != SS_OK) {
                tunnel_close(t);
                return;
            }
            ss_bytebuf_consume(&t->local_in, 3 + r.pos);

            if (cmd == 0x01) { /* CONNECT */
                if (tunnel_connect_server(t, &target) != SS_OK) {
                    socks5_send_reply(t, 0x05, 0, 0);
                    tunnel_flush_local(t);
                    tunnel_close(t);
                    return;
                }
                socks5_send_reply(t, 0x00, htonl(INADDR_LOOPBACK), 0);
                t->socks_st = SOCKS_ST_RELAY;
                continue;
            } else if (cmd == 0x03) { /* UDP ASSOCIATE */
                int ufd = socket(AF_INET, SOCK_DGRAM, 0);
                if (ufd < 0) {
                    socks5_send_reply(t, 0x01, 0, 0);
                    tunnel_flush_local(t);
                    tunnel_close(t);
                    return;
                }
                set_nonblock_cloexec(ufd);
                struct sockaddr_in sin = {
                    .sin_family = AF_INET,
                    .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                    .sin_port = 0,
                };
                if (bind(ufd, (const struct sockaddr *)&sin, sizeof(sin)) != 0) {
                    close(ufd);
                    tunnel_close(t);
                    return;
                }
                socklen_t slen = sizeof(sin);
                (void)getsockname(ufd, (struct sockaddr *)&sin, &slen);
                t->socks_udp_w = (kq_watcher_t){
                    .kind = KQ_IO_SOCKS_UDP,
                    .dead = false,
                    .fd = ufd,
                    .owner = t,
                };
                kq_set_events(t->cli, &t->socks_udp_w, true, false);
                socks5_send_reply(t, 0x00, sin.sin_addr.s_addr, ntohs(sin.sin_port));
                t->socks_st = SOCKS_ST_UDP_ASSOC;
                break;
            } else {
                socks5_send_reply(t, 0x07, 0, 0);
                tunnel_flush_local(t);
                tunnel_close(t);
                return;
            }
        }

        if (t->socks_st == SOCKS_ST_RELAY) {
            tunnel_encrypt_c2s(t);
            if (!t->closed) tunnel_flush_server(t);
            break;
        }

        /* SOCKS_ST_UDP_ASSOC: ignore any TCP payload until TCP closes */
        ss_bytebuf_reset(&t->local_in);
        break;
    }
}

static void handle_socks_client_event(ss_tunnel_t *t, int16_t filter) {
    if (t->closed) {
        return;
    }
    if (filter == EVFILT_READ) {
        while (!t->closed && !t->local_eof && ss_bytebuf_len(&t->local_in) < CLI_TCP_BUF_MAX) {
            if (ss_bytebuf_reserve(&t->local_in, 16'384, CLI_TCP_HARD_CAP) != SS_OK) {
                tunnel_close(t);
                return;
            }
            size_t space = ss_bytebuf_writable(&t->local_in);
            if (space > 32'768) space = 32'768;
            ssize_t n = recv(t->local_w.fd, ss_bytebuf_write_ptr(&t->local_in), space, 0);
            if (n > 0) {
                t->local_in.tail += (size_t)n;
                t->last_active_ms = ss_monotonic_ms();
                continue;
            }
            if (n == 0) {
                t->local_eof = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            tunnel_close(t);
            return;
        }
        if (!t->closed) process_socks5_input(t);
        if (!t->closed && t->local_eof) {
            if (t->socks_st != SOCKS_ST_RELAY) {
                tunnel_close(t);
                return;
            }
            tunnel_check_half_close(t);
        }
        if (!t->closed) tunnel_flush_local(t);
    } else if (filter == EVFILT_WRITE) {
        tunnel_flush_local(t);
        if (!t->closed && t->socks_st == SOCKS_ST_RELAY) {
            tunnel_decrypt_s2c(t);
            if (!t->closed) tunnel_flush_local(t);
        }
    }
    if (!t->closed) {
        tunnel_update_interest(t);
    }
}

static void handle_socks_accept(ss_client_ctx_t *cli) {
    while (true) {
        struct sockaddr_storage ca = {};
        socklen_t cl = sizeof(ca);
        int cfd = accept(cli->socks_listen_w.fd, (struct sockaddr *)&ca, &cl);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        set_nonblock_cloexec(cfd);
        set_tcp_nodelay(cfd);

        ss_tunnel_t *t = tunnel_alloc(cli, TUNNEL_OWNER_SOCKS5);
        if (t == nullptr) {
            close(cfd);
            continue;
        }
        t->socks_st = SOCKS_ST_GREETING;
        t->local_w = (kq_watcher_t){
            .kind = KQ_IO_SOCKS_CLIENT,
            .dead = false,
            .fd = cfd,
            .owner = t,
        };
        kq_set_events(cli, &t->local_w, true, false);
    }
}

/* --- Server Address Resolution & Setup --- */
static ss_err_t resolve_server_addr(const char *host, uint16_t port,
                                    struct sockaddr_storage *out, socklen_t *out_len,
                                    char *ip_str, size_t ip_cap) {
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM};
    struct addrinfo *ai = nullptr;
    if (getaddrinfo(host, pstr, &hints, &ai) != 0 || ai == nullptr) {
        SS_LOGE("failed to resolve Shadowsocks server '%s'", host);
        return SS_ERR_IO;
    }
    const struct addrinfo *chosen = nullptr;
    for (const struct addrinfo *it = ai; it != nullptr; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addrlen <= sizeof(*out)) {
            chosen = it;
            break;
        }
        if (chosen == nullptr && it->ai_family == AF_INET6 && it->ai_addrlen <= sizeof(*out)) {
            chosen = it;
        }
    }
    if (chosen == nullptr) {
        freeaddrinfo(ai);
        return SS_ERR_IO;
    }
    memcpy(out, chosen->ai_addr, chosen->ai_addrlen);
    *out_len = chosen->ai_addrlen;
    if (chosen->ai_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)chosen->ai_addr;
        (void)inet_ntop(AF_INET, &sin->sin_addr, ip_str, (socklen_t)ip_cap);
    } else {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)chosen->ai_addr;
        (void)inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str, (socklen_t)ip_cap);
    }
    freeaddrinfo(ai);
    return SS_OK;
}

static int bind_socks5_listener(const char *ip, uint16_t port) {
    struct sockaddr_storage ss = {};
    socklen_t slen = 0;
    int fam = AF_INET;
    struct in_addr a4 = {};
    struct in6_addr a6 = {};
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        slen = sizeof(*sin);
    } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
        fam = AF_INET6;
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        slen = sizeof(*sin6);
    } else {
        return -1;
    }
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    set_nonblock_cloexec(fd);
    if (bind(fd, (const struct sockaddr *)&ss, slen) != 0 || listen(fd, 128) != 0) {
        SS_LOGE("SOCKS5 bind/listen %s:%u failed: %s", ip, (unsigned)port, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

ss_err_t ss_client_run(const ss_client_config_t *cfg, const ss_client_opts_t *opts) {
    if (cfg == nullptr) {
        return SS_ERR_INVALID_ARG;
    }

    ss_client_ctx_t cli = {
        .cfg = *cfg,
        .kq = -1,
        .running = true,
        .utun = {.fd = -1},
        .tun_w = {.fd = -1, .dead = true},
        .socks_listen_w = {.fd = -1, .dead = true},
    };
    cli.udp_buckets = calloc(CLI_UDP_BUCKETS, sizeof(ss_udp_flow_t *));
    if (cli.udp_buckets == nullptr) {
        return SS_ERR_NOMEM;
    }

    ss_err_t err = resolve_server_addr(cfg->server_host, cfg->server_port,
                                       &cli.server_sa, &cli.server_sa_len,
                                       cli.server_ip_str, sizeof(cli.server_ip_str));
    if (err != SS_OK) {
        free(cli.udp_buckets);
        return err;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);

    cli.kq = kqueue();
    if (cli.kq < 0) {
        free(cli.udp_buckets);
        return SS_ERR_IO;
    }

    struct kevent init_ev[3];
    EV_SET(&init_ev[0], SIGINT,  EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    EV_SET(&init_ev[1], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    EV_SET(&init_ev[2], 1,       EVFILT_TIMER,  EV_ADD | EV_ENABLE, 0, 100, nullptr); /* 100ms */
    if (kevent(cli.kq, init_ev, 3, nullptr, 0, nullptr) != 0) {
        err = SS_ERR_IO;
        goto cleanup;
    }

    /* Setup TUN mode (real macOS utun OR virtual test socket) */
    bool use_test_tun = (opts != nullptr && opts->tun_test_sock_path != nullptr &&
                         opts->tun_test_sock_path[0] != '\0');
    if (cfg->tun_enabled || use_test_tun) {
        ss_tun_callbacks_t cbs = {
            .user_ctx = &cli,
            .write_ip = tun_write_ip_cb,
            .on_tcp_open = tun_on_tcp_open,
            .on_tcp_data = tun_on_tcp_data,
            .on_tcp_fin = tun_on_tcp_fin,
            .on_tcp_writable = tun_on_tcp_writable,
            .on_tcp_close = tun_on_tcp_close,
            .on_udp_packet = tun_on_udp_packet,
        };
        err = ss_tun_stack_init(&cli.tun_stack, cfg->tun_mtu, cfg->tcp_timeout_sec,
                                cfg->max_connections, cbs);
        if (err != SS_OK) {
            goto cleanup;
        }

        if (use_test_tun) {
            int sfd = socket(AF_UNIX, SOCK_DGRAM, 0);
            if (sfd < 0) {
                err = SS_ERR_IO;
                goto cleanup;
            }
            set_nonblock_cloexec(sfd);
            struct sockaddr_un un = {.sun_family = AF_UNIX};
            snprintf(un.sun_path, sizeof(un.sun_path), "%s", opts->tun_test_sock_path);
            unlink(un.sun_path);
            if (bind(sfd, (const struct sockaddr *)&un, sizeof(un)) != 0) {
                close(sfd);
                err = SS_ERR_IO;
                goto cleanup;
            }
            cli.tun_active = true;
            cli.tun_is_test_sock = true;
            cli.tun_w = (kq_watcher_t){.kind = KQ_IO_TUN, .fd = sfd, .owner = &cli};
            kq_set_events(&cli, &cli.tun_w, true, false);
            SS_LOGI("TUN test mode listening on unix dgram %s (mtu=%u)",
                    opts->tun_test_sock_path, (unsigned)cfg->tun_mtu);
        } else {
            char orig_if4[32] = {};
            char orig_gw4[64] = {};
            unsigned int orig_idx4 = 0;
            char orig_if6[32] = {};
            char orig_gw6[64] = {};
            unsigned int orig_idx6 = 0;

            if (cfg->bind_interface[0] != '\0') {
                snprintf(orig_if4, sizeof(orig_if4), "%s", cfg->bind_interface);
                snprintf(orig_if6, sizeof(orig_if6), "%s", cfg->bind_interface);
                orig_idx4 = if_nametoindex(orig_if4);
                orig_idx6 = orig_idx4;
                if (orig_idx4 == 0) {
                    SS_LOGW("bind_interface '%s' not found (if_nametoindex=0)", cfg->bind_interface);
                }
                (void)ss_utun_detect_default_route(false, cfg->bind_interface, nullptr, 0,
                                                   orig_gw4, sizeof(orig_gw4), nullptr);
                (void)ss_utun_detect_default_route(true, cfg->bind_interface, nullptr, 0,
                                                   orig_gw6, sizeof(orig_gw6), nullptr);
            } else {
                (void)ss_utun_detect_default_route(false, nullptr, orig_if4, sizeof(orig_if4),
                                                   orig_gw4, sizeof(orig_gw4), &orig_idx4);
                (void)ss_utun_detect_default_route(true, nullptr, orig_if6, sizeof(orig_if6),
                                                   orig_gw6, sizeof(orig_gw6), &orig_idx6);
            }

            if (cfg->tun_bypass_gateway[0] != '\0') {
                snprintf(orig_gw4, sizeof(orig_gw4), "%s", cfg->tun_bypass_gateway);
            }
            if (cfg->tun_bypass_gateway6[0] != '\0') {
                snprintf(orig_gw6, sizeof(orig_gw6), "%s", cfg->tun_bypass_gateway6);
            }

            if (cli.server_sa.ss_family == AF_INET6) {
                cli.bind_ifindex = (orig_idx6 != 0) ? orig_idx6 : orig_idx4;
            } else {
                cli.bind_ifindex = (orig_idx4 != 0) ? orig_idx4 : orig_idx6;
            }
            const char *chosen_if = (cli.server_sa.ss_family == AF_INET6 && orig_if6[0] != '\0')
                                        ? orig_if6
                                        : orig_if4;
            if (chosen_if[0] != '\0' || cli.bind_ifindex != 0) {
                SS_LOGI("detected egress interface '%s' (index=%u, gw4=%s, gw6=%s) for anti-loop",
                        chosen_if[0] != '\0' ? chosen_if : "?",
                        cli.bind_ifindex,
                        orig_gw4[0] != '\0' ? orig_gw4 : "none",
                        orig_gw6[0] != '\0' ? orig_gw6 : "none");
            }

            err = ss_utun_open(cfg->tun_name, &cli.utun);
            if (err != SS_OK) {
                goto cleanup;
            }
            err = ss_utun_configure(&cli.utun, cfg->tun_ipv4, cfg->tun_peer_ipv4,
                                    cfg->tun_netmask,
                                    cfg->tun_ipv6_enabled ? cfg->tun_ipv6 : nullptr,
                                    cfg->tun_ipv6_prefix, cfg->tun_mtu);
            if (err != SS_OK) {
                goto cleanup;
            }
            if (cfg->tun_auto_route) {
                err = ss_utun_setup_routes(&cli.utun, cli.server_ip_str,
                                           orig_gw4, orig_gw6, cfg->tun_ipv6_enabled,
                                           cfg->bypass_cidrs, cfg->bypass_cidr_count);
                if (err != SS_OK) {
                    goto cleanup;
                }
            }

            cli.tun_active = true;
            cli.tun_w = (kq_watcher_t){.kind = KQ_IO_TUN, .fd = cli.utun.fd, .owner = &cli};
            kq_set_events(&cli, &cli.tun_w, true, false);
            SS_LOGI("TUN active on %s (v4=%s<->%s, v6=%s, mtu=%u)",
                    cli.utun.ifname, cfg->tun_ipv4, cfg->tun_peer_ipv4,
                    cfg->tun_ipv6_enabled ? cfg->tun_ipv6 : "off", (unsigned)cfg->tun_mtu);
        }
    }

    /* Setup local SOCKS5 listener */
    if (cfg->socks5_enabled) {
        int sfd = bind_socks5_listener(cfg->socks5_addr, cfg->socks5_port);
        if (sfd < 0) {
            err = SS_ERR_IO;
            goto cleanup;
        }
        cli.socks_listen_w = (kq_watcher_t){.kind = KQ_IO_SOCKS_LISTEN, .fd = sfd, .owner = &cli};
        kq_set_events(&cli, &cli.socks_listen_w, true, false);
        SS_LOGI("SOCKS5 listening on %s:%u (TCP + UDP)",
                cfg->socks5_addr, (unsigned)cfg->socks5_port);
    }

    SS_LOGI("ss2022-client connected profile -> %s:%u (%s)",
            cli.server_ip_str, (unsigned)cfg->server_port, ss_cipher_name(cfg->cipher));

    uint64_t last_sweep_ms = ss_monotonic_ms();
    struct kevent evs[128];

    while (cli.running) {
        int n = kevent(cli.kq, nullptr, 0, evs, 128, nullptr);
        if (n < 0) {
            if (errno == EINTR) continue;
            SS_LOGE("kevent failed: %s", strerror(errno));
            err = SS_ERR_IO;
            break;
        }

        for (int i = 0; i < n; ++i) {
            if (evs[i].filter == EVFILT_SIGNAL) {
                SS_LOGI("received signal %lu, shutting down cleanly", (unsigned long)evs[i].ident);
                cli.running = false;
                break;
            }
            if (evs[i].filter == EVFILT_TIMER) {
                uint64_t now = ss_monotonic_ms();
                if (cli.tun_active) {
                    ss_tun_stack_tick(&cli.tun_stack, now);
                }
                if (now >= last_sweep_ms + 1000ULL) {
                    last_sweep_ms = now;
                    uint64_t tcp_lim = (uint64_t)cfg->tcp_timeout_sec * 1000ULL;
                    for (ss_tunnel_t *t = cli.tun_head; t != nullptr; ) {
                        ss_tunnel_t *next = t->next;
                        if (now > t->last_active_ms && (now - t->last_active_ms) >= tcp_lim) {
                            tunnel_close(t);
                        }
                        t = next;
                    }
                    uint64_t udp_lim = (uint64_t)cfg->udp_timeout_sec * 1000ULL;
                    for (ss_udp_flow_t *u = cli.udp_head; u != nullptr; ) {
                        ss_udp_flow_t *next = u->list_next;
                        if (now > u->last_active_ms && (now - u->last_active_ms) >= udp_lim) {
                            udp_flow_close(u);
                        }
                        u = next;
                    }
                }
                continue;
            }

            kq_watcher_t *w = evs[i].udata;
            if (w == nullptr || w->dead) {
                continue;
            }
            switch (w->kind) {
                case KQ_IO_TUN:
                    handle_tun_read_event(&cli);
                    break;
                case KQ_IO_SOCKS_LISTEN:
                    handle_socks_accept(&cli);
                    break;
                case KQ_IO_SOCKS_CLIENT:
                    handle_socks_client_event((ss_tunnel_t *)w->owner, evs[i].filter);
                    break;
                case KQ_IO_SOCKS_UDP:
                    handle_socks_udp_event((ss_tunnel_t *)w->owner);
                    break;
                case KQ_IO_TUNNEL_REMOTE:
                    handle_tunnel_remote_event((ss_tunnel_t *)w->owner, evs[i].filter, evs[i].flags);
                    break;
                case KQ_IO_UDP_REMOTE:
                    handle_udp_remote_event((ss_udp_flow_t *)w->owner);
                    break;
            }
        }

        free_dead_tunnels(&cli);
        free_dead_udp(&cli);
    }

cleanup:
    while (cli.tun_head != nullptr) {
        tunnel_close(cli.tun_head);
    }
    free_dead_tunnels(&cli);

    while (cli.udp_head != nullptr) {
        udp_flow_close(cli.udp_head);
    }
    free_dead_udp(&cli);

    if (cli.tun_active) {
        ss_tun_stack_free(&cli.tun_stack);
        if (cli.tun_is_test_sock) {
            kq_close_watcher(&cli, &cli.tun_w);
            if (opts != nullptr && opts->tun_test_sock_path != nullptr) {
                unlink(opts->tun_test_sock_path);
            }
        } else {
            cli.tun_w.fd = -1; /* owned by cli.utun */
            ss_utun_close(&cli.utun);
        }
    }
    kq_close_watcher(&cli, &cli.socks_listen_w);
    if (cli.kq >= 0) {
        close(cli.kq);
    }
    free(cli.udp_buckets);
    return err;
}
#else
ss_err_t ss_client_run(const ss_client_config_t *cfg, const ss_client_opts_t *opts) {
    (void)cfg;
    (void)opts;
    SS_LOGE("ss2022-client macOS utun/kqueue backend requires macOS");
    return SS_ERR_UNSUPPORTED;
}
#endif /* __APPLE__ */
