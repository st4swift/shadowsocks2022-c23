#define _GNU_SOURCE

#include "ss2022/log.h"
#include "ss2022/server.h"

#ifdef __linux__
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr size_t SS_TCP_READ_CHUNK = 32'768;
static constexpr size_t SS_TCP_HARD_BUF_CAP = SS_TCP_BUF_MAX + SS_MAX_CHUNK_LEN + 256;

static void set_tcp_nodelay(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static ss_tcp_conn_t *find_tcp_conn(ss_server_t *srv, uint64_t conn_id) {
    for (ss_tcp_conn_t *c = srv->tcp_head; c != nullptr; c = c->next) {
        if (c->conn_id == conn_id && !c->closed) {
            return c;
        }
    }
    return nullptr;
}

static void tcp_update_interest(ss_tcp_conn_t *conn) {
    if (conn->closed) {
        return;
    }

    if (conn->client_w.fd >= 0) {
        uint32_t ev = EPOLLRDHUP;
        bool want_read = !conn->client_eof &&
                         ss_bytebuf_len(&conn->c2s_raw) < SS_TCP_BUF_MAX &&
                         (conn->state != TCP_ST_STREAM || ss_bytebuf_len(&conn->to_remote) < SS_TCP_BUF_MAX);
        if (want_read) {
            ev |= EPOLLIN;
        }
        if (ss_bytebuf_len(&conn->to_client) > 0 && !conn->client_wr_shutdown) {
            ev |= EPOLLOUT;
        }
        if (ev != conn->client_w.events) {
            if (ss_epoll_mod(conn->srv, &conn->client_w, ev) != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
        }
    }

    if (conn->remote_w.fd >= 0) {
        uint32_t ev = EPOLLRDHUP;
        if (conn->state == TCP_ST_CONNECTING) {
            ev |= EPOLLOUT;
        } else if (conn->state == TCP_ST_STREAM) {
            if (!conn->remote_eof && ss_bytebuf_len(&conn->to_client) < SS_TCP_BUF_MAX) {
                ev |= EPOLLIN;
            }
            if (ss_bytebuf_len(&conn->to_remote) > 0 && !conn->remote_wr_shutdown) {
                ev |= EPOLLOUT;
            }
        }
        if (ev != conn->remote_w.events) {
            if (ss_epoll_mod(conn->srv, &conn->remote_w, ev) != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
        }
    }
}

static void tcp_check_half_close(ss_tcp_conn_t *conn) {
    if (conn->closed) {
        return;
    }
    bool c2s_done = conn->client_eof &&
                    ss_bytebuf_len(&conn->c2s_raw) == 0 &&
                    ss_bytebuf_len(&conn->to_remote) == 0;
    bool s2c_done = conn->remote_eof &&
                    ss_bytebuf_len(&conn->to_client) == 0;

    if (c2s_done && conn->state == TCP_ST_STREAM &&
        conn->remote_w.fd >= 0 && !conn->remote_wr_shutdown) {
        (void)shutdown(conn->remote_w.fd, SHUT_WR);
        conn->remote_wr_shutdown = true;
    }
    if (s2c_done && conn->client_w.fd >= 0 && !conn->client_wr_shutdown) {
        (void)shutdown(conn->client_w.fd, SHUT_WR);
        conn->client_wr_shutdown = true;
    }
    if (c2s_done && s2c_done) {
        ss_tcp_close(conn);
    }
}

static void tcp_flush_remote(ss_tcp_conn_t *conn) {
    while (!conn->closed && conn->remote_w.fd >= 0 && ss_bytebuf_len(&conn->to_remote) > 0) {
        const uint8_t *ptr = ss_bytebuf_read_ptr(&conn->to_remote);
        size_t len = ss_bytebuf_len(&conn->to_remote);
        ssize_t n = send(conn->remote_w.fd, ptr, len, MSG_NOSIGNAL);
        if (n > 0) {
            ss_bytebuf_consume(&conn->to_remote, (size_t)n);
            conn->last_active_ms = ss_monotonic_ms();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        ss_tcp_close(conn);
        return;
    }
    tcp_check_half_close(conn);
}

static void tcp_flush_client(ss_tcp_conn_t *conn) {
    while (!conn->closed && conn->client_w.fd >= 0 && ss_bytebuf_len(&conn->to_client) > 0) {
        const uint8_t *ptr = ss_bytebuf_read_ptr(&conn->to_client);
        size_t len = ss_bytebuf_len(&conn->to_client);
        ssize_t n = send(conn->client_w.fd, ptr, len, MSG_NOSIGNAL);
        if (n > 0) {
            ss_bytebuf_consume(&conn->to_client, (size_t)n);
            conn->last_active_ms = ss_monotonic_ms();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        ss_tcp_close(conn);
        return;
    }
    tcp_check_half_close(conn);
}

static void tcp_process_c2s(ss_tcp_conn_t *conn);

static void tcp_start_connect(ss_tcp_conn_t *conn,
                              const struct sockaddr *sa,
                              socklen_t sa_len) {
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        ss_tcp_close(conn);
        return;
    }
    set_tcp_nodelay(fd);

    int rc = connect(fd, sa, sa_len);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        ss_tcp_close(conn);
        return;
    }

    conn->remote_w = (ss_io_watcher_t){
        .kind = SS_IO_TCP_REMOTE,
        .dead = false,
        .fd = fd,
        .events = 0,
        .owner = conn,
    };

    if (rc == 0) {
        conn->state = TCP_ST_STREAM;
        if (ss_epoll_add(conn->srv, &conn->remote_w, EPOLLIN | EPOLLRDHUP) != SS_OK) {
            close(fd);
            conn->remote_w.fd = -1;
            ss_tcp_close(conn);
            return;
        }
        tcp_process_c2s(conn);
        if (!conn->closed) {
            tcp_flush_remote(conn);
        }
        if (!conn->closed) {
            tcp_update_interest(conn);
        }
    } else {
        conn->state = TCP_ST_CONNECTING;
        if (ss_epoll_add(conn->srv, &conn->remote_w, EPOLLOUT | EPOLLRDHUP) != SS_OK) {
            close(fd);
            conn->remote_w.fd = -1;
            ss_tcp_close(conn);
            return;
        }
        tcp_update_interest(conn);
    }
}

static void tcp_begin_upstream(ss_tcp_conn_t *conn) {
    if (conn->target.atyp == SS_ATYP_IPV4 || conn->target.atyp == SS_ATYP_IPV6) {
        struct sockaddr_storage ss = {};
        socklen_t ss_len = 0;
        if (ss_addr_to_sockaddr(&conn->target, &ss, &ss_len) != SS_OK) {
            ss_tcp_close(conn);
            return;
        }
        tcp_start_connect(conn, (const struct sockaddr *)&ss, ss_len);
    } else if (conn->target.atyp == SS_ATYP_DOMAIN) {
        conn->state = TCP_ST_RESOLVING;
        if (ss_dns_resolve_tcp(conn->srv->dns, conn->conn_id,
                               conn->target.domain, conn->target.port) != SS_OK) {
            ss_tcp_close(conn);
            return;
        }
        tcp_update_interest(conn);
    } else {
        ss_tcp_close(conn);
    }
}

static void tcp_process_c2s(ss_tcp_conn_t *conn) {
    const ss_server_entry_t *pcfg = &conn->port->cfg;
    size_t salt_len = ss_cipher_salt_len(pcfg->cipher);

    while (!conn->closed) {
        size_t avail = ss_bytebuf_len(&conn->c2s_raw);
        const uint8_t *raw = ss_bytebuf_read_ptr(&conn->c2s_raw);

        if (conn->state == TCP_ST_READ_SALT) {
            if (avail < salt_len) {
                break;
            }
            memcpy(conn->req_salt, raw, salt_len);
            ss_bytebuf_consume(&conn->c2s_raw, salt_len);

            uint8_t subkey[SS_MAX_KEY_LEN] = {};
            ss_derive_session_subkey(pcfg->psk, pcfg->psk_len,
                                     conn->req_salt, salt_len,
                                     subkey, pcfg->psk_len);
            ss_err_t err = ss_aead_stream_init(&conn->dec_stream, pcfg->cipher,
                                               subkey, pcfg->psk_len, false);
            ss_memzero(subkey, sizeof(subkey));
            if (err != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
            conn->state = TCP_ST_READ_FIXED_HDR;
            continue;
        }

        if (conn->state == TCP_ST_READ_FIXED_HDR) {
            size_t need = SS_TCP_REQ_FIXED_HDR_PT_LEN + SS_AEAD_TAG_LEN;
            if (avail < need) {
                break;
            }
            uint8_t pt[SS_TCP_REQ_FIXED_HDR_PT_LEN];
            ss_err_t err = ss_aead_stream_open(&conn->dec_stream, raw, need, pt);
            if (err != SS_OK) {
                SS_LOGD("port %u tcp fixed header auth failed", (unsigned)pcfg->listen_port);
                ss_tcp_close(conn);
                return;
            }
            ss_bytebuf_consume(&conn->c2s_raw, need);

            uint16_t var_len = 0;
            err = ss_tcp_decode_req_fixed_hdr(pt, ss_unix_time_sec(), &var_len);
            ss_memzero(pt, sizeof(pt));
            if (err != SS_OK) {
                SS_LOGD("port %u tcp fixed header invalid: %s",
                        (unsigned)pcfg->listen_port, ss_err_str(err));
                ss_tcp_close(conn);
                return;
            }

            /* Record salt ONLY after AEAD auth and timestamp verification succeed */
            err = ss_salt_filter_check_and_add(&conn->port->salt_filter,
                                               conn->req_salt, salt_len,
                                               ss_monotonic_ms());
            if (err != SS_OK) {
                SS_LOGW("port %u tcp replay/salt filter rejected: %s",
                        (unsigned)pcfg->listen_port, ss_err_str(err));
                ss_tcp_close(conn);
                return;
            }

            conn->pending_var_len = var_len;
            conn->state = TCP_ST_READ_VAR_HDR;
            continue;
        }

        if (conn->state == TCP_ST_READ_VAR_HDR) {
            size_t need = (size_t)conn->pending_var_len + SS_AEAD_TAG_LEN;
            if (avail < need) {
                break;
            }
            uint8_t *pt = malloc(conn->pending_var_len);
            if (pt == nullptr) {
                ss_tcp_close(conn);
                return;
            }
            ss_err_t err = ss_aead_stream_open(&conn->dec_stream, raw, need, pt);
            if (err != SS_OK) {
                ss_memzero(pt, conn->pending_var_len);
                free(pt);
                SS_LOGD("port %u tcp variable header auth failed", (unsigned)pcfg->listen_port);
                ss_tcp_close(conn);
                return;
            }
            ss_bytebuf_consume(&conn->c2s_raw, need);

            const uint8_t *init_pl = nullptr;
            size_t init_pl_len = 0;
            err = ss_tcp_decode_req_var_hdr(pt, conn->pending_var_len,
                                            &conn->target, &init_pl, &init_pl_len);
            if (err != SS_OK) {
                ss_memzero(pt, conn->pending_var_len);
                free(pt);
                SS_LOGD("port %u tcp variable header invalid: %s",
                        (unsigned)pcfg->listen_port, ss_err_str(err));
                ss_tcp_close(conn);
                return;
            }

            if (init_pl_len > 0) {
                err = ss_bytebuf_append(&conn->to_remote, init_pl, init_pl_len, SS_TCP_HARD_BUF_CAP);
                if (err != SS_OK) {
                    ss_memzero(pt, conn->pending_var_len);
                    free(pt);
                    ss_tcp_close(conn);
                    return;
                }
            }
            ss_memzero(pt, conn->pending_var_len);
            free(pt);

            conn->handshake_done = true;
            conn->chunk_state = C2S_CHUNK_LEN;

            char target_str[300];
            ss_addr_format(&conn->target, target_str, sizeof(target_str));
            SS_LOGD("port %u tcp connect -> %s (init=%zuB)",
                    (unsigned)pcfg->listen_port, target_str, init_pl_len);

            tcp_begin_upstream(conn);
            return;
        }

        if (conn->state != TCP_ST_STREAM) {
            break;
        }

        if (ss_bytebuf_len(&conn->to_remote) >= SS_TCP_BUF_MAX) {
            break;
        }

        if (conn->chunk_state == C2S_CHUNK_LEN) {
            size_t need = 2 + SS_AEAD_TAG_LEN;
            if (avail < need) {
                break;
            }
            uint8_t len_pt[2];
            ss_err_t err = ss_aead_stream_open(&conn->dec_stream, raw, need, len_pt);
            if (err != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
            ss_bytebuf_consume(&conn->c2s_raw, need);
            uint16_t clen = ss_load_be16(len_pt);
            if (clen == 0) {
                ss_tcp_close(conn);
                return;
            }
            conn->pending_chunk_len = clen;
            conn->chunk_state = C2S_CHUNK_PAYLOAD;
            continue;
        }

        /* C2S_CHUNK_PAYLOAD */
        size_t need = (size_t)conn->pending_chunk_len + SS_AEAD_TAG_LEN;
        if (avail < need) {
            break;
        }
        if (ss_bytebuf_reserve(&conn->to_remote, conn->pending_chunk_len, SS_TCP_HARD_BUF_CAP) != SS_OK) {
            ss_tcp_close(conn);
            return;
        }
        uint8_t *dst = ss_bytebuf_write_ptr(&conn->to_remote);
        ss_err_t err = ss_aead_stream_open(&conn->dec_stream, raw, need, dst);
        if (err != SS_OK) {
            ss_tcp_close(conn);
            return;
        }
        conn->to_remote.tail += conn->pending_chunk_len;
        ss_bytebuf_consume(&conn->c2s_raw, need);
        conn->chunk_state = C2S_CHUNK_LEN;
    }

    if (!conn->closed && conn->client_eof) {
        if (!conn->handshake_done) {
            ss_tcp_close(conn);
            return;
        }
        if (conn->state == TCP_ST_STREAM &&
            ss_bytebuf_len(&conn->to_remote) < SS_TCP_BUF_MAX &&
            ss_bytebuf_len(&conn->c2s_raw) > 0) {
            ss_tcp_close(conn);
            return;
        }
        tcp_check_half_close(conn);
    }
}

static void tcp_read_remote_and_encrypt(ss_tcp_conn_t *conn) {
    const ss_server_entry_t *pcfg = &conn->port->cfg;
    size_t salt_len = ss_cipher_salt_len(pcfg->cipher);

    while (!conn->closed && !conn->remote_eof && ss_bytebuf_len(&conn->to_client) < SS_TCP_BUF_MAX) {
        uint8_t plain[SS_TCP_READ_CHUNK];
        ssize_t n = recv(conn->remote_w.fd, plain, sizeof(plain), 0);
        if (n == 0) {
            conn->remote_eof = true;
            tcp_check_half_close(conn);
            break;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            ss_tcp_close(conn);
            return;
        }

        conn->last_active_ms = ss_monotonic_ms();
        uint16_t chunk_len = (uint16_t)n;

        if (!conn->resp_hdr_sent) {
            uint8_t resp_salt[SS_MAX_SALT_LEN] = {};
            if (ss_random_bytes(resp_salt, salt_len) != SS_OK) {
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }
            uint8_t subkey[SS_MAX_KEY_LEN] = {};
            ss_derive_session_subkey(pcfg->psk, pcfg->psk_len,
                                     resp_salt, salt_len,
                                     subkey, pcfg->psk_len);
            ss_err_t err = ss_aead_stream_init(&conn->enc_stream, pcfg->cipher,
                                               subkey, pcfg->psk_len, true);
            ss_memzero(subkey, sizeof(subkey));
            if (err != SS_OK) {
                ss_memzero(resp_salt, sizeof(resp_salt));
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }

            uint8_t fixed_pt[1 + 8 + SS_MAX_SALT_LEN + 2];
            size_t fixed_pt_len = 0;
            err = ss_tcp_encode_resp_fixed_hdr(fixed_pt, sizeof(fixed_pt),
                                               ss_unix_time_sec(),
                                               conn->req_salt, salt_len,
                                               chunk_len, &fixed_pt_len);
            if (err != SS_OK) {
                ss_memzero(resp_salt, sizeof(resp_salt));
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }

            size_t total_out = salt_len + (fixed_pt_len + SS_AEAD_TAG_LEN) +
                               ((size_t)chunk_len + SS_AEAD_TAG_LEN);
            if (ss_bytebuf_reserve(&conn->to_client, total_out, SS_TCP_HARD_BUF_CAP) != SS_OK) {
                ss_memzero(resp_salt, sizeof(resp_salt));
                ss_memzero(fixed_pt, sizeof(fixed_pt));
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }

            uint8_t *dst = ss_bytebuf_write_ptr(&conn->to_client);
            memcpy(dst, resp_salt, salt_len);
            dst += salt_len;

            err = ss_aead_stream_seal(&conn->enc_stream, fixed_pt, fixed_pt_len, dst);
            ss_memzero(resp_salt, sizeof(resp_salt));
            ss_memzero(fixed_pt, sizeof(fixed_pt));
            if (err != SS_OK) {
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }
            dst += fixed_pt_len + SS_AEAD_TAG_LEN;

            err = ss_aead_stream_seal(&conn->enc_stream, plain, (size_t)chunk_len, dst);
            ss_memzero(plain, (size_t)n);
            if (err != SS_OK) {
                ss_tcp_close(conn);
                return;
            }

            conn->to_client.tail += total_out;
            conn->resp_hdr_sent = true;
        } else {
            size_t total_out = (2 + SS_AEAD_TAG_LEN) + ((size_t)chunk_len + SS_AEAD_TAG_LEN);
            if (ss_bytebuf_reserve(&conn->to_client, total_out, SS_TCP_HARD_BUF_CAP) != SS_OK) {
                ss_memzero(plain, (size_t)n);
                ss_tcp_close(conn);
                return;
            }

            uint8_t len_pt[2];
            ss_store_be16(len_pt, chunk_len);
            uint8_t *dst = ss_bytebuf_write_ptr(&conn->to_client);

            ss_err_t err = ss_aead_stream_seal(&conn->enc_stream, len_pt, 2, dst);
            if (err == SS_OK) {
                err = ss_aead_stream_seal(&conn->enc_stream, plain, (size_t)chunk_len,
                                          dst + 2 + SS_AEAD_TAG_LEN);
            }
            ss_memzero(plain, (size_t)n);
            if (err != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
            conn->to_client.tail += total_out;
        }
    }
}

void ss_tcp_accept_cb(ss_port_ctx_t *port) {
    ss_server_t *srv = port->srv;
    while (true) {
        struct sockaddr_storage cli_addr = {};
        socklen_t cli_len = sizeof(cli_addr);
        int cfd = accept4(port->tcp_listen_w.fd, (struct sockaddr *)&cli_addr, &cli_len,
                          SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            SS_LOGW("port %u accept4 failed: %s", (unsigned)port->cfg.listen_port, strerror(errno));
            break;
        }

        if (srv->active_tcp_conns >= srv->cfg.max_connections) {
            close(cfd);
            SS_LOGW("max_connections (%u) reached; dropping incoming TCP connection",
                    srv->cfg.max_connections);
            continue;
        }

        set_tcp_nodelay(cfd);

        ss_tcp_conn_t *conn = calloc(1, sizeof(ss_tcp_conn_t));
        if (conn == nullptr) {
            close(cfd);
            continue;
        }

        uint64_t now = ss_monotonic_ms();
        conn->conn_id = ++srv->next_conn_id;
        conn->srv = srv;
        conn->port = port;
        conn->state = TCP_ST_READ_SALT;
        conn->created_ms = now;
        conn->last_active_ms = now;
        conn->client_w = (ss_io_watcher_t){
            .kind = SS_IO_TCP_CLIENT,
            .dead = false,
            .fd = cfd,
            .events = 0,
            .owner = conn,
        };
        conn->remote_w.fd = -1;
        conn->remote_w.dead = true;

        if (ss_bytebuf_init(&conn->c2s_raw, 4096) != SS_OK ||
            ss_bytebuf_init(&conn->to_remote, 4096) != SS_OK ||
            ss_bytebuf_init(&conn->to_client, 4096) != SS_OK ||
            ss_epoll_add(srv, &conn->client_w, EPOLLIN | EPOLLRDHUP) != SS_OK) {
            ss_bytebuf_free(&conn->c2s_raw);
            ss_bytebuf_free(&conn->to_remote);
            ss_bytebuf_free(&conn->to_client);
            close(cfd);
            free(conn);
            continue;
        }

        conn->prev = srv->tcp_tail;
        if (srv->tcp_tail != nullptr) {
            srv->tcp_tail->next = conn;
        } else {
            srv->tcp_head = conn;
        }
        srv->tcp_tail = conn;
        srv->active_tcp_conns++;
    }
}

void ss_tcp_client_event(ss_tcp_conn_t *conn, uint32_t events) {
    if (conn->closed) {
        return;
    }
    if ((events & EPOLLERR) != 0) {
        ss_tcp_close(conn);
        return;
    }

    if ((events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) != 0 && !conn->client_eof) {
        while (!conn->closed && ss_bytebuf_len(&conn->c2s_raw) < SS_TCP_BUF_MAX) {
            if (ss_bytebuf_reserve(&conn->c2s_raw, 16'384, SS_TCP_HARD_BUF_CAP) != SS_OK) {
                ss_tcp_close(conn);
                return;
            }
            size_t space = ss_bytebuf_writable(&conn->c2s_raw);
            if (space > 32'768) {
                space = 32'768;
            }
            ssize_t n = recv(conn->client_w.fd, ss_bytebuf_write_ptr(&conn->c2s_raw), space, 0);
            if (n > 0) {
                conn->c2s_raw.tail += (size_t)n;
                conn->last_active_ms = ss_monotonic_ms();
                continue;
            }
            if (n == 0) {
                conn->client_eof = true;
                break;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            ss_tcp_close(conn);
            return;
        }

        if (!conn->closed) {
            tcp_process_c2s(conn);
        }
        if (!conn->closed && conn->state == TCP_ST_STREAM) {
            tcp_flush_remote(conn);
        }
    }

    if (!conn->closed && (events & EPOLLOUT) != 0) {
        tcp_flush_client(conn);
        if (!conn->closed && conn->state == TCP_ST_STREAM && !conn->remote_eof) {
            tcp_read_remote_and_encrypt(conn);
            if (!conn->closed) {
                tcp_flush_client(conn);
            }
        }
    }

    if (!conn->closed) {
        tcp_update_interest(conn);
    }
}

void ss_tcp_remote_event(ss_tcp_conn_t *conn, uint32_t events) {
    if (conn->closed) {
        return;
    }

    if (conn->state == TCP_ST_CONNECTING) {
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(conn->remote_w.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
            so_err != 0) {
            ss_tcp_close(conn);
            return;
        }
        conn->state = TCP_ST_STREAM;
        conn->last_active_ms = ss_monotonic_ms();
        tcp_process_c2s(conn);
        if (!conn->closed) {
            tcp_flush_remote(conn);
        }
        if (!conn->closed) {
            tcp_update_interest(conn);
        }
        return;
    }

    if ((events & EPOLLERR) != 0) {
        ss_tcp_close(conn);
        return;
    }

    if ((events & (EPOLLIN | EPOLLHUP | EPOLLRDHUP)) != 0 && !conn->remote_eof) {
        tcp_read_remote_and_encrypt(conn);
        if (!conn->closed) {
            tcp_flush_client(conn);
        }
    }

    if (!conn->closed && (events & EPOLLOUT) != 0) {
        tcp_flush_remote(conn);
        if (!conn->closed) {
            tcp_process_c2s(conn);
            if (!conn->closed) {
                tcp_flush_remote(conn);
            }
        }
    }

    if (!conn->closed) {
        tcp_update_interest(conn);
    }
}

void ss_tcp_dns_done(ss_server_t *srv, const ss_dns_result_t *res) {
    ss_tcp_conn_t *conn = find_tcp_conn(srv, res->owner_id);
    if (conn == nullptr || conn->state != TCP_ST_RESOLVING) {
        return;
    }
    if (!res->ok) {
        SS_LOGD("dns failed for %s", conn->target.domain);
        ss_tcp_close(conn);
        return;
    }
    tcp_start_connect(conn, (const struct sockaddr *)&res->addr, res->addr_len);
}

void ss_tcp_close(ss_tcp_conn_t *conn) {
    if (conn == nullptr || conn->closed) {
        return;
    }
    conn->closed = true;
    ss_server_t *srv = conn->srv;

    ss_epoll_del_and_close(srv, &conn->client_w);
    ss_epoll_del_and_close(srv, &conn->remote_w);

    if (conn->prev != nullptr) {
        conn->prev->next = conn->next;
    } else {
        srv->tcp_head = conn->next;
    }
    if (conn->next != nullptr) {
        conn->next->prev = conn->prev;
    } else {
        srv->tcp_tail = conn->prev;
    }
    conn->prev = nullptr;
    conn->next = nullptr;
    if (srv->active_tcp_conns > 0) {
        srv->active_tcp_conns--;
    }

    conn->dead_next = srv->dead_tcp_head;
    srv->dead_tcp_head = conn;
}

void ss_tcp_sweep_timeouts(ss_server_t *srv, uint64_t now_ms) {
    uint64_t hs_limit_ms = (uint64_t)srv->cfg.handshake_timeout_sec * 1000ULL;
    ss_tcp_conn_t *c = srv->tcp_head;
    while (c != nullptr) {
        ss_tcp_conn_t *next = c->next;
        if (!c->handshake_done) {
            if (now_ms > c->created_ms && (now_ms - c->created_ms) >= hs_limit_ms) {
                SS_LOGD("port %u tcp handshake timeout", (unsigned)c->port->cfg.listen_port);
                ss_tcp_close(c);
            }
        } else {
            uint64_t idle_limit_ms = (uint64_t)c->port->cfg.tcp_timeout_sec * 1000ULL;
            if (now_ms > c->last_active_ms && (now_ms - c->last_active_ms) >= idle_limit_ms) {
                ss_tcp_close(c);
            }
        }
        c = next;
    }
}

void ss_tcp_free_dead(ss_server_t *srv) {
    ss_tcp_conn_t *c = srv->dead_tcp_head;
    srv->dead_tcp_head = nullptr;
    while (c != nullptr) {
        ss_tcp_conn_t *next = c->dead_next;
        ss_aead_stream_free(&c->dec_stream);
        ss_aead_stream_free(&c->enc_stream);
        ss_bytebuf_free(&c->c2s_raw);
        ss_bytebuf_free(&c->to_remote);
        ss_bytebuf_free(&c->to_client);
        ss_memzero(c, sizeof(*c));
        free(c);
        c = next;
    }
}
#endif /* __linux__ */
