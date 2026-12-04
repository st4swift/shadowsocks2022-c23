#ifndef SS2022_SERVER_H
#define SS2022_SERVER_H

#include "ss2022/buffer.h"
#include "ss2022/common.h"
#include "ss2022/config.h"
#include "ss2022/crypto.h"
#include "ss2022/dns.h"
#include "ss2022/protocol.h"
#include "ss2022/replay.h"

#include <sys/socket.h>

constexpr size_t SS_TCP_BUF_MAX = 262'144; /* 256 KiB per direction */

typedef enum : uint8_t {
    SS_IO_SIGNAL = 1,
    SS_IO_TIMER,
    SS_IO_DNS,
    SS_IO_TCP_LISTEN,
    SS_IO_UDP_LISTEN,
    SS_IO_TCP_CLIENT,
    SS_IO_TCP_REMOTE,
    SS_IO_UDP_REMOTE,
} ss_io_kind_t;

typedef struct ss_io_watcher {
    ss_io_kind_t kind;
    bool dead;
    int fd;
    uint32_t events;
    void *owner;
} ss_io_watcher_t;

typedef struct ss_server ss_server_t;
typedef struct ss_port_ctx ss_port_ctx_t;
typedef struct ss_tcp_conn ss_tcp_conn_t;
typedef struct ss_udp_session ss_udp_session_t;

typedef enum : uint8_t {
    TCP_ST_READ_SALT = 0,
    TCP_ST_READ_FIXED_HDR,
    TCP_ST_READ_VAR_HDR,
    TCP_ST_RESOLVING,
    TCP_ST_CONNECTING,
    TCP_ST_STREAM,
} ss_tcp_state_t;

typedef enum : uint8_t {
    C2S_CHUNK_LEN = 0,
    C2S_CHUNK_PAYLOAD,
} ss_c2s_chunk_state_t;

struct ss_tcp_conn {
    uint64_t conn_id;
    ss_server_t *srv;
    ss_port_ctx_t *port;
    ss_tcp_state_t state;
    ss_c2s_chunk_state_t chunk_state;
    uint16_t pending_var_len;
    uint16_t pending_chunk_len;

    ss_io_watcher_t client_w;
    ss_io_watcher_t remote_w;
    bool closed;
    bool handshake_done;
    bool resp_hdr_sent;
    bool client_eof;
    bool remote_eof;
    bool client_wr_shutdown;
    bool remote_wr_shutdown;

    uint8_t req_salt[SS_MAX_SALT_LEN];
    ss_aead_stream_t dec_stream;
    ss_aead_stream_t enc_stream;
    ss_addr_t target;

    ss_bytebuf_t c2s_raw;
    ss_bytebuf_t to_remote;
    ss_bytebuf_t to_client;

    uint64_t created_ms;
    uint64_t last_active_ms;

    ss_tcp_conn_t *prev;
    ss_tcp_conn_t *next;
    ss_tcp_conn_t *dead_next;
};

struct ss_udp_session {
    ss_server_t *srv;
    ss_port_ctx_t *port;
    uint8_t client_session_id[SS_UDP_SESSION_ID_LEN];
    uint8_t server_session_id[SS_UDP_SESSION_ID_LEN];
    uint8_t server_subkey[SS_MAX_KEY_LEN];
    uint64_t server_packet_id;
    ss_replay_window_t replay;

    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;

    ss_io_watcher_t remote_w;
    bool remote_ipv6_dual;
    bool closed;
    uint64_t last_active_ms;

    ss_udp_session_t *hash_next;
    ss_udp_session_t *lru_prev;
    ss_udp_session_t *lru_next;
    ss_udp_session_t *dead_next;
};

struct ss_port_ctx {
    size_t index;
    ss_server_t *srv;
    ss_server_entry_t cfg;
    ss_io_watcher_t tcp_listen_w;
    ss_io_watcher_t udp_listen_w;
    ss_salt_filter_t salt_filter;

    ss_udp_session_t **udp_buckets;
    size_t udp_bucket_count;
    ss_udp_session_t *udp_lru_head;
    ss_udp_session_t *udp_lru_tail;
    size_t udp_session_count;
};

struct ss_server {
    ss_config_t cfg;
    int epfd;
    ss_io_watcher_t sig_w;
    ss_io_watcher_t timer_w;
    ss_io_watcher_t dns_w;
    ss_dns_pool_t *dns;

    ss_port_ctx_t *ports;
    size_t port_count;

    uint64_t next_conn_id;
    size_t active_tcp_conns;
    size_t total_udp_sessions;
    ss_tcp_conn_t *tcp_head;
    ss_tcp_conn_t *tcp_tail;
    ss_tcp_conn_t *dead_tcp_head;
    ss_udp_session_t *dead_udp_head;

    bool running;
};

[[nodiscard]] ss_err_t ss_server_run(const ss_config_t *cfg);

/* Internal epoll helpers */
[[nodiscard]] ss_err_t ss_epoll_add(ss_server_t *srv, ss_io_watcher_t *w, uint32_t events);
[[nodiscard]] ss_err_t ss_epoll_mod(ss_server_t *srv, ss_io_watcher_t *w, uint32_t events);
void ss_epoll_del_and_close(ss_server_t *srv, ss_io_watcher_t *w);

/* TCP relay entrypoints */
void ss_tcp_accept_cb(ss_port_ctx_t *port);
void ss_tcp_client_event(ss_tcp_conn_t *conn, uint32_t events);
void ss_tcp_remote_event(ss_tcp_conn_t *conn, uint32_t events);
void ss_tcp_dns_done(ss_server_t *srv, const ss_dns_result_t *res);
void ss_tcp_close(ss_tcp_conn_t *conn);
void ss_tcp_sweep_timeouts(ss_server_t *srv, uint64_t now_ms);
void ss_tcp_free_dead(ss_server_t *srv);

/* UDP relay entrypoints */
[[nodiscard]] ss_err_t ss_udp_port_init(ss_port_ctx_t *port);
void ss_udp_port_free(ss_port_ctx_t *port);
void ss_udp_listen_event(ss_port_ctx_t *port);
void ss_udp_remote_event(ss_udp_session_t *sess);
void ss_udp_dns_done(ss_server_t *srv, const ss_dns_result_t *res);
void ss_udp_sweep_timeouts(ss_server_t *srv, uint64_t now_ms);
void ss_udp_free_dead(ss_server_t *srv);

#endif /* SS2022_SERVER_H */
