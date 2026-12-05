#ifndef SS2022_TUN_STACK_H
#define SS2022_TUN_STACK_H

#include "ss2022/buffer.h"
#include "ss2022/common.h"

#include <string.h>

constexpr size_t SS_TUN_TCP_SND_MAX = 262'144; /* 256 KiB per TUN TCP flow */
constexpr size_t SS_TUN_TCP_OOO_MAX = 8;

typedef struct {
    uint8_t ver;       /* 4 or 6 */
    uint8_t bytes[16]; /* IPv4 in bytes[0..3], IPv6 in bytes[0..15] */
} ss_tun_ip_t;

static inline ss_tun_ip_t ss_tun_ip_v4(uint32_t ip_be) {
    ss_tun_ip_t ip = {.ver = 4};
    memcpy(ip.bytes, &ip_be, 4);
    return ip;
}

static inline ss_tun_ip_t ss_tun_ip_v6(const uint8_t ip6[static 16]) {
    ss_tun_ip_t ip = {.ver = 6};
    memcpy(ip.bytes, ip6, 16);
    return ip;
}

static inline bool ss_tun_ip_eq(const ss_tun_ip_t *a, const ss_tun_ip_t *b) {
    if (a->ver != b->ver) {
        return false;
    }
    size_t len = (a->ver == 6U) ? 16U : 4U;
    return memcmp(a->bytes, b->bytes, len) == 0;
}

typedef enum : uint8_t {
    TUN_TCP_SYN_RCVD = 1,
    TUN_TCP_ESTABLISHED,
    TUN_TCP_FIN_WAIT_1,
    TUN_TCP_FIN_WAIT_2,
    TUN_TCP_CLOSE_WAIT,
    TUN_TCP_CLOSING,
    TUN_TCP_LAST_ACK,
    TUN_TCP_TIME_WAIT,
} ss_tun_tcp_state_t;

typedef struct ss_tun_stack ss_tun_stack_t;
typedef struct ss_tun_tcp ss_tun_tcp_t;

typedef struct {
    void *user_ctx;
    void (*write_ip)(void *ctx, const uint8_t *pkt, size_t len);
    bool (*on_tcp_open)(void *ctx, ss_tun_tcp_t *tcb, const ss_tun_ip_t *dst_ip, uint16_t dst_port);
    void (*on_tcp_data)(void *ctx, ss_tun_tcp_t *tcb, const uint8_t *data, size_t len);
    void (*on_tcp_fin)(void *ctx, ss_tun_tcp_t *tcb);
    void (*on_tcp_writable)(void *ctx, ss_tun_tcp_t *tcb);
    void (*on_tcp_close)(void *ctx, ss_tun_tcp_t *tcb);
    void (*on_udp_packet)(void *ctx, const ss_tun_ip_t *src_ip, uint16_t src_port,
                          const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                          const uint8_t *payload, size_t payload_len);
} ss_tun_callbacks_t;

typedef struct {
    bool used;
    bool fin;
    uint32_t seq;
    uint16_t len;
    uint8_t *data;
} ss_tun_ooo_seg_t;

struct ss_tun_tcp {
    ss_tun_stack_t *stack;
    void *app_ctx;

    ss_tun_ip_t client_ip;
    uint16_t client_port;
    ss_tun_ip_t remote_ip;
    uint16_t remote_port;

    ss_tun_tcp_state_t state;
    uint16_t mss;
    uint32_t rcv_nxt;
    uint16_t rcv_wnd;

    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    size_t snd_sent_off; /* offset into snd_buf already transmitted once */
    ss_bytebuf_t snd_buf;
    bool fin_queued;
    bool fin_sent;
    uint32_t fin_seq;

    ss_tun_ooo_seg_t ooo[SS_TUN_TCP_OOO_MAX];

    uint64_t last_active_ms;
    uint64_t rto_deadline_ms;
    uint64_t zwp_deadline_ms;
    uint32_t rto_ms;
    uint8_t retries;
    uint64_t time_wait_ms;
    bool closed;

    ss_tun_tcp_t *hash_next;
    ss_tun_tcp_t *list_prev;
    ss_tun_tcp_t *list_next;
};

struct ss_tun_stack {
    uint16_t mtu;
    uint32_t tcp_timeout_sec;
    uint32_t max_tcp_flows;
    uint16_t ip_id_counter;
    ss_tun_callbacks_t cb;

    ss_tun_tcp_t **buckets;
    size_t bucket_count;
    ss_tun_tcp_t *tcp_head;
    ss_tun_tcp_t *tcp_tail;
    size_t tcp_count;
};

[[nodiscard]] uint16_t ss_inet_checksum(const uint8_t *data, size_t len);
[[nodiscard]] uint16_t ss_l4_checksum(const ss_tun_ip_t *src, const ss_tun_ip_t *dst,
                                      uint8_t proto, const uint8_t *l4, size_t l4_len);

[[nodiscard]] ss_err_t ss_tun_stack_init(ss_tun_stack_t *st,
                                         uint16_t mtu,
                                         uint32_t tcp_timeout_sec,
                                         uint32_t max_tcp_flows,
                                         ss_tun_callbacks_t cb);
void ss_tun_stack_free(ss_tun_stack_t *st);

void ss_tun_stack_input(ss_tun_stack_t *st, const uint8_t *ip_pkt, size_t len, uint64_t now_ms);
void ss_tun_stack_tick(ss_tun_stack_t *st, uint64_t now_ms);

void ss_tun_tcp_set_rcv_wnd(ss_tun_tcp_t *tcb, uint16_t wnd);
[[nodiscard]] size_t ss_tun_tcp_send_space(const ss_tun_tcp_t *tcb);
[[nodiscard]] ss_err_t ss_tun_tcp_send(ss_tun_tcp_t *tcb, const uint8_t *data, size_t len, uint64_t now_ms);
void ss_tun_tcp_close_write(ss_tun_tcp_t *tcb, uint64_t now_ms);
void ss_tun_tcp_abort(ss_tun_tcp_t *tcb);

void ss_tun_send_udp(ss_tun_stack_t *st,
                     const ss_tun_ip_t *src_ip, uint16_t src_port,
                     const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                     const uint8_t *payload, size_t payload_len);

#endif /* SS2022_TUN_STACK_H */
