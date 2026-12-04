#include "ss2022/client_config.h"
#include "ss2022/protocol.h"
#include "ss2022/tun_stack.h"

#include <arpa/inet.h>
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

typedef struct {
    uint8_t last_pkt[2048];
    size_t last_pkt_len;
    size_t tx_count;

    ss_tun_tcp_t *active_tcb;
    uint8_t tcp_rx[4096];
    size_t tcp_rx_len;
    bool tcp_fin_seen;
    bool tcp_closed;

    uint8_t udp_rx[2048];
    size_t udp_rx_len;
    uint16_t udp_dst_port;
} mock_tun_env_t;

static void mock_write_ip(void *ctx, const uint8_t *pkt, size_t len) {
    mock_tun_env_t *e = ctx;
    CHECK(len >= 20 && len <= sizeof(e->last_pkt));
    /* Every emitted IPv4 header MUST have valid RFC 1071 checksum */
    CHECK(ss_inet_checksum(pkt, 20) == 0);
    memcpy(e->last_pkt, pkt, len);
    e->last_pkt_len = len;
    e->tx_count++;
}

static bool mock_on_tcp_open(void *ctx, ss_tun_tcp_t *tcb, uint32_t dst_ip_be, uint16_t dst_port) {
    (void)dst_ip_be;
    CHECK(dst_port == 443);
    mock_tun_env_t *e = ctx;
    e->active_tcb = tcb;
    return true;
}

static void mock_on_tcp_data(void *ctx, ss_tun_tcp_t *tcb, const uint8_t *data, size_t len) {
    (void)tcb;
    mock_tun_env_t *e = ctx;
    CHECK(e->tcp_rx_len + len <= sizeof(e->tcp_rx));
    memcpy(e->tcp_rx + e->tcp_rx_len, data, len);
    e->tcp_rx_len += len;
}

static void mock_on_tcp_fin(void *ctx, ss_tun_tcp_t *tcb) {
    (void)tcb;
    mock_tun_env_t *e = ctx;
    e->tcp_fin_seen = true;
}

static void mock_on_tcp_close(void *ctx, ss_tun_tcp_t *tcb) {
    (void)tcb;
    mock_tun_env_t *e = ctx;
    e->tcp_closed = true;
    e->active_tcb = nullptr;
}

static void mock_on_udp(void *ctx, uint32_t src_ip, uint16_t src_port,
                        uint32_t dst_ip, uint16_t dst_port,
                        const uint8_t *pl, size_t pl_len) {
    (void)src_ip;
    (void)src_port;
    (void)dst_ip;
    mock_tun_env_t *e = ctx;
    CHECK(pl_len <= sizeof(e->udp_rx));
    memcpy(e->udp_rx, pl, pl_len);
    e->udp_rx_len = pl_len;
    e->udp_dst_port = dst_port;
}

static size_t build_ipv4_tcp(uint8_t *out, uint32_t src_ip, uint16_t src_port,
                             uint32_t dst_ip, uint16_t dst_port,
                             uint32_t seq, uint32_t ack, uint8_t flags,
                             const uint8_t *pl, size_t pl_len) {
    size_t total = 40 + pl_len;
    memset(out, 0, total);
    out[0] = 0x45;
    ss_store_be16(out + 2, (uint16_t)total);
    out[8] = 64;
    out[9] = 6;
    memcpy(out + 12, &src_ip, 4);
    memcpy(out + 16, &dst_ip, 4);
    ss_store_be16(out + 10, ss_inet_checksum(out, 20));

    uint8_t *tcp = out + 20;
    ss_store_be16(tcp + 0, src_port);
    ss_store_be16(tcp + 2, dst_port);
    tcp[4] = (uint8_t)(seq >> 24U);
    tcp[5] = (uint8_t)(seq >> 16U);
    tcp[6] = (uint8_t)(seq >> 8U);
    tcp[7] = (uint8_t)(seq & 0xFFU);
    tcp[8] = (uint8_t)(ack >> 24U);
    tcp[9] = (uint8_t)(ack >> 16U);
    tcp[10] = (uint8_t)(ack >> 8U);
    tcp[11] = (uint8_t)(ack & 0xFFU);
    tcp[12] = 0x50;
    tcp[13] = flags;
    ss_store_be16(tcp + 14, 65535);
    if (pl_len > 0) memcpy(tcp + 20, pl, pl_len);
    return total;
}

static void test_tun_tcp_udp_icmp(void) {
    mock_tun_env_t env = {};
    ss_tun_stack_t st;
    ss_tun_callbacks_t cbs = {
        .user_ctx = &env,
        .write_ip = mock_write_ip,
        .on_tcp_open = mock_on_tcp_open,
        .on_tcp_data = mock_on_tcp_data,
        .on_tcp_fin = mock_on_tcp_fin,
        .on_tcp_close = mock_on_tcp_close,
        .on_udp_packet = mock_on_udp,
    };
    CHECK(ss_tun_stack_init(&st, 1500, 60, 128, cbs) == SS_OK);

    uint32_t cip = htonl(0xC6120001U); /* 198.18.0.1 */
    uint32_t rip = htonl(0x01010101U); /* 1.1.1.1 */

    /* 1. TCP 3-way handshake + data + server reply + RTO + FIN */
    uint8_t pkt[2048];
    size_t n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1000, 0, 0x02, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1000);
    CHECK(env.active_tcb != nullptr && env.tx_count == 1);
    CHECK((env.last_pkt[20 + 13] & 0x12) == 0x12); /* SYN|ACK */
    uint32_t srv_iss = ((uint32_t)env.last_pkt[24] << 24U) | ((uint32_t)env.last_pkt[25] << 16U) |
                       ((uint32_t)env.last_pkt[26] << 8U)  | env.last_pkt[27];

    /* Final ACK of handshake */
    n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1001, srv_iss + 1, 0x10, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1010);
    CHECK(env.active_tcb->state == TUN_TCP_ESTABLISHED);

    /* Client sends data + overlapping retransmit */
    n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1001, srv_iss + 1, 0x18, (const uint8_t *)"hello", 5);
    ss_tun_stack_input(&st, pkt, n, 1020);
    CHECK(env.tcp_rx_len == 5 && memcmp(env.tcp_rx, "hello", 5) == 0);

    n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1003, srv_iss + 1, 0x18, (const uint8_t *)"llo-world", 9);
    ss_tun_stack_input(&st, pkt, n, 1030);
    CHECK(env.tcp_rx_len == 11 && memcmp(env.tcp_rx, "hello-world", 11) == 0);

    /* Server sends data -> verify RTO retransmission if unacked */
    size_t prev_tx = env.tx_count;
    CHECK(ss_tun_tcp_send(env.active_tcb, (const uint8_t *)"REPLY", 5, 1040) == SS_OK);
    CHECK(env.tx_count == prev_tx + 1);
    CHECK(env.last_pkt_len == 45 && memcmp(env.last_pkt + 40, "REPLY", 5) == 0);

    ss_tun_stack_tick(&st, 1500); /* > 300ms RTO -> must retransmit */
    CHECK(env.tx_count == prev_tx + 2);

    /* Client ACKs REPLY + sends FIN */
    n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1012, srv_iss + 6, 0x11, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1510);
    CHECK(env.tcp_fin_seen && env.active_tcb->state == TUN_TCP_CLOSE_WAIT);

    /* Server closes write -> LAST_ACK -> client ACKs FIN -> TCB destroyed */
    ss_tun_tcp_close_write(env.active_tcb, 1520);
    CHECK(env.active_tcb->state == TUN_TCP_LAST_ACK);
    n = build_ipv4_tcp(pkt, cip, 50000, rip, 443, 1013, srv_iss + 7, 0x10, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1530);
    CHECK(env.tcp_closed && st.tcp_count == 0);

    /* 2. UDP send & receive */
    ss_tun_send_udp(&st, rip, 53, cip, 40000, (const uint8_t *)"dns-resp", 8);
    CHECK(env.last_pkt_len == 20 + 8 + 8);
    CHECK(env.last_pkt[9] == 17);
    /* Feed that packet back as inbound UDP to verify parser */
    ss_tun_stack_input(&st, env.last_pkt, env.last_pkt_len, 1600);
    CHECK(env.udp_rx_len == 8 && memcmp(env.udp_rx, "dns-resp", 8) == 0 && env.udp_dst_port == 40000);

    /* 3. ICMP Echo Request -> Reply */
    uint8_t icmp_pkt[28] = {};
    icmp_pkt[0] = 0x45;
    ss_store_be16(icmp_pkt + 2, 28);
    icmp_pkt[8] = 64;
    icmp_pkt[9] = 1;
    memcpy(icmp_pkt + 12, &cip, 4);
    memcpy(icmp_pkt + 16, &rip, 4);
    ss_store_be16(icmp_pkt + 10, ss_inet_checksum(icmp_pkt, 20));
    icmp_pkt[20] = 8; /* Echo Request */
    icmp_pkt[24] = 0x12;
    icmp_pkt[25] = 0x34;
    ss_store_be16(icmp_pkt + 22, ss_inet_checksum(icmp_pkt + 20, 8));
    prev_tx = env.tx_count;
    ss_tun_stack_input(&st, icmp_pkt, sizeof(icmp_pkt), 1700);
    CHECK(env.tx_count == prev_tx + 1);
    CHECK(env.last_pkt[20] == 0); /* Echo Reply */
    CHECK(ss_inet_checksum(env.last_pkt + 20, 8) == 0);

    ss_tun_stack_free(&st);
}

static void test_client_config_and_sip022_codec(void) {
    static constexpr char cfg_json[] =
        "{"
        "  \"server\": \"127.0.0.1\","
        "  \"server_port\": 8388,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"socks5\": {\"enabled\": true, \"listen_addr\": \"127.0.0.1\", \"listen_port\": 1080},"
        "  \"tun\": {\"enabled\": true, \"ipv4\": \"198.18.0.1\", \"peer_ipv4\": \"198.18.0.2\", \"mtu\": 1500}"
        "}";
    ss_client_config_t cfg = {};
    char err[256] = {};
    CHECK(ss_client_config_load_json(cfg_json, sizeof(cfg_json) - 1, &cfg, err, sizeof(err)) == SS_OK);
    CHECK(cfg.tun_enabled && cfg.socks5_enabled && cfg.tun_mtu == 1500);

    /* SIP022 client/server UDP encode/decode roundtrip across all 3 ciphers */
    ss_cipher_t cs[] = {
        SS_CIPHER_AES_128_GCM,
        SS_CIPHER_AES_256_GCM,
        SS_CIPHER_CHACHA20_POLY1305,
    };
    int64_t now = 1'700'000'000LL;
    for (size_t i = 0; i < 3; ++i) {
        size_t klen = ss_cipher_key_len(cs[i]);
        uint8_t psk[32] = {};
        uint8_t csid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint8_t ssid[8] = {9, 8, 7, 6, 5, 4, 3, 2};
        CHECK(ss_random_bytes(psk, klen) == SS_OK);

        ss_addr_t target = {.atyp = SS_ATYP_IPV4, .port = 53, .ipv4 = {1, 1, 1, 1}};
        uint8_t wire[512], scratch[512];
        size_t wire_len = 0;
        CHECK(ss_udp_encode_c2s(cs[i], psk, klen, nullptr, csid, 7, now, &target,
                                (const uint8_t *)"query", 5, wire, sizeof(wire), &wire_len) == SS_OK);
        ss_udp_c2s_packet_t c2s = {};
        CHECK(ss_udp_decode_c2s(cs[i], psk, klen, wire, wire_len, now,
                                scratch, sizeof(scratch), &c2s) == SS_OK);
        CHECK(c2s.packet_id == 7 && c2s.payload_len == 5 && memcmp(c2s.payload, "query", 5) == 0);

        CHECK(ss_udp_encode_s2c(cs[i], psk, klen, nullptr, ssid, 3, csid, now, &target,
                                (const uint8_t *)"answer", 6, wire, sizeof(wire), &wire_len) == SS_OK);
        ss_udp_s2c_packet_t s2c = {};
        CHECK(ss_udp_decode_s2c(cs[i], psk, klen, wire, wire_len, now, csid,
                                scratch, sizeof(scratch), &s2c) == SS_OK);
        CHECK(s2c.packet_id == 3 && s2c.payload_len == 6 && memcmp(s2c.payload, "answer", 6) == 0);
    }

    ss_client_config_free(&cfg);
}

int main(void) {
    test_tun_tcp_udp_icmp();
    test_client_config_and_sip022_codec();
    printf("test_tun_stack: ALL PASSED\n");
    return EXIT_SUCCESS;
}
