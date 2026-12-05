#include "ss2022/client_config.h"
#include "ss2022/protocol.h"
#include "ss2022/tun_stack.h"
#include "ss2022/utun.h"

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
    uint8_t udp_src_ver;
} mock_tun_env_t;

static void mock_write_ip(void *ctx, const uint8_t *pkt, size_t len) {
    mock_tun_env_t *e = ctx;
    CHECK(len >= 20 && len <= sizeof(e->last_pkt));
    uint8_t ver = (uint8_t)(pkt[0] >> 4U);
    if (ver == 4U) {
        CHECK(ss_inet_checksum(pkt, 20) == 0);
        if (pkt[9] == 6 || pkt[9] == 17) {
            ss_tun_ip_t src = {}, dst = {};
            src.ver = 4; dst.ver = 4;
            memcpy(src.bytes, pkt + 12, 4);
            memcpy(dst.bytes, pkt + 16, 4);
            CHECK(ss_l4_checksum(&src, &dst, pkt[9], pkt + 20, len - 20) == 0);
        }
    } else if (ver == 6U) {
        CHECK(len >= 40);
        uint8_t nh = pkt[6];
        if (nh == 6 || nh == 17 || nh == 58) {
            ss_tun_ip_t src = ss_tun_ip_v6(pkt + 8);
            ss_tun_ip_t dst = ss_tun_ip_v6(pkt + 24);
            CHECK(ss_l4_checksum(&src, &dst, nh, pkt + 40, len - 40) == 0);
        }
    } else {
        CHECK(false);
    }
    memcpy(e->last_pkt, pkt, len);
    e->last_pkt_len = len;
    e->tx_count++;
}

static bool mock_on_tcp_open(void *ctx, ss_tun_tcp_t *tcb, const ss_tun_ip_t *dst_ip, uint16_t dst_port) {
    (void)dst_ip;
    CHECK(dst_port == 443);
    mock_tun_env_t *e = ctx;
    e->active_tcb = tcb;
    e->tcp_closed = false;
    e->tcp_fin_seen = false;
    e->tcp_rx_len = 0;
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

static void mock_on_udp(void *ctx, const ss_tun_ip_t *src_ip, uint16_t src_port,
                        const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                        const uint8_t *pl, size_t pl_len) {
    (void)src_port;
    (void)dst_ip;
    mock_tun_env_t *e = ctx;
    CHECK(pl_len <= sizeof(e->udp_rx));
    memcpy(e->udp_rx, pl, pl_len);
    e->udp_rx_len = pl_len;
    e->udp_dst_port = dst_port;
    e->udp_src_ver = src_ip->ver;
}

static size_t build_tcp_pkt(uint8_t *out, const ss_tun_ip_t *src_ip, uint16_t src_port,
                            const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                            uint32_t seq, uint32_t ack, uint8_t flags,
                            uint16_t wnd, const uint8_t *pl, size_t pl_len) {
    size_t ip_len = (src_ip->ver == 6U) ? 40U : 20U;
    size_t l4_len = 20 + pl_len;
    size_t total = ip_len + l4_len;
    memset(out, 0, total);
    if (src_ip->ver == 4U) {
        out[0] = 0x45;
        ss_store_be16(out + 2, (uint16_t)total);
        out[8] = 64;
        out[9] = 6;
        memcpy(out + 12, src_ip->bytes, 4);
        memcpy(out + 16, dst_ip->bytes, 4);
        ss_store_be16(out + 10, ss_inet_checksum(out, 20));
    } else {
        out[0] = 0x60;
        ss_store_be16(out + 4, (uint16_t)l4_len);
        out[6] = 6;
        out[7] = 64;
        memcpy(out + 8, src_ip->bytes, 16);
        memcpy(out + 24, dst_ip->bytes, 16);
    }

    uint8_t *tcp = out + ip_len;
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
    ss_store_be16(tcp + 14, wnd);
    if (pl_len > 0) memcpy(tcp + 20, pl, pl_len);
    ss_store_be16(tcp + 16, ss_l4_checksum(src_ip, dst_ip, 6, tcp, l4_len));
    return total;
}

static void test_tun_ipv4_ooo_zwp_reuse(void) {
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
    CHECK(ss_tun_stack_init(&st, 1360, 60, 128, cbs) == SS_OK);

    ss_tun_ip_t cip = ss_tun_ip_v4(htonl(0xC6120001U)); /* 198.18.0.1 */
    ss_tun_ip_t rip = ss_tun_ip_v4(htonl(0x01010101U)); /* 1.1.1.1 */

    uint8_t pkt[2048];
    size_t n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1000, 0, 0x02, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1000);
    CHECK(env.active_tcb != nullptr && env.tx_count == 1);
    CHECK((env.last_pkt[20 + 13] & 0x12) == 0x12); /* SYN|ACK */
    uint32_t srv_iss = ((uint32_t)env.last_pkt[24] << 24U) | ((uint32_t)env.last_pkt[25] << 16U) |
                       ((uint32_t)env.last_pkt[26] << 8U)  | env.last_pkt[27];

    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1001, srv_iss + 1, 0x10, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1010);
    CHECK(env.active_tcb->state == TUN_TCP_ESTABLISHED);

    /* Out-of-order segment: seq=1006 ("-world") arrives BEFORE seq=1001 ("hello") */
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1006, srv_iss + 1, 0x18, 65535, (const uint8_t *)"-world", 6);
    ss_tun_stack_input(&st, pkt, n, 1020);
    CHECK(env.tcp_rx_len == 0);

    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1001, srv_iss + 1, 0x18, 65535, (const uint8_t *)"hello", 5);
    ss_tun_stack_input(&st, pkt, n, 1030);
    CHECK(env.tcp_rx_len == 11 && memcmp(env.tcp_rx, "hello-world", 11) == 0);

    /* Zero-Window Probe (ZWP): peer sets window=0, app queues data, tick +600ms emits ZWP */
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1012, srv_iss + 1, 0x10, 0, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1040);
    size_t prev_tx = env.tx_count;
    CHECK(ss_tun_tcp_send(env.active_tcb, (const uint8_t *)"ZWP-DATA", 8, 1050) == SS_OK);
    CHECK(env.tx_count == prev_tx); /* blocked by zero window */
    ss_tun_stack_tick(&st, 1650);   /* >= 500ms -> emits zero-window probe */
    CHECK(env.tx_count == prev_tx + 1);

    /* Peer reopens window -> data flows and gets ACKed */
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1012, srv_iss + 1, 0x10, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1660);
    CHECK(env.tx_count == prev_tx + 2);
    CHECK(env.last_pkt_len == 48 && memcmp(env.last_pkt + 40, "ZWP-DATA", 8) == 0);

    /* Client ACKs data + FIN -> server closes write -> enters TIME_WAIT after FIN_WAIT_2 */
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1012, srv_iss + 9, 0x10, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1670);
    ss_tun_tcp_close_write(env.active_tcb, 1680);
    CHECK(env.active_tcb->state == TUN_TCP_FIN_WAIT_1);
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 1012, srv_iss + 10, 0x11, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1690);
    CHECK(env.active_tcb->state == TUN_TCP_TIME_WAIT);

    /* TIME_WAIT SYN reuse on identical 4-tuple creates fresh TCB immediately */
    n = build_tcp_pkt(pkt, &cip, 50000, &rip, 443, 2000, 0, 0x02, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1700);
    CHECK(env.active_tcb != nullptr && env.active_tcb->state == TUN_TCP_SYN_RCVD && st.tcp_count == 1);

    ss_tun_stack_free(&st);
}

static void test_tun_ipv6_tcp_udp_icmpv6(void) {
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
    CHECK(ss_tun_stack_init(&st, 1360, 60, 128, cbs) == SS_OK);

    uint8_t cip6_b[16] = {0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t rip6_b[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
    ss_tun_ip_t cip6 = ss_tun_ip_v6(cip6_b);
    ss_tun_ip_t rip6 = ss_tun_ip_v6(rip6_b);

    /* 1. IPv6 TCP handshake + data + reply */
    uint8_t pkt[2048];
    size_t n = build_tcp_pkt(pkt, &cip6, 51000, &rip6, 443, 9000, 0, 0x02, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1000);
    CHECK(env.active_tcb != nullptr && env.tx_count == 1);
    CHECK((env.last_pkt[0] >> 4U) == 6U && env.last_pkt[6] == 6);
    uint32_t srv_iss = ((uint32_t)env.last_pkt[44] << 24U) | ((uint32_t)env.last_pkt[45] << 16U) |
                       ((uint32_t)env.last_pkt[46] << 8U)  | env.last_pkt[47];

    n = build_tcp_pkt(pkt, &cip6, 51000, &rip6, 443, 9001, srv_iss + 1, 0x10, 65535, nullptr, 0);
    ss_tun_stack_input(&st, pkt, n, 1010);
    CHECK(env.active_tcb->state == TUN_TCP_ESTABLISHED);

    n = build_tcp_pkt(pkt, &cip6, 51000, &rip6, 443, 9001, srv_iss + 1, 0x18, 65535, (const uint8_t *)"v6-hello", 8);
    ss_tun_stack_input(&st, pkt, n, 1020);
    CHECK(env.tcp_rx_len == 8 && memcmp(env.tcp_rx, "v6-hello", 8) == 0);

    CHECK(ss_tun_tcp_send(env.active_tcb, (const uint8_t *)"v6-reply", 8, 1030) == SS_OK);
    CHECK(env.last_pkt_len == 40 + 20 + 8 && memcmp(env.last_pkt + 60, "v6-reply", 8) == 0);

    /* 2. IPv6 UDP send & parse */
    ss_tun_send_udp(&st, &rip6, 53, &cip6, 42000, (const uint8_t *)"v6-dns", 6);
    CHECK(env.last_pkt_len == 40 + 8 + 6 && env.last_pkt[6] == 17);
    ss_tun_stack_input(&st, env.last_pkt, env.last_pkt_len, 1100);
    CHECK(env.udp_src_ver == 6 && env.udp_rx_len == 6 && memcmp(env.udp_rx, "v6-dns", 6) == 0);

    /* 3. ICMPv6 Echo Request (128) -> Echo Reply (129) */
    uint8_t icmp6[48] = {};
    icmp6[0] = 0x60;
    ss_store_be16(icmp6 + 4, 8);
    icmp6[6] = 58;
    icmp6[7] = 64;
    memcpy(icmp6 + 8, cip6_b, 16);
    memcpy(icmp6 + 24, rip6_b, 16);
    icmp6[40] = 128;
    icmp6[44] = 0xAB;
    icmp6[45] = 0xCD;
    ss_store_be16(icmp6 + 42, ss_l4_checksum(&cip6, &rip6, 58, icmp6 + 40, 8));
    size_t prev_tx = env.tx_count;
    ss_tun_stack_input(&st, icmp6, sizeof(icmp6), 1200);
    CHECK(env.tx_count == prev_tx + 1 && env.last_pkt_len == 48 && env.last_pkt[40] == 129);

    ss_tun_stack_free(&st);
}

static void test_client_config_and_sip022_codec(void) {
    static constexpr char cfg_json[] =
        "{"
        "  \"server\": \"2001:db8::1\","
        "  \"server_port\": 8389,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"socks5\": {\"enabled\": true, \"listen_addr\": \"127.0.0.1\", \"listen_port\": 1080},"
        "  \"tun\": {\"enabled\": true, \"ipv6_enabled\": true, \"ipv6\": \"fd00:198:18::1\"}"
        "}";
    ss_client_config_t cfg = {};
    char err[256] = {};
    CHECK(ss_client_config_load_json(cfg_json, sizeof(cfg_json) - 1, &cfg, err, sizeof(err)) == SS_OK);
    CHECK(cfg.tun_enabled && cfg.tun_ipv6_enabled && cfg.socks5_enabled && cfg.tun_mtu == 1360);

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

static void test_bypass_gateway_config_and_netstat_parser(void) {
    static constexpr char valid_json[] =
        "{"
        "  \"server\": \"2001:db8::1\","
        "  \"server_port\": 8389,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"bind_interface\": \"en0\","
        "  \"tun\": {"
        "    \"enabled\": true,"
        "    \"bypass_gateway\": \"192.168.1.1\","
        "    \"bypass_gateway6\": \"fe80::1%en0\","
        "    \"bypass_cidrs\": [\"154.17.3.228/32\"]"
        "  }"
        "}";
    ss_client_config_t cfg = {};
    char err[256] = {};
    CHECK(ss_client_config_load_json(valid_json, sizeof(valid_json) - 1, &cfg, err, sizeof(err)) == SS_OK);
    CHECK(strcmp(cfg.bind_interface, "en0") == 0);
    CHECK(strcmp(cfg.tun_bypass_gateway, "192.168.1.1") == 0);
    CHECK(strcmp(cfg.tun_bypass_gateway6, "fe80::1%en0") == 0);
    CHECK(cfg.bypass_cidr_count == 1 && strcmp(cfg.bypass_cidrs[0], "154.17.3.228/32") == 0);
    ss_client_config_free(&cfg);

    static constexpr char empty_gw_json[] =
        "{"
        "  \"server\": \"2001:db8::1\","
        "  \"server_port\": 8389,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"bind_interface\": \"\","
        "  \"tun\": {\"enabled\": true, \"bypass_gateway\": \"\", \"bypass_gateway6\": \"\"}"
        "}";
    CHECK(ss_client_config_load_json(empty_gw_json, sizeof(empty_gw_json) - 1, &cfg, err, sizeof(err)) == SS_OK);
    CHECK(cfg.bind_interface[0] == '\0' && cfg.tun_bypass_gateway[0] == '\0' && cfg.tun_bypass_gateway6[0] == '\0');
    ss_client_config_free(&cfg);

    static constexpr char bad_gw4_json[] =
        "{"
        "  \"server\": \"2001:db8::1\","
        "  \"server_port\": 8389,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"tun\": {\"enabled\": true, \"bypass_gateway\": \"not-an-ip\"}"
        "}";
    CHECK(ss_client_config_load_json(bad_gw4_json, sizeof(bad_gw4_json) - 1, &cfg, err, sizeof(err)) != SS_OK);

    static constexpr char bad_gw6_json[] =
        "{"
        "  \"server\": \"2001:db8::1\","
        "  \"server_port\": 8389,"
        "  \"method\": \"2022-blake3-aes-256-gcm\","
        "  \"password\": \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
        "  \"tun\": {\"enabled\": true, \"bypass_gateway6\": \"fe80::1%\"}"
        "}";
    CHECK(ss_client_config_load_json(bad_gw6_json, sizeof(bad_gw6_json) - 1, &cfg, err, sizeof(err)) != SS_OK);

    static constexpr char sample_v4_netstat[] =
        "Routing tables\n"
        "\n"
        "Internet:\n"
        "Destination        Gateway            Flags               Netif Expire\n"
        "default            link#24            UCSg               utun10       \n"
        "default            192.168.1.1        UGScIg                en0       \n"
        "default            10.0.0.1           UGScIg                en5       \n"
        "127                127.0.0.1          UCS                   lo0       \n";
    char ifn[32] = {};
    char gw[64] = {};
    CHECK(ss_utun_parse_netstat_default(sample_v4_netstat, false, nullptr,
                                        ifn, sizeof(ifn), gw, sizeof(gw)));
    CHECK(strcmp(ifn, "en0") == 0 && strcmp(gw, "192.168.1.1") == 0);

    CHECK(ss_utun_parse_netstat_default(sample_v4_netstat, false, "en5",
                                        ifn, sizeof(ifn), gw, sizeof(gw)));
    CHECK(strcmp(ifn, "en5") == 0 && strcmp(gw, "10.0.0.1") == 0);

    static constexpr char sample_v6_netstat[] =
        "Internet6:\n"
        "Destination                             Gateway                         Flags         Netif Expire\n"
        "default                                 link#24                         UGScg        utun10\n"
        "default                                 fe80::1%en0                     UGcIg           en0\n";
    CHECK(ss_utun_parse_netstat_default(sample_v6_netstat, true, nullptr,
                                        ifn, sizeof(ifn), gw, sizeof(gw)));
    CHECK(strcmp(ifn, "en0") == 0 && strcmp(gw, "fe80::1%en0") == 0);
}

int main(void) {
    test_tun_ipv4_ooo_zwp_reuse();
    test_tun_ipv6_tcp_udp_icmpv6();
    test_client_config_and_sip022_codec();
    test_bypass_gateway_config_and_netstat_parser();
    printf("test_tun_stack: ALL PASSED\n");
    return EXIT_SUCCESS;
}
