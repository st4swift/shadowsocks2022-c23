#include "ss2022/base64.h"
#include "ss2022/common.h"
#include "ss2022/crypto.h"
#include "ss2022/protocol.h"
#include "ss2022/tun_stack.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(EXIT_FAILURE);                                                  \
        }                                                                        \
    } while (0)

static bool send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static bool recv_exact(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

/* --- Minimal live SIP022 TCP + UDP Echo Server (supports IPv4 127.0.0.1 and IPv6 ::1) --- */
typedef struct {
    ss_cipher_t cipher;
    uint8_t psk[32];
    size_t psk_len;
    bool use_ipv6;
    int tcp_listen_fd;
    int udp_listen_fd;
    uint16_t port;
    _Atomic bool stop;
} mock_ss_srv_t;

typedef struct {
    mock_ss_srv_t *srv;
    int cfd;
} mock_tcp_arg_t;

static void *mock_ss_tcp_conn(void *p) {
    mock_tcp_arg_t *arg = p;
    mock_ss_srv_t *srv = arg->srv;
    int cfd = arg->cfd;
    free(arg);

    size_t slen = ss_cipher_salt_len(srv->cipher);
    uint8_t req_salt[32];
    if (!recv_exact(cfd, req_salt, slen)) goto done;

    uint8_t dec_key[32];
    ss_derive_session_subkey(srv->psk, srv->psk_len, req_salt, slen, dec_key, srv->psk_len);
    ss_aead_stream_t dec = {}, enc = {};
    if (ss_aead_stream_init(&dec, srv->cipher, dec_key, srv->psk_len, false) != SS_OK) goto done;

    uint8_t fixed_ct[SS_TCP_REQ_FIXED_HDR_PT_LEN + SS_AEAD_TAG_LEN];
    uint8_t fixed_pt[SS_TCP_REQ_FIXED_HDR_PT_LEN];
    if (!recv_exact(cfd, fixed_ct, sizeof(fixed_ct))) goto cleanup_dec;
    if (ss_aead_stream_open(&dec, fixed_ct, sizeof(fixed_ct), fixed_pt) != SS_OK) goto cleanup_dec;

    uint16_t var_len = 0;
    if (ss_tcp_decode_req_fixed_hdr(fixed_pt, ss_unix_time_sec(), &var_len) != SS_OK) goto cleanup_dec;

    uint8_t *var_ct = malloc((size_t)var_len + SS_AEAD_TAG_LEN);
    uint8_t *var_pt = malloc(var_len);
    if (var_ct == nullptr || var_pt == nullptr) { free(var_ct); free(var_pt); goto cleanup_dec; }
    bool ok = recv_exact(cfd, var_ct, (size_t)var_len + SS_AEAD_TAG_LEN) &&
              ss_aead_stream_open(&dec, var_ct, (size_t)var_len + SS_AEAD_TAG_LEN, var_pt) == SS_OK;
    free(var_ct);
    if (!ok) { free(var_pt); goto cleanup_dec; }

    ss_addr_t target = {};
    const uint8_t *init_pl = nullptr;
    size_t init_len = 0;
    if (ss_tcp_decode_req_var_hdr(var_pt, var_len, &target, &init_pl, &init_len) != SS_OK) {
        free(var_pt);
        goto cleanup_dec;
    }

    uint8_t resp_salt[32];
    (void)ss_random_bytes(resp_salt, slen);
    uint8_t enc_key[32];
    ss_derive_session_subkey(srv->psk, srv->psk_len, resp_salt, slen, enc_key, srv->psk_len);
    if (ss_aead_stream_init(&enc, srv->cipher, enc_key, srv->psk_len, true) != SS_OK) {
        free(var_pt);
        goto cleanup_dec;
    }
    bool sent_hdr = false;

    uint8_t *out_buf = malloc(SS_MAX_CHUNK_LEN + 256);
    if (out_buf == nullptr) { free(var_pt); goto cleanup_both; }

    if (init_len > 0) {
        uint8_t rf_pt[1 + 8 + 32 + 2];
        size_t rf_len = 0;
        CHECK(ss_tcp_encode_resp_fixed_hdr(rf_pt, sizeof(rf_pt), ss_unix_time_sec(),
                                           req_salt, slen, (uint16_t)init_len, &rf_len) == SS_OK);
        memcpy(out_buf, resp_salt, slen);
        CHECK(ss_aead_stream_seal(&enc, rf_pt, rf_len, out_buf + slen) == SS_OK);
        CHECK(ss_aead_stream_seal(&enc, init_pl, init_len, out_buf + slen + rf_len + SS_AEAD_TAG_LEN) == SS_OK);
        if (!send_all(cfd, out_buf, slen + rf_len + SS_AEAD_TAG_LEN + init_len + SS_AEAD_TAG_LEN)) {
            free(out_buf); free(var_pt); goto cleanup_both;
        }
        sent_hdr = true;
    }
    free(var_pt);

    uint8_t *in_ct = malloc(SS_MAX_CHUNK_LEN + SS_AEAD_TAG_LEN);
    uint8_t *in_pt = malloc(SS_MAX_CHUNK_LEN);
    while (in_ct != nullptr && in_pt != nullptr) {
        uint8_t lct[2 + SS_AEAD_TAG_LEN];
        uint8_t lpt[2];
        if (!recv_exact(cfd, lct, sizeof(lct))) break;
        if (ss_aead_stream_open(&dec, lct, sizeof(lct), lpt) != SS_OK) break;
        uint16_t clen = ss_load_be16(lpt);
        if (clen == 0) break;
        if (!recv_exact(cfd, in_ct, (size_t)clen + SS_AEAD_TAG_LEN)) break;
        if (ss_aead_stream_open(&dec, in_ct, (size_t)clen + SS_AEAD_TAG_LEN, in_pt) != SS_OK) break;

        if (!sent_hdr) {
            uint8_t rf_pt[1 + 8 + 32 + 2];
            size_t rf_len = 0;
            CHECK(ss_tcp_encode_resp_fixed_hdr(rf_pt, sizeof(rf_pt), ss_unix_time_sec(),
                                               req_salt, slen, clen, &rf_len) == SS_OK);
            memcpy(out_buf, resp_salt, slen);
            CHECK(ss_aead_stream_seal(&enc, rf_pt, rf_len, out_buf + slen) == SS_OK);
            CHECK(ss_aead_stream_seal(&enc, in_pt, clen, out_buf + slen + rf_len + SS_AEAD_TAG_LEN) == SS_OK);
            if (!send_all(cfd, out_buf, slen + rf_len + SS_AEAD_TAG_LEN + clen + SS_AEAD_TAG_LEN)) break;
            sent_hdr = true;
        } else {
            uint8_t ol[2];
            ss_store_be16(ol, clen);
            CHECK(ss_aead_stream_seal(&enc, ol, 2, out_buf) == SS_OK);
            CHECK(ss_aead_stream_seal(&enc, in_pt, clen, out_buf + 2 + SS_AEAD_TAG_LEN) == SS_OK);
            if (!send_all(cfd, out_buf, 2 + SS_AEAD_TAG_LEN + clen + SS_AEAD_TAG_LEN)) break;
        }
    }
    free(in_ct);
    free(in_pt);
    free(out_buf);

cleanup_both:
    ss_aead_stream_free(&enc);
cleanup_dec:
    ss_aead_stream_free(&dec);
done:
    close(cfd);
    return nullptr;
}

static void *mock_ss_tcp_accept_loop(void *p) {
    mock_ss_srv_t *srv = p;
    while (!atomic_load(&srv->stop)) {
        int cfd = accept(srv->tcp_listen_fd, nullptr, nullptr);
        if (cfd < 0) {
            if (atomic_load(&srv->stop)) break;
            continue;
        }
        mock_tcp_arg_t *arg = malloc(sizeof(*arg));
        if (arg == nullptr) { close(cfd); continue; }
        arg->srv = srv;
        arg->cfd = cfd;
        pthread_t th;
        if (pthread_create(&th, nullptr, mock_ss_tcp_conn, arg) == 0) {
            pthread_detach(th);
        } else {
            free(arg);
            close(cfd);
        }
    }
    return nullptr;
}

static void *mock_ss_udp_loop(void *p) {
    mock_ss_srv_t *srv = p;
    uint8_t raw[65536];
    uint8_t scratch[65536];
    uint8_t out[65536];
    uint8_t srv_sid[8] = {0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4};
    uint64_t pkt_id = 0;

    while (!atomic_load(&srv->stop)) {
        struct sockaddr_storage cli = {};
        socklen_t clen = sizeof(cli);
        ssize_t n = recvfrom(srv->udp_listen_fd, raw, sizeof(raw), 0,
                             (struct sockaddr *)&cli, &clen);
        if (n <= 0) {
            if (atomic_load(&srv->stop)) break;
            continue;
        }
        ss_udp_c2s_packet_t pkt = {};
        if (ss_udp_decode_c2s(srv->cipher, srv->psk, srv->psk_len, raw, (size_t)n,
                              ss_unix_time_sec(), scratch, sizeof(scratch), &pkt) != SS_OK) {
            continue;
        }
        uint8_t reply[2048];
        if (pkt.payload_len + 5 > sizeof(reply)) continue;
        memcpy(reply, "ECHO:", 5);
        memcpy(reply + 5, pkt.payload, pkt.payload_len);

        size_t out_len = 0;
        if (ss_udp_encode_s2c(srv->cipher, srv->psk, srv->psk_len, nullptr,
                              srv_sid, pkt_id++, pkt.session_id, ss_unix_time_sec(),
                              &pkt.target, reply, pkt.payload_len + 5,
                              out, sizeof(out), &out_len) == SS_OK) {
            (void)sendto(srv->udp_listen_fd, out, out_len, 0, (const struct sockaddr *)&cli, clen);
        }
    }
    return nullptr;
}

static uint16_t pick_free_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in sin = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
    socklen_t sl = sizeof(sin);
    CHECK(getsockname(fd, (struct sockaddr *)&sin, &sl) == 0);
    uint16_t p = ntohs(sin.sin_port);
    close(fd);
    return p;
}

static size_t make_tun_tcp_frame(uint8_t *frame, const ss_tun_ip_t *src_ip, uint16_t src_port,
                                 const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                                 uint32_t seq, uint32_t ack, uint8_t flags,
                                 const uint8_t *pl, size_t pl_len) {
    uint32_t af = htonl((src_ip->ver == 6U) ? (uint32_t)AF_INET6 : (uint32_t)AF_INET);
    memcpy(frame, &af, 4);
    uint8_t *pkt = frame + 4;
    size_t ip_len = (src_ip->ver == 6U) ? 40U : 20U;
    size_t l4_len = 20 + pl_len;
    size_t total = ip_len + l4_len;
    memset(pkt, 0, total);
    if (src_ip->ver == 4U) {
        pkt[0] = 0x45;
        ss_store_be16(pkt + 2, (uint16_t)total);
        pkt[8] = 64;
        pkt[9] = 6;
        memcpy(pkt + 12, src_ip->bytes, 4);
        memcpy(pkt + 16, dst_ip->bytes, 4);
        ss_store_be16(pkt + 10, ss_inet_checksum(pkt, 20));
    } else {
        pkt[0] = 0x60;
        ss_store_be16(pkt + 4, (uint16_t)l4_len);
        pkt[6] = 6;
        pkt[7] = 64;
        memcpy(pkt + 8, src_ip->bytes, 16);
        memcpy(pkt + 24, dst_ip->bytes, 16);
    }

    uint8_t *tcp = pkt + ip_len;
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
    ss_store_be16(tcp + 16, ss_l4_checksum(src_ip, dst_ip, 6, tcp, l4_len));
    return 4 + total;
}

static size_t make_tun_udp_frame(uint8_t *frame, const ss_tun_ip_t *src_ip, uint16_t src_port,
                                 const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                                 const uint8_t *pl, size_t pl_len) {
    uint32_t af = htonl((src_ip->ver == 6U) ? (uint32_t)AF_INET6 : (uint32_t)AF_INET);
    memcpy(frame, &af, 4);
    uint8_t *pkt = frame + 4;
    size_t ip_len = (src_ip->ver == 6U) ? 40U : 20U;
    size_t l4_len = 8 + pl_len;
    size_t total = ip_len + l4_len;
    memset(pkt, 0, total);
    if (src_ip->ver == 4U) {
        pkt[0] = 0x45;
        ss_store_be16(pkt + 2, (uint16_t)total);
        pkt[8] = 64;
        pkt[9] = 17;
        memcpy(pkt + 12, src_ip->bytes, 4);
        memcpy(pkt + 16, dst_ip->bytes, 4);
        ss_store_be16(pkt + 10, ss_inet_checksum(pkt, 20));
    } else {
        pkt[0] = 0x60;
        ss_store_be16(pkt + 4, (uint16_t)l4_len);
        pkt[6] = 17;
        pkt[7] = 64;
        memcpy(pkt + 8, src_ip->bytes, 16);
        memcpy(pkt + 24, dst_ip->bytes, 16);
    }

    uint8_t *udp = pkt + ip_len;
    ss_store_be16(udp + 0, src_port);
    ss_store_be16(udp + 2, dst_port);
    ss_store_be16(udp + 4, (uint16_t)l4_len);
    if (pl_len > 0) memcpy(udp + 8, pl, pl_len);
    uint16_t ck = ss_l4_checksum(src_ip, dst_ip, 17, udp, l4_len);
    ss_store_be16(udp + 6, ck == 0 ? 0xFFFF : ck);
    return 4 + total;
}

static void send_dgram_retry(int fd, const void *buf, size_t len,
                             const struct sockaddr *dst, socklen_t dst_len) {
    for (int attempt = 0; attempt < 2000; ++attempt) {
        ssize_t n = sendto(fd, buf, len, 0, dst, dst_len);
        if (n == (ssize_t)len) {
            return;
        }
        if (n < 0 && (errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            usleep(1000);
            continue;
        }
        fprintf(stderr, "sendto failed: %s\n", strerror(errno));
        exit(EXIT_FAILURE);
    }
    fprintf(stderr, "sendto timed out after retries (ENOBUFS)\n");
    exit(EXIT_FAILURE);
}

static void tun_tcp_echo_check(int tun_fd, const struct sockaddr_un *dst_un,
                               const ss_tun_ip_t *cip, uint16_t cport,
                               const ss_tun_ip_t *rip, uint16_t rport,
                               const uint8_t *msg, size_t msg_len) {
    uint8_t frame[4096], rframe[4096];
    uint32_t cli_seq = 5000;
    size_t flen = make_tun_tcp_frame(frame, cip, cport, rip, rport, cli_seq, 0, 0x02, nullptr, 0);
    send_dgram_retry(tun_fd, frame, flen, (const struct sockaddr *)dst_un, sizeof(*dst_un));
    ssize_t rn = recv(tun_fd, rframe, sizeof(rframe), 0);
    size_t ip_len = (cip->ver == 6U) ? 40U : 20U;
    CHECK(rn >= (ssize_t)(4 + ip_len + 20));
    if (cip->ver == 4U) CHECK(ss_inet_checksum(rframe + 4, 20) == 0);
    CHECK((rframe[4 + ip_len + 13] & 0x12) == 0x12);
    uint32_t srv_seq = ((uint32_t)rframe[4 + ip_len + 4] << 24U) | ((uint32_t)rframe[4 + ip_len + 5] << 16U) |
                       ((uint32_t)rframe[4 + ip_len + 6] << 8U)  | rframe[4 + ip_len + 7];
    cli_seq += 1;
    uint32_t rcv_nxt = srv_seq + 1;

    uint8_t *got_buf = malloc(msg_len);
    CHECK(got_buf != nullptr);
    size_t got_len = 0;
    bool got_srv_fin = false;

    /* Send ACK of handshake + payload in <=1200B segments, draining RX concurrently */
    size_t sent_off = 0;
    while (sent_off < msg_len) {
        size_t take = msg_len - sent_off;
        if (take > 1200) take = 1200;
        uint8_t flags = (sent_off + take == msg_len) ? 0x18 : 0x10;
        flen = make_tun_tcp_frame(frame, cip, cport, rip, rport,
                                  cli_seq + (uint32_t)sent_off, rcv_nxt, flags,
                                  msg + sent_off, take);
        send_dgram_retry(tun_fd, frame, flen, (const struct sockaddr *)dst_un, sizeof(*dst_un));
        sent_off += take;

        /* Drain any echoed packets while sending to avoid UNIX DGRAM buffer buildup */
        while ((rn = recv(tun_fd, rframe, sizeof(rframe), MSG_DONTWAIT)) > 0) {
            CHECK(rn >= (ssize_t)(4 + ip_len + 20));
            if (cip->ver == 4U) CHECK(ss_inet_checksum(rframe + 4, 20) == 0);
            size_t ihl = (cip->ver == 6U) ? 40U : (size_t)((rframe[4] & 0x0FU) * 4U);
            uint8_t *tcp = rframe + 4 + ihl;
            size_t doff = (size_t)((tcp[12] >> 4U) * 4U);
            uint8_t rflags = tcp[13];
            uint32_t seg_seq = ((uint32_t)tcp[4] << 24U) | ((uint32_t)tcp[5] << 16U) |
                               ((uint32_t)tcp[6] << 8U)  | tcp[7];
            size_t pl_len = (size_t)rn - 4 - ihl - doff;
            if (pl_len > 0 && seg_seq == rcv_nxt) {
                CHECK(got_len + pl_len <= msg_len);
                memcpy(got_buf + got_len, tcp + doff, pl_len);
                got_len += pl_len;
                rcv_nxt += (uint32_t)pl_len;
            }
            if ((rflags & 0x01) != 0 && seg_seq + (uint32_t)pl_len == rcv_nxt) {
                rcv_nxt += 1;
                got_srv_fin = true;
            }
            if (pl_len > 0 || (rflags & 0x01) != 0) {
                flen = make_tun_tcp_frame(frame, cip, cport, rip, rport,
                                          cli_seq + (uint32_t)sent_off, rcv_nxt, 0x10, nullptr, 0);
                send_dgram_retry(tun_fd, frame, flen, (const struct sockaddr *)dst_un, sizeof(*dst_un));
            }
        }
    }
    cli_seq += (uint32_t)msg_len;

    /* Send FIN|ACK right away to also exercise S2C backpressure + remote_eof! */
    flen = make_tun_tcp_frame(frame, cip, cport, rip, rport, cli_seq, rcv_nxt, 0x11, nullptr, 0);
    send_dgram_retry(tun_fd, frame, flen, (const struct sockaddr *)dst_un, sizeof(*dst_un));
    cli_seq += 1;

    while (got_len < msg_len || !got_srv_fin) {
        rn = recv(tun_fd, rframe, sizeof(rframe), 0);
        CHECK(rn >= (ssize_t)(4 + ip_len + 20));
        if (cip->ver == 4U) CHECK(ss_inet_checksum(rframe + 4, 20) == 0);
        size_t ihl = (cip->ver == 6U) ? 40U : (size_t)((rframe[4] & 0x0FU) * 4U);
        uint8_t *tcp = rframe + 4 + ihl;
        size_t doff = (size_t)((tcp[12] >> 4U) * 4U);
        uint8_t flags = tcp[13];
        uint32_t seg_seq = ((uint32_t)tcp[4] << 24U) | ((uint32_t)tcp[5] << 16U) |
                           ((uint32_t)tcp[6] << 8U)  | tcp[7];
        size_t pl_len = (size_t)rn - 4 - ihl - doff;

        if (pl_len > 0 && seg_seq == rcv_nxt) {
            CHECK(got_len + pl_len <= msg_len);
            memcpy(got_buf + got_len, tcp + doff, pl_len);
            got_len += pl_len;
            rcv_nxt += (uint32_t)pl_len;
        }
        if ((flags & 0x01) != 0 && seg_seq + (uint32_t)pl_len == rcv_nxt) {
            rcv_nxt += 1;
            got_srv_fin = true;
        }
        if (pl_len > 0 || (flags & 0x01) != 0) {
            flen = make_tun_tcp_frame(frame, cip, cport, rip, rport, cli_seq, rcv_nxt, 0x10, nullptr, 0);
            send_dgram_retry(tun_fd, frame, flen, (const struct sockaddr *)dst_un, sizeof(*dst_un));
        }
    }

    CHECK(got_len == msg_len && memcmp(got_buf, msg, msg_len) == 0);
    free(got_buf);
}

static void run_cipher_e2e(const char *client_bin, ss_cipher_t cipher, bool use_ipv6_srv) {
    printf("[E2E] Testing macOS client (%s, server=%s): SOCKS5 + TUN IPv4/IPv6 + >160KB...\n",
           ss_cipher_name(cipher), use_ipv6_srv ? "::1" : "127.0.0.1");

    mock_ss_srv_t srv = {
        .cipher = cipher,
        .psk_len = ss_cipher_key_len(cipher),
        .use_ipv6 = use_ipv6_srv,
        .stop = false,
    };
    CHECK(ss_random_bytes(srv.psk, srv.psk_len) == SS_OK);

    int fam = use_ipv6_srv ? AF_INET6 : AF_INET;
    srv.tcp_listen_fd = socket(fam, SOCK_STREAM, 0);
    srv.udp_listen_fd = socket(fam, SOCK_DGRAM, 0);
    CHECK(srv.tcp_listen_fd >= 0 && srv.udp_listen_fd >= 0);
    int one = 1;
    (void)setsockopt(srv.tcp_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(srv.udp_listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    if (use_ipv6_srv) {
        struct sockaddr_in6 sin6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
        CHECK(bind(srv.tcp_listen_fd, (const struct sockaddr *)&sin6, sizeof(sin6)) == 0);
        socklen_t sl = sizeof(sin6);
        CHECK(getsockname(srv.tcp_listen_fd, (struct sockaddr *)&sin6, &sl) == 0);
        srv.port = ntohs(sin6.sin6_port);
        CHECK(listen(srv.tcp_listen_fd, 32) == 0);
        CHECK(bind(srv.udp_listen_fd, (const struct sockaddr *)&sin6, sizeof(sin6)) == 0);
    } else {
        struct sockaddr_in sin = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        CHECK(bind(srv.tcp_listen_fd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
        socklen_t sl = sizeof(sin);
        CHECK(getsockname(srv.tcp_listen_fd, (struct sockaddr *)&sin, &sl) == 0);
        srv.port = ntohs(sin.sin_port);
        CHECK(listen(srv.tcp_listen_fd, 32) == 0);
        CHECK(bind(srv.udp_listen_fd, (const struct sockaddr *)&sin, sizeof(sin)) == 0);
    }

    pthread_t th_tcp, th_udp;
    CHECK(pthread_create(&th_tcp, nullptr, mock_ss_tcp_accept_loop, &srv) == 0);
    CHECK(pthread_create(&th_udp, nullptr, mock_ss_udp_loop, &srv) == 0);

    uint16_t socks_port = pick_free_port();
    char b64_psk[64] = {};
    CHECK(ss_base64_encode(srv.psk, srv.psk_len, b64_psk, sizeof(b64_psk), nullptr) == SS_OK);

    char cfg_path[128], tun_sock_srv[128], tun_sock_cli[128];
    snprintf(cfg_path, sizeof(cfg_path), "/tmp/ss2022-cli-cfg-%d-%u.json", (int)getpid(), (unsigned)cipher);
    snprintf(tun_sock_srv, sizeof(tun_sock_srv), "/tmp/ss2022-tun-srv-%d-%u.sock", (int)getpid(), (unsigned)cipher);
    snprintf(tun_sock_cli, sizeof(tun_sock_cli), "/tmp/ss2022-tun-cli-%d-%u.sock", (int)getpid(), (unsigned)cipher);
    unlink(tun_sock_srv);
    unlink(tun_sock_cli);

    FILE *fp = fopen(cfg_path, "wb");
    CHECK(fp != nullptr);
    fprintf(fp,
            "{"
            "\"log_level\":\"warn\","
            "\"server\":\"%s\","
            "\"server_port\":%u,"
            "\"method\":\"%s\","
            "\"password\":\"%s\","
            "\"socks5\":{\"enabled\":true,\"listen_addr\":\"127.0.0.1\",\"listen_port\":%u},"
            "\"tun\":{\"enabled\":true,\"ipv6_enabled\":true,\"mtu\":1360,\"auto_route\":false}"
            "}",
            use_ipv6_srv ? "::1" : "127.0.0.1",
            (unsigned)srv.port, ss_cipher_name(cipher), b64_psk, (unsigned)socks_port);
    fclose(fp);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        execl(client_bin, client_bin, "-c", cfg_path, "--tun-test-sock", tun_sock_srv, (char *)nullptr);
        _exit(127);
    }

    int probe = -1;
    for (int i = 0; i < 60; ++i) {
        probe = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa = {
            .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
            .sin_port = htons(socks_port),
        };
        if (connect(probe, (const struct sockaddr *)&sa, sizeof(sa)) == 0) {
            break;
        }
        close(probe);
        probe = -1;
        usleep(50'000);
    }
    CHECK(probe >= 0);

    /* 1. SOCKS5 TCP CONNECT + 90 KB multi-chunk echo */
    uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t gresp[2] = {};
    CHECK(send_all(probe, greet, 3) && recv_exact(probe, gresp, 2));
    CHECK(gresp[0] == 0x05 && gresp[1] == 0x00);

    uint8_t req[10] = {0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50};
    uint8_t rresp[10] = {};
    CHECK(send_all(probe, req, 10) && recv_exact(probe, rresp, 10));
    CHECK(rresp[0] == 0x05 && rresp[1] == 0x00);

    constexpr size_t BIG_LEN = 90'000;
    uint8_t *tx = malloc(BIG_LEN);
    uint8_t *rx = malloc(BIG_LEN);
    CHECK(tx != nullptr && rx != nullptr);
    CHECK(ss_random_bytes(tx, BIG_LEN) == SS_OK);
    CHECK(send_all(probe, tx, BIG_LEN));
    shutdown(probe, SHUT_WR);
    CHECK(recv_exact(probe, rx, BIG_LEN));
    CHECK(memcmp(tx, rx, BIG_LEN) == 0);
    free(tx);
    free(rx);
    close(probe);

    /* 2. SOCKS5 UDP ASSOCIATE */
    int s5u_ctrl = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(socks_port),
    };
    CHECK(connect(s5u_ctrl, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(send_all(s5u_ctrl, greet, 3) && recv_exact(s5u_ctrl, gresp, 2));
    uint8_t ureq[10] = {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    CHECK(send_all(s5u_ctrl, ureq, 10) && recv_exact(s5u_ctrl, rresp, 10));
    CHECK(rresp[1] == 0x00);
    uint16_t urelay_port = ss_load_be16(rresp + 8);

    int s5u = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    (void)setsockopt(s5u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in usa = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(urelay_port),
    };
    uint8_t s5u_pkt[32] = {0, 0, 0, 1, 8, 8, 8, 8, 0, 53, 's', '5', 'u', 'd', 'p'};
    CHECK(sendto(s5u, s5u_pkt, 15, 0, (const struct sockaddr *)&usa, sizeof(usa)) == 15);
    uint8_t s5u_resp[256] = {};
    ssize_t rn = recv(s5u, s5u_resp, sizeof(s5u_resp), 0);
    CHECK(rn == 20 && memcmp(s5u_resp + 10, "ECHO:s5udp", 10) == 0);
    close(s5u);
    close(s5u_ctrl);

    /* 3. TUN MODE E2E via virtual utun Unix DGRAM socket */
    int tun_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(tun_fd >= 0);
    (void)setsockopt(tun_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int rcvbuf = 1024 * 1024;
    (void)setsockopt(tun_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)setsockopt(tun_fd, SOL_SOCKET, SO_SNDBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_un my_un = {.sun_family = AF_UNIX};
    snprintf(my_un.sun_path, sizeof(my_un.sun_path), "%s", tun_sock_cli);
    CHECK(bind(tun_fd, (const struct sockaddr *)&my_un, sizeof(my_un)) == 0);

    struct sockaddr_un dst_un = {.sun_family = AF_UNIX};
    snprintf(dst_un.sun_path, sizeof(dst_un.sun_path), "%s", tun_sock_srv);

    ss_tun_ip_t cip4 = ss_tun_ip_v4(htonl(0xC6120001U)); /* 198.18.0.1 */
    ss_tun_ip_t rip4 = ss_tun_ip_v4(htonl(0x01010101U)); /* 1.1.1.1 */
    uint8_t cip6_b[16] = {0xfd, 0x00, 0x01, 0x98, 0x00, 0x18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t rip6_b[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
    ss_tun_ip_t cip6 = ss_tun_ip_v6(cip6_b);
    ss_tun_ip_t rip6 = ss_tun_ip_v6(rip6_b);

    uint8_t frame[4096], rframe[4096];

    /* 3a. TUN ICMPv4 & ICMPv6 Echo */
    uint32_t af4 = htonl(AF_INET);
    memcpy(frame, &af4, 4);
    uint8_t *ic = frame + 4;
    memset(ic, 0, 28);
    ic[0] = 0x45; ss_store_be16(ic + 2, 28); ic[8] = 64; ic[9] = 1;
    memcpy(ic + 12, cip4.bytes, 4); memcpy(ic + 16, rip4.bytes, 4);
    ss_store_be16(ic + 10, ss_inet_checksum(ic, 20));
    ic[20] = 8; ic[24] = 0x42;
    ss_store_be16(ic + 22, ss_inet_checksum(ic + 20, 8));
    CHECK(sendto(tun_fd, frame, 32, 0, (const struct sockaddr *)&dst_un, sizeof(dst_un)) == 32);
    rn = recv(tun_fd, rframe, sizeof(rframe), 0);
    CHECK(rn == 32 && rframe[4 + 20] == 0 && ss_inet_checksum(rframe + 4, 20) == 0);

    uint32_t af6 = htonl(AF_INET6);
    memcpy(frame, &af6, 4);
    uint8_t *ic6 = frame + 4;
    memset(ic6, 0, 48);
    ic6[0] = 0x60; ss_store_be16(ic6 + 4, 8); ic6[6] = 58; ic6[7] = 64;
    memcpy(ic6 + 8, cip6_b, 16); memcpy(ic6 + 24, rip6_b, 16);
    ic6[40] = 128; ic6[44] = 0x55;
    ss_store_be16(ic6 + 42, ss_l4_checksum(&cip6, &rip6, 58, ic6 + 40, 8));
    CHECK(sendto(tun_fd, frame, 52, 0, (const struct sockaddr *)&dst_un, sizeof(dst_un)) == 52);
    rn = recv(tun_fd, rframe, sizeof(rframe), 0);
    CHECK(rn == 52 && rframe[4 + 40] == 129);

    /* 3b. TUN IPv4 UDP & IPv6 UDP */
    size_t flen = make_tun_udp_frame(frame, &cip4, 41234, &rip4, 53, (const uint8_t *)"tun-udp4-ok", 11);
    CHECK(sendto(tun_fd, frame, flen, 0, (const struct sockaddr *)&dst_un, sizeof(dst_un)) == (ssize_t)flen);
    rn = recv(tun_fd, rframe, sizeof(rframe), 0);
    CHECK(rn == 4 + 20 + 8 + 16 && memcmp(rframe + 4 + 28, "ECHO:tun-udp4-ok", 16) == 0);

    flen = make_tun_udp_frame(frame, &cip6, 41235, &rip6, 53, (const uint8_t *)"tun-udp6-ok", 11);
    CHECK(sendto(tun_fd, frame, flen, 0, (const struct sockaddr *)&dst_un, sizeof(dst_un)) == (ssize_t)flen);
    rn = recv(tun_fd, rframe, sizeof(rframe), 0);
    CHECK(rn == 4 + 40 + 8 + 16 && rframe[4 + 6] == 17 && memcmp(rframe + 4 + 48, "ECHO:tun-udp6-ok", 16) == 0);

    /* 3c. Large IPv4 TUN TCP stream (>160 KB, exercises S2C backpressure + remote_eof!) */
    constexpr size_t TUN_BIG_LEN = 165'000;
    uint8_t *tun_big = malloc(TUN_BIG_LEN);
    CHECK(tun_big != nullptr);
    CHECK(ss_random_bytes(tun_big, TUN_BIG_LEN) == SS_OK);
    tun_tcp_echo_check(tun_fd, &dst_un, &cip4, 52000, &rip4, 443, tun_big, TUN_BIG_LEN);
    free(tun_big);

    /* 3d. IPv6 TUN TCP echo through live SIP022 tunnel */
    static constexpr char v6_msg[] = "hello-macos-utun-ipv6-sip022-tcp-stream!";
    tun_tcp_echo_check(tun_fd, &dst_un, &cip6, 52001, &rip6, 443,
                       (const uint8_t *)v6_msg, sizeof(v6_msg) - 1);

    close(tun_fd);
    unlink(tun_sock_cli);

    kill(pid, SIGTERM);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    atomic_store(&srv.stop, true);
    shutdown(srv.tcp_listen_fd, SHUT_RDWR);
    shutdown(srv.udp_listen_fd, SHUT_RDWR);
    close(srv.tcp_listen_fd);
    close(srv.udp_listen_fd);
    pthread_join(th_tcp, nullptr);
    pthread_join(th_udp, nullptr);

    unlink(cfg_path);
    unlink(tun_sock_srv);
    printf("[PASS] %s (%s): SOCKS5 + IPv4 TUN (>160KB) + IPv6 TUN (TCP/UDP/ICMPv6)\n",
           ss_cipher_name(cipher), use_ipv6_srv ? "::1" : "127.0.0.1");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path-to-ss2022-client>\n", argv[0]);
        return EXIT_FAILURE;
    }
    run_cipher_e2e(argv[1], SS_CIPHER_AES_128_GCM, false);
    run_cipher_e2e(argv[1], SS_CIPHER_AES_256_GCM, true);  /* IPv6 server ::1! */
    run_cipher_e2e(argv[1], SS_CIPHER_CHACHA20_POLY1305, false);
    printf("test_macos_e2e: ALL PASSED FOR %s\n", argv[1]);
    return EXIT_SUCCESS;
}
