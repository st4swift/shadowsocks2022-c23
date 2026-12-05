#include "ss2022/tun_stack.h"

#include <stdlib.h>
#include <string.h>

static constexpr size_t SS_TUN_HASH_BUCKETS = 2048;
static constexpr uint8_t TCP_FIN = 0x01;
static constexpr uint8_t TCP_SYN = 0x02;
static constexpr uint8_t TCP_RST = 0x04;
static constexpr uint8_t TCP_PSH = 0x08;
static constexpr uint8_t TCP_ACK = 0x10;

static constexpr uint8_t IP_PROTO_ICMP   = 1;
static constexpr uint8_t IP_PROTO_TCP    = 6;
static constexpr uint8_t IP_PROTO_UDP    = 17;
static constexpr uint8_t IP_PROTO_ICMPV6 = 58;

static constexpr size_t SS_TUN_OOO_MAX_SEG_LEN = 2048;
static constexpr uint64_t SS_TUN_ZWP_MS = 500ULL;

static inline bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static inline bool seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }

static uint32_t checksum_add(uint32_t sum, const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i + 1 < len) {
        sum += (uint32_t)(((uint32_t)data[i] << 8U) | data[i + 1]);
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)((uint32_t)data[i] << 8U);
    }
    return sum;
}

static uint16_t checksum_fold(uint32_t sum) {
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

uint16_t ss_inet_checksum(const uint8_t *data, size_t len) {
    return checksum_fold(checksum_add(0, data, len));
}

uint16_t ss_l4_checksum(const ss_tun_ip_t *src, const ss_tun_ip_t *dst,
                        uint8_t proto, const uint8_t *l4, size_t l4_len) {
    if (src->ver == 6U) {
        uint8_t pseudo[40];
        memcpy(pseudo, src->bytes, 16);
        memcpy(pseudo + 16, dst->bytes, 16);
        uint32_t len32 = (uint32_t)l4_len;
        pseudo[32] = (uint8_t)(len32 >> 24U);
        pseudo[33] = (uint8_t)(len32 >> 16U);
        pseudo[34] = (uint8_t)(len32 >> 8U);
        pseudo[35] = (uint8_t)(len32 & 0xFFU);
        pseudo[36] = 0;
        pseudo[37] = 0;
        pseudo[38] = 0;
        pseudo[39] = proto;

        uint32_t sum = checksum_add(0, pseudo, sizeof(pseudo));
        sum = checksum_add(sum, l4, l4_len);
        return checksum_fold(sum);
    }

    uint8_t pseudo[12];
    memcpy(pseudo, src->bytes, 4);
    memcpy(pseudo + 4, dst->bytes, 4);
    pseudo[8] = 0;
    pseudo[9] = proto;
    ss_store_be16(pseudo + 10, (uint16_t)l4_len);

    uint32_t sum = checksum_add(0, pseudo, sizeof(pseudo));
    sum = checksum_add(sum, l4, l4_len);
    return checksum_fold(sum);
}

static size_t tcp_bucket(const ss_tun_ip_t *cip, uint16_t cport,
                         const ss_tun_ip_t *rip, uint16_t rport, size_t nb) {
    uint64_t h = 0xCBF29CE484222325ULL ^ (uint64_t)cip->ver;
    size_t ip_len = (cip->ver == 6U) ? 16U : 4U;
    for (size_t i = 0; i < ip_len; ++i) {
        h ^= cip->bytes[i];
        h *= 0x100000001B3ULL;
    }
    for (size_t i = 0; i < ip_len; ++i) {
        h ^= rip->bytes[i];
        h *= 0x100000001B3ULL;
    }
    h ^= ((uint64_t)cport << 16U) | (uint64_t)rport;
    h ^= h >> 33U;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33U;
    return (size_t)(h & (nb - 1));
}

static ss_tun_tcp_t *find_tcb(ss_tun_stack_t *st, const ss_tun_ip_t *cip, uint16_t cport,
                              const ss_tun_ip_t *rip, uint16_t rport) {
    size_t b = tcp_bucket(cip, cport, rip, rport, st->bucket_count);
    for (ss_tun_tcp_t *t = st->buckets[b]; t != nullptr; t = t->hash_next) {
        if (!t->closed &&
            t->client_port == cport && t->remote_port == rport &&
            ss_tun_ip_eq(&t->client_ip, cip) && ss_tun_ip_eq(&t->remote_ip, rip)) {
            return t;
        }
    }
    return nullptr;
}

static uint16_t max_mss_for_ver(uint16_t mtu, uint8_t ver) {
    uint16_t hdr_overhead = (ver == 6U) ? 60U : 40U;
    return (mtu > hdr_overhead + 256U) ? (uint16_t)(mtu - hdr_overhead) : 536U;
}

static void write_ip_header(ss_tun_stack_t *st, uint8_t *buf,
                            const ss_tun_ip_t *src, const ss_tun_ip_t *dst,
                            uint8_t proto, size_t l4_len) {
    if (src->ver == 6U) {
        buf[0] = 0x60;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        ss_store_be16(buf + 4, (uint16_t)l4_len);
        buf[6] = proto;
        buf[7] = 64; /* Hop Limit */
        memcpy(buf + 8, src->bytes, 16);
        memcpy(buf + 24, dst->bytes, 16);
        return;
    }

    size_t total_len = 20 + l4_len;
    buf[0] = 0x45;
    buf[1] = 0;
    ss_store_be16(buf + 2, (uint16_t)total_len);
    ss_store_be16(buf + 4, ++st->ip_id_counter);
    ss_store_be16(buf + 6, 0x4000); /* Don't Fragment */
    buf[8] = 64; /* TTL */
    buf[9] = proto;
    buf[10] = 0;
    buf[11] = 0;
    memcpy(buf + 12, src->bytes, 4);
    memcpy(buf + 16, dst->bytes, 4);
    ss_store_be16(buf + 10, ss_inet_checksum(buf, 20));
}

static void emit_tcp_raw(ss_tun_stack_t *st,
                         const ss_tun_ip_t *src_ip, uint16_t src_port,
                         const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                         uint32_t seq, uint32_t ack, uint8_t flags,
                         uint16_t wnd, uint16_t mss_opt,
                         const uint8_t *payload, size_t payload_len) {
    size_t ip_hdr_len = (src_ip->ver == 6U) ? 40U : 20U;
    size_t tcp_hdr_len = (mss_opt > 0) ? 24U : 20U;
    size_t l4_len = tcp_hdr_len + payload_len;
    size_t total_len = ip_hdr_len + l4_len;
    if (l4_len > 65535 || total_len > 65535 || st->cb.write_ip == nullptr) {
        return;
    }

    uint8_t pkt[2048];
    uint8_t *buf = pkt;
    uint8_t *heap = nullptr;
    if (total_len > sizeof(pkt)) {
        heap = malloc(total_len);
        if (heap == nullptr) {
            return;
        }
        buf = heap;
    }

    write_ip_header(st, buf, src_ip, dst_ip, IP_PROTO_TCP, l4_len);

    uint8_t *tcp = buf + ip_hdr_len;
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
    tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4U);
    tcp[13] = flags;
    ss_store_be16(tcp + 14, wnd);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
    if (mss_opt > 0) {
        tcp[20] = 2; /* MSS option kind */
        tcp[21] = 4; /* MSS option length */
        ss_store_be16(tcp + 22, mss_opt);
    }
    if (payload_len > 0 && payload != nullptr) {
        memcpy(tcp + tcp_hdr_len, payload, payload_len);
    }
    uint16_t tcp_ck = ss_l4_checksum(src_ip, dst_ip, IP_PROTO_TCP, tcp, l4_len);
    ss_store_be16(tcp + 16, tcp_ck);

    st->cb.write_ip(st->cb.user_ctx, buf, total_len);
    free(heap);
}

static void tcb_send_seg(ss_tun_tcp_t *tcb, uint32_t seq, uint8_t flags,
                         uint16_t mss_opt, const uint8_t *data, size_t len) {
    emit_tcp_raw(tcb->stack,
                 &tcb->remote_ip, tcb->remote_port,
                 &tcb->client_ip, tcb->client_port,
                 seq, tcb->rcv_nxt, flags, tcb->rcv_wnd, mss_opt, data, len);
}

static void tcb_clear_ooo(ss_tun_tcp_t *tcb) {
    for (size_t i = 0; i < SS_TUN_TCP_OOO_MAX; ++i) {
        if (tcb->ooo[i].used) {
            free(tcb->ooo[i].data);
            tcb->ooo[i] = (ss_tun_ooo_seg_t){};
        }
    }
}

static void tcb_destroy(ss_tun_tcp_t *tcb, bool notify_app) {
    if (tcb == nullptr || tcb->closed) {
        return;
    }
    tcb->closed = true;
    ss_tun_stack_t *st = tcb->stack;

    size_t b = tcp_bucket(&tcb->client_ip, tcb->client_port,
                          &tcb->remote_ip, tcb->remote_port, st->bucket_count);
    ss_tun_tcp_t **pp = &st->buckets[b];
    while (*pp != nullptr) {
        if (*pp == tcb) {
            *pp = tcb->hash_next;
            break;
        }
        pp = &(*pp)->hash_next;
    }
    if (tcb->list_prev != nullptr) {
        tcb->list_prev->list_next = tcb->list_next;
    } else {
        st->tcp_head = tcb->list_next;
    }
    if (tcb->list_next != nullptr) {
        tcb->list_next->list_prev = tcb->list_prev;
    } else {
        st->tcp_tail = tcb->list_prev;
    }
    if (st->tcp_count > 0) {
        st->tcp_count--;
    }

    if (notify_app && st->cb.on_tcp_close != nullptr) {
        st->cb.on_tcp_close(st->cb.user_ctx, tcb);
    }

    tcb_clear_ooo(tcb);
    ss_bytebuf_free(&tcb->snd_buf);
    free(tcb);
}

static void tcb_flush_tx(ss_tun_tcp_t *tcb, uint64_t now_ms) {
    if (tcb->closed) {
        return;
    }
    if (tcb->state != TUN_TCP_ESTABLISHED &&
        tcb->state != TUN_TCP_CLOSE_WAIT &&
        tcb->state != TUN_TCP_FIN_WAIT_1 &&
        tcb->state != TUN_TCP_LAST_ACK) {
        return;
    }

    size_t total_queued = ss_bytebuf_len(&tcb->snd_buf);
    const uint8_t *base = ss_bytebuf_read_ptr(&tcb->snd_buf);

    while (tcb->snd_sent_off < total_queued) {
        uint32_t inflight = tcb->snd_nxt - tcb->snd_una;
        if (inflight >= tcb->snd_wnd) {
            break;
        }
        size_t avail_wnd = (size_t)(tcb->snd_wnd - inflight);
        size_t unsent = total_queued - tcb->snd_sent_off;
        size_t seg_len = unsent;
        if (seg_len > tcb->mss) seg_len = tcb->mss;
        if (seg_len > avail_wnd) seg_len = avail_wnd;
        if (seg_len == 0) {
            break;
        }

        uint8_t flags = TCP_ACK;
        if (tcb->snd_sent_off + seg_len == total_queued) {
            flags |= TCP_PSH;
        }
        tcb_send_seg(tcb, tcb->snd_nxt, flags, 0, base + tcb->snd_sent_off, seg_len);
        tcb->snd_nxt += (uint32_t)seg_len;
        tcb->snd_sent_off += seg_len;
        if (tcb->rto_deadline_ms == 0) {
            tcb->rto_deadline_ms = now_ms + tcb->rto_ms;
        }
    }

    if (tcb->snd_sent_off < total_queued && tcb->snd_wnd == 0 && tcb->snd_una == tcb->snd_nxt) {
        if (tcb->zwp_deadline_ms == 0) {
            tcb->zwp_deadline_ms = now_ms + SS_TUN_ZWP_MS;
        }
    } else if (tcb->snd_wnd > 0) {
        tcb->zwp_deadline_ms = 0;
    }

    if (tcb->fin_queued && !tcb->fin_sent && tcb->snd_sent_off == total_queued) {
        tcb->fin_sent = true;
        tcb->fin_seq = tcb->snd_nxt;
        tcb_send_seg(tcb, tcb->snd_nxt, TCP_FIN | TCP_ACK, 0, nullptr, 0);
        tcb->snd_nxt += 1;
        if (tcb->rto_deadline_ms == 0) {
            tcb->rto_deadline_ms = now_ms + tcb->rto_ms;
        }
        if (tcb->state == TUN_TCP_ESTABLISHED) {
            tcb->state = TUN_TCP_FIN_WAIT_1;
        } else if (tcb->state == TUN_TCP_CLOSE_WAIT) {
            tcb->state = TUN_TCP_LAST_ACK;
        }
    }
}

static uint16_t parse_tcp_mss(const uint8_t *opts, size_t opts_len, uint16_t max_mss) {
    size_t i = 0;
    while (i < opts_len) {
        uint8_t kind = opts[i];
        if (kind == 0) break;       /* End of options */
        if (kind == 1) { i++; continue; } /* NOP */
        if (i + 1 >= opts_len) break;
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > opts_len) break;
        if (kind == 2 && olen == 4) {
            uint16_t peer_mss = ss_load_be16(opts + i + 2);
            if (peer_mss < 256) peer_mss = 256;
            return (peer_mss < max_mss) ? peer_mss : max_mss;
        }
        i += olen;
    }
    return (536 < max_mss) ? 536 : max_mss;
}

static void tcb_apply_fin(ss_tun_tcp_t *tcb, uint64_t now_ms) {
    tcb->rcv_nxt += 1;
    if (tcb->state == TUN_TCP_ESTABLISHED) {
        tcb->state = TUN_TCP_CLOSE_WAIT;
        if (tcb->stack->cb.on_tcp_fin != nullptr) {
            tcb->stack->cb.on_tcp_fin(tcb->stack->cb.user_ctx, tcb);
        }
    } else if (tcb->state == TUN_TCP_FIN_WAIT_1) {
        tcb->state = TUN_TCP_CLOSING;
    } else if (tcb->state == TUN_TCP_FIN_WAIT_2) {
        tcb->state = TUN_TCP_TIME_WAIT;
        tcb->time_wait_ms = now_ms;
    }
}

static void tcb_store_ooo(ss_tun_tcp_t *tcb, uint32_t seg_seq, bool fin,
                          const uint8_t *payload, size_t payload_len) {
    if (payload_len > SS_TUN_OOO_MAX_SEG_LEN) {
        return;
    }
    ssize_t free_idx = -1;
    for (size_t i = 0; i < SS_TUN_TCP_OOO_MAX; ++i) {
        if (tcb->ooo[i].used) {
            if (tcb->ooo[i].seq == seg_seq) {
                return; /* already buffered */
            }
        } else if (free_idx < 0) {
            free_idx = (ssize_t)i;
        }
    }
    if (free_idx < 0) {
        return;
    }
    uint8_t *copy = nullptr;
    if (payload_len > 0) {
        copy = malloc(payload_len);
        if (copy == nullptr) {
            return;
        }
        memcpy(copy, payload, payload_len);
    }
    tcb->ooo[free_idx] = (ss_tun_ooo_seg_t){
        .used = true,
        .fin = fin,
        .seq = seg_seq,
        .len = (uint16_t)payload_len,
        .data = copy,
    };
}

static void tcb_drain_ooo(ss_tun_tcp_t *tcb, uint64_t now_ms) {
    bool progressed = true;
    while (progressed && !tcb->closed) {
        progressed = false;
        for (size_t i = 0; i < SS_TUN_TCP_OOO_MAX; ++i) {
            ss_tun_ooo_seg_t *seg = &tcb->ooo[i];
            if (!seg->used) {
                continue;
            }
            if (!seq_le(seg->seq, tcb->rcv_nxt)) {
                continue;
            }
            uint32_t seg_end = seg->seq + (uint32_t)seg->len;
            if (seq_gt(seg_end, tcb->rcv_nxt)) {
                uint32_t skip = tcb->rcv_nxt - seg->seq;
                size_t new_len = (size_t)(seg_end - tcb->rcv_nxt);
                tcb->rcv_nxt = seg_end;
                if (tcb->stack->cb.on_tcp_data != nullptr) {
                    tcb->stack->cb.on_tcp_data(tcb->stack->cb.user_ctx, tcb,
                                               seg->data + skip, new_len);
                }
            }
            bool apply_fin = (!tcb->closed) && seg->fin && (seg_end == tcb->rcv_nxt);
            free(seg->data);
            *seg = (ss_tun_ooo_seg_t){};
            progressed = true;

            if (apply_fin) {
                tcb_apply_fin(tcb, now_ms);
            }
            if (tcb->closed) {
                return;
            }
        }
    }
}

static void handle_tcp(ss_tun_stack_t *st, const ss_tun_ip_t *src_ip, const ss_tun_ip_t *dst_ip,
                       const uint8_t *tcp, size_t tcp_len, uint64_t now_ms) {
    if (tcp_len < 20) {
        return;
    }
    uint16_t src_port = ss_load_be16(tcp + 0);
    uint16_t dst_port = ss_load_be16(tcp + 2);
    uint32_t seg_seq = ((uint32_t)tcp[4] << 24U) | ((uint32_t)tcp[5] << 16U) |
                       ((uint32_t)tcp[6] << 8U)  | tcp[7];
    uint32_t seg_ack = ((uint32_t)tcp[8] << 24U) | ((uint32_t)tcp[9] << 16U) |
                       ((uint32_t)tcp[10] << 8U) | tcp[11];
    size_t data_off = (size_t)((tcp[12] >> 4U) * 4U);
    uint8_t flags = tcp[13];
    uint16_t peer_wnd = ss_load_be16(tcp + 14);
    if (data_off < 20 || data_off > tcp_len) {
        return;
    }

    const uint8_t *payload = tcp + data_off;
    size_t payload_len = tcp_len - data_off;

    ss_tun_tcp_t *tcb = find_tcb(st, src_ip, src_port, dst_ip, dst_port);

    if (tcb != nullptr && tcb->state == TUN_TCP_TIME_WAIT &&
        (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0) {
        tcb_destroy(tcb, true);
        tcb = nullptr;
    }

    if (tcb == nullptr) {
        if ((flags & TCP_RST) != 0) {
            return;
        }
        if ((flags & TCP_SYN) == 0 || (flags & TCP_ACK) != 0) {
            /* Unknown flow -> reply RST */
            uint32_t rst_seq = ((flags & TCP_ACK) != 0) ? seg_ack : 0;
            uint32_t rst_ack = seg_seq + (uint32_t)payload_len + (((flags & TCP_FIN) != 0) ? 1U : 0U);
            emit_tcp_raw(st, dst_ip, dst_port, src_ip, src_port,
                         rst_seq, rst_ack,
                         ((flags & TCP_ACK) != 0) ? TCP_RST : (TCP_RST | TCP_ACK),
                         0, 0, nullptr, 0);
            return;
        }
        if (st->tcp_count >= st->max_tcp_flows) {
            emit_tcp_raw(st, dst_ip, dst_port, src_ip, src_port,
                         0, seg_seq + 1, TCP_RST | TCP_ACK, 0, 0, nullptr, 0);
            return;
        }

        tcb = calloc(1, sizeof(ss_tun_tcp_t));
        if (tcb == nullptr) {
            return;
        }
        if (ss_bytebuf_init(&tcb->snd_buf, 4096) != SS_OK) {
            free(tcb);
            return;
        }

        uint8_t iss_bytes[4] = {};
        (void)ss_random_bytes(iss_bytes, sizeof(iss_bytes));
        uint32_t iss = ss_load_le32(iss_bytes);
        uint16_t max_mss = max_mss_for_ver(st->mtu, src_ip->ver);

        tcb->stack = st;
        tcb->client_ip = *src_ip;
        tcb->client_port = src_port;
        tcb->remote_ip = *dst_ip;
        tcb->remote_port = dst_port;
        tcb->state = TUN_TCP_SYN_RCVD;
        tcb->mss = parse_tcp_mss(tcp + 20, data_off - 20, max_mss);
        tcb->rcv_nxt = seg_seq + 1;
        tcb->rcv_wnd = 65535;
        tcb->snd_una = iss;
        tcb->snd_nxt = iss + 1;
        tcb->snd_wnd = (peer_wnd > 0) ? peer_wnd : 4096;
        tcb->last_active_ms = now_ms;
        tcb->rto_ms = 300;
        tcb->rto_deadline_ms = now_ms + tcb->rto_ms;

        size_t b = tcp_bucket(src_ip, src_port, dst_ip, dst_port, st->bucket_count);
        tcb->hash_next = st->buckets[b];
        st->buckets[b] = tcb;
        tcb->list_prev = st->tcp_tail;
        if (st->tcp_tail != nullptr) {
            st->tcp_tail->list_next = tcb;
        } else {
            st->tcp_head = tcb;
        }
        st->tcp_tail = tcb;
        st->tcp_count++;

        if (st->cb.on_tcp_open != nullptr &&
            !st->cb.on_tcp_open(st->cb.user_ctx, tcb, dst_ip, dst_port)) {
            emit_tcp_raw(st, dst_ip, dst_port, src_ip, src_port,
                         0, seg_seq + 1, TCP_RST | TCP_ACK, 0, 0, nullptr, 0);
            tcb_destroy(tcb, false);
            return;
        }

        tcb_send_seg(tcb, iss, TCP_SYN | TCP_ACK, max_mss, nullptr, 0);
        return;
    }

    tcb->last_active_ms = now_ms;

    if ((flags & TCP_RST) != 0) {
        tcb_destroy(tcb, true);
        return;
    }

    /* Duplicate SYN while waiting for final ACK of handshake */
    if ((flags & TCP_SYN) != 0 && tcb->state == TUN_TCP_SYN_RCVD) {
        uint16_t max_mss = max_mss_for_ver(st->mtu, tcb->client_ip.ver);
        tcb_send_seg(tcb, tcb->snd_una, TCP_SYN | TCP_ACK, max_mss, nullptr, 0);
        return;
    }

    /* Process ACK */
    if ((flags & TCP_ACK) != 0) {
        tcb->snd_wnd = peer_wnd;
        if (peer_wnd > 0) {
            tcb->zwp_deadline_ms = 0;
        }

        if (tcb->state == TUN_TCP_SYN_RCVD) {
            if (seg_ack == tcb->snd_nxt) {
                tcb->snd_una = seg_ack;
                tcb->rto_ms = 300;
                tcb->retries = 0;
                tcb->rto_deadline_ms = 0;
                tcb->state = TUN_TCP_ESTABLISHED;
                tcb_flush_tx(tcb, now_ms);
            } else {
                return;
            }
        } else if (seq_gt(seg_ack, tcb->snd_una) && seq_le(seg_ack, tcb->snd_nxt)) {
            uint32_t newly_acked = seg_ack - tcb->snd_una;
            tcb->snd_una = seg_ack;
            tcb->rto_ms = 300;
            tcb->retries = 0;

            bool fin_just_acked = tcb->fin_sent && seq_gt(seg_ack, tcb->fin_seq);
            uint32_t data_acked = fin_just_acked ? (newly_acked - 1) : newly_acked;

            if (data_acked > 0) {
                size_t to_consume = (data_acked <= ss_bytebuf_len(&tcb->snd_buf))
                                        ? (size_t)data_acked
                                        : ss_bytebuf_len(&tcb->snd_buf);
                ss_bytebuf_consume(&tcb->snd_buf, to_consume);
                if (tcb->snd_sent_off >= to_consume) {
                    tcb->snd_sent_off -= to_consume;
                } else {
                    tcb->snd_sent_off = 0;
                }
            }

            if (tcb->snd_una == tcb->snd_nxt) {
                tcb->rto_deadline_ms = 0;
            } else {
                tcb->rto_deadline_ms = now_ms + tcb->rto_ms;
            }

            if (fin_just_acked) {
                if (tcb->state == TUN_TCP_FIN_WAIT_1) {
                    tcb->state = TUN_TCP_FIN_WAIT_2;
                } else if (tcb->state == TUN_TCP_CLOSING) {
                    tcb->state = TUN_TCP_TIME_WAIT;
                    tcb->time_wait_ms = now_ms;
                } else if (tcb->state == TUN_TCP_LAST_ACK) {
                    tcb_destroy(tcb, true);
                    return;
                }
            }

            tcb_flush_tx(tcb, now_ms);
            if (!tcb->closed && st->cb.on_tcp_writable != nullptr) {
                st->cb.on_tcp_writable(st->cb.user_ctx, tcb);
            }
        } else if (tcb->state == TUN_TCP_ESTABLISHED || tcb->state == TUN_TCP_CLOSE_WAIT) {
            /* Window update ACK (same ack number, updated peer_wnd) */
            tcb_flush_tx(tcb, now_ms);
        }
    }

    if (tcb->closed) {
        return;
    }

    /* Process incoming payload & out-of-order segments */
    bool need_ack = false;
    bool in_rx_state = (tcb->state == TUN_TCP_ESTABLISHED ||
                        tcb->state == TUN_TCP_FIN_WAIT_1 ||
                        tcb->state == TUN_TCP_FIN_WAIT_2);
    bool seg_fin = (flags & TCP_FIN) != 0;

    if (in_rx_state && seq_gt(seg_seq, tcb->rcv_nxt)) {
        if (payload_len > 0 || seg_fin) {
            tcb_store_ooo(tcb, seg_seq, seg_fin, payload, payload_len);
            need_ack = true;
        }
        seg_fin = false;
    } else if (payload_len > 0 && in_rx_state) {
        uint32_t seg_end = seg_seq + (uint32_t)payload_len;
        if (seq_le(seg_seq, tcb->rcv_nxt) && seq_gt(seg_end, tcb->rcv_nxt)) {
            uint32_t skip = tcb->rcv_nxt - seg_seq;
            size_t new_len = (size_t)(seg_end - tcb->rcv_nxt);
            tcb->rcv_nxt = seg_end;
            need_ack = true;
            if (st->cb.on_tcp_data != nullptr) {
                st->cb.on_tcp_data(st->cb.user_ctx, tcb, payload + skip, new_len);
            }
            if (!tcb->closed) {
                tcb_drain_ooo(tcb, now_ms);
            }
        } else {
            need_ack = true;
        }
    }

    if (tcb->closed) {
        return;
    }

    /* Process FIN */
    if (seg_fin) {
        uint32_t fin_pos = seg_seq + (uint32_t)payload_len;
        if (fin_pos == tcb->rcv_nxt) {
            need_ack = true;
            tcb_apply_fin(tcb, now_ms);
        } else {
            need_ack = true;
        }
    }

    if (need_ack && !tcb->closed) {
        tcb_send_seg(tcb, tcb->snd_nxt, TCP_ACK, 0, nullptr, 0);
    }
}

static void handle_udp(ss_tun_stack_t *st, const ss_tun_ip_t *src_ip, const ss_tun_ip_t *dst_ip,
                       const uint8_t *udp, size_t udp_len) {
    if (udp_len < 8) {
        return;
    }
    uint16_t src_port = ss_load_be16(udp + 0);
    uint16_t dst_port = ss_load_be16(udp + 2);
    uint16_t declared_len = ss_load_be16(udp + 4);
    if (declared_len < 8 || declared_len > udp_len) {
        return;
    }
    if (st->cb.on_udp_packet != nullptr) {
        st->cb.on_udp_packet(st->cb.user_ctx, src_ip, src_port,
                             dst_ip, dst_port, udp + 8, (size_t)(declared_len - 8));
    }
}

static void handle_icmp(ss_tun_stack_t *st, const ss_tun_ip_t *src_ip, const ss_tun_ip_t *dst_ip,
                        const uint8_t *icmp, size_t icmp_len) {
    /* Reply to ICMPv4 Echo Request (type=8, code=0) */
    if (icmp_len < 8 || icmp[0] != 8 || icmp[1] != 0 || st->cb.write_ip == nullptr) {
        return;
    }
    size_t total = 20 + icmp_len;
    if (total > 2048) {
        return;
    }
    uint8_t pkt[2048];
    write_ip_header(st, pkt, dst_ip, src_ip, IP_PROTO_ICMP, icmp_len);

    uint8_t *out_icmp = pkt + 20;
    memcpy(out_icmp, icmp, icmp_len);
    out_icmp[0] = 0; /* Echo Reply */
    out_icmp[2] = 0;
    out_icmp[3] = 0;
    ss_store_be16(out_icmp + 2, ss_inet_checksum(out_icmp, icmp_len));

    st->cb.write_ip(st->cb.user_ctx, pkt, total);
}

static void handle_icmpv6(ss_tun_stack_t *st, const ss_tun_ip_t *src_ip, const ss_tun_ip_t *dst_ip,
                          const uint8_t *icmp, size_t icmp_len) {
    /* Reply to ICMPv6 Echo Request (type=128, code=0) */
    if (icmp_len < 8 || icmp[0] != 128 || icmp[1] != 0 || st->cb.write_ip == nullptr) {
        return;
    }
    size_t total = 40 + icmp_len;
    if (total > 2048) {
        return;
    }
    uint8_t pkt[2048];
    write_ip_header(st, pkt, dst_ip, src_ip, IP_PROTO_ICMPV6, icmp_len);

    uint8_t *out_icmp = pkt + 40;
    memcpy(out_icmp, icmp, icmp_len);
    out_icmp[0] = 129; /* Echo Reply */
    out_icmp[2] = 0;
    out_icmp[3] = 0;
    ss_store_be16(out_icmp + 2, ss_l4_checksum(dst_ip, src_ip, IP_PROTO_ICMPV6, out_icmp, icmp_len));

    st->cb.write_ip(st->cb.user_ctx, pkt, total);
}

ss_err_t ss_tun_stack_init(ss_tun_stack_t *st,
                           uint16_t mtu,
                           uint32_t tcp_timeout_sec,
                           uint32_t max_tcp_flows,
                           ss_tun_callbacks_t cb) {
    if (st == nullptr || mtu < 576 || max_tcp_flows == 0) {
        return SS_ERR_INVALID_ARG;
    }
    *st = (ss_tun_stack_t){
        .mtu = mtu,
        .tcp_timeout_sec = tcp_timeout_sec,
        .max_tcp_flows = max_tcp_flows,
        .cb = cb,
        .bucket_count = SS_TUN_HASH_BUCKETS,
    };
    st->buckets = calloc(st->bucket_count, sizeof(ss_tun_tcp_t *));
    if (st->buckets == nullptr) {
        return SS_ERR_NOMEM;
    }
    return SS_OK;
}

void ss_tun_stack_free(ss_tun_stack_t *st) {
    if (st == nullptr) {
        return;
    }
    while (st->tcp_head != nullptr) {
        tcb_destroy(st->tcp_head, true);
    }
    free(st->buckets);
    *st = (ss_tun_stack_t){};
}

void ss_tun_stack_input(ss_tun_stack_t *st, const uint8_t *ip_pkt, size_t len, uint64_t now_ms) {
    if (st == nullptr || ip_pkt == nullptr || len < 20) {
        return;
    }
    uint8_t ver = (uint8_t)(ip_pkt[0] >> 4U);

    if (ver == 4U) {
        size_t ihl = (size_t)((ip_pkt[0] & 0x0FU) * 4U);
        uint16_t total_len = ss_load_be16(ip_pkt + 2);
        uint16_t frag = ss_load_be16(ip_pkt + 6);
        if (ihl < 20 || total_len < ihl || total_len > len) {
            return;
        }
        if ((frag & 0x3FFFU) != 0U) {
            return; /* Ignore fragmented IPv4 packets */
        }

        uint8_t proto = ip_pkt[9];
        uint32_t src_be = 0;
        uint32_t dst_be = 0;
        memcpy(&src_be, ip_pkt + 12, 4);
        memcpy(&dst_be, ip_pkt + 16, 4);
        ss_tun_ip_t src = ss_tun_ip_v4(src_be);
        ss_tun_ip_t dst = ss_tun_ip_v4(dst_be);

        const uint8_t *l4 = ip_pkt + ihl;
        size_t l4_len = (size_t)total_len - ihl;

        switch (proto) {
            case IP_PROTO_TCP:
                handle_tcp(st, &src, &dst, l4, l4_len, now_ms);
                break;
            case IP_PROTO_UDP:
                handle_udp(st, &src, &dst, l4, l4_len);
                break;
            case IP_PROTO_ICMP:
                handle_icmp(st, &src, &dst, l4, l4_len);
                break;
            default:
                break;
        }
        return;
    }

    if (ver == 6U) {
        if (len < 40) {
            return;
        }
        uint16_t payload_len = ss_load_be16(ip_pkt + 4);
        if ((size_t)payload_len + 40 > len) {
            return;
        }
        uint8_t next_hdr = ip_pkt[6];
        ss_tun_ip_t src = ss_tun_ip_v6(ip_pkt + 8);
        ss_tun_ip_t dst = ss_tun_ip_v6(ip_pkt + 24);
        const uint8_t *l4 = ip_pkt + 40;
        size_t l4_len = payload_len;

        switch (next_hdr) {
            case IP_PROTO_TCP:
                handle_tcp(st, &src, &dst, l4, l4_len, now_ms);
                break;
            case IP_PROTO_UDP:
                handle_udp(st, &src, &dst, l4, l4_len);
                break;
            case IP_PROTO_ICMPV6:
                handle_icmpv6(st, &src, &dst, l4, l4_len);
                break;
            default:
                break;
        }
    }
}

void ss_tun_stack_tick(ss_tun_stack_t *st, uint64_t now_ms) {
    if (st == nullptr) {
        return;
    }
    uint64_t idle_limit_ms = (uint64_t)st->tcp_timeout_sec * 1000ULL;
    ss_tun_tcp_t *t = st->tcp_head;
    while (t != nullptr) {
        ss_tun_tcp_t *next = t->list_next;

        if (t->state == TUN_TCP_TIME_WAIT) {
            if (now_ms >= t->time_wait_ms + 2000ULL) {
                tcb_destroy(t, true);
            }
            t = next;
            continue;
        }

        if (now_ms > t->last_active_ms && (now_ms - t->last_active_ms) >= idle_limit_ms) {
            tcb_send_seg(t, t->snd_nxt, TCP_RST | TCP_ACK, 0, nullptr, 0);
            tcb_destroy(t, true);
            t = next;
            continue;
        }

        if (t->zwp_deadline_ms != 0 && now_ms >= t->zwp_deadline_ms) {
            if (t->snd_wnd == 0 && t->snd_sent_off < ss_bytebuf_len(&t->snd_buf) &&
                t->snd_una == t->snd_nxt) {
                tcb_send_seg(t, t->snd_una - 1, TCP_ACK, 0, nullptr, 0);
                t->zwp_deadline_ms = now_ms + SS_TUN_ZWP_MS;
            } else {
                t->zwp_deadline_ms = 0;
            }
        }

        if (t->rto_deadline_ms != 0 && now_ms >= t->rto_deadline_ms && t->snd_una != t->snd_nxt) {
            if (t->retries >= 8) {
                tcb_send_seg(t, t->snd_nxt, TCP_RST | TCP_ACK, 0, nullptr, 0);
                tcb_destroy(t, true);
                t = next;
                continue;
            }
            t->retries++;
            if (t->rto_ms < 4000U) {
                t->rto_ms *= 2U;
            }
            t->rto_deadline_ms = now_ms + t->rto_ms;

            if (t->state == TUN_TCP_SYN_RCVD) {
                uint16_t max_mss = max_mss_for_ver(st->mtu, t->client_ip.ver);
                tcb_send_seg(t, t->snd_una, TCP_SYN | TCP_ACK, max_mss, nullptr, 0);
            } else if (ss_bytebuf_len(&t->snd_buf) > 0) {
                size_t seg_len = ss_bytebuf_len(&t->snd_buf);
                if (seg_len > t->mss) seg_len = t->mss;
                tcb_send_seg(t, t->snd_una, TCP_ACK | TCP_PSH, 0,
                             ss_bytebuf_read_ptr(&t->snd_buf), seg_len);
            } else if (t->fin_sent) {
                tcb_send_seg(t, t->fin_seq, TCP_FIN | TCP_ACK, 0, nullptr, 0);
            }
        }

        t = next;
    }
}

void ss_tun_tcp_set_rcv_wnd(ss_tun_tcp_t *tcb, uint16_t wnd) {
    if (tcb == nullptr || tcb->closed) {
        return;
    }
    uint16_t prev = tcb->rcv_wnd;
    tcb->rcv_wnd = wnd;
    if (prev == 0 && wnd > 0 && tcb->state == TUN_TCP_ESTABLISHED) {
        tcb_send_seg(tcb, tcb->snd_nxt, TCP_ACK, 0, nullptr, 0);
    }
}

size_t ss_tun_tcp_send_space(const ss_tun_tcp_t *tcb) {
    if (tcb == nullptr || tcb->closed) {
        return 0;
    }
    size_t used = ss_bytebuf_len(&tcb->snd_buf);
    return (used < SS_TUN_TCP_SND_MAX) ? (SS_TUN_TCP_SND_MAX - used) : 0;
}

ss_err_t ss_tun_tcp_send(ss_tun_tcp_t *tcb, const uint8_t *data, size_t len, uint64_t now_ms) {
    if (tcb == nullptr || tcb->closed) {
        return SS_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return SS_OK;
    }
    ss_err_t err = ss_bytebuf_append(&tcb->snd_buf, data, len, SS_TUN_TCP_SND_MAX);
    if (err != SS_OK) {
        return err;
    }
    tcb->last_active_ms = now_ms;
    tcb_flush_tx(tcb, now_ms);
    return SS_OK;
}

void ss_tun_tcp_close_write(ss_tun_tcp_t *tcb, uint64_t now_ms) {
    if (tcb == nullptr || tcb->closed) {
        return;
    }
    tcb->fin_queued = true;
    tcb_flush_tx(tcb, now_ms);
}

void ss_tun_tcp_abort(ss_tun_tcp_t *tcb) {
    if (tcb == nullptr || tcb->closed) {
        return;
    }
    tcb_send_seg(tcb, tcb->snd_nxt, TCP_RST | TCP_ACK, 0, nullptr, 0);
    tcb_destroy(tcb, false);
}

void ss_tun_send_udp(ss_tun_stack_t *st,
                     const ss_tun_ip_t *src_ip, uint16_t src_port,
                     const ss_tun_ip_t *dst_ip, uint16_t dst_port,
                     const uint8_t *payload, size_t payload_len) {
    if (st == nullptr || src_ip == nullptr || dst_ip == nullptr ||
        src_ip->ver != dst_ip->ver || st->cb.write_ip == nullptr ||
        (payload == nullptr && payload_len > 0)) {
        return;
    }
    size_t ip_hdr_len = (src_ip->ver == 6U) ? 40U : 20U;
    size_t udp_len = 8 + payload_len;
    size_t total_len = ip_hdr_len + udp_len;
    if (udp_len > 65535 || total_len > 65535) {
        return;
    }

    uint8_t stack_buf[2048];
    uint8_t *buf = stack_buf;
    uint8_t *heap = nullptr;
    if (total_len > sizeof(stack_buf)) {
        heap = malloc(total_len);
        if (heap == nullptr) {
            return;
        }
        buf = heap;
    }

    write_ip_header(st, buf, src_ip, dst_ip, IP_PROTO_UDP, udp_len);

    uint8_t *udp = buf + ip_hdr_len;
    ss_store_be16(udp + 0, src_port);
    ss_store_be16(udp + 2, dst_port);
    ss_store_be16(udp + 4, (uint16_t)udp_len);
    udp[6] = 0;
    udp[7] = 0;
    if (payload_len > 0) {
        memcpy(udp + 8, payload, payload_len);
    }
    uint16_t udp_ck = ss_l4_checksum(src_ip, dst_ip, IP_PROTO_UDP, udp, udp_len);
    if (udp_ck == 0) {
        udp_ck = 0xFFFF; /* RFC 768 / RFC 8200: 0 checksum transmitted as 0xFFFF */
    }
    ss_store_be16(udp + 6, udp_ck);

    st->cb.write_ip(st->cb.user_ctx, buf, total_len);
    free(heap);
}
