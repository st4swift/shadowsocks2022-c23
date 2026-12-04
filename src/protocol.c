#include "ss2022/protocol.h"
#include "ss2022/crypto.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

bool ss_timestamp_valid(uint64_t pkt_ts, int64_t now_sec) {
    if (pkt_ts > (uint64_t)INT64_MAX) {
        return false;
    }
    int64_t ts = (int64_t)pkt_ts;
    int64_t diff = (ts >= now_sec) ? (ts - now_sec) : (now_sec - ts);
    return diff <= SS_MAX_TIMESTAMP_DIFF_SEC;
}

ss_err_t ss_addr_decode(ss_reader_t *r, ss_addr_t *out) {
    if (r == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = (ss_addr_t){};
    uint8_t atyp = 0;
    ss_err_t err = ss_read_u8(r, &atyp);
    if (err != SS_OK) {
        return err;
    }

    switch (atyp) {
        case SS_ATYP_IPV4: {
            out->atyp = SS_ATYP_IPV4;
            err = ss_read_bytes(r, out->ipv4, 4);
            if (err != SS_OK) {
                return err;
            }
            break;
        }
        case SS_ATYP_IPV6: {
            out->atyp = SS_ATYP_IPV6;
            err = ss_read_bytes(r, out->ipv6, 16);
            if (err != SS_OK) {
                return err;
            }
            break;
        }
        case SS_ATYP_DOMAIN: {
            out->atyp = SS_ATYP_DOMAIN;
            uint8_t dlen = 0;
            err = ss_read_u8(r, &dlen);
            if (err != SS_OK) {
                return err;
            }
            if (dlen == 0) {
                return SS_ERR_PROTOCOL;
            }
            err = ss_read_bytes(r, (uint8_t *)out->domain, dlen);
            if (err != SS_OK) {
                return err;
            }
            for (size_t i = 0; i < dlen; ++i) {
                unsigned char ch = (unsigned char)out->domain[i];
                if (ch == '\0' || ch < 0x21U || ch > 0x7EU) {
                    return SS_ERR_PROTOCOL;
                }
            }
            out->domain[dlen] = '\0';
            out->domain_len = dlen;
            break;
        }
        default:
            return SS_ERR_PROTOCOL;
    }

    err = ss_read_u16be(r, &out->port);
    if (err != SS_OK) {
        return err;
    }
    return SS_OK;
}

ss_err_t ss_addr_encode(ss_writer_t *w, const ss_addr_t *addr) {
    if (w == nullptr || addr == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    ss_err_t err = ss_write_u8(w, (uint8_t)addr->atyp);
    if (err != SS_OK) {
        return err;
    }
    switch (addr->atyp) {
        case SS_ATYP_IPV4:
            err = ss_write_bytes(w, addr->ipv4, 4);
            break;
        case SS_ATYP_IPV6:
            err = ss_write_bytes(w, addr->ipv6, 16);
            break;
        case SS_ATYP_DOMAIN:
            if (addr->domain_len == 0) {
                return SS_ERR_INVALID_ARG;
            }
            err = ss_write_u8(w, addr->domain_len);
            if (err == SS_OK) {
                err = ss_write_bytes(w, (const uint8_t *)addr->domain, addr->domain_len);
            }
            break;
        default:
            return SS_ERR_INVALID_ARG;
    }
    if (err != SS_OK) {
        return err;
    }
    return ss_write_u16be(w, addr->port);
}

ss_err_t ss_addr_from_sockaddr(const struct sockaddr *sa, ss_addr_t *out) {
    if (sa == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = (ss_addr_t){};
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out->atyp = SS_ATYP_IPV4;
        memcpy(out->ipv4, &sin->sin_addr, 4);
        out->port = ntohs(sin->sin_port);
        return SS_OK;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out->atyp = SS_ATYP_IPV4;
            memcpy(out->ipv4, sin6->sin6_addr.s6_addr + 12, 4);
            out->port = ntohs(sin6->sin6_port);
            return SS_OK;
        }
        out->atyp = SS_ATYP_IPV6;
        memcpy(out->ipv6, &sin6->sin6_addr, 16);
        out->port = ntohs(sin6->sin6_port);
        return SS_OK;
    }
    return SS_ERR_UNSUPPORTED;
}

ss_err_t ss_addr_to_sockaddr(const ss_addr_t *addr,
                             struct sockaddr_storage *out,
                             socklen_t *out_len) {
    if (addr == nullptr || out == nullptr || out_len == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = (struct sockaddr_storage){};
    if (addr->atyp == SS_ATYP_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)out;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, addr->ipv4, 4);
        sin->sin_port = htons(addr->port);
        *out_len = sizeof(struct sockaddr_in);
        return SS_OK;
    }
    if (addr->atyp == SS_ATYP_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, addr->ipv6, 16);
        sin6->sin6_port = htons(addr->port);
        *out_len = sizeof(struct sockaddr_in6);
        return SS_OK;
    }
    return SS_ERR_UNSUPPORTED;
}

void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_cap) {
    if (buf == nullptr || buf_cap == 0) {
        return;
    }
    if (addr == nullptr) {
        snprintf(buf, buf_cap, "<null>");
        return;
    }
    char ip[INET6_ADDRSTRLEN] = {};
    switch (addr->atyp) {
        case SS_ATYP_IPV4:
            if (inet_ntop(AF_INET, addr->ipv4, ip, sizeof(ip)) != nullptr) {
                snprintf(buf, buf_cap, "%s:%u", ip, (unsigned)addr->port);
            } else {
                snprintf(buf, buf_cap, "<bad-ipv4>:%u", (unsigned)addr->port);
            }
            break;
        case SS_ATYP_IPV6:
            if (inet_ntop(AF_INET6, addr->ipv6, ip, sizeof(ip)) != nullptr) {
                snprintf(buf, buf_cap, "[%s]:%u", ip, (unsigned)addr->port);
            } else {
                snprintf(buf, buf_cap, "<bad-ipv6>:%u", (unsigned)addr->port);
            }
            break;
        case SS_ATYP_DOMAIN:
            snprintf(buf, buf_cap, "%.*s:%u", (int)addr->domain_len, addr->domain, (unsigned)addr->port);
            break;
        default:
            snprintf(buf, buf_cap, "<unknown-atyp>:%u", (unsigned)addr->port);
            break;
    }
}

ss_err_t ss_tcp_decode_req_fixed_hdr(const uint8_t pt[static SS_TCP_REQ_FIXED_HDR_PT_LEN],
                                     int64_t now_sec,
                                     uint16_t *var_len_out) {
    if (var_len_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    ss_reader_t r = ss_reader_init(pt, SS_TCP_REQ_FIXED_HDR_PT_LEN);
    uint8_t type = 0;
    uint64_t ts = 0;
    uint16_t var_len = 0;
    if (ss_read_u8(&r, &type) != SS_OK ||
        ss_read_u64be(&r, &ts) != SS_OK ||
        ss_read_u16be(&r, &var_len) != SS_OK) {
        return SS_ERR_PROTOCOL;
    }
    if (type != SS_HDR_TYPE_CLIENT) {
        return SS_ERR_PROTOCOL;
    }
    if (!ss_timestamp_valid(ts, now_sec)) {
        return SS_ERR_TIMESTAMP;
    }
    /* Minimum variable header: IPv4 addr (1+4+2=7) + padding_len(2) + >=1 byte (padding or payload) */
    if (var_len < 10) {
        return SS_ERR_PROTOCOL;
    }
    *var_len_out = var_len;
    return SS_OK;
}

ss_err_t ss_tcp_decode_req_var_hdr(const uint8_t *pt, size_t pt_len,
                                   ss_addr_t *addr_out,
                                   const uint8_t **init_payload_out,
                                   size_t *init_payload_len_out) {
    if (pt == nullptr || addr_out == nullptr ||
        init_payload_out == nullptr || init_payload_len_out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    ss_reader_t r = ss_reader_init(pt, pt_len);
    ss_err_t err = ss_addr_decode(&r, addr_out);
    if (err != SS_OK) {
        return err;
    }
    uint16_t pad_len = 0;
    err = ss_read_u16be(&r, &pad_len);
    if (err != SS_OK) {
        return err;
    }
    if (pad_len > SS_MAX_PADDING_LEN) {
        return SS_ERR_PADDING;
    }
    err = ss_read_skip(&r, pad_len);
    if (err != SS_OK) {
        return SS_ERR_PADDING;
    }

    size_t payload_len = ss_reader_remaining(&r);
    /* SIP022 mandatory rule: if initial payload is empty, padding length MUST be non-zero. */
    if (payload_len == 0 && pad_len == 0) {
        return SS_ERR_PADDING;
    }

    const uint8_t *payload = nullptr;
    err = ss_read_slice(&r, &payload, payload_len);
    if (err != SS_OK) {
        return err;
    }
    *init_payload_out = payload;
    *init_payload_len_out = payload_len;
    return SS_OK;
}

ss_err_t ss_tcp_encode_resp_fixed_hdr(uint8_t *out, size_t out_cap,
                                      int64_t now_sec,
                                      const uint8_t *req_salt, size_t salt_len,
                                      uint16_t first_chunk_len,
                                      size_t *out_len) {
    if (out == nullptr || req_salt == nullptr || out_len == nullptr ||
        (salt_len != 16 && salt_len != 32) || now_sec < 0) {
        return SS_ERR_INVALID_ARG;
    }
    ss_writer_t w = ss_writer_init(out, out_cap);
    ss_err_t err = ss_write_u8(&w, SS_HDR_TYPE_SERVER);
    if (err == SS_OK) err = ss_write_u64be(&w, (uint64_t)now_sec);
    if (err == SS_OK) err = ss_write_bytes(&w, req_salt, salt_len);
    if (err == SS_OK) err = ss_write_u16be(&w, first_chunk_len);
    if (err != SS_OK) {
        return err;
    }
    *out_len = w.pos;
    return SS_OK;
}

ss_err_t ss_udp_decode_c2s(ss_cipher_t cipher,
                           const uint8_t *psk, size_t psk_len,
                           const uint8_t *raw_pkt, size_t raw_len,
                           int64_t now_sec,
                           uint8_t *scratch, size_t scratch_cap,
                           ss_udp_c2s_packet_t *out_pkt) {
    if (psk == nullptr || raw_pkt == nullptr || scratch == nullptr || out_pkt == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (psk_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }
    *out_pkt = (ss_udp_c2s_packet_t){};

    size_t pt_len = 0;
    ss_reader_t r = {};

    if (cipher == SS_CIPHER_AES_128_GCM || cipher == SS_CIPHER_AES_256_GCM) {
        if (raw_len < SS_UDP_SEPARATE_HDR_LEN + SS_AEAD_TAG_LEN) {
            return SS_ERR_PROTOCOL;
        }
        uint8_t sep_hdr[SS_UDP_SEPARATE_HDR_LEN];
        ss_err_t err = ss_aes_ecb_block(psk, psk_len, false, raw_pkt, sep_hdr);
        if (err != SS_OK) {
            return err;
        }
        memcpy(out_pkt->session_id, sep_hdr, SS_UDP_SESSION_ID_LEN);
        out_pkt->packet_id = ss_load_be64(sep_hdr + SS_UDP_SESSION_ID_LEN);

        size_t body_ct_len = raw_len - SS_UDP_SEPARATE_HDR_LEN;
        pt_len = body_ct_len - SS_AEAD_TAG_LEN;
        if (pt_len > scratch_cap) {
            ss_memzero(sep_hdr, sizeof(sep_hdr));
            return SS_ERR_BOUNDS;
        }

        uint8_t subkey[SS_MAX_KEY_LEN];
        ss_derive_session_subkey(psk, psk_len, out_pkt->session_id, SS_UDP_SESSION_ID_LEN,
                                 subkey, psk_len);

        uint8_t nonce[SS_AEAD_NONCE_LEN];
        memcpy(nonce, sep_hdr + 4, SS_AEAD_NONCE_LEN);
        err = ss_aead_oneshot_open(cipher, subkey, psk_len, nonce,
                                   raw_pkt + SS_UDP_SEPARATE_HDR_LEN, body_ct_len,
                                   scratch);
        ss_memzero(subkey, sizeof(subkey));
        ss_memzero(nonce, sizeof(nonce));
        ss_memzero(sep_hdr, sizeof(sep_hdr));
        if (err != SS_OK) {
            return err;
        }
        r = ss_reader_init(scratch, pt_len);
    } else if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        if (raw_len < SS_XCHACHA_NONCE_LEN + SS_AEAD_TAG_LEN + SS_UDP_SEPARATE_HDR_LEN) {
            return SS_ERR_PROTOCOL;
        }
        size_t body_ct_len = raw_len - SS_XCHACHA_NONCE_LEN;
        pt_len = body_ct_len - SS_AEAD_TAG_LEN;
        if (pt_len > scratch_cap) {
            return SS_ERR_BOUNDS;
        }
        ss_err_t err = ss_xchacha20_poly1305_open(psk, raw_pkt, nullptr, 0,
                                                  raw_pkt + SS_XCHACHA_NONCE_LEN, body_ct_len,
                                                  scratch);
        if (err != SS_OK) {
            return err;
        }
        r = ss_reader_init(scratch, pt_len);
        if (ss_read_bytes(&r, out_pkt->session_id, SS_UDP_SESSION_ID_LEN) != SS_OK ||
            ss_read_u64be(&r, &out_pkt->packet_id) != SS_OK) {
            return SS_ERR_PROTOCOL;
        }
    } else {
        return SS_ERR_UNSUPPORTED;
    }

    uint8_t type = 0;
    uint16_t pad_len = 0;
    if (ss_read_u8(&r, &type) != SS_OK ||
        ss_read_u64be(&r, &out_pkt->timestamp) != SS_OK ||
        ss_read_u16be(&r, &pad_len) != SS_OK) {
        return SS_ERR_PROTOCOL;
    }
    if (type != SS_HDR_TYPE_CLIENT) {
        return SS_ERR_PROTOCOL;
    }
    if (!ss_timestamp_valid(out_pkt->timestamp, now_sec)) {
        return SS_ERR_TIMESTAMP;
    }
    if (pad_len > SS_MAX_PADDING_LEN) {
        return SS_ERR_PADDING;
    }
    if (ss_read_skip(&r, pad_len) != SS_OK) {
        return SS_ERR_PADDING;
    }
    ss_err_t err = ss_addr_decode(&r, &out_pkt->target);
    if (err != SS_OK) {
        return err;
    }
    size_t rem = ss_reader_remaining(&r);
    const uint8_t *pl = nullptr;
    err = ss_read_slice(&r, &pl, rem);
    if (err != SS_OK) {
        return err;
    }
    out_pkt->payload = pl;
    out_pkt->payload_len = rem;
    return SS_OK;
}

ss_err_t ss_udp_encode_s2c(ss_cipher_t cipher,
                           const uint8_t *psk, size_t psk_len,
                           const uint8_t *server_subkey,
                           const uint8_t server_session_id[static SS_UDP_SESSION_ID_LEN],
                           uint64_t server_packet_id,
                           const uint8_t client_session_id[static SS_UDP_SESSION_ID_LEN],
                           int64_t now_sec,
                           const ss_addr_t *src_addr,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t *out_buf, size_t out_cap,
                           size_t *out_len) {
    if (psk == nullptr || src_addr == nullptr || out_buf == nullptr || out_len == nullptr ||
        (payload == nullptr && payload_len > 0) || now_sec < 0) {
        return SS_ERR_INVALID_ARG;
    }
    if (psk_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }

    uint8_t pt_buf[SS_MAX_UDP_PACKET_LEN];
    ss_writer_t w = ss_writer_init(pt_buf, sizeof(pt_buf));
    ss_err_t err = SS_OK;

    if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        err = ss_write_bytes(&w, server_session_id, SS_UDP_SESSION_ID_LEN);
        if (err == SS_OK) err = ss_write_u64be(&w, server_packet_id);
    }

    if (err == SS_OK) err = ss_write_u8(&w, SS_HDR_TYPE_SERVER);
    if (err == SS_OK) err = ss_write_u64be(&w, (uint64_t)now_sec);
    if (err == SS_OK) err = ss_write_bytes(&w, client_session_id, SS_UDP_SESSION_ID_LEN);
    if (err == SS_OK) err = ss_write_u16be(&w, 0U); /* padding length = 0 */
    if (err == SS_OK) err = ss_addr_encode(&w, src_addr);
    if (err == SS_OK) err = ss_write_bytes(&w, payload, payload_len);
    if (err != SS_OK) {
        ss_memzero(pt_buf, w.pos);
        return err;
    }

    if (cipher == SS_CIPHER_AES_128_GCM || cipher == SS_CIPHER_AES_256_GCM) {
        size_t total = 0;
        if (ckd_add(&total, SS_UDP_SEPARATE_HDR_LEN, w.pos) ||
            ckd_add(&total, total, SS_AEAD_TAG_LEN) ||
            total > out_cap) {
            ss_memzero(pt_buf, w.pos);
            return SS_ERR_BOUNDS;
        }
        uint8_t sep_hdr[SS_UDP_SEPARATE_HDR_LEN];
        memcpy(sep_hdr, server_session_id, SS_UDP_SESSION_ID_LEN);
        ss_store_be64(sep_hdr + SS_UDP_SESSION_ID_LEN, server_packet_id);

        err = ss_aes_ecb_block(psk, psk_len, true, sep_hdr, out_buf);
        if (err != SS_OK) {
            ss_memzero(sep_hdr, sizeof(sep_hdr));
            ss_memzero(pt_buf, w.pos);
            return err;
        }

        uint8_t derived[SS_MAX_KEY_LEN];
        const uint8_t *key_to_use = server_subkey;
        if (key_to_use == nullptr) {
            ss_derive_session_subkey(psk, psk_len, server_session_id, SS_UDP_SESSION_ID_LEN,
                                     derived, psk_len);
            key_to_use = derived;
        }
        uint8_t nonce[SS_AEAD_NONCE_LEN];
        memcpy(nonce, sep_hdr + 4, SS_AEAD_NONCE_LEN);

        err = ss_aead_oneshot_seal(cipher, key_to_use, psk_len, nonce,
                                   pt_buf, w.pos, out_buf + SS_UDP_SEPARATE_HDR_LEN);
        ss_memzero(derived, sizeof(derived));
        ss_memzero(nonce, sizeof(nonce));
        ss_memzero(sep_hdr, sizeof(sep_hdr));
        ss_memzero(pt_buf, w.pos);
        if (err != SS_OK) {
            return err;
        }
        *out_len = total;
        return SS_OK;
    }

    if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        size_t total = 0;
        if (ckd_add(&total, SS_XCHACHA_NONCE_LEN, w.pos) ||
            ckd_add(&total, total, SS_AEAD_TAG_LEN) ||
            total > out_cap) {
            ss_memzero(pt_buf, w.pos);
            return SS_ERR_BOUNDS;
        }
        err = ss_random_bytes(out_buf, SS_XCHACHA_NONCE_LEN);
        if (err == SS_OK) {
            err = ss_xchacha20_poly1305_seal(psk, out_buf, nullptr, 0,
                                             pt_buf, w.pos, out_buf + SS_XCHACHA_NONCE_LEN);
        }
        ss_memzero(pt_buf, w.pos);
        if (err != SS_OK) {
            return err;
        }
        *out_len = total;
        return SS_OK;
    }

    ss_memzero(pt_buf, w.pos);
    return SS_ERR_UNSUPPORTED;
}

ss_err_t ss_tcp_encode_req_fixed_hdr(uint8_t out[static SS_TCP_REQ_FIXED_HDR_PT_LEN],
                                     int64_t now_sec,
                                     uint16_t var_len) {
    if (now_sec < 0 || var_len < 10) {
        return SS_ERR_INVALID_ARG;
    }
    ss_writer_t w = ss_writer_init(out, SS_TCP_REQ_FIXED_HDR_PT_LEN);
    ss_err_t err = ss_write_u8(&w, SS_HDR_TYPE_CLIENT);
    if (err == SS_OK) err = ss_write_u64be(&w, (uint64_t)now_sec);
    if (err == SS_OK) err = ss_write_u16be(&w, var_len);
    return err;
}

ss_err_t ss_tcp_encode_req_var_hdr(uint8_t *out, size_t out_cap,
                                   const ss_addr_t *target,
                                   uint16_t padding_len,
                                   const uint8_t *init_payload,
                                   size_t init_payload_len,
                                   size_t *out_len) {
    if (out == nullptr || target == nullptr || out_len == nullptr ||
        (init_payload == nullptr && init_payload_len > 0)) {
        return SS_ERR_INVALID_ARG;
    }
    if (padding_len > SS_MAX_PADDING_LEN) {
        return SS_ERR_PADDING;
    }
    if (init_payload_len == 0 && padding_len == 0) {
        return SS_ERR_PADDING;
    }

    ss_writer_t w = ss_writer_init(out, out_cap);
    ss_err_t err = ss_addr_encode(&w, target);
    if (err == SS_OK) err = ss_write_u16be(&w, padding_len);
    if (err == SS_OK && padding_len > 0) {
        if (ss_writer_remaining(&w) < padding_len) {
            return SS_ERR_BOUNDS;
        }
        err = ss_random_bytes(w.data + w.pos, padding_len);
        if (err == SS_OK) {
            w.pos += padding_len;
        }
    }
    if (err == SS_OK && init_payload_len > 0) {
        err = ss_write_bytes(&w, init_payload, init_payload_len);
    }
    if (err != SS_OK) {
        return err;
    }
    if (w.pos > SS_MAX_CHUNK_LEN) {
        return SS_ERR_BOUNDS;
    }
    *out_len = w.pos;
    return SS_OK;
}

ss_err_t ss_tcp_decode_resp_fixed_hdr(const uint8_t *pt, size_t pt_len,
                                      int64_t now_sec,
                                      const uint8_t *expected_req_salt,
                                      size_t salt_len,
                                      uint16_t *first_chunk_len_out) {
    if (pt == nullptr || expected_req_salt == nullptr || first_chunk_len_out == nullptr ||
        (salt_len != 16 && salt_len != 32)) {
        return SS_ERR_INVALID_ARG;
    }
    if (pt_len != 1 + 8 + salt_len + 2) {
        return SS_ERR_PROTOCOL;
    }
    ss_reader_t r = ss_reader_init(pt, pt_len);
    uint8_t type = 0;
    uint64_t ts = 0;
    const uint8_t *echoed_salt = nullptr;
    uint16_t first_len = 0;
    if (ss_read_u8(&r, &type) != SS_OK ||
        ss_read_u64be(&r, &ts) != SS_OK ||
        ss_read_slice(&r, &echoed_salt, salt_len) != SS_OK ||
        ss_read_u16be(&r, &first_len) != SS_OK) {
        return SS_ERR_PROTOCOL;
    }
    if (type != SS_HDR_TYPE_SERVER) {
        return SS_ERR_PROTOCOL;
    }
    if (!ss_timestamp_valid(ts, now_sec)) {
        return SS_ERR_TIMESTAMP;
    }
    if (!ss_consttime_eq(echoed_salt, expected_req_salt, salt_len)) {
        return SS_ERR_AUTH;
    }
    if (first_len == 0) {
        return SS_ERR_PROTOCOL;
    }
    *first_chunk_len_out = first_len;
    return SS_OK;
}

ss_err_t ss_udp_encode_c2s(ss_cipher_t cipher,
                           const uint8_t *psk, size_t psk_len,
                           const uint8_t *client_subkey,
                           const uint8_t client_session_id[static SS_UDP_SESSION_ID_LEN],
                           uint64_t packet_id,
                           int64_t now_sec,
                           const ss_addr_t *target,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t *out_buf, size_t out_cap,
                           size_t *out_len) {
    if (psk == nullptr || target == nullptr || out_buf == nullptr || out_len == nullptr ||
        (payload == nullptr && payload_len > 0) || now_sec < 0) {
        return SS_ERR_INVALID_ARG;
    }
    if (psk_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }

    uint8_t pt_buf[SS_MAX_UDP_PACKET_LEN];
    ss_writer_t w = ss_writer_init(pt_buf, sizeof(pt_buf));
    ss_err_t err = SS_OK;

    if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        err = ss_write_bytes(&w, client_session_id, SS_UDP_SESSION_ID_LEN);
        if (err == SS_OK) err = ss_write_u64be(&w, packet_id);
    }

    if (err == SS_OK) err = ss_write_u8(&w, SS_HDR_TYPE_CLIENT);
    if (err == SS_OK) err = ss_write_u64be(&w, (uint64_t)now_sec);
    if (err == SS_OK) err = ss_write_u16be(&w, 0U);
    if (err == SS_OK) err = ss_addr_encode(&w, target);
    if (err == SS_OK) err = ss_write_bytes(&w, payload, payload_len);
    if (err != SS_OK) {
        ss_memzero(pt_buf, w.pos);
        return err;
    }

    if (cipher == SS_CIPHER_AES_128_GCM || cipher == SS_CIPHER_AES_256_GCM) {
        size_t total = 0;
        if (ckd_add(&total, SS_UDP_SEPARATE_HDR_LEN, w.pos) ||
            ckd_add(&total, total, SS_AEAD_TAG_LEN) ||
            total > out_cap) {
            ss_memzero(pt_buf, w.pos);
            return SS_ERR_BOUNDS;
        }
        uint8_t sep_hdr[SS_UDP_SEPARATE_HDR_LEN];
        memcpy(sep_hdr, client_session_id, SS_UDP_SESSION_ID_LEN);
        ss_store_be64(sep_hdr + SS_UDP_SESSION_ID_LEN, packet_id);

        err = ss_aes_ecb_block(psk, psk_len, true, sep_hdr, out_buf);
        if (err != SS_OK) {
            ss_memzero(sep_hdr, sizeof(sep_hdr));
            ss_memzero(pt_buf, w.pos);
            return err;
        }

        uint8_t derived[SS_MAX_KEY_LEN];
        const uint8_t *key_to_use = client_subkey;
        if (key_to_use == nullptr) {
            ss_derive_session_subkey(psk, psk_len, client_session_id, SS_UDP_SESSION_ID_LEN,
                                     derived, psk_len);
            key_to_use = derived;
        }
        uint8_t nonce[SS_AEAD_NONCE_LEN];
        memcpy(nonce, sep_hdr + 4, SS_AEAD_NONCE_LEN);

        err = ss_aead_oneshot_seal(cipher, key_to_use, psk_len, nonce,
                                   pt_buf, w.pos, out_buf + SS_UDP_SEPARATE_HDR_LEN);
        ss_memzero(derived, sizeof(derived));
        ss_memzero(nonce, sizeof(nonce));
        ss_memzero(sep_hdr, sizeof(sep_hdr));
        ss_memzero(pt_buf, w.pos);
        if (err != SS_OK) {
            return err;
        }
        *out_len = total;
        return SS_OK;
    }

    if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        size_t total = 0;
        if (ckd_add(&total, SS_XCHACHA_NONCE_LEN, w.pos) ||
            ckd_add(&total, total, SS_AEAD_TAG_LEN) ||
            total > out_cap) {
            ss_memzero(pt_buf, w.pos);
            return SS_ERR_BOUNDS;
        }
        err = ss_random_bytes(out_buf, SS_XCHACHA_NONCE_LEN);
        if (err == SS_OK) {
            err = ss_xchacha20_poly1305_seal(psk, out_buf, nullptr, 0,
                                             pt_buf, w.pos, out_buf + SS_XCHACHA_NONCE_LEN);
        }
        ss_memzero(pt_buf, w.pos);
        if (err != SS_OK) {
            return err;
        }
        *out_len = total;
        return SS_OK;
    }

    ss_memzero(pt_buf, w.pos);
    return SS_ERR_UNSUPPORTED;
}

ss_err_t ss_udp_decode_s2c(ss_cipher_t cipher,
                           const uint8_t *psk, size_t psk_len,
                           const uint8_t *raw_pkt, size_t raw_len,
                           int64_t now_sec,
                           const uint8_t expected_client_sid[static SS_UDP_SESSION_ID_LEN],
                           uint8_t *scratch, size_t scratch_cap,
                           ss_udp_s2c_packet_t *out_pkt) {
    if (psk == nullptr || raw_pkt == nullptr || scratch == nullptr || out_pkt == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (psk_len != ss_cipher_key_len(cipher)) {
        return SS_ERR_INVALID_ARG;
    }
    *out_pkt = (ss_udp_s2c_packet_t){};

    size_t pt_len = 0;
    ss_reader_t r = {};

    if (cipher == SS_CIPHER_AES_128_GCM || cipher == SS_CIPHER_AES_256_GCM) {
        if (raw_len < SS_UDP_SEPARATE_HDR_LEN + SS_AEAD_TAG_LEN) {
            return SS_ERR_PROTOCOL;
        }
        uint8_t sep_hdr[SS_UDP_SEPARATE_HDR_LEN];
        ss_err_t err = ss_aes_ecb_block(psk, psk_len, false, raw_pkt, sep_hdr);
        if (err != SS_OK) {
            return err;
        }
        memcpy(out_pkt->server_session_id, sep_hdr, SS_UDP_SESSION_ID_LEN);
        out_pkt->packet_id = ss_load_be64(sep_hdr + SS_UDP_SESSION_ID_LEN);

        size_t body_ct_len = raw_len - SS_UDP_SEPARATE_HDR_LEN;
        pt_len = body_ct_len - SS_AEAD_TAG_LEN;
        if (pt_len > scratch_cap) {
            ss_memzero(sep_hdr, sizeof(sep_hdr));
            return SS_ERR_BOUNDS;
        }

        uint8_t subkey[SS_MAX_KEY_LEN];
        ss_derive_session_subkey(psk, psk_len, out_pkt->server_session_id, SS_UDP_SESSION_ID_LEN,
                                 subkey, psk_len);
        uint8_t nonce[SS_AEAD_NONCE_LEN];
        memcpy(nonce, sep_hdr + 4, SS_AEAD_NONCE_LEN);

        err = ss_aead_oneshot_open(cipher, subkey, psk_len, nonce,
                                   raw_pkt + SS_UDP_SEPARATE_HDR_LEN, body_ct_len,
                                   scratch);
        ss_memzero(subkey, sizeof(subkey));
        ss_memzero(nonce, sizeof(nonce));
        ss_memzero(sep_hdr, sizeof(sep_hdr));
        if (err != SS_OK) {
            return err;
        }
        r = ss_reader_init(scratch, pt_len);
    } else if (cipher == SS_CIPHER_CHACHA20_POLY1305) {
        if (raw_len < SS_XCHACHA_NONCE_LEN + SS_AEAD_TAG_LEN + SS_UDP_SEPARATE_HDR_LEN) {
            return SS_ERR_PROTOCOL;
        }
        size_t body_ct_len = raw_len - SS_XCHACHA_NONCE_LEN;
        pt_len = body_ct_len - SS_AEAD_TAG_LEN;
        if (pt_len > scratch_cap) {
            return SS_ERR_BOUNDS;
        }
        ss_err_t err = ss_xchacha20_poly1305_open(psk, raw_pkt, nullptr, 0,
                                                  raw_pkt + SS_XCHACHA_NONCE_LEN, body_ct_len,
                                                  scratch);
        if (err != SS_OK) {
            return err;
        }
        r = ss_reader_init(scratch, pt_len);
        if (ss_read_bytes(&r, out_pkt->server_session_id, SS_UDP_SESSION_ID_LEN) != SS_OK ||
            ss_read_u64be(&r, &out_pkt->packet_id) != SS_OK) {
            return SS_ERR_PROTOCOL;
        }
    } else {
        return SS_ERR_UNSUPPORTED;
    }

    uint8_t type = 0;
    uint16_t pad_len = 0;
    if (ss_read_u8(&r, &type) != SS_OK ||
        ss_read_u64be(&r, &out_pkt->timestamp) != SS_OK ||
        ss_read_bytes(&r, out_pkt->client_session_id, SS_UDP_SESSION_ID_LEN) != SS_OK ||
        ss_read_u16be(&r, &pad_len) != SS_OK) {
        return SS_ERR_PROTOCOL;
    }
    if (type != SS_HDR_TYPE_SERVER) {
        return SS_ERR_PROTOCOL;
    }
    if (!ss_timestamp_valid(out_pkt->timestamp, now_sec)) {
        return SS_ERR_TIMESTAMP;
    }
    if (!ss_consttime_eq(out_pkt->client_session_id, expected_client_sid, SS_UDP_SESSION_ID_LEN)) {
        return SS_ERR_AUTH;
    }
    if (pad_len > SS_MAX_PADDING_LEN) {
        return SS_ERR_PADDING;
    }
    if (ss_read_skip(&r, pad_len) != SS_OK) {
        return SS_ERR_PADDING;
    }
    ss_err_t err = ss_addr_decode(&r, &out_pkt->src);
    if (err != SS_OK) {
        return err;
    }
    size_t rem = ss_reader_remaining(&r);
    const uint8_t *pl = nullptr;
    err = ss_read_slice(&r, &pl, rem);
    if (err != SS_OK) {
        return err;
    }
    out_pkt->payload = pl;
    out_pkt->payload_len = rem;
    return SS_OK;
}
