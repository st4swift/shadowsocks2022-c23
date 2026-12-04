#ifndef SS2022_PROTOCOL_H
#define SS2022_PROTOCOL_H

#include "ss2022/buffer.h"
#include "ss2022/common.h"

#include <sys/socket.h>

constexpr uint8_t SS_HDR_TYPE_CLIENT = 0x00;
constexpr uint8_t SS_HDR_TYPE_SERVER = 0x01;
constexpr size_t SS_TCP_REQ_FIXED_HDR_PT_LEN = 11; /* type(1) + ts(8) + var_len(2) */

typedef enum : uint8_t {
    SS_ATYP_IPV4 = 0x01,
    SS_ATYP_DOMAIN = 0x03,
    SS_ATYP_IPV6 = 0x04,
} ss_atyp_t;

typedef struct {
    ss_atyp_t atyp;
    uint16_t port;
    uint8_t domain_len;
    union {
        uint8_t ipv4[4];
        uint8_t ipv6[16];
        char domain[SS_MAX_DOMAIN_LEN + 1];
    };
} ss_addr_t;

typedef struct {
    uint8_t session_id[SS_UDP_SESSION_ID_LEN];
    uint64_t packet_id;
    uint64_t timestamp;
    ss_addr_t target;
    const uint8_t *payload;
    size_t payload_len;
} ss_udp_c2s_packet_t;

[[nodiscard]] bool ss_timestamp_valid(uint64_t pkt_ts, int64_t now_sec);

[[nodiscard]] ss_err_t ss_addr_decode(ss_reader_t *r, ss_addr_t *out);
[[nodiscard]] ss_err_t ss_addr_encode(ss_writer_t *w, const ss_addr_t *addr);
[[nodiscard]] ss_err_t ss_addr_from_sockaddr(const struct sockaddr *sa, ss_addr_t *out);
[[nodiscard]] ss_err_t ss_addr_to_sockaddr(const ss_addr_t *addr,
                                           struct sockaddr_storage *out,
                                           socklen_t *out_len);
void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_cap);

[[nodiscard]] ss_err_t ss_tcp_decode_req_fixed_hdr(const uint8_t pt[static SS_TCP_REQ_FIXED_HDR_PT_LEN],
                                                   int64_t now_sec,
                                                   uint16_t *var_len_out);

[[nodiscard]] ss_err_t ss_tcp_decode_req_var_hdr(const uint8_t *pt, size_t pt_len,
                                                 ss_addr_t *addr_out,
                                                 const uint8_t **init_payload_out,
                                                 size_t *init_payload_len_out);

[[nodiscard]] ss_err_t ss_tcp_encode_resp_fixed_hdr(uint8_t *out, size_t out_cap,
                                                    int64_t now_sec,
                                                    const uint8_t *req_salt, size_t salt_len,
                                                    uint16_t first_chunk_len,
                                                    size_t *out_len);

[[nodiscard]] ss_err_t ss_udp_decode_c2s(ss_cipher_t cipher,
                                         const uint8_t *psk, size_t psk_len,
                                         const uint8_t *raw_pkt, size_t raw_len,
                                         int64_t now_sec,
                                         uint8_t *scratch, size_t scratch_cap,
                                         ss_udp_c2s_packet_t *out_pkt);

[[nodiscard]] ss_err_t ss_udp_encode_s2c(ss_cipher_t cipher,
                                         const uint8_t *psk, size_t psk_len,
                                         const uint8_t *server_subkey,
                                         const uint8_t server_session_id[static SS_UDP_SESSION_ID_LEN],
                                         uint64_t server_packet_id,
                                         const uint8_t client_session_id[static SS_UDP_SESSION_ID_LEN],
                                         int64_t now_sec,
                                         const ss_addr_t *src_addr,
                                         const uint8_t *payload, size_t payload_len,
                                         uint8_t *out_buf, size_t out_cap,
                                         size_t *out_len);

typedef struct {
    uint8_t server_session_id[SS_UDP_SESSION_ID_LEN];
    uint64_t packet_id;
    uint64_t timestamp;
    uint8_t client_session_id[SS_UDP_SESSION_ID_LEN];
    ss_addr_t src;
    const uint8_t *payload;
    size_t payload_len;
} ss_udp_s2c_packet_t;

[[nodiscard]] ss_err_t ss_tcp_encode_req_fixed_hdr(uint8_t out[static SS_TCP_REQ_FIXED_HDR_PT_LEN],
                                                   int64_t now_sec,
                                                   uint16_t var_len);

[[nodiscard]] ss_err_t ss_tcp_encode_req_var_hdr(uint8_t *out, size_t out_cap,
                                                 const ss_addr_t *target,
                                                 uint16_t padding_len,
                                                 const uint8_t *init_payload,
                                                 size_t init_payload_len,
                                                 size_t *out_len);

[[nodiscard]] ss_err_t ss_tcp_decode_resp_fixed_hdr(const uint8_t *pt, size_t pt_len,
                                                    int64_t now_sec,
                                                    const uint8_t *expected_req_salt,
                                                    size_t salt_len,
                                                    uint16_t *first_chunk_len_out);

[[nodiscard]] ss_err_t ss_udp_encode_c2s(ss_cipher_t cipher,
                                         const uint8_t *psk, size_t psk_len,
                                         const uint8_t *client_subkey,
                                         const uint8_t client_session_id[static SS_UDP_SESSION_ID_LEN],
                                         uint64_t packet_id,
                                         int64_t now_sec,
                                         const ss_addr_t *target,
                                         const uint8_t *payload, size_t payload_len,
                                         uint8_t *out_buf, size_t out_cap,
                                         size_t *out_len);

[[nodiscard]] ss_err_t ss_udp_decode_s2c(ss_cipher_t cipher,
                                         const uint8_t *psk, size_t psk_len,
                                         const uint8_t *raw_pkt, size_t raw_len,
                                         int64_t now_sec,
                                         const uint8_t expected_client_sid[static SS_UDP_SESSION_ID_LEN],
                                         uint8_t *scratch, size_t scratch_cap,
                                         ss_udp_s2c_packet_t *out_pkt);

#endif /* SS2022_PROTOCOL_H */
