#include "ss2022/base64.h"

static constexpr char B64_ALPHA[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

size_t ss_base64_encoded_len(size_t raw_len) {
    return ((raw_len + 2) / 3) * 4;
}

ss_err_t ss_base64_encode(const uint8_t *src, size_t src_len,
                          char *dst, size_t dst_cap, size_t *out_len) {
    if ((src == nullptr && src_len > 0) || dst == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    size_t needed = ss_base64_encoded_len(src_len);
    if (dst_cap <= needed) {
        return SS_ERR_BOUNDS;
    }

    size_t j = 0;
    size_t i = 0;
    while (i + 3 <= src_len) {
        uint32_t v = ((uint32_t)src[i] << 16U) | ((uint32_t)src[i + 1] << 8U) | src[i + 2];
        dst[j++] = B64_ALPHA[(v >> 18U) & 0x3FU];
        dst[j++] = B64_ALPHA[(v >> 12U) & 0x3FU];
        dst[j++] = B64_ALPHA[(v >> 6U) & 0x3FU];
        dst[j++] = B64_ALPHA[v & 0x3FU];
        i += 3;
    }
    size_t rem = src_len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)src[i] << 16U;
        dst[j++] = B64_ALPHA[(v >> 18U) & 0x3FU];
        dst[j++] = B64_ALPHA[(v >> 12U) & 0x3FU];
        dst[j++] = '=';
        dst[j++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)src[i] << 16U) | ((uint32_t)src[i + 1] << 8U);
        dst[j++] = B64_ALPHA[(v >> 18U) & 0x3FU];
        dst[j++] = B64_ALPHA[(v >> 12U) & 0x3FU];
        dst[j++] = B64_ALPHA[(v >> 6U) & 0x3FU];
        dst[j++] = '=';
    }
    dst[j] = '\0';
    if (out_len != nullptr) {
        *out_len = j;
    }
    return SS_OK;
}

ss_err_t ss_base64_decode(const char *src, size_t src_len,
                          uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (src == nullptr || dst == nullptr || out_len == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    if (src_len == 0) {
        *out_len = 0;
        return SS_OK;
    }
    if ((src_len % 4) != 0) {
        return SS_ERR_INVALID_ARG;
    }

    size_t pad = 0;
    if (src[src_len - 1] == '=') {
        pad++;
        if (src[src_len - 2] == '=') {
            pad++;
        }
    }
    size_t expected = (src_len / 4) * 3 - pad;
    if (expected > dst_cap) {
        return SS_ERR_BOUNDS;
    }

    size_t j = 0;
    for (size_t i = 0; i < src_len; i += 4) {
        bool last = (i + 4 == src_len);
        int a = b64_val((unsigned char)src[i]);
        int b = b64_val((unsigned char)src[i + 1]);
        if (a < 0 || b < 0) {
            return SS_ERR_INVALID_ARG;
        }
        bool c_pad = (src[i + 2] == '=');
        bool d_pad = (src[i + 3] == '=');
        if ((c_pad || d_pad) && !last) {
            return SS_ERR_INVALID_ARG;
        }
        if (c_pad && !d_pad) {
            return SS_ERR_INVALID_ARG;
        }

        if (c_pad && d_pad) {
            if ((b & 0x0F) != 0) {
                return SS_ERR_INVALID_ARG;
            }
            dst[j++] = (uint8_t)((a << 2) | (b >> 4));
        } else if (d_pad) {
            int c = b64_val((unsigned char)src[i + 2]);
            if (c < 0 || (c & 0x03) != 0) {
                return SS_ERR_INVALID_ARG;
            }
            dst[j++] = (uint8_t)((a << 2) | (b >> 4));
            dst[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
        } else {
            int c = b64_val((unsigned char)src[i + 2]);
            int d = b64_val((unsigned char)src[i + 3]);
            if (c < 0 || d < 0) {
                return SS_ERR_INVALID_ARG;
            }
            dst[j++] = (uint8_t)((a << 2) | (b >> 4));
            dst[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
            dst[j++] = (uint8_t)(((c & 0x03) << 6) | d);
        }
    }
    *out_len = j;
    return SS_OK;
}
