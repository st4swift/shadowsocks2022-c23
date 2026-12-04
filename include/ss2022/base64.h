#ifndef SS2022_BASE64_H
#define SS2022_BASE64_H

#include "ss2022/common.h"

[[nodiscard]] size_t ss_base64_encoded_len(size_t raw_len);

[[nodiscard]] ss_err_t ss_base64_encode(const uint8_t *src, size_t src_len,
                                        char *dst, size_t dst_cap, size_t *out_len);

[[nodiscard]] ss_err_t ss_base64_decode(const char *src, size_t src_len,
                                        uint8_t *dst, size_t dst_cap, size_t *out_len);

#endif /* SS2022_BASE64_H */
