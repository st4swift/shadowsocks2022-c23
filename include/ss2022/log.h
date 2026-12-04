#ifndef SS2022_LOG_H
#define SS2022_LOG_H

#include "ss2022/common.h"

typedef enum : uint8_t {
    SS_LOG_DEBUG = 0,
    SS_LOG_INFO  = 1,
    SS_LOG_WARN  = 2,
    SS_LOG_ERROR = 3,
} ss_log_level_t;

void ss_log_set_level(ss_log_level_t level);
[[nodiscard]] ss_log_level_t ss_log_get_level(void);
[[nodiscard]] bool ss_log_parse_level(const char *name, ss_log_level_t *out);

#if defined(__has_c_attribute)
#if __has_c_attribute(gnu::format)
[[gnu::format(printf, 2, 3)]]
#endif
#endif
void ss_log_msg(ss_log_level_t level, const char *fmt, ...);

#define SS_LOGD(...) ss_log_msg(SS_LOG_DEBUG, __VA_ARGS__)
#define SS_LOGI(...) ss_log_msg(SS_LOG_INFO,  __VA_ARGS__)
#define SS_LOGW(...) ss_log_msg(SS_LOG_WARN,  __VA_ARGS__)
#define SS_LOGE(...) ss_log_msg(SS_LOG_ERROR, __VA_ARGS__)

#endif /* SS2022_LOG_H */
