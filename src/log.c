#define _POSIX_C_SOURCE 200809L

#include "ss2022/log.h"

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static _Atomic uint8_t g_log_level = SS_LOG_INFO;

void ss_log_set_level(ss_log_level_t level) {
    atomic_store_explicit(&g_log_level, (uint8_t)level, memory_order_relaxed);
}

ss_log_level_t ss_log_get_level(void) {
    return (ss_log_level_t)atomic_load_explicit(&g_log_level, memory_order_relaxed);
}

bool ss_log_parse_level(const char *name, ss_log_level_t *out) {
    if (name == nullptr || out == nullptr) {
        return false;
    }
    if (strcmp(name, "debug") == 0) { *out = SS_LOG_DEBUG; return true; }
    if (strcmp(name, "info") == 0)  { *out = SS_LOG_INFO;  return true; }
    if (strcmp(name, "warn") == 0)  { *out = SS_LOG_WARN;  return true; }
    if (strcmp(name, "error") == 0) { *out = SS_LOG_ERROR; return true; }
    return false;
}

static const char *level_tag(ss_log_level_t level) {
    switch (level) {
        case SS_LOG_DEBUG: return "DEBUG";
        case SS_LOG_INFO:  return "INFO ";
        case SS_LOG_WARN:  return "WARN ";
        case SS_LOG_ERROR: return "ERROR";
    }
    return "?????";
}

void ss_log_msg(ss_log_level_t level, const char *fmt, ...) {
    if ((uint8_t)level < atomic_load_explicit(&g_log_level, memory_order_relaxed)) {
        return;
    }
    struct timespec ts = {};
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_utc = {};
    gmtime_r(&ts.tv_sec, &tm_utc);

    char timebuf[96];
    unsigned int ms = (ts.tv_nsec >= 0) ? (unsigned int)((ts.tv_nsec / 1'000'000L) % 1000L) : 0U;
    snprintf(timebuf, sizeof(timebuf), "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, ms);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    FILE *fp = (level >= SS_LOG_WARN) ? stderr : stdout;
    fprintf(fp, "%s [%s] %s\n", timebuf, level_tag(level), msg);
    fflush(fp);
}
