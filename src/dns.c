#define _POSIX_C_SOURCE 200809L

#include "ss2022/dns.h"

#ifdef __linux__
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

constexpr size_t SS_DNS_MAX_PENDING = 2048;

typedef struct ss_dns_task {
    ss_dns_kind_t kind;
    uint64_t owner_id;
    size_t port_idx;
    uint8_t udp_session_id[SS_UDP_SESSION_ID_LEN];
    char host[SS_MAX_DOMAIN_LEN + 1];
    uint16_t port;
    uint8_t *udp_payload;
    size_t udp_payload_len;
    struct ss_dns_task *next;
} ss_dns_task_t;

struct ss_dns_pool {
    int evfd;
    uint32_t num_threads;
    pthread_t *threads;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool stopping;
    size_t pending_count;
    ss_dns_task_t *task_head;
    ss_dns_task_t *task_tail;
    ss_dns_result_t *res_head;
    ss_dns_result_t *res_tail;
};

static void notify_evfd(int evfd) {
    uint64_t one = 1;
    ssize_t ignored = write(evfd, &one, sizeof(one));
    (void)ignored;
}

static void *dns_worker(void *arg) {
    ss_dns_pool_t *pool = arg;
    while (true) {
        pthread_mutex_lock(&pool->mu);
        while (!pool->stopping && pool->task_head == nullptr) {
            pthread_cond_wait(&pool->cv, &pool->mu);
        }
        if (pool->stopping && pool->task_head == nullptr) {
            pthread_mutex_unlock(&pool->mu);
            break;
        }
        ss_dns_task_t *task = pool->task_head;
        pool->task_head = task->next;
        if (pool->task_head == nullptr) {
            pool->task_tail = nullptr;
        }
        if (pool->pending_count > 0) {
            pool->pending_count--;
        }
        pthread_mutex_unlock(&pool->mu);

        ss_dns_result_t *res = calloc(1, sizeof(ss_dns_result_t));
        if (res != nullptr) {
            res->kind = task->kind;
            res->owner_id = task->owner_id;
            res->port_idx = task->port_idx;
            memcpy(res->udp_session_id, task->udp_session_id, SS_UDP_SESSION_ID_LEN);
            res->udp_payload = task->udp_payload;
            res->udp_payload_len = task->udp_payload_len;
            task->udp_payload = nullptr;
            task->udp_payload_len = 0;

            char port_str[16];
            snprintf(port_str, sizeof(port_str), "%u", (unsigned)task->port);

            struct addrinfo hints = {};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = (task->kind == SS_DNS_TCP) ? SOCK_STREAM : SOCK_DGRAM;
            hints.ai_flags = AI_ADDRCONFIG;

            struct addrinfo *ai = nullptr;
            int gai = getaddrinfo(task->host, port_str, &hints, &ai);
            if (gai != 0) {
                /* Retry without AI_ADDRCONFIG in minimal/loopback container environments */
                hints.ai_flags = 0;
                gai = getaddrinfo(task->host, port_str, &hints, &ai);
            }
            if (gai == 0 && ai != nullptr) {
                /* Prefer IPv4 if present for broadest reachability, else take first valid */
                const struct addrinfo *chosen = nullptr;
                for (const struct addrinfo *it = ai; it != nullptr; it = it->ai_next) {
                    if (it->ai_family == AF_INET && it->ai_addrlen <= sizeof(res->addr)) {
                        chosen = it;
                        break;
                    }
                    if (chosen == nullptr &&
                        (it->ai_family == AF_INET6) &&
                        it->ai_addrlen <= sizeof(res->addr)) {
                        chosen = it;
                    }
                }
                if (chosen != nullptr) {
                    memcpy(&res->addr, chosen->ai_addr, chosen->ai_addrlen);
                    res->addr_len = chosen->ai_addrlen;
                    res->ok = true;
                }
                freeaddrinfo(ai);
            }

            pthread_mutex_lock(&pool->mu);
            if (pool->res_tail == nullptr) {
                pool->res_head = res;
                pool->res_tail = res;
            } else {
                pool->res_tail->next = res;
                pool->res_tail = res;
            }
            pthread_mutex_unlock(&pool->mu);
            notify_evfd(pool->evfd);
        }

        if (task->udp_payload != nullptr) {
            ss_memzero(task->udp_payload, task->udp_payload_len);
            free(task->udp_payload);
        }
        free(task);
    }
    return nullptr;
}

ss_err_t ss_dns_pool_create(uint32_t num_threads, ss_dns_pool_t **out) {
    if (out == nullptr || num_threads == 0 || num_threads > 32) {
        return SS_ERR_INVALID_ARG;
    }
    *out = nullptr;

    ss_dns_pool_t *pool = calloc(1, sizeof(ss_dns_pool_t));
    if (pool == nullptr) {
        return SS_ERR_NOMEM;
    }
    pool->evfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (pool->evfd < 0) {
        free(pool);
        return SS_ERR_IO;
    }
    if (pthread_mutex_init(&pool->mu, nullptr) != 0) {
        close(pool->evfd);
        free(pool);
        return SS_ERR_IO;
    }
    if (pthread_cond_init(&pool->cv, nullptr) != 0) {
        pthread_mutex_destroy(&pool->mu);
        close(pool->evfd);
        free(pool);
        return SS_ERR_IO;
    }
    pool->threads = calloc(num_threads, sizeof(pthread_t));
    if (pool->threads == nullptr) {
        pthread_cond_destroy(&pool->cv);
        pthread_mutex_destroy(&pool->mu);
        close(pool->evfd);
        free(pool);
        return SS_ERR_NOMEM;
    }

    for (uint32_t i = 0; i < num_threads; ++i) {
        if (pthread_create(&pool->threads[i], nullptr, dns_worker, pool) != 0) {
            pool->num_threads = i;
            ss_dns_pool_destroy(pool);
            return SS_ERR_IO;
        }
        pool->num_threads = i + 1;
    }

    *out = pool;
    return SS_OK;
}

void ss_dns_pool_destroy(ss_dns_pool_t *pool) {
    if (pool == nullptr) {
        return;
    }
    pthread_mutex_lock(&pool->mu);
    pool->stopping = true;
    pthread_cond_broadcast(&pool->cv);
    pthread_mutex_unlock(&pool->mu);

    for (uint32_t i = 0; i < pool->num_threads; ++i) {
        pthread_join(pool->threads[i], nullptr);
    }

    ss_dns_task_t *t = pool->task_head;
    while (t != nullptr) {
        ss_dns_task_t *next = t->next;
        if (t->udp_payload != nullptr) {
            ss_memzero(t->udp_payload, t->udp_payload_len);
            free(t->udp_payload);
        }
        free(t);
        t = next;
    }

    ss_dns_result_t *r = pool->res_head;
    while (r != nullptr) {
        ss_dns_result_t *next = r->next;
        ss_dns_result_free(r);
        r = next;
    }

    free(pool->threads);
    pthread_cond_destroy(&pool->cv);
    pthread_mutex_destroy(&pool->mu);
    if (pool->evfd >= 0) {
        close(pool->evfd);
    }
    free(pool);
}

int ss_dns_pool_eventfd(const ss_dns_pool_t *pool) {
    return (pool != nullptr) ? pool->evfd : -1;
}

static ss_err_t enqueue_task(ss_dns_pool_t *pool, ss_dns_task_t *task) {
    pthread_mutex_lock(&pool->mu);
    if (pool->stopping || pool->pending_count >= SS_DNS_MAX_PENDING) {
        pthread_mutex_unlock(&pool->mu);
        return SS_ERR_LIMIT;
    }
    if (pool->task_tail == nullptr) {
        pool->task_head = task;
        pool->task_tail = task;
    } else {
        pool->task_tail->next = task;
        pool->task_tail = task;
    }
    pool->pending_count++;
    pthread_cond_signal(&pool->cv);
    pthread_mutex_unlock(&pool->mu);
    return SS_OK;
}

ss_err_t ss_dns_resolve_tcp(ss_dns_pool_t *pool,
                            uint64_t conn_id,
                            const char *host,
                            uint16_t port) {
    if (pool == nullptr || host == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen > SS_MAX_DOMAIN_LEN) {
        return SS_ERR_INVALID_ARG;
    }
    ss_dns_task_t *task = calloc(1, sizeof(ss_dns_task_t));
    if (task == nullptr) {
        return SS_ERR_NOMEM;
    }
    task->kind = SS_DNS_TCP;
    task->owner_id = conn_id;
    memcpy(task->host, host, hlen + 1);
    task->port = port;

    ss_err_t err = enqueue_task(pool, task);
    if (err != SS_OK) {
        free(task);
    }
    return err;
}

ss_err_t ss_dns_resolve_udp(ss_dns_pool_t *pool,
                            size_t port_idx,
                            const uint8_t session_id[static SS_UDP_SESSION_ID_LEN],
                            const char *host,
                            uint16_t port,
                            const uint8_t *payload,
                            size_t payload_len) {
    if (pool == nullptr || host == nullptr || (payload == nullptr && payload_len > 0)) {
        return SS_ERR_INVALID_ARG;
    }
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen > SS_MAX_DOMAIN_LEN || payload_len > SS_MAX_UDP_PACKET_LEN) {
        return SS_ERR_INVALID_ARG;
    }
    ss_dns_task_t *task = calloc(1, sizeof(ss_dns_task_t));
    if (task == nullptr) {
        return SS_ERR_NOMEM;
    }
    task->kind = SS_DNS_UDP;
    task->port_idx = port_idx;
    memcpy(task->udp_session_id, session_id, SS_UDP_SESSION_ID_LEN);
    memcpy(task->host, host, hlen + 1);
    task->port = port;
    if (payload_len > 0) {
        task->udp_payload = malloc(payload_len);
        if (task->udp_payload == nullptr) {
            free(task);
            return SS_ERR_NOMEM;
        }
        memcpy(task->udp_payload, payload, payload_len);
        task->udp_payload_len = payload_len;
    }

    ss_err_t err = enqueue_task(pool, task);
    if (err != SS_OK) {
        if (task->udp_payload != nullptr) {
            ss_memzero(task->udp_payload, task->udp_payload_len);
            free(task->udp_payload);
        }
        free(task);
    }
    return err;
}

ss_dns_result_t *ss_dns_poll_results(ss_dns_pool_t *pool) {
    if (pool == nullptr) {
        return nullptr;
    }
    uint64_t val = 0;
    ssize_t ignored = read(pool->evfd, &val, sizeof(val));
    (void)ignored;

    pthread_mutex_lock(&pool->mu);
    ss_dns_result_t *list = pool->res_head;
    pool->res_head = nullptr;
    pool->res_tail = nullptr;
    pthread_mutex_unlock(&pool->mu);
    return list;
}

void ss_dns_result_free(ss_dns_result_t *res) {
    if (res == nullptr) {
        return;
    }
    if (res->udp_payload != nullptr) {
        ss_memzero(res->udp_payload, res->udp_payload_len);
        free(res->udp_payload);
    }
    free(res);
}
#endif /* __linux__ */
