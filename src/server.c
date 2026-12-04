#define _GNU_SOURCE

#include "ss2022/log.h"
#include "ss2022/server.h"

#ifdef __linux__
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <unistd.h>

static constexpr int SS_MAX_EPOLL_EVENTS = 128;

ss_err_t ss_epoll_add(ss_server_t *srv, ss_io_watcher_t *w, uint32_t events) {
    struct epoll_event ev = {
        .events = events,
        .data.ptr = w,
    };
    if (epoll_ctl(srv->epfd, EPOLL_CTL_ADD, w->fd, &ev) != 0) {
        return SS_ERR_IO;
    }
    w->events = events;
    return SS_OK;
}

ss_err_t ss_epoll_mod(ss_server_t *srv, ss_io_watcher_t *w, uint32_t events) {
    struct epoll_event ev = {
        .events = events,
        .data.ptr = w,
    };
    if (epoll_ctl(srv->epfd, EPOLL_CTL_MOD, w->fd, &ev) != 0) {
        return SS_ERR_IO;
    }
    w->events = events;
    return SS_OK;
}

void ss_epoll_del_and_close(ss_server_t *srv, ss_io_watcher_t *w) {
    if (w == nullptr) {
        return;
    }
    w->dead = true;
    if (w->fd >= 0) {
        (void)epoll_ctl(srv->epfd, EPOLL_CTL_DEL, w->fd, nullptr);
        close(w->fd);
        w->fd = -1;
    }
    w->events = 0;
}

static int bind_listen_socket(const char *ip, uint16_t port, int sock_type) {
    struct sockaddr_storage ss = {};
    socklen_t ss_len = 0;
    int family = AF_INET;
    bool wildcard_v6 = false;

    struct in_addr a4 = {};
    struct in6_addr a6 = {};
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        family = AF_INET;
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_family = AF_INET;
        sin->sin_addr = a4;
        sin->sin_port = htons(port);
        ss_len = sizeof(*sin);
    } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
        family = AF_INET6;
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = a6;
        sin6->sin6_port = htons(port);
        ss_len = sizeof(*sin6);
        wildcard_v6 = IN6_IS_ADDR_UNSPECIFIED(&a6);
    } else {
        return -1;
    }

    int fd = socket(family, sock_type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        int v6only = wildcard_v6 ? 0 : 1;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    if (bind(fd, (const struct sockaddr *)&ss, ss_len) != 0) {
        SS_LOGE("bind %s:%u failed: %s", ip, (unsigned)port, strerror(errno));
        close(fd);
        return -1;
    }

    if (sock_type == SOCK_STREAM) {
        if (listen(fd, 512) != 0) {
            SS_LOGE("listen %s:%u failed: %s", ip, (unsigned)port, strerror(errno));
            close(fd);
            return -1;
        }
    }
    return fd;
}

static ss_err_t drop_privileges(const ss_config_t *cfg) {
    if (cfg->user[0] == '\0' && cfg->group[0] == '\0') {
        return SS_OK;
    }
    if (geteuid() != 0) {
        SS_LOGW("not running as root; skipping privilege drop to user='%s' group='%s'",
                cfg->user, cfg->group);
        return SS_OK;
    }

    uid_t target_uid = 0;
    gid_t target_gid = 0;
    bool set_uid = false;
    bool set_gid = false;

    if (cfg->user[0] != '\0') {
        struct passwd *pw = getpwnam(cfg->user);
        if (pw == nullptr) {
            SS_LOGE("user not found: %s", cfg->user);
            return SS_ERR_CONFIG;
        }
        target_uid = pw->pw_uid;
        target_gid = pw->pw_gid;
        set_uid = true;
        set_gid = true;
    }

    if (cfg->group[0] != '\0') {
        struct group *gr = getgrnam(cfg->group);
        if (gr == nullptr) {
            SS_LOGE("group not found: %s", cfg->group);
            return SS_ERR_CONFIG;
        }
        target_gid = gr->gr_gid;
        set_gid = true;
    }

    if (set_gid) {
        if (setgroups(0, nullptr) != 0 || setgid(target_gid) != 0) {
            SS_LOGE("failed to drop group privileges: %s", strerror(errno));
            return SS_ERR_IO;
        }
    }
    if (set_uid) {
        if (setuid(target_uid) != 0) {
            SS_LOGE("failed to drop user privileges: %s", strerror(errno));
            return SS_ERR_IO;
        }
    }
    SS_LOGI("dropped privileges to uid=%u gid=%u", (unsigned)getuid(), (unsigned)getgid());
    return SS_OK;
}

static const char *mode_name(ss_mode_t m) {
    switch (m) {
        case SS_MODE_TCP_ONLY:    return "tcp_only";
        case SS_MODE_UDP_ONLY:    return "udp_only";
        case SS_MODE_TCP_AND_UDP: return "tcp_and_udp";
    }
    return "unknown";
}

ss_err_t ss_server_run(const ss_config_t *cfg) {
    if (cfg == nullptr || cfg->server_count == 0) {
        return SS_ERR_INVALID_ARG;
    }

    ss_server_t srv = {
        .cfg = *cfg,
        .epfd = -1,
        .sig_w = {.fd = -1, .dead = true},
        .timer_w = {.fd = -1, .dead = true},
        .dns_w = {.fd = -1, .dead = true},
        .running = true,
    };

    /* Block SIGINT/SIGTERM for signalfd, ignore SIGPIPE */
    signal(SIGPIPE, SIG_IGN);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) != 0) {
        SS_LOGE("sigprocmask failed: %s", strerror(errno));
        return SS_ERR_IO;
    }

    ss_err_t err = SS_OK;
    srv.epfd = epoll_create1(EPOLL_CLOEXEC);
    if (srv.epfd < 0) {
        SS_LOGE("epoll_create1 failed: %s", strerror(errno));
        return SS_ERR_IO;
    }

    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (sfd < 0) {
        err = SS_ERR_IO;
        goto cleanup;
    }
    srv.sig_w = (ss_io_watcher_t){.kind = SS_IO_SIGNAL, .fd = sfd, .owner = &srv};
    err = ss_epoll_add(&srv, &srv.sig_w, EPOLLIN);
    if (err != SS_OK) {
        goto cleanup;
    }

    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd < 0) {
        err = SS_ERR_IO;
        goto cleanup;
    }
    struct itimerspec its = {
        .it_interval = {.tv_sec = 1, .tv_nsec = 0},
        .it_value = {.tv_sec = 1, .tv_nsec = 0},
    };
    if (timerfd_settime(tfd, 0, &its, nullptr) != 0) {
        close(tfd);
        err = SS_ERR_IO;
        goto cleanup;
    }
    srv.timer_w = (ss_io_watcher_t){.kind = SS_IO_TIMER, .fd = tfd, .owner = &srv};
    err = ss_epoll_add(&srv, &srv.timer_w, EPOLLIN);
    if (err != SS_OK) {
        goto cleanup;
    }

    err = ss_dns_pool_create(cfg->dns_threads, &srv.dns);
    if (err != SS_OK) {
        SS_LOGE("failed to start DNS worker pool");
        goto cleanup;
    }
    srv.dns_w = (ss_io_watcher_t){
        .kind = SS_IO_DNS,
        .fd = ss_dns_pool_eventfd(srv.dns),
        .owner = &srv,
    };
    err = ss_epoll_add(&srv, &srv.dns_w, EPOLLIN);
    if (err != SS_OK) {
        goto cleanup;
    }

    srv.ports = calloc(cfg->server_count, sizeof(ss_port_ctx_t));
    if (srv.ports == nullptr) {
        err = SS_ERR_NOMEM;
        goto cleanup;
    }
    srv.port_count = cfg->server_count;

    uint64_t now_ms = ss_monotonic_ms();
    for (size_t i = 0; i < srv.port_count; ++i) {
        ss_port_ctx_t *p = &srv.ports[i];
        p->index = i;
        p->srv = &srv;
        p->cfg = cfg->servers[i];
        p->tcp_listen_w.fd = -1;
        p->tcp_listen_w.dead = true;
        p->udp_listen_w.fd = -1;
        p->udp_listen_w.dead = true;

        bool enable_tcp = ((uint8_t)p->cfg.mode & (uint8_t)SS_MODE_TCP_ONLY) != 0;
        bool enable_udp = ((uint8_t)p->cfg.mode & (uint8_t)SS_MODE_UDP_ONLY) != 0;

        if (enable_tcp) {
            err = ss_salt_filter_init(&p->salt_filter, 2048, 65'536, now_ms);
            if (err != SS_OK) {
                goto cleanup;
            }
            int fd = bind_listen_socket(p->cfg.listen_addr, p->cfg.listen_port, SOCK_STREAM);
            if (fd < 0) {
                err = SS_ERR_IO;
                goto cleanup;
            }
            p->tcp_listen_w = (ss_io_watcher_t){
                .kind = SS_IO_TCP_LISTEN,
                .fd = fd,
                .owner = p,
            };
            err = ss_epoll_add(&srv, &p->tcp_listen_w, EPOLLIN);
            if (err != SS_OK) {
                goto cleanup;
            }
        }

        if (enable_udp) {
            err = ss_udp_port_init(p);
            if (err != SS_OK) {
                goto cleanup;
            }
            int fd = bind_listen_socket(p->cfg.listen_addr, p->cfg.listen_port, SOCK_DGRAM);
            if (fd < 0) {
                err = SS_ERR_IO;
                goto cleanup;
            }
            p->udp_listen_w = (ss_io_watcher_t){
                .kind = SS_IO_UDP_LISTEN,
                .fd = fd,
                .owner = p,
            };
            err = ss_epoll_add(&srv, &p->udp_listen_w, EPOLLIN);
            if (err != SS_OK) {
                goto cleanup;
            }
        }

        SS_LOGI("listening on [%s]:%u method=%s mode=%s",
                p->cfg.listen_addr, (unsigned)p->cfg.listen_port,
                ss_cipher_name(p->cfg.cipher), mode_name(p->cfg.mode));
    }

    err = drop_privileges(cfg);
    if (err != SS_OK) {
        goto cleanup;
    }

    SS_LOGI("ss2022-server started (%zu port(s), dns_threads=%u, max_conns=%u, max_udp=%u)",
            srv.port_count, cfg->dns_threads, cfg->max_connections, cfg->max_udp_sessions);

    struct epoll_event events[SS_MAX_EPOLL_EVENTS];
    while (srv.running) {
        int nfds = epoll_wait(srv.epfd, events, SS_MAX_EPOLL_EVENTS, -1);
        if (nfds < 0) {
            if (errno == EINTR) {
                continue;
            }
            SS_LOGE("epoll_wait failed: %s", strerror(errno));
            err = SS_ERR_IO;
            break;
        }

        for (int i = 0; i < nfds; ++i) {
            ss_io_watcher_t *w = events[i].data.ptr;
            if (w == nullptr || w->dead) {
                continue;
            }
            uint32_t ev = events[i].events;

            switch (w->kind) {
                case SS_IO_SIGNAL: {
                    struct signalfd_siginfo si = {};
                    ssize_t n = read(w->fd, &si, sizeof(si));
                    if (n == (ssize_t)sizeof(si)) {
                        SS_LOGI("received signal %u, shutting down gracefully", si.ssi_signo);
                        srv.running = false;
                    }
                    break;
                }
                case SS_IO_TIMER: {
                    uint64_t ticks = 0;
                    ssize_t ignored = read(w->fd, &ticks, sizeof(ticks));
                    (void)ignored;
                    uint64_t tick_ms = ss_monotonic_ms();
                    for (size_t p = 0; p < srv.port_count; ++p) {
                        ss_salt_filter_tick(&srv.ports[p].salt_filter, tick_ms);
                    }
                    ss_tcp_sweep_timeouts(&srv, tick_ms);
                    ss_udp_sweep_timeouts(&srv, tick_ms);
                    break;
                }
                case SS_IO_DNS: {
                    ss_dns_result_t *res = ss_dns_poll_results(srv.dns);
                    while (res != nullptr) {
                        ss_dns_result_t *next = res->next;
                        if (res->kind == SS_DNS_TCP) {
                            ss_tcp_dns_done(&srv, res);
                        } else if (res->kind == SS_DNS_UDP) {
                            ss_udp_dns_done(&srv, res);
                        }
                        ss_dns_result_free(res);
                        res = next;
                    }
                    break;
                }
                case SS_IO_TCP_LISTEN:
                    ss_tcp_accept_cb((ss_port_ctx_t *)w->owner);
                    break;
                case SS_IO_UDP_LISTEN:
                    ss_udp_listen_event((ss_port_ctx_t *)w->owner);
                    break;
                case SS_IO_TCP_CLIENT:
                    ss_tcp_client_event((ss_tcp_conn_t *)w->owner, ev);
                    break;
                case SS_IO_TCP_REMOTE:
                    ss_tcp_remote_event((ss_tcp_conn_t *)w->owner, ev);
                    break;
                case SS_IO_UDP_REMOTE:
                    ss_udp_remote_event((ss_udp_session_t *)w->owner);
                    break;
            }
        }

        ss_tcp_free_dead(&srv);
        ss_udp_free_dead(&srv);
    }

cleanup:
    while (srv.tcp_head != nullptr) {
        ss_tcp_close(srv.tcp_head);
    }
    ss_tcp_free_dead(&srv);

    if (srv.ports != nullptr) {
        for (size_t i = 0; i < srv.port_count; ++i) {
            ss_port_ctx_t *p = &srv.ports[i];
            ss_epoll_del_and_close(&srv, &p->tcp_listen_w);
            ss_epoll_del_and_close(&srv, &p->udp_listen_w);
            ss_salt_filter_free(&p->salt_filter);
            ss_udp_port_free(p);
            ss_memzero(&p->cfg, sizeof(p->cfg));
        }
        free(srv.ports);
    }
    ss_udp_free_dead(&srv);

    if (srv.dns != nullptr) {
        if (srv.dns_w.fd >= 0) {
            (void)epoll_ctl(srv.epfd, EPOLL_CTL_DEL, srv.dns_w.fd, nullptr);
            srv.dns_w.fd = -1;
        }
        ss_dns_pool_destroy(srv.dns);
    }
    ss_epoll_del_and_close(&srv, &srv.timer_w);
    ss_epoll_del_and_close(&srv, &srv.sig_w);
    if (srv.epfd >= 0) {
        close(srv.epfd);
    }
    return err;
}
#else
ss_err_t ss_server_run(const ss_config_t *cfg) {
    (void)cfg;
    SS_LOGE("ss2022-server epoll backend requires Linux (Debian 13 x86_64)");
    return SS_ERR_UNSUPPORTED;
}
#endif /* __linux__ */
