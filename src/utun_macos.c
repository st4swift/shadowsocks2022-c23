#include "ss2022/utun.h"
#include "ss2022/log.h"

#ifdef __APPLE__
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int run_cmd_argv(char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], nullptr, nullptr, argv, environ);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

static void tune_utun_buffers(int fd) {
    static constexpr int sizes[] = {2 * 1024 * 1024, 1024 * 1024, 512 * 1024, 256 * 1024};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        int sz = sizes[i];
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0) {
            break;
        }
    }
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        int sz = sizes[i];
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) == 0) {
            break;
        }
    }
}

ss_err_t ss_utun_open(const char *requested_name, ss_utun_t *out) {
    if (out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = (ss_utun_t){.fd = -1, .mtu = 1360};

    uint32_t unit = 0; /* 0 = kernel auto-assign next free utunN */
    if (requested_name != nullptr && strncmp(requested_name, "utun", 4) == 0 &&
        requested_name[4] != '\0') {
        char *endp = nullptr;
        unsigned long n = strtoul(requested_name + 4, &endp, 10);
        if (endp != requested_name + 4 && *endp == '\0' && n < 255UL) {
            unit = (uint32_t)(n + 1UL);
        } else {
            return SS_ERR_INVALID_ARG;
        }
    }

    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) {
        SS_LOGE("utun socket(PF_SYSTEM) failed: %s (are you running with sudo?)", strerror(errno));
        return SS_ERR_IO;
    }

    struct ctl_info ci = {};
    snprintf(ci.ctl_name, sizeof(ci.ctl_name), "%s", UTUN_CONTROL_NAME);
    if (ioctl(fd, CTLIOCGINFO, &ci) != 0) {
        SS_LOGE("utun ioctl(CTLIOCGINFO) failed: %s", strerror(errno));
        close(fd);
        return SS_ERR_IO;
    }

    struct sockaddr_ctl sc = {
        .sc_len = sizeof(sc),
        .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL,
        .sc_id = ci.ctl_id,
        .sc_unit = unit,
    };

    if (connect(fd, (const struct sockaddr *)&sc, sizeof(sc)) != 0) {
        SS_LOGE("utun connect failed: %s (root privileges required for macOS utun)", strerror(errno));
        close(fd);
        return SS_ERR_IO;
    }

    socklen_t ifn_len = (socklen_t)sizeof(out->ifname);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, out->ifname, &ifn_len) != 0) {
        SS_LOGE("utun getsockopt(UTUN_OPT_IFNAME) failed: %s", strerror(errno));
        close(fd);
        return SS_ERR_IO;
    }
    out->ifname[sizeof(out->ifname) - 1] = '\0';

    tune_utun_buffers(fd);

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        close(fd);
        return SS_ERR_IO;
    }

    out->fd = fd;
    return SS_OK;
}

ss_err_t ss_utun_configure(ss_utun_t *tun,
                           const char *local_ip4,
                           const char *peer_ip4,
                           const char *netmask4,
                           const char *local_ip6,
                           uint8_t prefix6,
                           uint16_t mtu) {
    if (tun == nullptr || tun->fd < 0 || local_ip4 == nullptr ||
        peer_ip4 == nullptr || netmask4 == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    char mtu_str[16];
    snprintf(mtu_str, sizeof(mtu_str), "%u", (unsigned)mtu);

    char *argv[] = {
        (char *)"/sbin/ifconfig",
        tun->ifname,
        (char *)"inet",
        (char *)local_ip4,
        (char *)peer_ip4,
        (char *)"netmask",
        (char *)netmask4,
        (char *)"mtu",
        mtu_str,
        (char *)"up",
        nullptr,
    };
    if (run_cmd_argv(argv) != 0) {
        SS_LOGE("failed to configure IPv4 on %s via ifconfig", tun->ifname);
        return SS_ERR_IO;
    }

    if (local_ip6 != nullptr && local_ip6[0] != '\0') {
        char pref_str[16];
        snprintf(pref_str, sizeof(pref_str), "%u", (unsigned)(prefix6 > 0 ? prefix6 : 64));
        char *argv6[] = {
            (char *)"/sbin/ifconfig",
            tun->ifname,
            (char *)"inet6",
            (char *)local_ip6,
            (char *)"prefixlen",
            pref_str,
            (char *)"up",
            nullptr,
        };
        if (run_cmd_argv(argv6) != 0) {
            SS_LOGW("failed to configure IPv6 (%s/%s) on %s", local_ip6, pref_str, tun->ifname);
        }
    }

    tun->mtu = mtu;
    return SS_OK;
}

ss_err_t ss_utun_detect_default_route(bool ipv6,
                                      char *ifname_out, size_t ifname_cap,
                                      char *gw_out, size_t gw_cap,
                                      unsigned int *ifindex_out) {
    if (ifname_out != nullptr && ifname_cap > 0) ifname_out[0] = '\0';
    if (gw_out != nullptr && gw_cap > 0) gw_out[0] = '\0';
    if (ifindex_out != nullptr) *ifindex_out = 0;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return SS_ERR_IO;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    char *argv_v4[] = {
        (char *)"/sbin/route", (char *)"-n", (char *)"get", (char *)"default", nullptr,
    };
    char *argv_v6[] = {
        (char *)"/sbin/route", (char *)"-n", (char *)"get", (char *)"-inet6", (char *)"default", nullptr,
    };
    char *const *argv = ipv6 ? argv_v6 : argv_v4;

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &actions, nullptr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc != 0) {
        close(pipefd[0]);
        return SS_ERR_IO;
    }

    char buf[2048] = {};
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(pipefd[0], buf + total, sizeof(buf) - 1 - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    close(pipefd[0]);
    int status = 0;
    (void)waitpid(pid, &status, 0);

    char *saveptr = nullptr;
    for (char *line = strtok_r(buf, "\n", &saveptr);
         line != nullptr;
         line = strtok_r(nullptr, "\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') line++;
        if (strncmp(line, "interface:", 10) == 0 && ifname_out != nullptr) {
            char *v = line + 10;
            while (*v == ' ' || *v == '\t') v++;
            char *e = v;
            while (*e != '\0' && *e != ' ' && *e != '\t' && *e != '\r') e++;
            *e = '\0';
            snprintf(ifname_out, ifname_cap, "%s", v);
        } else if (strncmp(line, "gateway:", 8) == 0 && gw_out != nullptr) {
            char *v = line + 8;
            while (*v == ' ' || *v == '\t') v++;
            char *e = v;
            while (*e != '\0' && *e != ' ' && *e != '\t' && *e != '\r') e++;
            *e = '\0';
            snprintf(gw_out, gw_cap, "%s", v);
        }
    }

    if (ifname_out != nullptr && ifname_out[0] != '\0' && ifindex_out != nullptr) {
        *ifindex_out = if_nametoindex(ifname_out);
    }
    return (ifname_out != nullptr && ifname_out[0] != '\0') ? SS_OK : SS_ERR_IO;
}

ss_err_t ss_utun_setup_routes(ss_utun_t *tun,
                              const char *server_ip,
                              const char *orig_gw4,
                              const char *orig_gw6,
                              bool enable_ipv6,
                              const char (*bypass_cidrs)[48],
                              size_t bypass_count) {
    if (tun == nullptr || tun->fd < 0) {
        return SS_ERR_INVALID_ARG;
    }

    if (orig_gw4 != nullptr && orig_gw4[0] != '\0') {
        snprintf(tun->orig_gw4, sizeof(tun->orig_gw4), "%s", orig_gw4);
    }
    if (orig_gw6 != nullptr && orig_gw6[0] != '\0') {
        snprintf(tun->orig_gw6, sizeof(tun->orig_gw6), "%s", orig_gw6);
    }

    /* 1. Pin Shadowsocks server host route (IPv4 or IPv6) to original gateway */
    struct in_addr srv_a4 = {};
    struct in6_addr srv_a6 = {};
    if (server_ip != nullptr && inet_pton(AF_INET, server_ip, &srv_a4) == 1 &&
        tun->orig_gw4[0] != '\0') {
        snprintf(tun->server_ip4, sizeof(tun->server_ip4), "%s", server_ip);
        char *add_srv4[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"add",
            (char *)"-host", tun->server_ip4, tun->orig_gw4, nullptr,
        };
        (void)run_cmd_argv(add_srv4);
    } else if (server_ip != nullptr && inet_pton(AF_INET6, server_ip, &srv_a6) == 1 &&
               tun->orig_gw6[0] != '\0') {
        snprintf(tun->server_ip6, sizeof(tun->server_ip6), "%s", server_ip);
        char *add_srv6[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"add",
            (char *)"-inet6", (char *)"-host", tun->server_ip6, tun->orig_gw6, nullptr,
        };
        (void)run_cmd_argv(add_srv6);
    }

    /* 2. Add IPv4 bypass CIDRs via original IPv4 gateway */
    tun->bypass_cidr_count = 0;
    if (bypass_cidrs != nullptr && tun->orig_gw4[0] != '\0') {
        for (size_t i = 0; i < bypass_count && i < SS_MAX_BYPASS_CIDRS; ++i) {
            if (strncmp(bypass_cidrs[i], "127.", 4) == 0) {
                continue;
            }
            snprintf(tun->bypass_cidrs[tun->bypass_cidr_count],
                     sizeof(tun->bypass_cidrs[0]), "%s", bypass_cidrs[i]);
            char *add_bp[] = {
                (char *)"/sbin/route", (char *)"-n", (char *)"add",
                (char *)"-net", tun->bypass_cidrs[tun->bypass_cidr_count],
                tun->orig_gw4, nullptr,
            };
            (void)run_cmd_argv(add_bp);
            tun->bypass_cidr_count++;
        }
    }

    /* 3. IPv4 split-default routes 0.0.0.0/1 and 128.0.0.0/1 into utun */
    char *r1[] = {
        (char *)"/sbin/route", (char *)"-n", (char *)"add",
        (char *)"-net", (char *)"0.0.0.0/1", (char *)"-interface", tun->ifname, nullptr,
    };
    char *r2[] = {
        (char *)"/sbin/route", (char *)"-n", (char *)"add",
        (char *)"-net", (char *)"128.0.0.0/1", (char *)"-interface", tun->ifname, nullptr,
    };
    if (run_cmd_argv(r1) != 0 || run_cmd_argv(r2) != 0) {
        SS_LOGW("failed to install IPv4 split-default routes on %s; rolling back", tun->ifname);
        tun->routes_v4_installed = true;
        ss_utun_teardown_routes(tun);
        return SS_ERR_IO;
    }
    tun->routes_v4_installed = true;

    /* 4. IPv6 split-default routes ::/1 and 8000::/1 into utun (prevents Happy Eyeballs IPv6 bypass!) */
    if (enable_ipv6) {
        char *r6_1[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"add", (char *)"-inet6",
            (char *)"-net", (char *)"::/1", (char *)"-interface", tun->ifname, nullptr,
        };
        char *r6_2[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"add", (char *)"-inet6",
            (char *)"-net", (char *)"8000::/1", (char *)"-interface", tun->ifname, nullptr,
        };
        if (run_cmd_argv(r6_1) == 0 && run_cmd_argv(r6_2) == 0) {
            tun->routes_v6_installed = true;
            SS_LOGI("installed IPv6 split-default routes (::/1, 8000::/1) -> %s (bypass gw6=%s)",
                    tun->ifname, tun->orig_gw6[0] != '\0' ? tun->orig_gw6 : "none");
        } else {
            SS_LOGW("could not install IPv6 split-default routes on %s (continuing IPv4-only)", tun->ifname);
        }
    }

    SS_LOGI("installed IPv4 split-default routes (0.0.0.0/1, 128.0.0.0/1) -> %s (bypass gw4=%s)",
            tun->ifname, tun->orig_gw4[0] != '\0' ? tun->orig_gw4 : "none");
    return SS_OK;
}

void ss_utun_teardown_routes(ss_utun_t *tun) {
    if (tun == nullptr) {
        return;
    }
    if (tun->routes_v6_installed) {
        char *d6_1[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"delete", (char *)"-inet6",
            (char *)"-net", (char *)"::/1", (char *)"-interface", tun->ifname, nullptr,
        };
        char *d6_2[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"delete", (char *)"-inet6",
            (char *)"-net", (char *)"8000::/1", (char *)"-interface", tun->ifname, nullptr,
        };
        (void)run_cmd_argv(d6_1);
        (void)run_cmd_argv(d6_2);
        tun->routes_v6_installed = false;
    }
    if (tun->server_ip6[0] != '\0' && tun->orig_gw6[0] != '\0') {
        char *dsrv6[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"delete",
            (char *)"-inet6", (char *)"-host", tun->server_ip6, tun->orig_gw6, nullptr,
        };
        (void)run_cmd_argv(dsrv6);
        tun->server_ip6[0] = '\0';
    }
    if (tun->routes_v4_installed) {
        char *d1[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"delete",
            (char *)"-net", (char *)"0.0.0.0/1", (char *)"-interface", tun->ifname, nullptr,
        };
        char *d2[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)"delete",
            (char *)"-net", (char *)"128.0.0.0/1", (char *)"-interface", tun->ifname, nullptr,
        };
        (void)run_cmd_argv(d1);
        (void)run_cmd_argv(d2);

        for (size_t i = 0; i < tun->bypass_cidr_count; ++i) {
            char *dbp[] = {
                (char *)"/sbin/route", (char *)"-n", (char *)"delete",
                (char *)"-net", tun->bypass_cidrs[i], tun->orig_gw4, nullptr,
            };
            (void)run_cmd_argv(dbp);
        }
        if (tun->server_ip4[0] != '\0' && tun->orig_gw4[0] != '\0') {
            char *dsrv[] = {
                (char *)"/sbin/route", (char *)"-n", (char *)"delete",
                (char *)"-host", tun->server_ip4, tun->orig_gw4, nullptr,
            };
            (void)run_cmd_argv(dsrv);
        }
        tun->routes_v4_installed = false;
        SS_LOGI("restored macOS routes for %s", tun->ifname);
    }
}

void ss_utun_close(ss_utun_t *tun) {
    if (tun == nullptr) {
        return;
    }
    ss_utun_teardown_routes(tun);
    if (tun->fd >= 0) {
        close(tun->fd);
        tun->fd = -1;
    }
}

ss_err_t ss_utun_read(int fd, uint8_t *ip_pkt, size_t cap, size_t *out_len) {
    if (fd < 0 || ip_pkt == nullptr || out_len == nullptr || cap == 0) {
        return SS_ERR_INVALID_ARG;
    }
    uint32_t af_hdr = 0;
    struct iovec iov[2] = {
        {.iov_base = &af_hdr, .iov_len = sizeof(af_hdr)},
        {.iov_base = ip_pkt,  .iov_len = cap},
    };
    ssize_t n = readv(fd, iov, 2);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return SS_ERR_AGAIN;
        }
        return SS_ERR_IO;
    }
    if ((size_t)n <= sizeof(af_hdr)) {
        return SS_ERR_AGAIN;
    }
    *out_len = (size_t)n - sizeof(af_hdr);
    return SS_OK;
}

ss_err_t ss_utun_write(int fd, const uint8_t *ip_pkt, size_t len) {
    if (fd < 0 || ip_pkt == nullptr || len < 1) {
        return SS_ERR_INVALID_ARG;
    }
    uint8_t ver = (uint8_t)(ip_pkt[0] >> 4U);
    uint32_t af_hdr = htonl((ver == 6U) ? (uint32_t)AF_INET6 : (uint32_t)AF_INET);
    struct iovec iov[2] = {
        {.iov_base = &af_hdr,         .iov_len = sizeof(af_hdr)},
        {.iov_base = (void *)ip_pkt,  .iov_len = len},
    };
    ssize_t n = writev(fd, iov, 2);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            return SS_ERR_AGAIN;
        }
        return SS_ERR_IO;
    }
    return SS_OK;
}

ss_err_t ss_macos_bind_socket_if(int fd, int family, unsigned int ifindex) {
    if (ifindex == 0) {
        return SS_OK;
    }
    if (family == AF_INET) {
        if (setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0) {
            SS_LOGW("setsockopt(IP_BOUND_IF=%u) failed: %s", ifindex, strerror(errno));
            return SS_ERR_IO;
        }
        return SS_OK;
    }
    if (family == AF_INET6) {
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifindex, sizeof(ifindex)) != 0) {
            SS_LOGW("setsockopt(IPV6_BOUND_IF=%u) failed: %s", ifindex, strerror(errno));
            return SS_ERR_IO;
        }
        return SS_OK;
    }
    return SS_OK;
}
#endif /* __APPLE__ */
