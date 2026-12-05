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

static bool is_virtual_ifname(const char *ifn) {
    if (ifn == nullptr || ifn[0] == '\0') {
        return true;
    }
    static const char *const prefixes[] = {
        "utun", "tun", "tap", "lo", "ppp", "ipsec", "gif", "stf", "awdl", "llw", "anpi",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
        size_t plen = strlen(prefixes[i]);
        if (strncmp(ifn, prefixes[i], plen) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_usable_gateway(bool ipv6, const char *gw) {
    if (gw == nullptr || gw[0] == '\0') {
        return false;
    }
    if (strncmp(gw, "link#", 5) == 0 || strcmp(gw, "localhost") == 0 ||
        strcmp(gw, "127.0.0.1") == 0 || strcmp(gw, "::1") == 0) {
        return false;
    }
    if (!ipv6) {
        struct in_addr a4;
        return inet_pton(AF_INET, gw, &a4) == 1;
    }
    const char *pct = strchr(gw, '%');
    if (pct != nullptr) {
        if (pct == gw || pct[1] == '\0') {
            return false;
        }
        size_t ip_len = (size_t)(pct - gw);
        if (ip_len >= INET6_ADDRSTRLEN) {
            return false;
        }
        char base[INET6_ADDRSTRLEN];
        memcpy(base, gw, ip_len);
        base[ip_len] = '\0';
        struct in6_addr a6;
        return inet_pton(AF_INET6, base, &a6) == 1;
    }
    struct in6_addr a6;
    return inet_pton(AF_INET6, gw, &a6) == 1;
}

static int run_cmd_capture(char *const argv[], char *buf, size_t buf_cap) {
    if (buf == nullptr || buf_cap == 0) {
        return -1;
    }
    buf[0] = '\0';

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &actions, nullptr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc != 0) {
        close(pipefd[0]);
        return -1;
    }

    size_t total = 0;
    while (total + 1 < buf_cap) {
        ssize_t n = read(pipefd[0], buf + total, buf_cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }
    return -1;
}

static void parse_route_get_output(const char *output,
                                   char *ifname_out, size_t ifname_cap,
                                   char *gw_out, size_t gw_cap) {
    if (ifname_out != nullptr && ifname_cap > 0) ifname_out[0] = '\0';
    if (gw_out != nullptr && gw_cap > 0) gw_out[0] = '\0';
    if (output == nullptr) {
        return;
    }

    const char *p = output;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t line_len = (eol != nullptr) ? (size_t)(eol - p) : strlen(p);
        const char *line = p;
        p = (eol != nullptr) ? (eol + 1) : (p + line_len);

        while (line_len > 0 && (*line == ' ' || *line == '\t')) {
            line++;
            line_len--;
        }
        while (line_len > 0 && (line[line_len - 1] == '\r' ||
                                line[line_len - 1] == ' ' ||
                                line[line_len - 1] == '\t')) {
            line_len--;
        }

        if (line_len >= 10 && strncmp(line, "interface:", 10) == 0 &&
            ifname_out != nullptr && ifname_cap > 0) {
            const char *v = line + 10;
            size_t rem = line_len - 10;
            while (rem > 0 && (*v == ' ' || *v == '\t')) {
                v++;
                rem--;
            }
            size_t tlen = 0;
            while (tlen < rem && v[tlen] != ' ' && v[tlen] != '\t') {
                tlen++;
            }
            if (tlen >= ifname_cap) tlen = ifname_cap - 1;
            memcpy(ifname_out, v, tlen);
            ifname_out[tlen] = '\0';
        } else if (line_len >= 8 && strncmp(line, "gateway:", 8) == 0 &&
                   gw_out != nullptr && gw_cap > 0) {
            const char *v = line + 8;
            size_t rem = line_len - 8;
            while (rem > 0 && (*v == ' ' || *v == '\t')) {
                v++;
                rem--;
            }
            size_t tlen = 0;
            while (tlen < rem && v[tlen] != ' ' && v[tlen] != '\t') {
                tlen++;
            }
            if (tlen >= gw_cap) tlen = gw_cap - 1;
            memcpy(gw_out, v, tlen);
            gw_out[tlen] = '\0';
        }
    }
}

static bool query_route_get(bool ipv6, const char *ifscope,
                            char *ifn_out, size_t ifn_cap,
                            char *gw_out, size_t gw_cap) {
    char *argv[10];
    size_t argc = 0;
    argv[argc++] = (char *)"/sbin/route";
    argv[argc++] = (char *)"-n";
    argv[argc++] = (char *)"get";
    if (ipv6) {
        argv[argc++] = (char *)"-inet6";
    }
    if (ifscope != nullptr && ifscope[0] != '\0') {
        argv[argc++] = (char *)"-ifscope";
        argv[argc++] = (char *)ifscope;
    }
    argv[argc++] = (char *)"default";
    argv[argc] = nullptr;

    char buf[2048];
    if (run_cmd_capture(argv, buf, sizeof(buf)) != 0) {
        return false;
    }
    parse_route_get_output(buf, ifn_out, ifn_cap, gw_out, gw_cap);
    return true;
}

static size_t next_ws_token(const char *s, size_t len, size_t *pos,
                            char *out, size_t out_cap) {
    size_t i = *pos;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r')) {
        i++;
    }
    size_t start = i;
    while (i < len && s[i] != ' ' && s[i] != '\t' && s[i] != '\r') {
        i++;
    }
    *pos = i;
    size_t tok_len = i - start;
    if (tok_len == 0) {
        if (out_cap > 0) out[0] = '\0';
        return 0;
    }
    size_t cp = (tok_len < out_cap) ? tok_len : (out_cap - 1);
    memcpy(out, s + start, cp);
    out[cp] = '\0';
    return tok_len;
}

bool ss_utun_parse_netstat_default(const char *netstat_output,
                                   bool ipv6,
                                   const char *preferred_if,
                                   char *ifname_out, size_t ifname_cap,
                                   char *gw_out, size_t gw_cap) {
    if (ifname_out != nullptr && ifname_cap > 0) ifname_out[0] = '\0';
    if (gw_out != nullptr && gw_cap > 0) gw_out[0] = '\0';
    if (netstat_output == nullptr) {
        return false;
    }

    const bool has_pref = (preferred_if != nullptr && preferred_if[0] != '\0');
    const char *p = netstat_output;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t line_len = (eol != nullptr) ? (size_t)(eol - p) : strlen(p);
        const char *line = p;
        p = (eol != nullptr) ? (eol + 1) : (p + line_len);

        size_t pos = 0;
        char dest[64] = {};
        char gw[64] = {};
        char flags[32] = {};
        char netif[32] = {};
        if (next_ws_token(line, line_len, &pos, dest, sizeof(dest)) == 0 ||
            next_ws_token(line, line_len, &pos, gw, sizeof(gw)) == 0 ||
            next_ws_token(line, line_len, &pos, flags, sizeof(flags)) == 0 ||
            next_ws_token(line, line_len, &pos, netif, sizeof(netif)) == 0) {
            continue;
        }

        if (strcmp(dest, "default") != 0) {
            continue;
        }
        if (strchr(flags, 'U') == nullptr) {
            continue;
        }
        if (!is_usable_gateway(ipv6, gw)) {
            continue;
        }
        if (has_pref) {
            if (strcmp(netif, preferred_if) != 0) {
                continue;
            }
        } else {
            if (is_virtual_ifname(netif)) {
                continue;
            }
        }

        if (ifname_out != nullptr && ifname_cap > 0) {
            snprintf(ifname_out, ifname_cap, "%s", netif);
        }
        if (gw_out != nullptr && gw_cap > 0) {
            snprintf(gw_out, gw_cap, "%s", gw);
        }
        return true;
    }
    return false;
}

static bool scan_netstat_default(bool ipv6, const char *preferred_if,
                                 char *ifname_out, size_t ifname_cap,
                                 char *gw_out, size_t gw_cap) {
    static constexpr size_t NETSTAT_BUF_CAP = 65536;
    char *buf = malloc(NETSTAT_BUF_CAP);
    if (buf == nullptr) {
        return false;
    }
    char *argv[] = {
        (char *)"/usr/sbin/netstat",
        (char *)"-rn",
        (char *)"-f",
        (char *)(ipv6 ? "inet6" : "inet"),
        nullptr,
    };
    bool ok = false;
    if (run_cmd_capture(argv, buf, NETSTAT_BUF_CAP) == 0) {
        ok = ss_utun_parse_netstat_default(buf, ipv6, preferred_if,
                                           ifname_out, ifname_cap,
                                           gw_out, gw_cap);
    }
    free(buf);
    return ok;
}

ss_err_t ss_utun_detect_default_route(bool ipv6,
                                      const char *preferred_if,
                                      char *ifname_out, size_t ifname_cap,
                                      char *gw_out, size_t gw_cap,
                                      unsigned int *ifindex_out) {
    if (ifname_out != nullptr && ifname_cap > 0) ifname_out[0] = '\0';
    if (gw_out != nullptr && gw_cap > 0) gw_out[0] = '\0';
    if (ifindex_out != nullptr) *ifindex_out = 0;

    char det_if[32] = {};
    char det_gw[64] = {};

    if (preferred_if != nullptr && preferred_if[0] != '\0') {
        char q_if[32] = {};
        (void)query_route_get(ipv6, preferred_if, q_if, sizeof(q_if), det_gw, sizeof(det_gw));
        if (!is_usable_gateway(ipv6, det_gw)) {
            det_gw[0] = '\0';
            (void)scan_netstat_default(ipv6, preferred_if, q_if, sizeof(q_if), det_gw, sizeof(det_gw));
        }
        snprintf(det_if, sizeof(det_if), "%s", (q_if[0] != '\0') ? q_if : preferred_if);
    } else {
        (void)query_route_get(ipv6, nullptr, det_if, sizeof(det_if), det_gw, sizeof(det_gw));
        if (is_virtual_ifname(det_if) || !is_usable_gateway(ipv6, det_gw)) {
            char phys_if[32] = {};
            char phys_gw[64] = {};
            if (scan_netstat_default(ipv6, nullptr, phys_if, sizeof(phys_if), phys_gw, sizeof(phys_gw))) {
                if (det_if[0] != '\0') {
                    SS_LOGW("default %s route uses '%s' (%s); falling back to physical interface '%s' (gw=%s)",
                            ipv6 ? "IPv6" : "IPv4",
                            det_if,
                            is_usable_gateway(ipv6, det_gw) ? det_gw : "no gateway",
                            phys_if, phys_gw);
                }
                snprintf(det_if, sizeof(det_if), "%s", phys_if);
                snprintf(det_gw, sizeof(det_gw), "%s", phys_gw);
            } else if (is_virtual_ifname(det_if)) {
                SS_LOGW("default %s route uses virtual interface '%s' and no physical gateway was found; "
                        "set 'bind_interface' and 'tun.bypass_gateway' in config if bypass routes are needed",
                        ipv6 ? "IPv6" : "IPv4", det_if);
            }
        }
    }

    if (ifname_out != nullptr && ifname_cap > 0) {
        snprintf(ifname_out, ifname_cap, "%s", det_if);
    }
    if (gw_out != nullptr && gw_cap > 0) {
        snprintf(gw_out, gw_cap, "%s", det_gw);
    }
    if (det_if[0] != '\0' && ifindex_out != nullptr) {
        *ifindex_out = if_nametoindex(det_if);
    }
    return (det_if[0] != '\0' || is_usable_gateway(ipv6, det_gw)) ? SS_OK : SS_ERR_IO;
}

static int run_bypass_route(const char *action, const char *cidr,
                            const char *gw4, const char *gw6) {
    if (cidr == nullptr || cidr[0] == '\0') {
        return -1;
    }
    char target[48];
    snprintf(target, sizeof(target), "%s", cidr);
    size_t len = strlen(target);

    if (strchr(target, ':') != nullptr) {
        if (gw6 == nullptr || gw6[0] == '\0') {
            return -2;
        }
        bool is_host = false;
        if (len > 4 && strcmp(target + len - 4, "/128") == 0) {
            target[len - 4] = '\0';
            is_host = true;
        } else if (strchr(target, '/') == nullptr) {
            is_host = true;
        }
        char *argv[] = {
            (char *)"/sbin/route", (char *)"-n", (char *)action,
            (char *)"-inet6",
            (char *)(is_host ? "-host" : "-net"),
            target, (char *)gw6, nullptr,
        };
        return run_cmd_argv(argv);
    }

    if (gw4 == nullptr || gw4[0] == '\0') {
        return -2;
    }
    bool is_host = false;
    if (len > 3 && strcmp(target + len - 3, "/32") == 0) {
        target[len - 3] = '\0';
        is_host = true;
    } else if (strchr(target, '/') == nullptr) {
        is_host = true;
    }
    char *argv[] = {
        (char *)"/sbin/route", (char *)"-n", (char *)action,
        (char *)(is_host ? "-host" : "-net"),
        target, (char *)gw4, nullptr,
    };
    return run_cmd_argv(argv);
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

    /* 2. Add IPv4/IPv6 bypass CIDRs via physical gateways */
    tun->bypass_cidr_count = 0;
    size_t skipped_no_gw = 0;
    size_t failed_bp = 0;
    if (bypass_cidrs != nullptr) {
        for (size_t i = 0; i < bypass_count && i < SS_MAX_BYPASS_CIDRS; ++i) {
            if (strncmp(bypass_cidrs[i], "127.", 4) == 0 ||
                strcmp(bypass_cidrs[i], "::1") == 0 ||
                strcmp(bypass_cidrs[i], "::1/128") == 0) {
                continue;
            }
            int rc = run_bypass_route("add", bypass_cidrs[i], tun->orig_gw4, tun->orig_gw6);
            if (rc == 0) {
                snprintf(tun->bypass_cidrs[tun->bypass_cidr_count],
                         sizeof(tun->bypass_cidrs[0]), "%s", bypass_cidrs[i]);
                tun->bypass_cidr_count++;
            } else if (rc == -2) {
                skipped_no_gw++;
            } else {
                failed_bp++;
                SS_LOGW("failed to add bypass route '%s' (rc=%d)", bypass_cidrs[i], rc);
            }
        }
    }
    if (skipped_no_gw > 0) {
        SS_LOGW("skipped %zu bypass_cidrs entries because no physical gateway was available "
                "(set 'tun.bypass_gateway' / 'tun.bypass_gateway6' if needed)", skipped_no_gw);
    }
    if (tun->bypass_cidr_count > 0 || failed_bp > 0) {
        SS_LOGI("installed %zu bypass route(s) (gw4=%s, gw6=%s, failed=%zu)",
                tun->bypass_cidr_count,
                tun->orig_gw4[0] != '\0' ? tun->orig_gw4 : "none",
                tun->orig_gw6[0] != '\0' ? tun->orig_gw6 : "none",
                failed_bp);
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
    for (size_t i = 0; i < tun->bypass_cidr_count; ++i) {
        (void)run_bypass_route("delete", tun->bypass_cidrs[i], tun->orig_gw4, tun->orig_gw6);
    }
    tun->bypass_cidr_count = 0;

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
