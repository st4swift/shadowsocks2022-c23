#include "ss2022/client_config.h"
#include "ss2022/base64.h"
#include "ss2022/json.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void ccfg_err(char *buf, size_t cap, const char *msg) {
    if (buf != nullptr && cap > 0) {
        snprintf(buf, cap, "%s", msg);
    }
}

static bool valid_ipv4(const char *s) {
    struct in_addr a4;
    return inet_pton(AF_INET, s, &a4) == 1;
}

static bool valid_ip(const char *s) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, s, &a4) == 1 || inet_pton(AF_INET6, s, &a6) == 1;
}

static bool valid_ipv6_gw(const char *s) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            return false;
        }
    }
    const char *pct = strchr(s, '%');
    if (pct != nullptr) {
        if (pct == s || pct[1] == '\0') {
            return false;
        }
        size_t ip_len = (size_t)(pct - s);
        if (ip_len >= INET6_ADDRSTRLEN) {
            return false;
        }
        char base[INET6_ADDRSTRLEN];
        memcpy(base, s, ip_len);
        base[ip_len] = '\0';
        struct in6_addr a6;
        return inet_pton(AF_INET6, base, &a6) == 1;
    }
    struct in6_addr a6;
    return inet_pton(AF_INET6, s, &a6) == 1;
}

ss_err_t ss_client_config_load_json(const char *json_text, size_t json_len,
                                    ss_client_config_t *out,
                                    char *err_buf, size_t err_cap) {
    if (json_text == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }

    *out = (ss_client_config_t){
        .log_level = SS_LOG_INFO,
        .tcp_timeout_sec = 300,
        .udp_timeout_sec = 60,
        .max_connections = 2048,
        .max_udp_sessions = 1024,
        .socks5_enabled = true,
        .socks5_port = 1080,
        .tun_enabled = true,
        .tun_ipv6_enabled = true,
        .tun_ipv6_prefix = 64,
        .tun_mtu = 1360,
        .tun_auto_route = true,
    };
    snprintf(out->socks5_addr, sizeof(out->socks5_addr), "127.0.0.1");
    snprintf(out->tun_name, sizeof(out->tun_name), "utun");
    snprintf(out->tun_ipv4, sizeof(out->tun_ipv4), "198.18.0.1");
    snprintf(out->tun_peer_ipv4, sizeof(out->tun_peer_ipv4), "198.18.0.2");
    snprintf(out->tun_netmask, sizeof(out->tun_netmask), "255.255.0.0");
    snprintf(out->tun_ipv6, sizeof(out->tun_ipv6), "fd00:198:18::1");
    snprintf(out->tun_dns_server, sizeof(out->tun_dns_server), "1.1.1.1");

    ss_json_t *root = nullptr;
    ss_err_t err = ss_json_parse(json_text, json_len, &root, err_buf, err_cap);
    if (err != SS_OK) {
        return err;
    }
    if (root->type != SS_JSON_OBJECT) {
        ccfg_err(err_buf, err_cap, "top-level config must be a JSON object");
        goto fail;
    }

    const ss_json_t *j_srv = ss_json_obj_get(root, "server");
    if (j_srv == nullptr || j_srv->type != SS_JSON_STRING ||
        j_srv->str.len == 0 || j_srv->str.len >= sizeof(out->server_host)) {
        ccfg_err(err_buf, err_cap, "missing or invalid 'server' host");
        goto fail;
    }
    memcpy(out->server_host, j_srv->str.ptr, j_srv->str.len + 1);

    const ss_json_t *j_port = ss_json_obj_get(root, "server_port");
    if (j_port == nullptr || j_port->type != SS_JSON_INT ||
        j_port->i < 1 || j_port->i > 65535) {
        ccfg_err(err_buf, err_cap, "'server_port' must be 1..65535");
        goto fail;
    }
    out->server_port = (uint16_t)j_port->i;

    const ss_json_t *j_method = ss_json_obj_get(root, "method");
    if (j_method == nullptr || j_method->type != SS_JSON_STRING) {
        ccfg_err(err_buf, err_cap, "missing or invalid 'method'");
        goto fail;
    }
    out->cipher = ss_cipher_from_name(j_method->str.ptr);
    if (out->cipher == SS_CIPHER_NONE) {
        snprintf(err_buf, err_cap, "unsupported SIP022 cipher: %s", j_method->str.ptr);
        goto fail;
    }

    const ss_json_t *j_pass = ss_json_obj_get(root, "password");
    if (j_pass == nullptr || j_pass->type != SS_JSON_STRING || j_pass->str.len == 0) {
        ccfg_err(err_buf, err_cap, "missing or invalid 'password' (Base64 PSK)");
        goto fail;
    }
    size_t decoded_len = 0;
    err = ss_base64_decode(j_pass->str.ptr, j_pass->str.len,
                           out->psk, sizeof(out->psk), &decoded_len);
    size_t expected = ss_cipher_key_len(out->cipher);
    if (err != SS_OK || decoded_len != expected) {
        snprintf(err_buf, err_cap, "invalid Base64 PSK for %s (expected %zu raw bytes)",
                 ss_cipher_name(out->cipher), expected);
        goto fail;
    }
    out->psk_len = decoded_len;

    const ss_json_t *j_log = ss_json_obj_get(root, "log_level");
    if (j_log != nullptr) {
        if (j_log->type != SS_JSON_STRING || !ss_log_parse_level(j_log->str.ptr, &out->log_level)) {
            ccfg_err(err_buf, err_cap, "'log_level' must be debug/info/warn/error");
            goto fail;
        }
    }

    const ss_json_t *j_to = ss_json_obj_get(root, "timeout");
    if (j_to != nullptr) {
        if (j_to->type != SS_JSON_INT || j_to->i < 5 || j_to->i > 86400) {
            ccfg_err(err_buf, err_cap, "'timeout' must be 5..86400");
            goto fail;
        }
        out->tcp_timeout_sec = (uint32_t)j_to->i;
    }

    const ss_json_t *j_uto = ss_json_obj_get(root, "udp_timeout");
    if (j_uto != nullptr) {
        if (j_uto->type != SS_JSON_INT || j_uto->i < 5 || j_uto->i > 3600) {
            ccfg_err(err_buf, err_cap, "'udp_timeout' must be 5..3600");
            goto fail;
        }
        out->udp_timeout_sec = (uint32_t)j_uto->i;
    }

    const ss_json_t *j_bind = ss_json_obj_get(root, "bind_interface");
    if (j_bind != nullptr) {
        if (j_bind->type != SS_JSON_STRING || j_bind->str.len >= sizeof(out->bind_interface)) {
            ccfg_err(err_buf, err_cap, "invalid 'bind_interface'");
            goto fail;
        }
        memcpy(out->bind_interface, j_bind->str.ptr, j_bind->str.len + 1);
    }

    const ss_json_t *j_socks = ss_json_obj_get(root, "socks5");
    if (j_socks != nullptr) {
        if (j_socks->type != SS_JSON_OBJECT) {
            ccfg_err(err_buf, err_cap, "'socks5' must be a JSON object");
            goto fail;
        }
        const ss_json_t *j_en = ss_json_obj_get(j_socks, "enabled");
        if (j_en != nullptr) {
            if (j_en->type != SS_JSON_BOOL) {
                ccfg_err(err_buf, err_cap, "'socks5.enabled' must be boolean");
                goto fail;
            }
            out->socks5_enabled = j_en->b;
        }
        const ss_json_t *j_la = ss_json_obj_get(j_socks, "listen_addr");
        if (j_la != nullptr) {
            if (j_la->type != SS_JSON_STRING || j_la->str.len == 0 ||
                j_la->str.len >= sizeof(out->socks5_addr) || !valid_ip(j_la->str.ptr)) {
                ccfg_err(err_buf, err_cap, "invalid 'socks5.listen_addr'");
                goto fail;
            }
            memcpy(out->socks5_addr, j_la->str.ptr, j_la->str.len + 1);
        }
        const ss_json_t *j_lp = ss_json_obj_get(j_socks, "listen_port");
        if (j_lp != nullptr) {
            if (j_lp->type != SS_JSON_INT || j_lp->i < 1 || j_lp->i > 65535) {
                ccfg_err(err_buf, err_cap, "'socks5.listen_port' must be 1..65535");
                goto fail;
            }
            out->socks5_port = (uint16_t)j_lp->i;
        }
    }

    const ss_json_t *j_tun = ss_json_obj_get(root, "tun");
    if (j_tun != nullptr) {
        if (j_tun->type != SS_JSON_OBJECT) {
            ccfg_err(err_buf, err_cap, "'tun' must be a JSON object");
            goto fail;
        }
        const ss_json_t *j_en = ss_json_obj_get(j_tun, "enabled");
        if (j_en != nullptr) {
            if (j_en->type != SS_JSON_BOOL) {
                ccfg_err(err_buf, err_cap, "'tun.enabled' must be boolean");
                goto fail;
            }
            out->tun_enabled = j_en->b;
        }
        const ss_json_t *j_en6 = ss_json_obj_get(j_tun, "ipv6_enabled");
        if (j_en6 != nullptr) {
            if (j_en6->type != SS_JSON_BOOL) {
                ccfg_err(err_buf, err_cap, "'tun.ipv6_enabled' must be boolean");
                goto fail;
            }
            out->tun_ipv6_enabled = j_en6->b;
        }
        const ss_json_t *j_ip6 = ss_json_obj_get(j_tun, "ipv6");
        if (j_ip6 != nullptr) {
            struct in6_addr a6;
            if (j_ip6->type != SS_JSON_STRING || j_ip6->str.len >= sizeof(out->tun_ipv6) ||
                inet_pton(AF_INET6, j_ip6->str.ptr, &a6) != 1) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.ipv6'");
                goto fail;
            }
            memcpy(out->tun_ipv6, j_ip6->str.ptr, j_ip6->str.len + 1);
        }
        const ss_json_t *j_name = ss_json_obj_get(j_tun, "name");
        if (j_name != nullptr) {
            if (j_name->type != SS_JSON_STRING || j_name->str.len == 0 ||
                j_name->str.len >= sizeof(out->tun_name)) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.name'");
                goto fail;
            }
            memcpy(out->tun_name, j_name->str.ptr, j_name->str.len + 1);
        }
        const ss_json_t *j_ip = ss_json_obj_get(j_tun, "ipv4");
        if (j_ip != nullptr) {
            if (j_ip->type != SS_JSON_STRING || j_ip->str.len >= sizeof(out->tun_ipv4) ||
                !valid_ipv4(j_ip->str.ptr)) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.ipv4'");
                goto fail;
            }
            memcpy(out->tun_ipv4, j_ip->str.ptr, j_ip->str.len + 1);
        }
        const ss_json_t *j_peer = ss_json_obj_get(j_tun, "peer_ipv4");
        if (j_peer != nullptr) {
            if (j_peer->type != SS_JSON_STRING || j_peer->str.len >= sizeof(out->tun_peer_ipv4) ||
                !valid_ipv4(j_peer->str.ptr)) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.peer_ipv4'");
                goto fail;
            }
            memcpy(out->tun_peer_ipv4, j_peer->str.ptr, j_peer->str.len + 1);
        }
        const ss_json_t *j_mask = ss_json_obj_get(j_tun, "netmask");
        if (j_mask != nullptr) {
            if (j_mask->type != SS_JSON_STRING || j_mask->str.len >= sizeof(out->tun_netmask) ||
                !valid_ipv4(j_mask->str.ptr)) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.netmask'");
                goto fail;
            }
            memcpy(out->tun_netmask, j_mask->str.ptr, j_mask->str.len + 1);
        }
        const ss_json_t *j_mtu = ss_json_obj_get(j_tun, "mtu");
        if (j_mtu != nullptr) {
            if (j_mtu->type != SS_JSON_INT || j_mtu->i < 576 || j_mtu->i > 9000) {
                ccfg_err(err_buf, err_cap, "'tun.mtu' must be 576..9000");
                goto fail;
            }
            out->tun_mtu = (uint16_t)j_mtu->i;
        }
        const ss_json_t *j_ar = ss_json_obj_get(j_tun, "auto_route");
        if (j_ar != nullptr) {
            if (j_ar->type != SS_JSON_BOOL) {
                ccfg_err(err_buf, err_cap, "'tun.auto_route' must be boolean");
                goto fail;
            }
            out->tun_auto_route = j_ar->b;
        }
        const ss_json_t *j_dns = ss_json_obj_get(j_tun, "dns_server");
        if (j_dns != nullptr) {
            if (j_dns->type != SS_JSON_STRING || j_dns->str.len >= sizeof(out->tun_dns_server) ||
                !valid_ipv4(j_dns->str.ptr)) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.dns_server'");
                goto fail;
            }
            memcpy(out->tun_dns_server, j_dns->str.ptr, j_dns->str.len + 1);
        }
        const ss_json_t *j_bgw = ss_json_obj_get(j_tun, "bypass_gateway");
        if (j_bgw != nullptr) {
            if (j_bgw->type != SS_JSON_STRING || j_bgw->str.len >= sizeof(out->tun_bypass_gateway) ||
                (j_bgw->str.len > 0 && !valid_ipv4(j_bgw->str.ptr))) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.bypass_gateway'");
                goto fail;
            }
            if (j_bgw->str.len > 0) {
                memcpy(out->tun_bypass_gateway, j_bgw->str.ptr, j_bgw->str.len + 1);
            }
        }
        const ss_json_t *j_bgw6 = ss_json_obj_get(j_tun, "bypass_gateway6");
        if (j_bgw6 != nullptr) {
            if (j_bgw6->type != SS_JSON_STRING || j_bgw6->str.len >= sizeof(out->tun_bypass_gateway6) ||
                (j_bgw6->str.len > 0 && !valid_ipv6_gw(j_bgw6->str.ptr))) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.bypass_gateway6'");
                goto fail;
            }
            if (j_bgw6->str.len > 0) {
                memcpy(out->tun_bypass_gateway6, j_bgw6->str.ptr, j_bgw6->str.len + 1);
            }
        }
        const ss_json_t *j_bp = ss_json_obj_get(j_tun, "bypass_cidrs");
        if (j_bp != nullptr) {
            if (j_bp->type != SS_JSON_ARRAY || j_bp->arr.len > SS_MAX_BYPASS_CIDRS) {
                ccfg_err(err_buf, err_cap, "invalid 'tun.bypass_cidrs'");
                goto fail;
            }
            for (size_t i = 0; i < j_bp->arr.len; ++i) {
                const ss_json_t *item = j_bp->arr.items[i];
                if (item->type != SS_JSON_STRING || item->str.len == 0 ||
                    item->str.len >= sizeof(out->bypass_cidrs[0])) {
                    ccfg_err(err_buf, err_cap, "invalid CIDR entry in 'tun.bypass_cidrs'");
                    goto fail;
                }
                memcpy(out->bypass_cidrs[out->bypass_cidr_count++], item->str.ptr, item->str.len + 1);
            }
        }
    }

    if (!out->socks5_enabled && !out->tun_enabled) {
        ccfg_err(err_buf, err_cap, "at least one of 'socks5.enabled' or 'tun.enabled' must be true");
        goto fail;
    }

    ss_json_free(root);
    return SS_OK;

fail:
    ss_json_free(root);
    ss_client_config_free(out);
    return SS_ERR_CONFIG;
}

ss_err_t ss_client_config_load_file(const char *path,
                                    ss_client_config_t *out,
                                    char *err_buf, size_t err_cap) {
    if (path == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == nullptr) {
        snprintf(err_buf, err_cap, "failed to open config file: %s", path);
        return SS_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return SS_ERR_IO;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || (size_t)fsize > 1'048'576) {
        fclose(fp);
        ccfg_err(err_buf, err_cap, "config file empty or exceeds 1 MiB");
        return SS_ERR_CONFIG;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return SS_ERR_IO;
    }
    size_t len = (size_t)fsize;
    char *buf = malloc(len + 1);
    if (buf == nullptr) {
        fclose(fp);
        return SS_ERR_NOMEM;
    }
    size_t nread = fread(buf, 1, len, fp);
    fclose(fp);
    if (nread != len) {
        ss_memzero(buf, len);
        free(buf);
        return SS_ERR_IO;
    }
    buf[len] = '\0';

    ss_err_t err = ss_client_config_load_json(buf, len, out, err_buf, err_cap);
    ss_memzero(buf, len);
    free(buf);
    return err;
}

void ss_client_config_free(ss_client_config_t *cfg) {
    if (cfg == nullptr) {
        return;
    }
    ss_memzero(cfg, sizeof(*cfg));
}
