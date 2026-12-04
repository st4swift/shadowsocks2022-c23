#include "ss2022/config.h"
#include "ss2022/base64.h"
#include "ss2022/json.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void cfg_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf != nullptr && err_cap > 0) {
        snprintf(err_buf, err_cap, "%s", msg);
    }
}

static bool parse_mode(const char *s, ss_mode_t *out) {
    if (strcmp(s, "tcp_only") == 0)    { *out = SS_MODE_TCP_ONLY;    return true; }
    if (strcmp(s, "udp_only") == 0)    { *out = SS_MODE_UDP_ONLY;    return true; }
    if (strcmp(s, "tcp_and_udp") == 0) { *out = SS_MODE_TCP_AND_UDP; return true; }
    return false;
}

static bool valid_ip_literal(const char *ip) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, ip, &a4) == 1 || inet_pton(AF_INET6, ip, &a6) == 1;
}

static bool is_wildcard_addr(const char *ip) {
    return strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "::") == 0;
}

static ss_err_t parse_server_obj(const ss_json_t *obj, const ss_config_t *defaults,
                                 ss_server_entry_t *out, char *err_buf, size_t err_cap) {
    if (obj == nullptr || obj->type != SS_JSON_OBJECT) {
        cfg_err(err_buf, err_cap, "server entry must be a JSON object");
        return SS_ERR_CONFIG;
    }

    *out = (ss_server_entry_t){
        .mode = SS_MODE_TCP_AND_UDP,
        .tcp_timeout_sec = defaults->default_tcp_timeout_sec,
        .udp_timeout_sec = defaults->default_udp_timeout_sec,
    };
    snprintf(out->listen_addr, sizeof(out->listen_addr), "::");

    const ss_json_t *j_server = ss_json_obj_get(obj, "server");
    if (j_server != nullptr) {
        if (j_server->type != SS_JSON_STRING || j_server->str.len == 0 ||
            j_server->str.len >= sizeof(out->listen_addr)) {
            cfg_err(err_buf, err_cap, "invalid 'server' address string");
            return SS_ERR_CONFIG;
        }
        memcpy(out->listen_addr, j_server->str.ptr, j_server->str.len + 1);
    }
    if (!valid_ip_literal(out->listen_addr)) {
        snprintf(err_buf, err_cap, "invalid IP literal in 'server': %s", out->listen_addr);
        return SS_ERR_CONFIG;
    }

    const ss_json_t *j_port = ss_json_obj_get(obj, "server_port");
    if (j_port == nullptr || j_port->type != SS_JSON_INT ||
        j_port->i < 1 || j_port->i > 65535) {
        cfg_err(err_buf, err_cap, "'server_port' must be an integer between 1 and 65535");
        return SS_ERR_CONFIG;
    }
    out->listen_port = (uint16_t)j_port->i;

    const ss_json_t *j_method = ss_json_obj_get(obj, "method");
    if (j_method == nullptr || j_method->type != SS_JSON_STRING) {
        cfg_err(err_buf, err_cap, "missing or invalid 'method' string");
        return SS_ERR_CONFIG;
    }
    out->cipher = ss_cipher_from_name(j_method->str.ptr);
    if (out->cipher == SS_CIPHER_NONE) {
        snprintf(err_buf, err_cap, "unsupported SIP022 cipher method: %s", j_method->str.ptr);
        return SS_ERR_CONFIG;
    }

    const ss_json_t *j_pass = ss_json_obj_get(obj, "password");
    if (j_pass == nullptr || j_pass->type != SS_JSON_STRING || j_pass->str.len == 0) {
        cfg_err(err_buf, err_cap, "missing or invalid 'password' (Base64 PSK)");
        return SS_ERR_CONFIG;
    }
    size_t decoded_len = 0;
    ss_err_t err = ss_base64_decode(j_pass->str.ptr, j_pass->str.len,
                                    out->psk, sizeof(out->psk), &decoded_len);
    size_t expected_len = ss_cipher_key_len(out->cipher);
    if (err != SS_OK || decoded_len != expected_len) {
        ss_memzero(out->psk, sizeof(out->psk));
        snprintf(err_buf, err_cap,
                 "invalid Base64 PSK for %s on port %u (expected %zu raw bytes)",
                 ss_cipher_name(out->cipher), (unsigned)out->listen_port, expected_len);
        return SS_ERR_CONFIG;
    }
    out->psk_len = decoded_len;

    const ss_json_t *j_mode = ss_json_obj_get(obj, "mode");
    if (j_mode != nullptr) {
        if (j_mode->type != SS_JSON_STRING || !parse_mode(j_mode->str.ptr, &out->mode)) {
            cfg_err(err_buf, err_cap, "'mode' must be 'tcp_only', 'udp_only', or 'tcp_and_udp'");
            return SS_ERR_CONFIG;
        }
    }

    const ss_json_t *j_timeout = ss_json_obj_get(obj, "timeout");
    if (j_timeout != nullptr) {
        if (j_timeout->type != SS_JSON_INT || j_timeout->i < 5 || j_timeout->i > 86400) {
            cfg_err(err_buf, err_cap, "'timeout' must be an integer between 5 and 86400");
            return SS_ERR_CONFIG;
        }
        out->tcp_timeout_sec = (uint32_t)j_timeout->i;
    }

    const ss_json_t *j_udp_timeout = ss_json_obj_get(obj, "udp_timeout");
    if (j_udp_timeout != nullptr) {
        if (j_udp_timeout->type != SS_JSON_INT || j_udp_timeout->i < 5 || j_udp_timeout->i > 3600) {
            cfg_err(err_buf, err_cap, "'udp_timeout' must be an integer between 5 and 3600");
            return SS_ERR_CONFIG;
        }
        out->udp_timeout_sec = (uint32_t)j_udp_timeout->i;
    }

    return SS_OK;
}

ss_err_t ss_config_load_json(const char *json_text, size_t json_len,
                             ss_config_t *out, char *err_buf, size_t err_cap) {
    if (json_text == nullptr || out == nullptr) {
        return SS_ERR_INVALID_ARG;
    }
    *out = (ss_config_t){
        .log_level = SS_LOG_INFO,
        .dns_threads = 4,
        .max_connections = 4096,
        .max_udp_sessions = 2048,
        .handshake_timeout_sec = 10,
        .default_tcp_timeout_sec = 300,
        .default_udp_timeout_sec = 60,
    };

    ss_json_t *root = nullptr;
    ss_err_t err = ss_json_parse(json_text, json_len, &root, err_buf, err_cap);
    if (err != SS_OK) {
        return err;
    }
    if (root->type != SS_JSON_OBJECT) {
        cfg_err(err_buf, err_cap, "top-level config must be a JSON object");
        ss_json_free(root);
        return SS_ERR_CONFIG;
    }

    const ss_json_t *j_log = ss_json_obj_get(root, "log_level");
    if (j_log != nullptr) {
        if (j_log->type != SS_JSON_STRING || !ss_log_parse_level(j_log->str.ptr, &out->log_level)) {
            cfg_err(err_buf, err_cap, "'log_level' must be debug/info/warn/error");
            goto fail;
        }
    }

    const ss_json_t *j_user = ss_json_obj_get(root, "user");
    if (j_user != nullptr) {
        if (j_user->type != SS_JSON_STRING || j_user->str.len >= sizeof(out->user)) {
            cfg_err(err_buf, err_cap, "invalid 'user' string");
            goto fail;
        }
        memcpy(out->user, j_user->str.ptr, j_user->str.len + 1);
    }

    const ss_json_t *j_group = ss_json_obj_get(root, "group");
    if (j_group != nullptr) {
        if (j_group->type != SS_JSON_STRING || j_group->str.len >= sizeof(out->group)) {
            cfg_err(err_buf, err_cap, "invalid 'group' string");
            goto fail;
        }
        memcpy(out->group, j_group->str.ptr, j_group->str.len + 1);
    }

    const ss_json_t *j_dns = ss_json_obj_get(root, "dns_threads");
    if (j_dns != nullptr) {
        if (j_dns->type != SS_JSON_INT || j_dns->i < 1 || j_dns->i > 32) {
            cfg_err(err_buf, err_cap, "'dns_threads' must be 1..32");
            goto fail;
        }
        out->dns_threads = (uint32_t)j_dns->i;
    }

    const ss_json_t *j_maxc = ss_json_obj_get(root, "max_connections");
    if (j_maxc != nullptr) {
        if (j_maxc->type != SS_JSON_INT || j_maxc->i < 16 || j_maxc->i > 65536) {
            cfg_err(err_buf, err_cap, "'max_connections' must be 16..65536");
            goto fail;
        }
        out->max_connections = (uint32_t)j_maxc->i;
    }

    const ss_json_t *j_maxu = ss_json_obj_get(root, "max_udp_sessions");
    if (j_maxu != nullptr) {
        if (j_maxu->type != SS_JSON_INT || j_maxu->i < 16 || j_maxu->i > 65536) {
            cfg_err(err_buf, err_cap, "'max_udp_sessions' must be 16..65536");
            goto fail;
        }
        out->max_udp_sessions = (uint32_t)j_maxu->i;
    }

    const ss_json_t *j_hs = ss_json_obj_get(root, "handshake_timeout");
    if (j_hs != nullptr) {
        if (j_hs->type != SS_JSON_INT || j_hs->i < 1 || j_hs->i > 60) {
            cfg_err(err_buf, err_cap, "'handshake_timeout' must be 1..60");
            goto fail;
        }
        out->handshake_timeout_sec = (uint32_t)j_hs->i;
    }

    const ss_json_t *j_def_to = ss_json_obj_get(root, "timeout");
    if (j_def_to != nullptr) {
        if (j_def_to->type != SS_JSON_INT || j_def_to->i < 5 || j_def_to->i > 86400) {
            cfg_err(err_buf, err_cap, "'timeout' must be 5..86400");
            goto fail;
        }
        out->default_tcp_timeout_sec = (uint32_t)j_def_to->i;
    }

    const ss_json_t *j_def_uto = ss_json_obj_get(root, "udp_timeout");
    if (j_def_uto != nullptr) {
        if (j_def_uto->type != SS_JSON_INT || j_def_uto->i < 5 || j_def_uto->i > 3600) {
            cfg_err(err_buf, err_cap, "'udp_timeout' must be 5..3600");
            goto fail;
        }
        out->default_udp_timeout_sec = (uint32_t)j_def_uto->i;
    }

    const ss_json_t *j_servers = ss_json_obj_get(root, "servers");
    if (j_servers != nullptr) {
        if (j_servers->type != SS_JSON_ARRAY || j_servers->arr.len == 0 ||
            j_servers->arr.len > SS_MAX_SERVERS) {
            cfg_err(err_buf, err_cap, "'servers' must be a non-empty array (max 256 entries)");
            goto fail;
        }
        out->servers = calloc(j_servers->arr.len, sizeof(ss_server_entry_t));
        if (out->servers == nullptr) {
            err = SS_ERR_NOMEM;
            goto fail_err;
        }
        out->server_count = j_servers->arr.len;
        for (size_t i = 0; i < j_servers->arr.len; ++i) {
            err = parse_server_obj(j_servers->arr.items[i], out, &out->servers[i], err_buf, err_cap);
            if (err != SS_OK) {
                goto fail_err;
            }
        }
    } else if (ss_json_obj_get(root, "server_port") != nullptr) {
        out->servers = calloc(1, sizeof(ss_server_entry_t));
        if (out->servers == nullptr) {
            err = SS_ERR_NOMEM;
            goto fail_err;
        }
        out->server_count = 1;
        err = parse_server_obj(root, out, &out->servers[0], err_buf, err_cap);
        if (err != SS_OK) {
            goto fail_err;
        }
    } else {
        cfg_err(err_buf, err_cap, "config must define either 'servers' array or 'server_port'");
        goto fail;
    }

    /* Detect conflicting port bindings across entries */
    for (size_t i = 0; i < out->server_count; ++i) {
        for (size_t j = i + 1; j < out->server_count; ++j) {
            const ss_server_entry_t *a = &out->servers[i];
            const ss_server_entry_t *b = &out->servers[j];
            if (a->listen_port != b->listen_port) {
                continue;
            }
            bool proto_overlap = ((uint8_t)a->mode & (uint8_t)b->mode) != 0;
            bool addr_overlap = strcmp(a->listen_addr, b->listen_addr) == 0 ||
                                is_wildcard_addr(a->listen_addr) ||
                                is_wildcard_addr(b->listen_addr);
            if (proto_overlap && addr_overlap) {
                snprintf(err_buf, err_cap,
                         "conflicting listener binding on port %u (%s vs %s)",
                         (unsigned)a->listen_port, a->listen_addr, b->listen_addr);
                goto fail;
            }
        }
    }

    ss_json_free(root);
    return SS_OK;

fail:
    err = SS_ERR_CONFIG;
fail_err:
    ss_json_free(root);
    ss_config_free(out);
    return err;
}

ss_err_t ss_config_load_file(const char *path, ss_config_t *out,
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
        cfg_err(err_buf, err_cap, "failed to seek config file");
        return SS_ERR_IO;
    }
    long fsize = ftell(fp);
    if (fsize < 0 || (size_t)fsize > SS_MAX_CONFIG_FILE_BYTES) {
        fclose(fp);
        cfg_err(err_buf, err_cap, "config file is empty or exceeds 1 MiB limit");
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
        cfg_err(err_buf, err_cap, "short read on config file");
        return SS_ERR_IO;
    }
    buf[len] = '\0';

    ss_err_t err = ss_config_load_json(buf, len, out, err_buf, err_cap);
    ss_memzero(buf, len);
    free(buf);
    return err;
}

void ss_config_free(ss_config_t *cfg) {
    if (cfg == nullptr) {
        return;
    }
    if (cfg->servers != nullptr) {
        ss_memzero(cfg->servers, cfg->server_count * sizeof(ss_server_entry_t));
        free(cfg->servers);
    }
    ss_memzero(cfg, sizeof(*cfg));
}
