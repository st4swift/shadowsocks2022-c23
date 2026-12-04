#include "ss2022/base64.h"
#include "ss2022/client.h"
#include "ss2022/client_config.h"
#include "ss2022/common.h"
#include "ss2022/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr char SS2022_CLIENT_VERSION[] = "1.0.0";

static void print_usage(const char *prog) {
    fprintf(stderr,
            "ss2022-client %s (ISO C23 / SIP022 macOS TUN + SOCKS5 Client)\n"
            "Usage:\n"
            "  %s -c <client.json> [-t] [-v] [--no-tun] [--tun-test-sock <path>]\n"
            "\n"
            "Options:\n"
            "  -c <path>              Path to client JSON configuration file\n"
            "  -t                     Validate configuration and exit\n"
            "  --no-tun               Disable TUN mode even if enabled in config (SOCKS5 only)\n"
            "  --tun-test-sock <path> Use Unix DGRAM socket instead of kernel utun (for testing)\n"
            "  -v, --version          Print version and supported ciphers\n"
            "  -h, --help             Show this help message\n",
            SS2022_CLIENT_VERSION, prog);
}

int main(int argc, char **argv) {
    const char *config_path = nullptr;
    bool test_only = false;
    bool disable_tun = false;
    ss_client_opts_t opts = {};

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        }
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("ss2022-client %s (macOS C23 %ldL, TUN + SOCKS5)\n",
                   SS2022_CLIENT_VERSION, (long)__STDC_VERSION__);
            printf("Ciphers: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305\n");
            return EXIT_SUCCESS;
        }
        if (strcmp(argv[i], "-c") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing path after -c\n");
                return EXIT_FAILURE;
            }
            config_path = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "-t") == 0) {
            test_only = true;
            continue;
        }
        if (strcmp(argv[i], "--no-tun") == 0) {
            disable_tun = true;
            continue;
        }
        if (strcmp(argv[i], "--tun-test-sock") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing socket path after --tun-test-sock\n");
                return EXIT_FAILURE;
            }
            opts.tun_test_sock_path = argv[++i];
            continue;
        }
        fprintf(stderr, "Unknown argument: %s\n", argv[i]);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (config_path == nullptr) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    ss_client_config_t cfg = {};
    char err_buf[256] = {};
    ss_err_t err = ss_client_config_load_file(config_path, &cfg, err_buf, sizeof(err_buf));
    if (err != SS_OK) {
        fprintf(stderr, "Configuration error: %s\n", err_buf[0] != '\0' ? err_buf : ss_err_str(err));
        return EXIT_FAILURE;
    }

    if (disable_tun) {
        cfg.tun_enabled = false;
    }

    if (test_only) {
        printf("Client configuration OK (server=%s:%u method=%s tun=%s socks5=%s)\n",
               cfg.server_host, (unsigned)cfg.server_port, ss_cipher_name(cfg.cipher),
               cfg.tun_enabled ? "on" : "off", cfg.socks5_enabled ? "on" : "off");
        ss_client_config_free(&cfg);
        return EXIT_SUCCESS;
    }

    ss_log_set_level(cfg.log_level);
    err = ss_client_run(&cfg, &opts);
    ss_client_config_free(&cfg);
    return (err == SS_OK) ? EXIT_SUCCESS : EXIT_FAILURE;
}
