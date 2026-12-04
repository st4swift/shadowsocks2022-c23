#include "ss2022/base64.h"
#include "ss2022/common.h"
#include "ss2022/config.h"
#include "ss2022/log.h"
#include "ss2022/server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr char SS2022_VERSION[] = "1.0.0";

static void print_usage(const char *prog) {
    fprintf(stderr,
            "ss2022-server %s (ISO C23 / SIP022 AEAD-2022 Multi-Port Server)\n"
            "Usage:\n"
            "  %s -c <config.json> [-t] [-v]\n"
            "  %s --gen-key <method>\n"
            "\n"
            "Options:\n"
            "  -c <path>         Path to JSON configuration file\n"
            "  -t                Validate configuration and exit\n"
            "  -v, --version     Print version and supported ciphers\n"
            "  --gen-key <m>     Generate a random Base64 PSK for SIP022 cipher:\n"
            "                    2022-blake3-aes-128-gcm\n"
            "                    2022-blake3-aes-256-gcm\n"
            "                    2022-blake3-chacha20-poly1305\n"
            "  -h, --help        Show this help message\n",
            SS2022_VERSION, prog, prog);
}

static int cmd_gen_key(const char *method) {
    ss_cipher_t cipher = ss_cipher_from_name(method);
    if (cipher == SS_CIPHER_NONE) {
        fprintf(stderr, "Unsupported SIP022 cipher: %s\n", method);
        return EXIT_FAILURE;
    }
    size_t klen = ss_cipher_key_len(cipher);
    uint8_t key[SS_MAX_KEY_LEN] = {};
    if (ss_random_bytes(key, klen) != SS_OK) {
        fprintf(stderr, "Failed to generate random key\n");
        return EXIT_FAILURE;
    }
    char b64[64] = {};
    size_t b64_len = 0;
    ss_err_t err = ss_base64_encode(key, klen, b64, sizeof(b64), &b64_len);
    ss_memzero(key, sizeof(key));
    if (err != SS_OK) {
        fprintf(stderr, "Failed to base64-encode key\n");
        return EXIT_FAILURE;
    }
    printf("%s\n", b64);
    ss_memzero(b64, sizeof(b64));
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    const char *config_path = nullptr;
    bool test_only = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        }
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            printf("ss2022-server %s (C23 %ldL)\n", SS2022_VERSION, (long)__STDC_VERSION__);
            printf("Ciphers: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305\n");
            return EXIT_SUCCESS;
        }
        if (strcmp(argv[i], "--gen-key") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing cipher name after --gen-key\n");
                return EXIT_FAILURE;
            }
            return cmd_gen_key(argv[i + 1]);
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
        fprintf(stderr, "Unknown argument: %s\n", argv[i]);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (config_path == nullptr) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    ss_config_t cfg = {};
    char err_buf[256] = {};
    ss_err_t err = ss_config_load_file(config_path, &cfg, err_buf, sizeof(err_buf));
    if (err != SS_OK) {
        fprintf(stderr, "Configuration error: %s\n", err_buf[0] != '\0' ? err_buf : ss_err_str(err));
        return EXIT_FAILURE;
    }

    if (test_only) {
        printf("Configuration OK (%zu listener(s) configured)\n", cfg.server_count);
        ss_config_free(&cfg);
        return EXIT_SUCCESS;
    }

    ss_log_set_level(cfg.log_level);
    err = ss_server_run(&cfg);
    ss_config_free(&cfg);
    return (err == SS_OK) ? EXIT_SUCCESS : EXIT_FAILURE;
}
