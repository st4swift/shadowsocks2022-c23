#ifndef SS2022_CLIENT_H
#define SS2022_CLIENT_H

#include "ss2022/client_config.h"
#include "ss2022/common.h"

typedef struct {
    const char *tun_test_sock_path; /* Optional Unix DGRAM socket for rootless TUN e2e testing */
} ss_client_opts_t;

[[nodiscard]] ss_err_t ss_client_run(const ss_client_config_t *cfg, const ss_client_opts_t *opts);

#endif /* SS2022_CLIENT_H */
