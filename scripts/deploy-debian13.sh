#!/usr/bin/env bash
set -euo pipefail

# Debian 13 (x86_64) systemd deployment script for ss2022-server
# Usage:
#   sudo ./scripts/deploy-debian13.sh [--variant dynamic|static] [--binary <path>] [--config <path>]
#   sudo ./scripts/deploy-debian13.sh --uninstall

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

VARIANT="dynamic"
BINARY_SRC=""
CONFIG_SRC=""
SERVICE_SRC=""
UNINSTALL=0

INSTALL_BIN="/usr/local/bin/ss2022-server"
CONFIG_DIR="/etc/ss2022"
CONFIG_DST="${CONFIG_DIR}/config.json"
SERVICE_DST="/etc/systemd/system/ss2022-server.service"
SERVICE_USER="ss2022"

usage() {
    cat <<'EOF'
Usage:
  sudo ./scripts/deploy-debian13.sh [options]

Options:
  --variant dynamic|static   Binary variant from dist/ (default: dynamic)
  --binary <path>            Explicit path to ss2022-server x86_64 binary
  --config <path>            Explicit path to config.json (if omitted and /etc/ss2022/config.json
                             does not exist, a 3-port config with random PSKs is generated)
  --service <path>           Explicit path to ss2022-server.service
  --uninstall                Stop, disable, and remove service and binary (keeps /etc/ss2022)
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --variant)
            VARIANT="${2:-}"
            shift 2
            ;;
        --binary)
            BINARY_SRC="${2:-}"
            shift 2
            ;;
        --config)
            CONFIG_SRC="${2:-}"
            shift 2
            ;;
        --service)
            SERVICE_SRC="${2:-}"
            shift 2
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: Please run as root (e.g. sudo $0 ...)" >&2
    exit 1
fi

if [[ "${UNINSTALL}" -eq 1 ]]; then
    echo "[*] Stopping and disabling ss2022-server..."
    systemctl disable --now ss2022-server 2>/dev/null || true
    rm -f "${SERVICE_DST}" "${INSTALL_BIN}"
    systemctl daemon-reload
    echo "[+] Removed ${SERVICE_DST} and ${INSTALL_BIN}."
    echo "[i] Configuration preserved at ${CONFIG_DIR} (remove manually if no longer needed)."
    exit 0
fi

ARCH="$(uname -m)"
if [[ "${ARCH}" != "x86_64" ]]; then
    echo "ERROR: Expected x86_64 host, got ${ARCH}" >&2
    exit 1
fi

if [[ -z "${BINARY_SRC}" ]]; then
    case "${VARIANT}" in
        dynamic)
            CANDIDATE_NAME="ss2022-server-debian13-amd64"
            ;;
        static)
            CANDIDATE_NAME="ss2022-server-debian13-amd64-static-ssl"
            ;;
        *)
            echo "ERROR: --variant must be 'dynamic' or 'static'" >&2
            exit 2
            ;;
    esac

    for p in "${PROJECT_DIR}/dist/${CANDIDATE_NAME}" "${PWD}/${CANDIDATE_NAME}"; do
        if [[ -f "${p}" ]]; then
            BINARY_SRC="${p}"
            break
        fi
    done
fi

if [[ -z "${BINARY_SRC}" || ! -f "${BINARY_SRC}" ]]; then
    echo "ERROR: Binary not found. Specify --binary <path> or place it in dist/." >&2
    exit 1
fi

if [[ -z "${SERVICE_SRC}" ]]; then
    for p in "${PROJECT_DIR}/configs/ss2022-server.service" \
             "${PROJECT_DIR}/dist/ss2022-server.service" \
             "${PWD}/ss2022-server.service"; do
        if [[ -f "${p}" ]]; then
            SERVICE_SRC="${p}"
            break
        fi
    done
fi

if [[ -z "${SERVICE_SRC}" || ! -f "${SERVICE_SRC}" ]]; then
    echo "ERROR: ss2022-server.service template not found. Specify --service <path>." >&2
    exit 1
fi

# 1. Create dedicated system user if missing
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    echo "[*] Creating system user '${SERVICE_USER}'..."
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# 2. Install binary
echo "[*] Installing binary ${BINARY_SRC} -> ${INSTALL_BIN}..."
install -m 0755 -o root -g root "${BINARY_SRC}" "${INSTALL_BIN}"
"${INSTALL_BIN}" --version

# 3. Install or generate configuration
install -d -m 0750 -o root -g "${SERVICE_USER}" "${CONFIG_DIR}"
GENERATED_CFG=0

if [[ -n "${CONFIG_SRC}" ]]; then
    if [[ ! -f "${CONFIG_SRC}" ]]; then
        echo "ERROR: Config file not found: ${CONFIG_SRC}" >&2
        exit 1
    fi
    echo "[*] Installing config ${CONFIG_SRC} -> ${CONFIG_DST}..."
    install -m 0640 -o root -g "${SERVICE_USER}" "${CONFIG_SRC}" "${CONFIG_DST}"
elif [[ ! -f "${CONFIG_DST}" ]]; then
    echo "[*] Generating initial multi-port SIP022 config at ${CONFIG_DST}..."
    KEY_AES128="$("${INSTALL_BIN}" --gen-key 2022-blake3-aes-128-gcm)"
    KEY_AES256="$("${INSTALL_BIN}" --gen-key 2022-blake3-aes-256-gcm)"
    KEY_CHACHA="$("${INSTALL_BIN}" --gen-key 2022-blake3-chacha20-poly1305)"

    umask 0027
    cat > "${CONFIG_DST}" <<EOF
{
  "log_level": "info",
  "dns_threads": 4,
  "max_connections": 4096,
  "max_udp_sessions": 2048,
  "handshake_timeout": 10,
  "timeout": 300,
  "udp_timeout": 60,
  "servers": [
    {
      "server": "::",
      "server_port": 8388,
      "method": "2022-blake3-aes-128-gcm",
      "password": "${KEY_AES128}",
      "mode": "tcp_and_udp",
      "timeout": 300,
      "udp_timeout": 60
    },
    {
      "server": "::",
      "server_port": 8389,
      "method": "2022-blake3-aes-256-gcm",
      "password": "${KEY_AES256}",
      "mode": "tcp_and_udp",
      "timeout": 300,
      "udp_timeout": 60
    },
    {
      "server": "::",
      "server_port": 8390,
      "method": "2022-blake3-chacha20-poly1305",
      "password": "${KEY_CHACHA}",
      "mode": "tcp_and_udp",
      "timeout": 300,
      "udp_timeout": 60
    }
  ]
}
EOF
    chown root:"${SERVICE_USER}" "${CONFIG_DST}"
    chmod 0640 "${CONFIG_DST}"
    GENERATED_CFG=1
else
    echo "[*] Keeping existing config at ${CONFIG_DST} (ensuring permissions)..."
    chown root:"${SERVICE_USER}" "${CONFIG_DST}"
    chmod 0640 "${CONFIG_DST}"
fi

# 4. Validate configuration
echo "[*] Validating configuration..."
"${INSTALL_BIN}" -c "${CONFIG_DST}" -t

# 5. Check NTP clock sync (SIP022 mandates <= 30s clock skew)
if command -v timedatectl >/dev/null 2>&1; then
    SYNCED="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
    if [[ "${SYNCED}" != "yes" ]]; then
        echo "[!] WARNING: NTP clock sync is '${SYNCED}'. SIP022 requires <= 30s clock skew."
        echo "    Enable time sync with: timedatectl set-ntp true"
    fi
fi

# 6. Install systemd unit & start service
echo "[*] Installing systemd unit -> ${SERVICE_DST}..."
install -m 0644 -o root -g root "${SERVICE_SRC}" "${SERVICE_DST}"
systemctl daemon-reload
systemctl enable ss2022-server
systemctl restart ss2022-server

echo "[+] Deployment complete! Service status:"
systemctl --no-pager --full status ss2022-server || true

if [[ "${GENERATED_CFG}" -eq 1 ]]; then
    echo ""
    echo "================================================================"
    echo "Generated SIP022 multi-port credentials (${CONFIG_DST}):"
    echo "  Port 8388 | 2022-blake3-aes-128-gcm       | ${KEY_AES128}"
    echo "  Port 8389 | 2022-blake3-aes-256-gcm       | ${KEY_AES256}"
    echo "  Port 8390 | 2022-blake3-chacha20-poly1305 | ${KEY_CHACHA}"
    echo "================================================================"
    echo "Remember to open TCP/UDP ports 8388-8390 in your firewall (ufw/nftables)."
fi
