#!/usr/bin/env bash
set -euo pipefail

# macOS TUN mode launcher for ss2022-client
# Automatically configures optional system DNS and restores original DNS on Ctrl+C / SIGTERM.
# Usage:
#   sudo ./scripts/run-macos-tun.sh -c configs/client.macos.json [--dns 1.1.1.1] [--service "Wi-Fi"]

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

BIN=""
CONFIG=""
DNS_IP=""
NET_SERVICE=""

usage() {
    cat <<'EOF'
Usage:
  sudo ./scripts/run-macos-tun.sh -c <client.json> [options]

Options:
  -c <path>          Client JSON config path (required)
  --binary <path>    Path to ss2022-client binary (default: auto-detect in dist/ or build/)
  --dns <ipv4>       Temporarily set macOS system DNS (e.g. 1.1.1.1) while TUN is active
  --service <name>   macOS network service name for --dns (default: auto-detect, e.g. "Wi-Fi")
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c) CONFIG="${2:-}"; shift 2 ;;
        --binary) BIN="${2:-}"; shift 2 ;;
        --dns) DNS_IP="${2:-}"; shift 2 ;;
        --service) NET_SERVICE="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: TUN mode on macOS requires root privileges (use sudo)." >&2
    exit 1
fi

if [[ -z "${CONFIG}" || ! -f "${CONFIG}" ]]; then
    echo "ERROR: Config file not found: ${CONFIG}" >&2
    exit 1
fi

if [[ -z "${BIN}" ]]; then
    for p in "${PROJECT_DIR}/dist/ss2022-client-macos-universal" \
             "${PROJECT_DIR}/dist/ss2022-client-macos-arm64" \
             "${PROJECT_DIR}/build/ss2022-client"; do
        if [[ -x "${p}" ]]; then
            BIN="${p}"
            break
        fi
    done
fi

if [[ -z "${BIN}" || ! -x "${BIN}" ]]; then
    echo "ERROR: ss2022-client binary not found. Run 'make macos-client' first." >&2
    exit 1
fi

ORIG_DNS=()
DNS_CHANGED=0

restore_dns() {
    if [[ "${DNS_CHANGED}" -eq 1 && -n "${NET_SERVICE}" ]]; then
        echo "[*] Restoring DNS for '${NET_SERVICE}'..."
        if [[ "${#ORIG_DNS[@]}" -eq 0 || "${ORIG_DNS[0]}" == "There" ]]; then
            networksetup -setdnsservers "${NET_SERVICE}" Empty || true
        else
            networksetup -setdnsservers "${NET_SERVICE}" "${ORIG_DNS[@]}" || true
        fi
        DNS_CHANGED=0
    fi
}

trap restore_dns EXIT

if [[ -n "${DNS_IP}" ]]; then
    if [[ -z "${NET_SERVICE}" ]]; then
        DEF_IF="$(route -n get default 2>/dev/null | awk '/interface:/{print $2; exit}')"
        case "${DEF_IF}" in
            ""|utun*|tun*|tap*|ppp*|ipsec*)
                PHYS_IF="$(netstat -rn -f inet 2>/dev/null | awk '$1 == "default" && $3 ~ /U/ && $4 !~ /^(utun|tun|tap|lo|ppp|ipsec|gif|stf|awdl|llw|anpi)/ { print $4; exit }')"
                if [[ -n "${PHYS_IF}" ]]; then
                    DEF_IF="${PHYS_IF}"
                fi
                ;;
        esac
        if [[ -n "${DEF_IF}" ]]; then
            NET_SERVICE="$(networksetup -listallhardwareports | awk -v dev="${DEF_IF}" '
                /Hardware Port:/ { sub(/^Hardware Port: /, ""); port=$0 }
                /Device:/ { if ($2 == dev) { print port; exit } }
            ')"
        fi
    fi
    if [[ -n "${NET_SERVICE}" ]]; then
        while IFS= read -r line; do
            [[ -n "${line}" ]] && ORIG_DNS+=("${line}")
        done < <(networksetup -getdnsservers "${NET_SERVICE}" 2>/dev/null || true)
        echo "[*] Setting DNS for '${NET_SERVICE}' -> ${DNS_IP} (will restore on exit)"
        networksetup -setdnsservers "${NET_SERVICE}" "${DNS_IP}"
        DNS_CHANGED=1
    fi
fi

"${BIN}" -c "${CONFIG}" -t
exec "${BIN}" -c "${CONFIG}"
