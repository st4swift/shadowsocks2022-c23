# ss2022-server (C23)

使用 **ISO C23 (`-std=c23`)** 从零实现的 **Shadowsocks 2022 (SIP022)** 高性能、单进程多端口服务端，面向 **Debian 13 (Trixie, `x86_64`)** 深度优化与安全加固。

协议参考：[shadowsocks.org](https://shadowsocks.org/)（SIP022 AEAD-2022 Edition）。

---

## 核心特性

- **严格 ISO C23 与内存安全**：
  - 使用 C23 原生特性：`nullptr`、`constexpr`、`<stdckdint.h>` 溢出检查算术（`ckd_add`/`ckd_mul`）、定宽枚举 `enum : uint8_t`、`[[nodiscard]]`、ISO C23 标准属性语法 `[[gnu::format(...)]]`。
  - 全链路零告警通过 `gcc -std=c23 -Wall -Wextra -pedantic -pedantic-errors -Werror` 及 `-Wshadow -Wconversion -Wsign-conversion -Wformat=2 -Wnull-dereference -Wstrict-prototypes -Wvla`。
  - 统一边界检查读写器（`ss_reader_t` / `ss_writer_t`），杜绝越界读写与 VLA；所有密钥、子密钥与敏感缓冲区释放前通过 `OPENSSL_cleanse` 强制清零。
  - 编译期启用全套 ELF 加固：`-O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack`。
- **完整 SIP022 (AEAD-2022) 支持**：
  - `2022-blake3-aes-128-gcm`（16 字节 PSK）
  - `2022-blake3-aes-256-gcm`（32 字节 PSK）
  - `2022-blake3-chacha20-poly1305`（32 字节 PSK，UDP 采用标准 XChaCha20-Poly1305）
  - 完整支持 **TCP 双向流**（最大 `0xFFFF` / 65,535 B 载荷块、严格 Padding ≤ 900 B 及空首包非零 Padding 强制校验）与 **UDP 会话式 NAT 转发**（Client/Server Session ID 映射、NAT 漫游更新、LRU 与空闲超时回收）。
- **单进程多端口与高并发事件引擎**：
  - 基于 Linux `epoll` + `signalfd` + `timerfd` + 延迟释放防 UAF 机制，单进程同时监听最多 256 个 IPv4/IPv6 端口，每端口独立配置加密套件、Base64 PSK、转发模式（`tcp_and_udp` / `tcp_only` / `udp_only`）和超时参数。
  - 内置固定线程池异步 DNS 解析器（通过 `eventfd` 通知主循环），域名解析绝不阻塞主线程。
- **防重放与抗主动探测**：
  - 强制校验 UTC 时间戳误差 `≤ 30s`。
  - TCP：认证通过后写入 60s 双代轮转 Salt 防重放过滤器（防未认证垃圾数据污染过滤表）。
  - UDP：按会话维护 2048-bit 滑动窗口防重放（AEAD 认证通过后更新窗口）。
  - 认证失败、畸形报文、重放或首包超时均静默断开/丢弃，不返回任何特征错误响应。
- **极简部署依赖（提供双版本二进制）**：
  - **动态 OpenSSL 版**：仅依赖 Debian 13 系统自带的 `libcrypto.so.3` 与 `libc.so.6`（约 78 KB）。
  - **静态 OpenSSL 版**：OpenSSL (`libcrypto.a`)、zlib、zstd 全部静态链接，运行时**仅依赖 `libc.so.6`**（约 6.0 MB）。
  - BLAKE3、HChaCha20、严格 RFC 4648 Base64、限深 JSON 解析器均为纯 C23 自研实现，无额外第三方运行时依赖。

---

## 目录结构

```text
shadowsocks-c23/
├── Makefile                    # 编译、严格 C23 检查、ASan/UBSan、集成测试与打包目标
├── Dockerfile.debian13         # 基于官方 debian:13 (amd64) 的可复现编译测试流水线
├── include/ss2022/             # 公共头文件（crypto / blake3 / protocol / replay / server 等）
├── src/                        # C23 核心源码实现
├── tests/
│   ├── test_crypto.c           # BLAKE3 / HChaCha20 / XChaCha20-Poly1305 官方向量测试
│   ├── test_protocol.c         # SIP022 TCP/UDP 报文、Padding、时间戳与防重放测试
│   ├── test_config.c           # 多端口 JSON 配置解析与冲突/边界校验测试
│   └── integration_test.py     # 独立 Python 客户端多端口 TCP+UDP 端到端集成测试
├── configs/
│   ├── config.example.json       # 服务端单进程多端口配置示例
│   ├── client.macos.example.json # macOS 客户端 (TUN + SOCKS5) 配置示例
│   └── ss2022-server.service     # Debian 13 systemd 沙箱加固服务模板
├── scripts/
│   ├── deploy-debian13.sh        # Debian 13 systemd 一键部署与卸载脚本
│   └── run-macos-tun.sh          # macOS TUN 模式启动脚本（支持可选 DNS 接管与退出恢复）
└── dist/                         # Debian 13 服务端 + macOS 客户端导出产物与 SHA256SUMS
```

---

## 编译与测试

### 方式一：在 Debian 13 (`x86_64`) 本机直接使用 GCC 编译

安装编译与测试依赖：

```bash
sudo apt-get update
sudo apt-get install -y gcc make pkg-config libssl-dev zlib1g-dev libzstd-dev
# 如需运行端到端 Python 集成测试，可额外安装：
sudo apt-get install -y python3 python3-cryptography python3-nacl
```

编译与验证：

```bash
# 1. 严格精确标志 (-std=c23 -Wall -Wextra -pedantic -Werror) 逐文件检查
make check-pedantic

# 2. 编译 OpenSSL 动态链接版与静态链接版
make release                # 输出 build/ss2022-server
make release-static-ssl     # 输出 build/ss2022-server-static-ssl
# 或直接执行 make 同时编译两个版本

# 3. 运行 ASan + UBSan 单元测试与插桩服务端集成测试
make test-asan

# 4. 运行两个发布版的完整多端口端到端集成测试
make test-integration
```

### 方式二：在 macOS / 其他主机通过 Docker 构建 Debian 13 (`x86_64`) 产物

```bash
make debian13-dist
# 等价于：
# docker build --platform linux/amd64 -f Dockerfile.debian13 --target export --output type=local,dest=dist .
```

构建过程会自动在官方 `debian:13` (`linux/amd64`) 容器中依次完成 `check-pedantic` -> `test-asan` -> 双版本编译 -> `test-integration` -> `strip` 与 ELF 加固校验，并将产物导出至 `dist/`：

- `dist/ss2022-server-debian13-amd64`（OpenSSL 动态链接版）
- `dist/ss2022-server-debian13-amd64-static-ssl`（OpenSSL 静态链接版）
- `dist/SHA256SUMS`、`dist/config.example.json`、`dist/ss2022-server.service`

---

## 使用说明

### 命令行选项

```text
ss2022-server -c <config.json> [-t] [-v]
ss2022-server --gen-key <method>
```

| 参数 | 说明 |
| :--- | :--- |
| `-c <path>` | 指定 JSON 配置文件路径 |
| `-t` | 仅校验配置文件合法性（不启动服务） |
| `-v, --version` | 显示版本、C23 标准宏与支持的密码套件 |
| `--gen-key <method>` | 生成符合该套件长度要求的加密随机 Base64 PSK |
| `-h, --help` | 显示帮助信息 |

### 生成密钥

```bash
./ss2022-server --gen-key 2022-blake3-aes-128-gcm
./ss2022-server --gen-key 2022-blake3-aes-256-gcm
./ss2022-server --gen-key 2022-blake3-chacha20-poly1305
```

### 单进程多端口配置 (`config.json`)

```json
{
  "log_level": "info",
  "user": "nobody",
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
      "password": "<16-byte-base64-psk>",
      "mode": "tcp_and_udp",
      "timeout": 300,
      "udp_timeout": 60
    },
    {
      "server": "::",
      "server_port": 8389,
      "method": "2022-blake3-aes-256-gcm",
      "password": "<32-byte-base64-psk>",
      "mode": "tcp_only",
      "timeout": 300
    },
    {
      "server": "::",
      "server_port": 8390,
      "method": "2022-blake3-chacha20-poly1305",
      "password": "<32-byte-base64-psk>",
      "mode": "udp_only",
      "udp_timeout": 60
    }
  ]
}
```

#### 主要配置字段说明

- **全局配置**：
  - `log_level`：`debug` / `info` / `warn` / `error`（默认 `info`）
  - `user` / `group`：可选，以 root 绑定端口后自动降权至指定用户/组
  - `dns_threads`：异步 DNS 解析线程数，范围 `1..32`（默认 `4`）
  - `max_connections`：最大并发 TCP 连接数，范围 `16..65536`（默认 `4096`）
  - `max_udp_sessions`：最大活跃 UDP 会话数，范围 `16..65536`（默认 `2048`）
  - `handshake_timeout`：TCP 首包握手超时（秒），范围 `1..60`（默认 `10`）
  - `timeout` / `udp_timeout`：全局默认 TCP / UDP 空闲超时（秒）
- **多端口项 (`servers[]`)**：
  - `server`：监听 IP 字面量（`"::"` 自动启用双栈同时监听 IPv4 与 IPv6，也可指定 `"0.0.0.0"` 或具体 IP）
  - `server_port`：监听端口 `1..65535`（启动前自动检测端口与协议重叠冲突）
  - `method`：`2022-blake3-aes-128-gcm` | `2022-blake3-aes-256-gcm` | `2022-blake3-chacha20-poly1305`
  - `password`：严格 Base64 编码的原始 PSK（16 字节或 32 字节）
  - `mode`：`tcp_and_udp`（默认） | `tcp_only` | `udp_only`
  - `timeout` / `udp_timeout`：可选，覆盖全局默认超时

> 注：如果只运行单端口，也支持直接在顶层对象中写 `server` / `server_port` / `method` / `password`。

---

## Debian 13 (`x86_64`) systemd 部署

### 方式一：使用一键部署脚本（推荐）

将 `dist/` 与 `scripts/deploy-debian13.sh` 拷贝到目标 Debian 13 (`x86_64`) 主机后执行：

```bash
# 部署 OpenSSL 动态链接版（若 /etc/ss2022/config.json 不存在，会自动生成 3 端口随机 SIP022 密钥并输出）
sudo ./scripts/deploy-debian13.sh --variant dynamic

# 或部署 OpenSSL 静态链接版（运行时仅依赖 libc.so.6）
sudo ./scripts/deploy-debian13.sh --variant static

# 使用自定义配置文件部署
sudo ./scripts/deploy-debian13.sh --variant static --config /path/to/my-config.json

# 卸载服务与二进制（默认保留 /etc/ss2022 配置目录）
sudo ./scripts/deploy-debian13.sh --uninstall
```

脚本会自动完成：创建无登录系统用户 `ss2022`、安装二进制、以 `root:ss2022 (0640)` 权限写入配置、执行 `-t` 配置校验、检查 NTP 对时状态、安装并启用 systemd 服务。

### 方式二：手工分步部署

```bash
# 1. 创建独立无登录系统账户
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ss2022

# 2. 安装二进制（二选一：动态版或静态 OpenSSL 版）
sudo install -m 0755 -o root -g root dist/ss2022-server-debian13-amd64 /usr/local/bin/ss2022-server
# 或：
# sudo install -m 0755 -o root -g root dist/ss2022-server-debian13-amd64-static-ssl /usr/local/bin/ss2022-server

# 3. 创建配置目录并设置权限（仅 root 与 ss2022 组可读）
sudo install -d -m 0750 -o root -g ss2022 /etc/ss2022
sudo install -m 0640 -o root -g ss2022 configs/config.example.json /etc/ss2022/config.json
# 使用 --gen-key 生成密钥并填入 /etc/ss2022/config.json

# 4. 以运行用户校验配置
sudo -u ss2022 /usr/local/bin/ss2022-server -c /etc/ss2022/config.json -t

# 5. 安装并启动 systemd 服务
sudo install -m 0644 -o root -g root configs/ss2022-server.service /etc/systemd/system/ss2022-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now ss2022-server

# 6. 常用状态与日志检查
sudo systemctl status ss2022-server
sudo journalctl -u ss2022-server -f
sudo ss -tulpn | grep ss2022-server
```

> **时钟同步提示**：SIP022 规范强制要求客户端与服务端系统时间差不超过 **±30 秒**，请确保 Debian 13 主机已启用 `systemd-timesyncd` 或 `chrony` 进行 NTP 对时（可通过 `timedatectl status` 检查）。

---

## macOS 客户端（TUN 模式 + SOCKS5）

`ss2022-client` 基于 **ISO C23**、macOS 原生 `kqueue` 事件循环、`utun` 内核虚拟网卡、Apple `CommonCrypto` 硬件 AES-GCM 与纯 C23 ChaCha20-Poly1305 / BLAKE3 / **用户态双栈 IPv4+IPv6 TCP/UDP/ICMP 协议栈**实现。运行时**仅依赖 `/usr/lib/libSystem.B.dylib`**，无需安装任何 Homebrew 第三方库。

### 编译与测试（macOS）

```bash
# 编译 Apple Silicon (arm64) 与 Intel+Apple Silicon 通用二进制 (Universal)
make macos-universal
# 产物：
#   dist/ss2022-client-macos-arm64      (139 KB)
#   dist/ss2022-client-macos-universal  (267 KB, arm64 + x86_64)

# 运行严格 -std=c23 -Wall -Wextra -pedantic -Werror 检查、ASan/UBSan 单元测试与端到端 SOCKS5+TUN 测试
make macos-test
```

### 运行 TUN 模式（全局透明代理）

1. 复制并编辑配置文件（填入你的 Debian 13 服务端 IPv4/IPv6 地址、端口、加密套件与 Base64 PSK；TUN 默认 `mtu: 1360` 且同时接管 IPv4 与 IPv6 防止 Happy Eyeballs 绕过泄漏）：

```bash
cp configs/client.macos.example.json configs/client.macos.json
# 编辑 configs/client.macos.json 后校验配置：
./dist/ss2022-client-macos-universal -c configs/client.macos.json -t
```

2. 以 `sudo` 启动 TUN 模式（自动创建 `utun`、通过 `IP_BOUND_IF`/`IPV6_BOUND_IF` 将出站隧道绑定至物理网卡彻底防止路由环路、下发 IPv4 `0.0.0.0/1`+`128.0.0.0/1` 与 IPv6 `::/1`+`8000::/1` 分裂默认路由，并在 `Ctrl+C` / `SIGTERM` 时自动恢复原路由）：

```bash
# 直接启动（同时开启 TUN 透明代理 + 本地 127.0.0.1:1080 SOCKS5 TCP/UDP 代理）
sudo ./dist/ss2022-client-macos-universal -c configs/client.macos.json

# 或使用辅助脚本，同时临时接管系统 DNS（退出时自动恢复原 DNS）
sudo ./scripts/run-macos-tun.sh -c configs/client.macos.json --dns 1.1.1.1
```

3. 仅运行本地 SOCKS5 模式（无需 `sudo`）：

```bash
./dist/ss2022-client-macos-universal -c configs/client.macos.json --no-tun
```

### 双 TUN 共存与直连旁路配置（`bind_interface` / `tun.bypass_gateway`）

如果本机同时运行了其他 VPN / 代理软件的 `utun`（占用了系统 `default` 路由），客户端会自动从底层物理网卡（如 `en0`）探测真实路由器网关，确保出站防回环绑定与 `tun.bypass_cidrs` 旁路路由（支持 `/32` 主机路由与 IPv4/IPv6 CIDR）依然生效。

也可在配置中显式指定物理网卡和旁路网关（空字符串 `""` 表示自动探测）：

```json
{
  "bind_interface": "en0",
  "tun": {
    "bypass_gateway": "192.168.1.1",
    "bypass_gateway6": "fe80::1%en0",
    "bypass_cidrs": [
      "127.0.0.0/8",
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "169.254.0.0/16",
      "154.17.3.228/32"
    ]
  }
}
```
