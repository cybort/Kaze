# Kaze

[![CI](https://github.com/cybort/Kaze/actions/workflows/ci.yml/badge.svg)](https://github.com/cybort/Kaze/actions/workflows/ci.yml)
[二进制下载](https://github.com/cybort/Kaze/releases/latest) · [Python 参考实现](PYTHON.md) · [MIT](LICENSE)

Kaze 是实验性的弱网隧道。Rust CLI 提供固定 TCP 转发、SOCKS5 CONNECT、Linux TUN 和数据报回显压测。UDP 支持端口段和独立双向选路，QUIC 支持加密数据报，TLS 1.3 可独立运行或作为备用载体。两个实现共用 v2 协议，CI 验证 Rust 与 Python 双向固定目标 TCP 转发。其他组合需要按实际场景验证。

## 安装与验证

选择目标架构的压缩包，并从同一 Release 下载 SHA256SUMS。Linux 可执行 `sha256sum --ignore-missing -c SHA256SUMS`，macOS 使用 `shasum -a 256 文件名`，Windows 使用 `certutil -hashfile 文件名 SHA256` 与清单比对。解压后运行 `kaze --version`。二进制未做平台代码签名或 macOS 公证。

| 系统 | 架构 | 包格式 |
| --- | --- | --- |
| Linux GNU | x86_64、aarch64 | tar.gz |
| macOS | Intel、Apple Silicon | tar.gz |
| Windows MSVC | x86_64 | zip |

从源码构建需要 Rust stable。Linux 还需 C 工具链。使用以下命令可复现依赖版本。

```bash
cargo test --locked
cargo build --locked --release
./target/release/kaze --version
```

## 配置与启动

用 `openssl rand -hex 32` 生成一次密钥，安全传给对端。两端分别设置相同的 KAZE_PSK 环境变量，每对端点使用不同的随机密钥。避免在命令行、日志或仓库中保存密钥。以下示例在同一台机器的两个终端运行。跨机使用时，将回环地址替换为实际服务端地址，并只开放所需端口。

### 固定 TCP 转发

```bash
# 服务端，目标 TCP 服务已经在 8000 端口运行
./kaze server --bind 127.0.0.1:9000 --target 127.0.0.1:8000

# 客户端，应用连接本地 8080
./kaze client --server 127.0.0.1:9000 --listen 127.0.0.1:8080 --paths 2
```

单端口模式下，Rust 的多条 UDP 路径使用不同的客户端源端口。与 Python 互操作时建议两端指定单路径，Python 端使用 `--paths 1`。有序流使用窗口、SACK、停滞重传与路径固定。单会话最多 1024 个流 ID，长时间服务需考虑会话重建。

### SOCKS5

```bash
./kaze server --bind 127.0.0.1:9000 --allow-dial
./kaze client --server 127.0.0.1:9000 --socks5 127.0.0.1:1080
```

服务端默认拒绝动态拨号。开启 --allow-dial 后，持有 PSK 的客户端能请求服务端连接目标地址。请限制出口网络和可访问的内网服务。SOCKS5 仅支持无认证 CONNECT，请保持本地监听。没有 UDP ASSOCIATE、BIND 或用户密码认证。

### 条带纠错和多端口

以下扩展需要两端使用含此更新的 Rust 构建。v2.0.0 与 Python 对端通过能力协商沿用原来的流传输。

```bash
./kaze server --bind 127.0.0.1:9000-9003 --target 127.0.0.1:8000
./kaze client --server 127.0.0.1:9000-9003 --listen 127.0.0.1:8080
```

UDP 支持 1–16 个连续端口，路径数取端口数与 `--paths` 的较大值。握手按端口重试。建立会话后，每端每 250 ms 分别测量各路径的发送成功率。反馈可以走另一条路径。优先使用丢包少的路径，结合往返时间与切换阈值减少抖动。无反馈超过 1.5 秒或四倍平滑 RTT 中的较大值时降低优先级，保留探测以便恢复。

`KAZE_STRIPE_SIZE` 可设为 64–256，默认 128。数据立即发送，条带填满、切换路径或空闲 12 ms 后的下一次调度发送修复包。超过 128 包时按奇偶序号分两组。每组按测得丢包率 p 计算 ceil(k × p / (1 − p))，限 1–64 包，受发送预算约束。接收端在每组独立恢复，冗余不足时保留 SACK 重传。TCP/TLS 不附加流修复包。启动日志显示 RS 运算内核，依次检测 x86-64 AVX-512BW、AVX2 或 ARM64 NEON，其余使用标量实现。

### 固定目标 UDP 中继

```bash
./kaze middle --bind 127.0.0.1:9100 --upstream 127.0.0.1:9000 --from 127.0.0.1
./kaze client --server 127.0.0.1:9100 --listen 127.0.0.1:8080
```

在 9000 端口运行前述单端口服务端。只在客户端和服务端配置 PSK。中继按来源地址和端口维护最多 64 个映射，客户端静默 60 秒后回收。中继能看到地址、时间、包长和公开帧头，无法解密会话载荷。来源 IP 筛选不能认证发送者，请另外限制网络访问。该模式用于 Kaze，两端及中继均未验证与 tsubasa 的协议互通。

### QUIC、TLS 与外部 FakeTCP

```bash
./kaze server --bind 127.0.0.1:9000 --transport auto --cert server.pem --key server.key --target 127.0.0.1:8000
./kaze client --server 127.0.0.1:9000 --transport auto --ca ca.pem --server-name localhost --listen 127.0.0.1:8080
```

--transport udp 为默认值。tls 只接收 TLS 流量。auto 要求启动时能建立经过证书验证的 TLS 连接，默认复用 UDP 的首个端口号，可通过 --tls-bind 和 --tls-server 分开指定。--server-name 必须匹配证书 SAN。TLS 内仍有 PSK 认证和会话加密。

将上面两条命令的 `--transport auto` 同时改为 `--transport quic` 即可使用单端口 QUIC。优先使用 QUIC DATAGRAM，超过当前数据报上限的帧走独立单向流。TLS 和 QUIC 使用 rustls，ALPN 为 kaze/2，优先协商 X25519MLKEM768。无重试时外层 TLS 1.3 可以在一个往返内完成密钥协商，内层 Kaze 仍需独立四步握手。纯 UDP 沿用原有密钥交换。未实现浏览器指纹仿真、站点转发或系统 TCP 指纹仿真。

UDP 和 auto 支持原有的 FakeTCP 外部后端。两个环境变量也接受长度相等且互不重叠的连续端口段，例如 `KAZE_LOCAL_PORT=7100-7103` 与 `KAZE_BACKEND_PORT=7200-7203`，按位置配对。Windows 也需单独部署外部后端。两端各自设置 KAZE_LOCAL_PORT 与 KAZE_BACKEND_PORT 为两个不同的本机 UDP 端口，外部程序在后者接收并从该端口回传完整 Kaze 帧。两端的外部程序负责实际链路和权限。仅 UDP 和 FakeTCP 注册时可双向切换，追加 TLS 后按 UDP → FakeTCP → TLS → UDP 轮转。迁移时重新换钥，旧路径排空 200 ms。没有内置 raw socket、Npcap 或 WinDivert 驱动。CI 覆盖载体切换状态机，未验证第三方后端的实际网络表现。

### Linux TUN

需要 /dev/net/tun、iproute2 和 CAP_NET_ADMIN。仅在受控网络使用。单个 TUN 服务端限定一对端点。用以下命令替换两端的代理模式参数。

```bash
./kaze server --bind 192.0.2.2:9000 --tun kaze0 --tun-cidr 10.77.0.1/30 --tun-mtu 1280
./kaze client --server 192.0.2.2:9000 --tun kaze0 --tun-cidr 10.77.0.2/30 --tun-mtu 1280
```

使用实际可达的外层地址替换文档示例地址。工具只配置设备 MTU、启用状态和所给 CIDR。转发、NAT、默认路由与防火墙由管理员管理。其他平台使用 --tun 会明确报错。

## 压测与观测

```bash
./kaze server --bind 127.0.0.1:9000
./kaze client --server 127.0.0.1:9000 --bench --seconds 10 --settle 2 --size 1000 --mbps 12 --paths 2
```

未启用 TUN 的 Rust 服务端回显已认证数据报。sent 仅含成功提交的包，backpressure 为本地拒发次数，received 和 loss_pct 以等待期结束时的回显为准。goodput_mbps 是回显载荷除以发送时长，amplification 仅含 Kaze 层开销。延迟是收到回显的样本往返时间。使用 --metrics 127.0.0.1:9100 和 --score 10 开启 HTTP 与周期 JSON。/healthz 表示进程可响应，服务端 /metrics 当前仅显示一次采样中的一个会话。

可用 --tier 0..4 调整初始 RS 冗余，--max-mbps 默认 200，--memory 指定客户端路径记忆文件。控制参数见 [config.rs](src/config.rs)。实现未经独立安全审计，避免将未经认证的本地接口暴露到公网。

CI 在 Linux、macOS 和 Windows 测试并构建。Linux 还执行 [双进程互操作测试](scripts/rust_smoke.sh) 和 [netem 压测](scripts/rust_netem.sh)。后者需要网络命名空间权限，双向各施加 30 ms、2% 丢包、20 Mbps 限速。原 Python 脚本与压测基线保留在 [PYTHON.md](PYTHON.md)。
