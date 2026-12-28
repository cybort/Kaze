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

从源码构建需要 Rust 1.89 或更新的 stable，以便在稳定工具链上编译 AVX-512 内核。Linux 还需 C 工具链。使用以下命令可复现依赖版本。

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

### SOCKS5（支持 RFC 1929 用户名/密码认证）

```bash
./kaze server --bind 127.0.0.1:9000 --allow-dial
./kaze client --server 127.0.0.1:9000 --socks5 127.0.0.1:1080

# 开启 RFC 1929 用户名/密码认证。生产环境优先用 KAZE_SOCKS5_USER / KAZE_SOCKS5_PASS，避免密码出现在进程参数里。
./kaze client --server 127.0.0.1:9000 --socks5 127.0.0.1:1080 --socks5-user alice --socks5-pass s3cr3t
```

服务端默认拒绝动态拨号。开启 `--allow-dial` 后，持有 PSK 的客户端能请求服务端连接 IPv4、域名或 IPv6（`[addr]:port`）目标地址。请限制出口网络和可访问的内网服务。未配置认证时保持无认证（方法 `0x00`）兼容；配置 `--socks5-user` 与 `--socks5-pass`（须成对提供、各 1–255 字节）后仅接受 RFC 1929（方法 `0x02`）并使用常量时间比对校验凭据。RFC 1929 在 SOCKS5 本地 TCP 上以明文传递凭据，监听地址应限制在可信本机或受控网络。无 UDP ASSOCIATE 或 BIND。

### 流模式开关（`--stream` / `-stream`）与透明截流（TPROXY / REDIRECT）

两端默认开启流式 TCP 终结代拨（`--stream` / `-stream`，环境变量 `KAZE_STREAM` 支持 `1/0/true/false/yes/no/on/off`，默认 `true`）。使用 `--no-stream` / `-no-stream` 或 `--stream=false` 可关闭流模式：服务端将拒绝入站 `OPEN`/`DIAL` 请求仅保留数据报隧道，客户端若同时指定 `--listen`/`--socks5`/`--tproxy`/`--redir` 会直接报错退出。

Linux 客户端支持通过透明代理自动截流并经 `DIAL<host:port>` 交由服务端代拨（服务端须开启 `--allow-dial`，非 Linux 平台调用将返回明确不支持错误）：

```bash
# TPROXY 模式（内核开启 IP_TRANSPARENT / IPV6_TRANSPARENT，从 local_addr 提取原始目的地址；也可用 KAZE_TPROXY）
./kaze client --server 192.0.2.2:9000 --tproxy 0.0.0.0:12345

# REDIRECT 模式（调用 SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST 获取原始目的地址；也可用 KAZE_REDIR）
./kaze client --server 192.0.2.2:9000 --redir 0.0.0.0:12346
```

透明代理内置自环拦截：直连到监听端口且目的地址属于本机（含通配监听下的接口地址）时拒绝转发。链路本地或带 scope 的 IPv6 目的地址会被拒绝，因为接口索引只在本机有效，不能原样交给对端代拨。

### 并发与出口选择

[弱网传输设计对照和验证方法](docs/transport-1.7.md) 记录了从 kcp-over-tcp 1.5.0 到 1.7.1 的功能取舍。以下功能需要使用包含本次更新的源码构建。运行 `kaze version` 查看平台和 FEC 内核，`kaze version --short` 只打印包版本。

客户端和服务端按流轮转发送。新流在质量相近的路径中优先避开双向繁忙路径。双方支持增量修复时，接收端可按条带缺口额外请求一次新校验包，默认最多两个。旧端沿用原纠错与重传流程。

服务端可用 `--outbound-ip 192.0.2.10` 为固定转发和 DIAL 的目标 TCP 连接指定本机源地址，请换成实际地址。绑定失败或目标地址族不匹配时连接失败。此选项不指定网卡索引，不改变 DNS、TUN 和隧道监听地址，具体出口由系统路由决定。

客户端 `--server` / `--tls-server` 可以省略端口：`example.com`、`1.2.3.4`、`[2001:db8::1]` 默认连 443，QUIC 客户端同样适用；显式 `host:port` 与端口段解析保持不变。主机名远端默认每 60 秒重新解析（`--dns-refresh-secs` / `KAZE_DNS_REFRESH_SECS`，`0` 关闭）。周期 DNS 刷新只作用于 UDP 与 fake-TCP 路径，不会迁移已建立的 QUIC/TLS 连接。若新结果仍包含当前 IP 则不切换；解析失败只记日志并保留现有对端。解析结果不再包含当前 IP 时，客户端在不拆除会话的前提下更新 UDP 对端或重建 fake-TCP 路径。握手完成后若超过 2 秒没有收到对端数据，QUIC/TLS 客户端会重新解析 `--server`（不是 `--tls-server`），并在返回多个地址时重连到下一个远端。

`--outbound-interface <iface>`（或 `KAZE_OUTBOUND_INTERFACE`）把出站 UDP、TCP/TLS、用户态/原始 fake-TCP 以及 fallback 出站套接字绑到指定网卡。Linux 使用 `SO_BINDTODEVICE`（通常需要 `CAP_NET_RAW`），macOS/BSD 使用 `IP_BOUND_IF` / `IPV6_BOUND_IF`，Windows 使用接口索引或友好名配合 `IP_UNICAST_IF` / `IPV6_UNICAST_IF`。接口不存在、权限不足，或与 `--outbound-ip` 地址不属于同一接口时，进程会给出明确错误并退出。

### 条带纠错和多端口

以下扩展需要两端使用含此更新的 Rust 构建。v2.0.0 与 Python 对端通过能力协商沿用原来的流传输。

```bash
./kaze server --bind 127.0.0.1:9000-9003 --target 127.0.0.1:8000
./kaze client --server 127.0.0.1:9000-9003 --listen 127.0.0.1:8080
```

UDP、QUIC、TLS 和 fake-TCP 的端口解析支持最多 16 个不重复端口，例如 `127.0.0.1:9000,9010-9012`。路径数取端口数与 `--paths` 的较大值。握手按端口重试。建立会话后，每端每 250 ms 分别测量各路径的发送成功率。反馈可以走另一条路径。优先使用丢包少的路径，结合往返时间与切换阈值减少抖动。无反馈超过 1.5 秒或四倍平滑 RTT 中的较大值时降低优先级，保留探测以便恢复。会话进行中若超过 2 秒没有收到对端数据，客户端会轮换端口段中的下一端口并继续发送，用于端口被封或整段路径中断后的恢复。

`KAZE_STRIPE_SIZE` 可设为 64–256，默认 128。数据立即发送，条带填满、切换路径或空闲 12 ms 后的下一次调度发送修复包。超过 128 包时按奇偶序号分两组。每组按测得丢包率 p 计算 ceil(k × p / (1 − p))；p 为 0 时仍保留 1 个修复包，其余情况限制在 1–64 包，并受发送预算约束。接收端在每组独立恢复，冗余不足时保留 SACK 重传。TCP/TLS 不附加流修复包。启动日志显示 RS 运算内核，依次检测 x86-64 AVX-512BW、AVX2 或 ARM64 NEON，其余使用标量实现。


### UDP 线路混淆模式（`--obfs <none|text|random>`）

`kaze server` 与 `kaze client` 均支持 `--obfs <none|text|random>`（或环境变量 `KAZE_OBFS`，大小写不敏感，默认 `none`）。两种混淆模式都只作用于 `--transport udp`，与其他传输组合时会直接报错退出；二者都通过域分离 HKDF-SHA256 复用既有 `KAZE_PSK`，无需配置第二套密钥，且彼此严格域分离（`text` 使用 salt `kaze-text-obfs-v1`，`random` 使用 salt `kaze-random-obfs-v1`）。

| 模式 | 别名 | 线路外观 | 定位 |
|---|---|---|---|
| `none` | `off` | 原始 Kaze 二进制帧（明文 `KZ` 魔数与会话头） | 默认，不做外形混淆 |
| `text` | `lexis` | 纯小写英文单词序列 | 伪装成自然语言文本，保留词频、统计不可区分与 honey-cipher 特性 |
| `random` | `rand` | 均匀随机字节串，长度带随机填充 | 纯随机混淆，无可识别协议特征，抵抗按包长识别 |

#### 纯随机混淆模式（`--obfs random`）

```bash
./kaze server --bind 127.0.0.1:9000 --obfs random --target 127.0.0.1:8000
KAZE_OBFS=random ./kaze client --server 127.0.0.1:9000 --listen 127.0.0.1:8080 --paths 1
```

- **密钥派生**：以 `kaze-random-obfs-v1` 为 salt 对 `KAZE_PSK` 做 HKDF-SHA256，派生客户端→服务端与服务端→客户端两个独立方向子密钥。每个报文携带 16 字节随机 salt，再由方向子密钥与该 salt 派生本次报文的 ChaCha20-Poly1305 密钥与 nonce，方向字节与 salt 同时作为 AAD。
- **零明文头**：线路格式为 `[16B 随机 salt][密文 || 16B 认证标签]`，没有 `KZ` 魔数、明文计数器或明文长度字段；salt、密文与标签整体与均匀随机字节串不可区分。
- **随机长度填充**：加密内部为 `[u16_be payload_len][u64_be seq][payload][随机填充]`，填充长度在 0..=255 字节内均匀随机（接近 16384 字节接收缓冲上限时自动缩短，保证数据报不超过接收缓冲）。
- **防重放与乱序**：单调序号 `seq` 位于密文内部。接收端按 `(监听端口, 对端地址)` 维护 1024 宽滑动窗口，窗口内乱序可达，重复或过旧的序号被丢弃；服务端另维护最近报文 salt 缓存，客户端 NAT 换端口后仍能接收后续报文，同时拒绝换端口后的原样重放。新对端地址的首个通过认证的报文可从任意序号开始。
- **方向隔离**：两个方向密钥不同，反射回来的报文无法通过认证。
- **错误处理**：解密或认证失败、格式错误、重放的报文一律静默丢弃，不崩溃，也不区分错误类型。

### 自然语言文本混淆模式（`--obfs text` / `lexis-text-cipher`）

`crates/lexis-text-cipher` 是从 `lexis-tunnel` v2/v4（`bb-k-v4s`）拆出的独立可插拔 Rust 组件，不反向依赖 Kaze，可直接嵌入其他项目。在 Kaze 中可通过 `--obfs text`（或环境变量 `KAZE_OBFS=text`）在 UDP 传输层启用，直接通过域分离 HKDF-SHA256 复用既有 `KAZE_PSK`，无需配置第二套密钥：

```bash
./kaze server --bind 127.0.0.1:9000 --obfs text --target 127.0.0.1:8000
./kaze client --server 127.0.0.1:9000 --obfs text --listen 127.0.0.1:8080 --paths 1
```

核心安全与统计特性：

- **自然语言词频**：内嵌 46,701 词英语词表（源自 FrequencyWords / OpenSubtitles 2018，CC BY-SA 4.0），按 194 个近等频组执行 group-flat 量化（频率和恒为 2²⁴），每会话通过 AES-256-CTR Fisher-Yates 仅在同组内重排词序，任意密钥下词频分布与自然语料完全一致。
- **统计不可区分**：采用 HCTR2-AES256 宽块可调 SPRP 与 surjective bits-back DTE（`bb-k-v4s`），线路报文为纯小写英文单词序列，无固定魔数、无明文帧头、无确定性重复前缀，尾部比特由密钥派生 AES-128-CTR 流生成并做重编码校验。
- **Honey-Cipher**：采用模化长度编码（任意 16-bit 长度字段在任意密钥下都解码为合法范围长度，配合 `SmallFramePolicy::Honey` 消除小包填充区分器）；`open_frame_honey` 为全函数，错密钥或伪造文本解密绝不报错/崩溃，并稳定输出符合自然语言词频分布的诱饵文本。

### 固定目标 UDP 中继

```bash
./kaze middle --bind 127.0.0.1:9100-9103 --upstream 127.0.0.1:9000-9003 --from 127.0.0.1
./kaze client --server 127.0.0.1:9100-9103 --listen 127.0.0.1:8080
```

中继的 `--bind` 与 `--upstream` 都可以是端口段；上游若只给一个端口，则所有入口都转到该端口。只在客户端和服务端配置 PSK。中继按入口端口、来源地址和端口维护最多 256 个映射，客户端静默 60 秒后回收。中继能看到地址、时间、包长和公开帧头，无法解密会话载荷。来源 IP 筛选不能认证发送者，请另外限制网络访问。该模式用于 Kaze，两端及中继均未验证与 tsubasa 的协议互通。

### QUIC、TLS、浏览器外形（Chrome / Firefox / Safari）与 fake-TCP

```bash
./kaze server --bind 127.0.0.1:9000-9003 --transport auto --cert server.pem --key server.key --fallback 127.0.0.1:443 --target 127.0.0.1:8000
./kaze client --server 127.0.0.1:9000-9003 --transport auto --ca ca.pem --server-name localhost --profile firefox --listen 127.0.0.1:8080
```

--transport udp 为默认值。tls 只接收 TLS 流量。auto 同时监听 UDP 与 TLS 端口段。--server-name 必须匹配证书 SAN。TLS 内仍有 PSK 认证和会话加密。将 `--transport auto` 改为 `--transport quic` 即可使用 QUIC 端口段。

客户端通过 `--profile chrome|firefox|safari`（或环境变量 `KAZE_PROFILE`，大小写不敏感，默认 `chrome`）选择握手外形，服务端自动识别并承接所有内置与自定义外形，无需额外配置：

| 外形 | TLS JA4 | TLS 特征 | QUIC JA4 / Initial 特征 |
| --- | --- | --- | --- |
| `chrome` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | Chrome 158：GREASE、扩展乱序、15 套件、ALPN `h2`/`http/1.1`、ECH GREASE、`trust_anchors`、X25519MLKEM768 | `q13d0312h3_55b375c5d22e_0013de7f128d`；v1、8B DCID、空 SCID、PN 1、1250B |
| `firefox` | `t13d1715h2_5b57614c22b0_3d5424432f57` | 现代 Firefox NSS：无 GREASE、固定扩展顺序、17 套件、`delegated_credentials`、`record_size_limit`、`padding`、X25519MLKEM768 | `q13d0311h3_55b375c5d22e_21b3f4070d39`；v1、8B DCID、8B SCID、PN 0、1337B（Neqo） |
| `safari` | `t13d2014h2_a09f3c656075_bc9697111b83` | 现代 Safari（Apple BoringSSL）：首尾 GREASE、固定扩展顺序、20 套件、`supported_versions` 含 GREASE、zlib 证书压缩、`padding`、X25519MLKEM768 | `q13d0311h3_55b375c5d22e_736b64557567`；v1、16B DCID、8B SCID、PN 0、1200B（Apple QUIC） |

所有外形均在 1 个往返内完成 X25519MLKEM768 后量子混合密钥就绪。服务端用 `--fallback` 把无法通过 PSK 识别的 TCP/TLS 或 UDP/QUIC 探测透明转到真实网站，探测方看到的是该网站的证书与响应。

#### 扩展自定义外形接口

核心外形抽象位于 [`src/profile.rs`](src/profile.rs)，提供公共 trait `HandshakeProfile` 与注册表 `ProfileRegistry`：

```rust
use kaze::profile::{HandshakeProfile, ProfileRegistry, QuicProfileSpec, TlsProfileSpec};
use std::sync::Arc;

struct MyProfile;
impl HandshakeProfile for MyProfile {
    fn name(&self) -> &'static str { "my-browser" }
    fn description(&self) -> &'static str { "Custom browser profile" }
    fn tls_spec(&self) -> TlsProfileSpec { /* 套件、GREASE、扩展顺序、ALPN、key_share 等 */ todo!() }
    fn quic_spec(&self) -> QuicProfileSpec { /* QUIC 版本、DCID/SCID、PN、填充、传输参数等 */ todo!() }
}

let mut registry = ProfileRegistry::with_builtins();
registry.register(Arc::new(MyProfile));
let profile = registry.resolve("my-browser")?;
```

接入 `tls13::client_handshake_with_profile` 与 `quic::client_with_profile` 即可复用完整握手、证书校验与回落路径，无需修改核心 TLS/QUIC 代码。

`--transport faketcp` 使用仓库内实现的 fake-TCP，支持跨平台内核 RST 抑制、按 OS 协议栈拟真、RFC 5961 严格 RST 校验、FIN 四次挥手以及被动学习对端 MSS：

- **协议栈外形（`--faketcp-stack <auto|linux|windows|macos>` / `KAZE_FAKETCP_STACK`，默认 `auto`）**：客户端默认跟随 `--profile`（`chrome`/`firefox` 对应 Windows：TTL 128、无 Timestamps、WScale 8、经典 Windows SYN 选项顺序；`safari` 对应 macOS：TTL 64、带 Timestamps、WScale 6；服务端在 `auto` 下默认使用 Linux 栈外形且 SYN-ACK 的 IPv4 IP ID 为 0），可通过 `--faketcp-stack` 强制覆盖。每个连接使用随机递增 IPv4 IP ID、平滑动态接收窗口与按载荷自适应 `PSH`。
- **自动防火墙（`--auto-firewall` / `--no-auto-firewall` / `KAZE_AUTO_FIREWALL`）**：在原始套接字 / WinDivert 的 raw fake-TCP 模式下**默认开启**（Linux 优先 `nftables`、回退 `iptables`/`ip6tables`，Windows 使用按 `localip`/`remoteip`/`remoteport` 收窄的 `netsh advfirewall`），幂等插入并在 Ctrl-C 或 Unix `SIGTERM` 退出时自动清理。macOS 上 fake-TCP 目前走用户态 UDP 承载，不运行 raw fake-TCP，CLI 也不会安装自动防火墙；`src/firewall.rs` 中的 `pf` 后端保留给直接调用或后续接入。用户态测试模式（`KAZE_FAKETCP_USERSPACE=1`）或非 fake-TCP 模式不会安装防火墙规则。无权限或缺少命令时仅输出警告与等效手动规则，不会崩溃。
- **被动 MSS 学习与黑洞钳制**：握手阶段从对端 `SYN`/`SYN-ACK` 解析并钳制 peer MSS，直接接入 `MtuBudget` 上界。连续 MTU 黑洞触发时，先把 peer MSS 加上 IP 头与 TCP 头得到外层包长，再与 `1200` 字节外层 PMTU 比较，取二者较小值作为钳制后的外层 PMTU。
- Linux 在具备 `CAP_NET_RAW` 时走原始套接字；Windows 在存在 `WinDivert.dll` 时按端口收窄 WinDivert 过滤并重注入非匹配报文，避免影响本机其他 TCP 连接。macOS 当前使用用户态 UDP 承载 fake-TCP 报文。无上述权限时可用 `KAZE_FAKETCP_USERSPACE=1` 在本机用 UDP 承载同样的 IP/TCP 报文，便于测试。服务端与客户端都接受真实线路上的端口段。
- **TLS 记录伪装（`--faketcp-camouflage none|tls` / `KAZE_FAKETCP_CAMOUFLAGE`，默认 `none`）**：`none` 与现有对端完全兼容，fake-TCP 载荷仍是明文 Kaze 帧。`tls` 在 fake-TCP 握手之后复用 `--profile` 外形完成 TLS 1.3 握手，随后把每个 Kaze 帧封进 `0x17 0x03 0x03 <len>` Application Data 记录，线路上看不到明文 `KZ` 与会话头。服务端需要 `--cert`/`--key`，客户端需要 `--ca`。`MtuBudget` 仍按 TCP 头计算 peer MSS，并额外预留 37 字节（TLS 记录头、显式序号、认证标签、内容类型与长度前缀共 32 字节，另留 5 字节余量）。
- **主动探测回落**：fake-TCP 服务端配置 `--fallback` 后，未通过 Kaze 认证的探测（HTTP 请求、普通 TLS ClientHello、认证失败载荷）会透明转到 fallback 目标，而不是静默丢弃或回 Kaze 错误。已认证会话不受影响。回落并发受 32 路上限、30 秒空闲超时和 16 KiB 缓冲限制，并在 FIN/RST/关闭时清理。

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

可用 --tier 0..4 调整初始 RS 冗余，--max-mbps 默认 200，--memory 指定客户端路径记忆文件。`--max-up-mbps` / `KAZE_MAX_UP_MBPS` 限制客户端到服务端的本地 TX，`--max-down-mbps` / `KAZE_MAX_DOWN_MBPS` 限制服务端到客户端的本地 TX。二者都是每会话线速上限（含 FEC、TLS camouflage 记录头，以及 fake-TCP/IP 传输头），不是服务端全部会话合计。有效本地 TX 优先级为：本端方向 CLI 旗标 > 对应环境变量 > `--max-mbps` > 默认 200。客户端配置 download 上限或服务端配置 upload 上限时只警告，因为本地 pacing 不能限制对端 TX。控制参数见 [config.rs](src/config.rs)。实现未经独立安全审计，避免将未经认证的本地接口暴露到公网。

客户端 fake-TCP 可用 `--idle-rotate-secs` / `KAZE_IDLE_ROTATE_SECS` 在握手完成后、会话空闲达到该秒数时更换临时源端口。默认 0 关闭；非 0 值必须 ≥ 30。该选项只作用于客户端 fake-TCP，UDP/QUIC/TLS 会忽略并记录一次说明。轮换与 DNS 热切换互斥；校验失败时保留旧路径并指数退避。

CI 在 Linux、macOS 和 Windows 测试并构建。Linux 还执行 [双进程互操作测试](scripts/rust_smoke.sh) 和 [netem 压测](scripts/rust_netem.sh)。后者需要网络命名空间权限，双向各施加 30 ms、2% 丢包、20 Mbps 限速。原 Python 脚本与压测基线保留在 [PYTHON.md](PYTHON.md)。
