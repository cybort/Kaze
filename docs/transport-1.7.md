# 弱网传输设计取舍

对照日期为 2026-12-26。上游 [filefox/kcp-over-tcp 发布记录](https://github.com/filefox/kcp-over-tcp/releases) 最新是 [v1.7.1](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.7.1)，源码锚点为 [15bb661](https://github.com/filefox/kcp-over-tcp/tree/15bb6612fa3aa02a587bf262b7f923899b9f9099)。Kaze 的对照基线是 [376948b](https://github.com/cybort/Kaze/commit/376948b4509cda015ef5b20822b8d4107a0ac3ea)。上游为 AGPL-3.0，下面的改动在 Kaze 现有 Rust 会话实现内独立编写，未引入上游代码或依赖。两个项目的线协议不能互通。

## 各版本与 Kaze 的差异

| 版本 | 上游的主要变化 | Kaze 的选择 |
|---|---|---|
| [1.3.2](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.3.2) 至 [1.4.1](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.4.1) | RTT 调窗、低核数机器的吞吐与内存优化、多档 FEC、按交付效果回退 | 沿用单个速率控制器和丢包补偿预算。重传扫描在确认超时后才复制载荷 |
| [1.5.0](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.5.0) | RS 数据组扩大至 40，最高 95% 冗余，逐会话协商，按探测阶段分析丢包，多管并行 | 保留流与数据报分离。新增的修复能力按会话协商。直接提升冗余上限可能挤占有效载荷，先按缺口补发 |
| [1.5.1](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.5.1) 至 [1.5.3](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.5.3) | 带宽硬上限、解码缓存、高 RTT 稳定性、脚本版号、自动协商加密套件 | 保留线速令牌桶，限制增量修复缓存，增加 version --short。未改认证与密码套件 |
| [1.5.4](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.5.4) 至 [1.5.6](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.5.6) | 高 BDP 最多八管、扩缩容滞回、短突发平滑、增量 RS-HARQ、低流量优先单管 | Kaze 的数据报已有 HARQ。本次将增量修复扩展到有序流，仍以原有 SACK 重传兜底。沿用已建立的路径，避免为短请求额外建连 |
| [1.6.0](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.6.0) 至 [1.6.3](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.6.3) | 端口复用、域名热切换、多端口、昼夜带宽先验、浏览器外形更新 | 地址解析增加离散端口与区间混用。保留显式端口和系统解析器。客户端主机名远端可省略端口（默认 443，含 QUIC），并按 `--dns-refresh-secs` 周期重解析。周期 DNS 刷新只作用于 UDP 与 fake-TCP 路径，不会迁移已建立的 QUIC/TLS 连接。握手完成后若超过 2 秒没有收到对端数据，QUIC/TLS 客户端会另行做停滞轮换：重新解析 `--server`（不是 `--tls-server`），若返回多个远端则重连到下一个地址。未增加昼夜学习或内核分流 |
| [1.7.0](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.7.0) | 滑窗 StreamFEC、滚动 XOR 和 Cauchy SIMD、乱序容忍、单向时延反馈、动态批量发送 | 先解决临时乱序导致的误报，维持 28 字节反馈与原条带。滑窗会改变修复包的覆盖范围，需要单独协商和评测。没有新增单向时钟估算 |
| [1.7.1](https://github.com/filefox/kcp-over-tcp/releases/tag/v1.7.1) | 后台扩管、按双向负载为交互流选路、按会话调度、多网卡绑定与部署脚本 | 双端轮转发送，首包优先选择负载较低的可用路径。为服务端目标 TCP 连接增加源 IP 绑定，并可用 `--outbound-interface` 把出站套接字绑到指定网卡 |

## 为什么优先处理排队

原先一个会话只保存一个待发送事件。只要该流发送窗口耗尽，后续流的 OPEN 也要等待 ACK。新调度器按流保序，每轮每流尝试一帧，一次调用最多尝试 64 次。所有流都受阻时立即交还事件循环。额外的暂存区最多 256 帧，原有通道仍有自身上限。每个 TCP 读取任务最多持有 16 个 8 KiB 读取额度，额度从读取前一直保留到帧获准发送或被取消。这样单个大流无法占满共享队列。多条流仍可能形成共享背压。此设计没有对每条流承诺固定带宽。

选路时统计双向流载荷，用当前和上一段 100 ms 的字节数衡量最近负载。最优路径达到 64 KiB 时，只考虑负载不足一半、RTT 至多高 10 ms、估计丢包率至多高 0.5 个百分点的活跃路径。仅在初次分配时用此偏好，后续使用原来的路径固定与切换阈值。阈值为初始工程参数，尚无公网最优性结论。

对已协商条带的连续大包，前四包立即确认，随后每四包合并确认。小于 512 字节的段、乱序、补洞与重复段优先立即反馈，剩余 ACK 在下一次会话调度尝试发送。令牌不足时保留最新累计 ACK。数据报反馈独立维护每路径最多 256 序号的待定窗口，按 0.75 倍平滑 RTT 等待 15–80 ms，超窗提前结算。只上报已结算的序号前缀，迟到包不再改变已报告的丢包数。该等待仅作用于统计。

## 增量修复的边界

双方同时协商 STREAM、STRIPE、HARQ 和 STRIPE_HARQ（位 10）才会发出加密的 StripeNack（0x1a）。请求体 12 字节，包含流 ID、首序号、条带长度、编码组号和缺口数。已有的 StreamRepair 格式保持不变。发送端按会话最多保留 32 个编码组、2 MiB 源符号缓冲容量，1.5 秒过期。元数据和接收缓存另计。

接收端必须先收到至少一行校验数据，才知道组边界。等待乱序窗口之后，每组至多请求一次，默认缺口上限为 2。发送端只选择未发送的校验行，消费缓存后重复请求无效。发送预算、HARQ 比例和行号上限仍生效。所有校验包丢失、反馈丢失、缓存淘汰或缺口过大时走原有重传。旧对端不接收新消息。

## Phase 3 工程取舍

方向带宽上限 `--max-up-mbps` / `--max-down-mbps`（`KAZE_MAX_UP_MBPS` / `KAZE_MAX_DOWN_MBPS`）按客户端视角解释：`up` 限制客户端发往服务端的本地 TX，`down` 限制服务端发往客户端的本地 TX。上限是每会话线速（含 FEC、TLS camouflage 记录头，以及 fake-TCP/IP 传输头），不是服务端全部会话的合计。空闲轮换只统计业务收发，自动 failover 探测和路径准入重试不刷新业务时钟；某一备用路径处于 `pending_plain` 时只跳过该路径。有效本地 TX 的优先级为：本端方向 CLI 旗标 > 对应环境变量 > `--max-mbps` > 默认 200。本端若配置了对向旗标，只记录一次警告，因为本地 pacing 只能限制本地 TX。

客户端 fake-TCP 可用 `--idle-rotate-secs` / `KAZE_IDLE_ROTATE_SECS` 在会话空闲后更换临时源端口。默认 0 关闭；非 0 且小于 30 会在启动时报错。UDP、QUIC、TLS 会忽略该选项，避免 UDP 耗尽服务端 16 路径表。轮换与 `--dns-refresh-secs` 路径替换互斥，失败时保留旧路径并按 `2 * idle_rotate_secs` 起指数退避，上限 1800 秒。

**`share_port`（`:443` 共存）暂缓。** Linux `SOCK_RAW` 在 `LOCAL_IN` 之后收包，仅靠动态 nftables set 无法把 Kaze 流量与同机 `:443` TCP 监听隔离。真正实现需要纯 Rust `nfnetlink_queue`（NFQUEUE），并具备崩溃旁路、IPv4/IPv6 对等，以及与 `--auto-firewall` / `--fallback` 的协同，适合单独的 Linux PR。当前 `--fallback` 已能把探测转到真实后端。

**滑窗 `StreamFEC` 暂缓。** 它会改变线格式并需要能力协商。现有 `scripts/mixed_load.py` 只跑回环且使用 `--max-mbps 16`。等到 netem 丢包基准能把尾延迟与 Kaze 现有条带 RS-FEC + `StripeNack` 对比后再做。

## 验证方法

运行 `cargo test --workspace --locked`，再运行 `cargo build --release --locked` 和 `bash scripts/rust_smoke.sh target/release/kaze`。进程测试要求先安装 Python 参考包。重点回归项如下。

- `blocked_stream_does_not_hold_new_open` 验证零窗口与半关闭顺序。
- `bulk_ack_coalescing_and_interactive_path` 在连续 80 个 1 KiB 段且中途无定时刷新时观察 23 个 ACK，验证反向繁忙与空闲回落。
- `incremental_stripe_repair_uses_fresh_rows_and_negotiates` 丢弃 64 包中的 3 包，初始 1 个校验包，增发 2 个，验证字节一致性及旧端回退。
- `reorder_then_loss` 验证重复、短乱序、超时、迟到与大跳号。以上均为受控回归条件，不能由此推断公网吞吐增益。

## 并发对照压测

```bash
python scripts/mixed_load.py ./kaze-old ./target/release/kaze ./target/release/kaze ./kaze-old
```

每轮在本机启动独立的回显目标、服务端和客户端，双方均传入 `--max-mbps 16`，客户端使用两条 UDP 路径。预热后从一个 TCP 连接发送 4 MiB 并验证回显。200 ms 后开始每 50 ms 创建一个新的 TCP 连接，共 30 次，各自校验 64 字节回显。独立线程发起每个请求，慢请求不会阻止后续采样。JSON 给出大流完成时间、短请求的第 16、29 个有序样本和最大值。短请求耗时包括本地 TCP 建连、隧道开流和回显。该测试主要暴露共享排队问题，回环结果不代表公网时延或带宽上限。
