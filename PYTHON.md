# Kaze Python v0.2.0

[![CI](https://github.com/cybort/Kaze/actions/workflows/ci.yml/badge.svg)](https://github.com/cybort/Kaze/actions/workflows/ci.yml)

Kaze 是面向弱网的实验性 Python 隧道。单个会话同时提供有序字节流和不可靠数据报。CLI 支持固定目标 TCP 转发、双端回显压测、多源端口 UDP、TLS 1.3 及外接 FakeTCP 后端。协议 v2 要求两端同步升级。

## 快速验证

Python 3.11+，在仓库根目录执行以下命令。Windows 可用 cmd 的 set KAZE_PSK=... 设置同一密钥。

```bash
python -m pip install .
python -c "import secrets; print(secrets.token_hex(32))"
```

将生成的 64 位十六进制随机字符串通过安全渠道分别设置到两端的 KAZE_PSK 环境变量。每对端点使用独立密钥。不要把密钥提交到仓库。以下示例在同一台机器上打开三个终端。

```bash
# 1. 仅供验证的目标服务
python -m http.server 8000 --bind 127.0.0.1

# 2. 服务端
python -m kaze server 127.0.0.1:4400 --target 127.0.0.1:8000 --paths 2

# 3. 客户端
python -m kaze client 127.0.0.1:4400 --listen 127.0.0.1:8080 --paths 2 --metrics 9100 --score 10
```

访问 http://127.0.0.1:8080/ 。跨机使用时，将服务端监听地址和客户端连接地址改为实际 IPv4 地址。路径数 N 占用从指定端口开始连续 N 个 UDP 端口，各自对应独立源端口。流按路径评分固定发送，停滞时才尝试换路。应用需要自行处理 send_stream 和 send_datagram 返回 False 的背压。

## 载体与迁移

- 默认 --transport udp。--transport tls 只用 TLS。--transport auto 同时建立 UDP 和 TLS，服务端追加 --cert server.pem --key server.key，客户端追加 --ca ca.pem --server-name 证书中的DNS名称。TLS 1.3 校验服务端证书，仍需 KAZE_PSK。当前 auto 需要备用 TLS 在启动时可连接。
- 两端都指定 --faketcp-backend kaze.sidecar 即可把外部 FakeTCP 程序接入切换链。配置 KAZE_LOCAL_PORT 为本机 Kaze 的回环 UDP 端口，KAZE_BACKEND_PORT 为本机后端的回环 UDP 端口。后端从固定端口双向收发，一包对应一个完整 Kaze 帧，并自行管理远端地址、原生权限和外层 MTU。两端后端须预先建立通道。也可传入可信 Python 模块名，提供 open_backend(client, host, port)，返回具有同步 send(packet, now)、异步 receive() 和同步 close() 的对象。
- 仅注册 UDP 和 FakeTCP 时支持双向切换。三者齐备时按 UDP → FakeTCP → TLS → UDP 轮转。未安装后端时跳过 FakeTCP。仓库未内置 raw socket、WinDivert 或 Npcap 实现。测试直接连接两个本地适配端口，未验证外部后端的公网表现。
- 客户端发起迁移，在备选路径交换独立 X25519 公钥和随机数。新密钥绑定旧会话 HMAC 证明、会话号、载体和 epoch。新密钥加密的 BIND 提交绑定，旧密钥只在排空期接受有限数据帧。TLS 路径停用常规内层 ARQ 和数据报 FEC。备用 TLS 断开时移除该候选路径。迁移握手超过重试期或活动 TLS 断开时，可能需要重启两端。
- 初始握手由 PSK 认证 INIT，RESP 绑定握手记录，FINISH 与 READY 做密钥确认。数据使用 ChaCha20-Poly1305，按 epoch 维护 1024 包滑动重放窗口。仅接受主版本 2，未知能力位忽略。协议未经独立安全审计。

## 调参及诊断

默认值在 [config.py](kaze/config.py)。下表使用 KazeConfig 字段名，CLI 仅暴露常用参数，其他参数通过 Python API 设置。

| 功能 | 开关及默认值 | 说明 |
| --- | --- | --- |
| 重排 | reorder.enabled=True | 25 ms 或 16 包，交付队列 4096 条，满时淘汰最旧项 |
| 多路径 | path.enabled=True | 初始 RTO 500 ms，采样后取 80 ms 与 1.5×SRTT 的较大值，指数退避，max_retries=7，max_inflight=256 |
| 速率 | rate.enabled=True | 目标 20、下限 0.5、上限 30 Mbps，突发 65536 B，1.5 s 评估间隔，限速回退乘 0.75 |
| FEC | fec.enabled=True | --tier 0 起步，K/M 为 10/0、10/2、10/4、8/5、6/6。评估 2 s，验证 2.5 s，min_sample_bytes=8192，收益阈值 1.02，冷却 30 s |
| 尾组与 HARQ | fec.fec_tail_flush_ms=4，fec.harq_enabled=True | harq_timeout_ms=60，单组最多 2 个额外符号，累计修复预算为数据报载荷的 25% |
| 切换 | carrier.enabled=True，allow_faketcp=False | 外接后端启用 FakeTCP。丢包阈值 30%，持续 12 s，冷却 30 s，排空 200 ms |
| 包长探测 | mtu.size_probe_enabled=True | 外层 PMTU 1450，IPv4 头 20，预留填充 16 B。每 0.5 s 最多一对，每分钟 120 对，128 B 对照包。粗扫后重复确认并二分，TLS 下关闭 |
| 路径记忆 | resume.enabled=True | --memory 文件名启用 JSON 持久化。TTL 300 s，恢复取记忆带宽的 50%，上限 10 Mbps，验证 3 个 RTT，丢包超过 5% 或恢复 RTT 超过 1.5 倍则退回探测。冷启动无恢复上限 |
| 保活 | keepalive_s=5，idle_timeout_s=45 | 超时结束会话。--metrics 和 --score 默认关闭 |

--metrics 9100 在回环地址暴露 /healthz 和 Prometheus /metrics。--score 10 每 10 秒向 stderr 输出 JSON。重点查看 kaze_path_loss_rate、kaze_path_max_burst_len、kaze_fec_shortfall_total、kaze_wire_amplification_ratio 和 kaze_events_total。

数据报遥测按路径统计原始数据分片序号、缺口和突发，交付字节在重排和恢复后按会话累计。控制器使用同方向反馈，按发送载荷归一化，并在整个验证窗口内比较。乱序、反馈延迟及最后一段连续丢包会影响估计。探测依赖对照尺寸可达，窄于粗扫步长的黑洞可能漏检。

## 测试与压测

```bash
python -m unittest discover -s tests -v
bash scripts/netns_netem_bench.sh loopback
sudo env PYTHON="$(command -v python)" DELAY_MS=30 LOSS=2 RATE=20 DURATION=10 MBPS=12 TIER=0 bash scripts/netns_netem_bench.sh netem
```

脚本依次启动独立 UDP 和 TLS 双端进程，生成一次性证书和 PSK。loopback 需要 Bash 和 OpenSSL。netem 还需要 Linux、iproute2、sch_netem 和命名空间权限，仅对临时 veth 双向施加单向延迟、随机丢包百分比和 Mbit/s 限速。默认 5 秒发包、2 秒等待回显。结果按 JSON Lines 输出，GitHub Actions 上传 bench 产物。

- goodput_mbps 为回显成功的载荷位数除以发包时长，delivery 为收到回显数除以成功提交的数据报数，两者均反映往返路径。
- p99_ms 是收到回显的样本往返延迟第 99 百分位。wire_amplification 为客户端发出的 Kaze 帧字节除以应用提交的载荷字节，含握手和控制开销，不含 IP、UDP、TCP、TLS 及内核重传。
- 压测主动轮询全部活跃端口。默认 12 Mbps 是施加的负载，测得值不能代表吞吐上限。比较策略时请固定负载、时长、环境及丢包设置，重复多轮。

## 边界

当前运行层为 IPv4、单对端、每会话最多 1024 个流 ID。固定目标转发不解析 SOCKS5，也未提供 TUN、路由接管、NAT 端口重绑定或多租户服务。运行时网络指纹只包含路由选出的本地 IP。Python RS 编解码和事件循环调度可能限制高包速。请先在受控网络验证。

设计参考 [kcp-over-tcp](https://github.com/filefox/kcp-over-tcp) 和 [tsubasa](https://github.com/AFK-in-RL/tsubasa)。授权及第三方说明见 [MIT](LICENSE) 和 [NOTICE](NOTICE)。

## 已测基线

[GitHub Actions 运行 50612742225](https://github.com/cybort/Kaze/actions/runs/50612742225) 对应提交 054f79f。Ubuntu，1000 B 数据报，目标 12 Mbps，UDP 使用两个源端口。回环发送 5 秒，netem 发送 10 秒，单向 30 ms、2% 随机丢包、20 Mbps，两端均施加。停止发包后再等 2 秒。

| 环境 | 载体 | 发出 / 回显 | 有效 Mbps | 回显率 | Kaze 字节放大 | P99 RTT |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 回环 | UDP | 7499 / 7499 | 12.00 | 100% | 1.073× | 3.05 ms |
| 回环 | TLS | 7500 / 7500 | 12.00 | 100% | 1.071× | 3.09 ms |
| netem | UDP | 14998 / 14713 | 11.77 | 98.10% | 1.223× | 106.09 ms |
| netem | TLS | 2683 / 2433 | 1.95 | 90.68% | 1.072× | 3659.42 ms |

这是一次随机丢包实测。TLS 写入受背压约束，发出数较低。统计截止时仍在队列或链路上的包也算未回显，不能把差额直接解读成 TCP 永久丢包。完整 JSONL 可在该次运行的 bench 产物中查看。
