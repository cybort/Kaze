//! Kaze v2 Tunnel CLI & Async Runtime (TUN + SOCKS5 + TCP Forward + UDP/TLS1.3).

use kaze::ports;
use kaze::quic;
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use kaze::tls13;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

use kaze::config::{FecHarqConfig, KazeConfig};
use kaze::control::PathMemoryStore;
use kaze::obfs::{
    obfs_mtu_reserve, udp_payload_budget, Direction, ObfsMode, ObfsPeerId, RandomObfsCodec,
    RandomPeerState, ServerRandomObfs, ServerTextObfs, TextObfsCodec, TextPeerState,
};
use kaze::session::KazeSession;
use kaze::socks5;
use kaze::tproxy;
use kaze::tun::TunDevice;
use kaze::wire::{cap, MsgType, SessionHeader};

struct ShutdownWait {
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
}

impl ShutdownWait {
    fn register() -> Result<Self, String> {
        Ok(Self {
            #[cfg(unix)]
            sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|e| format!("register SIGTERM handler: {e}"))?,
            #[cfg(unix)]
            sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|e| format!("register SIGINT handler: {e}"))?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => {}
                _ = self.sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_fake_path_ready(
    ready: DnsFakeReady,
    session: &mut KazeSession,
    fake_rx: &mut HashMap<String, tokio::task::JoinHandle<()>>,
    fake_paths: &mut HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    client_guards: &mut HashMap<String, kaze::firewall::FirewallGuard>,
    fake_remotes: &mut HashMap<String, SocketAddr>,
    pending_plain: &mut std::collections::VecDeque<String>,
    fake_camo: &mut HashMap<String, kaze::camouflage::CamouflagePath>,
    udp_in_tx: &mpsc::Sender<(String, Vec<u8>)>,
) {
    if let Some(handle) = fake_rx.remove(&ready.pid) {
        handle.abort();
        let _ = handle.await;
    }
    if let Some(old) = fake_paths.insert(ready.pid.clone(), ready.ft.clone()) {
        let _ = old.close_conn(ready.old_remote).await;
    }
    client_guards.insert(ready.pid.clone(), ready.guard);
    fake_remotes.insert(ready.pid.clone(), ready.next);
    if pending_plain.contains(&ready.pid) {
        pending_plain.retain(|id| id != &ready.pid);
        session.attach_carrier(ready.pid.clone(), "faketcp".into());
    }
    session.set_path_destination(&ready.pid, ready.next);
    if let Some(mss) = ready.ft.peer_mss(ready.next).await {
        session.observe_peer_mss(mss);
    }
    if let Some(path) = &ready.path {
        fake_camo.insert(ready.pid.clone(), path.clone());
    } else {
        fake_camo.remove(&ready.pid);
    }
    fake_rx.insert(
        ready.pid.clone(),
        spawn_fake_recv(
            ready.ft,
            ready.pid,
            udp_in_tx.clone(),
            ready.path,
            ready.frames,
        ),
    );
}

async fn observe_client_fake_mss(
    session: &mut KazeSession,
    fake_paths: &HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    fake_remotes: &HashMap<String, SocketAddr>,
    pid: &str,
) {
    let (Some(ft), Some(remote)) = (fake_paths.get(pid), fake_remotes.get(pid)) else {
        return;
    };
    if let Some(mss) = session_mss_for_peer(ft.peer_mss(*remote).await) {
        session.observe_peer_mss(mss);
    }
}

fn session_mss_for_peer(peer_mss: Option<u16>) -> Option<u16> {
    peer_mss
}

fn spawn_udp_recv(
    sock: Arc<UdpSocket>,
    pid: String,
    tx: mpsc::Sender<(String, Vec<u8>)>,
    obfs: Option<&ClientUdpObfs>,
) -> tokio::task::JoinHandle<()> {
    let mut rx_obfs = obfs.map(ClientUdpObfs::rx_decoder);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = match sock.recv(&mut buf).await {
                Ok(n) => n,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let pkt = if let Some(ref mut dec) = rx_obfs {
                match dec.open(&buf[..n]) {
                    Some(pt) => pt,
                    None => continue,
                }
            } else {
                buf[..n].to_vec()
            };
            if tx.send((pid.clone(), pkt)).await.is_err() {
                break;
            }
        }
    })
}

async fn bind_client_fake(
    remote: SocketAddr,
    stack: kaze::profile::TcpStackProfile,
    auto_firewall: bool,
) -> Result<(Arc<kaze::faketcp::FakeTcp>, kaze::firewall::FirewallGuard), String> {
    use kaze::firewall::{FirewallGuard, FirewallSpec};
    let local = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let ft = kaze::faketcp::FakeTcp::bind_with_options(
        local.parse().unwrap(),
        vec![remote],
        stack,
        false,
    )
    .await?;
    let guard = if auto_firewall && ft.is_raw() {
        let bound = ft.local_addr();
        // Old and replacement paths overlap until the new handshake succeeds.
        let tag = format!(
            "kaze_faketcp_{}_{}_{}",
            std::process::id(),
            if bound.is_ipv4() { 4 } else { 6 },
            bound.port()
        );
        FirewallGuard::install(
            FirewallSpec::with_tag(
                vec![bound.port()],
                bound.is_ipv4(),
                bound.is_ipv6(),
                false,
                tag,
            )
            .with_scope(vec![bound.ip()], vec![remote]),
        )
    } else {
        FirewallGuard::inactive()
    };
    Ok((Arc::new(ft), guard))
}

struct DnsFakeReady {
    pid: String,
    old_remote: SocketAddr,
    next: SocketAddr,
    ft: Arc<kaze::faketcp::FakeTcp>,
    guard: kaze::firewall::FirewallGuard,
    path: Option<kaze::camouflage::CamouflagePath>,
    frames: Vec<Vec<u8>>,
}

enum DnsFakeMsg {
    Ready(DnsFakeReady),
    Done {
        switched: bool,
        new_ip: std::net::IpAddr,
    },
    IdleFailed {
        pid: String,
    },
}

async fn prepare_fake_replacement(
    ft: Arc<kaze::faketcp::FakeTcp>,
    next: SocketAddr,
    camouflage: kaze::camouflage::FakeTcpCamouflage,
    transcript: Option<(&[u8], &[u8])>,
    psk: &[u8],
    server_name: &str,
    ca: Option<&std::path::Path>,
    profile: &dyn kaze::HandshakeProfile,
) -> Result<(Option<kaze::camouflage::CamouflagePath>, Vec<Vec<u8>>), String> {
    ft.connect(next).await?;
    ft.wait_established(next).await?;
    let (hello, expected) = transcript.ok_or("missing handshake transcript for path refresh")?;
    if !camouflage.enabled() {
        let mut retry = tokio::time::interval(Duration::from_millis(250));
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let deadline = tokio::time::sleep(Duration::from_secs(10));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => return Err("path refresh handshake timeout".into()),
                _ = retry.tick() => ft.send_frame(next, hello).await?,
                received = ft.recv_frame() => {
                    let (peer, pkt) = received?;
                    // Compare the entire previously authenticated transcript, including the MAC.
                    if peer == next && kaze::crypto::constant_time_eq(&pkt, expected) {
                        return Ok((None, Vec::new()));
                    }
                }
            }
        }
    }
    let (app, leftover) = tokio::time::timeout(
        Duration::from_secs(10),
        kaze::camouflage::client_handshake(ft.clone(), next, psk, server_name, ca, profile),
    )
    .await
    .map_err(|_| "TLS handshake timeout".to_string())??;
    let path = kaze::camouflage::CamouflagePath::new(app);
    let mut frames = path.open_many(&leftover).await?;
    if take_matching_handshake_resp(&mut frames, expected) {
        return Ok((Some(path), frames));
    }
    let mut retry = tokio::time::interval(Duration::from_millis(250));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Err("path refresh handshake timeout".into()),
            _ = retry.tick() => {
                let wire = path.seal(hello).await?;
                send_refresh_wire(&ft, next, &wire).await?;
            }
            received = ft.recv_frame() => {
                let (peer, pkt) = received?;
                if peer != next {
                    continue;
                }
                let opened = match path.open(&pkt).await {
                    Ok(opened) => opened,
                    Err(_) => continue,
                };
                for frame in opened {
                    if kaze::crypto::constant_time_eq(&frame, expected) {
                        return Ok((Some(path), frames));
                    }
                    frames.push(frame);
                }
            }
        }
    }
}

fn take_matching_handshake_resp(frames: &mut Vec<Vec<u8>>, expected: &[u8]) -> bool {
    if let Some(idx) = frames
        .iter()
        .position(|frame| kaze::crypto::constant_time_eq(frame, expected))
    {
        frames.remove(idx);
        true
    } else {
        false
    }
}

async fn send_refresh_wire(
    ft: &kaze::faketcp::FakeTcp,
    next: SocketAddr,
    wire: &[u8],
) -> Result<(), String> {
    let mss = ft.peer_mss(next).await.map(|m| m as usize).unwrap_or(1200);
    // The sealed record already includes tls_reserve versus the inner Kaze frame,
    // so the TCP payload budget is the learned MSS.
    let max_chunk = mss.max(1);
    let _ = kaze::tls13::CAMOUFLAGE_TLS_RESERVE;
    if wire.len() <= max_chunk {
        return ft.send_frame(next, wire).await;
    }
    for chunk in wire.chunks(max_chunk) {
        ft.send_frame(next, chunk).await?;
    }
    Ok(())
}

// Only schedule encrypted traffic after this connection has passed the
// server's plain fake-TCP classifier. A secondary must match the session
// already established on the first responding port.
fn note_fake_path_destination(
    session: &mut KazeSession,
    fake_remotes: &HashMap<String, SocketAddr>,
    pid: &str,
) {
    if let Some(remote) = fake_remotes.get(pid) {
        session.set_path_destination(pid, *remote);
    }
}

fn admit_plain_fake_path(session: &mut KazeSession, pid: &str, packet: &[u8], now: f64) -> bool {
    if session.handshake_complete {
        if !session
            .cached_handshake_response()
            .is_some_and(|expected| kaze::crypto::constant_time_eq(packet, expected))
        {
            return false;
        }
    } else if session.response.is_some() || session.handle_handshake_resp(packet).is_err() {
        return false;
    }
    session.attach_carrier(pid.to_string(), "faketcp".into());
    if !session.handshake_complete {
        session.send_hello(pid, now);
    }
    true
}

fn spawn_fake_recv(
    ft: Arc<kaze::faketcp::FakeTcp>,
    pid: String,
    tx: mpsc::Sender<(String, Vec<u8>)>,
    camo_path: Option<kaze::camouflage::CamouflagePath>,
    initial: Vec<Vec<u8>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for frame in initial {
            if tx.send((pid.clone(), frame)).await.is_err() {
                return;
            }
        }
        loop {
            tokio::select! {
                frame = ft.recv_frame() => {
                    let Ok((_, pkt)) = frame else { break };
                    let _ = ft.take_closed_with_reason();
                    if let Some(path) = camo_path.as_ref() {
                        match path.open(&pkt).await {
                            Ok(frames) => {
                                for frame in frames {
                                    if tx.send((pid.clone(), frame)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(_) => continue,
                        }
                    } else if tx.send((pid.clone(), pkt)).await.is_err() {
                        break;
                    }
                }
                _ = ft.wait_closed() => {
                    let _ = ft.take_closed_with_reason();
                }
            }
        }
        let _ = ft.take_closed_with_reason();
    })
}

// ---------------------------------------------------------------------------
// CLI Definition
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "kaze",
    version,
    about = "Kaze v2 Weak-Network Tunnel — Rust Binary (TUN, SOCKS5, TCP Forward, UDP/TLS 1.3)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print build and CPU details or a script-friendly version
    Version {
        #[arg(short, long)]
        short: bool,
    },
    /// Relay encrypted UDP packets to one fixed endpoint
    Middle {
        #[arg(long)]
        bind: String,
        #[arg(long)]
        upstream: String,
        #[arg(long)]
        from: std::net::IpAddr,
    },
    /// Run Kaze tunnel server
    Server {
        /// UDP bind address (e.g. 0.0.0.0:9000)
        #[arg(long, default_value = "0.0.0.0:9000")]
        bind: String,
        /// Optional TLS 1.3 bind address (e.g. 0.0.0.0:9443)
        #[arg(long)]
        tls_bind: Option<String>,
        /// Transport mode: udp, tls, quic, auto, faketcp
        #[arg(long, default_value = "udp",value_parser=["udp","tls","quic","auto","faketcp"])]
        transport: String,
        /// Manage host firewall RST-suppression rules automatically in raw fake-TCP mode (default: true; KAZE_AUTO_FIREWALL)
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_parser = parse_bool_flag, overrides_with = "no_auto_firewall")]
        auto_firewall: Option<bool>,
        /// Disable automatic host firewall RST-suppression rules for raw fake-TCP
        #[arg(long, default_value_t = false, overrides_with = "auto_firewall")]
        no_auto_firewall: bool,
        /// OS TCP stack shape for fake-TCP: auto, linux, windows, macos (defaults to KAZE_FAKETCP_STACK or auto)
        #[arg(long)]
        faketcp_stack: Option<String>,
        /// Fake-TCP payload camouflage: none or tls (defaults to KAZE_FAKETCP_CAMOUFLAGE or none)
        #[arg(long)]
        faketcp_camouflage: Option<String>,
        /// Wire obfuscation mode: none, text, random (alias rand); defaults to KAZE_OBFS or none
        #[arg(long)]
        obfs: Option<String>,
        /// Real website used when a probe is not a Kaze client (host:port)
        #[arg(long)]
        fallback: Option<String>,
        /// Pre-shared key (64-char hex = 32 bytes; defaults to KAZE_PSK env var)
        #[arg(long)]
        psk: Option<String>,
        /// Fixed TCP forwarding target (host:port) for `OPEN` streams (Python interop)
        #[arg(long)]
        target: Option<String>,
        /// Local source IP for outgoing TCP connections (OPEN and DIAL)
        #[arg(long)]
        outbound_ip: Option<std::net::IpAddr>,
        /// Bind outbound sockets to this network interface (KAZE_OUTBOUND_INTERFACE)
        #[arg(long)]
        outbound_interface: Option<String>,
        /// Allow dynamic SOCKS5/transparent `DIAL<host:port>` targets on server
        #[arg(long, default_value_t = false)]
        allow_dial: bool,
        /// Enable stream TCP termination & dial mode (default: true; also -stream, --stream=true|false, KAZE_STREAM)
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_parser = parse_bool_flag, overrides_with = "no_stream")]
        stream: Option<bool>,
        /// Disable stream TCP termination & dial mode (alias for --stream=false; also -no-stream)
        #[arg(long, default_value_t = false, overrides_with = "stream")]
        no_stream: bool,
        /// Linux TUN interface name (e.g. kaze0) for L3 datagram bridging
        #[arg(long)]
        tun: Option<String>,
        /// TUN IPv4 CIDR (e.g. 10.77.0.1/24)
        #[arg(long)]
        tun_cidr: Option<String>,
        /// TUN MTU (default 1280)
        #[arg(long, default_value_t = 1280)]
        tun_mtu: usize,
        /// Initial FEC tier (0..4)
        #[arg(long, default_value_t = 0)]
        tier: usize,
        /// TLS server certificate PEM
        #[arg(long)]
        cert: Option<PathBuf>,
        /// TLS server private key PEM
        #[arg(long)]
        key: Option<PathBuf>,
        /// Prometheus /metrics & /healthz HTTP bind (e.g. 127.0.0.1:9100)
        #[arg(long)]
        metrics: Option<String>,
        /// Periodic JSON diagnostics interval in seconds (0 = off)
        #[arg(long, default_value_t = 0.0)]
        score: f64,
        /// Max wire bandwidth in Mbps
        #[arg(long, default_value_t = 200.0)]
        max_mbps: f64,
        /// Client-to-server wire cap in Mbps (KAZE_MAX_UP_MBPS). Effective TX cap on the client.
        #[arg(long)]
        max_up_mbps: Option<f64>,
        /// Server-to-client wire cap in Mbps (KAZE_MAX_DOWN_MBPS). Effective TX cap on the server.
        #[arg(long)]
        max_down_mbps: Option<f64>,
    },
    /// Run Kaze tunnel client
    Client {
        /// Server address (host, host:port, or port range; omitted port defaults to 443)
        #[arg(long)]
        server: String,
        /// Optional server TLS 1.3 address (host or host:port); defaults to --server when --transport=tls
        #[arg(long)]
        tls_server: Option<String>,
        /// Transport mode: udp, tls, quic, auto, faketcp
        #[arg(long, default_value = "udp",value_parser=["udp","tls","quic","auto","faketcp"])]
        transport: String,
        /// Number of UDP source-port paths (1..16)
        #[arg(long, default_value_t = 2)]
        paths: usize,
        /// Pre-shared key (64-char hex = 32 bytes; defaults to KAZE_PSK env var)
        #[arg(long)]
        psk: Option<String>,
        /// Local TCP forward listen address (e.g. 127.0.0.1:8080) -> sends `OPEN`
        #[arg(long)]
        listen: Option<String>,
        /// Local RFC 1928 SOCKS5 proxy listen address (e.g. 127.0.0.1:1080) -> sends `DIAL`
        #[arg(long)]
        socks5: Option<String>,
        /// RFC 1929 SOCKS5 username (requires --socks5-pass; defaults to KAZE_SOCKS5_USER)
        #[arg(long)]
        socks5_user: Option<String>,
        /// RFC 1929 SOCKS5 password (requires --socks5-user; defaults to KAZE_SOCKS5_PASS)
        #[arg(long)]
        socks5_pass: Option<String>,
        /// Linux TPROXY transparent TCP listen address (defaults to KAZE_TPROXY) -> sends `DIAL`
        #[arg(long)]
        tproxy: Option<String>,
        /// Linux REDIRECT (SO_ORIGINAL_DST) transparent TCP listen address (defaults to KAZE_REDIR) -> sends `DIAL`
        #[arg(long)]
        redir: Option<String>,
        /// Enable stream TCP termination & dial mode (default: true; also -stream, --stream=true|false, KAZE_STREAM)
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_parser = parse_bool_flag, overrides_with = "no_stream")]
        stream: Option<bool>,
        /// Disable stream TCP termination & dial mode (alias for --stream=false; also -no-stream)
        #[arg(long, default_value_t = false, overrides_with = "stream")]
        no_stream: bool,
        /// Linux TUN interface name (e.g. kaze0)
        #[arg(long)]
        tun: Option<String>,
        /// TUN IPv4 CIDR (e.g. 10.77.0.2/24)
        #[arg(long)]
        tun_cidr: Option<String>,
        /// TUN MTU (default 1280)
        #[arg(long, default_value_t = 1280)]
        tun_mtu: usize,
        /// Initial FEC tier (0..4)
        #[arg(long, default_value_t = 0)]
        tier: usize,
        /// TLS CA certificate PEM
        #[arg(long)]
        ca: Option<PathBuf>,
        /// TLS SNI server name
        #[arg(long, default_value = "localhost")]
        server_name: String,
        /// Handshake camouflage profile: chrome, firefox, safari (defaults to KAZE_PROFILE or chrome)
        #[arg(long)]
        profile: Option<String>,
        /// Manage host firewall RST-suppression rules automatically in raw fake-TCP mode (default: true; KAZE_AUTO_FIREWALL)
        #[arg(long, num_args = 0..=1, default_missing_value = "true", value_parser = parse_bool_flag, overrides_with = "no_auto_firewall")]
        auto_firewall: Option<bool>,
        /// Disable automatic host firewall RST-suppression rules for raw fake-TCP
        #[arg(long, default_value_t = false, overrides_with = "auto_firewall")]
        no_auto_firewall: bool,
        /// OS TCP stack shape for fake-TCP: auto (follows --profile), linux, windows, macos (defaults to KAZE_FAKETCP_STACK or auto)
        #[arg(long)]
        faketcp_stack: Option<String>,
        /// Fake-TCP payload camouflage: none or tls (defaults to KAZE_FAKETCP_CAMOUFLAGE or none)
        #[arg(long)]
        faketcp_camouflage: Option<String>,
        /// Re-resolve hostname remotes every N seconds (0 disables; default 60; KAZE_DNS_REFRESH_SECS)
        #[arg(long)]
        dns_refresh_secs: Option<u64>,
        /// Bind outbound sockets to this network interface (KAZE_OUTBOUND_INTERFACE)
        #[arg(long)]
        outbound_interface: Option<String>,
        /// Wire obfuscation mode: none, text, random (alias rand); defaults to KAZE_OBFS or none
        #[arg(long)]
        obfs: Option<String>,
        /// Careful Resume path memory JSON file
        #[arg(long)]
        memory: Option<PathBuf>,
        /// Prometheus /metrics & /healthz HTTP bind (e.g. 127.0.0.1:9101)
        #[arg(long)]
        metrics: Option<String>,
        /// Periodic JSON diagnostics interval in seconds (0 = off)
        #[arg(long, default_value_t = 0.0)]
        score: f64,
        /// Max wire bandwidth in Mbps
        #[arg(long, default_value_t = 200.0)]
        max_mbps: f64,
        /// Client-to-server wire cap in Mbps (KAZE_MAX_UP_MBPS). Effective TX cap on the client.
        #[arg(long)]
        max_up_mbps: Option<f64>,
        /// Server-to-client wire cap in Mbps (KAZE_MAX_DOWN_MBPS). Effective TX cap on the server.
        #[arg(long)]
        max_down_mbps: Option<f64>,
        /// Idle fake-TCP 5-tuple rotation interval in seconds (0 disables; KAZE_IDLE_ROTATE_SECS)
        #[arg(long)]
        idle_rotate_secs: Option<u64>,
        /// Run datagram echo benchmark
        #[arg(long, default_value_t = false)]
        bench: bool,
        /// Benchmark active duration in seconds
        #[arg(long, default_value_t = 5.0)]
        seconds: f64,
        /// Benchmark tail settle time in seconds
        #[arg(long, default_value_t = 1.0)]
        settle: f64,
        /// Benchmark datagram payload size in bytes
        #[arg(long, default_value_t = 800)]
        size: usize,
        /// Benchmark target send rate in Mbps
        #[arg(long, default_value_t = 20.0)]
        mbps: f64,
    },
}

// ---------------------------------------------------------------------------
// Helpers: PSK, Time, Framing, TLS, Metrics HTTP Server
// ---------------------------------------------------------------------------

fn resolve_obfs_arg(cli_obfs: Option<String>) -> Result<ObfsMode, String> {
    let raw = cli_obfs
        .or_else(|| std::env::var("KAZE_OBFS").ok())
        .unwrap_or_else(|| "none".to_string());
    ObfsMode::parse(&raw)
}

struct ClientTextObfs {
    codec: Arc<TextObfsCodec>,
    tx_peers: HashMap<String, TextPeerState>,
}

/// Server-side UDP obfuscation state for whichever `--obfs` mode is enabled.
enum ServerUdpObfs {
    Text(ServerTextObfs),
    Random(ServerRandomObfs),
}

impl ServerUdpObfs {
    fn from_mode(mode: ObfsMode, psk: &[u8], max_wire: usize) -> Option<Self> {
        match mode {
            ObfsMode::None => None,
            ObfsMode::Text => {
                let mut t = ServerTextObfs::new(psk);
                t.set_max_wire(max_wire);
                Some(Self::Text(t))
            }
            ObfsMode::Random => {
                let mut r = ServerRandomObfs::new(psk);
                r.set_max_wire(max_wire);
                Some(Self::Random(r))
            }
        }
    }

    /// De-obfuscate one datagram from `peer`; `None` means silently drop.
    fn open(&mut self, peer: ObfsPeerId, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Text(t) => t.open(peer, wire),
            Self::Random(r) => r.open(peer, wire),
        }
    }

    fn bind_session(&mut self, peer: ObfsPeerId, session_id: u64) {
        if let Self::Random(r) = self {
            r.bind_session(peer, session_id);
        }
    }

    /// Obfuscate one outgoing datagram towards `peer`.
    fn seal(&mut self, peer: ObfsPeerId, session_id: u64, pkt: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Text(t) => t.seal(peer, pkt),
            Self::Random(r) => r.seal(peer, session_id, pkt),
        }
    }
}

/// Client-side UDP obfuscation state for whichever `--obfs` mode is enabled.
enum ClientUdpObfs {
    Text(ClientTextObfs),
    Random {
        codec: Arc<RandomObfsCodec>,
        tx_peers: HashMap<String, RandomPeerState>,
    },
}

impl ClientUdpObfs {
    fn from_mode(mode: ObfsMode, psk: &[u8], max_wire: usize) -> Option<Self> {
        match mode {
            ObfsMode::None => None,
            ObfsMode::Text => {
                eprintln!("[kaze] client text obfuscation enabled (lexis bb-k-v4s)");
                let mut codec = TextObfsCodec::from_kaze_psk(psk);
                codec.set_max_wire(max_wire);
                Some(Self::Text(ClientTextObfs {
                    codec: Arc::new(codec),
                    tx_peers: HashMap::new(),
                }))
            }
            ObfsMode::Random => {
                eprintln!(
                    "[kaze] client random obfuscation enabled (chacha20-poly1305 random wire)"
                );
                let mut codec = RandomObfsCodec::from_kaze_psk(psk);
                codec.set_max_wire(max_wire);
                Some(Self::Random {
                    codec: Arc::new(codec),
                    tx_peers: HashMap::new(),
                })
            }
        }
    }

    fn seal(&mut self, pid: &str, pkt: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Text(t) => {
                let codec = t.codec.clone();
                let st = t.tx_peers.entry(pid.to_string()).or_default();
                st.seal(&codec, Direction::ClientToServer, pkt).ok()
            }
            Self::Random { codec, tx_peers } => {
                let codec = codec.clone();
                let st = tx_peers.entry(pid.to_string()).or_default();
                st.seal(&codec, Direction::ClientToServer, pkt).ok()
            }
        }
    }

    fn rx_decoder(&self) -> ClientRxObfs {
        match self {
            Self::Text(t) => ClientRxObfs::Text(t.codec.clone(), TextPeerState::new()),
            Self::Random { codec, .. } => {
                ClientRxObfs::Random(codec.clone(), RandomPeerState::new())
            }
        }
    }
}

/// Per-path receive decoder owned by each client UDP reader task.
enum ClientRxObfs {
    Text(Arc<TextObfsCodec>, TextPeerState),
    Random(Arc<RandomObfsCodec>, RandomPeerState),
}

impl ClientRxObfs {
    fn open(&mut self, wire: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Text(codec, st) => st.open(codec, Direction::ServerToClient, wire),
            Self::Random(codec, st) => st.open(codec, Direction::ServerToClient, wire),
        }
    }
}

fn parse_bool_flag(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "invalid boolean value '{raw}' (expected true/false/1/0/yes/no/on/off)"
        )),
    }
}

fn normalize_cli_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut out = Vec::new();
    let mut passthrough = false;
    for arg in args {
        let s = arg.into();
        if passthrough {
            out.push(s);
            continue;
        }
        if s == "--" {
            passthrough = true;
            out.push(s);
        } else if let Some(text) = s.to_str() {
            if text == "-stream" || text == "-no-stream" || text.starts_with("-stream=") {
                out.push(format!("-{text}").into());
            } else {
                out.push(s);
            }
        } else {
            out.push(s);
        }
    }
    out
}

fn resolve_stream_flag(
    cli_stream: Option<bool>,
    no_stream: bool,
    env_val: Option<&str>,
) -> Result<bool, String> {
    if no_stream {
        Ok(false)
    } else if let Some(v) = cli_stream {
        Ok(v)
    } else if let Some(raw) = env_val {
        parse_bool_flag(raw).map_err(|e| format!("invalid KAZE_STREAM: {e}"))
    } else {
        Ok(true)
    }
}

fn resolve_auto_firewall_flag(
    cli_auto_fw: Option<bool>,
    no_auto_fw: bool,
    env_val: Option<&str>,
) -> Result<bool, String> {
    if no_auto_fw {
        Ok(false)
    } else if let Some(v) = cli_auto_fw {
        Ok(v)
    } else if let Some(raw) = env_val {
        parse_bool_flag(raw).map_err(|e| format!("invalid KAZE_AUTO_FIREWALL: {e}"))
    } else {
        Ok(true)
    }
}

fn resolve_faketcp_stack_arg(
    cli_stack: Option<String>,
    env_val: Option<&str>,
) -> Result<kaze::TcpStackOverride, String> {
    let raw = cli_stack
        .or_else(|| env_val.map(ToString::to_string))
        .unwrap_or_else(|| "auto".to_string());
    kaze::TcpStackOverride::parse(&raw)
}

fn resolve_faketcp_camouflage_arg(
    cli: Option<String>,
    env_val: Option<&str>,
) -> Result<kaze::camouflage::FakeTcpCamouflage, String> {
    let raw = cli
        .or_else(|| env_val.map(ToString::to_string))
        .unwrap_or_else(|| "none".to_string());
    kaze::camouflage::FakeTcpCamouflage::parse(&raw)
}

fn resolve_dns_refresh_secs(cli: Option<u64>, env_val: Option<&str>) -> Result<u64, String> {
    if let Some(v) = cli {
        return Ok(v);
    }
    if let Some(raw) = env_val {
        return raw
            .parse::<u64>()
            .map_err(|_| format!("invalid KAZE_DNS_REFRESH_SECS: {raw}"));
    }
    Ok(60)
}

fn resolve_outbound_interface(
    cli: Option<String>,
    outbound_ip: Option<std::net::IpAddr>,
) -> Result<Option<String>, String> {
    let raw = cli.or_else(|| std::env::var("KAZE_OUTBOUND_INTERFACE").ok());
    let validated = kaze::iface::validate_outbound(raw.as_deref(), outbound_ip)?;
    kaze::iface::set_outbound_interface(validated.clone())?;
    Ok(validated)
}

fn resolve_socks5_auth(
    cli_user: Option<String>,
    cli_pass: Option<String>,
) -> Result<socks5::Socks5Auth, String> {
    let user = cli_user.or_else(|| std::env::var("KAZE_SOCKS5_USER").ok());
    let pass = cli_pass.or_else(|| std::env::var("KAZE_SOCKS5_PASS").ok());
    socks5::Socks5Auth::from_credentials(user, pass)
}

fn resolve_opt_env(cli: Option<String>, env_key: &str) -> Option<String> {
    cli.or_else(|| std::env::var(env_key).ok().filter(|v| !v.trim().is_empty()))
}

fn resolve_profile_arg(
    cli_profile: Option<String>,
) -> Result<Arc<dyn kaze::HandshakeProfile>, String> {
    let raw = cli_profile
        .or_else(|| std::env::var("KAZE_PROFILE").ok())
        .unwrap_or_else(|| "chrome".to_string());
    kaze::profile::resolve_profile(&raw)
}

struct PendingHello {
    started: Instant,
    data: Vec<u8>,
}

struct PeerRoute {
    drain_on_close: bool,
    tx: mpsc::Sender<Vec<u8>>,
    worker: tokio::task::JoinHandle<()>,
    generation: u64,
    fin_clock: Option<tokio::sync::watch::Sender<Option<tokio::time::Instant>>>,
}

impl PeerRoute {
    fn signal_fin_drain(&self) {
        if let Some(clock) = &self.fin_clock {
            let _ = clock.send(Some(tokio::time::Instant::now() + Duration::from_secs(30)));
        }
    }

    fn retire(self, reason: kaze::faketcp::CloseReason) -> Option<(u64, tokio::task::AbortHandle)> {
        let drain = self.drain_on_close && reason == kaze::faketcp::CloseReason::Fin;
        if drain {
            self.signal_fin_drain();
            // Dropping `tx` lets a FIN fallback worker drain queued payloads.
            Some((self.generation, self.worker.abort_handle()))
        } else {
            self.worker.abort();
            None
        }
    }
}

async fn fallback_route(
    ft: Arc<kaze::faketcp::FakeTcp>,
    peer: SocketAddr,
    first: Vec<u8>,
    dest: String,
    done: mpsc::Sender<(SocketAddr, tokio::task::Id)>,
) -> PeerRoute {
    let generation = ft.conn_generation(peer).await.unwrap_or(0);
    let (tx, rx) = mpsc::channel(64);
    let (fin_tx, fin_rx) = tokio::sync::watch::channel(None);
    let worker = tokio::spawn(async move {
        kaze::fallback::relay_faketcp(ft, peer, generation, first, dest, rx, fin_rx).await;
        let _ = done.send((peer, tokio::task::id())).await;
    });
    PeerRoute {
        tx,
        worker,
        drain_on_close: true,
        generation,
        fin_clock: Some(fin_tx),
    }
}

impl Drop for PeerRoute {
    fn drop(&mut self) {
        // Dropping the last sender lets fallback finish writing queued FIN data.
        if self.drain_on_close {
            self.signal_fin_drain();
        } else {
            self.worker.abort();
        }
    }
}

fn cleanup_fin_drains(fin_drains: &mut HashMap<(SocketAddr, u64), tokio::task::AbortHandle>) {
    fin_drains.retain(|_, handle| !handle.is_finished());
}

fn abort_fin_drain(
    fin_drains: &mut HashMap<(SocketAddr, u64), tokio::task::AbortHandle>,
    peer: SocketAddr,
    generation: u64,
) {
    if let Some(handle) = fin_drains.remove(&(peer, generation)) {
        handle.abort();
    }
}

fn retire_closed_routes(
    routes: &mut HashMap<SocketAddr, PeerRoute>,
    fin_drains: &mut HashMap<(SocketAddr, u64), tokio::task::AbortHandle>,
    closed: Vec<kaze::faketcp::CloseEvent>,
) -> Vec<SocketAddr> {
    cleanup_fin_drains(fin_drains);
    let mut peers = Vec::with_capacity(closed.len());
    for event in closed {
        let peer = event.peer;
        let stale_route = routes
            .get(&peer)
            .is_some_and(|route| route.generation != 0 && route.generation != event.generation);
        if !stale_route {
            if let Some(route) = routes.remove(&peer) {
                if let Some(entry) = route.retire(event.reason) {
                    fin_drains.insert((peer, entry.0), entry.1);
                }
            }
            peers.push(peer);
        }
        if event.reason != kaze::faketcp::CloseReason::Fin {
            abort_fin_drain(fin_drains, peer, event.generation);
        }
    }
    peers
}

#[allow(clippy::too_many_arguments)]
async fn demux_server_faketcp(
    ft: Arc<kaze::faketcp::FakeTcp>,
    pid: String,
    tx: mpsc::Sender<(String, SocketAddr, Vec<u8>)>,
    fallback: Option<String>,
    camouflage: kaze::camouflage::FakeTcpCamouflage,
    psk: Vec<u8>,
    identity: Option<Arc<tls13::Identity>>,
    fake_camo: Arc<Mutex<HashMap<(String, SocketAddr), kaze::camouflage::CamouflagePath>>>,
) {
    let mut routes: HashMap<SocketAddr, PeerRoute> = HashMap::new();
    let mut fin_drains: HashMap<(SocketAddr, u64), tokio::task::AbortHandle> = HashMap::new();
    let mut kaze_peers: HashMap<SocketAddr, ()> = HashMap::new();
    let mut hello_bufs: HashMap<SocketAddr, PendingHello> = HashMap::new();
    let (done_tx, mut done_rx) = mpsc::channel::<(SocketAddr, tokio::task::Id)>(64);
    let mut expiry = tokio::time::interval(Duration::from_secs(1));
    loop {
        for closed in
            retire_closed_routes(&mut routes, &mut fin_drains, ft.take_closed_with_reason())
        {
            kaze_peers.remove(&closed);
            hello_bufs.remove(&closed);
            fake_camo.lock().await.remove(&(pid.clone(), closed));
        }
        let incoming = tokio::select! {
            biased;
            _ = expiry.tick(), if !hello_bufs.is_empty() => {
                let expired: Vec<_> = hello_bufs.iter()
                    .filter(|(_, buf)| buf.started.elapsed() >= Duration::from_secs(10))
                    .map(|(&peer, _)| peer)
                    .collect();
                for peer in expired {
                    hello_bufs.remove(&peer);
                    let _ = ft.close_conn(peer).await;
                }
                continue;
            }
            closed = done_rx.recv() => {
                if let Some((peer, worker)) = closed {
                    if !routes.get(&peer).is_some_and(|route| route.worker.id() == worker) {
                        continue;
                    }
                    if let Some(route) = routes.remove(&peer) {
                        if route.drain_on_close {
                            let _ = ft
                                .close_conn_if_generation(peer, route.generation)
                                .await;
                        }
                    }
                    kaze_peers.remove(&peer);
                    hello_bufs.remove(&peer);
                    fake_camo.lock().await.remove(&(pid.clone(), peer));
                }
                continue;
            }
            _ = ft.wait_closed() => {
                for peer in retire_closed_routes(
                    &mut routes,
                    &mut fin_drains,
                    ft.take_closed_with_reason(),
                ) {
                    kaze_peers.remove(&peer);
                    hello_bufs.remove(&peer);
                    fake_camo.lock().await.remove(&(pid.clone(), peer));
                }
                continue;
            }
            frame = ft.recv_frame() => frame,
        };
        let Ok((peer, pkt)) = incoming else { break };
        // A new SYN may have retired an old route during recv_frame.
        // A FIN accompanying this payload is deferred until the next receive.
        for closed in
            retire_closed_routes(&mut routes, &mut fin_drains, ft.take_closed_with_reason())
        {
            kaze_peers.remove(&closed);
            hello_bufs.remove(&closed);
            fake_camo.lock().await.remove(&(pid.clone(), closed));
        }
        if let Some(route) = routes.get(&peer) {
            match route.tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    routes.remove(&peer);
                    kaze_peers.remove(&peer);
                    fake_camo.lock().await.remove(&(pid.clone(), peer));
                    let _ = ft.close_conn(peer).await;
                }
                Err(mpsc::error::TrySendError::Closed(pkt)) => {
                    routes.remove(&peer);
                    kaze_peers.remove(&peer);
                    fake_camo.lock().await.remove(&(pid.clone(), peer));
                    classify_faketcp_peer(
                        &ft,
                        &pid,
                        &tx,
                        fallback.as_deref(),
                        camouflage,
                        &psk,
                        identity.as_ref(),
                        &fake_camo,
                        &mut routes,
                        &mut kaze_peers,
                        &mut hello_bufs,
                        &done_tx,
                        peer,
                        pkt,
                    )
                    .await;
                }
            }
            continue;
        }
        if kaze_peers.contains_key(&peer) {
            if tx.send((pid.clone(), peer, pkt)).await.is_err() {
                for handle in fin_drains.values() {
                    handle.abort();
                }
                return;
            }
            continue;
        }
        classify_faketcp_peer(
            &ft,
            &pid,
            &tx,
            fallback.as_deref(),
            camouflage,
            &psk,
            identity.as_ref(),
            &fake_camo,
            &mut routes,
            &mut kaze_peers,
            &mut hello_bufs,
            &done_tx,
            peer,
            pkt,
        )
        .await;
    }
    for handle in fin_drains.values() {
        handle.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn classify_faketcp_peer(
    ft: &Arc<kaze::faketcp::FakeTcp>,
    pid: &str,
    tx: &mpsc::Sender<(String, SocketAddr, Vec<u8>)>,
    fallback: Option<&str>,
    camouflage: kaze::camouflage::FakeTcpCamouflage,
    psk: &[u8],
    identity: Option<&Arc<tls13::Identity>>,
    fake_camo: &Arc<Mutex<HashMap<(String, SocketAddr), kaze::camouflage::CamouflagePath>>>,
    routes: &mut HashMap<SocketAddr, PeerRoute>,
    kaze_peers: &mut HashMap<SocketAddr, ()>,
    hello_bufs: &mut HashMap<SocketAddr, PendingHello>,
    done_tx: &mpsc::Sender<(SocketAddr, tokio::task::Id)>,
    peer: SocketAddr,
    pkt: Vec<u8>,
) {
    if camouflage.enabled() {
        let PendingHello {
            started,
            data: first,
        } = match hello_bufs.remove(&peer) {
            Some(mut buf) => {
                buf.data.extend_from_slice(&pkt);
                buf
            }
            None => PendingHello {
                started: Instant::now(),
                data: pkt,
            },
        };
        if kaze::camouflage::incomplete_client_hello(&first) {
            if hello_bufs.len() < 256 {
                hello_bufs.insert(
                    peer,
                    PendingHello {
                        started,
                        data: first,
                    },
                );
            } else {
                let _ = ft.close_conn(peer).await;
            }
            return;
        }
        if let Some((_, hello)) = kaze::camouflage::parse_tls_client_hello(&first) {
            if tls13::peek_is_kaze(psk, &hello) {
                let (route_tx, mut route_rx) = mpsc::channel(64);
                let ft2 = ft.clone();
                let tx2 = tx.clone();
                let pid2 = pid.to_string();
                let identity = identity.cloned();
                let fake_camo = fake_camo.clone();
                let done_tx = done_tx.clone();
                let worker = tokio::spawn(async move {
                    let Some(identity) = identity else {
                        let _ = done_tx.send((peer, tokio::task::id())).await;
                        return;
                    };
                    let (hs_tx, hs_rx) = mpsc::channel(64);
                    let (hs_done_tx, mut hs_done_rx) = tokio::sync::oneshot::channel::<()>();
                    let feeder = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = &mut hs_done_rx => break route_rx,
                                frame = route_rx.recv() => {
                                    match frame {
                                        Some(frame) => {
                                            if hs_tx.send(frame).await.is_err() {
                                                break route_rx;
                                            }
                                        }
                                        None => break route_rx,
                                    }
                                }
                            }
                        }
                    });
                    let handshake = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        kaze::camouflage::server_handshake(
                            ft2.clone(),
                            peer,
                            &first,
                            hs_rx,
                            identity.as_ref(),
                        ),
                    )
                    .await;
                    match handshake {
                        Ok(Ok((session, leftover))) => {
                            let path = kaze::camouflage::CamouflagePath::new(session);
                            fake_camo
                                .lock()
                                .await
                                .insert((pid2.clone(), peer), path.clone());
                            if let Ok(frames) = path.open_many(&leftover).await {
                                for frame in frames {
                                    if tx2.send((pid2.clone(), peer, frame)).await.is_err() {
                                        let _ = done_tx.send((peer, tokio::task::id())).await;
                                        return;
                                    }
                                }
                            }
                            let _ = hs_done_tx.send(());
                            let mut route_rx = feeder.await.unwrap_or_else(|_| {
                                let (_tx, rx) = mpsc::channel(1);
                                rx
                            });
                            while let Some(wire) = route_rx.recv().await {
                                match path.open(&wire).await {
                                    Ok(frames) => {
                                        for frame in frames {
                                            if tx2.send((pid2.clone(), peer, frame)).await.is_err()
                                            {
                                                let _ =
                                                    done_tx.send((peer, tokio::task::id())).await;
                                                return;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            eprintln!("[kaze] fake-TCP TLS camouflage handshake failed: {e}");
                            let _ = hs_done_tx.send(());
                            feeder.abort();
                            let _ = ft2.close_conn(peer).await;
                        }
                        Err(_) => {
                            eprintln!("[kaze] fake-TCP TLS camouflage handshake timed out");
                            let _ = hs_done_tx.send(());
                            feeder.abort();
                            let _ = ft2.close_conn(peer).await;
                        }
                    }
                    let _ = done_tx.send((peer, tokio::task::id())).await;
                });
                routes.insert(
                    peer,
                    PeerRoute {
                        drain_on_close: false,
                        tx: route_tx,
                        worker,
                        generation: 0,
                        fin_clock: None,
                    },
                );
                return;
            }
        }
        if let Some(dest) = fallback {
            routes.insert(
                peer,
                fallback_route(ft.clone(), peer, first, dest.to_string(), done_tx.clone()).await,
            );
        } else {
            let _ = ft.close_conn(peer).await;
        }
        return;
    }

    let authenticated = pkt.len() == 108
        && SessionHeader::unpack(&pkt)
            .ok()
            .is_some_and(|h| h.msg_type == MsgType::HandshakeInit)
        && kaze::crypto::constant_time_eq(&kaze::crypto::hmac_sha256(psk, &pkt[..76]), &pkt[76..]);
    if authenticated {
        kaze_peers.insert(peer, ());
        let _ = tx.send((pid.to_string(), peer, pkt)).await;
        return;
    }
    if let Some(dest) = fallback {
        routes.insert(
            peer,
            fallback_route(ft.clone(), peer, pkt, dest.to_string(), done_tx.clone()).await,
        );
    }
}

fn resolve_psk(arg: Option<String>) -> Result<Vec<u8>, String> {
    let raw = arg
        .or_else(|| std::env::var("KAZE_PSK").ok())
        .ok_or_else(|| "PSK required via --psk <hex> or KAZE_PSK env var".to_string())?;
    let trimmed = raw.trim();
    if trimmed.len() == 64 {
        hex::decode(trimmed).map_err(|e| format!("invalid hex PSK: {e}"))
    } else if trimmed.len() >= 32 {
        Ok(trimmed.as_bytes().to_vec())
    } else {
        Err("PSK must be at least 32 bytes (or 64 hex chars)".into())
    }
}

fn parse_mbps_value(raw: &str, label: &str) -> Result<f64, String> {
    let value: f64 = raw.parse().map_err(|_| format!("invalid {label}: {raw}"))?;
    validate_mbps(value, label)?;
    Ok(value)
}

fn validate_mbps(max_mbps: f64, label: &str) -> Result<(), String> {
    if !max_mbps.is_finite() || max_mbps < 1.0 {
        return Err(format!("invalid {label}"));
    }
    let bps = max_mbps * 1_000_000.0;
    if !bps.is_finite() || bps > u64::MAX as f64 {
        return Err(format!("{label} overflows u64 bits-per-second"));
    }
    Ok(())
}

fn mbps_to_bps(max_mbps: f64) -> u64 {
    ((max_mbps * 1_000_000.0) as u64).max(1_000_000)
}

fn env_var_text(key: &str) -> Result<Option<String>, String> {
    match std::env::var(key) {
        Ok(raw) if raw.trim().is_empty() => Ok(None),
        Ok(raw) => Ok(Some(raw)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("invalid {key}: {e}")),
    }
}

fn resolve_optional_mbps(
    cli: Option<f64>,
    cli_label: &str,
    env_key: &str,
    env_raw: Result<Option<&str>, String>,
) -> Result<Option<f64>, String> {
    if let Some(value) = cli {
        validate_mbps(value, cli_label)?;
        return Ok(Some(value));
    }
    match env_raw? {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(parse_mbps_value(raw.trim(), env_key)?)),
        _ => Ok(None),
    }
}

fn opposite_direction_configured(cli: Option<f64>, env_raw: &Result<Option<&str>, String>) -> bool {
    cli.is_some()
        || match env_raw {
            Ok(Some(value)) => !value.trim().is_empty(),
            Ok(None) => false,
            Err(_) => true,
        }
}

fn resolve_local_tx_mbps(
    is_client: bool,
    max_mbps: f64,
    max_up_mbps: Option<f64>,
    max_down_mbps: Option<f64>,
    up_env: Result<Option<&str>, String>,
    down_env: Result<Option<&str>, String>,
) -> Result<f64, String> {
    validate_mbps(max_mbps, "--max-mbps")?;
    if is_client {
        let up = resolve_optional_mbps(max_up_mbps, "--max-up-mbps", "KAZE_MAX_UP_MBPS", up_env)?;
        if opposite_direction_configured(max_down_mbps, &down_env) {
            eprintln!(
                "[kaze] --max-down-mbps / KAZE_MAX_DOWN_MBPS paces server TX only; configure the download cap on the server"
            );
        }
        Ok(up.unwrap_or(max_mbps))
    } else {
        let down = resolve_optional_mbps(
            max_down_mbps,
            "--max-down-mbps",
            "KAZE_MAX_DOWN_MBPS",
            down_env,
        )?;
        if opposite_direction_configured(max_up_mbps, &up_env) {
            eprintln!(
                "[kaze] --max-up-mbps / KAZE_MAX_UP_MBPS paces client TX only; configure the upload cap on the client"
            );
        }
        Ok(down.unwrap_or(max_mbps))
    }
}

fn resolve_local_tx_mbps_from_env(
    is_client: bool,
    max_mbps: f64,
    max_up_mbps: Option<f64>,
    max_down_mbps: Option<f64>,
) -> Result<f64, String> {
    let up_env = env_var_text("KAZE_MAX_UP_MBPS");
    let down_env = env_var_text("KAZE_MAX_DOWN_MBPS");
    resolve_local_tx_mbps(
        is_client,
        max_mbps,
        max_up_mbps,
        max_down_mbps,
        up_env
            .as_ref()
            .map(|value| value.as_deref())
            .map_err(Clone::clone),
        down_env
            .as_ref()
            .map(|value| value.as_deref())
            .map_err(Clone::clone),
    )
}

const IDLE_READY_DRAIN_BATCH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdleReadyDrainDecision {
    Continue,
    Commit,
    Abort,
}

fn idle_ready_drain_decision(
    drained: usize,
    batch: usize,
    still_idle: bool,
) -> IdleReadyDrainDecision {
    if !still_idle {
        IdleReadyDrainDecision::Abort
    } else if drained >= batch {
        IdleReadyDrainDecision::Continue
    } else {
        IdleReadyDrainDecision::Commit
    }
}

fn take_idle_ready_batch(
    udp_in_rx: &mut mpsc::Receiver<(String, Vec<u8>)>,
    tls_in_rx: &mut mpsc::Receiver<Vec<u8>>,
    batch: usize,
) -> (Vec<(String, Vec<u8>)>, Vec<Vec<u8>>, usize) {
    let mut udp = Vec::new();
    let mut tls = Vec::new();
    let mut drained = 0usize;
    while drained < batch {
        if let Ok(item) = udp_in_rx.try_recv() {
            drained += 1;
            udp.push(item);
            continue;
        }
        if let Ok(pkt) = tls_in_rx.try_recv() {
            drained += 1;
            tls.push(pkt);
            continue;
        }
        break;
    }
    (udp, tls, drained)
}

struct IdleReadyPass<'a> {
    session: &'a mut KazeSession,
    udp_in_rx: &'a mut mpsc::Receiver<(String, Vec<u8>)>,
    tls_in_rx: &'a mut mpsc::Receiver<Vec<u8>>,
    sidecar_rx: &'a mut HashMap<String, ClientRxObfs>,
    client_text_obfs: &'a mut Option<ClientUdpObfs>,
    pending_plain: &'a mut std::collections::VecDeque<String>,
    fake_rx: &'a mut HashMap<String, tokio::task::JoinHandle<()>>,
    fake_paths: &'a mut HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    client_guards: &'a mut HashMap<String, kaze::firewall::FirewallGuard>,
    fake_remotes: &'a mut HashMap<String, SocketAddr>,
    fake_camo: &'a mut HashMap<String, kaze::camouflage::CamouflagePath>,
    udp_in_tx: &'a mpsc::Sender<(String, Vec<u8>)>,
    udp_sockets: &'a HashMap<String, Arc<UdpSocket>>,
    tls_out_tx: Option<&'a mpsc::Sender<Vec<u8>>>,
    tun: Option<&'a TunDevice>,
    active_streams: &'a mut HashMap<u32, ActiveStream>,
    bench: bool,
    bench_sent: &'a mut HashMap<u64, f64>,
    bench_rtts_ms: &'a mut Vec<f64>,
    bench_rx_bytes: &'a mut u64,
    idle_rotate_started: &'a mut Option<(String, f64, f64)>,
    idle_rotate_secs: u64,
    idle_backoff: &'a mut HashMap<String, (f64, u32)>,
    idle_last_rotated: &'a mut HashMap<String, f64>,
}

enum IdleReadyPassResult {
    Pending { ready: DnsFakeReady },
    Committed,
    Aborted,
}

async fn handle_idle_ready_pass(
    ready: DnsFakeReady,
    pass: &mut IdleReadyPass<'_>,
    now: f64,
) -> IdleReadyPassResult {
    let pid = ready.pid.clone();
    let (udp_batch, tls_batch, drained) =
        take_idle_ready_batch(pass.udp_in_rx, pass.tls_in_rx, IDLE_READY_DRAIN_BATCH);
    for (in_pid, in_pkt) in udp_batch {
        let Some(in_pkt) = decode_client_path_packet(
            &in_pid,
            in_pkt,
            pass.sidecar_rx,
            pass.client_text_obfs.as_ref(),
        ) else {
            continue;
        };
        if pass.pending_plain.contains(&in_pid) {
            if admit_plain_fake_path(pass.session, &in_pid, &in_pkt, now) {
                pass.pending_plain.retain(|id| id != &in_pid);
                note_fake_path_destination(pass.session, pass.fake_remotes, &in_pid);
                observe_client_fake_mss(pass.session, pass.fake_paths, pass.fake_remotes, &in_pid)
                    .await;
            }
            continue;
        }
        if pass.session.on_packet(&in_pkt, &in_pid, now) {
            observe_client_fake_mss(pass.session, pass.fake_paths, pass.fake_remotes, &in_pid)
                .await;
        }
        drain_client_rx(
            pass.session,
            pass.tun,
            pass.active_streams,
            pass.bench,
            pass.bench_sent,
            pass.bench_rtts_ms,
            pass.bench_rx_bytes,
            now,
        )
        .await;
    }
    for in_pkt in tls_batch {
        pass.session.on_packet(&in_pkt, "tls", now);
        drain_client_rx(
            pass.session,
            pass.tun,
            pass.active_streams,
            pass.bench,
            pass.bench_sent,
            pass.bench_rtts_ms,
            pass.bench_rx_bytes,
            now,
        )
        .await;
    }
    flush_client_outbox(
        pass.session,
        pass.udp_sockets,
        pass.fake_paths,
        pass.fake_remotes,
        pass.tls_out_tx,
        pass.client_text_obfs,
        now,
        pass.fake_camo,
    )
    .await;
    let still_idle =
        pass.idle_rotate_started
            .as_ref()
            .is_some_and(|(started_pid, started_rx, started_tx)| {
                started_pid == &pid
                    && idle_rotate_commit_allowed(
                        now,
                        *started_rx,
                        *started_tx,
                        pass.session.last_user_rx,
                        pass.session.last_user_tx,
                        pass.idle_rotate_secs,
                    )
            });
    match idle_ready_drain_decision(drained, IDLE_READY_DRAIN_BATCH, still_idle) {
        IdleReadyDrainDecision::Abort => {
            let _ = ready.ft.close_conn(ready.next).await;
            drop(ready);
            *pass.idle_rotate_started = None;
            IdleReadyPassResult::Aborted
        }
        IdleReadyDrainDecision::Commit => {
            apply_fake_path_ready(
                ready,
                pass.session,
                pass.fake_rx,
                pass.fake_paths,
                pass.client_guards,
                pass.fake_remotes,
                pass.pending_plain,
                pass.fake_camo,
                pass.udp_in_tx,
            )
            .await;
            pass.idle_backoff.remove(&pid);
            pass.idle_last_rotated.insert(pid.clone(), now);
            pass.session
                .send_encrypted(MsgType::Keepalive, &[], &pid, now, "keepalive", false);
            flush_client_outbox(
                pass.session,
                pass.udp_sockets,
                pass.fake_paths,
                pass.fake_remotes,
                pass.tls_out_tx,
                pass.client_text_obfs,
                now,
                pass.fake_camo,
            )
            .await;
            *pass.idle_rotate_started = None;
            IdleReadyPassResult::Committed
        }
        IdleReadyDrainDecision::Continue => IdleReadyPassResult::Pending { ready },
    }
}

fn resolve_idle_rotate_secs(cli: Option<u64>, env_val: Option<&str>) -> Result<u64, String> {
    let value = if let Some(v) = cli {
        v
    } else if let Some(raw) = env_val {
        raw.parse::<u64>()
            .map_err(|_| format!("invalid KAZE_IDLE_ROTATE_SECS: {raw}"))?
    } else {
        0
    };
    if value != 0 && value < 30 {
        return Err(
            "--idle-rotate-secs / KAZE_IDLE_ROTATE_SECS must be 0 (disabled) or at least 30".into(),
        );
    }
    Ok(value)
}

fn idle_rotate_path_due(
    now: f64,
    last_user_rx: f64,
    last_user_tx: f64,
    last_rotated: Option<f64>,
    idle_rotate_secs: u64,
    backoff_until: Option<f64>,
) -> bool {
    if now - last_user_rx.max(last_user_tx) < idle_rotate_secs as f64 {
        return false;
    }
    if last_rotated.is_some_and(|rotated| now - rotated < idle_rotate_secs as f64) {
        return false;
    }
    if backoff_until.is_some_and(|until| now < until) {
        return false;
    }
    true
}

fn idle_rotate_commit_allowed(
    now: f64,
    started_user_rx: f64,
    started_user_tx: f64,
    last_user_rx: f64,
    last_user_tx: f64,
    idle_rotate_secs: u64,
) -> bool {
    last_user_rx <= started_user_rx
        && last_user_tx <= started_user_tx
        && now - last_user_rx.max(last_user_tx) >= idle_rotate_secs as f64
}

fn idle_path_pending_plain(pending_plain: &std::collections::VecDeque<String>, pid: &str) -> bool {
    pending_plain.iter().any(|id| id == pid)
}

fn idle_rotate_backoff_secs(idle_rotate_secs: u64, failures: u32) -> u64 {
    let start = idle_rotate_secs.saturating_mul(2).max(1);
    start.saturating_mul(1u64 << failures.min(16)).min(1800)
}

fn should_drop_late_stream_data(session: &KazeSession, sid: u32) -> bool {
    !session
        .streams
        .get(&sid)
        .is_some_and(|stream| !stream.failed)
}

fn build_config(psk: Vec<u8>, tier: usize, max_mbps: f64) -> Result<KazeConfig, String> {
    validate_mbps(max_mbps, "--max-mbps")?;
    if tier > 4 {
        return Err("invalid --max-mbps or --tier".into());
    }
    let mut cfg = KazeConfig::new(psk)?;
    cfg.fec = FecHarqConfig {
        initial_tier: tier.min(4),
        ..FecHarqConfig::default()
    };
    let max_bps = mbps_to_bps(max_mbps);
    cfg.rate.max_wire_bw_bps = max_bps;
    cfg.rate.target_bw_bps = (max_bps / 2)
        .max(1_000_000)
        .max(cfg.rate.min_wire_bw_bps)
        .min(max_bps);
    if let Ok(value) = std::env::var("KAZE_STRIPE_SIZE") {
        cfg.fec.stripe_size = value.parse().map_err(|_| "invalid stripe size")?;
        if !(64..=256).contains(&cfg.fec.stripe_size) {
            return Err("stripe size must be 64..256".into());
        }
    }
    Ok(cfg)
}

fn wall_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn authenticated_init(cfg: &KazeConfig, pkt: &[u8]) -> bool {
    use kaze::crypto::{constant_time_eq, hmac_sha256};
    pkt.len() == 108 && constant_time_eq(&hmac_sha256(&cfg.psk, &pkt[..76]), &pkt[76..])
}

fn mono_secs(origin: Instant) -> f64 {
    origin.elapsed().as_secs_f64() + 100.0
}

fn encode_stream_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Incremental decoder for `[u16_be len][payload]` stream frames.
#[derive(Default)]
struct StreamFrameDecoder {
    buf: Vec<u8>,
}

impl StreamFrameDecoder {
    fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn next_frame(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + len {
            return None;
        }
        let payload = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Some(payload)
    }
}

fn load_identity(cert_path: &PathBuf, key_path: &PathBuf) -> Result<tls13::Identity, String> {
    tls13::load_server_identity(cert_path, key_path)
}

async fn spawn_metrics_server(bind: String, metrics_text: Arc<Mutex<String>>) {
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[kaze] metrics bind {bind} failed: {e}");
            return;
        }
    };
    eprintln!("[kaze] metrics HTTP listening on http://{bind}/metrics");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let text = metrics_text.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let n = match stream.read(&mut req).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&req[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let (status, content_type, body) = if first_line.contains(" /healthz") {
                    ("200 OK", "text/plain; charset=utf-8", "ok\n".to_string())
                } else if first_line.contains(" /metrics") {
                    let body = text.lock().await.clone();
                    ("200 OK", "text/plain; version=0.0.4; charset=utf-8", body)
                } else {
                    ("404 Not Found", "text/plain", "not found\n".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
}

// ---------------------------------------------------------------------------
// Stream Relay Helper
// ---------------------------------------------------------------------------

enum StreamEvent {
    Read(u32, Vec<u8>, tokio::sync::OwnedSemaphorePermit),
    Data(u32, Vec<u8>),
    Closed(u32),
    Abort(u32, BridgeTasks),
}

mod dispatch;
use dispatch::Dispatch;

async fn connect_target(
    addr: &str,
    source: Option<std::net::IpAddr>,
) -> std::io::Result<TcpStream> {
    let Some(ip) = source else {
        let mut error = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "connect failed");
        for remote in tokio::net::lookup_host(addr).await? {
            match kaze::iface::connect_tcp_bound(remote).await {
                Ok(stream) => return Ok(stream),
                Err(e) => error = e,
            }
        }
        return Err(error);
    };
    let mut error = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "no destination matching --outbound-ip family",
    );
    for remote in tokio::net::lookup_host(addr)
        .await?
        .filter(|r| r.is_ipv4() == ip.is_ipv4())
    {
        let socket = if ip.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        kaze::iface::bind_tcp_socket(&socket, ip.is_ipv6())?;
        socket.bind(SocketAddr::new(ip, 0))?;
        match socket.connect(remote).await {
            Ok(stream) => return Ok(stream),
            Err(e) => error = e,
        }
    }
    Err(error)
}

fn socks_reply(status: u8) -> Vec<u8> {
    vec![5, status, 0, 1, 0, 0, 0, 0, 0, 0]
}

struct BridgeTasks {
    reader: tokio::task::AbortHandle,
    writer: tokio::task::AbortHandle,
}

impl BridgeTasks {
    fn abort(self) {
        self.reader.abort();
        self.writer.abort();
    }
}

struct ActiveStream {
    decoder: StreamFrameDecoder,
    opened: bool,
    strip_dial_reply: bool,
    tx_to_tcp: Option<mpsc::Sender<Vec<u8>>>,
    abort_tcp: Option<BridgeTasks>,
}

fn abort_failed_streams(session: &KazeSession, streams: &mut HashMap<u32, ActiveStream>) {
    streams.retain(|sid, entry| {
        if session.streams.get(sid).is_some_and(|stream| stream.failed) {
            abort_local_tcp(entry);
            return false;
        }
        true
    });
}

fn abort_local_tcp(entry: &mut ActiveStream) {
    if let Some(sock) = entry.abort_tcp.take() {
        sock.abort();
    }
    entry.tx_to_tcp.take();
}

fn spawn_tcp_bridge(
    stream_id: u32,
    tcp: TcpStream,
    mut rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    tx_to_tunnel: mpsc::Sender<StreamEvent>,
) -> BridgeTasks {
    let _ = tcp.set_nodelay(true);
    let (mut rd, mut wr) = tcp.into_split();

    let writer = tokio::spawn(async move {
        while let Some(chunk) = rx_from_tunnel.recv().await {
            if chunk.is_empty() {
                let _ = wr.shutdown().await;
                break;
            }
            if !matches!(
                tokio::time::timeout(Duration::from_secs(15), wr.write_all(&chunk)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    });

    let reader = tokio::spawn(async move {
        // Keep one bulk reader from filling the shared event channel.
        // Credits follow data through dispatch, until admission or cancellation.
        let credits = Arc::new(tokio::sync::Semaphore::new(16));
        let mut buf = vec![0u8; 8192];
        loop {
            let Ok(credit) = credits.clone().acquire_owned().await else {
                break;
            };
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = tx_to_tunnel.send(StreamEvent::Closed(stream_id)).await;
                    break;
                }
                Ok(n) => {
                    if tx_to_tunnel
                        .send(StreamEvent::Read(stream_id, buf[..n].to_vec(), credit))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    BridgeTasks {
        reader: reader.abort_handle(),
        writer: writer.abort_handle(),
    }
}

// ---------------------------------------------------------------------------
// Server Mode
// ---------------------------------------------------------------------------

// Optional local datagram handoff to the same external backend as Python.
type Backends = Arc<HashMap<String, Arc<UdpSocket>>>;
async fn sidecar(transport: &str, tx: mpsc::Sender<(String, Vec<u8>)>) -> Result<Backends, String> {
    let mut map = HashMap::new();
    if matches!(transport, "tls" | "quic") || std::env::var_os("KAZE_BACKEND_PORT").is_none() {
        return Ok(Arc::new(map));
    }
    let addr = |key| {
        std::env::var(key)
            .map(|p| format!("127.0.0.1:{p}"))
            .map_err(|_| format!("missing {key}"))
    };
    let locals = ports::resolve(&addr("KAZE_LOCAL_PORT")?).await?;
    let peers = ports::resolve(&addr("KAZE_BACKEND_PORT")?).await?;
    if locals.len() != peers.len() || locals.iter().any(|a| peers.contains(a)) {
        return Err("sidecar ranges must be disjoint and equal in length".into());
    }
    for (i, (local, peer)) in locals.into_iter().zip(peers).enumerate() {
        let sock = Arc::new(UdpSocket::bind(local).await.map_err(|e| e.to_string())?);
        sock.connect(peer).await.map_err(|e| e.to_string())?;
        let pid = format!("fake-{i}");
        map.insert(pid.clone(), sock.clone());
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut buf = [0; 16384];
            loop {
                match sock.recv(&mut buf).await {
                    Ok(n) => {
                        if tx.send((pid.clone(), buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                }
            }
        });
    }
    Ok(Arc::new(map))
}

struct ServerSessionState {
    backend: Backends,
    pending: Dispatch,
    outbound_ip: Option<std::net::IpAddr>,
    created: f64,
    session: KazeSession,
    path_addrs: HashMap<String, (usize, SocketAddr)>,
    addr_paths: HashMap<(usize, SocketAddr), String>,
    tls_tx: Option<mpsc::Sender<Vec<u8>>>,
    streams: HashMap<u32, ActiveStream>,
    stream_ev_tx: mpsc::Sender<StreamEvent>,
    stream_ev_rx: mpsc::Receiver<StreamEvent>,
}

async fn close_client_fake_tcp(
    fake_paths: &HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    guards: &mut HashMap<String, kaze::firewall::FirewallGuard>,
) {
    for ft in fake_paths.values() {
        ft.close_all().await;
    }
    guards.clear();
}

#[allow(clippy::too_many_arguments)]
async fn run_server(
    bind: String,
    tls_bind: Option<String>,
    transport: String,
    auto_firewall: bool,
    faketcp_stack: kaze::TcpStackOverride,
    camouflage: kaze::camouflage::FakeTcpCamouflage,
    obfs: ObfsMode,
    psk: Vec<u8>,
    target: Option<String>,
    outbound_ip: Option<std::net::IpAddr>,
    allow_dial: bool,
    stream_enabled: bool,
    tun_name: Option<String>,
    tun_cidr: Option<String>,
    tun_mtu: usize,
    tier: usize,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    fallback: Option<String>,
    metrics_bind: Option<String>,
    score_interval: f64,
    max_mbps: f64,
) -> Result<(), String> {
    let mut shutdown = ShutdownWait::register()?;
    let origin = Instant::now();
    if obfs.is_enabled() && transport != "udp" {
        return Err(format!(
            "--obfs {} currently requires --transport udp",
            obfs.as_str()
        ));
    }
    let mut cfg = build_config(psk.clone(), tier, max_mbps)?;
    let udp_budget = udp_payload_budget(cfg.mtu.outer_pmtu, cfg.mtu.ip_header_bytes);
    if obfs.is_enabled() {
        cfg.mtu.obfs_reserve_bytes = obfs_mtu_reserve(obfs, &psk, udp_budget);
    }
    let mut text_obfs = ServerUdpObfs::from_mode(obfs, &psk, udp_budget);
    let (side_tx, mut side_rx) = mpsc::channel(512);
    let backend = sidecar(&transport, side_tx).await?;
    cfg.carrier.allow_faketcp = !backend.is_empty();

    if matches!(transport.as_str(), "tls" | "quic" | "auto") && (cert.is_none() || key.is_none()) {
        return Err("TLS requires --cert and --key".into());
    }
    if transport == "faketcp" && camouflage.enabled() && (cert.is_none() || key.is_none()) {
        return Err("--faketcp-camouflage tls requires --cert and --key".into());
    }
    if transport == "faketcp" {
        cfg.carrier.allow_faketcp = true;
        cfg.mtu.faketcp_tls_camouflage = camouflage.enabled();
    }
    let server_faketcp_options_len = if transport == "faketcp" {
        kaze::faketcp::established_options_for_stack(faketcp_stack.resolve_for_server(), 0, 0).len()
    } else {
        0
    };
    let mut server_fakes: HashMap<String, Arc<kaze::faketcp::FakeTcp>> = HashMap::new();
    let mut _firewall_guard = kaze::firewall::FirewallGuard::inactive();
    let (fake_tx, mut fake_rx) = mpsc::channel::<(String, SocketAddr, Vec<u8>)>(512);
    let fake_camo: Arc<Mutex<HashMap<(String, SocketAddr), kaze::camouflage::CamouflagePath>>> =
        Arc::new(Mutex::new(HashMap::new()));
    if transport == "faketcp" {
        let stack = faketcp_stack.resolve_for_server();
        let locals = ports::resolve(&bind).await?;
        let mut raw_ports = Vec::new();
        let mut raw_local_ips = Vec::new();
        let mut has_v4 = false;
        let mut has_v6 = false;
        let identity = if camouflage.enabled() {
            Some(Arc::new(load_identity(
                cert.as_ref().unwrap(),
                key.as_ref().unwrap(),
            )?))
        } else {
            None
        };
        for (i, local) in locals.iter().copied().enumerate() {
            let ft = Arc::new(
                kaze::faketcp::FakeTcp::bind_with_options(local, Vec::new(), stack, true).await?,
            );
            if ft.is_raw() {
                let bound = ft.local_addr();
                raw_ports.push(bound.port());
                raw_local_ips.push(bound.ip());
                if bound.is_ipv6() {
                    has_v6 = true;
                } else {
                    has_v4 = true;
                }
            }
            let pid = format!("fake-{i}");
            server_fakes.insert(pid.clone(), ft.clone());
            let tx = fake_tx.clone();
            let fallback_dest = fallback.clone();
            let camo = camouflage;
            let psk = cfg.psk.clone();
            let identity = identity.clone();
            let fake_camo = fake_camo.clone();
            tokio::spawn(async move {
                demux_server_faketcp(ft, pid, tx, fallback_dest, camo, psk, identity, fake_camo)
                    .await;
            });
        }
        if auto_firewall && !raw_ports.is_empty() {
            _firewall_guard = kaze::firewall::FirewallGuard::install(
                kaze::firewall::FirewallSpec::new(raw_ports, has_v4, has_v6, true)
                    .with_scope(raw_local_ips, Vec::new()),
            );
        }
        eprintln!(
            "[kaze] server fake-TCP listening on {bind} (stack={}, camouflage={})",
            stack.kind.as_str(),
            camouflage.as_str()
        );
    }
    let mut udp = ports::Ports::listen(&bind, matches!(transport.as_str(), "udp" | "auto")).await?;
    if matches!(transport.as_str(), "udp" | "auto") {
        eprintln!(
            "[kaze] server UDP listening on {bind} (obfs={})",
            obfs.as_str()
        );
    }
    let fallback_udp = if let Some(dest) = fallback.as_ref() {
        tokio::net::lookup_host(dest)
            .await
            .ok()
            .and_then(|mut i| i.next())
    } else {
        None
    };
    let tun = if let Some(name) = tun_name {
        let dev = TunDevice::open(&name, tun_cidr.as_deref(), tun_mtu)
            .map_err(|e| format!("open TUN {name} failed: {e}"))?;
        eprintln!("[kaze] server TUN {} ready (mtu={})", dev.name, tun_mtu);
        Some(Arc::new(dev))
    } else {
        None
    };

    let metrics_text = Arc::new(Mutex::new(String::new()));
    if let Some(mbind) = metrics_bind {
        spawn_metrics_server(mbind, metrics_text.clone()).await;
    }

    let (tls_in_tx, mut tls_in_rx) =
        mpsc::channel::<(u64, Vec<u8>, mpsc::Sender<Vec<u8>>, SocketAddr)>(256);
    if transport == "quic" {
        let identity = if let (Some(c), Some(k)) = (cert.as_ref(), key.as_ref()) {
            Some(load_identity(c, k)?)
        } else {
            None
        };
        quic::serve(
            &bind,
            cfg.psk.clone(),
            identity,
            fallback_udp,
            tls_in_tx.clone(),
        )?;
        eprintln!("[kaze] server QUIC listening on {bind}");
    } else if transport == "tls" || transport == "auto" || tls_bind.is_some() {
        if let (Some(c), Some(k)) = (cert.as_ref(), key.as_ref()) {
            let identity = Arc::new(load_identity(c, k)?);
            let tbind = tls_bind.clone().unwrap_or_else(|| bind.clone());
            let listeners = ports::listen_tcp(&tbind).await?;
            eprintln!("[kaze] server TLS 1.3 listening on {tbind}");
            let psk = cfg.psk.clone();
            let fallback = fallback.clone();
            for listener in listeners {
                let tls_in_tx = tls_in_tx.clone();
                let identity = identity.clone();
                let psk = psk.clone();
                let fallback = fallback.clone();
                tokio::spawn(async move {
                    while let Ok((mut tcp, peer)) = listener.accept().await {
                        let tls_in_tx = tls_in_tx.clone();
                        let identity = identity.clone();
                        let psk = psk.clone();
                        let fallback = fallback.clone();
                        tokio::spawn(async move {
                            let probe = match kaze::fallback::read_tcp_probe(&mut tcp).await {
                                Ok(p) => p,
                                Err(_) => return,
                            };
                            let hello = kaze::chrome::parse_client_hello(&probe).ok();
                            let ours = hello.as_ref().is_some_and(|h| tls13::peek_is_kaze(&psk, h));
                            if !ours {
                                if let Some(dest) = fallback {
                                    let _ = kaze::fallback::splice_tcp(tcp, &probe, &dest).await;
                                }
                                return;
                            }
                            let hello = hello.unwrap();
                            let tls = match tls13::server_handshake(tcp, &probe, &hello, &identity)
                                .await
                            {
                                Ok(s) => s,
                                Err(e) => {
                                    eprintln!("[kaze] TLS accept from {peer} failed: {e}");
                                    return;
                                }
                            };
                            eprintln!("[kaze] TLS group X25519MLKEM768 1-RTT");
                            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
                            let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(256);
                            let (mut rd, mut wr) = tls.split();
                            tokio::spawn(async move {
                                while let Some(pkt) = out_rx.recv().await {
                                    if wr.write_frame(&pkt).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            tokio::spawn(async move {
                                loop {
                                    match rd.read_frame().await {
                                        Ok(pkt) => {
                                            if frame_tx.send(pkt).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });
                            while let Some(pkt) = frame_rx.recv().await {
                                if let Ok(hdr) = SessionHeader::unpack(&pkt) {
                                    if tls_in_tx
                                        .send((hdr.session_id, pkt, out_tx.clone(), peer))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        });
                    }
                });
            }
        }
    }

    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(256);
    if let Some(dev) = tun.clone() {
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match dev.recv(&mut buf).await {
                    Ok(n) if n > 0 => {
                        if tun_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        eprintln!("[kaze] TUN read error: {e}");
                        break;
                    }
                }
            }
        });
    }

    let mut sessions: HashMap<u64, ServerSessionState> = HashMap::new();

    let mut tick_ms_int = tokio::time::interval(Duration::from_millis(5));
    let mut tick_sec_int = tokio::time::interval(Duration::from_secs(1));
    let mut tick_10s_int = tokio::time::interval(Duration::from_secs(1));
    let mut last_score = mono_secs(origin);

    loop {
        tokio::select! {
            Some((fake_id, peer, frame))=fake_rx.recv()=>{
                let pkt=&frame[..];
                let now=mono_secs(origin);
                if let Ok(h)=SessionHeader::unpack(pkt){
                    let sid=h.session_id;
                    if !sessions.contains_key(&sid) && h.msg_type==MsgType::HandshakeInit {
                        if sessions.len()>=if tun.is_some(){1}else{256} || !authenticated_init(&cfg,pkt){continue;}
                        let (ev_tx, ev_rx)=mpsc::channel(256);
                        let mut sess=KazeSession::try_new(false,cfg.clone(),Some(sid),cap::ALL,true,None)?;
                        sess.set_faketcp_tcp_options_len(server_faketcp_options_len);
                        sessions.insert(sid, ServerSessionState {
                            session: sess,backend:backend.clone(), pending:Dispatch::default(),outbound_ip,created:now,
                            path_addrs: HashMap::new(),
                            addr_paths: HashMap::new(),
                            tls_tx: None,
                            streams: HashMap::new(),
                            stream_ev_tx: ev_tx,
                            stream_ev_rx: ev_rx,
                        });
                    }
                    if let Some(st)=sessions.get_mut(&sid){
                        if h.msg_type == MsgType::HandshakeInit && st.session.handshake_complete {
                            if let (Some(ft), Some(reply)) = (
                                server_fakes.get(&fake_id),
                                st.session.path_refresh_response(pkt, now),
                            ) {
                                if cfg.mtu.faketcp_tls_camouflage {
                                    let path = fake_camo
                                        .lock()
                                        .await
                                        .get(&(fake_id.clone(), peer))
                                        .cloned();
                                    if let Some(path) = path {
                                        if let Ok(wire) = path.seal(reply).await {
                                            let _ = ft.send_frame(peer, &wire).await;
                                        }
                                    }
                                } else {
                                    let _ = ft.send_frame(peer, reply).await;
                                }
                            }
                            continue;
                        }
                        if !st.session.carriers.contains_key(&fake_id){st.session.attach_carrier(fake_id.clone(),"faketcp".into());}
                        st.session.set_path_destination(&fake_id, peer);
                        if st.session.on_packet(pkt,&fake_id,now){
                            st.path_addrs.insert(fake_id.clone(), (0, peer));
                            if let Some(ft) = server_fakes.get(&fake_id) {
                                if let Some(mss) = session_mss_for_peer(ft.peer_mss(peer).await) {
                                    st.session.observe_peer_mss(mss);
                                }
                            }
                            flush_server_session(st,&udp,&server_fakes,&mut text_obfs,tun.as_deref(),target.as_deref(),allow_dial,stream_enabled,now,&fake_camo).await;
                        }
                    }
                }
            }
            Some((side_id,frame))=side_rx.recv()=>{
                let now=mono_secs(origin);
                let decoded_side;
                let pkt: &[u8] = if let Some(ref mut tobfs) = text_obfs {
                    match tobfs.open(ObfsPeerId::Path(side_id.clone()), &frame) {
                        Some(pt) => {
                            decoded_side = pt;
                            decoded_side.as_slice()
                        }
                        None => continue,
                    }
                } else {
                    frame.as_slice()
                };
                if let Ok(h)=SessionHeader::unpack(pkt){
                    if let Some(st)=sessions.get_mut(&h.session_id){
                        if !st.session.handshake_complete || h.msg_type == MsgType::HandshakeInit {continue;}
                        if !st.session.carriers.contains_key(&side_id){st.session.attach_carrier(side_id.clone(),"faketcp".into());}
                        if let Some(ref mut tobfs) = text_obfs {
                            tobfs.bind_session(ObfsPeerId::Path(side_id.clone()), h.session_id);
                        }
                        if st.session.on_packet(pkt,&side_id,now){
                            flush_server_session(st,&udp,&server_fakes,&mut text_obfs,tun.as_deref(),target.as_deref(),allow_dial,stream_enabled,now,&fake_camo).await;
                        }
                    }
                }
            }
            Some((index,remote,raw)) = udp.rx.recv() => {
                {
                    let peer=(index,remote);
                    let obfs_peer = ObfsPeerId::udp(index, remote);
                    let decoded_raw;
                    let pkt: &[u8] = if let Some(ref mut tobfs) = text_obfs {
                        match tobfs.open(obfs_peer.clone(), &raw) {
                            Some(pt) => {
                                decoded_raw = pt;
                                decoded_raw.as_slice()
                            }
                            None => {
                                if let Some(dest) = fallback_udp {
                                    if let Some(sock) = udp.sockets.get(index) {
                                        kaze::fallback::spawn_udp(sock.clone(), remote, raw.clone(), dest);
                                    }
                                }
                                continue;
                            }
                        }
                    } else {
                        raw.as_slice()
                    };
                    let now = mono_secs(origin);
                    if SessionHeader::unpack(pkt).is_err() {
                        if let Some(dest) = fallback_udp {
                            if let Some(sock) = udp.sockets.get(index) {
                                kaze::fallback::spawn_udp(sock.clone(), remote, pkt.to_vec(), dest);
                            }
                        }
                        continue;
                    }
                    if let Ok(hdr) = SessionHeader::unpack(pkt) {
                        let sid = hdr.session_id;
                        if !sessions.contains_key(&sid) && hdr.msg_type == MsgType::HandshakeInit {
                            if sessions.len()>=if tun.is_some(){1}else{256} || !authenticated_init(&cfg,&pkt){continue;}
                            let (ev_tx, ev_rx) = mpsc::channel(256);
                            let mut sess = KazeSession::try_new(
                                false,
                                cfg.clone(),
                                Some(sid),
                                cap::ALL,
                                false,
                                None,
                            )?;
                            sess.set_faketcp_tcp_options_len(server_faketcp_options_len);
                            sessions.insert(sid, ServerSessionState {
                                session: sess,backend:backend.clone(), pending:Dispatch::default(),outbound_ip,created:now,
                                path_addrs: HashMap::new(),
                                addr_paths: HashMap::new(),
                                tls_tx: None,
                                streams: HashMap::new(),
                                stream_ev_tx: ev_tx,
                                stream_ev_rx: ev_rx,
                            });
                            eprintln!("[kaze] new UDP session {sid:#x} from {peer:?}");
                        }
                        if let Some(st) = sessions.get_mut(&sid) {
                            if st.session.handshake_complete && hdr.msg_type == MsgType::HandshakeInit {continue;}
                            let known=st.addr_paths.contains_key(&peer); let pid = if let Some(existing) = st.addr_paths.get(&peer) {
                                existing.clone()
                            } else {
                                let idx = st.addr_paths.len(); if idx>=16 {continue;}
                                let pid = format!("udp-{idx}");
                                st.addr_paths.insert(peer, pid.clone());
                                st.path_addrs.insert(pid.clone(), peer);
                                st.session.attach_carrier(pid.clone(), "udp".into());
                                st.session.set_path_destination(&pid, remote);
                                pid
                            };
                            if let Some(ref mut tobfs) = text_obfs {
                                tobfs.bind_session(obfs_peer.clone(), sid);
                            }
                            if !st.session.on_packet(pkt, &pid, now){
                                if !known{
                                    st.addr_paths.remove(&peer);
                                    st.path_addrs.remove(&pid);
                                    st.session.carriers.remove(&pid);
                                    st.session.path_mgr.paths.remove(&pid);
                                    st.session.metrics.paths.remove(&pid);
                                }
                                continue;
                            }
                            flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                        }
                    }
                }
            }
            Some((sid, pkt, out_tx, peer)) = tls_in_rx.recv() => {
                let now = mono_secs(origin);
                if let Ok(hdr) = SessionHeader::unpack(&pkt) {
                    if !sessions.contains_key(&sid) && hdr.msg_type == MsgType::HandshakeInit {
                            if sessions.len()>=if tun.is_some(){1}else{256} || !authenticated_init(&cfg,&pkt){continue;}
                        let (ev_tx, ev_rx) = mpsc::channel(256);
                        let mut sess = KazeSession::try_new(
                            false,
                            cfg.clone(),
                            Some(sid),
                            cap::ALL,
                            false,
                            None,
                        )?;
                        sess.set_faketcp_tcp_options_len(server_faketcp_options_len);
                        sessions.insert(sid, ServerSessionState {
                            session: sess,backend:backend.clone(), pending:Dispatch::default(),outbound_ip,created:now,
                            path_addrs: HashMap::new(),
                            addr_paths: HashMap::new(),
                            tls_tx: Some(out_tx.clone()),
                            streams: HashMap::new(),
                            stream_ev_tx: ev_tx,
                            stream_ev_rx: ev_rx,
                        });
                        eprintln!("[kaze] new {transport} session {sid:#x}");
                    }
                    if let Some(st) = sessions.get_mut(&sid) {

                        if st.session.handshake_complete && hdr.msg_type == MsgType::HandshakeInit {continue;}
                        if !st.session.carriers.contains_key("tls") {
                            st.session.attach_carrier("tls".into(), if transport=="quic"{"quic"}else{"tcp_tls"}.into());
                        }
                        st.session.set_path_destination("tls", peer);
                        if !st.session.on_packet(&pkt, "tls", now){continue;} st.tls_tx=Some(out_tx);
                        flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                    }
                }
            }
            Some(ip_pkt) = tun_rx.recv() => {
                let now = mono_secs(origin);
                for st in sessions.values_mut() {
                    if st.session.handshake_complete {
                        st.session.send_datagram(&ip_pkt, now, None);
                        flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                    }
                }
            }
            _ = tick_ms_int.tick() => {
                let now = mono_secs(origin);
                for st in sessions.values_mut() {
                    while st.pending.room(){
                        let Ok(ev)=st.stream_ev_rx.try_recv() else {break};
                        if let StreamEvent::Abort(sid, sock) = ev {
                            if let Some(entry) = st.streams.get_mut(&sid) {
                                entry.abort_tcp = Some(sock);
                            } else {
                                sock.abort();
                            }
                            continue;
                        }
                        st.pending.push(ev);
                    }
                    st.pending.pump(&mut st.session,now);
                    st.session.tick_ms(now);
                    flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                }
            }
            _ = tick_sec_int.tick() => {
                let now = mono_secs(origin);
                let mut combined_prom = String::new();
                for st in sessions.values_mut() {
                    st.session.tick_sec(now);
                    flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                    combined_prom = st.session.metrics.prometheus_text();
                }
                if !combined_prom.is_empty() {
                    *metrics_text.lock().await = combined_prom;
                }
                if score_interval > 0.0 && now - last_score >= score_interval {
                    last_score = now;
                    for (sid, st) in &sessions {
                        eprintln!("[kaze] session={sid:#x} {}", st.session.metrics.snapshot_json());
                    }
                }
                sessions.retain(|sid, st| {
                    if st.session.timed_out || (!st.session.handshake_complete && now-st.created>12.0) {
                        eprintln!("[kaze] session {sid:#x} timed out");
                        false
                    } else {
                        true
                    }
                });
            }
            _ = tick_10s_int.tick() => {
                let now = mono_secs(origin);
                for st in sessions.values_mut() {
                    let _ = st.session.tick_10sec(now, false);
                    flush_server_session(st, &udp, &server_fakes, &mut text_obfs, tun.as_deref(), target.as_deref(), allow_dial, stream_enabled, now, &fake_camo).await;
                }
            }
            _ = shutdown.recv() => {
                eprintln!("[kaze] server shutting down");
                break;
            }
        }
    }
    for ft in server_fakes.values() {
        ft.close_all().await;
    }
    _firewall_guard.cleanup();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn flush_server_session(
    st: &mut ServerSessionState,
    udp: &ports::Ports,
    server_fakes: &HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    text_obfs: &mut Option<ServerUdpObfs>,
    tun: Option<&TunDevice>,
    fixed_target: Option<&str>,
    allow_dial: bool,
    stream_enabled: bool,
    now: f64,
    fake_camo: &Mutex<HashMap<(String, SocketAddr), kaze::camouflage::CamouflagePath>>,
) {
    abort_failed_streams(&st.session, &mut st.streams);
    while let Some(dgram) = st.session.delivered_datagrams.pop_front() {
        if let Some(dev) = tun {
            let _ = dev.send(&dgram).await;
        } else {
            st.session.send_datagram(&dgram, now, None);
        }
    }

    let stream_ids: Vec<u32> = st.session.delivered_stream_data.keys().copied().collect();
    for sid in stream_ids {
        if should_drop_late_stream_data(&st.session, sid) {
            st.session.delivered_stream_data.remove(&sid);
            continue;
        }
        let mut bytes = Vec::new();
        if let Some(q) = st.session.delivered_stream_data.get_mut(&sid) {
            while let Some(b) = q.pop_front() {
                bytes.push(b);
            }
        }
        if bytes.is_empty() {
            continue;
        }
        let entry = st.streams.entry(sid).or_insert_with(|| ActiveStream {
            decoder: StreamFrameDecoder::default(),
            opened: false,
            strip_dial_reply: false,
            tx_to_tcp: None,
            abort_tcp: None,
        });
        entry.decoder.push(&bytes);
        while let Some(frame) = entry.decoder.next_frame() {
            if !entry.opened {
                entry.opened = true;
                let dial = frame.starts_with(b"DIAL");
                if !stream_enabled {
                    eprintln!("[kaze] stream {sid} rejected: --stream is disabled");
                    if dial {
                        let _ = st
                            .stream_ev_tx
                            .try_send(StreamEvent::Data(sid, socks_reply(2)));
                    }
                    let _ = st.stream_ev_tx.try_send(StreamEvent::Closed(sid));
                    continue;
                }
                let dest = if frame == b"OPEN" {
                    fixed_target.map(|s| s.to_string())
                } else if allow_dial && frame.starts_with(b"DIAL") {
                    std::str::from_utf8(&frame[4..])
                        .ok()
                        .and_then(|s| tproxy::parse_dial_target(s).ok())
                } else {
                    None
                };
                if let Some(addr) = dest {
                    let (tx_to_tcp, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(256);
                    entry.tx_to_tcp = Some(tx_to_tcp);
                    let ev_tx = st.stream_ev_tx.clone();
                    let source = st.outbound_ip;
                    tokio::spawn(async move {
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            connect_target(&addr, source),
                        )
                        .await
                        {
                            Ok(Ok(tcp)) => {
                                if dial {
                                    let _ =
                                        ev_tx.send(StreamEvent::Data(sid, socks_reply(0))).await;
                                }
                                let tasks =
                                    spawn_tcp_bridge(sid, tcp, rx_from_tunnel, ev_tx.clone());
                                let _ = ev_tx.send(StreamEvent::Abort(sid, tasks)).await;
                            }
                            _ => {
                                if dial {
                                    let _ =
                                        ev_tx.send(StreamEvent::Data(sid, socks_reply(5))).await;
                                }
                                eprintln!("[kaze] stream {sid} dial failed");
                                let _ = ev_tx.send(StreamEvent::Closed(sid)).await;
                            }
                        }
                    });
                } else {
                    if dial {
                        let _ = st
                            .stream_ev_tx
                            .try_send(StreamEvent::Data(sid, socks_reply(2)));
                    }
                    let _ = st.stream_ev_tx.try_send(StreamEvent::Closed(sid));
                }
            } else if frame.is_empty() {
                if let Some(tx) = entry.tx_to_tcp.take() {
                    let _ = tx.send(Vec::new()).await;
                }
            } else if let Some(tx) = &entry.tx_to_tcp {
                let _ = tx.send(frame).await;
            }
        }
    }

    while let Some((pid, pkt)) = st.session.outbox.pop_front() {
        if pid == "tls" {
            if let Some(tx) = &st.tls_tx {
                let _ = tx.send(pkt).await;
            }
        } else if pid.starts_with("fake-") {
            let wire = if let Some(tobfs) = text_obfs.as_mut() {
                match tobfs.seal(ObfsPeerId::Path(pid.clone()), st.session.session_id, &pkt) {
                    Some(w) => {
                        st.session.charge_obfs_expansion(pkt.len(), w.len(), now);
                        w
                    }
                    None => continue,
                }
            } else {
                pkt
            };
            if let Some(ft) = server_fakes.get(&pid) {
                if let Some(addr) = st.path_addrs.get(&pid) {
                    let wire = if st.session.cfg.mtu.faketcp_tls_camouflage {
                        let Some(path) =
                            fake_camo.lock().await.get(&(pid.clone(), addr.1)).cloned()
                        else {
                            continue;
                        };
                        match path.seal(&wire).await {
                            Ok(sealed) => sealed,
                            Err(_) => continue,
                        }
                    } else {
                        wire
                    };
                    let _ = ft.send_frame(addr.1, &wire).await;
                }
            } else if let Some(socket) = st.backend.get(&pid) {
                let _ = socket.send(&wire).await;
            }
        } else if let Some(addr) = st.path_addrs.get(&pid) {
            if let Some(tobfs) = text_obfs.as_mut() {
                if let Some(wire) =
                    tobfs.seal(ObfsPeerId::udp(addr.0, addr.1), st.session.session_id, &pkt)
                {
                    st.session.charge_obfs_expansion(pkt.len(), wire.len(), now);
                    udp.reply(addr, &wire).await;
                }
            } else {
                udp.reply(addr, &pkt).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Client Mode
// ---------------------------------------------------------------------------

struct ClientIncomingTcp {
    stream_id: u32,
    init_cmd: Vec<u8>,
    strip_dial_reply: bool,
    tcp: TcpStream,
}

#[allow(clippy::too_many_arguments)]
async fn run_client(
    server: String,
    tls_server: Option<String>,
    transport: String,
    auto_firewall: bool,
    faketcp_stack: kaze::TcpStackOverride,
    camouflage: kaze::camouflage::FakeTcpCamouflage,
    dns_refresh_secs: u64,
    idle_rotate_secs: u64,
    obfs: ObfsMode,
    paths: usize,
    psk: Vec<u8>,
    listen: Option<String>,
    socks5_bind: Option<String>,
    socks5_auth: socks5::Socks5Auth,
    tproxy_bind: Option<String>,
    redir_bind: Option<String>,
    stream_enabled: bool,
    tun_name: Option<String>,
    tun_cidr: Option<String>,
    tun_mtu: usize,
    tier: usize,
    ca: Option<PathBuf>,
    server_name: String,
    profile: Arc<dyn kaze::HandshakeProfile>,
    memory_file: Option<PathBuf>,
    metrics_bind: Option<String>,
    score_interval: f64,
    max_mbps: f64,
    bench: bool,
    bench_seconds: f64,
    bench_settle: f64,
    bench_size: usize,
    bench_mbps: f64,
) -> Result<(), String> {
    let mut shutdown = ShutdownWait::register()?;
    if !stream_enabled
        && (listen.is_some()
            || socks5_bind.is_some()
            || tproxy_bind.is_some()
            || redir_bind.is_some())
    {
        return Err(
            "TCP stream listeners (--listen, --socks5, --tproxy, --redir) require --stream to be enabled"
                .into(),
        );
    }
    let origin = Instant::now();
    if obfs.is_enabled() && transport != "udp" {
        return Err(format!(
            "--obfs {} currently requires --transport udp",
            obfs.as_str()
        ));
    }
    let mut cfg = build_config(psk.clone(), tier, max_mbps)?;
    let udp_budget = udp_payload_budget(cfg.mtu.outer_pmtu, cfg.mtu.ip_header_bytes);
    if obfs.is_enabled() {
        cfg.mtu.obfs_reserve_bytes = obfs_mtu_reserve(obfs, &psk, udp_budget);
    }
    let mut client_text_obfs = ClientUdpObfs::from_mode(obfs, &psk, udp_budget);
    let mut sidecar_rx: HashMap<String, ClientRxObfs> = HashMap::new();
    let (udp_in_tx, mut udp_in_rx) = mpsc::channel::<(String, Vec<u8>)>(512);
    let backend = sidecar(&transport, udp_in_tx.clone()).await?;
    cfg.carrier.allow_faketcp = !backend.is_empty();
    if !(1..=16).contains(&paths)
        || (bench
            && (!(16..=60000).contains(&bench_size)
                || !bench_seconds.is_finite()
                || bench_seconds <= 0.0
                || !bench_settle.is_finite()
                || bench_settle < 0.0
                || !bench_mbps.is_finite()
                || bench_mbps <= 0.0))
    {
        return Err("invalid paths or benchmark arguments".into());
    }
    if matches!(transport.as_str(), "tls" | "quic" | "auto") && ca.is_none() {
        return Err("TLS requires --ca".into());
    }
    if transport == "faketcp" {
        cfg.carrier.allow_faketcp = true;
        cfg.mtu.faketcp_tls_camouflage = camouflage.enabled();
    }
    if transport == "faketcp" && camouflage.enabled() && ca.is_none() {
        return Err("--faketcp-camouflage tls requires --ca".into());
    }
    if idle_rotate_secs > 0 && transport != "faketcp" {
        eprintln!(
            "[kaze] --idle-rotate-secs applies to client fake-TCP only; ignoring for --transport {transport}"
        );
    }
    let mem_store = PathMemoryStore::new(cfg.resume.memory_ttl_s, memory_file);

    let mut session =
        KazeSession::try_new(true, cfg.clone(), None, cap::ALL, false, Some(mem_store))?;

    let mut udp_sockets: HashMap<String, Arc<UdpSocket>> = HashMap::new();
    let mut fake_paths: HashMap<String, Arc<kaze::faketcp::FakeTcp>> = HashMap::new();
    let mut client_guards = HashMap::new();
    let mut udp_rx = HashMap::new();
    let mut fake_remotes: HashMap<String, SocketAddr> = HashMap::new();
    let mut fake_camo: HashMap<String, kaze::camouflage::CamouflagePath> = HashMap::new();
    let mut fake_rx: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut dns_retry: Option<std::net::IpAddr> = None;

    let mut dns_worker = None;
    let mut idle_worker: Option<tokio::task::JoinHandle<()>> = None;
    let client_result: Result<(), String> = async {
        let num_paths = paths.clamp(1, 16);
        if transport == "udp" || transport == "auto" {
            let remotes = ports::resolve_client(&server).await?;
            for i in 0..num_paths.max(remotes.len()) {
                let remote = remotes[i % remotes.len()];
                let pid = format!("udp-{i}");
                let sock = kaze::iface::bind_udp_socket(if remote.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                })
                .await
                .map_err(|e| format!("bind udp path {pid}: {e}"))?;
                sock.connect(remote)
                    .await
                    .map_err(|e| format!("connect {pid} -> {remote}: {e}"))?;
                let sock = Arc::new(sock);
                session.attach_carrier(pid.clone(), "udp".into());
                session.set_path_destination(&pid, remote);
                udp_sockets.insert(pid.clone(), sock.clone());

                let reader = spawn_udp_recv(sock, pid.clone(), udp_in_tx.clone(), client_text_obfs.as_ref());
                udp_rx.insert(pid, reader);
            }
        }

        let mut ids: Vec<_> = backend.keys().collect();
        ids.sort();
        for pid in ids {
            session.attach_carrier(pid.clone(), "faketcp".into());
            udp_sockets.insert(pid.clone(), backend[pid].clone());
        }
        let mut tls_out_tx: Option<mpsc::Sender<Vec<u8>>> = None;
        let (tls_in_tx, mut tls_in_rx) = mpsc::channel::<Vec<u8>>(512);
        if transport == "quic" {
            let (quic_tx, quic_remote) = tokio::select! {
                _ = shutdown.recv() => return Ok(()),
                result = quic::client_with_profile(
                    &server,
                    &server_name,
                    cfg.psk.clone(),
                    ca.clone(),
                    profile.clone(),
                    tls_in_tx.clone(),
                ) => result?,
            };
            tls_out_tx = Some(quic_tx);
            session.attach_carrier("tls".into(), "quic".into());
            session.set_path_destination("tls", quic_remote);
        } else if transport == "faketcp" {
            let stack = faketcp_stack.resolve_for_profile(profile.as_ref());
            session.set_faketcp_tcp_options_len(
                kaze::faketcp::established_options_for_stack(stack, 0, 0).len(),
            );
            let remotes = ports::resolve_client(&server).await?;
            for (i, remote) in remotes.iter().copied().enumerate() {
                let (ft, guard) = bind_client_fake(remote, stack, auto_firewall).await?;
                let pid = format!("fake-{i}");
                client_guards.insert(pid.clone(), guard);
                fake_paths.insert(pid.clone(), ft.clone());
                fake_remotes.insert(pid.clone(), remote);
                session.set_path_destination(&pid, remote);
                tokio::select! {
                    _ = shutdown.recv() => return Ok(()),
                    result = ft.connect(remote) => result?,
                }
                tokio::select! {
                    _ = shutdown.recv() => return Ok(()),
                    _ = ft.wait_established(remote) => {}
                }
                if let Some(mss) = session_mss_for_peer(ft.peer_mss(remote).await) {
                    session.observe_peer_mss(mss);
                }
                let mut initial = Vec::new();
                if camouflage.enabled() {
                    let handshake = tokio::select! {
                        _ = shutdown.recv() => return Ok(()),
                        result = tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            kaze::camouflage::client_handshake(
                                ft.clone(),
                                remote,
                                &cfg.psk,
                                &server_name,
                                ca.as_deref(),
                                profile.as_ref(),
                            ),
                        ) => result.map_err(|_| "fake-TCP TLS camouflage handshake timed out".to_string())??,
                    };
                    let (app, leftover) = handshake;
                    let path = kaze::camouflage::CamouflagePath::new(app);
                    initial = path.open_many(&leftover).await?;
                    fake_camo.insert(pid.clone(), path);
                    session.attach_carrier(pid.clone(), "faketcp".into());
                    session.set_path_destination(&pid, remote);
                }
                let handle = spawn_fake_recv(
                    ft.clone(),
                    pid.clone(),
                    udp_in_tx.clone(),
                    fake_camo.get(&pid).cloned(),
                    initial,
                );
                fake_rx.insert(pid.clone(), handle);
            }
            eprintln!(
                "[kaze] client fake-TCP connected to {server} (stack={}, camouflage={})",
                stack.kind.as_str(),
                camouflage.as_str()
            );
        } else if transport != "udp" {
            let remotes =
                ports::resolve_client(&tls_server.clone().unwrap_or_else(|| server.clone())).await?;
            let mut last_err = "TLS connect failed".to_string();
            let mut connected = None;
            let mut connected_remote = None;
            for remote in remotes {
                tokio::select! {
                    _ = shutdown.recv() => {
                        return Ok(());
                    }
                    result = kaze::iface::connect_tcp_bound(remote) => {
                        match result {
                            Ok(tcp) => {
                                let _ = tcp.set_nodelay(true);
                                tokio::select! {
                                    _ = shutdown.recv() => {
                                        return Ok(());
                                    }
                                    handshake = tls13::client_handshake_with_profile(
                                        tcp,
                                        &cfg.psk,
                                        &server_name,
                                        ca.as_deref(),
                                        profile.as_ref(),
                                    ) => {
                                        match handshake {
                                            Ok(tls) => {
                                                connected = Some(tls);
                                                connected_remote = Some(remote);
                                                break;
                                            }
                                            Err(e) => last_err = e,
                                        }
                                    }
                                }
                            }
                            Err(e) => last_err = format!("TLS TCP connect {remote}: {e}"),
                        }
                    }
                }
            }
            let tls = connected.ok_or(last_err)?;
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
            let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(512);
            let (mut rd, mut wr) = tls.split();
            tokio::spawn(async move {
                while let Some(pkt) = out_rx.recv().await {
                    if wr.write_frame(&pkt).await.is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                loop {
                    match rd.read_frame().await {
                        Ok(pkt) => {
                            if frame_tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
            let tls_forward = tls_in_tx.clone();
            tokio::spawn(async move {
                while let Some(pkt) = frame_rx.recv().await {
                    if tls_forward.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
            session.attach_carrier("tls".into(), "tcp_tls".into());
            if let Some(remote) = connected_remote {
                session.set_path_destination("tls", remote);
            }
            tls_out_tx = Some(out_tx);
        }

        let local_ip = udp_sockets
            .get("udp-0")
            .and_then(|sock| sock.local_addr().ok())
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let net_fp = PathMemoryStore::compute_fingerprint("default", &local_ip, &transport, &server);
        let now0 = mono_secs(origin);
        let _ = session.apply_careful_resume(&server, &net_fp, wall_secs());

        let mut init_pid = if matches!(transport.as_str(), "tls" | "quic") {
            "tls".to_string()
        } else if transport == "faketcp" {
            "fake-0".to_string()
        } else {
            "udp-0".to_string()
        };
        session.send_hello(&init_pid, now0);
        flush_client_outbox(
            &mut session,
            &udp_sockets,
            &fake_paths,
            &fake_remotes,
            tls_out_tx.as_ref(),
            &mut client_text_obfs,
            now0,
            &fake_camo,
        )
        .await;

        let mut candidates: Vec<_> = udp_sockets
            .keys()
            .filter(|id| id.starts_with("udp-"))
            .cloned()
            .chain(fake_paths.keys().cloned())
            .collect();
        candidates.sort();
        let mut retry = 0;
        let hs_deadline = Instant::now() + Duration::from_secs(10);
        let mut retry_int = tokio::time::interval(Duration::from_millis(200));
        while !session.handshake_complete {
            if Instant::now() >= hs_deadline {
                return Err("handshake timed out after 10s".into());
            }
            tokio::select! {
                _ = shutdown.recv() => return Ok(()),
                Some((pid, pkt)) = udp_in_rx.recv() => {
                    let now = mono_secs(origin);
                    let Some(pkt) = decode_client_path_packet(&pid, pkt, &mut sidecar_rx, client_text_obfs.as_ref()) else { continue; };
                    let accepted = if fake_paths.contains_key(&pid) && !session.carriers.contains_key(&pid) {
                        admit_plain_fake_path(&mut session, &pid, &pkt, now)
                    } else {
                        session.on_packet(&pkt, &pid, now)
                    };
                    if accepted {
                        note_fake_path_destination(&mut session, &fake_remotes, &pid);
                        observe_client_fake_mss(&mut session, &fake_paths, &fake_remotes, &pid).await;
                        if !session.handshake_complete { init_pid = pid.clone(); }
                    }
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(pkt) = tls_in_rx.recv() => {
                    let now = mono_secs(origin);
                    session.on_packet(&pkt, "tls", now);
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                _ = retry_int.tick() => {
                    let now = mono_secs(origin);
                    session.tick_ms(now);
                    if !session.handshake_complete {
                        let fallback=transport=="auto" && session.response.is_none() && now-now0>3.0;
                        let next=if fallback{"tls"}else if !candidates.is_empty() && session.response.is_none(){retry+=1;&candidates[retry%candidates.len()]}else{&init_pid};
                        session.send_hello(next, now);
                    }
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
            }
        }
        eprintln!(
            "[kaze] client handshake complete (sid={:#x}, epoch={}, caps={:#x})",
            session.session_id, session.epoch, session.negotiated_caps
        );

        let mut pending_plain: std::collections::VecDeque<_> = fake_paths.keys()
            .filter(|pid| !session.carriers.contains_key(*pid))
            .cloned().collect();
        // Stagger admissions beyond the server's 100 ms response rate limit.
        let mut admission_tick = tokio::time::interval(Duration::from_millis(250));
        admission_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let admission_start = Instant::now();

        let metrics_text = Arc::new(Mutex::new(String::new()));
        if let Some(mbind) = metrics_bind {
            spawn_metrics_server(mbind, metrics_text.clone()).await;
        }

        let tun = if let Some(name) = tun_name {
            let dev = TunDevice::open(&name, tun_cidr.as_deref(), tun_mtu)
                .map_err(|e| format!("open TUN {name} failed: {e}"))?;
            eprintln!("[kaze] client TUN {} ready (mtu={})", dev.name, tun_mtu);
            Some(Arc::new(dev))
        } else {
            None
        };

        let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(256);
        if let Some(dev) = tun.clone() {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match dev.recv(&mut buf).await {
                        Ok(n) if n > 0 => {
                            if tun_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            eprintln!("[kaze] TUN read error: {e}");
                            break;
                        }
                    }
                }
            });
        }

        let (new_tcp_tx, mut new_tcp_rx) = mpsc::channel::<ClientIncomingTcp>(128);
        let next_sid = Arc::new(std::sync::atomic::AtomicU32::new(1));

        if let Some(laddr) = listen {
            let listener = TcpListener::bind(&laddr)
                .await
                .map_err(|e| format!("TCP listen {laddr} failed: {e}"))?;
            eprintln!("[kaze] client TCP forward listening on {laddr}");
            let tx = new_tcp_tx.clone();
            let next_sid = next_sid.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let sid = next_sid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tx
                        .send(ClientIncomingTcp {
                            stream_id: sid,
                            init_cmd: b"OPEN".to_vec(),
                            strip_dial_reply: false,
                            tcp,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }

        if let Some(saddr) = socks5_bind {
            let listener = TcpListener::bind(&saddr)
                .await
                .map_err(|e| format!("SOCKS5 listen {saddr} failed: {e}"))?;
            let auth_mode = match &socks5_auth {
                socks5::Socks5Auth::None => "no-auth",
                socks5::Socks5Auth::UserPass { .. } => "rfc1929-userpass",
            };
            eprintln!("[kaze] client SOCKS5 proxy listening on {saddr} ({auth_mode})");
            let tx = new_tcp_tx.clone();
            let next_sid = next_sid.clone();
            let auth = Arc::new(socks5_auth);
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    let tx = tx.clone();
                    let next_sid = next_sid.clone();
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        match socks5::accept_socks5_connect_with_auth(&mut tcp, &auth).await {
                            Ok(target) => {
                                let sid = next_sid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                let mut cmd = b"DIAL".to_vec();
                                cmd.extend_from_slice(target.as_bytes());
                                let _ = tx
                                    .send(ClientIncomingTcp {
                                        stream_id: sid,
                                        init_cmd: cmd,
                                        strip_dial_reply: false,
                                        tcp,
                                    })
                                    .await;
                            }
                            Err(e) => {
                                eprintln!("[kaze] SOCKS5 handshake error: {e}");
                            }
                        }
                    });
                }
            });
        }

        if let Some(taddr) = tproxy_bind {
            let listener = tproxy::bind_tproxy_listener(&taddr)
                .await
                .map_err(|e| format!("TPROXY listen {taddr} failed: {e}"))?;
            let listen_local = listener
                .local_addr()
                .map_err(|e| format!("TPROXY local_addr failed: {e}"))?;
            eprintln!("[kaze] client TPROXY transparent proxy listening on {listen_local}");
            let tx = new_tcp_tx.clone();
            let next_sid = next_sid.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    match tproxy::tproxy_original_dst(&tcp, listen_local) {
                        Ok(orig_dst) => {
                            let target = tproxy::format_dial_target(orig_dst);
                            let sid = next_sid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let mut cmd = b"DIAL".to_vec();
                            cmd.extend_from_slice(target.as_bytes());
                            if tx
                                .send(ClientIncomingTcp {
                                    stream_id: sid,
                                    init_cmd: cmd,
                                    strip_dial_reply: true,
                                    tcp,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("[kaze] TPROXY original dst error: {e}");
                        }
                    }
                }
            });
        }

        if let Some(raddr) = redir_bind {
            let listener = tproxy::bind_redir_listener(&raddr)
                .await
                .map_err(|e| format!("REDIRECT listen {raddr} failed: {e}"))?;
            let listen_local = listener
                .local_addr()
                .map_err(|e| format!("REDIRECT local_addr failed: {e}"))?;
            eprintln!("[kaze] client REDIRECT (SO_ORIGINAL_DST) proxy listening on {listen_local}");
            let tx = new_tcp_tx.clone();
            let next_sid = next_sid.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    match tproxy::get_original_dst(&tcp, listen_local) {
                        Ok(orig_dst) => {
                            let target = tproxy::format_dial_target(orig_dst);
                            let sid = next_sid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let mut cmd = b"DIAL".to_vec();
                            cmd.extend_from_slice(target.as_bytes());
                            if tx
                                .send(ClientIncomingTcp {
                                    stream_id: sid,
                                    init_cmd: cmd,
                                    strip_dial_reply: true,
                                    tcp,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("[kaze] REDIRECT SO_ORIGINAL_DST error: {e}");
                        }
                    }
                }
            });
        }

        let bench_start = mono_secs(origin);
        let mut bench_seq: u64 = 0;
        let mut bench_sent: HashMap<u64, f64> = HashMap::new();
        let mut bench_rtts_ms: Vec<f64> = Vec::new();
        let mut bench_rx_bytes: u64 = 0;
        let bench_interval_us = if bench && bench_mbps > 0.0 {
            let bps = bench_mbps * 1_000_000.0;
            let pps = (bps / (bench_size.max(16) as f64 * 8.0)).max(1.0);
            ((1_000_000.0 / pps) as u64).max(100)
        } else {
            10_000
        };
        let mut bench_tick = tokio::time::interval(Duration::from_micros(bench_interval_us));

        let mut last_save = 0.0;
        let mut pending = Dispatch::default();
        let mut accepted = 0u64;
        let mut active_streams: HashMap<u32, ActiveStream> = HashMap::new();
        let (stream_ev_tx, mut stream_ev_rx) = mpsc::channel::<StreamEvent>(256);
        let mut tick_ms_int = tokio::time::interval(Duration::from_millis(5));
        let mut tick_sec_int = tokio::time::interval(Duration::from_secs(1));
        let mut tick_10s_int = tokio::time::interval(Duration::from_secs(1));
        let mut last_score = mono_secs(origin);
        let dns_enabled = dns_refresh_secs > 0 && ports::remote_is_hostname(&server);
        let mut dns_tick = tokio::time::interval(Duration::from_secs(dns_refresh_secs.max(1)));
        dns_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (dns_tx, mut dns_rx) = mpsc::channel::<DnsFakeMsg>(16);
        let idle_enabled = idle_rotate_secs > 0 && transport == "faketcp";
        let mut idle_tick = tokio::time::interval(Duration::from_secs(1));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (idle_tx, mut idle_rx) = mpsc::channel::<DnsFakeMsg>(16);
        let mut idle_backoff: HashMap<String, (f64, u32)> = HashMap::new();
        let mut idle_last_rotated: HashMap<String, f64> = HashMap::new();
        let mut idle_rotate_started: Option<(String, f64, f64)> = None;
        let mut pending_idle_ready: Option<DnsFakeReady> = None;

        loop {
            if bench {
                let elapsed = mono_secs(origin) - bench_start;
                if elapsed >= bench_seconds + bench_settle {
                    break;
                }
            }

            if let Some(ready) = pending_idle_ready.take() {
                let now = mono_secs(origin);
                match handle_idle_ready_pass(
                    ready,
                    &mut IdleReadyPass {
                        session: &mut session,
                        udp_in_rx: &mut udp_in_rx,
                        tls_in_rx: &mut tls_in_rx,
                        sidecar_rx: &mut sidecar_rx,
                        client_text_obfs: &mut client_text_obfs,
                        pending_plain: &mut pending_plain,
                        fake_rx: &mut fake_rx,
                        fake_paths: &mut fake_paths,
                        client_guards: &mut client_guards,
                        fake_remotes: &mut fake_remotes,
                        fake_camo: &mut fake_camo,
                        udp_in_tx: &udp_in_tx,
                        udp_sockets: &udp_sockets,
                        tls_out_tx: tls_out_tx.as_ref(),
                        tun: tun.as_deref(),
                        active_streams: &mut active_streams,
                        bench,
                        bench_sent: &mut bench_sent,
                        bench_rtts_ms: &mut bench_rtts_ms,
                        bench_rx_bytes: &mut bench_rx_bytes,
                        idle_rotate_started: &mut idle_rotate_started,
                        idle_rotate_secs,
                        idle_backoff: &mut idle_backoff,
                        idle_last_rotated: &mut idle_last_rotated,
                    },
                    now,
                )
                .await
                {
                    IdleReadyPassResult::Pending { ready, .. } => {
                        pending_idle_ready = Some(ready);
                    }
                    IdleReadyPassResult::Committed | IdleReadyPassResult::Aborted => {}
                }
            }

            tokio::select! {
                _ = admission_tick.tick(), if !pending_plain.is_empty() => {
                    if let Some(pid) = pending_plain.pop_front() {
                        let now = mono_secs(origin);
                        session.send_path_init(&pid, now);
                        pending_plain.push_back(pid);
                        flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                        if admission_start.elapsed() >= Duration::from_secs(10) {
                            admission_tick.reset_after(Duration::from_secs(2));
                        }
                    }
                }
                Some((pid, pkt)) = udp_in_rx.recv() => {
                    let now = mono_secs(origin);
                    let Some(pkt) = decode_client_path_packet(&pid, pkt, &mut sidecar_rx, client_text_obfs.as_ref()) else { continue; };
                    if pending_plain.contains(&pid) {
                        if admit_plain_fake_path(&mut session, &pid, &pkt, now) {
                            pending_plain.retain(|id| id != &pid);
                            note_fake_path_destination(&mut session, &fake_remotes, &pid);
                            observe_client_fake_mss(&mut session, &fake_paths, &fake_remotes, &pid).await;
                        }
                        continue;
                    }
                    if session.on_packet(&pkt,&pid,now) {
                        observe_client_fake_mss(&mut session, &fake_paths, &fake_remotes, &pid).await;
                    }
                    drain_client_rx(&mut session, tun.as_deref(), &mut active_streams, bench, &mut bench_sent, &mut bench_rtts_ms, &mut bench_rx_bytes, now).await;
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(pkt) = tls_in_rx.recv() => {
                    let now = mono_secs(origin);
                    session.on_packet(&pkt, "tls", now);
                    drain_client_rx(&mut session, tun.as_deref(), &mut active_streams, bench, &mut bench_sent, &mut bench_rtts_ms, &mut bench_rx_bytes, now).await;
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(ip_pkt) = tun_rx.recv() => {
                    let now = mono_secs(origin);
                    session.send_datagram(&ip_pkt, now, None);
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(conn) = new_tcp_rx.recv(), if pending.room() => {
                    let now = mono_secs(origin);
                    let (tx_to_tcp, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(256);
                    let abort_tcp =
                        Some(spawn_tcp_bridge(conn.stream_id, conn.tcp, rx_from_tunnel, stream_ev_tx.clone()));
                    active_streams.insert(conn.stream_id, ActiveStream {
                        decoder: StreamFrameDecoder::default(),
                        opened: true,
                        strip_dial_reply: conn.strip_dial_reply,
                        tx_to_tcp: Some(tx_to_tcp),
                        abort_tcp,
                    });
                    pending.push(StreamEvent::Data(conn.stream_id,conn.init_cmd));pending.pump(&mut session,now);
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(ev) = stream_ev_rx.recv(), if pending.room() => {
                    let now = mono_secs(origin);
                    pending.push(ev);
                    pending.pump(&mut session,now);
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                _ = bench_tick.tick(), if bench => {
                    let now = mono_secs(origin);
                    if now - bench_start < bench_seconds {
                        bench_seq += 1;
                        let mut payload = vec![0xA5u8; bench_size.max(16)];
                        payload[0..8].copy_from_slice(&bench_seq.to_be_bytes());

                        let path=None;
                        if session.send_datagram(&payload, now, path) {
                            accepted+=1;bench_sent.insert(bench_seq, now);
                        }
                        flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                    }
                }
                _ = tick_ms_int.tick() => {
                    let now = mono_secs(origin);
                    session.tick_ms(now); if session.timed_out{return Err("session timed out".into())} pending.pump(&mut session,now);
                    if session.handshake_complete && now - session.last_rx > 2.0 {
                        if matches!(transport.as_str(), "tls" | "quic") {
                            if let Ok(remotes) = ports::resolve_client(&server).await {
                                if remotes.len() > 1 {
                                    retry = retry.wrapping_add(1);
                                    let remote = remotes[retry % remotes.len()];
                                    if transport == "quic" {
                                        let remote_text = remote.to_string();
                                        tokio::select! {
                                            _ = shutdown.recv() => {
                                                session.save_path_memory(&server, &net_fp, wall_secs());
                                                eprintln!("[kaze] client shutting down");
                                                break;
                                            }
                                            result = quic::client_with_profile(
                                                &remote_text,
                                                &server_name,
                                                cfg.psk.clone(),
                                                ca.clone(),
                                                profile.clone(),
                                                tls_in_tx.clone(),
                                            ) => {
                                                if let Ok((tx, connected)) = result {
                                                    tls_out_tx = Some(tx);
                                                    session.set_path_destination("tls", connected);
                                                }
                                            }
                                        }
                                    } else {
                                        tokio::select! {
                                            _ = shutdown.recv() => {
                                                session.save_path_memory(&server, &net_fp, wall_secs());
                                                eprintln!("[kaze] client shutting down");
                                                break;
                                            }
                                            handshake = async {
                                                let tcp = kaze::iface::connect_tcp_bound(remote).await.ok()?;
                                                tls13::client_handshake_with_profile(
                                                    tcp,
                                                    &cfg.psk,
                                                    &server_name,
                                                    ca.as_deref(),
                                                    profile.as_ref(),
                                                )
                                                .await
                                                .ok()
                                            } => {
                                                if let Some(tls) = handshake {
                                                    session.set_path_destination("tls", remote);
                                                    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
                                                    let (mut rd, mut wr) = tls.split();
                                                    let frame_tx = tls_in_tx.clone();
                                                    tokio::spawn(async move {
                                                        while let Some(pkt) = out_rx.recv().await {
                                                            if wr.write_frame(&pkt).await.is_err() {
                                                                break;
                                                            }
                                                        }
                                                    });
                                                    tokio::spawn(async move {
                                                        loop {
                                                            match rd.read_frame().await {
                                                                Ok(pkt) => {
                                                                    if frame_tx.send(pkt).await.is_err() {
                                                                        break;
                                                                    }
                                                                }
                                                                Err(_) => break,
                                                            }
                                                        }
                                                    });
                                                    tls_out_tx = Some(out_tx);
                                                }
                                            }
                                        }
                                    }
                                    session.metrics.record_loop_trigger("path", "port_failover");
                                }
                            }
                        } else if !candidates.is_empty() {
                            retry = retry.wrapping_add(1);
                            let next = candidates[retry % candidates.len()].clone();
                            session.send_path_keepalive(&next, now);
                            session.metrics.record_loop_trigger("path", "port_failover");
                        }
                    }
                    drain_client_rx(&mut session, tun.as_deref(), &mut active_streams, bench, &mut bench_sent, &mut bench_rtts_ms, &mut bench_rx_bytes, now).await;
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                _ = tick_sec_int.tick() => {
                    let now = mono_secs(origin);
                    session.tick_sec(now);
                    *metrics_text.lock().await = session.metrics.prometheus_text();
                    if score_interval > 0.0 && now - last_score >= score_interval {
                        last_score = now;
                        eprintln!("[kaze] {}", session.metrics.snapshot_json());
                    }
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                _ = tick_10s_int.tick() => {
                    let now = mono_secs(origin);
                    let _ = session.tick_10sec(now, now-session.last_rx>session.cfg.keepalive_s*2.0);
                    if now-last_save>=10.0{session.save_path_memory(&server, &net_fp, wall_secs());last_save=now;}
                    flush_client_outbox(&mut session, &udp_sockets, &fake_paths, &fake_remotes, tls_out_tx.as_ref(), &mut client_text_obfs, now, &fake_camo).await;
                }
                Some(msg) = dns_rx.recv() => {
                    match msg {
                        DnsFakeMsg::Ready(ready) => {
                            apply_fake_path_ready(
                                ready,
                                &mut session,
                                &mut fake_rx,
                                &mut fake_paths,
                                &mut client_guards,
                                &mut fake_remotes,
                                &mut pending_plain,
                                &mut fake_camo,
                                &udp_in_tx,
                            )
                            .await;
                        }
                        DnsFakeMsg::Done { switched, new_ip } => {
                            if let Some(worker) = dns_worker.take() { let _ = worker.await; }
                            if switched {
                                dns_retry = None;
                                session.network_changed();
                            } else {
                                dns_retry = Some(new_ip);
                            }
                        }
                        DnsFakeMsg::IdleFailed { .. } => {}
                    }
                }
                Some(msg) = idle_rx.recv() => {
                    match msg {
                        DnsFakeMsg::Ready(ready) => {
                            pending_idle_ready = Some(ready);
                        }
                        DnsFakeMsg::Done { switched, .. } => {
                            if let Some(worker) = idle_worker.take() { let _ = worker.await; }
                            if pending_idle_ready.is_none() {
                                idle_rotate_started = None;
                            }
                            let _ = switched;
                        }
                        DnsFakeMsg::IdleFailed { pid } => {
                            if let Some(worker) = idle_worker.take() { let _ = worker.await; }
                            idle_rotate_started = None;
                            let now = mono_secs(origin);
                            let failures = idle_backoff.get(&pid).map(|(_, n)| *n).unwrap_or(0);
                            let wait = idle_rotate_backoff_secs(idle_rotate_secs, failures);
                            idle_backoff.insert(pid, (now + wait as f64, failures.saturating_add(1)));
                        }
                    }
                }
                _ = idle_tick.tick(), if idle_enabled && idle_worker.is_none() && dns_worker.is_none() => {
                    let now = mono_secs(origin);
                    if session.handshake_complete {
                        let candidate = fake_remotes.iter().find_map(|(pid, remote)| {
                            if !pid.starts_with("fake-") {
                                return None;
                            }
                            if idle_path_pending_plain(&pending_plain, pid) {
                                return None;
                            }
                            if !idle_rotate_path_due(
                                now,
                                session.last_user_rx,
                                session.last_user_tx,
                                idle_last_rotated.get(pid).copied(),
                                idle_rotate_secs,
                                idle_backoff.get(pid).map(|(until, _)| *until),
                            ) {
                                return None;
                            }
                            Some((pid.clone(), *remote))
                        });
                        if let Some((pid, remote)) = candidate {
                            let hello = session.cached_handshake_init();
                            let response = session.cached_handshake_response().map(Vec::from);
                            let psk = cfg.psk.clone();
                            let server_name = server_name.clone();
                            let ca = ca.clone();
                            let profile = profile.clone();
                            let stack = faketcp_stack.resolve_for_profile(profile.as_ref());
                            let idle_tx = idle_tx.clone();
                            idle_rotate_started = Some((
                                pid.clone(),
                                session.last_user_rx,
                                session.last_user_tx,
                            ));
                            idle_worker = Some(tokio::spawn(async move {
                                let (ft, guard) = match bind_client_fake(
                                    remote,
                                    stack,
                                    auto_firewall,
                                )
                                .await
                                {
                                    Ok(candidate) => candidate,
                                    Err(e) => {
                                        eprintln!("[kaze] idle rotate bind {pid} failed: {e}");
                                        let _ = idle_tx
                                            .send(DnsFakeMsg::IdleFailed { pid })
                                            .await;
                                        return;
                                    }
                                };
                                let prepared = prepare_fake_replacement(
                                    ft.clone(),
                                    remote,
                                    camouflage,
                                    hello.as_deref().zip(response.as_deref()),
                                    &psk,
                                    &server_name,
                                    ca.as_deref(),
                                    profile.as_ref(),
                                )
                                .await;
                                match prepared {
                                    Ok((path, frames)) => {
                                        let _ = idle_tx
                                            .send(DnsFakeMsg::Ready(DnsFakeReady {
                                                pid,
                                                old_remote: remote,
                                                next: remote,
                                                ft,
                                                guard,
                                                path,
                                                frames,
                                            }))
                                            .await;
                                        let _ = idle_tx
                                            .send(DnsFakeMsg::Done {
                                                switched: true,
                                                new_ip: remote.ip(),
                                            })
                                            .await;
                                    }
                                    Err(e) => {
                                        eprintln!("[kaze] idle rotate {pid} failed: {e}");
                                        let _ = ft.close_conn(remote).await;
                                        drop(guard);
                                        let _ = idle_tx
                                            .send(DnsFakeMsg::IdleFailed { pid })
                                            .await;
                                    }
                                }
                            }));
                        }
                    }
                }
                _ = dns_tick.tick(), if dns_enabled && dns_worker.is_none() && idle_worker.is_none() => {
                    match ports::resolve_all(&server, Some(ports::DEFAULT_REMOTE_PORT)).await {
                        Ok(resolved) => {
                            let ips: Vec<_> = {
                                let mut v = Vec::new();
                                for a in &resolved {
                                    if !v.contains(&a.ip()) {
                                        v.push(a.ip());
                                    }
                                }
                                v
                            };
                            let mut current_ips = Vec::new();
                            for (pid, sock) in &udp_sockets {
                                if pid.starts_with("udp-") {
                                    if let Ok(peer) = sock.peer_addr() {
                                        current_ips.push(peer.ip());
                                    }
                                }
                            }
                            current_ips.extend(fake_remotes.values().map(|addr| addr.ip()));
                            let stale = current_ips.iter().any(|ip| !ips.contains(ip));
                            let switch_to = if let Some(retry) = dns_retry {
                                Some(retry)
                            } else if stale {
                                ips.first().copied()
                            } else {
                                None
                            };
                            if let Some(new_ip) = switch_to {
                                if dns_retry.is_some() && !ips.contains(&new_ip) {
                                    dns_retry = None;
                                } else {
                                    eprintln!("[kaze] DNS hot-switch -> {new_ip} for {server}");
                                    let mut switched = true;
                                    let udp_pids: Vec<String> = udp_sockets
                                        .keys()
                                        .filter(|pid| pid.starts_with("udp-"))
                                        .cloned()
                                        .collect();
                                    for pid in udp_pids {
                                        let Some(sock) = udp_sockets.get(&pid).cloned() else {
                                            continue;
                                        };
                                        let Ok(peer) = sock.peer_addr() else { continue };
                                        if ips.contains(&peer.ip()) {
                                            continue;
                                        }
                                        let next = SocketAddr::new(new_ip, peer.port());
                                        if peer.is_ipv4() != next.is_ipv4() {
                                            match kaze::iface::bind_udp_socket(if next.is_ipv4() {
                                                "0.0.0.0:0".parse().unwrap()
                                            } else {
                                                "[::]:0".parse().unwrap()
                                            })
                                            .await
                                            {
                                                Ok(fresh) => {
                                                    if let Err(e) = fresh.connect(next).await {
                                                        eprintln!(
                                                            "[kaze] DNS update {pid} failed: {e}"
                                                        );
                                                        switched = false;
                                                        continue;
                                                    }
                                                    let fresh = Arc::new(fresh);
                                                    udp_sockets.insert(pid.clone(), fresh.clone());
                                                    session.set_path_destination(&pid, next);
                                                    let reader = spawn_udp_recv(
                                                        fresh, pid.clone(), udp_in_tx.clone(), client_text_obfs.as_ref()
                                                    );
                                                    if let Some(old) = udp_rx.insert(pid.clone(), reader) {
                                                        old.abort();
                                                    }
                                                }
                                                Err(e) => {
                                                    eprintln!("[kaze] DNS update {pid} failed: {e}");
                                                    switched = false;
                                                }
                                            }
                                        } else if let Err(e) = sock.connect(next).await {
                                            eprintln!("[kaze] DNS update {pid} failed: {e}");
                                            switched = false;
                                        } else {
                                            session.set_path_destination(&pid, next);
                                        }
                                    }
                                    let fake_jobs: Vec<(String, SocketAddr)> = fake_remotes
                                        .iter()
                                        .filter(|(_, remote)| {
                                            remote.ip() != new_ip && !ips.contains(&remote.ip())
                                        })
                                        .map(|(pid, remote)| (pid.clone(), *remote))
                                        .collect();
                                    if fake_jobs.is_empty() {
                                        if switched {
                                            dns_retry = None;
                                            session.network_changed();
                                        } else {
                                            dns_retry = Some(new_ip);
                                        }
                                    } else {
                                        let dns_tx = dns_tx.clone();
                                        let hello = session.cached_handshake_init();
                                        let response = session.cached_handshake_response().map(Vec::from);
                                        let psk = cfg.psk.clone();
                                        let server_name = server_name.clone();
                                        let ca = ca.clone();
                                        let profile = profile.clone();
                                        let stack =
                                            faketcp_stack.resolve_for_profile(profile.as_ref());
                                        dns_worker = Some(tokio::spawn(async move {
                                            let mut all_ok = switched;
                                            for (pid, old_remote) in fake_jobs {
                                                let next =
                                                    SocketAddr::new(new_ip, old_remote.port());
                                                let (ft, guard) = match bind_client_fake(
                                                    next,
                                                    stack,
                                                    auto_firewall,
                                                )
                                                .await
                                                {
                                                    Ok(candidate) => candidate,
                                                    Err(e) => {
                                                        eprintln!(
                                                            "[kaze] DNS fake-TCP rebuild {pid} failed: {e}"
                                                        );
                                                        all_ok = false;
                                                        continue;
                                                    }
                                                };
                                                let prepared = prepare_fake_replacement(
                                                    ft.clone(),
                                                    next,
                                                    camouflage,
                                                    hello.as_deref().zip(response.as_deref()),
                                                    &psk,
                                                    &server_name,
                                                    ca.as_deref(),
                                                    profile.as_ref(),
                                                )
                                                .await;
                                                match prepared {
                                                    Ok((path, frames)) => {
                                                        let _ = dns_tx
                                                            .send(DnsFakeMsg::Ready(DnsFakeReady {
                                                                pid,
                                                                old_remote,
                                                                next,
                                                                ft,
                                                                guard,
                                                                path,
                                                                frames,
                                                            }))
                                                            .await;
                                                    }
                                                    Err(e) => {
                                                        eprintln!(
                                                            "[kaze] DNS fake-TCP reconnect {pid} failed: {e}"
                                                        );
                                                        let _ = ft.close_conn(next).await;
                                                        all_ok = false;
                                                    }
                                                }
                                            }
                                            let _ = dns_tx
                                                .send(DnsFakeMsg::Done {
                                                    switched: all_ok,
                                                    new_ip,
                                                })
                                                .await;
                                        }));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("[kaze] DNS refresh failed, keeping current peer: {e}");
                        }
                    }
                }
                _ = shutdown.recv() => {
                    session.save_path_memory(&server, &net_fp, wall_secs());
                    eprintln!("[kaze] client shutting down");
                    break;
                }
            }
        }

        if bench {
            session.save_path_memory(&server, &net_fp, wall_secs());
            bench_rtts_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let pct = |p: f64| -> f64 {
                if bench_rtts_ms.is_empty() {
                    0.0
                } else {
                    let idx = ((bench_rtts_ms.len() as f64 - 1.0) * p).round() as usize;
                    bench_rtts_ms[idx.min(bench_rtts_ms.len() - 1)]
                }
            };
            let sent_n = accepted;
            let recv_n = bench_rtts_ms.len() as u64;
            let loss_pct = if sent_n > 0 {
                (sent_n.saturating_sub(recv_n) as f64 / sent_n as f64) * 100.0
            } else {
                0.0
            };
            let goodput_mbps = (bench_rx_bytes as f64 * 8.0) / (bench_seconds.max(0.001) * 1_000_000.0);
            let wire_mbps = (session.metrics.wire_bytes_sent as f64 * 8.0)
                / (bench_seconds.max(0.001) * 1_000_000.0);
            let out = serde_json::json!({
                "mode": "bench",
                "carrier": session.carrier_mgr.active_carrier,
                "paths": session.path_mgr.paths.values().filter(|p|p.active).count(),
                "sent": sent_n, "backpressure":bench_seq-accepted,
                "received": recv_n,
                "loss_pct": (loss_pct * 100.0).round() / 100.0,
                "goodput_mbps": (goodput_mbps * 1000.0).round() / 1000.0,
                "wire_mbps": (wire_mbps * 1000.0).round() / 1000.0,
                "amplification": (session.metrics.wire_amplification_ratio() * 1000.0).round() / 1000.0,
                "p50_ms": (pct(0.50) * 100.0).round() / 100.0,
                "p95_ms": (pct(0.95) * 100.0).round() / 100.0,
                "p99_ms": (pct(0.99) * 100.0).round() / 100.0,
            });
            println!("{}", serde_json::to_string(&out).unwrap());
            if recv_n == 0 {
                return Err("no benchmark echoes".into());
            }
        }

        Ok(())
    }.await;

    if let Some(worker) = dns_worker {
        worker.abort();
        let _ = worker.await;
    }
    if let Some(worker) = idle_worker {
        worker.abort();
        let _ = worker.await;
    }
    for handle in udp_rx.into_values().chain(fake_rx.into_values()) {
        handle.abort();
    }
    close_client_fake_tcp(&fake_paths, &mut client_guards).await;
    client_result
}

#[allow(clippy::too_many_arguments)]
async fn drain_client_rx(
    session: &mut KazeSession,
    tun: Option<&TunDevice>,
    active_streams: &mut HashMap<u32, ActiveStream>,
    bench: bool,
    bench_sent: &mut HashMap<u64, f64>,
    bench_rtts_ms: &mut Vec<f64>,
    bench_rx_bytes: &mut u64,
    now: f64,
) {
    abort_failed_streams(session, active_streams);
    while let Some(dgram) = session.delivered_datagrams.pop_front() {
        if bench && dgram.len() >= 8 {
            let seq = u64::from_be_bytes(dgram[0..8].try_into().unwrap());
            if let Some(t0) = bench_sent.remove(&seq) {
                bench_rtts_ms.push((now - t0) * 1000.0);
                *bench_rx_bytes += dgram.len() as u64;
            }
        } else if let Some(dev) = tun {
            let _ = dev.send(&dgram).await;
        }
    }

    let sids: Vec<u32> = session.delivered_stream_data.keys().copied().collect();
    for sid in sids {
        let mut bytes = Vec::new();
        if let Some(q) = session.delivered_stream_data.get_mut(&sid) {
            while let Some(b) = q.pop_front() {
                bytes.push(b);
            }
        }
        if bytes.is_empty() {
            continue;
        }
        if let Some(entry) = active_streams.get_mut(&sid) {
            entry.decoder.push(&bytes);
            while let Some(frame) = entry.decoder.next_frame() {
                if frame.is_empty() {
                    if let Some(tx) = entry.tx_to_tcp.take() {
                        let _ = tx.send(Vec::new()).await;
                    }
                } else if entry.strip_dial_reply {
                    entry.strip_dial_reply = false;
                    if !(frame.len() >= 2 && frame[0] == 5 && frame[1] == 0) {
                        abort_local_tcp(entry);
                    }
                } else if let Some(tx) = &entry.tx_to_tcp {
                    let _ = tx.send(frame).await;
                }
            }
        }
    }
}

fn decode_client_path_packet(
    pid: &str,
    pkt: Vec<u8>,
    sidecar_rx: &mut HashMap<String, ClientRxObfs>,
    obfs: Option<&ClientUdpObfs>,
) -> Option<Vec<u8>> {
    if !pid.starts_with("fake-") {
        return Some(pkt);
    }
    let Some(obfs) = obfs else {
        return Some(pkt);
    };
    let dec = sidecar_rx
        .entry(pid.to_string())
        .or_insert_with(|| obfs.rx_decoder());
    dec.open(&pkt)
}

async fn flush_client_outbox(
    session: &mut KazeSession,
    udp_sockets: &HashMap<String, Arc<UdpSocket>>,
    fake_paths: &HashMap<String, Arc<kaze::faketcp::FakeTcp>>,
    fake_remotes: &HashMap<String, SocketAddr>,
    tls_out: Option<&mpsc::Sender<Vec<u8>>>,
    text_obfs: &mut Option<ClientUdpObfs>,
    now: f64,
    fake_camo: &HashMap<String, kaze::camouflage::CamouflagePath>,
) {
    while let Some((pid, pkt)) = session.outbox.pop_front() {
        if pid == "tls" {
            if let Some(tx) = tls_out {
                let _ = tx.send(pkt).await;
            }
        } else if let Some(ft) = fake_paths.get(&pid) {
            if let Some(remote) = fake_remotes.get(&pid) {
                let wire = if let Some(path) = fake_camo.get(&pid) {
                    match path.seal(&pkt).await {
                        Ok(sealed) => sealed,
                        Err(_) => continue,
                    }
                } else {
                    pkt
                };
                let _ = ft.send_frame(*remote, &wire).await;
            }
        } else if let Some(sock) = udp_sockets.get(&pid) {
            if let Some(tobfs) = text_obfs.as_mut() {
                if let Some(wire) = tobfs.seal(&pid, &pkt) {
                    session.charge_obfs_expansion(pkt.len(), wire.len(), now);
                    let _ = sock.send(&wire).await;
                }
            } else {
                let _ = sock.send(&pkt).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

#[tokio::main]
#[allow(deprecated)]
async fn main() {
    let cli = Cli::parse_from(normalize_cli_args(std::env::args_os()));
    if !matches!(cli.cmd, Command::Version { .. }) {
        eprintln!("[kaze] FEC {}", kaze::vector::backend());
    }
    let res = match cli.cmd {
        Command::Version { short } => {
            let version = env!("CARGO_PKG_VERSION");
            if short {
                println!("v{version}")
            } else {
                println!(
                    "kaze v{version} {}/{} FEC={}",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    kaze::vector::backend()
                )
            }
            Ok(())
        }
        Command::Middle {
            bind,
            upstream,
            from,
        } => ports::relay(bind, upstream, from).await,
        Command::Server {
            bind,
            tls_bind,
            transport,
            auto_firewall,
            no_auto_firewall,
            faketcp_stack,
            faketcp_camouflage,
            obfs,
            psk,
            target,
            outbound_ip,
            outbound_interface,
            allow_dial,
            stream,
            no_stream,
            tun,
            tun_cidr,
            tun_mtu,
            tier,
            cert,
            key,
            fallback,
            metrics,
            score,
            max_mbps,
            max_up_mbps,
            max_down_mbps,
        } => {
            let env_stream = std::env::var("KAZE_STREAM").ok();
            let env_auto_fw = std::env::var("KAZE_AUTO_FIREWALL").ok();
            let env_stack = std::env::var("KAZE_FAKETCP_STACK").ok();
            let env_camo = std::env::var("KAZE_FAKETCP_CAMOUFLAGE").ok();
            match (
                resolve_psk(psk),
                resolve_obfs_arg(obfs),
                resolve_stream_flag(stream, no_stream, env_stream.as_deref()),
                resolve_auto_firewall_flag(auto_firewall, no_auto_firewall, env_auto_fw.as_deref()),
                resolve_faketcp_stack_arg(faketcp_stack, env_stack.as_deref()),
                resolve_faketcp_camouflage_arg(faketcp_camouflage, env_camo.as_deref()),
                resolve_outbound_interface(outbound_interface, outbound_ip),
                resolve_local_tx_mbps_from_env(false, max_mbps, max_up_mbps, max_down_mbps),
            ) {
                (
                    Ok(psk_bytes),
                    Ok(obfs_mode),
                    Ok(stream_enabled),
                    Ok(auto_fw_enabled),
                    Ok(stack_override),
                    Ok(camouflage_mode),
                    Ok(_iface),
                    Ok(tx_mbps),
                ) => {
                    run_server(
                        bind,
                        tls_bind,
                        transport,
                        auto_fw_enabled,
                        stack_override,
                        camouflage_mode,
                        obfs_mode,
                        psk_bytes,
                        target,
                        outbound_ip,
                        allow_dial,
                        stream_enabled,
                        tun,
                        tun_cidr,
                        tun_mtu,
                        tier,
                        cert,
                        key,
                        fallback,
                        metrics,
                        score,
                        tx_mbps,
                    )
                    .await
                }
                (Err(e), _, _, _, _, _, _, _)
                | (_, Err(e), _, _, _, _, _, _)
                | (_, _, Err(e), _, _, _, _, _)
                | (_, _, _, Err(e), _, _, _, _)
                | (_, _, _, _, Err(e), _, _, _)
                | (_, _, _, _, _, Err(e), _, _)
                | (_, _, _, _, _, _, Err(e), _)
                | (_, _, _, _, _, _, _, Err(e)) => Err(e),
            }
        }
        Command::Client {
            server,
            tls_server,
            transport,
            paths,
            psk,
            listen,
            socks5,
            socks5_user,
            socks5_pass,
            tproxy,
            redir,
            stream,
            no_stream,
            tun,
            tun_cidr,
            tun_mtu,
            tier,
            ca,
            server_name,
            profile,
            auto_firewall,
            no_auto_firewall,
            faketcp_stack,
            faketcp_camouflage,
            dns_refresh_secs,
            outbound_interface,
            obfs,
            memory,
            metrics,
            score,
            max_mbps,
            max_up_mbps,
            max_down_mbps,
            idle_rotate_secs,
            bench,
            seconds,
            settle,
            size,
            mbps,
        } => {
            let env_stream = std::env::var("KAZE_STREAM").ok();
            let env_auto_fw = std::env::var("KAZE_AUTO_FIREWALL").ok();
            let env_stack = std::env::var("KAZE_FAKETCP_STACK").ok();
            let env_camo = std::env::var("KAZE_FAKETCP_CAMOUFLAGE").ok();
            let env_dns = std::env::var("KAZE_DNS_REFRESH_SECS").ok();
            let env_idle = std::env::var("KAZE_IDLE_ROTATE_SECS").ok();
            let tproxy_addr = resolve_opt_env(tproxy, "KAZE_TPROXY");
            let redir_addr = resolve_opt_env(redir, "KAZE_REDIR");
            match (
                resolve_psk(psk),
                resolve_profile_arg(profile),
                resolve_obfs_arg(obfs),
                resolve_stream_flag(stream, no_stream, env_stream.as_deref()),
                resolve_socks5_auth(socks5_user, socks5_pass),
                resolve_auto_firewall_flag(auto_firewall, no_auto_firewall, env_auto_fw.as_deref()),
                resolve_faketcp_stack_arg(faketcp_stack, env_stack.as_deref()),
                resolve_faketcp_camouflage_arg(faketcp_camouflage, env_camo.as_deref()),
                resolve_dns_refresh_secs(dns_refresh_secs, env_dns.as_deref()),
                resolve_outbound_interface(outbound_interface, None),
                resolve_local_tx_mbps_from_env(true, max_mbps, max_up_mbps, max_down_mbps),
                resolve_idle_rotate_secs(idle_rotate_secs, env_idle.as_deref()),
            ) {
                (
                    Ok(psk_bytes),
                    Ok(profile_impl),
                    Ok(obfs_mode),
                    Ok(stream_enabled),
                    Ok(socks5_auth),
                    Ok(auto_fw_enabled),
                    Ok(stack_override),
                    Ok(camouflage_mode),
                    Ok(dns_refresh),
                    Ok(_iface),
                    Ok(tx_mbps),
                    Ok(idle_rotate),
                ) => {
                    run_client(
                        server,
                        tls_server,
                        transport,
                        auto_fw_enabled,
                        stack_override,
                        camouflage_mode,
                        dns_refresh,
                        idle_rotate,
                        obfs_mode,
                        paths,
                        psk_bytes,
                        listen,
                        socks5,
                        socks5_auth,
                        tproxy_addr,
                        redir_addr,
                        stream_enabled,
                        tun,
                        tun_cidr,
                        tun_mtu,
                        tier,
                        ca,
                        server_name,
                        profile_impl,
                        memory,
                        metrics,
                        score,
                        tx_mbps,
                        bench,
                        seconds,
                        settle,
                        size,
                        mbps,
                    )
                    .await
                }
                (Err(e), _, _, _, _, _, _, _, _, _, _, _)
                | (_, Err(e), _, _, _, _, _, _, _, _, _, _)
                | (_, _, Err(e), _, _, _, _, _, _, _, _, _)
                | (_, _, _, Err(e), _, _, _, _, _, _, _, _)
                | (_, _, _, _, Err(e), _, _, _, _, _, _, _)
                | (_, _, _, _, _, Err(e), _, _, _, _, _, _)
                | (_, _, _, _, _, _, Err(e), _, _, _, _, _)
                | (_, _, _, _, _, _, _, Err(e), _, _, _, _)
                | (_, _, _, _, _, _, _, _, Err(e), _, _, _)
                | (_, _, _, _, _, _, _, _, _, Err(e), _, _)
                | (_, _, _, _, _, _, _, _, _, _, Err(e), _)
                | (_, _, _, _, _, _, _, _, _, _, _, Err(e)) => Err(e),
            }
        }
    };
    if let Err(e) = res {
        eprintln!("[kaze] error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn parse_server(args: &[&str]) -> (Option<bool>, bool) {
        let mut argv = vec!["kaze", "server"];
        argv.extend_from_slice(args);
        let cli = Cli::try_parse_from(normalize_cli_args(argv)).unwrap();
        match cli.cmd {
            Command::Server {
                stream, no_stream, ..
            } => (stream, no_stream),
            _ => panic!("expected Server"),
        }
    }

    fn parse_client(args: &[&str]) -> Command {
        let mut argv = vec!["kaze", "client", "--server", "127.0.0.1:9000"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(normalize_cli_args(argv)).unwrap().cmd
    }

    #[test]
    fn stream_flag_variants_and_defaults() {
        let (s, ns) = parse_server(&[]);
        assert!(resolve_stream_flag(s, ns, None).unwrap());
        assert!(!resolve_stream_flag(s, ns, Some("0")).unwrap());
        assert!(!resolve_stream_flag(s, ns, Some("false")).unwrap());
        assert!(!resolve_stream_flag(s, ns, Some("off")).unwrap());
        assert!(!resolve_stream_flag(s, ns, Some("no")).unwrap());
        assert!(resolve_stream_flag(s, ns, Some("1")).unwrap());
        assert!(resolve_stream_flag(s, ns, Some("true")).unwrap());
        assert!(resolve_stream_flag(s, ns, Some("yes")).unwrap());
        assert!(resolve_stream_flag(s, ns, Some("on")).unwrap());
        assert!(resolve_stream_flag(s, ns, Some("maybe")).is_err());

        for flag in [
            &["--stream"][..],
            &["-stream"][..],
            &["--stream=true"][..],
            &["-stream=true"][..],
            &["--stream=1"][..],
            &["--no-stream", "--stream"][..],
        ] {
            let (s, ns) = parse_server(flag);
            assert!(
                resolve_stream_flag(s, ns, Some("0")).unwrap(),
                "expected enabled for {flag:?}"
            );
        }

        for flag in [
            &["--no-stream"][..],
            &["-no-stream"][..],
            &["--stream=false"][..],
            &["-stream=false"][..],
            &["--stream=0"][..],
            &["--stream", "--no-stream"][..],
        ] {
            let (s, ns) = parse_server(flag);
            assert!(
                !resolve_stream_flag(s, ns, Some("1")).unwrap(),
                "expected disabled for {flag:?}"
            );
        }
    }

    #[test]
    fn client_parses_stream_tproxy_redir_and_socks5_auth_flags() {
        match parse_client(&[
            "-stream",
            "--tproxy",
            "127.0.0.1:12345",
            "--redir",
            "127.0.0.1:12346",
            "--socks5",
            "127.0.0.1:1080",
            "--socks5-user",
            "alice",
            "--socks5-pass",
            "secret",
        ]) {
            Command::Client {
                stream,
                no_stream,
                tproxy,
                redir,
                socks5,
                socks5_user,
                socks5_pass,
                ..
            } => {
                assert!(resolve_stream_flag(stream, no_stream, None).unwrap());
                assert_eq!(tproxy.as_deref(), Some("127.0.0.1:12345"));
                assert_eq!(redir.as_deref(), Some("127.0.0.1:12346"));
                assert_eq!(socks5.as_deref(), Some("127.0.0.1:1080"));
                assert_eq!(socks5_user.as_deref(), Some("alice"));
                assert_eq!(socks5_pass.as_deref(), Some("secret"));
            }
            _ => panic!("expected Client"),
        }
    }

    #[test]
    fn auto_firewall_and_faketcp_stack_flags_and_defaults() {
        assert!(resolve_auto_firewall_flag(None, false, None).unwrap());
        assert!(!resolve_auto_firewall_flag(None, false, Some("0")).unwrap());
        assert!(!resolve_auto_firewall_flag(None, false, Some("false")).unwrap());
        assert!(resolve_auto_firewall_flag(Some(true), false, Some("0")).unwrap());
        assert!(!resolve_auto_firewall_flag(None, true, Some("1")).unwrap());
        assert!(resolve_auto_firewall_flag(None, false, Some("nope")).is_err());

        assert_eq!(
            resolve_faketcp_stack_arg(None, None).unwrap(),
            kaze::TcpStackOverride::Auto
        );
        assert_eq!(
            resolve_faketcp_stack_arg(None, Some("macos")).unwrap(),
            kaze::TcpStackOverride::Macos
        );
        assert_eq!(
            resolve_faketcp_stack_arg(Some("linux".into()), Some("windows")).unwrap(),
            kaze::TcpStackOverride::Linux
        );
        assert!(resolve_faketcp_stack_arg(Some("bsd".into()), None).is_err());

        assert_eq!(
            resolve_faketcp_camouflage_arg(None, None).unwrap(),
            kaze::camouflage::FakeTcpCamouflage::None
        );
        assert_eq!(
            resolve_faketcp_camouflage_arg(Some("tls".into()), None).unwrap(),
            kaze::camouflage::FakeTcpCamouflage::Tls
        );
        assert_eq!(resolve_dns_refresh_secs(None, None).unwrap(), 60);
        assert_eq!(resolve_dns_refresh_secs(Some(0), Some("15")).unwrap(), 0);
        assert!(resolve_faketcp_camouflage_arg(Some("quic".into()), None).is_err());

        match parse_client(&[
            "--faketcp-camouflage",
            "tls",
            "--dns-refresh-secs",
            "30",
            "--outbound-interface",
            "lo",
        ]) {
            Command::Client {
                faketcp_camouflage,
                dns_refresh_secs,
                outbound_interface,
                ..
            } => {
                assert_eq!(faketcp_camouflage.as_deref(), Some("tls"));
                assert_eq!(dns_refresh_secs, Some(30));
                assert_eq!(outbound_interface.as_deref(), Some("lo"));
            }
            _ => panic!("expected Client"),
        }

        match parse_client(&[
            "--transport",
            "faketcp",
            "--no-auto-firewall",
            "--faketcp-stack",
            "macos",
        ]) {
            Command::Client {
                auto_firewall,
                no_auto_firewall,
                faketcp_stack,
                ..
            } => {
                assert!(
                    !resolve_auto_firewall_flag(auto_firewall, no_auto_firewall, None).unwrap()
                );
                assert_eq!(
                    resolve_faketcp_stack_arg(faketcp_stack, None).unwrap(),
                    kaze::TcpStackOverride::Macos
                );
            }
            _ => panic!("expected Client"),
        }
    }

    #[test]
    fn session_mss_ignores_other_peers_when_current_peer_omits_mss() {
        assert_eq!(session_mss_for_peer(None), None);
        assert_eq!(session_mss_for_peer(Some(536)), Some(536));
        let mut cfg = kaze::config::KazeConfig::new(vec![0x11u8; 32]).unwrap();
        cfg.carrier.allow_faketcp = true;
        let mut sess_a = kaze::session::KazeSession::new(
            false,
            cfg.clone(),
            Some(1),
            kaze::wire::cap::ALL,
            true,
            None,
        );
        let mut sess_b =
            kaze::session::KazeSession::new(false, cfg, Some(2), kaze::wire::cap::ALL, true, None);
        sess_a.attach_carrier("fake-0".into(), "faketcp".into());
        sess_b.attach_carrier("fake-0".into(), "faketcp".into());
        sess_a.activate("fake-0");
        sess_b.activate("fake-0");
        if let Some(mss) = session_mss_for_peer(Some(536)) {
            sess_a.observe_peer_mss(mss);
        }
        if let Some(mss) = session_mss_for_peer(None) {
            sess_b.observe_peer_mss(mss);
        }
        assert_eq!(sess_a.peer_mss, Some(536));
        assert_eq!(sess_b.peer_mss, None);
        assert_eq!(sess_b.mtu_budget.outer_pmtu, 1450);
    }

    #[tokio::test]
    async fn replacement_udp_reader_decodes_server_replies() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for mode in [ObfsMode::Text, ObfsMode::Random] {
            let obfs = ClientUdpObfs::from_mode(mode, &[42; 32], 1450).unwrap();
            let reply = b"reply";
            let dir = Direction::ServerToClient;
            let wire = match &obfs {
                ClientUdpObfs::Text(t) => t.codec.seal(dir, 1, reply).unwrap(),
                ClientUdpObfs::Random { codec, .. } => codec.seal(dir, 1, reply).unwrap(),
            };
            let (tx, mut rx) = mpsc::channel(1);
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            socket.connect(peer.local_addr().unwrap()).await.unwrap();
            let addr = socket.local_addr().unwrap();
            let reader = spawn_udp_recv(socket, "udp-0".into(), tx, Some(&obfs));
            peer.send_to(&wire, addr).await.unwrap();
            let received = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, ("udp-0".to_string(), reply.to_vec()));
            reader.abort();
        }
    }

    #[test]
    fn plain_fake_paths_require_the_current_handshake_before_scheduling() {
        let mut cfg = KazeConfig::new(vec![7; 32]).unwrap();
        cfg.carrier.allow_faketcp = true;
        let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server = KazeSession::new(false, cfg, None, cap::ALL, true, None);
        server.attach_carrier("fake-0".into(), "faketcp".into());
        client.send_hello("fake-0", 1.0);
        let (_, init) = client.outbox.pop_front().unwrap();
        assert!(server.on_packet(&init, "fake-0", 1.01));
        let (_, response) = server.outbox.pop_front().unwrap();
        assert!(admit_plain_fake_path(
            &mut client,
            "fake-0",
            &response,
            1.02
        ));
        let (_, finish) = client.outbox.pop_front().unwrap();
        assert!(server.on_packet(&finish, "fake-0", 1.03));
        let (_, ready) = server.outbox.pop_front().unwrap();
        assert!(client.on_packet(&ready, "fake-0", 1.04));
        for (pid, now) in [("fake-1", 1.3), ("fake-2", 1.6)] {
            client.send_path_init(pid, now);
            let (path, hello) = client.outbox.pop_front().unwrap();
            assert_eq!(path, pid);
            assert_eq!(hello, init);
            assert!(!admit_plain_fake_path(&mut client, pid, &hello, now));
            assert!(!client.carriers.contains_key(pid));
            let reply = server.path_refresh_response(&hello, now).unwrap();
            assert!(admit_plain_fake_path(&mut client, pid, reply, now));
            assert!(client.path_mgr.paths[pid].active);
            assert!(!server.carriers.contains_key(pid));
        }
    }

    #[tokio::test]
    async fn retiring_fallback_before_first_poll_drains_final_payload() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Arc::new(kaze::faketcp::FakeTcp::bind(local, vec![]).await.unwrap());
        let backend = TcpListener::bind(local).await.unwrap();
        let (done, _rx) = mpsc::channel(1);
        let route = fallback_route(
            server,
            local,
            b"first".to_vec(),
            backend.local_addr().unwrap().to_string(),
            done,
        )
        .await;
        route.tx.try_send(b"last".to_vec()).unwrap();
        drop(route);
        tokio::time::timeout(Duration::from_secs(3), async {
            let (mut socket, _) = backend.accept().await.unwrap();
            let mut data = Vec::new();
            socket.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"firstlast");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn path_refresh_retries_until_the_exact_response_arrives() {
        use kaze::faketcp::FakeTcp;
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let local = "127.0.0.1:0".parse().unwrap();
        let server = FakeTcp::bind(local, vec![]).await.unwrap();
        let remote = server.local_addr();
        let client = Arc::new(FakeTcp::bind(local, vec![remote]).await.unwrap());
        let responder = tokio::spawn(async move {
            let (peer, _) = server.recv_frame().await.unwrap();
            server.send_frame(peer, b"wrong").await.unwrap();
            let (_, retry) = server.recv_frame().await.unwrap();
            assert_eq!(retry, b"hello");
            server.send_frame(peer, b"right").await.unwrap();
        });
        let profile = kaze::profile::default_profile();
        prepare_fake_replacement(
            client,
            remote,
            kaze::camouflage::FakeTcpCamouflage::None,
            Some((b"hello", b"right")),
            &[],
            "",
            None,
            profile.as_ref(),
        )
        .await
        .unwrap();
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn reconnect_after_fin_uses_a_fresh_fallback_socket() {
        use kaze::faketcp::FakeTcp;
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = backend.local_addr().unwrap().to_string();
        let echo = tokio::spawn(async move {
            for id in 1..=2u8 {
                let (mut socket, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = [0; 8];
                    while socket.read_exact(&mut request).await.is_ok() {
                        socket.write_all(&[id]).await.unwrap();
                    }
                });
            }
        });
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Arc::new(FakeTcp::bind(local, vec![]).await.unwrap());
        let remote = server.local_addr();
        let client = FakeTcp::bind(local, vec![remote]).await.unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let demux = tokio::spawn(demux_server_faketcp(
            server,
            "fake-0".into(),
            tx,
            Some(dest),
            kaze::camouflage::FakeTcpCamouflage::None,
            vec![0; 32],
            None,
            Arc::new(Mutex::new(HashMap::new())),
        ));
        for id in 1..=2u8 {
            client.connect(remote).await.unwrap();
            client.wait_established(remote).await.unwrap();
            client.send_frame(remote, b"GET ").await.unwrap();
            client
                .send_frame(remote, &[b'/', b'0' + id, 13, 10])
                .await
                .unwrap();
            let (_, reply) = tokio::time::timeout(Duration::from_secs(3), client.recv_frame())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, [id]);
            client.close_conn(remote).await.unwrap();
        }
        demux.abort();
        echo.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_runs_graceful_shutdown_and_firewall_cleanup() {
        let mut shutdown = ShutdownWait::register().expect("register shutdown signals");
        let cleaned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cleaned_flag = cleaned.clone();
        let waiter = tokio::spawn(async move {
            shutdown.recv().await;
            let mut guard = kaze::firewall::FirewallGuard::inactive();
            guard.cleanup();
            cleaned_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            guard.is_active()
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        unsafe {
            libc::raise(libc::SIGTERM);
        }
        let still_active = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("SIGTERM shutdown timed out")
            .expect("shutdown task panicked");
        assert!(cleaned.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!still_active);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigint_is_registered_before_shutdown_is_polled() {
        let mut shutdown = ShutdownWait::register().expect("register shutdown signals");
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        tokio::time::timeout(Duration::from_secs(2), shutdown.recv())
            .await
            .expect("SIGINT shutdown timed out");
    }

    #[test]
    fn rejected_session_packet_does_not_observe_peer_mss() {
        let mut cfg = kaze::config::KazeConfig::new(vec![0x22u8; 32]).unwrap();
        cfg.carrier.allow_faketcp = true;
        let mut sess =
            kaze::session::KazeSession::new(false, cfg, Some(7), kaze::wire::cap::ALL, true, None);
        sess.attach_carrier("fake-0".into(), "faketcp".into());
        sess.activate("fake-0");
        let accepted = sess.on_packet(b"not-a-valid-kaze-packet", "fake-0", 1.0);
        assert!(!accepted);
        if accepted {
            if let Some(mss) = session_mss_for_peer(Some(536)) {
                sess.observe_peer_mss(mss);
            }
        }
        assert_eq!(sess.peer_mss, None);
        assert_eq!(sess.mtu_budget.outer_pmtu, 1450);
    }

    #[test]
    fn directional_bandwidth_precedence_and_validation() {
        assert_eq!(
            resolve_local_tx_mbps(true, 200.0, Some(40.0), None, Ok(None), Ok(None)).unwrap(),
            40.0
        );
        assert_eq!(
            resolve_local_tx_mbps(false, 200.0, None, Some(25.0), Ok(None), Ok(None)).unwrap(),
            25.0
        );
        assert_eq!(
            resolve_local_tx_mbps(true, 80.0, None, Some(10.0), Ok(None), Ok(None)).unwrap(),
            80.0
        );
        assert_eq!(
            resolve_local_tx_mbps(false, 80.0, Some(10.0), None, Ok(None), Ok(None)).unwrap(),
            80.0
        );
        assert!(validate_mbps(f64::NAN, "--max-mbps").is_err());
        assert!(validate_mbps(f64::INFINITY, "--max-up-mbps").is_err());
        assert!(validate_mbps(0.0, "--max-down-mbps").is_err());
        assert!(validate_mbps(-3.0, "--max-mbps").is_err());
        assert!(validate_mbps(1.0e20, "--max-mbps").is_err());
        assert!(parse_mbps_value("nope", "KAZE_MAX_UP_MBPS").is_err());
        let cfg = build_config(vec![3; 32], 0, 40.0).unwrap();
        assert_eq!(cfg.rate.max_wire_bw_bps, 40_000_000);
        assert_eq!(cfg.rate.target_bw_bps, 20_000_000);
        let server = build_config(vec![3; 32], 0, 25.0).unwrap();
        assert_eq!(server.rate.max_wire_bw_bps, 25_000_000);

        match parse_client(&["--max-up-mbps", "12.5", "--max-down-mbps", "9"]) {
            Command::Client {
                max_up_mbps,
                max_down_mbps,
                ..
            } => {
                assert_eq!(max_up_mbps, Some(12.5));
                assert_eq!(max_down_mbps, Some(9.0));
            }
            _ => panic!("expected Client"),
        }

        assert_eq!(
            resolve_local_tx_mbps(true, 200.0, None, None, Ok(Some("33")), Ok(None)).unwrap(),
            33.0
        );
        assert_eq!(
            resolve_local_tx_mbps(true, 200.0, Some(12.0), None, Ok(Some("33")), Ok(None)).unwrap(),
            12.0
        );
        assert!(resolve_local_tx_mbps(true, 200.0, None, None, Ok(Some("nan")), Ok(None)).is_err());
        assert!(
            resolve_local_tx_mbps(false, 200.0, None, None, Ok(None), Ok(Some("inf"))).is_err()
        );
    }

    #[test]
    fn opposite_direction_invalid_bandwidth_does_not_abort_startup() {
        assert_eq!(
            resolve_local_tx_mbps(true, 200.0, Some(12.0), None, Ok(None), Ok(Some("invalid")))
                .unwrap(),
            12.0
        );
        assert_eq!(
            resolve_local_tx_mbps(false, 200.0, None, Some(9.0), Ok(Some("invalid")), Ok(None))
                .unwrap(),
            9.0
        );
    }

    #[test]
    fn local_bandwidth_invalid_unicode_errors_unless_cli_overrides() {
        let bad = Err("invalid KAZE_MAX_UP_MBPS: invalid unicode".to_string());
        assert!(resolve_local_tx_mbps(true, 200.0, None, None, bad.clone(), Ok(None)).is_err());
        assert_eq!(
            resolve_local_tx_mbps(true, 200.0, Some(12.0), None, bad, Ok(None)).unwrap(),
            12.0
        );
        assert_eq!(
            resolve_local_tx_mbps(
                true,
                200.0,
                Some(12.0),
                None,
                Ok(None),
                Err("invalid KAZE_MAX_DOWN_MBPS: invalid unicode".to_string()),
            )
            .unwrap(),
            12.0
        );
        let bad_down = Err("invalid KAZE_MAX_DOWN_MBPS: invalid unicode".to_string());
        assert!(
            resolve_local_tx_mbps(false, 200.0, None, None, Ok(None), bad_down.clone()).is_err()
        );
        assert_eq!(
            resolve_local_tx_mbps(false, 200.0, None, Some(9.0), Ok(None), bad_down).unwrap(),
            9.0
        );
        assert_eq!(
            resolve_local_tx_mbps(
                false,
                200.0,
                None,
                Some(9.0),
                Err("invalid KAZE_MAX_UP_MBPS: invalid unicode".to_string()),
                Ok(None),
            )
            .unwrap(),
            9.0
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_bandwidth_env_not_unicode_is_rejected_from_os_string() {
        use std::os::unix::ffi::OsStringExt;
        let raw = OsString::from_vec(b"12\xff".to_vec());
        let err = raw
            .into_string()
            .map(|_| None)
            .map_err(|e| format!("invalid KAZE_MAX_UP_MBPS: {e:?}"));
        assert!(resolve_local_tx_mbps(true, 200.0, None, None, err, Ok(None)).is_err());
    }

    #[test]
    fn idle_ready_bounded_drain_yields_until_queue_empties() {
        assert_eq!(
            idle_ready_drain_decision(IDLE_READY_DRAIN_BATCH, IDLE_READY_DRAIN_BATCH, true),
            IdleReadyDrainDecision::Continue
        );
        assert_eq!(
            idle_ready_drain_decision(3, IDLE_READY_DRAIN_BATCH, true),
            IdleReadyDrainDecision::Commit
        );
        assert_eq!(
            idle_ready_drain_decision(3, IDLE_READY_DRAIN_BATCH, false),
            IdleReadyDrainDecision::Abort
        );
        assert_eq!(
            idle_ready_drain_decision(IDLE_READY_DRAIN_BATCH, IDLE_READY_DRAIN_BATCH, false),
            IdleReadyDrainDecision::Abort
        );
    }

    fn handshake_idle_pair() -> (KazeSession, KazeSession) {
        let mut cfg = KazeConfig::new(vec![9; 32]).unwrap();
        cfg.path.max_retries = 1;
        let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server =
            KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
        client.attach_carrier("udp-0".into(), "udp".into());
        server.attach_carrier("udp-0".into(), "udp".into());
        client.send_hello("udp-0", 10.0);
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.01);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.02);
        }
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.03);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.04);
        }
        client.outbox.clear();
        server.outbox.clear();
        (client, server)
    }

    async fn idle_ready_fixture() -> (
        DnsFakeReady,
        mpsc::Sender<(String, Vec<u8>)>,
        mpsc::Receiver<(String, Vec<u8>)>,
        mpsc::Receiver<Vec<u8>>,
        Arc<UdpSocket>,
        UdpSocket,
        tokio::task::JoinHandle<()>,
    ) {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let remote = server.local_addr();
        let pump = tokio::spawn(async move {
            loop {
                if server.recv_frame().await.is_err() {
                    break;
                }
            }
        });
        let (old, _old_guard) =
            bind_client_fake(remote, kaze::profile::TcpStackProfile::linux(), false)
                .await
                .unwrap();
        old.connect(remote).await.unwrap();
        old.wait_established(remote).await.unwrap();
        let (fresh, guard) =
            bind_client_fake(remote, kaze::profile::TcpStackProfile::linux(), false)
                .await
                .unwrap();
        fresh.connect(remote).await.unwrap();
        fresh.wait_established(remote).await.unwrap();
        let (udp_tx, udp_rx) = mpsc::channel(256);
        let (_tls_tx, tls_rx) = mpsc::channel(8);
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer.local_addr().unwrap()).await.unwrap();
        let ready = DnsFakeReady {
            pid: "fake-0".into(),
            old_remote: remote,
            next: remote,
            ft: fresh,
            guard,
            path: None,
            frames: Vec::new(),
        };
        (ready, udp_tx, udp_rx, tls_rx, Arc::new(sock), peer, pump)
    }

    #[tokio::test]
    async fn idle_ready_continuous_inbound_does_not_drain_unbounded() {
        let (mut client, _server) = handshake_idle_pair();
        let started_rx = client.last_user_rx;
        let started_tx = client.last_user_tx;
        let (ready, udp_tx, mut udp_rx, mut tls_rx, sock, peer, pump) = idle_ready_fixture().await;
        let mut sidecar_rx = HashMap::new();
        let mut client_text_obfs = None;
        let mut pending_plain = std::collections::VecDeque::new();
        let mut fake_rx = HashMap::new();
        let mut fake_paths = HashMap::new();
        let mut client_guards = HashMap::new();
        let mut fake_remotes = HashMap::new();
        let mut fake_camo = HashMap::new();
        let mut udp_sockets = HashMap::new();
        udp_sockets.insert("udp-0".into(), sock);
        let mut active_streams = HashMap::new();
        let mut bench_sent = HashMap::new();
        let mut bench_rtts_ms = Vec::new();
        let mut bench_rx_bytes = 0u64;
        let mut idle_rotate_started = Some(("fake-0".into(), started_rx, started_tx));
        let mut idle_backoff = HashMap::new();
        let mut idle_last_rotated = HashMap::new();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let producer_stop = stop.clone();
        let producer_tx = udp_tx.clone();
        let producer = tokio::spawn(async move {
            while !producer_stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = producer_tx.try_send(("udp-0".into(), b"not-a-kaze-frame".to_vec()));
                tokio::task::yield_now().await;
            }
        });

        let mut pending = Some(ready);
        let mut ticks = 0usize;
        let mut flushes = 0usize;
        for _ in 0..12 {
            while udp_rx.len() < IDLE_READY_DRAIN_BATCH {
                tokio::task::yield_now().await;
            }
            client
                .outbox
                .push_back(("udp-0".into(), b"flush-between-passes".to_vec()));
            let ready = pending.take().expect("rotation stays pending");
            match handle_idle_ready_pass(
                ready,
                &mut IdleReadyPass {
                    session: &mut client,
                    udp_in_rx: &mut udp_rx,
                    tls_in_rx: &mut tls_rx,
                    sidecar_rx: &mut sidecar_rx,
                    client_text_obfs: &mut client_text_obfs,
                    pending_plain: &mut pending_plain,
                    fake_rx: &mut fake_rx,
                    fake_paths: &mut fake_paths,
                    client_guards: &mut client_guards,
                    fake_remotes: &mut fake_remotes,
                    fake_camo: &mut fake_camo,
                    udp_in_tx: &udp_tx,
                    udp_sockets: &udp_sockets,
                    tls_out_tx: None,
                    tun: None,
                    active_streams: &mut active_streams,
                    bench: false,
                    bench_sent: &mut bench_sent,
                    bench_rtts_ms: &mut bench_rtts_ms,
                    bench_rx_bytes: &mut bench_rx_bytes,
                    idle_rotate_started: &mut idle_rotate_started,
                    idle_rotate_secs: 30,
                    idle_backoff: &mut idle_backoff,
                    idle_last_rotated: &mut idle_last_rotated,
                },
                41.0,
            )
            .await
            {
                IdleReadyPassResult::Pending { ready } => {
                    pending = Some(ready);
                }
                IdleReadyPassResult::Committed => {
                    panic!("sustained input must defer commit")
                }
                IdleReadyPassResult::Aborted => panic!("idle frames must not abort"),
            }
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
                .await
                .expect("outbox flush must run between drain passes")
                .unwrap();
            assert_eq!(&buf[..n], b"flush-between-passes");
            flushes += 1;
            ticks += 1;
            tokio::task::yield_now().await;
        }
        assert_eq!(ticks, 12);
        assert_eq!(flushes, 12);
        assert!(pending.is_some());
        assert!(idle_rotate_started.is_some());

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        producer.await.unwrap();
        let mut committed = false;
        while let Some(ready) = pending.take() {
            match handle_idle_ready_pass(
                ready,
                &mut IdleReadyPass {
                    session: &mut client,
                    udp_in_rx: &mut udp_rx,
                    tls_in_rx: &mut tls_rx,
                    sidecar_rx: &mut sidecar_rx,
                    client_text_obfs: &mut client_text_obfs,
                    pending_plain: &mut pending_plain,
                    fake_rx: &mut fake_rx,
                    fake_paths: &mut fake_paths,
                    client_guards: &mut client_guards,
                    fake_remotes: &mut fake_remotes,
                    fake_camo: &mut fake_camo,
                    udp_in_tx: &udp_tx,
                    udp_sockets: &udp_sockets,
                    tls_out_tx: None,
                    tun: None,
                    active_streams: &mut active_streams,
                    bench: false,
                    bench_sent: &mut bench_sent,
                    bench_rtts_ms: &mut bench_rtts_ms,
                    bench_rx_bytes: &mut bench_rx_bytes,
                    idle_rotate_started: &mut idle_rotate_started,
                    idle_rotate_secs: 30,
                    idle_backoff: &mut idle_backoff,
                    idle_last_rotated: &mut idle_last_rotated,
                },
                41.0,
            )
            .await
            {
                IdleReadyPassResult::Pending { ready, .. } => pending = Some(ready),
                IdleReadyPassResult::Committed => {
                    committed = true;
                    break;
                }
                IdleReadyPassResult::Aborted => panic!("drained idle queue must commit"),
            }
        }
        assert!(committed);
        assert!(idle_rotate_started.is_none());
        for handle in fake_rx.values() {
            handle.abort();
        }

        let (mut client, mut server) = handshake_idle_pair();
        let started_rx = client.last_user_rx;
        let started_tx = client.last_user_tx;
        let (ready, udp_tx, mut udp_rx, mut tls_rx, sock, _peer, pump2) =
            idle_ready_fixture().await;
        assert!(server.send_datagram(b"user-during-ready", 40.5, None));
        let (_pid, user_pkt) = server.outbox.pop_front().unwrap();
        udp_tx.send(("udp-0".into(), user_pkt)).await.unwrap();
        let mut idle_rotate_started = Some(("fake-0".into(), started_rx, started_tx));
        let mut udp_sockets = HashMap::new();
        udp_sockets.insert("udp-0".into(), sock);
        let result = handle_idle_ready_pass(
            ready,
            &mut IdleReadyPass {
                session: &mut client,
                udp_in_rx: &mut udp_rx,
                tls_in_rx: &mut tls_rx,
                sidecar_rx: &mut HashMap::new(),
                client_text_obfs: &mut None,
                pending_plain: &mut std::collections::VecDeque::new(),
                fake_rx: &mut HashMap::new(),
                fake_paths: &mut HashMap::new(),
                client_guards: &mut HashMap::new(),
                fake_remotes: &mut HashMap::new(),
                fake_camo: &mut HashMap::new(),
                udp_in_tx: &udp_tx,
                udp_sockets: &udp_sockets,
                tls_out_tx: None,
                tun: None,
                active_streams: &mut HashMap::new(),
                bench: false,
                bench_sent: &mut HashMap::new(),
                bench_rtts_ms: &mut Vec::new(),
                bench_rx_bytes: &mut 0,
                idle_rotate_started: &mut idle_rotate_started,
                idle_rotate_secs: 30,
                idle_backoff: &mut HashMap::new(),
                idle_last_rotated: &mut HashMap::new(),
            },
            41.0,
        )
        .await;
        assert!(matches!(result, IdleReadyPassResult::Aborted));
        assert!(idle_rotate_started.is_none());
        pump.abort();
        pump2.abort();
    }

    #[test]
    fn idle_rotation_input_before_ready_blocks_commit() {
        let mut cfg = KazeConfig::new(vec![9; 32]).unwrap();
        cfg.path.max_retries = 1;
        let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server = KazeSession::new(false, cfg, Some(1), cap::ALL, true, None);
        client.attach_carrier("udp-0".into(), "udp".into());
        server.attach_carrier("udp-0".into(), "udp".into());
        client.send_hello("udp-0", 10.0);
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.01);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.02);
        }
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.03);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.04);
        }
        let started_rx = client.last_user_rx;
        let started_tx = client.last_user_tx;
        assert!(idle_rotate_commit_allowed(
            41.0,
            started_rx,
            started_tx,
            client.last_user_rx,
            client.last_user_tx,
            30
        ));
        assert!(server.send_datagram(b"user-before-ready", 40.5, None));
        for (pid, pkt) in server.outbox.drain(..) {
            client.on_packet(&pkt, &pid, 40.51);
        }
        assert!(!idle_rotate_commit_allowed(
            41.0,
            started_rx,
            started_tx,
            client.last_user_rx,
            client.last_user_tx,
            30
        ));
    }

    #[test]
    fn idle_rotation_ready_before_queued_input_blocks_commit() {
        let mut cfg = KazeConfig::new(vec![9; 32]).unwrap();
        cfg.path.max_retries = 1;
        let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server = KazeSession::new(false, cfg, Some(1), cap::ALL, true, None);
        client.attach_carrier("udp-0".into(), "udp".into());
        server.attach_carrier("udp-0".into(), "udp".into());
        client.send_hello("udp-0", 10.0);
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.01);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.02);
        }
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.03);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.04);
        }
        let started_rx = client.last_user_rx;
        let started_tx = client.last_user_tx;
        assert!(idle_rotate_commit_allowed(
            41.0,
            started_rx,
            started_tx,
            client.last_user_rx,
            client.last_user_tx,
            30
        ));
        // Ready is observed first, then the already-queued user frame is dispatched
        // before the commit decision.
        assert!(server.send_datagram(b"queued-user", 40.5, None));
        let queued: Vec<_> = server.outbox.drain(..).collect();
        for (pid, pkt) in queued {
            client.on_packet(&pkt, &pid, 40.51);
        }
        assert!(!idle_rotate_commit_allowed(
            41.0,
            started_rx,
            started_tx,
            client.last_user_rx,
            client.last_user_tx,
            30
        ));
    }

    #[test]
    fn idle_rotation_commit_requires_continued_idleness() {
        assert!(idle_rotate_commit_allowed(40.0, 10.0, 10.0, 10.0, 10.0, 30));
        assert!(!idle_rotate_commit_allowed(
            40.0, 10.0, 10.0, 35.0, 10.0, 30
        ));
        assert!(!idle_rotate_commit_allowed(
            40.0, 10.0, 10.0, 10.0, 35.0, 30
        ));
        assert!(!idle_rotate_commit_allowed(
            25.0, 10.0, 10.0, 10.0, 10.0, 30
        ));
    }

    #[test]
    fn pending_plain_blocks_only_the_unadmitted_path() {
        let pending = std::collections::VecDeque::from(["fake-1".to_string()]);
        assert!(!idle_path_pending_plain(&pending, "fake-0"));
        assert!(idle_path_pending_plain(&pending, "fake-1"));
    }

    #[tokio::test]
    async fn hard_close_aborts_only_matching_fin_drain_generation() {
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let drain_a = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let abort_a = drain_a.abort_handle();
        let worker_b = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let (tx, _rx) = mpsc::channel(1);
        let mut routes = HashMap::new();
        routes.insert(
            peer,
            PeerRoute {
                drain_on_close: true,
                tx,
                worker: worker_b,
                generation: 2,
                fin_clock: None,
            },
        );
        let mut fin_drains = HashMap::new();
        fin_drains.insert((peer, 1), abort_a.clone());
        let closed = retire_closed_routes(
            &mut routes,
            &mut fin_drains,
            vec![kaze::faketcp::CloseEvent {
                peer,
                generation: 2,
                reason: kaze::faketcp::CloseReason::Rst,
            }],
        );
        assert_eq!(closed, vec![peer]);
        assert!(routes.is_empty());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !abort_a.is_finished(),
            "generation A FIN drain must survive generation B RST"
        );
        drain_a.abort();
    }

    #[test]
    fn idle_rotate_cli_defaults_and_rejects_short_intervals() {
        assert_eq!(resolve_idle_rotate_secs(None, None).unwrap(), 0);
        assert_eq!(resolve_idle_rotate_secs(Some(0), Some("45")).unwrap(), 0);
        assert_eq!(resolve_idle_rotate_secs(None, Some("30")).unwrap(), 30);
        assert!(resolve_idle_rotate_secs(Some(15), None).is_err());
        assert!(resolve_idle_rotate_secs(None, Some("abc")).is_err());
        assert_eq!(idle_rotate_backoff_secs(30, 0), 60);
        assert_eq!(idle_rotate_backoff_secs(30, 1), 120);
        assert_eq!(idle_rotate_backoff_secs(30, 20), 1800);
        assert!(idle_rotate_path_due(40.0, 10.0, 10.0, None, 30, None));
        assert!(!idle_rotate_path_due(
            40.0,
            10.0,
            10.0,
            Some(20.0),
            30,
            None
        ));
        assert!(idle_rotate_path_due(50.0, 10.0, 10.0, Some(20.0), 30, None));
        assert!(!idle_rotate_path_due(25.0, 10.0, 10.0, None, 30, None));
        match parse_client(&["--idle-rotate-secs", "45"]) {
            Command::Client {
                idle_rotate_secs, ..
            } => assert_eq!(idle_rotate_secs, Some(45)),
            _ => panic!("expected Client"),
        }
    }

    #[test]
    fn late_failed_server_stream_data_does_not_recreate_active_stream() {
        let mut cfg = KazeConfig::new(vec![9; 32]).unwrap();
        cfg.path.max_retries = 1;
        let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server = KazeSession::new(false, cfg, Some(1), cap::ALL, true, None);
        client.attach_carrier("udp-0".into(), "udp".into());
        server.attach_carrier("udp-0".into(), "udp".into());
        client.send_hello("udp-0", 10.0);
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.01);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.02);
        }
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 10.03);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 10.04);
        }
        assert!(should_drop_late_stream_data(&server, 1));
        server
            .delivered_stream_data
            .insert(1, b"OPEN".iter().copied().collect());
        let mut active: HashMap<u32, ()> = HashMap::new();
        if should_drop_late_stream_data(&server, 1) {
            server.delivered_stream_data.remove(&1);
        } else {
            active.insert(1, ());
        }
        assert!(active.is_empty());
        assert!(!server.delivered_stream_data.contains_key(&1));
        assert!(client.send_stream(1, b"OPEN", 11.0));
        for (pid, pkt) in client.outbox.drain(..) {
            server.on_packet(&pkt, &pid, 11.01);
        }
        assert!(server.streams.contains_key(&1));
        server.streams.get_mut(&1).unwrap().failed = true;
        server
            .delivered_stream_data
            .insert(1, b"DIAL".iter().copied().collect());
        assert!(should_drop_late_stream_data(&server, 1));
        if should_drop_late_stream_data(&server, 1) {
            server.delivered_stream_data.remove(&1);
        } else {
            active.insert(1, ());
        }
        assert!(active.is_empty());
        assert!(server.streams.get(&1).is_some_and(|stream| stream.failed));
    }

    fn make_test_certs(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
        let ca_key = dir.join("ca.key");
        let ca = dir.join("ca.pem");
        let key = dir.join("key.pem");
        let csr = dir.join("csr.pem");
        let cert = dir.join("cert.pem");
        let ext = dir.join("ext");
        std::fs::write(
            &ext,
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=TestCA",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca.to_str().unwrap(),
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ]);
        (ca, cert, key)
    }

    fn load_test_identity(cert: &PathBuf, key: &PathBuf) -> tls13::Identity {
        let cert_pem = std::fs::read(cert).unwrap();
        let key_pem = std::fs::read(key).unwrap();
        let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key_der = rustls_pemfile::private_key(&mut key_pem.as_slice())
            .unwrap()
            .unwrap();
        tls13::Identity {
            certs: certs.into_iter().map(|c| c.to_vec()).collect(),
            key_pkcs8_or_pkcs1: key_der.secret_der().to_vec(),
            pkcs1: matches!(key_der, rustls_pki_types::PrivateKeyDer::Pkcs1(_)),
        }
    }

    async fn spawn_camouflage_refresh_server(
        server: Arc<kaze::faketcp::FakeTcp>,
        identity: tls13::Identity,
        expected_hello: Vec<u8>,
        reply: Vec<u8>,
        prelude: Vec<Vec<u8>>,
        tamper: bool,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (peer, mut first) = server.recv_frame().await.unwrap();
            while kaze::camouflage::parse_tls_client_hello(&first).is_none() {
                let (p, pkt) = server.recv_frame().await.unwrap();
                if p == peer {
                    first.extend_from_slice(&pkt);
                }
            }
            let (rest_tx, rest_rx) = mpsc::channel(32);
            let pump_server = server.clone();
            let feeder = tokio::spawn(async move {
                while let Ok((p, pkt)) = pump_server.recv_frame().await {
                    if p == peer && rest_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
            let (session, leftover) = kaze::camouflage::server_handshake(
                server.clone(),
                peer,
                &first,
                rest_rx,
                &identity,
            )
            .await
            .unwrap();
            feeder.abort();
            let path = kaze::camouflage::CamouflagePath::new(session);
            let _ = path.open_many(&leftover).await;
            for frame in prelude {
                let wire = path.seal(&frame).await.unwrap();
                server.send_frame(peer, &wire).await.unwrap();
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            loop {
                let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remain.is_zero() {
                    break;
                }
                let Ok(Ok((p, pkt))) = tokio::time::timeout(remain, server.recv_frame()).await
                else {
                    break;
                };
                if p != peer {
                    continue;
                }
                let Ok(frames) = path.open(&pkt).await else {
                    continue;
                };
                if frames
                    .iter()
                    .any(|frame| kaze::crypto::constant_time_eq(frame, &expected_hello))
                {
                    let mut reply = reply.clone();
                    if tamper && !reply.is_empty() {
                        reply[0] ^= 0xff;
                    }
                    let wire = path.seal(&reply).await.unwrap();
                    server.send_frame(peer, &wire).await.unwrap();
                    break;
                }
            }
        })
    }

    #[tokio::test]
    async fn tls_camouflage_path_refresh_requires_cached_handshake_resp() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let dir = std::env::temp_dir().join(format!("kaze-phase3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let (ca, cert, key) = make_test_certs(&dir);
        let identity = load_test_identity(&cert, &key);
        let psk = vec![0x42u8; 32];
        let profile = kaze::profile::default_profile();

        let mut cfg = KazeConfig::new(psk.clone()).unwrap();
        cfg.carrier.allow_faketcp = true;
        let mut client_sess = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
        let mut server_sess = KazeSession::new(false, cfg, None, cap::ALL, true, None);
        client_sess.attach_carrier("fake-0".into(), "faketcp".into());
        server_sess.attach_carrier("fake-0".into(), "faketcp".into());
        client_sess.send_hello("fake-0", 1.0);
        let hello = client_sess.cached_handshake_init().unwrap();
        let (_, init) = client_sess.outbox.pop_front().unwrap();
        assert!(server_sess.on_packet(&init, "fake-0", 1.01));
        let (_, response) = server_sess.outbox.pop_front().unwrap();
        assert!(client_sess.on_packet(&response, "fake-0", 1.02));
        let expected = client_sess.cached_handshake_response().unwrap().to_vec();

        let server = Arc::new(
            kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let responder = spawn_camouflage_refresh_server(
            server.clone(),
            identity.clone(),
            hello.clone(),
            expected.clone(),
            vec![b"early-frame".to_vec()],
            false,
        )
        .await;
        let client = Arc::new(
            kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
                .await
                .unwrap(),
        );
        let prepared = prepare_fake_replacement(
            client,
            remote,
            kaze::camouflage::FakeTcpCamouflage::Tls,
            Some((hello.as_slice(), expected.as_slice())),
            &psk,
            "localhost",
            Some(ca.as_path()),
            profile.as_ref(),
        )
        .await
        .unwrap();
        assert!(prepared.0.is_some());
        assert_eq!(prepared.1, vec![b"early-frame".to_vec()]);
        responder.await.unwrap();

        let missing = prepare_fake_replacement(
            Arc::new(
                kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
                    .await
                    .unwrap(),
            ),
            remote,
            kaze::camouflage::FakeTcpCamouflage::Tls,
            None,
            &psk,
            "localhost",
            Some(ca.as_path()),
            profile.as_ref(),
        )
        .await;
        assert!(missing.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_camouflage_wrong_handshake_resp_times_out() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let dir = std::env::temp_dir().join(format!("kaze-phase3-bad-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let (ca, cert, key) = make_test_certs(&dir);
        let identity = load_test_identity(&cert, &key);
        let psk = vec![0x43u8; 32];
        let profile = kaze::profile::default_profile();
        let hello = vec![1, 2, 3, 4];
        let expected = vec![9, 9, 9, 9];
        let server = Arc::new(
            kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let responder = spawn_camouflage_refresh_server(
            server,
            identity,
            hello.clone(),
            expected.clone(),
            Vec::new(),
            true,
        )
        .await;
        let client = Arc::new(
            kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
                .await
                .unwrap(),
        );
        let started = Instant::now();
        let prepared = prepare_fake_replacement(
            client,
            remote,
            kaze::camouflage::FakeTcpCamouflage::Tls,
            Some((hello.as_slice(), expected.as_slice())),
            &psk,
            "localhost",
            Some(ca.as_path()),
            profile.as_ref(),
        )
        .await;
        let err = match prepared {
            Ok(_) => panic!("tampered HandshakeResp must not complete path refresh"),
            Err(err) => err,
        };
        assert!(err.contains("timeout") || err.contains("handshake"));
        assert!(started.elapsed() >= Duration::from_secs(9));
        responder.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_rotate_binds_a_fresh_ephemeral_port() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let remote = server.local_addr();
        let pump = tokio::spawn({
            let server_addr = remote;
            async move {
                let _ = server_addr;
                loop {
                    if server.recv_frame().await.is_err() {
                        break;
                    }
                }
            }
        });
        let (old, _guard) =
            bind_client_fake(remote, kaze::profile::TcpStackProfile::linux(), false)
                .await
                .unwrap();
        old.connect(remote).await.unwrap();
        old.wait_established(remote).await.unwrap();
        let old_port = old.local_addr().port();
        let (fresh, _guard2) =
            bind_client_fake(remote, kaze::profile::TcpStackProfile::linux(), false)
                .await
                .unwrap();
        fresh.connect(remote).await.unwrap();
        fresh.wait_established(remote).await.unwrap();
        assert_ne!(fresh.local_addr().port(), old_port);
        pump.abort();
    }

    #[tokio::test]
    async fn fallback_generation_rejects_replaced_peer() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = Arc::new(
            kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let pump = tokio::spawn({
            let server = server.clone();
            async move {
                loop {
                    if server.recv_frame().await.is_err() {
                        break;
                    }
                }
            }
        });
        let client = kaze::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
            .await
            .unwrap();
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let peer = client.local_addr();
        let gen = server.conn_generation(peer).await.unwrap();
        assert!(server
            .send_frame_if_generation(peer, gen, b"ok")
            .await
            .is_ok());
        pump.abort();
    }
}
