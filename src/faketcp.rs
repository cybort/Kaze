//! Self-contained fake-TCP: OS-shaped IPv4/IPv6 + TCP headers and a userspace state machine.
use crate::profile::{TcpStackKind, TcpStackProfile};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_FIN: u8 = 0x01;
pub const TCP_RST: u8 = 0x04;

const DEFAULT_MSS_V4: u16 = 1460;
const DEFAULT_MSS_V6: u16 = 1440;
const MIN_PEER_MSS: u16 = 536;
const CHALLENGE_ACK_MAX_PER_SEC: u32 = 10;

#[derive(Clone, Debug)]
pub struct TcpPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub ttl: u8,
    pub df: bool,
    pub ip_id: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
    pub ipv6: bool,
}

pub fn linux_syn_options(mss: u16, tsval: u32, wscale: u8) -> Vec<u8> {
    linux_syn_options_ack(mss, tsval, 0, wscale)
}

pub fn linux_synack_options(mss: u16, tsval: u32, tsecr: u32, wscale: u8) -> Vec<u8> {
    linux_syn_options_ack(mss, tsval, tsecr, wscale)
}

fn linux_syn_options_ack(mss: u16, tsval: u32, tsecr: u32, wscale: u8) -> Vec<u8> {
    // Linux SYN/SYN-ACK: MSS, SACK_PERM, TS, NOP, WScale (20 bytes, 4-byte aligned)
    let mut o = Vec::with_capacity(20);
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[4, 2, 8, 10]);
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o.extend_from_slice(&[1, 3, 3, wscale]);
    o
}

pub fn windows_syn_options(mss: u16, wscale: u8) -> Vec<u8> {
    // Windows SYN/SYN-ACK: MSS, NOP, WScale, NOP, NOP, SACK_PERM (12 bytes, no TS)
    let mut o = Vec::with_capacity(12);
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[1, 3, 3, wscale, 1, 1, 4, 2]);
    o
}

pub fn macos_syn_options(mss: u16, tsval: u32, tsecr: u32, wscale: u8) -> Vec<u8> {
    // macOS SYN/SYN-ACK: MSS, NOP, WScale, NOP, NOP, TS, SACK_PERM, EOL, EOL (24 bytes)
    let mut o = Vec::with_capacity(24);
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[1, 3, 3, wscale, 1, 1, 8, 10]);
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o.extend_from_slice(&[4, 2, 0, 0]);
    o
}

pub fn linux_established_options(tsval: u32, tsecr: u32) -> Vec<u8> {
    let mut o = vec![1, 1, 8, 10];
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o
}

pub fn syn_options_for_stack(stack: TcpStackProfile, mss: u16, tsval: u32) -> Vec<u8> {
    match stack.kind {
        TcpStackKind::Linux => linux_syn_options(mss, tsval, stack.window_scale),
        TcpStackKind::Windows => windows_syn_options(mss, stack.window_scale),
        TcpStackKind::Macos => macos_syn_options(mss, tsval, 0, stack.window_scale),
    }
}

pub fn synack_options_for_stack(
    stack: TcpStackProfile,
    mss: u16,
    tsval: u32,
    tsecr: u32,
) -> Vec<u8> {
    match stack.kind {
        TcpStackKind::Linux => linux_synack_options(mss, tsval, tsecr, stack.window_scale),
        TcpStackKind::Windows => windows_syn_options(mss, stack.window_scale),
        TcpStackKind::Macos => macos_syn_options(mss, tsval, tsecr, stack.window_scale),
    }
}

pub fn established_options_for_stack(stack: TcpStackProfile, tsval: u32, tsecr: u32) -> Vec<u8> {
    if stack.timestamps {
        linux_established_options(tsval, tsecr)
    } else {
        Vec::new()
    }
}

/// Decide whether to set TCP PSH on an outgoing data segment.
///
/// Small/tail segments carry PSH; continuous full-MSS segments only set PSH
/// periodically so bulk transfers do not stamp PSH on every packet.
pub fn should_set_psh(payload_len: usize, mss: u16, consecutive_full_segments: u32) -> bool {
    if payload_len == 0 {
        return false;
    }
    let full_threshold = (mss as usize).saturating_sub(64).max(256);
    if payload_len < full_threshold {
        true
    } else {
        (consecutive_full_segments + 1).is_multiple_of(4)
    }
}

/// Why a fake-TCP peer connection left the live table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Fin,
    Rst,
    Replaced,
    Expired,
}

impl CloseReason {
    fn strength(self) -> u8 {
        match self {
            Self::Fin => 0,
            Self::Expired => 1,
            Self::Rst => 2,
            Self::Replaced => 3,
        }
    }

    fn stronger(self, other: Self) -> Self {
        if other.strength() > self.strength() {
            other
        } else {
            self
        }
    }
}

/// A fake-TCP connection close, including the generation that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseEvent {
    pub peer: SocketAddr,
    pub generation: u64,
    pub reason: CloseReason,
}

/// RFC 5961 §3.2 RST validation outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RstAction {
    /// Sequence number equals RCV.NXT: reset the connection.
    Accept,
    /// Sequence number lies within the receive window but != RCV.NXT: send Challenge ACK.
    ChallengeAck,
    /// Sequence number is outside the receive window: silently drop.
    Drop,
}

pub fn validate_rst_rfc5961(seq: u32, rcv_nxt: u32, rcv_wnd: u32) -> RstAction {
    if seq == rcv_nxt {
        return RstAction::Accept;
    }
    let offset = seq.wrapping_sub(rcv_nxt);
    if offset < rcv_wnd {
        RstAction::ChallengeAck
    } else {
        RstAction::Drop
    }
}

/// Extract the TCP MSS option (Kind 2, Length 4) from a raw TCP options buffer.
pub fn extract_mss(opts: &[u8]) -> Option<u16> {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            2 if i + 3 < opts.len() && opts[i + 1] == 4 => {
                return Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
            }
            _ if i + 1 < opts.len() => {
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                i += len;
            }
            _ => break,
        }
    }
    None
}

/// Clamp a peer-advertised TCP MSS into a safe operating range.
pub fn clamp_peer_mss(mss: u16, ipv6: bool) -> u16 {
    let max_mss = if ipv6 { DEFAULT_MSS_V6 } else { DEFAULT_MSS_V4 };
    mss.clamp(MIN_PEER_MSS, max_mss)
}

/// Allocate a real non-zero ephemeral local port for raw fake-TCP client sockets.
///
/// The returned TCP socket is bound but not listening, and it does not enable
/// `SO_REUSEADDR` / `SO_REUSEPORT`, so the OS TCP port table reserves the port
/// for as long as the guard stays alive.
pub fn allocate_ephemeral_port(local: SocketAddr) -> Result<(SocketAddr, socket2::Socket), String> {
    let domain = if local.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let guard = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|e| format!("allocate ephemeral fake-tcp TCP socket on {local}: {e}"))?;
    crate::iface::bind_socket(&guard, local.is_ipv6())?;
    guard
        .bind(&local.into())
        .map_err(|e| format!("allocate ephemeral fake-tcp port on {local}: {e}"))?;
    let bound = guard
        .local_addr()
        .map_err(|e| format!("query ephemeral fake-tcp port: {e}"))?
        .as_socket()
        .ok_or_else(|| "ephemeral fake-tcp bind returned a non-IP address".to_string())?;
    if bound.port() == 0 {
        return Err("OS returned port 0 for ephemeral fake-tcp bind".into());
    }
    Ok((SocketAddr::new(local.ip(), bound.port()), guard))
}

fn resolve_local_source(local: SocketAddr, remote: SocketAddr) -> Result<SocketAddr, String> {
    if !local.ip().is_unspecified() {
        return Ok(local);
    }
    let probe_bind = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock =
        std::net::UdpSocket::bind(probe_bind).map_err(|e| format!("source probe bind: {e}"))?;
    crate::iface::bind_std_udp(&sock)?;
    sock.connect(remote)
        .map_err(|e| format!("source probe connect {remote}: {e}"))?;
    let addr = sock
        .local_addr()
        .map_err(|e| format!("source probe local addr: {e}"))?;
    Ok(SocketAddr::new(addr.ip(), local.port()))
}

/// Build a narrow WinDivert filter expression scoped to this fake-TCP instance.
pub fn build_windivert_filter(
    local: SocketAddr,
    remotes: &[SocketAddr],
    is_server: bool,
) -> String {
    let fam = if local.is_ipv6() { "ipv6" } else { "ip" };
    let mut clauses = vec!["inbound".to_string(), "tcp".to_string(), fam.to_string()];
    if local.port() != 0 {
        clauses.push(format!("tcp.DstPort == {}", local.port()));
    }
    if !local.ip().is_unspecified() {
        clauses.push(format!("{fam}.DstAddr == {}", local.ip()));
    }
    if !is_server && !remotes.is_empty() {
        let peer_clauses: Vec<String> = remotes
            .iter()
            .filter(|r| r.is_ipv6() == local.is_ipv6())
            .map(|r| {
                if r.ip().is_unspecified() {
                    format!("tcp.SrcPort == {}", r.port())
                } else {
                    format!(
                        "({fam}.SrcAddr == {} and tcp.SrcPort == {})",
                        r.ip(),
                        r.port()
                    )
                }
            })
            .collect();
        if !peer_clauses.is_empty() {
            clauses.push(format!("({})", peer_clauses.join(" or ")));
        }
    }
    clauses.join(" and ")
}

/// Decide whether an intercepted WinDivert TCP packet belongs to this fake-TCP instance.
/// Non-matching packets MUST be reinjected unchanged.
pub fn windivert_should_accept(
    pkt: &TcpPacket,
    local: SocketAddr,
    remotes: &[SocketAddr],
    is_server: bool,
) -> bool {
    if pkt.ipv6 != local.is_ipv6() {
        return false;
    }
    if local.port() != 0 && pkt.dst.port() != local.port() {
        return false;
    }
    if !local.ip().is_unspecified() && pkt.dst.ip() != local.ip() {
        return false;
    }
    if !is_server && !remotes.is_empty() {
        return remotes.iter().any(|r| {
            r.port() == pkt.src.port() && (r.ip().is_unspecified() || r.ip() == pkt.src.ip())
        });
    }
    true
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn encode(pkt: &TcpPacket) -> Vec<u8> {
    let padded_opt_len = (pkt.options.len() + 3) & !3;
    let mut tcp = Vec::with_capacity(20 + padded_opt_len + pkt.payload.len());
    tcp.extend_from_slice(&pkt.src.port().to_be_bytes());
    tcp.extend_from_slice(&pkt.dst.port().to_be_bytes());
    tcp.extend_from_slice(&pkt.seq.to_be_bytes());
    tcp.extend_from_slice(&pkt.ack.to_be_bytes());
    let off = ((20 + padded_opt_len) / 4) as u8;
    tcp.push(off << 4);
    tcp.push(pkt.flags);
    tcp.extend_from_slice(&pkt.window.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&pkt.options);
    while tcp.len() < 20 + padded_opt_len {
        tcp.push(0);
    }
    tcp.extend_from_slice(&pkt.payload);
    match (pkt.src.ip(), pkt.dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut pseudo = Vec::with_capacity(12 + tcp.len());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(&tcp);
            let csum = checksum(&pseudo);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            let mut ip = Vec::with_capacity(20 + tcp.len());
            ip.extend_from_slice(&[0x45, 0]);
            ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
            ip.extend_from_slice(&pkt.ip_id.to_be_bytes());
            ip.extend_from_slice(&(if pkt.df { 0x4000u16 } else { 0 }).to_be_bytes());
            ip.push(pkt.ttl);
            ip.push(6);
            ip.extend_from_slice(&0u16.to_be_bytes());
            ip.extend_from_slice(&src.octets());
            ip.extend_from_slice(&dst.octets());
            let ipc = checksum(&ip);
            ip[10..12].copy_from_slice(&ipc.to_be_bytes());
            ip.extend_from_slice(&tcp);
            ip
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut pseudo = Vec::with_capacity(40 + tcp.len());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
            pseudo.extend_from_slice(&tcp);
            let csum = checksum(&pseudo);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            let mut ip = Vec::with_capacity(40 + tcp.len());
            ip.extend_from_slice(&[0x60, 0, 0, 0]);
            ip.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            ip.push(6);
            ip.push(pkt.ttl);
            ip.extend_from_slice(&src.octets());
            ip.extend_from_slice(&dst.octets());
            ip.extend_from_slice(&tcp);
            ip
        }
        _ => tcp,
    }
}

/// Linux IPv6 raw sockets deliver the TCP segment without the IPv6 header.
/// Rebuild a header so `decode` can recover addresses and ports.
pub fn rebuild_ipv6_datagram(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    hop_limit: u8,
    segment: &[u8],
) -> Vec<u8> {
    let mut ip = Vec::with_capacity(40 + segment.len());
    ip.extend_from_slice(&[0x60, 0, 0, 0]);
    ip.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    ip.push(6);
    ip.push(hop_limit);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(segment);
    ip
}

#[cfg(target_os = "linux")]
fn recv_linux_ipv6_tcp(fd: i32, buf: &mut [u8], local: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    // CMSG_FIRSTHDR requires storage aligned for libc::cmsghdr.
    let mut control = [0u64; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr as *mut _ as *mut _;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut _;
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if n < 20 || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short or truncated ipv6 tcp segment",
        ));
    }
    let src = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
    let mut dst = match local.ip() {
        std::net::IpAddr::V6(ip) => ip,
        std::net::IpAddr::V4(_) => std::net::Ipv6Addr::UNSPECIFIED,
    };
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = &*cmsg;
            if hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == libc::IPV6_PKTINFO {
                let info =
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo);
                dst = std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(rebuild_ipv6_datagram(src, dst, 64, &buf[..n as usize]))
}

pub fn decode(raw: &[u8]) -> Result<TcpPacket, &'static str> {
    if raw.is_empty() {
        return Err("empty");
    }
    let (ipv6, hdr, src, dst, ttl, df, ip_id) = if raw[0] >> 4 == 4 {
        if raw.len() < 20 {
            return Err("short ipv4");
        }
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        if ihl < 20 || raw.len() < ihl {
            return Err("short ipv4");
        }
        let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
        let ip_id = u16::from_be_bytes([raw[4], raw[5]]);
        (
            false,
            ihl,
            IpAddr::V4(src),
            IpAddr::V4(dst),
            raw[8],
            raw[6] & 0x40 != 0,
            ip_id,
        )
    } else if raw[0] >> 4 == 6 {
        if raw.len() < 40 {
            return Err("short ipv6");
        }
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&raw[8..24]);
        d.copy_from_slice(&raw[24..40]);
        (
            true,
            40,
            IpAddr::V6(Ipv6Addr::from(s)),
            IpAddr::V6(Ipv6Addr::from(d)),
            raw[7],
            true,
            0,
        )
    } else {
        return Err("not ip");
    };
    let tcp = raw.get(hdr..).ok_or("short tcp")?;
    if tcp.len() < 20 {
        return Err("short tcp");
    }
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
    let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
    let off = ((tcp[12] >> 4) as usize) * 4;
    if off < 20 || tcp.len() < off {
        return Err("bad tcp offset");
    }
    Ok(TcpPacket {
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        seq,
        ack,
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        ttl,
        df,
        ip_id,
        options: tcp[20..off].to_vec(),
        payload: tcp[off..].to_vec(),
        ipv6,
    })
}

pub fn option_layout(opts: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => {
                out.push("nop");
                i += 1;
            }
            2 if i + 3 < opts.len() => {
                out.push("mss");
                i += 4;
            }
            3 if i + 2 < opts.len() => {
                out.push("ws");
                i += 3;
            }
            4 => {
                out.push("sok");
                i += 2;
            }
            8 if i + 9 < opts.len() => {
                out.push("ts");
                i += 10;
            }
            _ => break,
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    SynSent,
    SynRecv,
    Established,
    FinWait1,
    LastAck,
}

struct Conn {
    state: State,
    snd_nxt: u32,
    rcv_nxt: u32,
    ts_recent: u32,
    ip_id: u16,
    current_window: u16,
    peer_mss: Option<u16>,
    consecutive_full_segments: u32,
    challenge_ack_window_start: std::time::Instant,
    challenge_acks_sent: u32,
    created: std::time::Instant,
    closing_since: Option<std::time::Instant>,
    pending_fin_seq: Option<u32>,
    local: SocketAddr,
    generation: u64,
}

impl Conn {
    fn new(
        state: State,
        snd_nxt: u32,
        rcv_nxt: u32,
        ts_recent: u32,
        stack: TcpStackProfile,
        local: SocketAddr,
    ) -> Self {
        let now = std::time::Instant::now();
        Self {
            state,
            snd_nxt,
            rcv_nxt,
            ts_recent,
            ip_id: rand::random::<u16>() | 1,
            current_window: stack.initial_window,
            peer_mss: None,
            consecutive_full_segments: 0,
            challenge_ack_window_start: now,
            challenge_acks_sent: 0,
            created: now,
            closing_since: None,
            pending_fin_seq: None,
            local,
            generation: 0,
        }
    }

    fn enter_closing(&mut self, state: State) {
        self.state = state;
        if self.closing_since.is_none() {
            self.closing_since = Some(std::time::Instant::now());
        }
    }

    fn next_ip_id(&mut self, is_synack: bool, stack: TcpStackProfile) -> u16 {
        if is_synack && stack.synack_zero_ip_id {
            return 0;
        }
        self.ip_id = self.ip_id.wrapping_add(1);
        if self.ip_id == 0 {
            self.ip_id = 1;
        }
        self.ip_id
    }

    fn next_window(&mut self, stack: TcpStackProfile, backlog: usize) -> u16 {
        let base = i32::from(stack.initial_window);
        let pressure = (backlog as i32).min(64) * 256;
        let jitter = (i32::from(rand::random::<u8>()) - 128) * 2;
        let target = (base - pressure + jitter).clamp(4096, 65535);
        let cur = i32::from(self.current_window);
        let delta = (target - cur).clamp(-512, 512);
        let mut next = (cur + delta).clamp(4096, 65535) as u16;
        if next == self.current_window {
            next = if next > 4096 + 64 {
                next - 64
            } else {
                next + 64
            };
        }
        self.current_window = next;
        next
    }

    fn allow_challenge_ack(&mut self) -> bool {
        let now = std::time::Instant::now();
        if now.duration_since(self.challenge_ack_window_start) >= std::time::Duration::from_secs(1)
        {
            self.challenge_ack_window_start = now;
            self.challenge_acks_sent = 0;
        }
        if self.challenge_acks_sent >= CHALLENGE_ACK_MAX_PER_SEC {
            false
        } else {
            self.challenge_acks_sent += 1;
            true
        }
    }
}

const MAX_HALF_OPEN: usize = 64;
const HALF_OPEN_TTL: std::time::Duration = std::time::Duration::from_secs(10);

pub struct FakeTcp {
    local: SocketAddr,
    stack: TcpStackProfile,
    is_raw: bool,
    _port_guard: Option<socket2::Socket>,
    conns: Mutex<HashMap<SocketAddr, Conn>>,
    close_lock: Mutex<()>,
    min_peer_mss: AtomicU16,
    wire: Wire,
    inbox: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    closed: std::sync::Mutex<Vec<CloseEvent>>,
    deferred_close: std::sync::Mutex<Vec<CloseEvent>>,
    close_notify: tokio::sync::Notify,
    next_generation: AtomicU64,
    #[cfg(test)]
    fail_sends: AtomicBool,
}

enum Wire {
    Udp(Arc<UdpSocket>),
    Raw(RawIo),
}

struct RawIo {
    #[cfg(target_os = "linux")]
    fd: i32,
    #[cfg(target_os = "linux")]
    ipv6: bool,
    #[cfg(target_os = "linux")]
    local: SocketAddr,
    #[cfg(windows)]
    handle: isize,
    #[cfg(windows)]
    local: SocketAddr,
    #[cfg(windows)]
    remotes: Vec<SocketAddr>,
    #[cfg(windows)]
    is_server: bool,
    shutdown: Arc<AtomicBool>,
    worker: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for RawIo {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let _ = windivert_shutdown(self.handle);
        }
        if let Ok(mut worker) = self.worker.lock() {
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::close(self.fd);
        }
        #[cfg(windows)]
        {
            let _ = windivert_close(self.handle);
        }
    }
}

impl Drop for FakeTcp {
    fn drop(&mut self) {
        self.inbox.get_mut().close();
    }
}

impl FakeTcp {
    pub async fn bind(local: SocketAddr, remotes: Vec<SocketAddr>) -> Result<Self, String> {
        Self::bind_with_options(local, remotes, TcpStackProfile::linux(), false).await
    }

    pub async fn bind_with_options(
        local: SocketAddr,
        remotes: Vec<SocketAddr>,
        stack: TcpStackProfile,
        is_server: bool,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel(512);
        let mut port_guard = None;
        let (wire, bound_local, is_raw) = if raw_available() {
            let effective_local = if local.port() == 0 {
                let (assigned, guard) = allocate_ephemeral_port(local)?;
                port_guard = Some(guard);
                assigned
            } else {
                local
            };
            let raw = RawIo::open(effective_local, &remotes, is_server)?;
            raw.spawn_recv(tx.clone())?;
            (Wire::Raw(raw), effective_local, true)
        } else {
            let sock = Arc::new(
                crate::iface::bind_udp_socket(local)
                    .await
                    .map_err(|e| format!("faketcp bind {local}: {e}"))?,
            );
            let bound = sock.local_addr().unwrap_or(local);
            let sock2 = sock.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 65535];
                loop {
                    let received = tokio::select! {
                        _ = tx.closed() => break,
                        result = sock2.recv_from(&mut buf) => result,
                    };
                    match received {
                        Ok((n, peer)) => {
                            if tx.send((peer, buf[..n].to_vec())).await.is_err() {
                                break;
                            }
                        }
                        // Windows reports ICMP port-unreachable as WSAECONNRESET on the
                        // next unconnected UDP recv. That must not stop the receive loop.
                        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => continue,
                        Err(_) => break,
                    }
                }
            });
            (Wire::Udp(sock), bound, false)
        };
        Ok(Self {
            local: bound_local,
            stack,
            is_raw,
            _port_guard: port_guard,
            conns: Mutex::new(HashMap::new()),
            close_lock: Mutex::new(()),
            min_peer_mss: AtomicU16::new(0),
            wire,
            inbox: Mutex::new(rx),
            closed: std::sync::Mutex::new(Vec::new()),
            deferred_close: std::sync::Mutex::new(Vec::new()),
            close_notify: tokio::sync::Notify::new(),
            next_generation: AtomicU64::new(1),
            #[cfg(test)]
            fail_sends: AtomicBool::new(false),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn is_raw(&self) -> bool {
        self.is_raw
    }

    pub fn stack(&self) -> TcpStackProfile {
        self.stack
    }

    pub fn learned_peer_mss(&self) -> Option<u16> {
        let v = self.min_peer_mss.load(Ordering::Relaxed);
        if v == 0 {
            None
        } else {
            Some(v)
        }
    }

    pub async fn peer_mss(&self, remote: SocketAddr) -> Option<u16> {
        self.conns
            .lock()
            .await
            .get(&remote)
            .and_then(|c| c.peer_mss)
    }

    fn record_peer_mss(&self, mss: u16) {
        let mut cur = self.min_peer_mss.load(Ordering::Relaxed);
        while cur == 0 || mss < cur {
            match self.min_peer_mss.compare_exchange_weak(
                cur,
                mss,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    pub async fn connect(&self, remote: SocketAddr) -> Result<(), String> {
        let seq = rand::random::<u32>() | 1;
        let ts = now_ts();
        let mss = if remote.is_ipv6() {
            DEFAULT_MSS_V6
        } else {
            DEFAULT_MSS_V4
        };
        let src = resolve_local_source(self.local, remote)?;
        let mut conn = Conn::new(State::SynSent, seq.wrapping_add(1), 0, 0, self.stack, src);
        conn.generation = self.alloc_generation();
        let ip_id = conn.next_ip_id(false, self.stack);
        let window = conn.current_window;
        let pkt = TcpPacket {
            src,
            dst: remote,
            seq,
            ack: 0,
            flags: TCP_SYN,
            window,
            ttl: self.stack.ttl,
            df: self.stack.df,
            ip_id,
            options: syn_options_for_stack(self.stack, mss, ts),
            payload: Vec::new(),
            ipv6: remote.is_ipv6(),
        };
        self.conns.lock().await.insert(remote, conn);
        self.send_raw(&encode(&pkt), remote).await
    }

    pub async fn wait_established(&self, remote: SocketAddr) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if self
                .conns
                .lock()
                .await
                .get(&remote)
                .is_some_and(|c| c.state == State::Established)
            {
                return Ok(());
            }
            tokio::select! {
                _ = self.recv_frame() => {}
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
        }
        Err("fake-tcp handshake timed out".into())
    }

    fn alloc_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn conn_generation(&self, peer: SocketAddr) -> Option<u64> {
        self.conns
            .lock()
            .await
            .get(&peer)
            .map(|conn| conn.generation)
    }

    pub async fn close_conn_if_generation(
        &self,
        peer: SocketAddr,
        expected_gen: u64,
    ) -> Result<(), String> {
        self.close_conn_inner(peer, Some(expected_gen)).await
    }

    pub async fn send_frame_if_generation(
        &self,
        peer: SocketAddr,
        expected_gen: u64,
        frame: &[u8],
    ) -> std::io::Result<()> {
        let mut conns = self.conns.lock().await;
        let Some(conn) = conns.get_mut(&peer) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "no fake-tcp conn",
            ));
        };
        if conn.generation != expected_gen {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "stale fake-tcp generation",
            ));
        }
        if conn.state != State::Established {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "fake-tcp not established",
            ));
        }
        self.send_frame_locked(conns, peer, frame)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }

    pub async fn send_frame(&self, remote: SocketAddr, frame: &[u8]) -> Result<(), String> {
        let conns = self.conns.lock().await;
        self.send_frame_locked(conns, remote, frame).await
    }

    async fn send_frame_locked(
        &self,
        mut conns: tokio::sync::MutexGuard<'_, HashMap<SocketAddr, Conn>>,
        remote: SocketAddr,
        frame: &[u8],
    ) -> Result<(), String> {
        let conn = conns.get_mut(&remote).ok_or("no fake-tcp conn")?;
        if conn.state != State::Established {
            return Err("fake-tcp not established".into());
        }
        let ts = now_ts();
        let default_mss = if remote.is_ipv6() {
            DEFAULT_MSS_V6
        } else {
            DEFAULT_MSS_V4
        };
        let eff_mss = conn.peer_mss.unwrap_or(default_mss);
        let psh = should_set_psh(frame.len(), eff_mss, conn.consecutive_full_segments);
        if psh {
            conn.consecutive_full_segments = 0;
        } else {
            conn.consecutive_full_segments = conn.consecutive_full_segments.saturating_add(1);
        }
        let flags = if psh { TCP_ACK | TCP_PSH } else { TCP_ACK };
        let ip_id = conn.next_ip_id(false, self.stack);
        let window = conn.next_window(self.stack, 0);
        let src = conn.local;
        if conn.pending_fin_seq.is_some() {
            conn.pending_fin_seq = None;
        }
        let pkt = TcpPacket {
            src,
            dst: remote,
            seq: conn.snd_nxt,
            ack: conn.rcv_nxt,
            flags,
            window,
            ttl: self.stack.ttl,
            df: self.stack.df,
            ip_id,
            options: established_options_for_stack(self.stack, ts, conn.ts_recent),
            payload: frame.to_vec(),
            ipv6: remote.is_ipv6(),
        };
        conn.snd_nxt = conn.snd_nxt.wrapping_add(frame.len() as u32);
        drop(conns);
        self.send_raw(&encode(&pkt), remote).await
    }

    /// Initiate a graceful FIN|ACK teardown with `remote`.
    pub async fn close_conn(&self, remote: SocketAddr) -> Result<(), String> {
        self.close_conn_inner(remote, None).await
    }

    async fn close_conn_inner(
        &self,
        remote: SocketAddr,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        // Serialize FIN retries across the send without blocking the receive loop.
        let _closing = self.close_lock.lock().await;
        let (pkt, fin_seq) = {
            let mut conns = self.conns.lock().await;
            let Some(conn) = conns.get_mut(&remote) else {
                return Ok(());
            };
            if expected_gen.is_some_and(|generation| conn.generation != generation) {
                return Ok(());
            }
            if conn.state != State::Established && conn.pending_fin_seq.is_none() {
                return Ok(());
            }
            let fin_seq = conn.pending_fin_seq.unwrap_or(conn.snd_nxt);
            // Reserve the FIN sequence and leave Established before the send await
            // so a concurrent send_frame cannot consume the same sequence number.
            conn.pending_fin_seq = Some(fin_seq);
            if conn.state == State::Established {
                conn.enter_closing(State::FinWait1);
            }
            let ip_id = conn.next_ip_id(false, self.stack);
            let window = conn.next_window(self.stack, 0);
            let src = conn.local;
            let pkt = TcpPacket {
                src,
                dst: remote,
                seq: fin_seq,
                ack: conn.rcv_nxt,
                flags: TCP_FIN | TCP_ACK,
                window,
                ttl: self.stack.ttl,
                df: self.stack.df,
                ip_id,
                options: established_options_for_stack(self.stack, now_ts(), conn.ts_recent),
                payload: Vec::new(),
                ipv6: remote.is_ipv6(),
            };
            (pkt, fin_seq)
        };
        match self.send_raw(&encode(&pkt), remote).await {
            Ok(()) => {
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&remote) {
                    if conn.pending_fin_seq == Some(fin_seq) {
                        if conn.snd_nxt == fin_seq {
                            conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                        }
                        conn.pending_fin_seq = None;
                    }
                }
                Ok(())
            }
            Err(err) => {
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&remote) {
                    if conn.state == State::FinWait1 && conn.pending_fin_seq == Some(fin_seq) {
                        conn.state = State::Established;
                        conn.closing_since = None;
                    }
                }
                Err(err)
            }
        }
    }

    /// Gracefully send FIN|ACK to all established peers.
    pub async fn close_all(&self) {
        let peers: Vec<SocketAddr> = self.conns.lock().await.keys().copied().collect();
        for peer in peers {
            let _ = self.close_conn(peer).await;
        }
    }

    fn note_closed(&self, peer: SocketAddr, generation: u64, reason: CloseReason) {
        if let Ok(mut closed) = self.closed.lock() {
            if let Some(existing) = closed
                .iter_mut()
                .find(|event| event.peer == peer && event.generation == generation)
            {
                existing.reason = existing.reason.stronger(reason);
            } else {
                closed.push(CloseEvent {
                    peer,
                    generation,
                    reason,
                });
            }
        }
        self.close_notify.notify_one();
    }

    pub fn take_closed(&self) -> Vec<SocketAddr> {
        self.take_closed_with_reason()
            .into_iter()
            .map(|event| event.peer)
            .collect()
    }

    pub fn take_closed_with_reason(&self) -> Vec<CloseEvent> {
        self.closed
            .lock()
            .map(|mut closed| closed.drain(..).collect())
            .unwrap_or_default()
    }

    pub async fn wait_closed(&self) {
        self.close_notify.notified().await;
    }

    fn defer_close(&self, peer: SocketAddr, generation: u64, reason: CloseReason) {
        if let Ok(mut deferred) = self.deferred_close.lock() {
            if let Some(existing) = deferred
                .iter_mut()
                .find(|event| event.peer == peer && event.generation == generation)
            {
                existing.reason = existing.reason.stronger(reason);
            } else {
                deferred.push(CloseEvent {
                    peer,
                    generation,
                    reason,
                });
            }
        }
    }

    fn flush_deferred_closes(&self) {
        let pending = self
            .deferred_close
            .lock()
            .map(|mut deferred| deferred.drain(..).collect::<Vec<_>>())
            .unwrap_or_default();
        for event in pending {
            self.note_closed(event.peer, event.generation, event.reason);
        }
    }

    pub async fn recv_frame(&self) -> Result<(SocketAddr, Vec<u8>), String> {
        self.flush_deferred_closes();
        loop {
            let (peer, raw) = self
                .inbox
                .lock()
                .await
                .recv()
                .await
                .ok_or("faketcp closed")?;
            let pkt = match decode(&raw) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if self.local.port() != 0 && pkt.dst.port() != self.local.port() {
                continue;
            }
            self.expire_half_open().await;

            // RFC 5961 §3.2 strict RST validation
            if pkt.flags & TCP_RST != 0 {
                let mut challenge_pkt = None;
                let mut rst_closed = None;
                {
                    let mut conns = self.conns.lock().await;
                    if let Some(conn) = conns.get_mut(&pkt.src) {
                        if conn.state == State::SynSent {
                            let accept_rst = pkt.flags & TCP_ACK != 0 && pkt.ack == conn.snd_nxt;
                            if accept_rst {
                                let generation = conn.generation;
                                conns.remove(&pkt.src);
                                drop(conns);
                                self.note_closed(pkt.src, generation, CloseReason::Rst);
                            }
                            continue;
                        }
                        let wnd = u32::from(conn.current_window) << self.stack.window_scale;
                        match validate_rst_rfc5961(pkt.seq, conn.rcv_nxt, wnd) {
                            RstAction::Accept => {
                                rst_closed = Some(conn.generation);
                                conns.remove(&pkt.src);
                            }
                            RstAction::ChallengeAck => {
                                if conn.allow_challenge_ack() {
                                    let ip_id = conn.next_ip_id(false, self.stack);
                                    let window = conn.next_window(self.stack, 0);
                                    challenge_pkt = Some(TcpPacket {
                                        src: conn.local,
                                        dst: pkt.src,
                                        seq: conn.snd_nxt,
                                        ack: conn.rcv_nxt,
                                        flags: TCP_ACK,
                                        window,
                                        ttl: self.stack.ttl,
                                        df: self.stack.df,
                                        ip_id,
                                        options: established_options_for_stack(
                                            self.stack,
                                            now_ts(),
                                            conn.ts_recent,
                                        ),
                                        payload: Vec::new(),
                                        ipv6: pkt.ipv6,
                                    });
                                }
                            }
                            RstAction::Drop => {}
                        }
                    }
                }
                if let Some(generation) = rst_closed {
                    self.note_closed(pkt.src, generation, CloseReason::Rst);
                }
                if let Some(ack) = challenge_pkt {
                    let _ = self.send_raw(&encode(&ack), pkt.src).await;
                }
                continue;
            }

            if pkt.flags & TCP_SYN != 0 && pkt.flags & TCP_ACK == 0 {
                let ts = now_ts();
                let seq = rand::random::<u32>() | 1;
                let reply_src = self.reply_source(pkt.dst);
                let mss = if pkt.ipv6 {
                    DEFAULT_MSS_V6
                } else {
                    DEFAULT_MSS_V4
                };
                let learned_mss = extract_mss(&pkt.options).map(|m| clamp_peer_mss(m, pkt.ipv6));
                if let Some(m) = learned_mss {
                    self.record_peer_mss(m);
                }
                let synack = {
                    let mut conns = self.conns.lock().await;
                    if conns.len() >= MAX_HALF_OPEN && !conns.contains_key(&pkt.src) {
                        continue;
                    }
                    let mut conn = Conn::new(
                        State::SynRecv,
                        seq.wrapping_add(1),
                        pkt.seq.wrapping_add(1),
                        extract_ts(&pkt.options),
                        self.stack,
                        reply_src,
                    );
                    conn.peer_mss = learned_mss;
                    conn.generation = self.alloc_generation();
                    let ip_id = conn.next_ip_id(true, self.stack);
                    let window = conn.current_window;
                    if let Some(old) = conns.insert(pkt.src, conn) {
                        // A new SYN can replace a peer before its final ACK arrives.
                        self.note_closed(pkt.src, old.generation, CloseReason::Replaced);
                    }
                    TcpPacket {
                        src: reply_src,
                        dst: pkt.src,
                        seq,
                        ack: pkt.seq.wrapping_add(1),
                        flags: TCP_SYN | TCP_ACK,
                        window,
                        ttl: self.stack.ttl,
                        df: self.stack.df,
                        ip_id,
                        options: synack_options_for_stack(
                            self.stack,
                            mss,
                            ts,
                            extract_ts(&pkt.options),
                        ),
                        payload: Vec::new(),
                        ipv6: pkt.ipv6,
                    }
                };
                let _ = self.send_raw(&encode(&synack), pkt.src).await;
                continue;
            }

            if pkt.flags & TCP_SYN != 0 && pkt.flags & TCP_ACK != 0 {
                let learned_mss = extract_mss(&pkt.options).map(|m| clamp_peer_mss(m, pkt.ipv6));
                if let Some(m) = learned_mss {
                    self.record_peer_mss(m);
                }
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&pkt.src) {
                    conn.state = State::Established;
                    conn.rcv_nxt = pkt.seq.wrapping_add(1);
                    conn.ts_recent = extract_ts(&pkt.options);
                    if learned_mss.is_some() {
                        conn.peer_mss = learned_mss;
                    }
                    let ip_id = conn.next_ip_id(false, self.stack);
                    let window = conn.next_window(self.stack, 0);
                    let ack = TcpPacket {
                        src: conn.local,
                        dst: pkt.src,
                        seq: conn.snd_nxt,
                        ack: conn.rcv_nxt,
                        flags: TCP_ACK,
                        window,
                        ttl: self.stack.ttl,
                        df: self.stack.df,
                        ip_id,
                        options: established_options_for_stack(
                            self.stack,
                            now_ts(),
                            conn.ts_recent,
                        ),
                        payload: Vec::new(),
                        ipv6: pkt.ipv6,
                    };
                    drop(conns);
                    let _ = self.send_raw(&encode(&ack), pkt.src).await;
                }
                continue;
            }

            // Graceful FIN four-way teardown
            if pkt.flags & TCP_FIN != 0 {
                let mut replies: Vec<TcpPacket> = Vec::new();
                let mut delivered: Option<(SocketAddr, Vec<u8>)> = None;
                let mut pending_passive_fin: Option<(SocketAddr, TcpPacket, u32, u64)> = None;
                let mut closed_peer: Option<(SocketAddr, u64)> = None;
                {
                    let mut conns = self.conns.lock().await;
                    if let Some(conn) = conns.get_mut(&pkt.src) {
                        if conn.state == State::SynSent {
                            continue;
                        }
                        let wnd = u32::from(conn.current_window) << self.stack.window_scale;
                        match classify_fin_seq(pkt.seq, conn.rcv_nxt, wnd) {
                            FinSeqAction::Drop => {}
                            FinSeqAction::Wait => {
                                let ack_ip_id = conn.next_ip_id(false, self.stack);
                                let ack_wnd = conn.next_window(self.stack, 0);
                                replies.push(TcpPacket {
                                    src: conn.local,
                                    dst: pkt.src,
                                    seq: conn.snd_nxt,
                                    ack: conn.rcv_nxt,
                                    flags: TCP_ACK,
                                    window: ack_wnd,
                                    ttl: self.stack.ttl,
                                    df: self.stack.df,
                                    ip_id: ack_ip_id,
                                    options: established_options_for_stack(
                                        self.stack,
                                        now_ts(),
                                        conn.ts_recent,
                                    ),
                                    payload: Vec::new(),
                                    ipv6: pkt.ipv6,
                                });
                            }
                            FinSeqAction::Accept => {
                                let ts = extract_ts(&pkt.options);
                                if ts != 0 {
                                    conn.ts_recent = ts;
                                }
                                let payload_len = pkt.payload.len() as u32;
                                conn.rcv_nxt = pkt.seq.wrapping_add(payload_len).wrapping_add(1);
                                if !pkt.payload.is_empty() {
                                    delivered = Some((pkt.src, pkt.payload.clone()));
                                }
                                let ack_ip_id = conn.next_ip_id(false, self.stack);
                                let ack_wnd = conn.next_window(self.stack, 0);
                                replies.push(TcpPacket {
                                    src: conn.local,
                                    dst: pkt.src,
                                    seq: conn.snd_nxt,
                                    ack: conn.rcv_nxt,
                                    flags: TCP_ACK,
                                    window: ack_wnd,
                                    ttl: self.stack.ttl,
                                    df: self.stack.df,
                                    ip_id: ack_ip_id,
                                    options: established_options_for_stack(
                                        self.stack,
                                        now_ts(),
                                        conn.ts_recent,
                                    ),
                                    payload: Vec::new(),
                                    ipv6: pkt.ipv6,
                                });
                                match conn.state {
                                    State::Established | State::SynRecv => {
                                        let fin_seq = conn.pending_fin_seq.unwrap_or(conn.snd_nxt);
                                        // Record closing intent before any await so a concurrent
                                        // send_frame cannot consume this FIN sequence number.
                                        conn.pending_fin_seq = Some(fin_seq);
                                        conn.enter_closing(State::LastAck);
                                        let fin_ip_id = conn.next_ip_id(false, self.stack);
                                        let fin_wnd = conn.next_window(self.stack, 0);
                                        pending_passive_fin = Some((
                                            pkt.src,
                                            TcpPacket {
                                                src: conn.local,
                                                dst: pkt.src,
                                                seq: fin_seq,
                                                ack: conn.rcv_nxt,
                                                flags: TCP_FIN | TCP_ACK,
                                                window: fin_wnd,
                                                ttl: self.stack.ttl,
                                                df: self.stack.df,
                                                ip_id: fin_ip_id,
                                                options: established_options_for_stack(
                                                    self.stack,
                                                    now_ts(),
                                                    conn.ts_recent,
                                                ),
                                                payload: Vec::new(),
                                                ipv6: pkt.ipv6,
                                            },
                                            fin_seq,
                                            conn.generation,
                                        ));
                                    }
                                    State::FinWait1 | State::LastAck | State::SynSent => {
                                        conn.pending_fin_seq = None;
                                        let generation = conn.generation;
                                        conns.remove(&pkt.src);
                                        closed_peer = Some((pkt.src, generation));
                                    }
                                }
                            }
                        }
                    }
                }
                for r in replies {
                    let _ = self.send_raw(&encode(&r), pkt.src).await;
                }
                if let Some((peer, fin_pkt, fin_seq, generation)) = pending_passive_fin {
                    // Retire the application route even if the final ACK never arrives.
                    closed_peer = Some((peer, generation));
                    let same_generation = self
                        .conns
                        .lock()
                        .await
                        .get(&peer)
                        .is_some_and(|conn| conn.generation == generation);
                    // A failed send leaves the original reservation available for retry.
                    if same_generation && self.send_raw(&encode(&fin_pkt), peer).await.is_ok() {
                        let mut conns = self.conns.lock().await;
                        if let Some(conn) = conns.get_mut(&peer) {
                            if conn.generation == generation
                                && conn.pending_fin_seq == Some(fin_seq)
                            {
                                if conn.snd_nxt == fin_seq {
                                    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                                }
                                conn.pending_fin_seq = None;
                            }
                        }
                    }
                }
                if let Some(item) = delivered {
                    // Deliver the FIN payload before retiring the application route.
                    if let Some((peer, generation)) = closed_peer {
                        self.defer_close(peer, generation, CloseReason::Fin);
                    }
                    return Ok(item);
                }
                if let Some((peer, generation)) = closed_peer {
                    self.note_closed(peer, generation, CloseReason::Fin);
                }
                continue;
            }

            if pkt.flags & TCP_ACK != 0 {
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&pkt.src) {
                    if conn.state == State::LastAck && pkt.ack == conn.snd_nxt {
                        let generation = conn.generation;
                        conns.remove(&pkt.src);
                        drop(conns);
                        self.note_closed(pkt.src, generation, CloseReason::Fin);
                        continue;
                    }
                    if conn.state == State::SynRecv {
                        conn.state = State::Established;
                    }
                    let ts = extract_ts(&pkt.options);
                    if ts != 0 {
                        conn.ts_recent = ts;
                    }
                    if !pkt.payload.is_empty() {
                        let wnd = u32::from(conn.current_window) << self.stack.window_scale;
                        conn.rcv_nxt =
                            advance_rcv_nxt(conn.rcv_nxt, pkt.seq, pkt.payload.len() as u32, wnd);
                        let payload = pkt.payload.clone();
                        let src = pkt.src;
                        drop(conns);
                        return Ok((src, payload));
                    }
                }
            }
            let _ = peer;
        }
    }

    fn reply_source(&self, dst: SocketAddr) -> SocketAddr {
        if self.local.ip().is_unspecified() {
            SocketAddr::new(dst.ip(), self.local.port())
        } else {
            self.local
        }
    }

    async fn expire_half_open(&self) {
        let mut expired = Vec::new();
        {
            let mut conns = self.conns.lock().await;
            conns.retain(|peer, c| {
                let keep = match c.state {
                    State::Established => true,
                    State::SynSent | State::SynRecv => c.created.elapsed() < HALF_OPEN_TTL,
                    State::FinWait1 | State::LastAck => c
                        .closing_since
                        .map(|since| since.elapsed() < HALF_OPEN_TTL)
                        .unwrap_or(true),
                };
                if !keep {
                    expired.push((*peer, c.generation));
                }
                keep
            });
        }
        for (peer, generation) in expired {
            self.note_closed(peer, generation, CloseReason::Expired);
        }
    }

    async fn send_raw(&self, packet: &[u8], remote: SocketAddr) -> Result<(), String> {
        #[cfg(test)]
        if self.fail_sends.load(Ordering::SeqCst) {
            return Err("injected fake-tcp send failure".into());
        }
        match &self.wire {
            Wire::Udp(sock) => sock
                .send_to(packet, remote)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Wire::Raw(raw) => raw.send(packet, remote),
        }
    }
}

fn extract_ts(opts: &[u8]) -> u32 {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            8 if i + 9 < opts.len() => {
                return u32::from_be_bytes(opts[i + 2..i + 6].try_into().unwrap());
            }
            _ if i + 1 < opts.len() => {
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                i += len;
            }
            _ => break,
        }
    }
    0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FinSeqAction {
    Accept,
    Wait,
    Drop,
}

fn classify_fin_seq(seq: u32, rcv_nxt: u32, window: u32) -> FinSeqAction {
    if seq == rcv_nxt {
        FinSeqAction::Accept
    } else if seq.wrapping_sub(rcv_nxt) < window.max(1) {
        FinSeqAction::Wait
    } else {
        FinSeqAction::Drop
    }
}

/// Advance the receive high-water mark across an in-window datagram gap.
/// Fake-TCP never retransmits a lost outer sequence range, so a later in-window
/// payload must be allowed to move `rcv_nxt` forward. Stale or out-of-window
/// segments leave `rcv_nxt` unchanged.
fn advance_rcv_nxt(rcv_nxt: u32, seq: u32, payload_len: u32, window: u32) -> u32 {
    if payload_len == 0 {
        return rcv_nxt;
    }
    let window = window.max(1);
    if seq.wrapping_sub(rcv_nxt) >= window {
        return rcv_nxt;
    }
    let end = seq.wrapping_add(payload_len);
    let ahead = end.wrapping_sub(rcv_nxt);
    if ahead != 0 && ahead < (1 << 31) {
        end
    } else {
        rcv_nxt
    }
}

fn now_ts() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u32
}

pub fn raw_available() -> bool {
    if std::env::var_os("KAZE_FAKETCP_USERSPACE").is_some() {
        return false;
    }
    RawIo::probe()
}

impl RawIo {
    fn probe() -> bool {
        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
                return true;
            }
            false
        }
        #[cfg(windows)]
        {
            windivert_available()
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    }

    fn open(local: SocketAddr, remotes: &[SocketAddr], is_server: bool) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            let _ = (remotes, is_server);
            let ipv6 = local.is_ipv6();
            let fd = unsafe {
                libc::socket(
                    if ipv6 { libc::AF_INET6 } else { libc::AF_INET },
                    libc::SOCK_RAW,
                    libc::IPPROTO_TCP,
                )
            };
            if fd < 0 {
                return Err("raw socket requires CAP_NET_RAW".into());
            }
            if ipv6 {
                let on: i32 = 1;
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_RECVPKTINFO,
                        &on as *const _ as *const _,
                        4,
                    )
                };
                if rc < 0 {
                    unsafe { libc::close(fd) };
                    return Err("enable IPV6_RECVPKTINFO on raw socket".into());
                }
            }
            if let Err(e) = crate::iface::bind_raw_fd(fd, ipv6) {
                unsafe { libc::close(fd) };
                return Err(e);
            }
            Ok(Self {
                fd,
                ipv6,
                local,
                shutdown: Arc::new(AtomicBool::new(false)),
                worker: std::sync::Mutex::new(None),
            })
        }
        #[cfg(windows)]
        {
            let filter = build_windivert_filter(local, remotes, is_server);
            let handle = windivert_open(&filter)?;
            Ok(Self {
                handle,
                local,
                remotes: remotes.to_vec(),
                is_server,
                shutdown: Arc::new(AtomicBool::new(false)),
                worker: std::sync::Mutex::new(None),
            })
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (local, remotes, is_server);
            Err("raw fake-tcp is implemented for Linux and Windows".into())
        }
    }

    fn spawn_recv(&self, tx: mpsc::Sender<(SocketAddr, Vec<u8>)>) -> Result<(), String> {
        let shutdown = self.shutdown.clone();
        #[cfg(target_os = "linux")]
        {
            let fd = self.fd;
            let ipv6 = self.ipv6;
            let local = self.local;
            let handle = std::thread::spawn(move || {
                let mut buf = [0u8; 65535];
                loop {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ready = unsafe { libc::poll(&mut pfd, 1, 200) };
                    if ready < 0 {
                        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if err == libc::EINTR {
                            continue;
                        }
                        break;
                    }
                    if ready == 0 {
                        continue;
                    }
                    if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        break;
                    }
                    let raw = if ipv6 {
                        match recv_linux_ipv6_tcp(fd, &mut buf, local) {
                            Ok(packet) => packet,
                            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => continue,
                            Err(err)
                                if err.kind() == std::io::ErrorKind::Interrupted
                                    || err.kind() == std::io::ErrorKind::WouldBlock =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    } else {
                        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                        if n < 0 {
                            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            if err == libc::EINTR || err == libc::EAGAIN || err == libc::EWOULDBLOCK
                            {
                                continue;
                            }
                            break;
                        }
                        if n == 0 {
                            continue;
                        }
                        buf[..n as usize].to_vec()
                    };
                    if let Ok(pkt) = decode(&raw) {
                        if tx.blocking_send((pkt.src, raw)).is_err() {
                            break;
                        }
                    }
                }
            });
            *self
                .worker
                .lock()
                .map_err(|_| "raw receive worker lock poisoned".to_string())? = Some(handle);
        }
        #[cfg(windows)]
        {
            let handle = self.handle;
            let local = self.local;
            let remotes = self.remotes.clone();
            let is_server = self.is_server;
            let join = std::thread::spawn(move || {
                let mut buf = [0u8; 65535];
                loop {
                    if shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    match windivert_recv(handle, &mut buf) {
                        Ok((n, addr)) if n > 0 => match decode(&buf[..n]) {
                            Ok(pkt)
                                if windivert_should_accept(&pkt, local, &remotes, is_server) =>
                            {
                                if tx.blocking_send((pkt.src, buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            _ => {
                                let _ = windivert_reinject(handle, &buf[..n], &addr);
                            }
                        },
                        Ok(_) => continue,
                        Err(_) => {
                            if shutdown.load(Ordering::SeqCst) {
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                    }
                }
            });
            *self
                .worker
                .lock()
                .map_err(|_| "raw receive worker lock poisoned".to_string())? = Some(join);
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (tx, shutdown);
        }
        Ok(())
    }

    fn send(&self, packet: &[u8], remote: SocketAddr) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            if remote.is_ipv6() != self.ipv6 {
                return Err("raw socket address family mismatch".into());
            }
            if self.ipv6 {
                let send_fd =
                    unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_RAW) };
                if send_fd < 0 {
                    return Err("raw send socket".into());
                }
                let hdrincl: i32 = 1;
                unsafe {
                    libc::setsockopt(
                        send_fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_HDRINCL,
                        &hdrincl as *const _ as *const _,
                        4,
                    );
                }
                if let Err(e) = crate::iface::bind_raw_fd(send_fd, true) {
                    unsafe { libc::close(send_fd) };
                    return Err(e);
                }
                let IpAddr::V6(ip) = remote.ip() else {
                    unsafe { libc::close(send_fd) };
                    return Err("expected ipv6".into());
                };
                let addr = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as _,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    sin6_scope_id: 0,
                };
                let n = unsafe {
                    libc::sendto(
                        send_fd,
                        packet.as_ptr() as *const _,
                        packet.len(),
                        0,
                        &addr as *const _ as *const _,
                        std::mem::size_of_val(&addr) as _,
                    )
                };
                unsafe { libc::close(send_fd) };
                if n < 0 {
                    Err("raw send failed".into())
                } else {
                    Ok(())
                }
            } else {
                let send_fd =
                    unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
                if send_fd < 0 {
                    return Err("raw send socket".into());
                }
                let hdrincl: i32 = 1;
                unsafe {
                    libc::setsockopt(
                        send_fd,
                        libc::IPPROTO_IP,
                        libc::IP_HDRINCL,
                        &hdrincl as *const _ as *const _,
                        4,
                    );
                }
                if let Err(e) = crate::iface::bind_raw_fd(send_fd, false) {
                    unsafe { libc::close(send_fd) };
                    return Err(e);
                }
                let addr = libc::sockaddr_in {
                    sin_family: libc::AF_INET as _,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: match remote.ip() {
                            IpAddr::V4(ip) => u32::from_ne_bytes(ip.octets()),
                            _ => 0,
                        },
                    },
                    sin_zero: [0; 8],
                };
                let n = unsafe {
                    libc::sendto(
                        send_fd,
                        packet.as_ptr() as *const _,
                        packet.len(),
                        0,
                        &addr as *const _ as *const _,
                        std::mem::size_of_val(&addr) as _,
                    )
                };
                unsafe { libc::close(send_fd) };
                if n < 0 {
                    Err("raw send failed".into())
                } else {
                    Ok(())
                }
            }
        }
        #[cfg(windows)]
        {
            windivert_send(self.handle, packet, remote)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (packet, remote);
            Err("raw fake-tcp is implemented for Linux and Windows".into())
        }
    }
}

#[cfg(windows)]
fn windivert_available() -> bool {
    unsafe {
        let name = b"WinDivert.dll\0";
        !windows_sys::Win32::System::LibraryLoader::LoadLibraryA(name.as_ptr()).is_null()
    }
}

#[cfg(windows)]
fn windivert_module() -> Result<windows_sys::Win32::Foundation::HMODULE, String> {
    unsafe {
        let module =
            windows_sys::Win32::System::LibraryLoader::LoadLibraryA(b"WinDivert.dll\0".as_ptr());
        if module.is_null() {
            Err("WinDivert.dll is required for Windows fake-TCP".into())
        } else {
            Ok(module)
        }
    }
}

#[cfg(windows)]
fn windivert_open(filter: &str) -> Result<isize, String> {
    let c_filter = std::ffi::CString::new(filter)
        .map_err(|_| "invalid WinDivert filter string".to_string())?;
    unsafe {
        let module = windivert_module()?;
        type OpenFn = unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize;
        let open = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertOpen\0".as_ptr(),
        )
        .ok_or("WinDivertOpen missing")?;
        let open: OpenFn = std::mem::transmute(open);
        let handle = open(c_filter.as_ptr() as *const i8, 0, 0, 0);
        if handle == -1 {
            Err(format!("WinDivertOpen failed for filter: {filter}"))
        } else {
            Ok(handle)
        }
    }
}

#[cfg(windows)]
const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

#[cfg(windows)]
fn windivert_shutdown(handle: isize) -> Result<(), String> {
    unsafe {
        let module = windivert_module()?;
        type ShutdownFn = unsafe extern "system" fn(isize, u32) -> i32;
        let shutdown = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertShutdown\0".as_ptr(),
        )
        .ok_or("WinDivertShutdown missing")?;
        let shutdown: ShutdownFn = std::mem::transmute(shutdown);
        if shutdown(handle, WINDIVERT_SHUTDOWN_BOTH) == 0 {
            Err("WinDivertShutdown failed".into())
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn windivert_close(handle: isize) -> Result<(), String> {
    unsafe {
        let module = windivert_module()?;
        type CloseFn = unsafe extern "system" fn(isize) -> i32;
        let close = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertClose\0".as_ptr(),
        )
        .ok_or("WinDivertClose missing")?;
        let close: CloseFn = std::mem::transmute(close);
        if close(handle) == 0 {
            Err("WinDivertClose failed".into())
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn windivert_recv(handle: isize, buf: &mut [u8]) -> Result<(usize, [u8; 80]), String> {
    unsafe {
        let module = windivert_module()?;
        type RecvFn = unsafe extern "system" fn(isize, *mut u8, u32, *mut u32, *mut u8) -> i32;
        let recv = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertRecv\0".as_ptr(),
        )
        .ok_or("WinDivertRecv missing")?;
        let recv: RecvFn = std::mem::transmute(recv);
        let mut n = 0u32;
        let mut addr = [0u8; 80];
        let ok = recv(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut n,
            addr.as_mut_ptr(),
        );
        if ok == 0 {
            Err("WinDivertRecv failed".into())
        } else {
            Ok((n as usize, addr))
        }
    }
}

#[cfg(windows)]
fn windivert_reinject(handle: isize, packet: &[u8], addr: &[u8; 80]) -> Result<(), String> {
    unsafe {
        let module = windivert_module()?;
        type SendFn = unsafe extern "system" fn(isize, *const u8, u32, *mut u32, *const u8) -> i32;
        let send = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertSend\0".as_ptr(),
        )
        .ok_or("WinDivertSend missing")?;
        let send: SendFn = std::mem::transmute(send);
        let mut written = 0u32;
        let ok = send(
            handle,
            packet.as_ptr(),
            packet.len() as u32,
            &mut written,
            addr.as_ptr(),
        );
        if ok == 0 {
            Err("WinDivertSend reinject failed".into())
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn windivert_send(handle: isize, packet: &[u8], remote: SocketAddr) -> Result<(), String> {
    let _ = remote;
    let addr = [0u8; 80];
    windivert_reinject(handle, packet, &addr)
}

pub async fn bind_range(bind: &str, remotes: Vec<SocketAddr>) -> Result<Vec<Arc<FakeTcp>>, String> {
    let locals = crate::ports::resolve(bind).await?;
    let mut out = Vec::new();
    for local in locals {
        out.push(Arc::new(FakeTcp::bind(local, remotes.clone()).await?));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_silent_userspace_path_releases_socket() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let path = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let Wire::Udp(socket) = &path.wire else {
            panic!("expected userspace path")
        };
        let socket = Arc::downgrade(socket);
        tokio::task::yield_now().await;
        drop(path);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while socket.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("idle receive task retained its socket");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_recv_skips_short_datagrams_and_keeps_receiving() {
        use std::os::fd::AsRawFd;
        let socket = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let local = socket.local_addr().unwrap();
        let mut buf = [0u8; 64];
        for len in [0, 19, 65] {
            socket.send_to(&[0; 65][..len], local).unwrap();
            let err = recv_linux_ipv6_tcp(socket.as_raw_fd(), &mut buf, local).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }
        socket.send_to(&[1; 20], local).unwrap();
        let packet = recv_linux_ipv6_tcp(socket.as_raw_fd(), &mut buf, local).unwrap();
        assert_eq!(&packet[40..], &[1; 20]);
    }

    #[test]
    fn linux_syn_layout_matches_stack() {
        let opts = linux_syn_options(1460, 0x11111111, 7);
        assert_eq!(option_layout(&opts), vec!["mss", "sok", "ts", "nop", "ws"]);
        assert_eq!(opts.len() % 4, 0);
        let pkt = TcpPacket {
            src: "192.0.2.1:40000".parse().unwrap(),
            dst: "192.0.2.2:9000".parse().unwrap(),
            seq: 100,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 0x4242,
            options: opts,
            payload: Vec::new(),
            ipv6: false,
        };
        let raw = encode(&pkt);
        assert_eq!(raw[8], 64);
        assert_eq!(raw[6] & 0x40, 0x40);
        assert_eq!(u16::from_be_bytes([raw[4], raw[5]]), 0x4242);
        let decoded = decode(&raw).unwrap();
        assert_eq!(decoded.window, 64240);
        assert_eq!(decoded.seq, 100);
        assert_eq!(decoded.ip_id, 0x4242);
        assert_eq!(
            option_layout(&decoded.options),
            vec!["mss", "sok", "ts", "nop", "ws"]
        );
        let v6 = TcpPacket {
            src: "[2001:db8::1]:40000".parse().unwrap(),
            dst: "[2001:db8::2]:9000".parse().unwrap(),
            seq: 7,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 0,
            options: linux_syn_options(1440, 1, 7),
            payload: Vec::new(),
            ipv6: true,
        };
        let raw6 = encode(&v6);
        assert_eq!(raw6[0] >> 4, 6);
        assert_eq!(decode(&raw6).unwrap().seq, 7);
    }

    #[test]
    fn os_stack_option_layouts_ttl_wscale_and_alignment() {
        let win = TcpStackProfile::windows();
        assert_eq!(win.ttl, 128);
        assert_eq!(win.window_scale, 8);
        assert!(!win.timestamps);
        let win_syn = syn_options_for_stack(win, 1460, 0x12345678);
        assert_eq!(win_syn.len() % 4, 0);
        assert_eq!(
            option_layout(&win_syn),
            vec!["mss", "nop", "ws", "nop", "nop", "sok"]
        );
        assert!(established_options_for_stack(win, 1, 2).is_empty());

        let mac = TcpStackProfile::macos();
        assert_eq!(mac.ttl, 64);
        assert_eq!(mac.window_scale, 6);
        assert!(mac.timestamps);
        let mac_syn = syn_options_for_stack(mac, 1460, 0x12345678);
        assert_eq!(mac_syn.len() % 4, 0);
        assert_eq!(
            option_layout(&mac_syn),
            vec!["mss", "nop", "ws", "nop", "nop", "ts", "sok"]
        );
        assert_eq!(established_options_for_stack(mac, 1, 2).len(), 12);

        let lin = TcpStackProfile::linux();
        assert_eq!(lin.ttl, 64);
        assert_eq!(lin.window_scale, 7);
        assert!(lin.timestamps);
        assert!(lin.synack_zero_ip_id);
        let lin_syn = syn_options_for_stack(lin, 1460, 0x12345678);
        assert_eq!(lin_syn.len() % 4, 0);
        assert_eq!(
            option_layout(&lin_syn),
            vec!["mss", "sok", "ts", "nop", "ws"]
        );
    }

    #[test]
    fn ip_id_is_random_and_linux_synack_uses_zero() {
        let lin = TcpStackProfile::linux();
        let local: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let mut conn = Conn::new(State::SynRecv, 10, 20, 0, lin, local);
        assert_eq!(conn.next_ip_id(true, lin), 0);
        let id1 = conn.next_ip_id(false, lin);
        let id2 = conn.next_ip_id(false, lin);
        assert_ne!(id1, 0);
        assert_eq!(id2, if id1 == u16::MAX { 1 } else { id1 + 1 });

        let win = TcpStackProfile::windows();
        let mut win_conn = Conn::new(State::SynRecv, 10, 20, 0, win, local);
        assert_ne!(win_conn.next_ip_id(true, win), 0);
    }

    #[test]
    fn dynamic_window_and_smart_psh_behavior() {
        let win = TcpStackProfile::windows();
        let mut conn = Conn::new(
            State::Established,
            1,
            1,
            0,
            win,
            "127.0.0.1:9000".parse().unwrap(),
        );
        let mut seen = std::collections::HashSet::new();
        for backlog in [0, 4, 16, 0, 2] {
            let w = conn.next_window(win, backlog);
            assert!((4096..=65535).contains(&w));
            seen.insert(w);
        }
        assert!(
            seen.len() > 1,
            "window should vary smoothly rather than staying fixed"
        );

        assert!(!should_set_psh(0, 1460, 0));
        assert!(should_set_psh(128, 1460, 0));
        assert!(!should_set_psh(1460, 1460, 0));
        assert!(!should_set_psh(1460, 1460, 1));
        assert!(!should_set_psh(1460, 1460, 2));
        assert!(should_set_psh(1460, 1460, 3));
    }

    #[test]
    fn ephemeral_port_allocation_returns_nonzero_port() {
        let (addr, _guard) = allocate_ephemeral_port("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_ne!(addr.port(), 0);
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn windivert_filter_and_accept_narrow_scope_for_reinject() {
        let server_local: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let srv_filter = build_windivert_filter(server_local, &[], true);
        assert_eq!(srv_filter, "inbound and tcp and ip and tcp.DstPort == 443");

        let client_local: SocketAddr = "0.0.0.0:41234".parse().unwrap();
        let remote: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let cli_filter = build_windivert_filter(client_local, &[remote], false);
        assert_eq!(
            cli_filter,
            "inbound and tcp and ip and tcp.DstPort == 41234 and ((ip.SrcAddr == 198.51.100.10 and tcp.SrcPort == 443))"
        );

        let matching = TcpPacket {
            src: remote,
            dst: "192.0.2.5:41234".parse().unwrap(),
            seq: 1,
            ack: 1,
            flags: TCP_ACK,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: Vec::new(),
            payload: Vec::new(),
            ipv6: false,
        };
        assert!(windivert_should_accept(
            &matching,
            client_local,
            &[remote],
            false
        ));

        let unrelated = TcpPacket {
            src: "203.0.113.9:80".parse().unwrap(),
            dst: "192.0.2.5:55555".parse().unwrap(),
            ..matching.clone()
        };
        assert!(!windivert_should_accept(
            &unrelated,
            client_local,
            &[remote],
            false
        ));
        assert!(!windivert_should_accept(
            &unrelated,
            server_local,
            &[],
            true
        ));
    }

    #[test]
    fn rfc5961_rst_validation_exact_in_window_and_out_of_window() {
        assert_eq!(validate_rst_rfc5961(1000, 1000, 65536), RstAction::Accept);
        assert_eq!(
            validate_rst_rfc5961(1050, 1000, 65536),
            RstAction::ChallengeAck
        );
        assert_eq!(validate_rst_rfc5961(999, 1000, 65536), RstAction::Drop);
        assert_eq!(
            validate_rst_rfc5961(1000 + 65536, 1000, 65536),
            RstAction::Drop
        );
        // Wrap-around check
        assert_eq!(
            validate_rst_rfc5961(10, u32::MAX - 5, 100),
            RstAction::ChallengeAck
        );
        assert_eq!(
            validate_rst_rfc5961(200, u32::MAX - 5, 100),
            RstAction::Drop
        );
    }

    #[test]
    fn extract_and_clamp_peer_mss() {
        let opts = windows_syn_options(1360, 8);
        assert_eq!(extract_mss(&opts), Some(1360));
        assert_eq!(clamp_peer_mss(1360, false), 1360);
        assert_eq!(clamp_peer_mss(9000, false), 1460);
        assert_eq!(clamp_peer_mss(9000, true), 1440);
        assert_eq!(clamp_peer_mss(200, false), 536);
        assert_eq!(extract_mss(&[1, 1, 4, 2]), None);
    }

    #[test]
    fn ipv6_raw_family_matches_endpoint() {
        let local: SocketAddr = "[::1]:9000".parse().unwrap();
        assert!(local.is_ipv6());
        let v6 = TcpPacket {
            src: "[::1]:40000".parse().unwrap(),
            dst: local,
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 0,
            options: linux_syn_options(1440, 1, 7),
            payload: Vec::new(),
            ipv6: true,
        };
        let raw = encode(&v6);
        assert_eq!(raw[0] >> 4, 6);
        assert!(decode(&raw).unwrap().ipv6);
        let segment = &raw[40..];
        assert!(decode(segment).is_err());
        let rebuilt = rebuild_ipv6_datagram(
            match v6.src.ip() {
                std::net::IpAddr::V6(ip) => ip,
                std::net::IpAddr::V4(_) => panic!("expected ipv6"),
            },
            match v6.dst.ip() {
                std::net::IpAddr::V6(ip) => ip,
                std::net::IpAddr::V4(_) => panic!("expected ipv6"),
            },
            64,
            segment,
        );
        let decoded = decode(&rebuilt).unwrap();
        assert!(decoded.ipv6);
        assert_eq!(decoded.src, v6.src);
        assert_eq!(decoded.dst, v6.dst);
    }

    #[cfg(windows)]
    #[test]
    fn windows_windivert_recv_loop_is_wired() {
        let _ = windivert_available();
    }

    #[test]
    fn rejects_short_tcp_offset_and_zero_length_options() {
        let mut raw = encode(&TcpPacket {
            src: "192.0.2.1:40000".parse().unwrap(),
            dst: "192.0.2.2:9000".parse().unwrap(),
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        });
        raw[20 + 12] = 0x40;
        assert!(decode(&raw).is_err());
        assert_eq!(extract_ts(&[8, 0, 1, 2]), 0);
        assert_eq!(extract_ts(&[2, 1]), 0);
    }

    #[tokio::test]
    async fn listener_ignores_syn_for_other_ports() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let b = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let other = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let local_b = b.local;
        let local_other = other.local;
        let server = tokio::spawn(async move {
            let (_, payload) = b.recv_frame().await.unwrap();
            payload
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let stray = TcpPacket {
            src: a.local,
            dst: local_other,
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        };
        a.send_raw(&encode(&stray), local_b).await.unwrap();
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        a.send_frame(local_b, b"only-matching-port").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"only-matching-port");
    }

    #[tokio::test]
    async fn wildcard_server_replies_with_concrete_ip() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = FakeTcp::bind("0.0.0.0:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let target: SocketAddr = format!("127.0.0.1:{}", server.local.port())
            .parse()
            .unwrap();
        let task = tokio::spawn(async move { server.recv_frame().await.unwrap() });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client.connect(target).await.unwrap();
        client.wait_established(target).await.unwrap();
        client.send_frame(target, b"wildcard").await.unwrap();
        let (_, payload) = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"wildcard");
    }

    #[tokio::test]
    async fn half_open_table_is_bounded() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = std::sync::Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let local = server.local;
        let pump = server.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(800), async {
                loop {
                    let _ = pump.recv_frame().await;
                }
            })
            .await;
        });
        for _ in 0..80 {
            let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap();
            let _ = client.connect(local).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(server.conns.lock().await.len() <= MAX_HALF_OPEN);
    }

    #[tokio::test]
    async fn userspace_handshake_learns_peer_mss_and_handles_rst_and_fin() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::windows(),
                false,
            )
            .await
            .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let b_task = {
            let b = b.clone();
            tokio::spawn(async move {
                let (_, payload) = b.recv_frame().await.unwrap();
                payload
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        assert_eq!(a.learned_peer_mss(), Some(1460));
        a.send_frame(local_b, b"hello-faketcp").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), b_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello-faketcp");
        assert_eq!(b.learned_peer_mss(), Some(1460));

        // Send an out-of-window RST and an in-window-but-inexact RST: connection must survive.
        let b_rcv_nxt = b.conns.lock().await.get(&a.local).unwrap().rcv_nxt;
        let oow_rst = TcpPacket {
            src: a.local,
            dst: local_b,
            seq: b_rcv_nxt.wrapping_sub(50),
            ack: 0,
            flags: TCP_RST,
            window: 0,
            ttl: 128,
            df: true,
            ip_id: 99,
            options: Vec::new(),
            payload: Vec::new(),
            ipv6: false,
        };
        a.send_raw(&encode(&oow_rst), local_b).await.unwrap();
        let in_wnd_rst = TcpPacket {
            seq: b_rcv_nxt.wrapping_add(10),
            ..oow_rst.clone()
        };
        a.send_raw(&encode(&in_wnd_rst), local_b).await.unwrap();

        let b_task2 = {
            let b = b.clone();
            tokio::spawn(async move {
                let (_, payload) = b.recv_frame().await.unwrap();
                payload
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        a.send_frame(local_b, b"still-alive").await.unwrap();
        let got2 = tokio::time::timeout(std::time::Duration::from_secs(2), b_task2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, b"still-alive");

        // Graceful FIN four-way teardown removes the server-side conn once complete.
        let b_fin_pump = {
            let b = b.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(300), b.recv_frame())
                    .await;
            })
        };
        let a_fin_pump = {
            let a = a.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(300), a.recv_frame())
                    .await;
            })
        };
        a.close_conn(local_b).await.unwrap();
        let _ = tokio::join!(b_fin_pump, a_fin_pump);
        assert!(a.conns.lock().await.is_empty());
        assert!(b.conns.lock().await.is_empty());
    }

    #[test]
    fn ephemeral_tcp_guard_blocks_second_exclusive_bind() {
        let (addr, guard) = allocate_ephemeral_port("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_ne!(addr.port(), 0);
        let second = std::net::TcpListener::bind(addr);
        assert!(
            second.is_err(),
            "exclusive TCP bind must fail while the unbound listener guard is alive"
        );
        drop(guard);
        let rebound = std::net::TcpListener::bind(addr);
        assert!(
            rebound.is_ok(),
            "port should be reusable after the guard drops"
        );
    }

    #[test]
    fn classify_fin_seq_accepts_exact_waits_in_window_and_drops_stale() {
        assert_eq!(classify_fin_seq(1000, 1000, 65536), FinSeqAction::Accept);
        assert_eq!(classify_fin_seq(1010, 1000, 65536), FinSeqAction::Wait);
        assert_eq!(classify_fin_seq(999, 1000, 65536), FinSeqAction::Drop);
        assert_eq!(
            classify_fin_seq(1000 + 65536, 1000, 65536),
            FinSeqAction::Drop
        );
    }

    #[test]
    fn advance_rcv_nxt_skips_in_window_gaps_and_ignores_stale_segments() {
        assert_eq!(advance_rcv_nxt(1000, 1000, 100, 65536), 1100);
        assert_eq!(advance_rcv_nxt(1000, 1100, 100, 65536), 1200);
        assert_eq!(advance_rcv_nxt(1000, 960, 20, 65536), 1000);
        assert_eq!(advance_rcv_nxt(1000, 1000 + 65536, 10, 65536), 1000);
        assert_eq!(advance_rcv_nxt(u32::MAX - 10, u32::MAX - 5, 10, 65536), 4);
        assert_eq!(advance_rcv_nxt(1000, 1000, 0, 65536), 1000);
    }

    #[tokio::test]
    async fn stale_fin_does_not_close_established_connection() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let pump = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    if b.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        let rcv_nxt = b.conns.lock().await.get(&a.local).unwrap().rcv_nxt;
        let stale = TcpPacket {
            src: a.local,
            dst: local_b,
            seq: rcv_nxt.wrapping_sub(40),
            ack: 0,
            flags: TCP_FIN | TCP_ACK,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 7,
            options: Vec::new(),
            payload: Vec::new(),
            ipv6: false,
        };
        a.send_raw(&encode(&stale), local_b).await.unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            let conns = b.conns.lock().await;
            conns
                .get(&a.local)
                .is_some_and(|conn| conn.state == State::Established && conn.rcv_nxt == rcv_nxt)
        })
        .await;
        a.send_frame(local_b, b"still-open").await.unwrap();
        a.send_frame(local_b, b"still-open-2").await.unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            b.conns
                .lock()
                .await
                .get(&a.local)
                .is_some_and(|conn| conn.state == State::Established)
        })
        .await;
        pump.abort();
    }

    #[tokio::test]
    async fn aged_connection_completes_fin_handshake_after_created_backdate() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let b_pump = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    if b.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        let a_pump = {
            let a = a.clone();
            tokio::spawn(async move {
                loop {
                    if a.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        {
            let mut conns = a.conns.lock().await;
            let conn = conns.get_mut(&local_b).unwrap();
            conn.created = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(11))
                .unwrap();
        }
        {
            let mut conns = b.conns.lock().await;
            let conn = conns.get_mut(&a.local).unwrap();
            conn.created = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(11))
                .unwrap();
        }
        a.close_conn(local_b).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            a.conns.lock().await.is_empty() && b.conns.lock().await.is_empty()
        })
        .await;
        b_pump.abort();
        a_pump.abort();
    }

    #[tokio::test]
    async fn failed_fin_send_retries_with_same_sequence() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let b = FakeTcp::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            TcpStackProfile::linux(),
            true,
        )
        .await
        .unwrap();
        let local_b = b.local;
        let pump = tokio::spawn({
            // keep server handshake moving
            async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    loop {
                        let _ = b.recv_frame().await;
                    }
                })
                .await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        let snd_nxt = a.conns.lock().await.get(&local_b).unwrap().snd_nxt;
        a.fail_sends.store(true, Ordering::SeqCst);
        let err = a.close_conn(local_b).await.unwrap_err();
        assert!(err.contains("injected"));
        {
            let conns = a.conns.lock().await;
            let conn = conns.get(&local_b).unwrap();
            assert_eq!(conn.state, State::Established);
            assert_eq!(conn.snd_nxt, snd_nxt);
            assert_eq!(conn.pending_fin_seq, Some(snd_nxt));
        }
        a.fail_sends.store(false, Ordering::SeqCst);
        a.close_conn(local_b).await.unwrap();
        {
            let conns = a.conns.lock().await;
            let conn = conns.get(&local_b).unwrap();
            assert_eq!(conn.state, State::FinWait1);
            assert_eq!(conn.snd_nxt, snd_nxt.wrapping_add(1));
            assert!(conn.pending_fin_seq.is_none());
        }
        pump.abort();
    }

    #[tokio::test]
    async fn peer_mss_is_not_shared_across_connections() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local = server.local;
        let pump = {
            let server = server.clone();
            tokio::spawn(async move {
                loop {
                    if server.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        let peer_a = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        peer_a.connect(local).await.unwrap();
        peer_a.wait_established(local).await.unwrap();
        {
            let mut conns = server.conns.lock().await;
            let conn = conns.get_mut(&peer_a.local).unwrap();
            conn.peer_mss = Some(536);
        }
        server.record_peer_mss(536);

        let peer_b = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let syn = TcpPacket {
            src: peer_b.local,
            dst: local,
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 3,
            options: vec![1, 1, 4, 2],
            payload: Vec::new(),
            ipv6: false,
        };
        peer_b.send_raw(&encode(&syn), local).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            server.conns.lock().await.contains_key(&peer_b.local)
        })
        .await;
        assert_eq!(server.peer_mss(peer_a.local).await, Some(536));
        assert_eq!(server.peer_mss(peer_b.local).await, None);
        assert_eq!(server.learned_peer_mss(), Some(536));
        pump.abort();
    }

    #[test]
    fn repeated_userspace_bind_drop_does_not_leak_workers() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let before = thread_count();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            for _ in 0..12 {
                let ft = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                    .await
                    .unwrap();
                drop(ft);
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        let after = thread_count();
        assert!(
            after <= before + 4,
            "thread count grew from {before} to {after} after repeated bind/drop"
        );
    }

    async fn wait_until<F, Fut>(timeout: std::time::Duration, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if pred().await {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("condition not met before {timeout:?}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    async fn settle_while<F, Fut>(duration: std::time::Duration, mut pred: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            assert!(pred().await, "condition failed during settle window");
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    fn thread_count() -> usize {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_dir("/proc/self/task")
                .map(|entries| entries.count())
                .unwrap_or(0)
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    }

    #[tokio::test]
    async fn wildcard_userspace_server_delivers_bidirectional_frames_and_fin() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = Arc::new(
            FakeTcp::bind_with_options(
                "0.0.0.0:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let client = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let target: SocketAddr = format!("127.0.0.1:{}", server.local.port())
            .parse()
            .unwrap();
        let server_rx = {
            let server = server.clone();
            tokio::spawn(async move { server.recv_frame().await.unwrap() })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client.connect(target).await.unwrap();
        client.wait_established(target).await.unwrap();
        client.send_frame(target, b"c2s").await.unwrap();
        let (peer, payload) = tokio::time::timeout(std::time::Duration::from_secs(2), server_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"c2s");

        let client_rx = {
            let client = client.clone();
            tokio::spawn(async move { client.recv_frame().await.unwrap() })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        server.send_frame(peer, b"s2c").await.unwrap();
        let (_, payload) = tokio::time::timeout(std::time::Duration::from_secs(2), client_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, b"s2c");

        let server_fin = {
            let server = server.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(400), async {
                    loop {
                        let _ = server.recv_frame().await;
                    }
                })
                .await;
            })
        };
        let client_fin = {
            let client = client.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(400), async {
                    loop {
                        let _ = client.recv_frame().await;
                    }
                })
                .await;
            })
        };
        client.close_conn(target).await.unwrap();
        let _ = tokio::join!(server_fin, client_fin);
        assert!(client.conns.lock().await.is_empty());
        assert!(server.conns.lock().await.is_empty());
    }

    #[tokio::test]
    async fn synsent_ignores_fin_and_accepts_rst_only_with_matching_ack() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let client = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        // Keep a live UDP socket so Windows does not answer the SYN with ICMP
        // port-unreachable, which surfaces as WSAECONNRESET on the next recv.
        let dummy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = dummy.local_addr().unwrap();
        let pump = {
            let client = client.clone();
            tokio::spawn(async move {
                loop {
                    if client.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        client.connect(remote).await.unwrap();
        let snd_nxt = client.conns.lock().await.get(&remote).unwrap().snd_nxt;
        let fin = TcpPacket {
            src: remote,
            dst: client.local,
            seq: 1,
            ack: snd_nxt,
            flags: TCP_FIN | TCP_ACK,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: Vec::new(),
            payload: Vec::new(),
            ipv6: false,
        };
        client.send_raw(&encode(&fin), client.local).await.unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            client
                .conns
                .lock()
                .await
                .get(&remote)
                .is_some_and(|conn| conn.state == State::SynSent)
        })
        .await;

        let rst_no_ack = TcpPacket {
            flags: TCP_RST,
            ack: 0,
            ..fin.clone()
        };
        client
            .send_raw(&encode(&rst_no_ack), client.local)
            .await
            .unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            client.conns.lock().await.contains_key(&remote)
        })
        .await;

        let rst_ack = TcpPacket {
            flags: TCP_RST | TCP_ACK,
            ack: snd_nxt,
            ..fin
        };
        client
            .send_raw(&encode(&rst_ack), client.local)
            .await
            .unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            !client.conns.lock().await.contains_key(&remote)
        })
        .await;
        pump.abort();
        drop(dummy);
    }

    #[tokio::test]
    async fn userspace_recv_survives_icmp_port_unreachable() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let client = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let peer = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let closed = {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sock.local_addr().unwrap()
        };
        let pump = {
            let client = client.clone();
            tokio::spawn(async move {
                loop {
                    if client.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        client.connect(closed).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let syn = TcpPacket {
            src: peer.local,
            dst: client.local,
            seq: 1,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        };
        peer.send_raw(&encode(&syn), client.local).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            client.conns.lock().await.contains_key(&peer.local)
        })
        .await;
        pump.abort();
    }

    #[tokio::test]
    async fn failed_passive_fin_reply_stays_retryable() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let pump_b = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    if b.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        let snd_nxt = b.conns.lock().await.get(&a.local).unwrap().snd_nxt;
        b.fail_sends.store(true, Ordering::SeqCst);
        let pump_a = {
            let a = a.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(200), a.recv_frame())
                    .await;
            })
        };
        a.close_conn(local_b).await.unwrap();
        let _ = pump_a.await;
        wait_until(std::time::Duration::from_secs(2), || async {
            b.conns.lock().await.get(&a.local).is_some_and(|conn| {
                conn.pending_fin_seq == Some(snd_nxt)
                    && conn.snd_nxt == snd_nxt
                    && conn.state == State::LastAck
            })
        })
        .await;
        assert!(b.send_frame(a.local, b"after-peer-fin").await.is_err());
        b.fail_sends.store(false, Ordering::SeqCst);
        b.close_conn(a.local).await.unwrap();
        {
            let conns = b.conns.lock().await;
            if let Some(conn) = conns.get(&a.local) {
                assert_eq!(conn.snd_nxt, snd_nxt.wrapping_add(1));
                assert!(conn.pending_fin_seq.is_none());
            }
        }
        pump_b.abort();
    }

    #[tokio::test]
    async fn pending_fin_seq_clears_after_intervening_send_or_peer_fin() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let b = FakeTcp::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            TcpStackProfile::linux(),
            true,
        )
        .await
        .unwrap();
        let local_b = b.local;
        let pump = tokio::spawn(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let _ = b.recv_frame().await;
                }
            })
            .await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        a.fail_sends.store(true, Ordering::SeqCst);
        assert!(a.close_conn(local_b).await.is_err());
        assert!(a
            .conns
            .lock()
            .await
            .get(&local_b)
            .unwrap()
            .pending_fin_seq
            .is_some());
        a.fail_sends.store(false, Ordering::SeqCst);
        a.send_frame(local_b, b"after-pending").await.unwrap();
        assert!(a
            .conns
            .lock()
            .await
            .get(&local_b)
            .unwrap()
            .pending_fin_seq
            .is_none());
        pump.abort();
    }

    #[tokio::test]
    async fn out_of_window_payload_does_not_rewind_rcv_nxt() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let pump = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    if b.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        let rcv_nxt = b.conns.lock().await.get(&a.local).unwrap().rcv_nxt;
        let stale = TcpPacket {
            src: a.local,
            dst: local_b,
            seq: rcv_nxt.wrapping_sub(1),
            ack: 0,
            flags: TCP_ACK,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 4,
            options: Vec::new(),
            payload: b"x".to_vec(),
            ipv6: false,
        };
        a.send_raw(&encode(&stale), local_b).await.unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            b.conns
                .lock()
                .await
                .get(&a.local)
                .is_some_and(|conn| conn.rcv_nxt == rcv_nxt)
        })
        .await;
        pump.abort();
    }

    #[tokio::test]
    async fn lost_datagram_gap_still_advances_rcv_nxt_and_accepts_fin() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let b = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![],
                TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local_b = b.local;
        let pump_b = {
            let b = b.clone();
            tokio::spawn(async move {
                loop {
                    if b.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        let pump_a = {
            let a = a.clone();
            tokio::spawn(async move {
                loop {
                    if a.recv_frame().await.is_err() {
                        break;
                    }
                }
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        let rcv_nxt = b.conns.lock().await.get(&a.local).unwrap().rcv_nxt;
        let later = TcpPacket {
            src: a.local,
            dst: local_b,
            seq: rcv_nxt.wrapping_add(100),
            ack: 0,
            flags: TCP_ACK,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 8,
            options: Vec::new(),
            payload: b"after-gap".to_vec(),
            ipv6: false,
        };
        a.send_raw(&encode(&later), local_b).await.unwrap();
        let advanced = rcv_nxt
            .wrapping_add(100)
            .wrapping_add(later.payload.len() as u32);
        wait_until(std::time::Duration::from_secs(2), || async {
            b.conns
                .lock()
                .await
                .get(&a.local)
                .is_some_and(|conn| conn.rcv_nxt == advanced)
        })
        .await;

        let stale = TcpPacket {
            seq: rcv_nxt,
            payload: b"stale".to_vec(),
            ..later.clone()
        };
        a.send_raw(&encode(&stale), local_b).await.unwrap();
        settle_while(std::time::Duration::from_millis(300), || async {
            b.conns
                .lock()
                .await
                .get(&a.local)
                .is_some_and(|conn| conn.rcv_nxt == advanced)
        })
        .await;

        let fin = TcpPacket {
            seq: advanced,
            payload: Vec::new(),
            flags: TCP_FIN | TCP_ACK,
            ..later
        };
        a.send_raw(&encode(&fin), local_b).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            match b.conns.lock().await.get(&a.local) {
                None => true,
                Some(conn) => conn.state == State::LastAck,
            }
        })
        .await;
        pump_a.abort();
        pump_b.abort();
    }

    #[tokio::test]
    async fn closing_inbox_unblocks_full_channel_sender() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(("127.0.0.1:1".parse::<SocketAddr>().unwrap(), vec![1]))
            .await
            .unwrap();
        let blocked = tokio::task::spawn_blocking(move || {
            tx.blocking_send(("127.0.0.1:2".parse().unwrap(), vec![2]))
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        rx.close();
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), blocked)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
    }

    async fn pump_until_idle(ft: Arc<FakeTcp>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if ft.recv_frame().await.is_err() {
                    break;
                }
            }
        })
    }

    #[tokio::test]
    async fn close_reason_reports_fin_rst_replaced_and_expired() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let pump = pump_until_idle(server.clone()).await;

        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
            .await
            .unwrap();
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let peer = client.local_addr();
        let client_pump = {
            let client = Arc::new(client);
            let pump_client = client.clone();
            let handle = tokio::spawn(async move {
                loop {
                    if pump_client.recv_frame().await.is_err() {
                        break;
                    }
                }
            });
            client.close_conn(remote).await.unwrap();
            handle
        };
        wait_until(std::time::Duration::from_secs(2), || async {
            server
                .closed
                .lock()
                .map(|closed| {
                    closed
                        .iter()
                        .any(|event| event.peer == peer && event.reason == CloseReason::Fin)
                })
                .unwrap_or(false)
        })
        .await;
        let reasons = server.take_closed_with_reason();
        assert!(reasons
            .iter()
            .any(|event| event.peer == peer && event.reason == CloseReason::Fin));
        client_pump.abort();

        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
            .await
            .unwrap();
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let peer = client.local_addr();
        let rst = TcpPacket {
            src: peer,
            dst: remote,
            seq: server
                .conns
                .lock()
                .await
                .get(&peer)
                .map(|c| c.rcv_nxt)
                .unwrap_or(0),
            ack: 0,
            flags: TCP_RST,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 1,
            options: Vec::new(),
            payload: Vec::new(),
            ipv6: false,
        };
        client.send_raw(&encode(&rst), remote).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            server
                .closed
                .lock()
                .map(|closed| {
                    closed
                        .iter()
                        .any(|event| event.peer == peer && event.reason == CloseReason::Rst)
                })
                .unwrap_or(false)
        })
        .await;
        let reasons = server.take_closed_with_reason();
        assert!(reasons
            .iter()
            .any(|event| event.peer == peer && event.reason == CloseReason::Rst));

        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
            .await
            .unwrap();
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let peer = client.local_addr();
        let gen1 = server.conn_generation(peer).await.unwrap();
        let syn = TcpPacket {
            src: peer,
            dst: remote,
            seq: 99,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 2,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        };
        client.send_raw(&encode(&syn), remote).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            server
                .conn_generation(peer)
                .await
                .is_some_and(|gen| gen != gen1)
        })
        .await;
        let reasons = server.take_closed_with_reason();
        assert!(reasons
            .iter()
            .any(|event| event.reason == CloseReason::Replaced && event.generation == gen1));
        assert!(server
            .send_frame_if_generation(peer, gen1, b"stale")
            .await
            .is_err());

        {
            let mut conns = server.conns.lock().await;
            if let Some(conn) = conns.get_mut(&peer) {
                conn.state = State::SynRecv;
                conn.created =
                    std::time::Instant::now() - HALF_OPEN_TTL - std::time::Duration::from_secs(1);
            }
        }
        server.expire_half_open().await;
        let reasons = server.take_closed_with_reason();
        assert!(reasons
            .iter()
            .any(|event| event.reason == CloseReason::Expired));

        server.note_closed(peer, 7, CloseReason::Fin);
        server.note_closed(peer, 7, CloseReason::Rst);
        let reasons = server.take_closed_with_reason();
        assert_eq!(
            reasons,
            vec![CloseEvent {
                peer,
                generation: 7,
                reason: CloseReason::Rst
            }]
        );
        pump.abort();
    }

    #[tokio::test]
    async fn stale_generation_cannot_close_replacement_connection() {
        let server = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let pump = pump_until_idle(server.clone()).await;
        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
            .await
            .unwrap();
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let peer = client.local_addr();
        let gen1 = server.conn_generation(peer).await.unwrap();
        let syn = TcpPacket {
            src: peer,
            dst: remote,
            seq: 77,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            ip_id: 3,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        };
        client.send_raw(&encode(&syn), remote).await.unwrap();
        wait_until(std::time::Duration::from_secs(2), || async {
            server
                .conn_generation(peer)
                .await
                .is_some_and(|gen| gen != gen1)
        })
        .await;
        let gen2 = server.conn_generation(peer).await.unwrap();
        server.close_conn_if_generation(peer, gen1).await.unwrap();
        assert_eq!(server.conn_generation(peer).await, Some(gen2));
        assert!(server.conns.lock().await.contains_key(&peer));
        pump.abort();
    }

    #[tokio::test]
    async fn client_close_events_do_not_accumulate_across_replacements() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
                .await
                .unwrap(),
        );
        let remote = server.local_addr();
        let pump = pump_until_idle(server.clone()).await;
        let client = Arc::new(
            FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![remote])
                .await
                .unwrap(),
        );
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        let drain = {
            let client = client.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        frame = client.recv_frame() => {
                            if frame.is_err() {
                                break;
                            }
                            let _ = client.take_closed_with_reason();
                        }
                        _ = client.wait_closed() => {
                            let _ = client.take_closed_with_reason();
                        }
                    }
                }
            })
        };
        let peer = client.local_addr();
        for seq in 1..8u32 {
            let syn = TcpPacket {
                src: remote,
                dst: peer,
                seq: 100 + seq,
                ack: 0,
                flags: TCP_SYN,
                window: 64240,
                ttl: 64,
                df: true,
                ip_id: seq as u16,
                options: linux_syn_options(1460, 1, 7),
                payload: Vec::new(),
                ipv6: false,
            };
            server.send_raw(&encode(&syn), peer).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            client.take_closed_with_reason().is_empty(),
            "client receive drain must keep close events from accumulating"
        );
        drain.abort();
        pump.abort();
    }
}
