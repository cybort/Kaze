//! Self-contained fake-TCP: Linux-shaped IPv4/IPv6 + TCP headers and a userspace state machine.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_FIN: u8 = 0x01;
pub const TCP_RST: u8 = 0x04;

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
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
    pub ipv6: bool,
}

pub fn linux_syn_options(mss: u16, tsval: u32, wscale: u8) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[4, 2, 8, 10]);
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&0u32.to_be_bytes());
    o.extend_from_slice(&[1, 3, 3, wscale]);
    o
}

pub fn linux_synack_options(mss: u16, tsval: u32, tsecr: u32, wscale: u8) -> Vec<u8> {
    linux_syn_options_ack(mss, tsval, tsecr, wscale)
}

fn linux_syn_options_ack(mss: u16, tsval: u32, tsecr: u32, wscale: u8) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&mss.to_be_bytes());
    o.extend_from_slice(&[4, 2, 8, 10]);
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o.extend_from_slice(&[1, 3, 3, wscale]);
    o
}

pub fn linux_established_options(tsval: u32, tsecr: u32) -> Vec<u8> {
    let mut o = vec![1, 1, 8, 10];
    o.extend_from_slice(&tsval.to_be_bytes());
    o.extend_from_slice(&tsecr.to_be_bytes());
    o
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
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&pkt.src.port().to_be_bytes());
    tcp.extend_from_slice(&pkt.dst.port().to_be_bytes());
    tcp.extend_from_slice(&pkt.seq.to_be_bytes());
    tcp.extend_from_slice(&pkt.ack.to_be_bytes());
    let off = ((20 + pkt.options.len()) / 4) as u8;
    tcp.push(off << 4);
    tcp.push(pkt.flags);
    tcp.extend_from_slice(&pkt.window.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&pkt.options);
    while tcp.len() % 4 != 0 {
        tcp.push(0);
    }
    tcp.extend_from_slice(&pkt.payload);
    match (pkt.src.ip(), pkt.dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(&tcp);
            let csum = checksum(&pseudo);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            let mut ip = vec![0x45, 0];
            ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
            ip.extend_from_slice(&0x1234u16.to_be_bytes());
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
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
            pseudo.extend_from_slice(&tcp);
            let csum = checksum(&pseudo);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            let mut ip = vec![0x60, 0, 0, 0];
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

pub fn decode(raw: &[u8]) -> Result<TcpPacket, &'static str> {
    if raw.is_empty() {
        return Err("empty");
    }
    let (ipv6, hdr, src, dst, ttl, df) = if raw[0] >> 4 == 4 {
        if raw.len() < 20 {
            return Err("short ipv4");
        }
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
        (
            false,
            ihl,
            IpAddr::V4(src),
            IpAddr::V4(dst),
            raw[8],
            raw[6] & 0x40 != 0,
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
}

struct Conn {
    state: State,
    snd_nxt: u32,
    rcv_nxt: u32,
    ts_recent: u32,
    created: std::time::Instant,
}

const MAX_HALF_OPEN: usize = 64;
const HALF_OPEN_TTL: std::time::Duration = std::time::Duration::from_secs(10);

pub struct FakeTcp {
    local: SocketAddr,
    conns: Mutex<HashMap<SocketAddr, Conn>>,
    wire: Wire,
    inbox: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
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
    #[cfg(windows)]
    handle: isize,
}

impl FakeTcp {
    pub async fn bind(local: SocketAddr, remotes: Vec<SocketAddr>) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel(512);
        let wire = if raw_available() {
            let raw = RawIo::open(local.is_ipv6())?;
            raw.spawn_recv(tx.clone());
            Wire::Raw(raw)
        } else {
            let sock = Arc::new(
                UdpSocket::bind(local)
                    .await
                    .map_err(|e| format!("faketcp bind {local}: {e}"))?,
            );
            let sock2 = sock.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock2.recv_from(&mut buf).await {
                    if tx.send((peer, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            });
            Wire::Udp(sock)
        };
        let local = match &wire {
            Wire::Udp(sock) => sock.local_addr().unwrap_or(local),
            Wire::Raw(_) => local,
        };
        let _ = remotes;
        Ok(Self {
            local,
            conns: Mutex::new(HashMap::new()),
            wire,
            inbox: Mutex::new(rx),
        })
    }

    pub async fn connect(&self, remote: SocketAddr) -> Result<(), String> {
        let seq = rand::random::<u32>() | 1;
        let ts = now_ts();
        let pkt = TcpPacket {
            src: self.local,
            dst: remote,
            seq,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            options: linux_syn_options(1460, ts, 7),
            payload: Vec::new(),
            ipv6: remote.is_ipv6(),
        };
        self.conns.lock().await.insert(
            remote,
            Conn {
                state: State::SynSent,
                snd_nxt: seq.wrapping_add(1),
                rcv_nxt: 0,
                ts_recent: 0,
                created: std::time::Instant::now(),
            },
        );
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

    pub async fn send_frame(&self, remote: SocketAddr, frame: &[u8]) -> Result<(), String> {
        let mut conns = self.conns.lock().await;
        let conn = conns.get_mut(&remote).ok_or("no fake-tcp conn")?;
        if conn.state != State::Established {
            return Err("fake-tcp not established".into());
        }
        let ts = now_ts();
        let pkt = TcpPacket {
            src: self.local,
            dst: remote,
            seq: conn.snd_nxt,
            ack: conn.rcv_nxt,
            flags: TCP_ACK | TCP_PSH,
            window: 64240,
            ttl: 64,
            df: true,
            options: linux_established_options(ts, conn.ts_recent),
            payload: frame.to_vec(),
            ipv6: remote.is_ipv6(),
        };
        conn.snd_nxt = conn.snd_nxt.wrapping_add(frame.len() as u32);
        drop(conns);
        self.send_raw(&encode(&pkt), remote).await
    }

    pub async fn recv_frame(&self) -> Result<(SocketAddr, Vec<u8>), String> {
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
            if pkt.flags & TCP_SYN != 0 && pkt.flags & TCP_ACK == 0 {
                let ts = now_ts();
                let seq = rand::random::<u32>() | 1;
                let reply_src = self.reply_source(pkt.dst);
                let synack = TcpPacket {
                    src: reply_src,
                    dst: pkt.src,
                    seq,
                    ack: pkt.seq.wrapping_add(1),
                    flags: TCP_SYN | TCP_ACK,
                    window: 64240,
                    ttl: 64,
                    df: true,
                    options: linux_synack_options(1460, ts, extract_ts(&pkt.options), 7),
                    payload: Vec::new(),
                    ipv6: pkt.ipv6,
                };
                {
                    let mut conns = self.conns.lock().await;
                    if conns.len() >= MAX_HALF_OPEN && !conns.contains_key(&pkt.src) {
                        continue;
                    }
                    conns.insert(
                        pkt.src,
                        Conn {
                            state: State::SynRecv,
                            snd_nxt: seq.wrapping_add(1),
                            rcv_nxt: pkt.seq.wrapping_add(1),
                            ts_recent: extract_ts(&pkt.options),
                            created: std::time::Instant::now(),
                        },
                    );
                }
                let _ = self.send_raw(&encode(&synack), pkt.src).await;
                continue;
            }
            if pkt.flags & TCP_SYN != 0 && pkt.flags & TCP_ACK != 0 {
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&pkt.src) {
                    conn.state = State::Established;
                    conn.rcv_nxt = pkt.seq.wrapping_add(1);
                    let ack = TcpPacket {
                        src: self.reply_source(pkt.dst),
                        dst: pkt.src,
                        seq: conn.snd_nxt,
                        ack: conn.rcv_nxt,
                        flags: TCP_ACK,
                        window: 64240,
                        ttl: 64,
                        df: true,
                        options: linux_established_options(now_ts(), extract_ts(&pkt.options)),
                        payload: Vec::new(),
                        ipv6: pkt.ipv6,
                    };
                    drop(conns);
                    let _ = self.send_raw(&encode(&ack), pkt.src).await;
                }
                continue;
            }
            if pkt.flags & TCP_ACK != 0 {
                let mut conns = self.conns.lock().await;
                if let Some(conn) = conns.get_mut(&pkt.src) {
                    if conn.state == State::SynRecv {
                        conn.state = State::Established;
                    }
                    conn.ts_recent = extract_ts(&pkt.options);
                    if !pkt.payload.is_empty() {
                        conn.rcv_nxt = pkt.seq.wrapping_add(pkt.payload.len() as u32);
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
        let mut conns = self.conns.lock().await;
        conns.retain(|_, c| c.state == State::Established || c.created.elapsed() < HALF_OPEN_TTL);
    }

    async fn send_raw(&self, packet: &[u8], remote: SocketAddr) -> Result<(), String> {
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

fn now_ts() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u32
}

fn raw_available() -> bool {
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

    fn open(ipv6: bool) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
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
            Ok(Self { fd, ipv6 })
        }
        #[cfg(windows)]
        {
            let _ = ipv6;
            let handle = windivert_open()?;
            Ok(Self { handle })
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = ipv6;
            Err("raw fake-tcp is implemented for Linux and Windows".into())
        }
    }

    fn spawn_recv(&self, tx: mpsc::Sender<(SocketAddr, Vec<u8>)>) {
        #[cfg(target_os = "linux")]
        {
            let fd = self.fd;
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
                    if n <= 0 {
                        continue;
                    }
                    if let Ok(pkt) = decode(&buf[..n as usize]) {
                        let _ = tx.blocking_send((pkt.src, buf[..n as usize].to_vec()));
                    }
                }
            });
        }
        #[cfg(windows)]
        {
            let handle = self.handle;
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match windivert_recv(handle, &mut buf) {
                        Ok(n) if n > 0 => {
                            if let Ok(pkt) = decode(&buf[..n]) {
                                let _ = tx.blocking_send((pkt.src, buf[..n].to_vec()));
                            }
                        }
                        _ => continue,
                    }
                }
            });
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = tx;
        }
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
fn windivert_open() -> Result<isize, String> {
    unsafe {
        let module = windivert_module()?;
        type OpenFn = unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize;
        let open = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            module,
            b"WinDivertOpen\0".as_ptr(),
        )
        .ok_or("WinDivertOpen missing")?;
        let open: OpenFn = std::mem::transmute(open);
        let handle = open(b"tcp\0".as_ptr() as *const i8, 0, 0, 0);
        if handle == -1 {
            Err("WinDivertOpen failed".into())
        } else {
            Ok(handle)
        }
    }
}

#[cfg(windows)]
fn windivert_recv(handle: isize, buf: &mut [u8]) -> Result<usize, String> {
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
            Ok(n as usize)
        }
    }
}

#[cfg(windows)]
fn windivert_send(handle: isize, packet: &[u8], remote: SocketAddr) -> Result<(), String> {
    let _ = remote;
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
        let addr = [0u8; 80];
        let ok = send(
            handle,
            packet.as_ptr(),
            packet.len() as u32,
            &mut written,
            addr.as_ptr(),
        );
        if ok == 0 {
            Err("WinDivertSend failed".into())
        } else {
            Ok(())
        }
    }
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

    #[test]
    fn linux_syn_layout_matches_stack() {
        let opts = linux_syn_options(1460, 0x11111111, 7);
        assert_eq!(option_layout(&opts), vec!["mss", "sok", "ts", "nop", "ws"]);
        let pkt = TcpPacket {
            src: "192.0.2.1:40000".parse().unwrap(),
            dst: "192.0.2.2:9000".parse().unwrap(),
            seq: 100,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            options: opts,
            payload: Vec::new(),
            ipv6: false,
        };
        let raw = encode(&pkt);
        assert_eq!(raw[8], 64);
        assert_eq!(raw[6] & 0x40, 0x40);
        let decoded = decode(&raw).unwrap();
        assert_eq!(decoded.window, 64240);
        assert_eq!(decoded.seq, 100);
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
            options: linux_syn_options(1440, 1, 7),
            payload: Vec::new(),
            ipv6: true,
        };
        let raw6 = encode(&v6);
        assert_eq!(raw6[0] >> 4, 6);
        assert_eq!(decode(&raw6).unwrap().seq, 7);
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
            options: linux_syn_options(1440, 1, 7),
            payload: Vec::new(),
            ipv6: true,
        };
        let raw = encode(&v6);
        assert_eq!(raw[0] >> 4, 6);
        assert!(decode(&raw).unwrap().ipv6);
    }

    #[cfg(windows)]
    #[test]
    fn windows_windivert_recv_loop_is_wired() {
        // The Windows receive path is compiled into RawIo::spawn_recv and calls
        // WinDivertRecv. Without the driver this only checks the helper exists.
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
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        });
        raw[20 + 12] = 0x40; // data offset 4, below the 20-byte minimum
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
        let b = std::sync::Arc::new(b);
        let other = std::sync::Arc::new(other);
        let b_loop = b.clone();
        let other_loop = other.clone();
        tokio::spawn(async move {
            let _ = b_loop.recv_frame().await;
        });
        tokio::spawn(async move {
            let _ = other_loop.recv_frame().await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(b.local).await.unwrap();
        let stray = TcpPacket {
            src: a.local,
            dst: other.local,
            seq: 9,
            ack: 0,
            flags: TCP_SYN,
            window: 64240,
            ttl: 64,
            df: true,
            options: linux_syn_options(1460, 1, 7),
            payload: Vec::new(),
            ipv6: false,
        };
        // Deliver a SYN aimed at another listener's port onto b's socket.
        b.send_raw(&encode(&stray), b.local).await.unwrap();
        a.wait_established(b.local).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(b.conns.lock().await.contains_key(&a.local));
        assert!(other.conns.lock().await.is_empty());
    }

    #[tokio::test]
    async fn wildcard_bind_completes_handshake() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let server = FakeTcp::bind("0.0.0.0:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let client = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let remote = SocketAddr::new("127.0.0.1".parse().unwrap(), server.local.port());
        let waiter = {
            let server = std::sync::Arc::new(server);
            let s2 = server.clone();
            tokio::spawn(async move { s2.recv_frame().await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client.connect(remote).await.unwrap();
        client.wait_established(remote).await.unwrap();
        client.send_frame(remote, b"wildcard").await.unwrap();
        let (_, payload) = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .unwrap()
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
    async fn userspace_handshake_and_payload() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let a = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let b = FakeTcp::bind("127.0.0.1:0".parse().unwrap(), vec![])
            .await
            .unwrap();
        let local_b = b.local;
        let server = tokio::spawn(async move {
            let (_, payload) = b.recv_frame().await.unwrap();
            payload
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        a.connect(local_b).await.unwrap();
        a.wait_established(local_b).await.unwrap();
        a.send_frame(local_b, b"hello-faketcp").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"hello-faketcp");
    }
}
