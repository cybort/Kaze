use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{net::UdpSocket, sync::mpsc};

/// Default tunnel port when a client remote omits `:port`.
pub const DEFAULT_REMOTE_PORT: u16 = 443;

/// Split a remote target into host and optional port/range.
///
/// Accepts `host:port`, `host:first-last`, comma-separated ports, IPv4,
/// bracketed IPv6, and bare hostnames. Bare IPv6 without brackets is rejected.
pub fn split_remote_target(value: &str) -> Result<(String, Option<String>), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("empty remote target".into());
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or("invalid bracketed IPv6 remote target")?;
        if host.is_empty() {
            return Err("invalid bracketed IPv6 remote target".into());
        }
        if after.is_empty() {
            return Ok((format!("[{host}]"), None));
        }
        let port = after
            .strip_prefix(':')
            .ok_or("expected [ipv6]:port or [ipv6]")?;
        if port.is_empty() {
            return Err("invalid port".into());
        }
        return Ok((format!("[{host}]"), Some(port.to_string())));
    }
    if value.matches(':').count() > 1 {
        return Err("bare IPv6 addresses must be bracketed, e.g. [2001:db8::1]".into());
    }
    if let Some((host, range)) = value.rsplit_once(':') {
        if host.is_empty() {
            return Err("expected host:port or host:first-last".into());
        }
        return Ok((host.to_string(), Some(range.to_string())));
    }
    Ok((value.to_string(), None))
}

fn parse_port_range(range: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in range.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let a = first.parse::<u16>().map_err(|_| "invalid port")?;
        let b = last.parse::<u16>().map_err(|_| "invalid end port")?;
        if a == 0 || a > b || b - a >= 16 {
            return Err("invalid port range".into());
        }
        for port in a..=b {
            if ports.len() >= 16 || ports.contains(&port) {
                return Err("expected 1..16 distinct ports".into());
            }
            ports.push(port);
        }
    }
    Ok(ports)
}

async fn resolve_host_ports(host: &str, ports: Vec<u16>) -> Result<Vec<SocketAddr>, String> {
    let a = ports[0];
    let addr = tokio::net::lookup_host(format!("{host}:{a}"))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    Ok(ports
        .into_iter()
        .map(|p| SocketAddr::new(addr.ip(), p))
        .collect())
}

/// Resolve all addresses for a hostname remote, preserving the requested ports.
pub async fn resolve_all(
    value: &str,
    default_port: Option<u16>,
) -> Result<Vec<SocketAddr>, String> {
    let (host, range) = split_remote_target(value)?;
    let ports = match range {
        Some(range) => parse_port_range(&range)?,
        None => {
            let port = default_port.ok_or("expected host:port or host:first-last")?;
            vec![port]
        }
    };
    let a = ports[0];
    let mut ips = Vec::new();
    for addr in tokio::net::lookup_host(format!("{host}:{a}"))
        .await
        .map_err(|e| e.to_string())?
    {
        if !ips.contains(&addr.ip()) {
            ips.push(addr.ip());
        }
    }
    if ips.is_empty() {
        return Err("no address".into());
    }
    let mut out = Vec::new();
    for ip in ips {
        for port in &ports {
            out.push(SocketAddr::new(ip, *port));
        }
    }
    Ok(out)
}

/// True when `value` names a hostname rather than a literal IP.
pub fn remote_is_hostname(value: &str) -> bool {
    let Ok((host, _)) = split_remote_target(value) else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().is_err()
}

/// Keep the active IP when it is still in the freshly resolved set.
pub fn dns_switch_target(active: IpAddr, resolved: &[IpAddr]) -> Option<IpAddr> {
    if resolved.is_empty() || resolved.contains(&active) {
        None
    } else {
        Some(resolved[0])
    }
}

pub async fn resolve(value: &str) -> Result<Vec<SocketAddr>, String> {
    resolve_with_default(value, None).await
}

/// Client remotes may omit the port; omitted ports default to 443.
pub async fn resolve_client(value: &str) -> Result<Vec<SocketAddr>, String> {
    resolve_with_default(value, Some(DEFAULT_REMOTE_PORT)).await
}

pub async fn resolve_with_default(
    value: &str,
    default_port: Option<u16>,
) -> Result<Vec<SocketAddr>, String> {
    let (host, range) = split_remote_target(value)?;
    let ports = match range {
        Some(range) => parse_port_range(&range)?,
        None => {
            let port = default_port.ok_or("expected host:port or host:first-last")?;
            vec![port]
        }
    };
    resolve_host_ports(&host, ports).await
}

pub struct Ports {
    pub sockets: Vec<Arc<UdpSocket>>,
    pub rx: mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
}
impl Ports {
    pub async fn listen(bind: &str, enabled: bool) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel(1024);
        let mut sockets = Vec::new();
        if enabled {
            for (i, a) in resolve(bind).await?.into_iter().enumerate() {
                let sock = Arc::new(
                    UdpSocket::bind(a)
                        .await
                        .map_err(|e| format!("bind {a}: {e}"))?,
                );
                sockets.push(sock.clone());
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
                    while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                        if tx.send((i, peer, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
        Ok(Self { sockets, rx })
    }
    pub async fn reply(&self, addr: &(usize, SocketAddr), packet: &[u8]) {
        let _ = self.sockets[addr.0].send_to(packet, addr.1).await;
    }
}

pub fn next_candidate(remotes: &[SocketAddr], attempt: usize) -> Option<SocketAddr> {
    if remotes.is_empty() {
        None
    } else {
        Some(remotes[attempt % remotes.len()])
    }
}

pub async fn listen_tcp(bind: &str) -> Result<Vec<tokio::net::TcpListener>, String> {
    let mut listeners = Vec::new();
    for addr in resolve(bind).await? {
        listeners.push(
            tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("TCP bind {addr}: {e}"))?,
        );
    }
    Ok(listeners)
}

// Each downstream address and listen port gets a distinct connected UDP socket.
// The relay never sees session keys and never decrypts payloads.
pub async fn relay(bind: String, upstream: String, from: std::net::IpAddr) -> Result<(), String> {
    use std::{
        collections::HashMap,
        time::{Duration, Instant},
    };
    let fronts = resolve(&bind).await?;
    let ups = resolve(&upstream).await?;
    if fronts.len() != ups.len() && ups.len() != 1 {
        return Err(
            "middle bind and upstream ranges must match or upstream be a single port".into(),
        );
    }
    let (tx, mut rx) = mpsc::channel::<(usize, SocketAddr, Vec<u8>)>(1024);
    let mut sockets = Vec::new();
    for (i, addr) in fronts.iter().copied().enumerate() {
        let sock = Arc::new(UdpSocket::bind(addr).await.map_err(|e| e.to_string())?);
        sockets.push(sock.clone());
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 16385];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if tx.send((i, peer, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
    }
    let mut flows = HashMap::<
        (usize, SocketAddr),
        (Arc<UdpSocket>, Instant, tokio::task::JoinHandle<()>),
    >::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _=sweep.tick()=>flows.retain(|_,(_,last,task)|{
                if last.elapsed().as_secs()>=60 {task.abort();false}else{!task.is_finished()}
            }),
            packet=rx.recv()=>{
                let Some((index,peer,raw))=packet else {break};
                let n=raw.len();
                if peer.ip()!=from||n>16384{continue}
                if flows.len()>=256&&!flows.contains_key(&(index,peer)){continue}
                let target = ups[if ups.len()==1 {0} else {index.min(ups.len()-1)}];
                if let std::collections::hash_map::Entry::Vacant(slot)=flows.entry((index,peer)){
                    let back=Arc::new(UdpSocket::bind(if target.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"}).await.map_err(|e|e.to_string())?);
                    back.connect(target).await.map_err(|e|e.to_string())?;
                    let (src,dst)=(back.clone(),sockets[index].clone());
                    let task=tokio::spawn(async move{
                        let mut b=[0;16385];
                        while let Ok(n)=src.recv(&mut b).await{
                            if n<=16384{let _=dst.send_to(&b[..n],peer).await;}
                        }
                    });
                    slot.insert((back,Instant::now(),task));
                }
                let (sock,last,_)=flows.get_mut(&(index,peer)).unwrap();
                *last=Instant::now();
                let _=sock.send(&raw).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ranges() {
        let sparse = resolve("127.0.0.1:9011,9002-9003").await.unwrap();
        assert_eq!(
            sparse.iter().map(|a| a.port()).collect::<Vec<_>>(),
            [9011, 9002, 9003]
        );
        assert!(resolve("127.0.0.1:9000-9001,9001").await.is_err());
        for bad in ["localhost:0", "127.0.0.1:42-41", "[::1]:1-17", "host:65536"] {
            assert!(resolve(bad).await.is_err());
        }
        let addresses = resolve("[::1]:65520-65535").await.unwrap();
        assert_eq!(addresses.len(), 16);
        assert_eq!(addresses[15].port(), 65535);
    }

    #[test]
    fn failover_rotates_across_the_port_range() {
        let remotes = vec![
            "127.0.0.1:9000".parse().unwrap(),
            "127.0.0.1:9001".parse().unwrap(),
        ];
        assert_eq!(next_candidate(&remotes, 0).unwrap().port(), 9000);
        assert_eq!(next_candidate(&remotes, 1).unwrap().port(), 9001);
        assert_eq!(next_candidate(&remotes, 2).unwrap().port(), 9000);
    }

    #[test]
    fn split_remote_accepts_omitted_ports_and_brackets() {
        assert_eq!(
            split_remote_target("example.com").unwrap(),
            ("example.com".into(), None)
        );
        assert_eq!(
            split_remote_target("1.2.3.4").unwrap(),
            ("1.2.3.4".into(), None)
        );
        assert_eq!(
            split_remote_target("[2001:db8::1]").unwrap(),
            ("[2001:db8::1]".into(), None)
        );
        assert_eq!(
            split_remote_target("example.com:9000").unwrap(),
            ("example.com".into(), Some("9000".into()))
        );
        assert_eq!(
            split_remote_target("[::1]:9000-9001").unwrap(),
            ("[::1]".into(), Some("9000-9001".into()))
        );
        assert!(split_remote_target("2001:db8::1").is_err());
        assert!(split_remote_target("").is_err());
    }

    #[tokio::test]
    async fn client_resolve_defaults_omitted_port_to_443() {
        let addrs = resolve_client("127.0.0.1").await.unwrap();
        assert_eq!(addrs[0].port(), 443);
        let explicit = resolve_client("127.0.0.1:9000").await.unwrap();
        assert_eq!(explicit[0].port(), 9000);
        let v6 = resolve_client("[::1]").await.unwrap();
        assert_eq!(v6[0].port(), 443);
        assert!(resolve("127.0.0.1").await.is_err());
        assert!(resolve("example.com").await.is_err());
    }

    #[test]
    fn dns_switch_keeps_active_ip_when_still_present() {
        let active: IpAddr = "192.0.2.10".parse().unwrap();
        let same = vec!["192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap()];
        assert_eq!(dns_switch_target(active, &same), None);
        let moved = vec!["192.0.2.11".parse().unwrap()];
        assert_eq!(
            dns_switch_target(active, &moved),
            Some("192.0.2.11".parse().unwrap())
        );
        assert_eq!(dns_switch_target(active, &[]), None);
        assert!(remote_is_hostname("vpn.example"));
        assert!(!remote_is_hostname("127.0.0.1:443"));
        assert!(!remote_is_hostname("[::1]"));
    }
}
