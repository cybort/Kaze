use std::{net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc};

pub async fn resolve(value: &str) -> Result<Vec<SocketAddr>, String> {
    let (host, range) = value
        .rsplit_once(':')
        .ok_or("expected host:port or host:first-last")?;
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
}
