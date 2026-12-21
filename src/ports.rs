use std::{net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc};

pub async fn resolve(value: &str) -> Result<Vec<SocketAddr>, String> {
    let (host, range) = value
        .rsplit_once(':')
        .ok_or("expected host:port or host:first-last")?;
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let a = first.parse::<u16>().map_err(|_| "invalid port")?;
    let b = last.parse::<u16>().map_err(|_| "invalid end port")?;
    if a == 0 || a > b || b - a >= 16 {
        return Err("expected 1..16 consecutive nonzero ports".into());
    }
    let addr = tokio::net::lookup_host(format!("{host}:{a}"))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    Ok((a..=b).map(|p| SocketAddr::new(addr.ip(), p)).collect())
}
pub struct Ports {
    sockets: Vec<Arc<UdpSocket>>,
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
                    let mut buf = [0u8; 4096];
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

// Each downstream address gets a distinct connected UDP socket. No session
// keys or destination supplied by a packet are used by the relay.
pub async fn relay(bind: String, upstream: String, from: std::net::IpAddr) -> Result<(), String> {
    use std::{
        collections::HashMap,
        time::{Duration, Instant},
    };
    let front = Arc::new(UdpSocket::bind(bind).await.map_err(|e| e.to_string())?);
    let target = tokio::net::lookup_host(upstream)
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("invalid upstream")?;
    let mut flows =
        HashMap::<SocketAddr, (Arc<UdpSocket>, Instant, tokio::task::JoinHandle<()>)>::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    let mut buf = [0; 4097];
    loop {
        tokio::select! {
            _=sweep.tick()=>flows.retain(|_,(_,last,task)|{
                if last.elapsed().as_secs()>=60 {task.abort();false}else{!task.is_finished()}
            }),
            packet=front.recv_from(&mut buf)=>{
                let(n,peer)=packet.map_err(|e|e.to_string())?;
                if peer.ip()!=from||n>4096{continue}
                if flows.len()>=64&&!flows.contains_key(&peer){continue}
                if let std::collections::hash_map::Entry::Vacant(slot)=flows.entry(peer){
                    let back=Arc::new(UdpSocket::bind(if target.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"}).await.map_err(|e|e.to_string())?);
                    back.connect(target).await.map_err(|e|e.to_string())?;
                    let (src,dst)=(back.clone(),front.clone());
                    let task=tokio::spawn(async move{
                        let mut b=[0;4097];
                        while let Ok(n)=src.recv(&mut b).await{
                            if n<=4096{let _=dst.send_to(&b[..n],peer).await;}
                        }
                    });
                    slot.insert((back,Instant::now(),task));
                }
                let (sock,last,_)=flows.get_mut(&peer).unwrap();
                *last=Instant::now();
                let _=sock.send(&buf[..n]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ranges() {
        for bad in ["localhost:0", "127.0.0.1:42-41", "[::1]:1-17", "host:65536"] {
            assert!(resolve(bad).await.is_err());
        }
        let addresses = resolve("[::1]:65520-65535").await.unwrap();
        assert_eq!(addresses.len(), 16);
        assert_eq!(addresses[15].port(), 65535);
    }
}
