//! Transparent splice to a configured real website for unmatched probes.
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;

static FALLBACK_SLOTS: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

fn slots() -> Arc<Semaphore> {
    FALLBACK_SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(32)))
        .clone()
}

pub fn spawn_udp(front: Arc<UdpSocket>, peer: SocketAddr, first: Vec<u8>, dest: SocketAddr) {
    tokio::spawn(async move {
        let Ok(_permit) = slots().try_acquire_owned() else {
            return;
        };
        let _ = splice_udp(&front, peer, &first, dest).await;
    });
}

pub async fn splice_tcp(mut inbound: TcpStream, first: &[u8], dest: &str) -> Result<(), String> {
    let mut outbound = TcpStream::connect(dest)
        .await
        .map_err(|e| format!("fallback connect {dest}: {e}"))?;
    outbound
        .write_all(first)
        .await
        .map_err(|e| format!("fallback write: {e}"))?;
    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    Ok(())
}

pub async fn splice_udp(
    front: &UdpSocket,
    peer: SocketAddr,
    first: &[u8],
    dest: SocketAddr,
) -> Result<(), String> {
    let back = UdpSocket::bind(if dest.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .map_err(|e| e.to_string())?;
    back.connect(dest).await.map_err(|e| e.to_string())?;
    back.send(first).await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    if let Ok(Ok(n)) =
        tokio::time::timeout(std::time::Duration::from_secs(2), back.recv(&mut buf)).await
    {
        let _ = front.send_to(&buf[..n], peer).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn fallback_spawn_does_not_block_caller() {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = front.local_addr().unwrap();
        let started = std::time::Instant::now();
        spawn_udp(
            front,
            peer,
            b"probe".to_vec(),
            "127.0.0.1:9".parse().unwrap(),
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(200));
    }
}

pub async fn read_tcp_probe(tcp: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 5];
    tcp.read_exact(&mut buf).await?;
    if buf[0] == 0x16 {
        let n = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        buf.resize(5 + n, 0);
        tcp.read_exact(&mut buf[5..]).await?;
    } else {
        let mut extra = vec![0u8; 1024];
        let n = tcp.read(&mut extra).await.unwrap_or(0);
        buf.extend_from_slice(&extra[..n]);
    }
    Ok(buf)
}
