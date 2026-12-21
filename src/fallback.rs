//! Transparent splice to a configured real website for unmatched probes.
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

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
