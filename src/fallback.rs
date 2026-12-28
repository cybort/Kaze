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
    let mut outbound = connect_fallback_tcp(dest).await?;
    outbound
        .write_all(first)
        .await
        .map_err(|e| format!("fallback write: {e}"))?;
    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    Ok(())
}

async fn connect_fallback_tcp(dest: &str) -> Result<TcpStream, String> {
    let mut last = format!("fallback connect {dest}: no address");
    for remote in tokio::net::lookup_host(dest)
        .await
        .map_err(|e| format!("fallback connect {dest}: {e}"))?
    {
        match crate::iface::connect_tcp_bound(remote).await {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("fallback connect {dest}: {e}"),
        }
    }
    Err(last)
}

/// Relay a non-Kaze fake-TCP probe to `--fallback`.
///
/// `inbound` yields later payloads from the same fake-TCP peer. The splice is
/// bounded by the shared fallback semaphore, a 30 s idle timeout, and 16 KiB
/// copy buffers. FIN/RST or either side closing ends the relay.
pub fn spawn_faketcp(
    ft: std::sync::Arc<crate::faketcp::FakeTcp>,
    peer: SocketAddr,
    generation: u64,
    first: Vec<u8>,
    dest: String,
    inbound: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(_permit) = slots().try_acquire_owned() else {
            let _ = ft.close_conn_if_generation(peer, generation).await;
            return;
        };
        let _ = splice_faketcp(ft, peer, generation, first, dest, inbound).await;
    })
}

/// The demultiplexer owns peer closure and checks the route identity on completion.
pub async fn relay_faketcp(
    ft: std::sync::Arc<crate::faketcp::FakeTcp>,
    peer: SocketAddr,
    generation: u64,
    first: Vec<u8>,
    dest: String,
    inbound: tokio::sync::mpsc::Receiver<Vec<u8>>,
    fin_clock: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) {
    let Ok(_permit) = slots().try_acquire_owned() else {
        return;
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let _ = splice_faketcp_inner(
        ft, peer, generation, first, dest, inbound, deadline, fin_clock,
    )
    .await;
}

pub async fn splice_faketcp(
    ft: std::sync::Arc<crate::faketcp::FakeTcp>,
    peer: SocketAddr,
    generation: u64,
    first: Vec<u8>,
    dest: String,
    inbound: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> Result<(), String> {
    let idle = std::time::Duration::from_secs(30);
    let deadline = tokio::time::Instant::now() + idle;
    let (_tx, fin_clock) = tokio::sync::watch::channel(None);
    let result = splice_faketcp_inner(
        ft.clone(),
        peer,
        generation,
        first,
        dest,
        inbound,
        deadline,
        fin_clock,
    )
    .await;
    let _ = ft.close_conn_if_generation(peer, generation).await;
    result
}

async fn splice_faketcp_inner(
    ft: std::sync::Arc<crate::faketcp::FakeTcp>,
    peer: SocketAddr,
    generation: u64,
    first: Vec<u8>,
    dest: String,
    mut inbound: tokio::sync::mpsc::Receiver<Vec<u8>>,
    deadline: tokio::time::Instant,
    fin_clock: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
) -> Result<(), String> {
    let mut outbound = tokio::time::timeout_at(deadline, connect_fallback_tcp(&dest))
        .await
        .map_err(|_| "fallback connect timed out".to_string())??;
    tokio::time::timeout_at(deadline, outbound.write_all(&first))
        .await
        .map_err(|_| "fallback write timed out".to_string())?
        .map_err(|e| format!("fallback write: {e}"))?;
    let idle = std::time::Duration::from_secs(30);
    let mut buf = vec![0u8; 1400];
    loop {
        let fin_deadline = *fin_clock.borrow();
        if fin_deadline.is_some_and(|until| tokio::time::Instant::now() >= until) {
            break;
        }
        let write_budget = match fin_deadline {
            Some(until) => until
                .saturating_duration_since(tokio::time::Instant::now())
                .min(idle),
            None => idle,
        };
        if write_budget.is_zero() {
            break;
        }
        tokio::select! {
            biased;
            frame = tokio::time::timeout(write_budget, inbound.recv()) => {
                match frame {
                    Ok(Some(pkt)) => {
                        if pkt.len() > 16384 {
                            break;
                        }
                        if tokio::time::timeout(write_budget, outbound.write_all(&pkt))
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_none()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        // Queued FIN payloads are drained. Backend replies cannot
                        // be delivered after fake-TCP leaves Established.
                        let _ = outbound.shutdown().await;
                        break;
                    }
                    Err(_) => break,
                }
            }
            read = tokio::time::timeout(idle, outbound.read(&mut buf)) => {
                match read {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        if ft.send_frame_if_generation(peer, generation, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = outbound.shutdown().await;
    Ok(())
}

pub async fn splice_udp(
    front: &UdpSocket,
    peer: SocketAddr,
    first: &[u8],
    dest: SocketAddr,
) -> Result<(), String> {
    let back = crate::iface::bind_udp_socket(if dest.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    })
    .await?;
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

    #[tokio::test]
    async fn faketcp_fallback_relays_http_probe_and_cleans_up() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = http.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET "));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let server = std::sync::Arc::new(
            crate::faketcp::FakeTcp::bind("127.0.0.1:0".parse().unwrap(), Vec::new())
                .await
                .unwrap(),
        );
        let local = server.local_addr();
        let client = std::sync::Arc::new(
            crate::faketcp::FakeTcp::bind(local_client_bind(), vec![local])
                .await
                .unwrap(),
        );
        let server_task = {
            let server = server.clone();
            tokio::spawn(async move {
                let (peer, first) = server.recv_frame().await.unwrap();
                let generation = server.conn_generation(peer).await.unwrap_or(0);
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                spawn_faketcp(
                    server.clone(),
                    peer,
                    generation,
                    first,
                    http_addr.to_string(),
                    rx,
                );
                while let Ok((p, pkt)) = server.recv_frame().await {
                    if p == peer && tx.send(pkt).await.is_err() {
                        break;
                    }
                }
            })
        };
        client.connect(local).await.unwrap();
        client.wait_established(local).await.unwrap();
        client
            .send_frame(local, b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n")
            .await
            .unwrap();
        let (_peer, reply) =
            tokio::time::timeout(std::time::Duration::from_secs(3), client.recv_frame())
                .await
                .unwrap()
                .unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        let _ = client.close_conn(local).await;
        server_task.abort();
    }

    fn local_client_bind() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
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
