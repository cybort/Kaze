//! Standard QUIC DATAGRAM transport. Use a bounded unidirectional stream
//! for a frame exceeding the currently discovered datagram MTU.
use super::SessionHeader;
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint,
};
use std::sync::Arc;
use tokio::sync::mpsc;
type Output = mpsc::Sender<Vec<u8>>;
type Incoming = mpsc::Sender<(u64, Vec<u8>, Output)>;

fn writer(conn: Connection) -> Output {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(512);
    tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            if conn.max_datagram_size().is_some_and(|m| packet.len() <= m) {
                if conn.send_datagram_wait(packet.into()).await.is_err() {
                    break;
                }
            } else {
                let Ok(mut s) = conn.open_uni().await else {
                    break;
                };
                if s.write_all(&packet).await.is_err() || s.finish().is_err() {
                    break;
                }
            }
        }
    });
    tx
}
async fn read(conn: &Connection) -> Option<Vec<u8>> {
    tokio::select! {
        p=conn.read_datagram()=>Some(p.ok()?.to_vec()),
        s=conn.accept_uni()=>tokio::time::timeout(std::time::Duration::from_secs(5),s.ok()?.read_to_end(4096)).await.ok()?.ok(),
    }
}
pub fn serve(bind: &str, cfg: rustls::ServerConfig, tx: Incoming) -> Result<(), String> {
    let crypto = QuicServerConfig::try_from(cfg).map_err(|e| e.to_string())?;
    let ep = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        bind.parse().map_err(|_| "invalid QUIC bind")?,
    )
    .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        while let Some(request) = ep.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(conn) = request.await else { return };
                let out = writer(conn.clone());
                while let Some(pkt) = read(&conn).await {
                    if let Ok(h) = SessionHeader::unpack(&pkt) {
                        if tx.send((h.session_id, pkt, out.clone())).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    Ok(())
}
pub async fn client(
    server: &str,
    name: &str,
    cfg: rustls::ClientConfig,
    tx: Output,
) -> Result<Output, String> {
    let addr = tokio::net::lookup_host(server)
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("missing address")?;
    let mut ep = Endpoint::client(
        if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .unwrap(),
    )
    .map_err(|e| e.to_string())?;
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cfg).map_err(|e| e.to_string())?,
    )));
    let conn = ep
        .connect(addr, name)
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;
    let out = writer(conn.clone());
    tokio::spawn(async move {
        let _endpoint = ep;
        while let Some(pkt) = read(&conn).await {
            if tx.send(pkt).await.is_err() {
                break;
            }
        }
    });
    Ok(out)
}
