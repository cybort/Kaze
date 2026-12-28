//! Fake-TCP TLS 1.3 record camouflage.
//!
//! `--faketcp-camouflage none` keeps the historical plaintext Kaze frames on
//! the fake-TCP payload. `--faketcp-camouflage tls` runs a profile-shaped TLS
//! 1.3 handshake after the fake-TCP handshake and then wraps every Kaze frame
//! in TLS Application Data records (`0x17 0x03 0x03 <len>`).

use crate::chrome::{self, ClientHello};
use crate::faketcp::FakeTcp;
use crate::profile::HandshakeProfile;
use crate::tls13::{self, Identity, TlsAppSession};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

/// Extra outer bytes versus plain fake-TCP, including the datagram sequence.
pub const FAKETCP_TLS_OVERHEAD: usize = 20 + crate::tls13::CAMOUFLAGE_TLS_RESERVE;
const HANDSHAKE_SEGMENT: usize = 1200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeTcpCamouflage {
    None,
    Tls,
}

impl FakeTcpCamouflage {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "plain" => Ok(Self::None),
            "tls" | "tls13" | "tls1.3" => Ok(Self::Tls),
            other => Err(format!(
                "unknown --faketcp-camouflage {other:?}; expected none or tls"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls => "tls",
        }
    }

    pub fn enabled(self) -> bool {
        matches!(self, Self::Tls)
    }
}

struct PumpGuard {
    task: tokio::task::JoinHandle<()>,
}

impl PumpGuard {
    async fn finish(mut self) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut self.task).await;
        self.task.abort();
    }
}

impl Drop for PumpGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn spawn_exclusive_pump(
    ft: Arc<FakeTcp>,
    remote: SocketAddr,
    mut fake_io: tokio::io::DuplexStream,
) -> PumpGuard {
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                biased;
                read = fake_io.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if send_segmented(&ft, remote, &buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                frame = ft.recv_frame() => {
                    match frame {
                        Ok((peer, pkt)) if peer == remote => {
                            if fake_io.write_all(&pkt).await.is_err() {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
    });
    PumpGuard { task }
}

fn spawn_queued_pump(
    ft: Arc<FakeTcp>,
    remote: SocketAddr,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    mut fake_io: tokio::io::DuplexStream,
    prelude: Vec<u8>,
) -> PumpGuard {
    let task = tokio::spawn(async move {
        if !prelude.is_empty() && fake_io.write_all(&prelude).await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                biased;
                read = fake_io.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if send_segmented(&ft, remote, &buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                frame = inbound.recv() => {
                    match frame {
                        Some(pkt) => {
                            if fake_io.write_all(&pkt).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });
    PumpGuard { task }
}

pub fn looks_like_tls_record(payload: &[u8]) -> bool {
    payload.len() >= 5 && matches!(payload[0], 0x14 | 0x16 | 0x17) && payload[1] == 0x03
}

pub fn looks_like_http_probe(payload: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"OPTIONS ",
        b"CONNECT ",
        b"HTTP/",
        b"PRI ",
    ];
    PREFIXES.iter().any(|p| payload.starts_with(p))
}

/// Only retain partial input while it can still form a bounded handshake record.
pub fn incomplete_client_hello(payload: &[u8]) -> bool {
    if payload.first() != Some(&0x16) || payload.get(1).is_some_and(|v| *v != 3) {
        return false;
    }
    if payload.len() < 5 {
        return true;
    }
    let n = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    (4..=tls13::MAX_RECORD_BODY).contains(&n)
        && payload.len() < 5 + n
        && payload.get(5).is_none_or(|kind| *kind == 1)
}

pub fn parse_tls_client_hello(payload: &[u8]) -> Option<(Vec<u8>, ClientHello)> {
    if !looks_like_tls_record(payload) || payload[0] != 0x16 {
        return None;
    }
    let n = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if n > tls13::MAX_RECORD_BODY || payload.len() < 5 + n {
        return None;
    }
    let record = &payload[..5 + n];
    chrome::parse_client_hello(record)
        .ok()
        .map(|h| (record.to_vec(), h))
}

pub async fn client_handshake(
    ft: Arc<FakeTcp>,
    remote: SocketAddr,
    psk: &[u8],
    server_name: &str,
    ca: Option<&std::path::Path>,
    profile: &dyn HandshakeProfile,
) -> Result<(TlsAppSession, Vec<u8>), String> {
    let (tls_io, fake_io) = tokio::io::duplex(64 * 1024);
    let pump = spawn_exclusive_pump(ft, remote, fake_io);
    let (mut io, session) =
        tls13::client_handshake_with_profile_io(tls_io, psk, server_name, ca, profile).await?;
    let leftover = drain_duplex(&mut io).await;
    drop(io);
    pump.finish().await;
    Ok((session, leftover))
}

async fn drain_duplex(io: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut leftover = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_millis(20), io.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => leftover.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => break,
        }
    }
    leftover
}

pub async fn server_handshake(
    ft: Arc<FakeTcp>,
    remote: SocketAddr,
    first: &[u8],
    inbound: mpsc::Receiver<Vec<u8>>,
    identity: &Identity,
) -> Result<(TlsAppSession, Vec<u8>), String> {
    let (record, hello) =
        parse_tls_client_hello(first).ok_or("fake-tcp camouflage expected TLS ClientHello")?;
    let prelude = if first.len() > record.len() {
        first[record.len()..].to_vec()
    } else {
        Vec::new()
    };
    let (tls_io, fake_io) = tokio::io::duplex(64 * 1024);
    let pump = spawn_queued_pump(ft, remote, inbound, fake_io, prelude);
    let (mut io, session) = tls13::server_handshake_io(tls_io, &record, &hello, identity).await?;
    let leftover = drain_duplex(&mut io).await;
    drop(io);
    pump.finish().await;
    Ok((session, leftover))
}

pub async fn send_segmented(ft: &FakeTcp, remote: SocketAddr, data: &[u8]) -> Result<(), String> {
    let mss = ft
        .peer_mss(remote)
        .await
        .map(|m| m as usize)
        .unwrap_or(HANDSHAKE_SEGMENT)
        .clamp(256, 1400);
    for chunk in data.chunks(mss) {
        ft.send_frame(remote, chunk).await?;
    }
    Ok(())
}

/// Accumulate Fake-TCP payloads until a complete TLS ClientHello record is present.
pub fn take_client_hello(buf: &mut Vec<u8>, payload: &[u8]) -> Option<(Vec<u8>, ClientHello)> {
    buf.extend_from_slice(payload);
    if incomplete_client_hello(buf) {
        return None;
    }
    let parsed = parse_tls_client_hello(buf);
    if parsed.is_none() {
        buf.clear();
    }
    parsed.map(|(record, hello)| {
        buf.drain(..record.len());
        (record, hello)
    })
}

/// Shared per-path TLS codec used by the CLI send/recv loops.
#[derive(Clone)]
pub struct CamouflagePath {
    inner: Arc<Mutex<TlsAppSession>>,
}

impl CamouflagePath {
    pub fn new(session: TlsAppSession) -> Self {
        Self {
            inner: Arc::new(Mutex::new(session)),
        }
    }

    pub async fn seal(&self, frame: &[u8]) -> Result<Vec<u8>, String> {
        self.inner
            .lock()
            .await
            .seal_datagram(frame)
            .map_err(|e| e.to_string())
    }

    pub async fn replace(&self, session: TlsAppSession) {
        *self.inner.lock().await = session;
    }

    pub async fn open(&self, wire: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let mut guard = self.inner.lock().await;
        match guard.open_datagram(wire) {
            Ok(Some(pkt)) => Ok(vec![pkt]),
            Ok(None) => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub async fn open_many(&self, wires: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let mut out = Vec::new();
        let mut rest = wires;
        while rest.len() >= 5 {
            let n = u16::from_be_bytes([rest[3], rest[4]]) as usize;
            if rest.len() < 5 + n {
                break;
            }
            out.extend(self.open(&rest[..5 + n]).await?);
            rest = &rest[5 + n..];
        }
        Ok(out)
    }
}

pub fn wire_hides_kaze_magic(wire: &[u8]) -> bool {
    !wire.windows(2).any(|w| w == b"KZ")
        && wire.len() >= 5
        && wire[0] == 0x17
        && wire[1] == 0x03
        && wire[2] == 0x03
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ChromeProfile;
    use crate::tls13::Identity;
    use std::path::PathBuf;

    fn make_certs(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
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

    fn load_identity(cert: &PathBuf, key: &PathBuf) -> Identity {
        let cert_pem = std::fs::read(cert).unwrap();
        let key_pem = std::fs::read(key).unwrap();
        let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key_der = rustls_pemfile::private_key(&mut key_pem.as_slice())
            .unwrap()
            .unwrap();
        Identity {
            certs: certs.into_iter().map(|c| c.to_vec()).collect(),
            key_pkcs8_or_pkcs1: key_der.secret_der().to_vec(),
            pkcs1: matches!(key_der, rustls_pki_types::PrivateKeyDer::Pkcs1(_)),
        }
    }

    #[test]
    fn camouflage_flag_parses_none_and_tls() {
        assert_eq!(
            FakeTcpCamouflage::parse("none").unwrap(),
            FakeTcpCamouflage::None
        );
        assert_eq!(
            FakeTcpCamouflage::parse("TLS").unwrap(),
            FakeTcpCamouflage::Tls
        );
        assert!(FakeTcpCamouflage::parse("quic").is_err());
    }

    #[test]
    fn classifies_http_and_tls_probes() {
        assert!(looks_like_http_probe(b"GET / HTTP/1.1\r\n"));
        assert!(looks_like_tls_record(&[
            0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4
        ]));
        assert!(!looks_like_http_probe(b"KZ.............."));
    }

    #[tokio::test]
    async fn userspace_tls_camouflage_hides_kz_and_round_trips() {
        std::env::set_var("KAZE_FAKETCP_USERSPACE", "1");
        let dir = std::env::temp_dir().join(format!("kaze-camo-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let (ca, cert, key) = make_certs(&dir);
        let identity = load_identity(&cert, &key);
        let psk = vec![0x11u8; 32];

        let server = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                Vec::new(),
                crate::profile::TcpStackProfile::linux(),
                true,
            )
            .await
            .unwrap(),
        );
        let local = server.local_addr();
        let client = Arc::new(
            FakeTcp::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                vec![local],
                crate::profile::TcpStackProfile::linux(),
                false,
            )
            .await
            .unwrap(),
        );

        let (tx, mut rx) = mpsc::channel(32);
        let pump = {
            let server = server.clone();
            tokio::spawn(async move {
                while let Ok((peer, pkt)) = server.recv_frame().await {
                    if tx.send((peer, pkt)).await.is_err() {
                        break;
                    }
                }
            })
        };
        let server_hs = {
            let server = server.clone();
            tokio::spawn(async move {
                let (peer, mut first) = rx.recv().await.unwrap();
                assert!(looks_like_tls_record(&first), "first payload must be TLS");
                while parse_tls_client_hello(&first).is_none() {
                    let (p, pkt) = rx.recv().await.unwrap();
                    if p == peer {
                        first.extend_from_slice(&pkt);
                    }
                }
                let (rest_tx, rest_rx) = mpsc::channel(32);
                tokio::spawn(async move {
                    while let Some((p, pkt)) = rx.recv().await {
                        if p == peer && rest_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                });
                let (session, leftover) =
                    server_handshake(server, peer, &first, rest_rx, &identity)
                        .await
                        .unwrap();
                (session, leftover)
            })
        };

        client.connect(local).await.unwrap();
        client.wait_established(local).await.unwrap();
        let (client_app, client_leftover) = client_handshake(
            client.clone(),
            local,
            &psk,
            "localhost",
            Some(ca.as_path()),
            &ChromeProfile,
        )
        .await
        .unwrap();
        let (mut server_app, leftover) = server_hs.await.unwrap();
        let _ = client_leftover;
        pump.abort();
        assert!(leftover.is_empty() || leftover[0] == 0x17);

        let mut client_app = client_app;
        let kaze = b"KZ-not-on-wire-frame-body";
        let first = client_app.seal_datagram(kaze).unwrap();
        assert!(first.len() - kaze.len() <= tls13::CAMOUFLAGE_TLS_RESERVE);
        assert_eq!(
            client_app
                .seal_datagram(&vec![0; 18_406])
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        let second = client_app.seal_datagram(b"KZ-second").unwrap();
        assert!(wire_hides_kaze_magic(&first), "wire={first:?}");
        assert_eq!(&first[..3], &[0x17, 0x03, 0x03]);
        // Drop the first datagram and deliver the second out of order.
        assert!(server_app.open_datagram(&second).unwrap().is_some());
        assert_eq!(
            server_app.open_datagram(&second).unwrap(),
            None,
            "duplicate datagram must be ignored"
        );
        assert_eq!(
            server_app.open_datagram(&first).unwrap().as_deref(),
            Some(kaze.as_slice())
        );

        let largest = vec![0; 18_405];
        let wire = client_app.seal_datagram(&largest).unwrap();
        assert_eq!(server_app.open_datagram(&wire).unwrap(), Some(largest));
        let reply = b"KZ-reply";
        let wire = server_app.seal_datagram(reply).unwrap();
        assert!(wire_hides_kaze_magic(&wire));
        assert_eq!(
            client_app.open_datagram(&wire).unwrap().as_deref(),
            Some(reply.as_slice())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_hello_accumulates_across_segments() {
        let record = vec![0x16, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4];
        let mut buf = Vec::new();
        assert!(take_client_hello(&mut buf, &record[..3]).is_none());
        // Incomplete parse is expected until the handshake bytes form a ClientHello.
        assert!(buf.len() >= 3);
        assert!(take_client_hello(&mut buf, &record[3..]).is_none());
        assert!(buf.is_empty());
        for invalid in [
            [0x17, 3, 3, 0, 0],
            [0x16, 3, 3, 255, 255],
            [0x16, 3, 3, 0, 0],
        ] {
            assert!(take_client_hello(&mut buf, &invalid).is_none());
            assert!(buf.is_empty());
        }
    }
}
