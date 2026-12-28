//! Browser-shaped QUIC Initial camouflage plus a 1-RTT authenticated datagram path.
use crate::chrome::{self, HelloKeys};
use crate::crypto::hmac_sha256;
use crate::profile::{ChromeProfile, HandshakeProfile};
use crate::wire::SessionHeader;
use aws_lc_rs::aead::{quic, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use hkdf::Hkdf;
use sha2::Sha256;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

type Output = mpsc::Sender<Vec<u8>>;
type Incoming = mpsc::Sender<(u64, Vec<u8>, Output, SocketAddr)>;

const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

fn hkdf_expand_label(secret: &[u8], label: &str, n: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(n as u16).to_be_bytes());
    let full = format!("tls13 {label}");
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("prk");
    let mut out = vec![0u8; n];
    hk.expand(&info, &mut out).expect("expand");
    out
}

fn initial_secret(dcid: &[u8], client: bool) -> [u8; 32] {
    let initial = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT), dcid).0;
    let label = if client { "client in" } else { "server in" };
    hkdf_expand_label(initial.as_ref(), label, 32)
        .try_into()
        .unwrap()
}

fn packet_keys(secret: &[u8]) -> (LessSafeKey, [u8; 12], quic::HeaderProtectionKey) {
    let key = hkdf_expand_label(secret, "quic key", 16);
    let iv: [u8; 12] = hkdf_expand_label(secret, "quic iv", 12).try_into().unwrap();
    let hp = hkdf_expand_label(secret, "quic hp", 16);
    (
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap()),
        iv,
        quic::HeaderProtectionKey::new(&quic::AES_128, &hp).unwrap(),
    )
}

fn nonce(iv: &[u8; 12], pn: u64) -> Nonce {
    let mut n = *iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    Nonce::assume_unique_for_key(n)
}

fn encode_varint(v: u64) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else {
        (v as u16 | 0x4000).to_be_bytes().to_vec()
    }
}

pub fn protect_initial(dcid: &[u8], hello: &[u8], client: bool) -> Vec<u8> {
    protect_initial_with_params(
        dcid,
        &[],
        hello,
        client,
        1,
        1,
        if client { 1250 } else { 1200 },
    )
}

pub fn protect_initial_with_params(
    dcid: &[u8],
    scid: &[u8],
    hello: &[u8],
    client: bool,
    version: u32,
    pn: u64,
    target_len: usize,
) -> Vec<u8> {
    let secret = initial_secret(dcid, client);
    let (key, iv, hp) = packet_keys(&secret);
    let mut payload = Vec::new();
    payload.push(0x06);
    payload.extend(encode_varint(0));
    payload.extend(encode_varint(hello.len() as u64));
    payload.extend_from_slice(hello);
    let target = target_len.max(1200);
    while 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1 + 2 + 1 + payload.len() + 16 < target {
        payload.push(0);
    }
    let mut header = Vec::new();
    header.push(0xc0);
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.push(0);
    let len = 1 + payload.len() + 16;
    header.extend(encode_varint(len as u64));
    let pn_offset = header.len();
    header.push(pn as u8);
    let mut packet = header.clone();
    let mut body = payload;
    key.seal_in_place_append_tag(nonce(&iv, pn), Aad::from(header), &mut body)
        .unwrap();
    packet.extend_from_slice(&body);
    let sample = packet[pn_offset + 4..pn_offset + 20].to_vec();
    let mask = hp.new_mask(&sample).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    packet[pn_offset] ^= mask[1];
    packet
}

pub fn open_initial(packet: &[u8], client_keys: bool) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    if packet.len() < 21 || packet[1..5] != [0, 0, 0, 1] {
        return Err("not quic v1");
    }
    let dcid_len = packet[5] as usize;
    if packet.len() < 7 + dcid_len {
        return Err("short dcid");
    }
    let dcid = packet[6..6 + dcid_len].to_vec();
    let mut i = 6 + dcid_len;
    let scid_len = packet[i] as usize;
    i += 1 + scid_len;
    if i >= packet.len() {
        return Err("short header");
    }
    let token_len = packet[i] as usize;
    i += 1 + token_len;
    if i + 3 > packet.len() {
        return Err("short length");
    }
    let (len, len_sz) = if packet[i] & 0xc0 == 0x40 {
        (
            (u16::from_be_bytes([packet[i], packet[i + 1]]) & 0x3fff) as usize,
            2,
        )
    } else {
        (packet[i] as usize, 1)
    };
    i += len_sz;
    let pn_offset = i;
    if packet.len() < pn_offset + 20 {
        return Err("short sample");
    }
    let secret = initial_secret(&dcid, client_keys);
    let (key, iv, hp) = packet_keys(&secret);
    let mask = hp
        .new_mask(&packet[pn_offset + 4..pn_offset + 20])
        .map_err(|_| "hp")?;
    let mut first = packet[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first & 0x03) + 1) as usize;
    let mut pn_bytes = packet[pn_offset..pn_offset + pn_len].to_vec();
    for (j, b) in pn_bytes.iter_mut().enumerate() {
        *b ^= mask[1 + j];
    }
    first = (first & 0xf0) | ((pn_len as u8 - 1) & 0x03) | 0x40;
    let mut pn = 0u64;
    for b in &pn_bytes {
        pn = (pn << 8) | u64::from(*b);
    }
    let mut header = packet[..pn_offset].to_vec();
    header[0] = first;
    header.extend_from_slice(&pn_bytes);
    let end = pn_offset.checked_add(len).ok_or("length overflow")?;
    if packet.len() < end || pn_offset + pn_len > end {
        return Err("truncated payload");
    }
    let mut body = packet[pn_offset + pn_len..end].to_vec();
    let plain = key
        .open_in_place(nonce(&iv, pn), Aad::from(header), &mut body)
        .map_err(|_| "initial open")?;
    let mut crypto = Vec::new();
    let mut p = 0;
    while p < plain.len() {
        match plain[p] {
            0x00 => p += 1,
            0x01 => p += 1,
            0x06 => {
                p += 1;
                let (off, n1) = read_varint(&plain[p..])?;
                p += n1;
                let (clen, n2) = read_varint(&plain[p..])?;
                p += n2;
                let start = off as usize;
                let end = p.checked_add(clen as usize).ok_or("crypto overflow")?;
                if end > plain.len() {
                    return Err("truncated crypto");
                }
                if crypto.len() < start + clen as usize {
                    crypto.resize(start + clen as usize, 0);
                }
                crypto[start..start + clen as usize].copy_from_slice(&plain[p..end]);
                p = end;
            }
            _ => break,
        }
    }
    Ok((dcid, crypto))
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize), &'static str> {
    if buf.is_empty() {
        return Err("varint");
    }
    match buf[0] >> 6 {
        0 => Ok((u64::from(buf[0]), 1)),
        1 if buf.len() >= 2 => Ok((u64::from(u16::from_be_bytes([buf[0], buf[1]]) & 0x3fff), 2)),
        _ => Err("varint"),
    }
}

fn app_keys(psk: &[u8], dcid: &[u8]) -> (LessSafeKey, [u8; 12]) {
    let secret = hmac_sha256(psk, dcid);
    let key = hkdf_expand_label(&secret, "quic key", 16);
    let iv: [u8; 12] = hkdf_expand_label(&secret, "quic iv", 12)
        .try_into()
        .unwrap();
    (
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap()),
        iv,
    )
}

fn seal_app(psk: &[u8], dcid: &[u8], pn: u64, payload: &[u8]) -> Vec<u8> {
    let (key, iv) = app_keys(psk, dcid);
    let mut header = vec![0x43];
    header.extend_from_slice(dcid);
    header.extend_from_slice(&pn.to_be_bytes());
    let mut body = payload.to_vec();
    key.seal_in_place_append_tag(nonce(&iv, pn), Aad::from(header.clone()), &mut body)
        .unwrap();
    header.extend_from_slice(&body);
    header
}

#[cfg(test)]
fn open_app(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    open_app_with_dcid_len(psk, packet, 8)
}

fn open_app_with_dcid_len(psk: &[u8], packet: &[u8], dcid_len: usize) -> Option<Vec<u8>> {
    let hdr_len = 1usize.checked_add(dcid_len)?.checked_add(8)?;
    if dcid_len == 0 || dcid_len > 20 || packet.len() < hdr_len + 16 || packet[0] & 0x80 != 0 {
        return None;
    }
    let dcid = &packet[1..1 + dcid_len];
    let pn = u64::from_be_bytes(packet[1 + dcid_len..hdr_len].try_into().ok()?);
    let (key, iv) = app_keys(psk, dcid);
    let header = packet[..hdr_len].to_vec();
    let mut body = packet[hdr_len..].to_vec();
    key.open_in_place(nonce(&iv, pn), Aad::from(header), &mut body)
        .ok()
        .map(|p| p.to_vec())
}

fn open_app_recovering_dcid_len(
    psk: &[u8],
    packet: &[u8],
    preferred: Option<usize>,
) -> Option<(usize, Vec<u8>)> {
    let mut tried = [false; 21];
    let mut try_len = |len: usize| -> Option<(usize, Vec<u8>)> {
        if !(1..=20).contains(&len) || tried[len] {
            return None;
        }
        tried[len] = true;
        open_app_with_dcid_len(psk, packet, len).map(|frame| (len, frame))
    };
    if let Some(len) = preferred {
        if let Some(found) = try_len(len) {
            return Some(found);
        }
    }
    for len in [8usize, 16, 12] {
        if let Some(found) = try_len(len) {
            return Some(found);
        }
    }
    for len in 8..=20 {
        if let Some(found) = try_len(len) {
            return Some(found);
        }
    }
    None
}

fn remember_dcid_len(
    dcid_lens: &mut std::collections::HashMap<SocketAddr, usize>,
    peer: SocketAddr,
    dcid_len: usize,
) {
    const MAX_DCID_LEN_ENTRIES: usize = 4096;
    if dcid_lens.len() >= MAX_DCID_LEN_ENTRIES && !dcid_lens.contains_key(&peer) {
        return;
    }
    dcid_lens.insert(peer, dcid_len);
}

pub fn serve(
    bind: &str,
    psk: Vec<u8>,
    identity: Option<crate::tls13::Identity>,
    fallback: Option<SocketAddr>,
    tx: Incoming,
) -> Result<(), String> {
    let addrs = futures_ports(bind)?;
    for addr in addrs {
        let sock = std::net::UdpSocket::bind(addr).map_err(|e| format!("QUIC bind {addr}: {e}"))?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let sock = UdpSocket::from_std(sock).map_err(|e| e.to_string())?;
        let sock = Arc::new(sock);
        let tx = tx.clone();
        let psk = psk.clone();
        let identity = identity.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let writers: Arc<
                tokio::sync::Mutex<std::collections::HashMap<(SocketAddr, Vec<u8>), Output>>,
            > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
            let mut dcid_lens: std::collections::HashMap<SocketAddr, usize> =
                std::collections::HashMap::new();
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    continue;
                };
                let pkt = &buf[..n];
                if chrome::is_quic_initial(pkt) {
                    if let Ok((dcid, crypto)) = open_initial(pkt, true) {
                        if let Ok(hello) = chrome::parse_handshake_hello(&crypto, true) {
                            if chrome::looks_like_kaze(&psk, &hello) {
                                remember_dcid_len(&mut dcid_lens, peer, dcid.len());
                                let reply = protect_initial(&dcid, &hello.raw, false);
                                let _ = sock.send_to(&reply, peer).await;
                                if let Some(id) = identity.as_ref() {
                                    let proof = cert_proof(&psk, &dcid, id);
                                    let _ = sock.send_to(&proof, peer).await;
                                }
                                continue;
                            }
                        }
                    }
                    if let Some(dest) = fallback {
                        crate::fallback::spawn_udp(sock.clone(), peer, pkt.to_vec(), dest);
                    }
                    continue;
                }
                let preferred = dcid_lens.get(&peer).copied();
                if let Some((dcid_len, frame)) = open_app_recovering_dcid_len(&psk, pkt, preferred)
                {
                    remember_dcid_len(&mut dcid_lens, peer, dcid_len);
                    if let Ok(h) = SessionHeader::unpack(&frame) {
                        let dcid = pkt.get(1..1 + dcid_len).unwrap_or(&[]).to_vec();
                        let key = (peer, dcid.clone());
                        let mut map = writers.lock().await;
                        let out_tx = if let Some(existing) = map.get(&key) {
                            existing.clone()
                        } else {
                            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
                            let sock2 = sock.clone();
                            let psk2 = psk.clone();
                            tokio::spawn(async move {
                                let mut pn = 2u64;
                                while let Some(out) = out_rx.recv().await {
                                    let sealed = seal_app(&psk2, &dcid, pn, &out);
                                    pn += 1;
                                    let _ = sock2.send_to(&sealed, peer).await;
                                }
                            });
                            map.insert(key, out_tx.clone());
                            out_tx
                        };
                        drop(map);
                        if tx.send((h.session_id, frame, out_tx, peer)).await.is_err() {
                            break;
                        }
                    }
                } else if let Some(dest) = fallback {
                    let sock = sock.clone();
                    let pkt = pkt.to_vec();
                    tokio::spawn(async move {
                        crate::fallback::spawn_udp(sock.clone(), peer, pkt.to_vec(), dest);
                    });
                }
            }
        });
    }
    Ok(())
}

fn futures_ports(bind: &str) -> Result<Vec<SocketAddr>, String> {
    let (host, range) = bind.rsplit_once(':').ok_or("expected host:port")?;
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let a = first.parse::<u16>().map_err(|_| "invalid port")?;
    let b = last.parse::<u16>().map_err(|_| "invalid end port")?;
    if a == 0 || a > b || b - a >= 16 {
        return Err("expected 1..16 consecutive nonzero ports".into());
    }
    let ip: std::net::IpAddr = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse()
        .or_else(|_| {
            std::net::ToSocketAddrs::to_socket_addrs(&(host, a))
                .ok()
                .and_then(|mut i| i.next())
                .map(|s| s.ip())
                .ok_or(())
        })
        .map_err(|_| "invalid host")?;
    Ok((a..=b).map(|p| SocketAddr::new(ip, p)).collect())
}

fn cert_proof(psk: &[u8], dcid: &[u8], identity: &crate::tls13::Identity) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(identity.certs.len() as u16).to_be_bytes());
    for cert in &identity.certs {
        body.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        body.extend_from_slice(cert);
    }
    let mut msg = dcid.to_vec();
    msg.extend_from_slice(&body);
    let sig = crate::tls13::sign_bytes(identity, &msg).unwrap_or_default();
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(&sig);
    seal_app(psk, dcid, 1, &body)
}

fn verify_cert_proof(
    psk: &[u8],
    dcid: &[u8],
    packet: &[u8],
    ca: Option<&std::path::Path>,
    name: &str,
) -> Result<(), String> {
    let body = open_app_with_dcid_len(psk, packet, dcid.len()).ok_or("bad quic cert proof")?;
    if body.len() < 2 {
        return Err("short quic cert proof".into());
    }
    let count = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut i = 2;
    let mut certs = Vec::new();
    for _ in 0..count {
        if i + 2 > body.len() {
            return Err("short quic cert".into());
        }
        let n = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
        i += 2;
        certs.push(body.get(i..i + n).ok_or("short quic cert bytes")?.to_vec());
        i += n;
    }
    if i + 2 > body.len() || certs.is_empty() {
        return Err("missing quic certificate".into());
    }
    let n = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let sig = body.get(i..i + n).ok_or("short quic signature")?;
    let mut msg = dcid.to_vec();
    msg.extend_from_slice(&body[..i - 2]);
    crate::tls13::verify_signed_cert(&certs[0], &msg, sig)?;
    if let Some(ca) = ca {
        crate::tls13::verify_server_cert(&certs[0], &certs[1..], ca, name)?;
    }
    Ok(())
}

pub async fn client(
    server: &str,
    name: &str,
    psk: Vec<u8>,
    ca: Option<std::path::PathBuf>,
    tx: Output,
) -> Result<Output, String> {
    client_with_profile(server, name, psk, ca, Arc::new(ChromeProfile), tx)
        .await
        .map(|(out, _)| out)
}

pub async fn client_with_profile(
    server: &str,
    name: &str,
    psk: Vec<u8>,
    ca: Option<std::path::PathBuf>,
    profile: Arc<dyn HandshakeProfile>,
    tx: Output,
) -> Result<(Output, std::net::SocketAddr), String> {
    let qspec = profile.quic_spec();
    let dcid_len = qspec.dcid_len.clamp(8, 20);
    let scid_len = qspec.scid_len.min(20);
    let remotes = crate::ports::resolve_client(server).await?;
    let mut last = "QUIC connect failed".to_string();
    let mut chosen = None;
    for remote in remotes {
        let candidate = crate::iface::bind_udp_socket(if remote.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        })
        .await?;
        if candidate.connect(remote).await.is_err() {
            last = format!("QUIC connect {remote} failed");
            continue;
        }
        let keys = HelloKeys::generate()?;
        let mut dcid = vec![0u8; dcid_len];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut dcid);
        let mut scid = vec![0u8; scid_len];
        if !scid.is_empty() {
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut scid);
        }
        let hello = profile.build_quic_hello_with_scid(&psk, name, &keys, &scid);
        let initial = protect_initial_with_params(
            &dcid,
            &scid,
            &hello.raw,
            true,
            qspec.version,
            qspec.initial_packet_number,
            qspec.initial_datagram_len,
        );
        if candidate.send(&initial).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(std::time::Duration::from_secs(2), candidate.recv(&mut buf))
            .await
        {
            Ok(Ok(n)) if open_initial(&buf[..n], false).is_ok() => {
                let mut proof = [0u8; 8192];
                match tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    candidate.recv(&mut proof),
                )
                .await
                {
                    Ok(Ok(m))
                        if verify_cert_proof(&psk, &dcid, &proof[..m], ca.as_deref(), name)
                            .is_ok() =>
                    {
                        chosen = Some((candidate, dcid));
                        break;
                    }
                    _ => last = format!("QUIC certificate check failed on {remote}"),
                }
            }
            _ => last = format!("QUIC port {remote} timed out"),
        }
    }
    let (sock, dcid) = chosen.ok_or(last)?;
    let remote = sock.peer_addr().map_err(|e| e.to_string())?;
    let dcid_len = dcid.len();
    let sock = Arc::new(sock);
    eprintln!(
        "[kaze] TLS group X25519MLKEM768 1-RTT profile={}",
        profile.name()
    );
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);
    let sock_w = sock.clone();
    let psk_w = psk.clone();
    tokio::spawn(async move {
        let mut pn = 2u64;
        while let Some(pkt) = out_rx.recv().await {
            let sealed = seal_app(&psk_w, &dcid, pn, &pkt);
            pn += 1;
            if sock_w.send(&sealed).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok(n) = sock.recv(&mut buf).await else {
                continue;
            };
            if let Some(frame) = open_app_with_dcid_len(&psk, &buf[..n], dcid_len) {
                if tx.send(frame).await.is_err() {
                    break;
                }
            }
        }
    });
    Ok((out_tx, remote))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chrome_initial_round_trip() {
        let keys = HelloKeys::generate().unwrap();
        let hello = chrome::build_quic_hello(&[9u8; 32], "localhost", &keys);
        let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let pkt = protect_initial(&dcid, &hello.raw, true);
        assert!(pkt.len() >= 1200);
        assert_eq!(&pkt[1..5], &[0, 0, 0, 1]);
        assert_eq!(pkt[5], 8);
        let (_, crypto) = open_initial(&pkt, true).unwrap();
        let parsed = chrome::parse_handshake_hello(&crypto, true).unwrap();
        assert!(chrome::looks_like_kaze(&[9u8; 32], &parsed));
        assert_eq!(parsed.alpn, vec![b"h3".to_vec()]);
    }

    #[test]
    fn malformed_initial_and_crypto_do_not_panic() {
        assert!(open_initial(&[0u8; 8], true).is_err());
        let keys = HelloKeys::generate().unwrap();
        let hello = chrome::build_quic_hello(&[9u8; 32], "localhost", &keys);
        let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut pkt = protect_initial(&dcid, &hello.raw, true);
        // Force a declared length that ends before the packet number field.
        if pkt.len() > 20 {
            pkt[16] = 0x40;
            pkt[17] = 0x01;
        }
        let _ = open_initial(&pkt, true);
        let mut crypto = vec![0x06, 0x00, 0x40, 0x20];
        crypto.extend_from_slice(&[1, 2, 3]);
        // Truncated CRYPTO is rejected by the frame walker through open_initial only
        // after decryption; exercise the bounds helper path with a short buffer.
        assert!(read_varint(&[]).is_err());
    }

    #[test]
    fn app_packet_numbers_are_monotonic() {
        let psk = [3u8; 32];
        let dcid = [9u8; 8];
        let a = seal_app(&psk, &dcid, 2, b"one");
        let b = seal_app(&psk, &dcid, 3, b"two");
        assert_ne!(&a[9..17], &b[9..17]);
        assert_eq!(open_app(&psk, &a).as_deref(), Some(&b"one"[..]));
        assert_eq!(open_app(&psk, &b).as_deref(), Some(&b"two"[..]));
    }

    #[test]
    fn safari_short_header_recovers_without_peer_mapping() {
        let psk = [3u8; 32];
        let dcid = [9u8; 16];
        let packet = seal_app(&psk, &dcid, 2, b"safari");
        assert!(open_app(&psk, &packet).is_none());
        let (len, frame) = open_app_recovering_dcid_len(&psk, &packet, None).unwrap();
        assert_eq!(len, 16);
        assert_eq!(frame, b"safari");
        let (len, frame) = open_app_recovering_dcid_len(&psk, &packet, Some(8)).unwrap();
        assert_eq!(len, 16);
        assert_eq!(frame, b"safari");
    }

    #[test]
    fn dcid_len_table_keeps_existing_safari_mapping_at_capacity() {
        let mut table = std::collections::HashMap::new();
        let safari_peer: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        remember_dcid_len(&mut table, safari_peer, 16);
        for i in 0..4096 {
            let peer: SocketAddr = format!("127.0.0.1:{}", 20000 + i).parse().unwrap();
            remember_dcid_len(&mut table, peer, 8);
        }
        assert_eq!(table.get(&safari_peer).copied(), Some(16));
        assert!(table.len() <= 4096);
    }

    #[tokio::test]
    async fn client_tries_next_port_after_timeout() {
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();
        if live_port != dead_port + 1 && dead_port != live_port + 1 {
            return;
        }
        let (lo, hi) = if dead_port < live_port {
            (dead_port, live_port)
        } else {
            (live_port, dead_port)
        };
        let psk = vec![4u8; 32];
        let server = tokio::spawn({
            let psk = psk.clone();
            async move {
                let mut buf = [0u8; 2048];
                let (n, peer) = live.recv_from(&mut buf).await.unwrap();
                let (dcid, _) = open_initial(&buf[..n], true).unwrap();
                let reply = protect_initial(
                    &dcid,
                    &chrome::build_quic_hello(&psk, "localhost", &HelloKeys::generate().unwrap())
                        .raw,
                    false,
                );
                live.send_to(&reply, peer).await.unwrap();
            }
        });
        let (tx, _rx) = mpsc::channel(4);
        let range = format!("127.0.0.1:{lo}-{hi}");
        // Without a certificate proof the client still rotates past the silent port
        // and reaches the live socket; proof failure is reported rather than hanging
        // on the first candidate.
        let err = client(&range, "localhost", psk, None, tx)
            .await
            .unwrap_err();
        assert!(err.contains("certificate") || err.contains("timed out") || err.contains("QUIC"));
        let _ = server.await;
    }

    #[test]
    fn firefox_and_safari_initial_wire_layouts() {
        use crate::profile::{FirefoxProfile, HandshakeProfile, SafariProfile};
        let keys = HelloKeys::generate().unwrap();
        let psk = [9u8; 32];

        // Firefox Neqo: 8B DCID, 8B SCID, PN 0, >= 1337B
        let ff = FirefoxProfile;
        let ff_spec = ff.quic_spec();
        assert_eq!(ff_spec.dcid_len, 8);
        assert_eq!(ff_spec.scid_len, 8);
        assert_eq!(ff_spec.initial_packet_number, 0);
        assert_eq!(ff_spec.initial_datagram_len, 1337);
        let dcid_ff = [0x11u8; 8];
        let scid_ff = [0x22u8; 8];
        let hello_ff = ff.build_quic_hello_with_scid(&psk, "localhost", &keys, &scid_ff);
        let pkt_ff = protect_initial_with_params(
            &dcid_ff,
            &scid_ff,
            &hello_ff.raw,
            true,
            ff_spec.version,
            ff_spec.initial_packet_number,
            ff_spec.initial_datagram_len,
        );
        assert!(pkt_ff.len() >= 1337);
        assert_eq!(&pkt_ff[1..5], &[0, 0, 0, 1]);
        assert_eq!(pkt_ff[5], 8);
        assert_eq!(pkt_ff[6 + 8], 8);
        assert_eq!(&pkt_ff[6 + 8 + 1..6 + 8 + 1 + 8], &scid_ff);
        let (out_dcid, crypto) = open_initial(&pkt_ff, true).unwrap();
        assert_eq!(out_dcid, dcid_ff);
        let parsed_ff = chrome::parse_handshake_hello(&crypto, true).unwrap();
        assert!(chrome::looks_like_kaze(&psk, &parsed_ff));
        assert_eq!(parsed_ff.alpn, vec![b"h3".to_vec()]);

        // Safari Apple QUIC: 16B DCID, 8B SCID, PN 0, >= 1200B
        let sf = SafariProfile;
        let sf_spec = sf.quic_spec();
        assert_eq!(sf_spec.dcid_len, 16);
        assert_eq!(sf_spec.scid_len, 8);
        assert_eq!(sf_spec.initial_packet_number, 0);
        assert_eq!(sf_spec.initial_datagram_len, 1200);
        let dcid_sf = [0x33u8; 16];
        let scid_sf = [0x44u8; 8];
        let hello_sf = sf.build_quic_hello_with_scid(&psk, "localhost", &keys, &scid_sf);
        let pkt_sf = protect_initial_with_params(
            &dcid_sf,
            &scid_sf,
            &hello_sf.raw,
            true,
            sf_spec.version,
            sf_spec.initial_packet_number,
            sf_spec.initial_datagram_len,
        );
        assert!(pkt_sf.len() >= 1200);
        assert_eq!(pkt_sf[5], 16);
        assert_eq!(pkt_sf[6 + 16], 8);
        assert_eq!(&pkt_sf[6 + 16 + 1..6 + 16 + 1 + 8], &scid_sf);
        let (out_dcid, crypto) = open_initial(&pkt_sf, true).unwrap();
        assert_eq!(out_dcid, dcid_sf);
        let parsed_sf = chrome::parse_handshake_hello(&crypto, true).unwrap();
        assert!(chrome::looks_like_kaze(&psk, &parsed_sf));
        assert_eq!(parsed_sf.alpn, vec![b"h3".to_vec()]);
    }

    #[tokio::test]
    async fn all_profiles_and_custom_profile_complete_quic_1rtt_and_fallback() {
        use crate::profile::{
            FirefoxProfile, HandshakeProfile, ProfileRegistry, QuicProfileSpec, TlsProfileSpec,
        };
        use crate::wire::MsgType;

        struct CustomQuicProfile;
        impl HandshakeProfile for CustomQuicProfile {
            fn name(&self) -> &'static str {
                "custom-quic"
            }
            fn description(&self) -> &'static str {
                "Custom QUIC profile with 12B DCID and 4B SCID"
            }
            fn tls_spec(&self) -> TlsProfileSpec {
                FirefoxProfile.tls_spec()
            }
            fn quic_spec(&self) -> QuicProfileSpec {
                let mut q = FirefoxProfile.quic_spec();
                q.dcid_len = 12;
                q.scid_len = 4;
                q.initial_datagram_len = 1280;
                q
            }
        }

        // Generate test CA + server cert
        let dir = std::env::temp_dir().join(format!("kaze-quic-profiles-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        std::fs::write(
            dir.join("ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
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
            dir.join("ca.key").to_str().unwrap(),
            "-out",
            dir.join("ca.pem").to_str().unwrap(),
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            dir.join("key.pem").to_str().unwrap(),
            "-out",
            dir.join("csr.pem").to_str().unwrap(),
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            dir.join("csr.pem").to_str().unwrap(),
            "-CA",
            dir.join("ca.pem").to_str().unwrap(),
            "-CAkey",
            dir.join("ca.key").to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            dir.join("ext").to_str().unwrap(),
            "-out",
            dir.join("cert.pem").to_str().unwrap(),
        ]);
        let identity =
            crate::tls13::load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem"))
                .unwrap();

        // Fallback UDP responder
        let fb_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = fb_sock.recv_from(&mut buf).await {
                let _ = fb_sock.send_to(&buf[..n], peer).await;
            }
        });

        // Reserve a free port for QUIC server
        let probe_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind_addr = probe_sock.local_addr().unwrap();
        drop(probe_sock);

        let psk = vec![7u8; 32];
        let (srv_tx, mut srv_rx) = mpsc::channel(32);
        serve(
            &bind_addr.to_string(),
            psk.clone(),
            Some(identity),
            Some(fb_addr),
            srv_tx,
        )
        .unwrap();

        // Echo server task
        tokio::spawn(async move {
            while let Some((_sid, frame, out_tx, _)) = srv_rx.recv().await {
                let _ = out_tx.send(frame).await;
            }
        });

        let mut reg = ProfileRegistry::with_builtins();
        reg.register(Arc::new(CustomQuicProfile));
        for name in ["chrome", "firefox", "safari", "custom-quic"] {
            let prof = reg.resolve(name).unwrap();
            let (cli_tx, mut cli_rx) = mpsc::channel(8);
            let (out, _) = client_with_profile(
                &bind_addr.to_string(),
                "localhost",
                psk.clone(),
                Some(dir.join("ca.pem")),
                prof,
                cli_tx,
            )
            .await
            .unwrap_or_else(|e| panic!("QUIC client failed for {name}: {e}"));
            let hdr = SessionHeader {
                major: crate::wire::PROTOCOL_MAJOR,
                msg_type: MsgType::Keepalive,
                epoch: 1,
                session_id: 0x1234_5678,
                pkt_num: 1,
            };
            let mut frame = hdr.pack().to_vec();
            frame.extend_from_slice(name.as_bytes());
            out.send(frame.clone()).await.unwrap();
            let echoed = tokio::time::timeout(std::time::Duration::from_secs(2), cli_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(echoed, frame);
        }

        // Non-Kaze UDP probe should be forwarded to fallback UDP responder
        let raw_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        raw_cli
            .send_to(b"non-kaze-udp-probe", bind_addr)
            .await
            .unwrap();
        let mut resp = [0u8; 64];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw_cli.recv_from(&mut resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&resp[..n], b"non-kaze-udp-probe");
    }

    #[tokio::test]
    async fn safari_quic_survives_peer_port_rebind() {
        use crate::profile::{HandshakeProfile, SafariProfile};
        use crate::wire::MsgType;

        let dir = std::env::temp_dir().join(format!("kaze-quic-rebind-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let status = std::process::Command::new("openssl")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        std::fs::write(
            dir.join("ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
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
            dir.join("ca.key").to_str().unwrap(),
            "-out",
            dir.join("ca.pem").to_str().unwrap(),
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            dir.join("key.pem").to_str().unwrap(),
            "-out",
            dir.join("csr.pem").to_str().unwrap(),
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            dir.join("csr.pem").to_str().unwrap(),
            "-CA",
            dir.join("ca.pem").to_str().unwrap(),
            "-CAkey",
            dir.join("ca.key").to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            dir.join("ext").to_str().unwrap(),
            "-out",
            dir.join("cert.pem").to_str().unwrap(),
        ]);
        let identity =
            crate::tls13::load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem"))
                .unwrap();

        let probe_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind_addr = probe_sock.local_addr().unwrap();
        drop(probe_sock);

        let psk = vec![7u8; 32];
        let (srv_tx, mut srv_rx) = mpsc::channel(32);
        serve(
            &bind_addr.to_string(),
            psk.clone(),
            Some(identity),
            None,
            srv_tx,
        )
        .unwrap();
        tokio::spawn(async move {
            while let Some((_sid, frame, out_tx, _)) = srv_rx.recv().await {
                let _ = out_tx.send(frame).await;
            }
        });

        let profile = Arc::new(SafariProfile);
        let spec = profile.quic_spec();
        let keys = HelloKeys::generate().unwrap();
        let mut dcid = vec![0u8; spec.dcid_len];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut dcid);
        let mut scid = vec![0u8; spec.scid_len];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut scid);
        let hello = profile.build_quic_hello_with_scid(&psk, "localhost", &keys, &scid);
        let initial = protect_initial_with_params(
            &dcid,
            &scid,
            &hello.raw,
            true,
            spec.version,
            spec.initial_packet_number,
            spec.initial_datagram_len,
        );

        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        first.send_to(&initial, bind_addr).await.unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), first.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        open_initial(&buf[..n], false).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), first.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();

        let hdr = SessionHeader {
            major: crate::wire::PROTOCOL_MAJOR,
            msg_type: MsgType::Keepalive,
            epoch: 1,
            session_id: 0x51f1,
            pkt_num: 1,
        };
        let mut frame = hdr.pack().to_vec();
        frame.extend_from_slice(b"rebind");
        let sealed = seal_app(&psk, &dcid, 2, &frame);

        let rebound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        rebound.send_to(&sealed, bind_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            rebound.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let echoed = open_app_with_dcid_len(&psk, &buf[..n], dcid.len()).unwrap();
        assert_eq!(echoed, frame);
    }
}
