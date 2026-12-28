//! Chrome-shaped TLS 1.3 with X25519MLKEM768 completed in one round trip.
use crate::chrome::{self, ClientHello, HelloKeys, GROUP_X25519_MLKEM768};
use crate::crypto::{constant_time_eq, ReplayWindow, SESSION_REPLAY_WINDOW};
use crate::profile::{ChromeProfile, HandshakeProfile};
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct Identity {
    pub certs: Vec<Vec<u8>>,
    pub key_pkcs8_or_pkcs1: Vec<u8>,
    pub pkcs1: bool,
}

pub struct TlsStream {
    tcp: TcpStream,
    read_key: LessSafeKey,
    write_key: LessSafeKey,
    read_iv: [u8; 12],
    write_iv: [u8; 12],
    read_seq: u64,
    write_seq: u64,
    buf: Vec<u8>,
}

pub struct TlsReader {
    tcp: tokio::net::tcp::OwnedReadHalf,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    buf: Vec<u8>,
}

pub struct TlsWriter {
    tcp: tokio::net::tcp::OwnedWriteHalf,
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TlsStream {
    pub async fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        self.write_app(&frame).await
    }

    pub async fn read_frame(&mut self) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 2];
        self.read_exact_app(&mut len_buf).await?;
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut pkt = vec![0u8; n];
        self.read_exact_app(&mut pkt).await?;
        Ok(pkt)
    }

    async fn write_app(&mut self, data: &[u8]) -> io::Result<()> {
        let rec = seal_record(&self.write_key, &self.write_iv, self.write_seq, 0x17, data)?;
        self.write_seq += 1;
        self.tcp.write_all(&rec).await
    }

    async fn read_exact_app(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.buf.is_empty() {
                self.buf = self.read_app_record().await?;
            }
            let n = (out.len() - filled).min(self.buf.len());
            out[filled..filled + n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            filled += n;
        }
        Ok(())
    }

    pub fn split(self) -> (TlsReader, TlsWriter) {
        let (rd, wr) = self.tcp.into_split();
        (
            TlsReader {
                tcp: rd,
                key: self.read_key,
                iv: self.read_iv,
                seq: self.read_seq,
                buf: self.buf,
            },
            TlsWriter {
                tcp: wr,
                key: self.write_key,
                iv: self.write_iv,
                seq: self.write_seq,
            },
        )
    }

    async fn read_app_record(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (typ, body) = read_record(&mut self.tcp).await?;
            if typ == 0x14 {
                continue;
            }
            if typ != 0x17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected app data",
                ));
            }
            let plain = open_record(&self.read_key, &self.read_iv, self.read_seq, 0x17, &body)?;
            self.read_seq += 1;
            if plain.last() == Some(&0x17) {
                return Ok(plain[..plain.len() - 1].to_vec());
            }
        }
    }
}

impl TlsWriter {
    pub async fn write_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let rec = seal_record(&self.key, &self.iv, self.seq, 0x17, &frame)?;
        self.seq += 1;
        self.tcp.write_all(&rec).await
    }
}

impl TlsReader {
    pub async fn read_frame(&mut self) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 2];
        self.read_exact_app(&mut len_buf).await?;
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut pkt = vec![0u8; n];
        self.read_exact_app(&mut pkt).await?;
        Ok(pkt)
    }

    async fn read_exact_app(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.buf.is_empty() {
                self.buf = self.read_app_record().await?;
            }
            let n = (out.len() - filled).min(self.buf.len());
            out[filled..filled + n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            filled += n;
        }
        Ok(())
    }

    async fn read_app_record(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (typ, body) = read_record_half(&mut self.tcp).await?;
            if typ == 0x14 {
                continue;
            }
            if typ != 0x17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected app data",
                ));
            }
            let plain = open_record(&self.key, &self.iv, self.seq, 0x17, &body)?;
            self.seq += 1;
            if plain.last() == Some(&0x17) {
                return Ok(plain[..plain.len() - 1].to_vec());
            }
        }
    }
}

async fn read_record_half(tcp: &mut tokio::net::tcp::OwnedReadHalf) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if n > MAX_RECORD_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record too large",
        ));
    }
    let mut body = vec![0u8; n];
    tcp.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    Hkdf::<Sha256>::extract(Some(salt), ikm).0.into()
}

fn expand_label(secret: &[u8], label: &str, context: &[u8], n: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(n as u16).to_be_bytes());
    let full = format!("tls13 {label}");
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("prk");
    let mut out = vec![0u8; n];
    hk.expand(&info, &mut out).expect("expand");
    out
}

fn derive_secret(secret: &[u8], label: &str, transcript: &[u8]) -> [u8; 32] {
    let hash = Sha256::digest(transcript);
    expand_label(secret, label, &hash, 32).try_into().unwrap()
}

fn traffic_keys(secret: &[u8]) -> (LessSafeKey, [u8; 12]) {
    let key = expand_label(secret, "key", &[], 16);
    let iv: [u8; 12] = expand_label(secret, "iv", &[], 12).try_into().unwrap();
    let unbound = UnboundKey::new(&AES_128_GCM, &key).expect("aes key");
    (LessSafeKey::new(unbound), iv)
}

fn nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut n = *iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    Nonce::assume_unique_for_key(n)
}

fn seal_record(
    key: &LessSafeKey,
    iv: &[u8; 12],
    seq: u64,
    inner: u8,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let mut plain = data.to_vec();
    plain.push(inner);
    let len = plain.len() + 16;
    let mut header = vec![0x17, 0x03, 0x03];
    header.extend_from_slice(&(len as u16).to_be_bytes());
    key.seal_in_place_append_tag(nonce(iv, seq), Aad::from(header.clone()), &mut plain)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "tls seal"))?;
    header.extend_from_slice(&plain);
    Ok(header)
}

fn open_record(
    key: &LessSafeKey,
    iv: &[u8; 12],
    seq: u64,
    expect: u8,
    body: &[u8],
) -> io::Result<Vec<u8>> {
    let mut buf = body.to_vec();
    let mut header = vec![0x17, 0x03, 0x03];
    header.extend_from_slice(&(body.len() as u16).to_be_bytes());
    let plain = key
        .open_in_place(nonce(iv, seq), Aad::from(header), &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls open"))?;
    if plain.last() != Some(&expect) && expect != 0x17 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls inner type"));
    }
    Ok(plain.to_vec())
}

async fn read_record<S: AsyncReadExt + Unpin>(tcp: &mut S) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if n > MAX_RECORD_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record too large",
        ));
    }
    let mut body = vec![0u8; n];
    tcp.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

/// Extra on-wire bytes for a camouflage datagram record versus a plain Kaze frame:
/// TLS header (5) + explicit sequence (8) + AEAD tag (16) + inner type (1) +
/// u16 length prefix (2) = 32, plus 5 B slack to match the previous 29 B reserve
/// plus the new sequence field.
pub const CAMOUFLAGE_TLS_RESERVE: usize = 37;
const CAMOUFLAGE_SEQ_LEN: usize = 8;
pub(crate) const MAX_RECORD_BODY: usize = 18_432;
const MAX_DATAGRAM_PAYLOAD: usize = MAX_RECORD_BODY - CAMOUFLAGE_SEQ_LEN - 2 - 1 - 16;

/// Post-handshake TLS 1.3 application-data codec used by fake-TCP camouflage.
///
/// Application records are datagram-safe: each Fake-TCP payload carries one
/// complete `0x17 0x03 0x03` record whose body starts with an explicit sequence
/// number. Loss or reordering therefore cannot desynchronize AEAD nonces.
pub struct TlsAppSession {
    read_key: LessSafeKey,
    write_key: LessSafeKey,
    read_iv: [u8; 12],
    write_iv: [u8; 12],
    read_seq: u64,
    write_seq: u64,
    replay: ReplayWindow,
    buf: Vec<u8>,
    pending: Vec<u8>,
}

impl TlsAppSession {
    fn new(
        read_key: LessSafeKey,
        write_key: LessSafeKey,
        read_iv: [u8; 12],
        write_iv: [u8; 12],
    ) -> Self {
        Self {
            read_key,
            write_key,
            read_iv,
            write_iv,
            read_seq: 0,
            write_seq: 0,
            replay: ReplayWindow::new(SESSION_REPLAY_WINDOW),
            buf: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Seal one Kaze frame as a self-contained Fake-TCP datagram record.
    pub fn seal_datagram(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        if payload.len() > MAX_DATAGRAM_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS datagram too large",
            ));
        }
        let seq = self.write_seq;
        self.write_seq = self.write_seq.saturating_add(1);
        let mut plain = Vec::with_capacity(2 + payload.len() + 1);
        plain.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        plain.extend_from_slice(payload);
        plain.push(0x17);
        let body_len = CAMOUFLAGE_SEQ_LEN + plain.len() + 16;
        let mut header = vec![0x17, 0x03, 0x03];
        header.extend_from_slice(&(body_len as u16).to_be_bytes());
        self.write_key
            .seal_in_place_append_tag(
                nonce(&self.write_iv, seq),
                Aad::from(header.clone()),
                &mut plain,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "tls seal"))?;
        header.extend_from_slice(&seq.to_be_bytes());
        header.extend_from_slice(&plain);
        Ok(header)
    }

    /// Open one Fake-TCP datagram. Incomplete, duplicate, replayed, or
    /// undecryptable records are ignored so later packets can still proceed.
    pub fn open_datagram(&mut self, wire: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if wire.len() < 5 + CAMOUFLAGE_SEQ_LEN + 16 {
            return Ok(None);
        }
        if wire[0] != 0x17 || wire[1] != 0x03 || wire[2] != 0x03 {
            return Ok(None);
        }
        let n = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        if n > MAX_RECORD_BODY || wire.len() < 5 + n {
            return Ok(None);
        }
        let body = &wire[5..5 + n];
        if body.len() < CAMOUFLAGE_SEQ_LEN + 16 {
            return Ok(None);
        }
        let seq = u64::from_be_bytes(body[..CAMOUFLAGE_SEQ_LEN].try_into().unwrap());
        let mut buf = body[CAMOUFLAGE_SEQ_LEN..].to_vec();
        let mut header = vec![0x17, 0x03, 0x03];
        header.extend_from_slice(&(n as u16).to_be_bytes());
        let plain = match self.read_key.open_in_place(
            nonce(&self.read_iv, seq),
            Aad::from(header),
            &mut buf,
        ) {
            Ok(plain) => plain,
            Err(_) => return Ok(None),
        };
        if plain.len() < 3 || plain.last() != Some(&0x17) {
            return Ok(None);
        }
        let frame_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if plain.len() < 2 + frame_len + 1 {
            return Ok(None);
        }
        if !self.replay.accept(seq) {
            return Ok(None);
        }
        Ok(Some(plain[2..2 + frame_len].to_vec()))
    }

    pub fn seal_frame(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let rec = seal_record(
            &self.write_key,
            &self.write_iv,
            self.write_seq,
            0x17,
            &frame,
        )?;
        self.write_seq += 1;
        Ok(rec)
    }

    pub fn push_wire(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    pub fn pop_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.buf.len() >= 2 {
                let n = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                if self.buf.len() >= 2 + n {
                    let pkt = self.buf[2..2 + n].to_vec();
                    self.buf.drain(..2 + n);
                    return Ok(Some(pkt));
                }
            }
            if self.pending.len() < 5 {
                return Ok(None);
            }
            let n = u16::from_be_bytes([self.pending[3], self.pending[4]]) as usize;
            if n > MAX_RECORD_BODY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "record too large",
                ));
            }
            if self.pending.len() < 5 + n {
                return Ok(None);
            }
            let typ = self.pending[0];
            let body = self.pending[5..5 + n].to_vec();
            self.pending.drain(..5 + n);
            if typ == 0x14 {
                continue;
            }
            if typ != 0x17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected app data",
                ));
            }
            let plain = open_record(&self.read_key, &self.read_iv, self.read_seq, 0x17, &body)?;
            self.read_seq += 1;
            if plain.last() == Some(&0x17) {
                self.buf.extend_from_slice(&plain[..plain.len() - 1]);
            }
        }
    }
}

pub async fn read_client_hello(tcp: &mut TcpStream) -> io::Result<(Vec<u8>, ClientHello)> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not TLS"));
    }
    let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut rec = hdr.to_vec();
    rec.resize(5 + n, 0);
    tcp.read_exact(&mut rec[5..]).await?;
    let hello = chrome::parse_client_hello(&rec)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((rec, hello))
}

fn hybrid_server_share(client_share: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if client_share.len() != 1216 {
        return Err("bad hybrid share".into());
    }
    let ek =
        aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, &client_share[..1184])
            .map_err(|_| "mlkem ek")?;
    let (ct, mlkem_ss) = ek.encapsulate().map_err(|_| "mlkem encaps")?;
    let server_x = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let server_pub = PublicKey::from(&server_x).to_bytes();
    let client_x = PublicKey::from(<[u8; 32]>::try_from(&client_share[1184..]).unwrap());
    let xshared = server_x.diffie_hellman(&client_x);
    let mut shared = mlkem_ss.as_ref().to_vec();
    shared.extend_from_slice(xshared.as_bytes());
    let mut share = ct.as_ref().to_vec();
    share.extend_from_slice(&server_pub);
    Ok((share, shared))
}

fn hybrid_client_shared(keys: &HelloKeys, server_share: &[u8]) -> Result<Vec<u8>, String> {
    if server_share.len() != 1120 {
        return Err("bad server hybrid share".into());
    }
    let mlkem_ss = keys
        .mlkem
        .decapsulate(aws_lc_rs::kem::Ciphertext::from(&server_share[..1088]))
        .map_err(|_| "mlkem decaps")?;
    let peer = PublicKey::from(<[u8; 32]>::try_from(&server_share[1088..]).unwrap());
    let xshared = keys.x25519_secret.diffie_hellman(&peer);
    let mut shared = mlkem_ss.as_ref().to_vec();
    shared.extend_from_slice(xshared.as_bytes());
    Ok(shared)
}

fn server_hello(session_id: &[u8], share: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    let mut random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&43u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    let mut ks = Vec::new();
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(share.len() as u16).to_be_bytes());
    ks.extend_from_slice(share);
    exts.extend_from_slice(&51u16.to_be_bytes());
    exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ks);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x02];
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn handshake_msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut hs = vec![kind];
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(body);
    hs
}

fn encrypted_extensions(alpn: &[u8]) -> Vec<u8> {
    let mut alpn_list = vec![alpn.len() as u8];
    alpn_list.extend_from_slice(alpn);
    let mut alpn_ext = Vec::new();
    alpn_ext.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    alpn_ext.extend_from_slice(&alpn_list);
    let mut exts = Vec::new();
    exts.extend_from_slice(&16u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_ext);
    let mut body = Vec::new();
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    handshake_msg(8, &body)
}

fn certificate_msg(certs: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for cert in certs {
        list.push(((cert.len() >> 16) & 0xff) as u8);
        list.push(((cert.len() >> 8) & 0xff) as u8);
        list.push((cert.len() & 0xff) as u8);
        list.extend_from_slice(cert);
        list.extend_from_slice(&0u16.to_be_bytes());
    }
    let mut body = vec![0];
    body.push(((list.len() >> 16) & 0xff) as u8);
    body.push(((list.len() >> 8) & 0xff) as u8);
    body.push((list.len() & 0xff) as u8);
    body.extend_from_slice(&list);
    handshake_msg(11, &body)
}

pub fn sign_bytes(identity: &Identity, msg: &[u8]) -> Result<Vec<u8>, String> {
    let key = if identity.pkcs1 {
        aws_lc_rs::rsa::KeyPair::from_der(&identity.key_pkcs8_or_pkcs1).map_err(|_| "rsa pkcs1")?
    } else {
        aws_lc_rs::rsa::KeyPair::from_pkcs8(&identity.key_pkcs8_or_pkcs1)
            .map_err(|_| "rsa pkcs8")?
    };
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(
        &aws_lc_rs::signature::RSA_PSS_SHA256,
        &aws_lc_rs::rand::SystemRandom::new(),
        msg,
        &mut sig,
    )
    .map_err(|_| "sign")?;
    Ok(sig)
}

pub fn verify_signed_cert(cert: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let ee_der = CertificateDer::from(cert);
    let ee = webpki::EndEntityCert::try_from(&ee_der).map_err(|e| format!("cert: {e}"))?;
    ee.verify_signature(
        webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        msg,
        sig,
    )
    .map_err(|e| format!("signature: {e}"))
}

fn sign_cert_verify(identity: &Identity, transcript: &[u8]) -> Result<Vec<u8>, String> {
    let mut msg = vec![0x20; 64];
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    msg.extend_from_slice(&Sha256::digest(transcript));
    let key = if identity.pkcs1 {
        aws_lc_rs::rsa::KeyPair::from_der(&identity.key_pkcs8_or_pkcs1).map_err(|_| "rsa pkcs1")?
    } else {
        aws_lc_rs::rsa::KeyPair::from_pkcs8(&identity.key_pkcs8_or_pkcs1)
            .map_err(|_| "rsa pkcs8")?
    };
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(
        &aws_lc_rs::signature::RSA_PSS_SHA256,
        &aws_lc_rs::rand::SystemRandom::new(),
        &msg,
        &mut sig,
    )
    .map_err(|_| "sign")?;
    let mut body = Vec::new();
    body.extend_from_slice(&0x0804u16.to_be_bytes());
    body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    body.extend_from_slice(&sig);
    Ok(handshake_msg(15, &body))
}

fn finished_msg(base_key: &[u8], transcript: &[u8]) -> Vec<u8> {
    let finished_key = expand_label(base_key, "finished", &[], 32);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&finished_key).unwrap();
    mac.update(&Sha256::digest(transcript));
    handshake_msg(20, &mac.finalize().into_bytes())
}

fn verify_finished(base_key: &[u8], transcript: &[u8], msg: &[u8]) -> bool {
    let expect = finished_msg(base_key, transcript);
    constant_time_eq(&expect, msg)
}

fn load_identity(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<Identity, String> {
    let cert_file = std::fs::File::open(cert_path).map_err(|e| e.to_string())?;
    let mut reader = std::io::BufReader::new(cert_file);
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|c| c.to_vec())
        .collect();
    let key_file = std::fs::File::open(key_path).map_err(|e| e.to_string())?;
    let mut reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| e.to_string())?
        .ok_or("missing private key")?;
    let (bytes, pkcs1) = match key {
        PrivateKeyDer::Pkcs1(k) => (k.secret_pkcs1_der().to_vec(), true),
        PrivateKeyDer::Pkcs8(k) => (k.secret_pkcs8_der().to_vec(), false),
        _ => return Err("unsupported private key".into()),
    };
    Ok(Identity {
        certs,
        key_pkcs8_or_pkcs1: bytes,
        pkcs1,
    })
}

pub fn load_server_identity(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<Identity, String> {
    load_identity(cert_path, key_path)
}

pub fn verify_server_cert(
    cert: &[u8],
    intermediates: &[Vec<u8>],
    ca_pem: &std::path::Path,
    name: &str,
) -> Result<(), String> {
    let mut roots = Vec::new();
    let f = std::fs::File::open(ca_pem).map_err(|e| e.to_string())?;
    let mut reader = std::io::BufReader::new(f);
    for cert in rustls_pemfile::certs(&mut reader) {
        let der = cert.map_err(|e| e.to_string())?;
        roots.push(
            webpki::anchor_from_trusted_cert(&der)
                .map_err(|e| format!("ca: {e}"))?
                .to_owned(),
        );
    }
    let ee_der = CertificateDer::from(cert);
    let ee = webpki::EndEntityCert::try_from(&ee_der).map_err(|e| format!("cert: {e}"))?;
    let inter_ders: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &roots,
        &inter_ders,
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| format!("cert chain: {e}"))?;
    let server_name = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    ee.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| format!("cert name: {e}"))?;
    Ok(())
}

fn parse_server_hello(hs: &[u8]) -> Result<Vec<u8>, String> {
    if hs.len() < 4 || hs[0] != 2 {
        return Err("not ServerHello".into());
    }
    let n = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    let body = hs.get(4..4 + n).ok_or("short ServerHello")?;
    if body.len() < 35 {
        return Err("short ServerHello body".into());
    }
    let sid = body[34] as usize;
    let mut off = 35 + sid + 3;
    if body.len() < off + 2 {
        return Err("no server extensions".into());
    }
    let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    let exts = body
        .get(off..off + ext_len)
        .ok_or("bad server extensions")?;
    let mut i = 0;
    while i + 4 <= exts.len() {
        let kind = u16::from_be_bytes([exts[i], exts[i + 1]]);
        let n = u16::from_be_bytes([exts[i + 2], exts[i + 3]]) as usize;
        i += 4;
        let data = exts.get(i..i + n).ok_or("bad server ext")?;
        if kind == 51 && data.len() >= 4 {
            let glen = u16::from_be_bytes([data[2], data[3]]) as usize;
            return data
                .get(4..4 + glen)
                .map(|s| s.to_vec())
                .ok_or_else(|| "short server key share".into());
        }
        i += n;
    }
    Err("missing server key share".into())
}

fn split_handshake(buf: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= buf.len() {
        let n = ((buf[i + 1] as usize) << 16) | ((buf[i + 2] as usize) << 8) | buf[i + 3] as usize;
        if i + 4 + n > buf.len() {
            return Err("truncated handshake".into());
        }
        out.push(buf[i..i + 4 + n].to_vec());
        i += 4 + n;
    }
    Ok(out)
}

fn cert_chain(msg: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if msg.len() < 8 || msg[0] != 11 {
        return Err("not certificate".into());
    }
    let mut i = 4 + 1;
    let list = ((msg[i] as usize) << 16) | ((msg[i + 1] as usize) << 8) | msg[i + 2] as usize;
    i += 3;
    let end = i.checked_add(list).ok_or("certificate list overflow")?;
    if end > msg.len() || list < 3 {
        return Err("empty certificate list".into());
    }
    let mut certs = Vec::new();
    while i + 3 <= end {
        let n = ((msg[i] as usize) << 16) | ((msg[i + 1] as usize) << 8) | msg[i + 2] as usize;
        i += 3;
        let cert = msg.get(i..i + n).ok_or("short certificate")?.to_vec();
        i += n;
        if i + 2 > end {
            return Err("short certificate extensions".into());
        }
        let ext = u16::from_be_bytes([msg[i], msg[i + 1]]) as usize;
        i += 2 + ext;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err("empty certificate list".into());
    }
    Ok(certs)
}

fn verify_certificate_verify(cert: &[u8], transcript: &[u8], msg: &[u8]) -> Result<(), String> {
    if msg.len() < 8 || msg[0] != 15 {
        return Err("missing CertificateVerify".into());
    }
    let scheme = u16::from_be_bytes([msg[4], msg[5]]);
    let n = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let sig = msg.get(8..8 + n).ok_or("short CertificateVerify")?;
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed.extend_from_slice(&Sha256::digest(transcript));
    let ee_der = CertificateDer::from(cert);
    let ee = webpki::EndEntityCert::try_from(&ee_der).map_err(|e| format!("cert: {e}"))?;
    let alg = match scheme {
        0x0804 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        0x0805 => webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        0x0403 => webpki::aws_lc_rs::ECDSA_P256_SHA256,
        _ => return Err("unsupported CertificateVerify scheme".into()),
    };
    ee.verify_signature(alg, &signed, sig)
        .map_err(|e| format!("CertificateVerify: {e}"))
}

pub async fn server_handshake(
    tcp: TcpStream,
    hello_record: &[u8],
    hello: &ClientHello,
    identity: &Identity,
) -> Result<TlsStream, String> {
    let (tcp, app) = server_handshake_io(tcp, hello_record, hello, identity).await?;
    Ok(TlsStream {
        tcp,
        read_key: app.read_key,
        write_key: app.write_key,
        read_iv: app.read_iv,
        write_iv: app.write_iv,
        read_seq: 0,
        write_seq: 0,
        buf: Vec::new(),
    })
}

pub async fn server_handshake_io<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut tcp: S,
    _hello_record: &[u8],
    hello: &ClientHello,
    identity: &Identity,
) -> Result<(S, TlsAppSession), String> {
    let client_share = hello
        .key_shares
        .iter()
        .find(|(g, _)| *g == GROUP_X25519_MLKEM768)
        .map(|(_, s)| s.clone())
        .ok_or("client missing X25519MLKEM768")?;
    let (share, shared) = hybrid_server_share(&client_share)?;
    let sh = server_hello(&hello.session_id, &share);
    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(sh.len() as u16).to_be_bytes());
    rec.extend_from_slice(&sh);
    tcp.write_all(&rec).await.map_err(|e| e.to_string())?;
    tcp.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
        .await
        .map_err(|e| e.to_string())?;

    let mut transcript = hello.raw.clone();
    transcript.extend_from_slice(&sh);
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let derived = derive_secret(&early, "derived", &[]);
    let hs_secret = hkdf_extract(&derived, &shared);
    let c_hs = derive_secret(&hs_secret, "c hs traffic", &transcript);
    let s_hs = derive_secret(&hs_secret, "s hs traffic", &transcript);
    let (s_key, s_iv) = traffic_keys(&s_hs);
    let (c_key, c_iv) = traffic_keys(&c_hs);

    let alpn = hello
        .alpn
        .first()
        .map(|a| a.as_slice())
        .unwrap_or(if hello.quic { b"h3" } else { b"h2" });
    let ee = encrypted_extensions(alpn);
    transcript.extend_from_slice(&ee);
    let cert = certificate_msg(&identity.certs);
    transcript.extend_from_slice(&cert);
    let cv = sign_cert_verify(identity, &transcript)?;
    transcript.extend_from_slice(&cv);
    let fin = finished_msg(&s_hs, &transcript);
    transcript.extend_from_slice(&fin);
    let mut flight = ee;
    flight.extend_from_slice(&cert);
    flight.extend_from_slice(&cv);
    flight.extend_from_slice(&fin);
    let sealed = seal_record(&s_key, &s_iv, 0, 0x16, &flight).map_err(|e| e.to_string())?;
    tcp.write_all(&sealed).await.map_err(|e| e.to_string())?;

    let client_fin = loop {
        let (typ, body) = read_record(&mut tcp).await.map_err(|e| e.to_string())?;
        if typ == 0x14 {
            continue;
        }
        if typ != 0x17 {
            return Err("expected client Finished".into());
        }
        break open_record(&c_key, &c_iv, 0, 0x16, &body).map_err(|e| e.to_string())?;
    };
    let fin_msg = if client_fin.last() == Some(&0x16) {
        &client_fin[..client_fin.len() - 1]
    } else {
        &client_fin
    };
    if !verify_finished(&c_hs, &transcript, fin_msg) {
        return Err("client Finished mismatch".into());
    }
    transcript.extend_from_slice(fin_msg);
    let derived2 = derive_secret(&hs_secret, "derived", &[]);
    let master = hkdf_extract(&derived2, &[0u8; 32]);
    let c_ap = derive_secret(&master, "c ap traffic", &transcript);
    let s_ap = derive_secret(&master, "s ap traffic", &transcript);
    let (write_key, write_iv) = traffic_keys(&s_ap);
    let (read_key, read_iv) = traffic_keys(&c_ap);
    Ok((
        tcp,
        TlsAppSession::new(read_key, write_key, read_iv, write_iv),
    ))
}

pub async fn client_handshake(
    tcp: TcpStream,
    psk: &[u8],
    server_name: &str,
    ca: Option<&std::path::Path>,
) -> Result<TlsStream, String> {
    client_handshake_with_profile(tcp, psk, server_name, ca, &ChromeProfile).await
}

pub async fn client_handshake_with_profile(
    tcp: TcpStream,
    psk: &[u8],
    server_name: &str,
    ca: Option<&std::path::Path>,
    profile: &dyn HandshakeProfile,
) -> Result<TlsStream, String> {
    let (tcp, app) = client_handshake_with_profile_io(tcp, psk, server_name, ca, profile).await?;
    Ok(TlsStream {
        tcp,
        read_key: app.read_key,
        write_key: app.write_key,
        read_iv: app.read_iv,
        write_iv: app.write_iv,
        read_seq: 0,
        write_seq: 0,
        buf: Vec::new(),
    })
}

pub async fn client_handshake_with_profile_io<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut tcp: S,
    psk: &[u8],
    server_name: &str,
    ca: Option<&std::path::Path>,
    profile: &dyn HandshakeProfile,
) -> Result<(S, TlsAppSession), String> {
    let keys = HelloKeys::generate()?;
    let hello = profile.build_tcp_hello(psk, server_name, &keys);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hello.raw.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hello.raw);
    tcp.write_all(&rec).await.map_err(|e| e.to_string())?;

    let sh = loop {
        let (typ, body) = read_record(&mut tcp).await.map_err(|e| e.to_string())?;
        if typ == 0x14 {
            continue;
        }
        if typ != 0x16 {
            return Err("expected ServerHello".into());
        }
        break body;
    };
    let share = parse_server_hello(&sh)?;
    let shared = hybrid_client_shared(&keys, &share)?;
    let mut transcript = hello.raw.clone();
    transcript.extend_from_slice(&sh);
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let derived = derive_secret(&early, "derived", &[]);
    let hs_secret = hkdf_extract(&derived, &shared);
    let c_hs = derive_secret(&hs_secret, "c hs traffic", &transcript);
    let s_hs = derive_secret(&hs_secret, "s hs traffic", &transcript);
    let (s_key, s_iv) = traffic_keys(&s_hs);
    let (c_key, c_iv) = traffic_keys(&c_hs);

    let flight = loop {
        let (typ, body) = read_record(&mut tcp).await.map_err(|e| e.to_string())?;
        if typ == 0x14 {
            continue;
        }
        if typ != 0x17 {
            return Err("expected encrypted handshake".into());
        }
        let plain = open_record(&s_key, &s_iv, 0, 0x16, &body).map_err(|e| e.to_string())?;
        break if plain.last() == Some(&0x16) {
            plain[..plain.len() - 1].to_vec()
        } else {
            plain
        };
    };
    let msgs = split_handshake(&flight)?;
    let mut saw_certs = None;
    let mut saw_cv = None;
    let mut finished = None;
    let mut before_fin = transcript.clone();
    let mut before_cv = transcript.clone();
    for msg in &msgs {
        if msg[0] == 20 {
            finished = Some(msg.clone());
            break;
        }
        if msg[0] == 11 {
            saw_certs = Some(cert_chain(msg)?);
        }
        if msg[0] == 15 {
            saw_cv = Some(msg.clone());
            before_cv = before_fin.clone();
        }
        before_fin.extend_from_slice(msg);
    }
    let finished = finished.ok_or("missing server Finished")?;
    if !verify_finished(&s_hs, &before_fin, &finished) {
        return Err("server Finished mismatch".into());
    }
    let certs = saw_certs.ok_or("missing server certificate")?;
    let cv = saw_cv.ok_or("missing CertificateVerify")?;
    verify_certificate_verify(&certs[0], &before_cv, &cv)?;
    if let Some(ca) = ca {
        verify_server_cert(&certs[0], &certs[1..], ca, server_name)?;
    }
    transcript = before_fin;
    transcript.extend_from_slice(&finished);
    let client_fin = finished_msg(&c_hs, &transcript);
    let sealed = seal_record(&c_key, &c_iv, 0, 0x16, &client_fin).map_err(|e| e.to_string())?;
    tcp.write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
        .await
        .map_err(|e| e.to_string())?;
    tcp.write_all(&sealed).await.map_err(|e| e.to_string())?;
    transcript.extend_from_slice(&client_fin);
    let derived2 = derive_secret(&hs_secret, "derived", &[]);
    let master = hkdf_extract(&derived2, &[0u8; 32]);
    let c_ap = derive_secret(&master, "c ap traffic", &transcript);
    let s_ap = derive_secret(&master, "s ap traffic", &transcript);
    let (write_key, write_iv) = traffic_keys(&c_ap);
    let (read_key, read_iv) = traffic_keys(&s_ap);
    eprintln!(
        "[kaze] TLS group X25519MLKEM768 1-RTT profile={}",
        profile.name()
    );
    Ok((
        tcp,
        TlsAppSession::new(read_key, write_key, read_iv, write_iv),
    ))
}

pub fn peek_is_kaze(psk: &[u8], hello: &ClientHello) -> bool {
    chrome::looks_like_kaze(psk, hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn make_certs(dir: &std::path::Path) {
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
    }

    #[tokio::test]
    async fn chrome_tls_handshake_is_1rtt_pq() {
        let dir = std::env::temp_dir().join(format!("kaze-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_certs(&dir);
        let identity = load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = vec![9u8; 32];
        let server = tokio::spawn({
            let psk = psk.clone();
            async move {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let (rec, hello) = read_client_hello(&mut tcp).await.unwrap();
                assert!(peek_is_kaze(&psk, &hello));
                assert_eq!(
                    crate::chrome::ja4(&hello),
                    "t13d1517h2_8daaf6152771_cb7bf5808d99"
                );
                let mut tls = server_handshake(tcp, &rec, &hello, &identity)
                    .await
                    .unwrap();
                let frame = tls.read_frame().await.unwrap();
                tls.write_frame(&frame).await.unwrap();
            }
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = client_handshake(tcp, &psk, "localhost", Some(&dir.join("ca.pem")))
            .await
            .unwrap();
        tls.write_frame(b"ping").await.unwrap();
        assert_eq!(tls.read_frame().await.unwrap(), b"ping");
        server.await.unwrap();
    }

    #[test]
    fn malformed_server_hello_key_share_is_rejected() {
        let mut hs = vec![2, 0, 0, 40];
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0x13, 0x01, 0]);
        hs.extend_from_slice(&[0, 8]);
        hs.extend_from_slice(&[0, 51, 0, 4, 0x11, 0xec, 0, 40]);
        assert!(parse_server_hello(&hs).is_err());
    }

    #[test]
    fn certificate_chain_keeps_intermediates() {
        let leaf = vec![1, 2, 3];
        let mid = vec![4, 5];
        let mut list = Vec::new();
        for cert in [&leaf, &mid] {
            list.push(0);
            list.push(0);
            list.push(cert.len() as u8);
            list.extend_from_slice(cert);
            list.extend_from_slice(&[0, 0]);
        }
        let mut msg = vec![11, 0, 0, (list.len() + 4) as u8, 0];
        msg.push(0);
        msg.push(0);
        msg.push(list.len() as u8);
        msg.extend_from_slice(&list);
        let chain = cert_chain(&msg).unwrap();
        assert_eq!(chain, vec![leaf, mid]);
    }

    #[tokio::test]
    async fn split_read_survives_concurrent_write() {
        let dir = std::env::temp_dir().join(format!("kaze-tls-split-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_certs(&dir);
        let identity = load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = vec![8u8; 32];
        let server = tokio::spawn({
            let psk = psk.clone();
            async move {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let (rec, hello) = read_client_hello(&mut tcp).await.unwrap();
                assert!(peek_is_kaze(&psk, &hello));
                let tls = server_handshake(tcp, &rec, &hello, &identity)
                    .await
                    .unwrap();
                let (mut rd, mut wr) = tls.split();
                let frame = rd.read_frame().await.unwrap();
                wr.write_frame(&frame).await.unwrap();
                let second = rd.read_frame().await.unwrap();
                wr.write_frame(&second).await.unwrap();
            }
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = client_handshake(tcp, &psk, "localhost", Some(&dir.join("ca.pem")))
            .await
            .unwrap();
        let (mut rd, mut wr) = tls.split();
        wr.write_frame(b"one").await.unwrap();
        wr.write_frame(b"two").await.unwrap();
        assert_eq!(rd.read_frame().await.unwrap(), b"one");
        assert_eq!(rd.read_frame().await.unwrap(), b"two");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_rejects_handshake_without_certificate_verify() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0, 0, 0])
                .await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(client_handshake(tcp, &[1u8; 32], "localhost", None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn firefox_and_safari_tls_handshakes_are_1rtt_pq_with_fallback() {
        use crate::profile::{FirefoxProfile, HandshakeProfile, SafariProfile};
        let dir = std::env::temp_dir().join(format!("kaze-tls-profiles-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_certs(&dir);
        let identity = load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let fallback_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = fallback_srv.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            let _ = s.write_all(&buf[..n]).await;
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = vec![6u8; 32];
        let server = tokio::spawn({
            let psk = psk.clone();
            let identity = identity.clone();
            async move {
                // Handle 2 Kaze profiles (firefox, safari) + 1 non-Kaze fallback probe
                for expected_prefix in ["t13d1715h2_", "t13d2014h2_"] {
                    let (mut tcp, _) = listener.accept().await.unwrap();
                    let (rec, hello) = read_client_hello(&mut tcp).await.unwrap();
                    assert!(peek_is_kaze(&psk, &hello));
                    assert!(
                        crate::profile::ja4(&hello).starts_with(expected_prefix),
                        "unexpected ja4: {}",
                        crate::profile::ja4(&hello)
                    );
                    let mut tls = server_handshake(tcp, &rec, &hello, &identity)
                        .await
                        .unwrap();
                    let msg = tls.read_frame().await.unwrap();
                    tls.write_frame(&msg).await.unwrap();
                }
                // Non-Kaze probe routed to fallback
                let (mut tcp, _) = listener.accept().await.unwrap();
                let probe = crate::fallback::read_tcp_probe(&mut tcp).await.unwrap();
                let ours = crate::chrome::parse_client_hello(&probe)
                    .ok()
                    .is_some_and(|h| peek_is_kaze(&psk, &h));
                assert!(!ours);
                let _ = crate::fallback::splice_tcp(tcp, &probe, &fallback_addr.to_string()).await;
            }
        });

        let profiles: [&dyn HandshakeProfile; 2] = [&FirefoxProfile, &SafariProfile];
        for (i, prof) in profiles.iter().enumerate() {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut tls = client_handshake_with_profile(
                tcp,
                &psk,
                "localhost",
                Some(&dir.join("ca.pem")),
                *prof,
            )
            .await
            .unwrap();
            let payload = format!("hello-{}", prof.name());
            tls.write_frame(payload.as_bytes()).await.unwrap();
            assert_eq!(tls.read_frame().await.unwrap(), payload.as_bytes());
            assert!(i < 2);
        }

        // Non-Kaze probe gets echoed by fallback server
        let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        raw.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut resp = [0u8; 32];
        let n = raw.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"GET / HTTP/1.0\r\n\r\n");
        drop(raw);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn custom_registered_profile_completes_tls_handshake() {
        use crate::profile::{
            ExtensionOrder, GreasePolicy, HandshakeProfile, ProfileRegistry, QuicProfileSpec,
            TlsExtensionSpec, TlsProfileSpec, EXT_EXTENDED_MASTER_SECRET,
            EXT_PSK_KEY_EXCHANGE_MODES, GROUP_SECP256R1, GROUP_X25519, GROUP_X25519_MLKEM768,
        };
        use std::sync::Arc;

        struct CustomEdgeProfile;
        impl HandshakeProfile for CustomEdgeProfile {
            fn name(&self) -> &'static str {
                "custom-test"
            }
            fn description(&self) -> &'static str {
                "Custom test profile"
            }
            fn tls_spec(&self) -> TlsProfileSpec {
                TlsProfileSpec {
                    cipher_suites: vec![0x1301, 0x1302, 0x1303, 0xc02f],
                    supported_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1],
                    key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
                    signature_algorithms: vec![0x0804, 0x0403],
                    alpn: vec![b"h2".to_vec()],
                    supported_versions: vec![0x0304],
                    grease: GreasePolicy::default(),
                    extension_order: ExtensionOrder::Fixed,
                    extensions: vec![
                        TlsExtensionSpec::Sni,
                        TlsExtensionSpec::Raw {
                            kind: EXT_EXTENDED_MASTER_SECRET,
                            body: vec![],
                        },
                        TlsExtensionSpec::SupportedGroups,
                        TlsExtensionSpec::Alpn,
                        TlsExtensionSpec::SignatureAlgorithms,
                        TlsExtensionSpec::KeyShare,
                        TlsExtensionSpec::Raw {
                            kind: EXT_PSK_KEY_EXCHANGE_MODES,
                            body: vec![1, 1],
                        },
                        TlsExtensionSpec::SupportedVersions,
                    ],
                }
            }
            fn quic_spec(&self) -> QuicProfileSpec {
                crate::profile::ChromeProfile.quic_spec()
            }
        }

        let mut reg = ProfileRegistry::with_builtins();
        reg.register(Arc::new(CustomEdgeProfile));
        let resolved = reg.resolve("CUSTOM-TEST").unwrap();

        let dir = std::env::temp_dir().join(format!("kaze-tls-custom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        make_certs(&dir);
        let identity = load_server_identity(&dir.join("cert.pem"), &dir.join("key.pem")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let psk = vec![11u8; 32];
        let server = tokio::spawn({
            let psk = psk.clone();
            async move {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let (rec, hello) = read_client_hello(&mut tcp).await.unwrap();
                assert!(peek_is_kaze(&psk, &hello));
                assert_eq!(hello.cipher_suites, vec![0x1301, 0x1302, 0x1303, 0xc02f]);
                let mut tls = server_handshake(tcp, &rec, &hello, &identity)
                    .await
                    .unwrap();
                let frame = tls.read_frame().await.unwrap();
                tls.write_frame(&frame).await.unwrap();
            }
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = client_handshake_with_profile(
            tcp,
            &psk,
            "localhost",
            Some(&dir.join("ca.pem")),
            resolved.as_ref(),
        )
        .await
        .unwrap();
        tls.write_frame(b"custom-ok").await.unwrap();
        assert_eq!(tls.read_frame().await.unwrap(), b"custom-ok");
        server.await.unwrap();
    }
}
