//! Chrome 158 ClientHello and QUIC Initial camouflage.
//!
//! TCP hellos follow the Chrome 152–158 JA4
//! `t13d1517h2_8daaf6152771_cb7bf5808d99`: GREASE, shuffled extensions,
//! X25519MLKEM768, ALPN h2/http/1.1, ECH GREASE and trust_anchors.
//! QUIC Initials use version 1, 8-byte DCID, empty SCID, packet number 1
//! and a 1250-byte datagram carrying a Chrome-shaped h3 ClientHello.

use crate::crypto::hmac_sha256;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519: u16 = 0x001d;
pub const EXT_SNI: u16 = 0;
pub const EXT_ALPN: u16 = 16;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_QUIC_TP: u16 = 57;
pub const EXT_ECH: u16 = 65037;
pub const EXT_TRUST_ANCHORS: u16 = 51764;
pub const EXT_ALPS: u16 = 17613;

const GREASE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const TCP_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

const SIGALGS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

const TRUST_ANCHORS: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

#[derive(Clone, Debug)]
pub struct ClientHello {
    pub raw: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub key_shares: Vec<(u16, Vec<u8>)>,
    pub quic: bool,
}

pub struct HelloKeys {
    pub x25519_secret: x25519_dalek::StaticSecret,
    pub x25519_public: [u8; 32],
    pub mlkem: aws_lc_rs::kem::DecapsulationKey,
    pub mlkem_public: Vec<u8>,
}

impl HelloKeys {
    pub fn generate() -> Result<Self, String> {
        let x25519_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let x25519_public = x25519_dalek::PublicKey::from(&x25519_secret).to_bytes();
        let mlkem = aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_768)
            .map_err(|_| "mlkem keygen")?;
        let mlkem_public = mlkem
            .encapsulation_key()
            .map_err(|_| "mlkem pk")?
            .key_bytes()
            .map_err(|_| "mlkem pk bytes")?
            .as_ref()
            .to_vec();
        Ok(Self {
            x25519_secret,
            x25519_public,
            mlkem,
            mlkem_public,
        })
    }

    pub fn hybrid_share(&self) -> Vec<u8> {
        let mut out = self.mlkem_public.clone();
        out.extend_from_slice(&self.x25519_public);
        out
    }
}

fn grease() -> u16 {
    GREASE[(rand::random::<u8>() as usize) % GREASE.len()]
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn push_u24(buf: &mut Vec<u8>, v: usize) {
    buf.push(((v >> 16) & 0xff) as u8);
    buf.push(((v >> 8) & 0xff) as u8);
    buf.push((v & 0xff) as u8);
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    push_u16(&mut out, kind);
    push_u16(&mut out, body.len() as u16);
    out.extend_from_slice(body);
    out
}

fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = (rand::random::<u16>() as usize) % (i + 1);
        items.swap(i, j);
    }
}

pub fn auth_session_id(psk: &[u8], random: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(psk, random)
}

pub fn looks_like_kaze(psk: &[u8], hello: &ClientHello) -> bool {
    hello.session_id.len() == 32
        && crate::crypto::constant_time_eq(&hello.session_id, &auth_session_id(psk, &hello.random))
}

fn sni_ext(name: &str) -> Vec<u8> {
    let host = name.as_bytes();
    let mut body = Vec::new();
    push_u16(&mut body, (host.len() + 3) as u16);
    body.push(0);
    push_u16(&mut body, host.len() as u16);
    body.extend_from_slice(host);
    ext(EXT_SNI, &body)
}

fn alpn_ext(protocols: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protocols {
        list.push(p.len() as u8);
        list.extend_from_slice(p);
    }
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(EXT_ALPN, &body)
}

fn supported_groups(quic: bool) -> Vec<u8> {
    let mut list = Vec::new();
    if !quic {
        push_u16(&mut list, grease());
    }
    push_u16(&mut list, GROUP_X25519_MLKEM768);
    push_u16(&mut list, GROUP_X25519);
    push_u16(&mut list, 0x0017);
    push_u16(&mut list, 0x0018);
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(10, &body)
}

fn key_share_ext(keys: &HelloKeys, quic: bool) -> Vec<u8> {
    let mut shares = Vec::new();
    if !quic {
        push_u16(&mut shares, grease());
        push_u16(&mut shares, 1);
        shares.push(0);
    }
    let hybrid = keys.hybrid_share();
    push_u16(&mut shares, GROUP_X25519_MLKEM768);
    push_u16(&mut shares, hybrid.len() as u16);
    shares.extend_from_slice(&hybrid);
    push_u16(&mut shares, GROUP_X25519);
    push_u16(&mut shares, 32);
    shares.extend_from_slice(&keys.x25519_public);
    let mut body = Vec::new();
    push_u16(&mut body, shares.len() as u16);
    body.extend_from_slice(&shares);
    ext(EXT_KEY_SHARE, &body)
}

fn sigalgs_ext() -> Vec<u8> {
    let mut list = Vec::new();
    push_u16(&mut list, grease());
    for s in SIGALGS {
        push_u16(&mut list, s);
    }
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(13, &body)
}

fn ech_grease() -> Vec<u8> {
    let mut body = vec![0]; // outer
    push_u16(&mut body, 0x0001); // HKDF-SHA256
    push_u16(&mut body, 0x0001); // AES-128-GCM
    body.push(rand::random());
    push_u16(&mut body, 32);
    let mut enc = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut enc);
    body.extend_from_slice(&enc);
    let payload_len = [128u16, 160, 192, 224][(rand::random::<u8>() as usize) % 4];
    push_u16(&mut body, payload_len);
    let mut payload = vec![0u8; payload_len as usize];
    rand::rngs::OsRng.fill_bytes(&mut payload);
    body.extend_from_slice(&payload);
    ext(EXT_ECH, &body)
}

fn quic_varint(v: u64) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else if v < 16384 {
        (v as u16 | 0x4000).to_be_bytes().to_vec()
    } else {
        (v as u32 | 0x8000_0000).to_be_bytes().to_vec()
    }
}

fn quic_tp(id: u64, val: &[u8]) -> Vec<u8> {
    let mut out = quic_varint(id);
    out.extend(quic_varint(val.len() as u64));
    out.extend_from_slice(val);
    out
}

fn quic_transport_params() -> Vec<u8> {
    let mut params = vec![
        quic_tp(0x01, &quic_varint(30000)),
        quic_tp(0x04, &quic_varint(15728640)),
        quic_tp(0x05, &quic_varint(6291456)),
        quic_tp(0x06, &quic_varint(6291456)),
        quic_tp(0x07, &quic_varint(6291456)),
        quic_tp(0x08, &quic_varint(100)),
        quic_tp(0x09, &quic_varint(103)),
        quic_tp(0x03, &quic_varint(1472)),
        quic_tp(0x20, &quic_varint(65536)),
        quic_tp(0x0f, &[]),
        quic_tp(
            0x11,
            &[
                0x00, 0x00, 0x00, 0x01, 0x0a, 0x0a, 0x0a, 0x0a, 0x00, 0x00, 0x00, 0x01,
            ],
        ),
        quic_tp(0x3128, b"ORIG"),
    ];
    let grease_id = 31 * (rand::random::<u8>() as u64) + 27;
    params.push(quic_tp(grease_id, &[rand::random(), rand::random()]));
    shuffle(&mut params);
    params.concat()
}

pub fn build_tcp_hello(psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let session_id = auth_session_id(psk, &random);
    let mut ciphers = Vec::new();
    push_u16(&mut ciphers, grease());
    for c in TCP_CIPHERS {
        push_u16(&mut ciphers, c);
    }
    let mut extensions = vec![
        sni_ext(server_name),
        ext(5, &[1, 0, 0, 0, 0]),
        supported_groups(false),
        ext(11, &[1, 0]),
        sigalgs_ext(),
        alpn_ext(&[b"h2", b"http/1.1"]),
        ext(18, &[]),
        ext(23, &[]),
        ext(27, &[2, 0x00, 0x02]),
        ext(35, &[]),
        ext(43, &[4, 0x03, 0x04, 0x03, 0x03]),
        ext(45, &[1, 1]),
        key_share_ext(keys, false),
        ext(EXT_ALPS, &[3, 2, b'h', b'2']),
        ext(EXT_TRUST_ANCHORS, TRUST_ANCHORS),
        ech_grease(),
        ext(0xff01, &[0]),
    ];
    shuffle(&mut extensions);
    let mut body = Vec::new();
    push_u16(&mut body, grease());
    body.extend_from_slice(&[]);
    let mut ext_block = Vec::new();
    ext_block.extend(ext(grease(), &[]));
    for e in &extensions {
        ext_block.extend_from_slice(e);
    }
    ext_block.extend(ext(grease(), &[0]));
    body.clear();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    push_u16(&mut body, ciphers.len() as u16);
    body.extend_from_slice(&ciphers);
    body.push(1);
    body.push(0);
    push_u16(&mut body, ext_block.len() as u16);
    body.extend_from_slice(&ext_block);
    let mut handshake = vec![0x01];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);
    parse_client_hello(&record).expect("constructed ClientHello")
}

pub fn build_quic_hello(psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let session_id = auth_session_id(psk, &random);
    let mut ciphers = Vec::new();
    for c in [0x1301u16, 0x1302, 0x1303] {
        push_u16(&mut ciphers, c);
    }
    let mut extensions = vec![
        sni_ext(server_name),
        supported_groups(true),
        sigalgs_ext(),
        alpn_ext(&[b"h3"]),
        ext(27, &[2, 0x00, 0x02]),
        ext(43, &[2, 0x03, 0x04]),
        ext(45, &[1, 1]),
        key_share_ext(keys, true),
        ext(EXT_ALPS, &[3, 2, b'h', b'3']),
        ext(EXT_TRUST_ANCHORS, TRUST_ANCHORS),
        ech_grease(),
        ext(EXT_QUIC_TP, &quic_transport_params()),
    ];
    shuffle(&mut extensions);
    let mut ext_block = Vec::new();
    for e in &extensions {
        ext_block.extend_from_slice(e);
    }
    let mut body = Vec::new();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    push_u16(&mut body, ciphers.len() as u16);
    body.extend_from_slice(&ciphers);
    body.push(1);
    body.push(0);
    push_u16(&mut body, ext_block.len() as u16);
    body.extend_from_slice(&ext_block);
    let mut handshake = vec![0x01];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);
    parse_handshake_hello(&handshake, true).expect("constructed QUIC ClientHello")
}

pub fn parse_client_hello(record: &[u8]) -> Result<ClientHello, &'static str> {
    if record.len() < 5 || record[0] != 0x16 {
        return Err("not a TLS handshake record");
    }
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + len {
        return Err("truncated TLS record");
    }
    parse_handshake_hello(&record[5..5 + len], false)
}

pub fn parse_handshake_hello(handshake: &[u8], quic: bool) -> Result<ClientHello, &'static str> {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return Err("not ClientHello");
    }
    let hlen =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake.len() < 4 + hlen {
        return Err("truncated ClientHello");
    }
    let body = &handshake[4..4 + hlen];
    if body.len() < 35 {
        return Err("short ClientHello");
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    if body.len() < 35 + sid_len + 2 {
        return Err("short session id");
    }
    let session_id = body[35..35 + sid_len].to_vec();
    let mut off = 35 + sid_len;
    let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if body.len() < off + cs_len + 1 {
        return Err("short cipher list");
    }
    let mut cipher_suites = Vec::new();
    for chunk in body[off..off + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    off += cs_len;
    let comp_len = body[off] as usize;
    off += 1 + comp_len;
    if body.len() < off + 2 {
        return Err("missing extensions");
    }
    let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if body.len() < off + ext_len {
        return Err("truncated extensions");
    }
    let ext_bytes = &body[off..off + ext_len];
    let mut i = 0;
    let mut extensions = Vec::new();
    let mut server_name = None;
    let mut alpn = Vec::new();
    let mut key_shares = Vec::new();
    while i + 4 <= ext_bytes.len() {
        let kind = u16::from_be_bytes([ext_bytes[i], ext_bytes[i + 1]]);
        let n = u16::from_be_bytes([ext_bytes[i + 2], ext_bytes[i + 3]]) as usize;
        i += 4;
        if i + n > ext_bytes.len() {
            return Err("truncated extension");
        }
        let data = ext_bytes[i..i + n].to_vec();
        if kind == EXT_SNI && data.len() >= 5 {
            let nlen = u16::from_be_bytes([data[3], data[4]]) as usize;
            if data.len() >= 5 + nlen {
                server_name = String::from_utf8(data[5..5 + nlen].to_vec()).ok();
            }
        }
        if kind == EXT_ALPN && data.len() >= 2 {
            let mut p = 2;
            while p < data.len() {
                let l = data[p] as usize;
                p += 1;
                if p + l > data.len() {
                    break;
                }
                alpn.push(data[p..p + l].to_vec());
                p += l;
            }
        }
        if kind == EXT_KEY_SHARE && data.len() >= 2 {
            let mut p = 2;
            while p + 4 <= data.len() {
                let group = u16::from_be_bytes([data[p], data[p + 1]]);
                let l = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
                p += 4;
                if p + l > data.len() {
                    break;
                }
                key_shares.push((group, data[p..p + l].to_vec()));
                p += l;
            }
        }
        extensions.push((kind, data));
        i += n;
    }
    Ok(ClientHello {
        raw: handshake.to_vec(),
        random,
        session_id,
        cipher_suites,
        extensions,
        server_name,
        alpn,
        key_shares,
        quic,
    })
}

pub fn ja4(hello: &ClientHello) -> String {
    let grease = |v: u16| GREASE.contains(&v);
    let ciphers: Vec<u16> = hello
        .cipher_suites
        .iter()
        .copied()
        .filter(|c| !grease(*c))
        .collect();
    let mut ext_ids: Vec<u16> = hello
        .extensions
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| !grease(*k))
        .collect();
    let alpn = hello
        .alpn
        .first()
        .map(|a| {
            let first = a.first().copied().unwrap_or(b'0') as char;
            let last = a.last().copied().unwrap_or(b'0') as char;
            format!("{first}{last}")
        })
        .unwrap_or_else(|| "00".into());
    let prefix = format!(
        "{}13{}{:02}{:02}{}",
        if hello.quic { 'q' } else { 't' },
        if hello.server_name.is_some() {
            'd'
        } else {
            'i'
        },
        ciphers.len(),
        ext_ids.len(),
        alpn
    );
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let cipher_hash = hash12(
        &sorted_ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(","),
    );
    ext_ids.retain(|k| *k != EXT_SNI && *k != EXT_ALPN);
    ext_ids.sort_unstable();
    let sigs = hello
        .extensions
        .iter()
        .find(|(k, _)| *k == 13)
        .map(|(_, d)| {
            d.get(2..)
                .unwrap_or(&[])
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .filter(|v| !grease(*v))
                .map(|v| format!("{v:04x}"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let ext_hash = hash12(&format!(
        "{}_{}",
        ext_ids
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(","),
        sigs
    ));
    format!("{prefix}_{cipher_hash}_{ext_hash}")
}

fn hash12(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))[..12].to_string()
}

pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

pub fn is_quic_initial(buf: &[u8]) -> bool {
    buf.len() >= 7 && buf[0] & 0x80 != 0 && buf[1..5] == [0, 0, 0, 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_tcp_hello_matches_ja4_and_pq_share() {
        let keys = HelloKeys::generate().unwrap();
        let hello = build_tcp_hello(&[7u8; 32], "www.example.com", &keys);
        assert_eq!(ja4(&hello), "t13d1517h2_8daaf6152771_cb7bf5808d99");
        assert!(hello.cipher_suites.iter().any(|c| GREASE.contains(c)));
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(hello
            .key_shares
            .iter()
            .any(|(g, s)| *g == GROUP_X25519_MLKEM768 && s.len() == 1216));
        assert!(looks_like_kaze(&[7u8; 32], &hello));
        assert!(!looks_like_kaze(&[8u8; 32], &hello));
        assert!(!hello.alpn.iter().any(|p| p == b"kaze/2"));
    }

    #[test]
    fn chrome_quic_hello_uses_h3_and_transport_params() {
        let keys = HelloKeys::generate().unwrap();
        let hello = build_quic_hello(&[3u8; 32], "www.example.com", &keys);
        assert_eq!(hello.alpn, vec![b"h3".to_vec()]);
        assert!(hello.extensions.iter().any(|(k, _)| *k == EXT_QUIC_TP));
        assert!(hello.quic);
        assert!(looks_like_kaze(&[3u8; 32], &hello));
    }
}
