//! Wire obfuscation modes for Kaze:
//! - `text`: pluggable `text` mode powered by `lexis-text-cipher`
//!   (HCTR2-AES256 + group-flat Zipf bits-back DTE + honey-cipher).
//! - `random`: fully randomized wire (random salt + ChaCha20-Poly1305 + random-length padding),
//!   statistically indistinguishable from uniform random bytes.

use std::collections::{HashSet, VecDeque};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

pub use lexis_text_cipher::{
    CipherError, Direction, HoneyView, LexisCipherConfig, LexisTextCipher, SmallFramePolicy,
    TextObfsCipher,
};

const KAZE_TEXT_OBFS_DOMAIN: &[u8] = b"kaze-text-obfs-v1";
const REORDER_AHEAD: u64 = 32;
const REORDER_BEHIND: u64 = 16;

/// Obfuscation mode for Kaze's UDP wire layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ObfsMode {
    /// Raw Kaze binary framing (default).
    #[default]
    None,
    /// Natural-language English prose obfuscation (`lexis-text-cipher` `bb-k-v4s`).
    Text,
    /// Fully randomized obfuscation (uniform-random looking bytes, random-length padding).
    Random,
}

impl ObfsMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "off" => Ok(Self::None),
            "text" | "lexis" => Ok(Self::Text),
            "random" | "rand" => Ok(Self::Random),
            other => Err(format!(
                "unknown --obfs mode '{other}' (expected: none, text, random)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Text => "text",
            Self::Random => "random",
        }
    }

    /// Whether this mode wraps UDP datagrams (i.e. requires `--transport udp`).
    pub fn is_enabled(self) -> bool {
        self != Self::None
    }
}

/// Kaze `text` obfuscation codec reusing Kaze's PSK via domain-separated HKDF-SHA256.
#[derive(Clone)]
pub struct TextObfsCodec {
    cipher: LexisTextCipher,
}

impl TextObfsCodec {
    /// Derive the `text` obfuscation cipher from Kaze's existing PSK (no second key needed).
    pub fn from_kaze_psk(psk: &[u8]) -> Self {
        Self::from_kaze_psk_with_policy(psk, SmallFramePolicy::Honey)
    }

    /// Derive with an explicit `SmallFramePolicy` (`Honey` or `Expansion`).
    pub fn from_kaze_psk_with_policy(psk: &[u8], small_frame_policy: SmallFramePolicy) -> Self {
        let cipher = LexisTextCipher::derive_from_shared_secret(
            psk,
            KAZE_TEXT_OBFS_DOMAIN,
            LexisCipherConfig {
                small_frame_policy,
                ..Default::default()
            },
        );
        Self { cipher }
    }

    pub fn cipher(&self) -> &LexisTextCipher {
        &self.cipher
    }

    pub fn seal(
        &self,
        dir: Direction,
        counter: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        self.cipher
            .seal_frame(dir, counter, 0, plaintext)
            .map(String::into_bytes)
    }

    pub fn open(&self, dir: Direction, counter: u64, wire: &[u8]) -> Result<Vec<u8>, CipherError> {
        let prose = std::str::from_utf8(wire).map_err(|_| CipherError::IntegrityFailed)?;
        self.cipher.open_frame(dir, counter, 0, prose)
    }

    /// Honey-mode decrypt (never fails or panics on wrong keys or forged text).
    pub fn open_honey(&self, dir: Direction, counter: u64, wire: &[u8]) -> HoneyView {
        let prose = std::str::from_utf8(wire).unwrap_or("");
        self.cipher.open_frame_honey(dir, counter, 0, prose)
    }
}

/// Per-peer / per-path replay-safe counter state for UDP `text` obfuscation.
///
/// Keeps the wire 100% pure natural-language words (zero plaintext counter/header)
/// while tolerating UDP packet drops and reordering via a bounded sliding window.
#[derive(Debug, Clone)]
pub struct TextPeerState {
    tx_counter: u64,
    rx_expected: u64,
    rx_seen: HashSet<u64>,
}

impl Default for TextPeerState {
    fn default() -> Self {
        Self::new()
    }
}

impl TextPeerState {
    pub fn new() -> Self {
        Self {
            tx_counter: 1,
            rx_expected: 1,
            rx_seen: HashSet::new(),
        }
    }

    /// Seal one outgoing packet with the next monotonic counter.
    pub fn seal(
        &mut self,
        codec: &TextObfsCodec,
        dir: Direction,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        let c = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);
        codec.seal(dir, c, plaintext)
    }

    /// Open one incoming packet using the sliding replay-protected counter window.
    pub fn open(&mut self, codec: &TextObfsCodec, dir: Direction, wire: &[u8]) -> Option<Vec<u8>> {
        let prose = std::str::from_utf8(wire).ok()?;

        // Fast path: in-order packet at rx_expected.
        if !self.rx_seen.contains(&self.rx_expected) {
            if let Ok(pt) = codec.cipher.open_frame(dir, self.rx_expected, 0, prose) {
                self.record_seen(self.rx_expected);
                return Some(pt);
            }
        }

        // Look ahead for dropped or reordered packets.
        for offset in 1..=REORDER_AHEAD {
            let c = self.rx_expected.saturating_add(offset);
            if self.rx_seen.contains(&c) {
                continue;
            }
            if let Ok(pt) = codec.cipher.open_frame(dir, c, 0, prose) {
                self.record_seen(c);
                return Some(pt);
            }
        }

        // Look slightly behind for late-arriving out-of-order packets (never replays).
        let floor = self.rx_expected.saturating_sub(REORDER_BEHIND).max(1);
        for c in (floor..self.rx_expected).rev() {
            if self.rx_seen.contains(&c) {
                continue;
            }
            if let Ok(pt) = codec.cipher.open_frame(dir, c, 0, prose) {
                self.record_seen(c);
                return Some(pt);
            }
        }

        None
    }

    fn record_seen(&mut self, c: u64) {
        self.rx_seen.insert(c);
        while self.rx_seen.contains(&self.rx_expected) {
            self.rx_expected = self.rx_expected.saturating_add(1);
        }
        // Slide forward if a permanently lost packet would otherwise stall rx_expected.
        if c > self.rx_expected.saturating_add(REORDER_BEHIND) {
            self.rx_expected = c - REORDER_BEHIND;
            while self.rx_seen.contains(&self.rx_expected) {
                self.rx_expected = self.rx_expected.saturating_add(1);
            }
        }
        // Prune old entries strictly below the reorder floor (keep recent seen to block replays).
        let min_keep = self.rx_expected.saturating_sub(REORDER_BEHIND);
        self.rx_seen.retain(|&k| k >= min_keep);
    }
}

// ---------------------------------------------------------------------------
// `random` obfuscation: fully randomized UDP wire
// ---------------------------------------------------------------------------

const KAZE_RANDOM_OBFS_DOMAIN: &[u8] = b"kaze-random-obfs-v1";
/// Per-packet random salt carried in clear (uniform random; derives the per-packet AEAD key/nonce).
pub const RANDOM_SALT_LEN: usize = 16;
const RANDOM_TAG_LEN: usize = 16;
/// Inner header: `[u16_be payload_len][u64_be seq]`.
const RANDOM_INNER_HDR: usize = 2 + 8;
/// Minimum wire length: salt + inner header + tag.
pub const RANDOM_MIN_WIRE: usize = RANDOM_SALT_LEN + RANDOM_INNER_HDR + RANDOM_TAG_LEN;
/// Upper bound of the random padding length (inclusive).
pub const RANDOM_PAD_MAX: usize = 255;
/// Receive buffers in `ports.rs` / client path readers are 16384 bytes; never emit larger datagrams.
pub const RANDOM_MAX_WIRE: usize = 16384;
const RANDOM_REPLAY_WINDOW: u64 = 1024;
const RANDOM_MAX_PEERS: usize = 4096;
const RANDOM_SALT_CACHE: usize = 65536;

/// Kaze `random` obfuscation codec reusing Kaze's PSK via domain-separated HKDF-SHA256.
///
/// Wire format (every byte indistinguishable from uniform random):
/// ```text
/// [salt: 16 random bytes] [ChaCha20-Poly1305(key_d(salt), nonce_d(salt),
///     [u16_be len][u64_be seq][payload][random pad 0..=255]) ]
/// ```
/// Directions use independent sub-keys, so a reflected packet never authenticates.
#[derive(Clone)]
pub struct RandomObfsCodec {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
}

impl RandomObfsCodec {
    /// Derive `random` obfuscation sub-keys from Kaze's existing PSK (no second key needed).
    pub fn from_kaze_psk(psk: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(KAZE_RANDOM_OBFS_DOMAIN), psk);
        let mut okm = [0u8; 64];
        hk.expand(b"kaze-random-obfs-v1 direction master keys", &mut okm)
            .expect("hkdf length");
        let mut c2s_key = [0u8; 32];
        let mut s2c_key = [0u8; 32];
        c2s_key.copy_from_slice(&okm[..32]);
        s2c_key.copy_from_slice(&okm[32..]);
        Self { c2s_key, s2c_key }
    }

    fn dir_key(&self, dir: Direction) -> &[u8; 32] {
        match dir {
            Direction::ClientToServer => &self.c2s_key,
            Direction::ServerToClient => &self.s2c_key,
        }
    }

    /// Per-packet AEAD key + nonce derived from the random salt and the direction sub-key.
    fn packet_cipher(&self, dir: Direction, salt: &[u8]) -> (ChaCha20Poly1305, [u8; 12]) {
        let hk = Hkdf::<Sha256>::new(Some(salt), self.dir_key(dir));
        let mut okm = [0u8; 44];
        let info: &[u8] = match dir {
            Direction::ClientToServer => b"kaze-random-obfs-v1 packet c2s",
            Direction::ServerToClient => b"kaze-random-obfs-v1 packet s2c",
        };
        hk.expand(info, &mut okm).expect("hkdf length");
        let cipher = ChaCha20Poly1305::new_from_slice(&okm[..32]).expect("chacha key");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&okm[32..]);
        (cipher, nonce)
    }

    fn aad(dir: Direction, salt: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(1 + salt.len());
        aad.push(dir.as_byte());
        aad.extend_from_slice(salt);
        aad
    }

    /// Seal one packet with an explicit sequence number (used by [`RandomPeerState`]).
    pub fn seal(&self, dir: Direction, seq: u64, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.len() > u16::MAX as usize {
            return Err("random obfs payload too large".into());
        }
        let base = RANDOM_MIN_WIRE + payload.len();
        if base > RANDOM_MAX_WIRE {
            return Err("random obfs payload exceeds receive buffer".into());
        }
        let max_pad = RANDOM_PAD_MAX.min(RANDOM_MAX_WIRE - base);
        // Uniform pad length in 0..=max_pad via rejection sampling (no modulo bias).
        let pad_len = loop {
            let mut b = [0u8; 1];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let v = b[0] as usize;
            let span = max_pad + 1;
            if span == 256 || v < 256 - (256 % span) {
                break v % span;
            }
        };
        let mut inner = Vec::with_capacity(RANDOM_INNER_HDR + payload.len() + pad_len);
        inner.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        inner.extend_from_slice(&seq.to_be_bytes());
        inner.extend_from_slice(payload);
        let pad_start = inner.len();
        inner.resize(pad_start + pad_len, 0);
        rand::rngs::OsRng.fill_bytes(&mut inner[pad_start..]);

        let mut salt = [0u8; RANDOM_SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let (cipher, nonce) = self.packet_cipher(dir, &salt);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &inner,
                    aad: &Self::aad(dir, &salt),
                },
            )
            .map_err(|_| "random obfs seal failed".to_string())?;
        let mut wire = Vec::with_capacity(RANDOM_SALT_LEN + ct.len());
        wire.extend_from_slice(&salt);
        wire.extend_from_slice(&ct);
        Ok(wire)
    }

    /// Authenticate and decrypt one packet, returning `(seq, payload)` without replay checks.
    /// Any failure (malformed, tampered, wrong key, reflected) yields `None`.
    pub fn open_raw(&self, dir: Direction, wire: &[u8]) -> Option<(u64, Vec<u8>)> {
        if wire.len() < RANDOM_MIN_WIRE {
            return None;
        }
        let (salt, ct) = wire.split_at(RANDOM_SALT_LEN);
        let (cipher, nonce) = self.packet_cipher(dir, salt);
        let inner = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ct,
                    aad: &Self::aad(dir, salt),
                },
            )
            .ok()?;
        if inner.len() < RANDOM_INNER_HDR {
            return None;
        }
        let len = u16::from_be_bytes([inner[0], inner[1]]) as usize;
        if RANDOM_INNER_HDR + len > inner.len() {
            return None;
        }
        let mut seqb = [0u8; 8];
        seqb.copy_from_slice(&inner[2..10]);
        let seq = u64::from_be_bytes(seqb);
        if seq == 0 {
            return None;
        }
        Some((
            seq,
            inner[RANDOM_INNER_HDR..RANDOM_INNER_HDR + len].to_vec(),
        ))
    }
}

/// Sliding replay window over authenticated sequence numbers (window `RANDOM_REPLAY_WINDOW`).
///
/// Unlike the brute-force counter search of `text` mode, the sequence is carried (encrypted)
/// inside the packet, so arbitrary reordering within the window is accepted without search.
#[derive(Debug, Clone, Default)]
struct ReplayWindow {
    max_seq: u64,
    seen: HashSet<u64>,
}

impl ReplayWindow {
    /// Returns true if `seq` is fresh (and records it); false if replayed or too old.
    fn accept(&mut self, seq: u64) -> bool {
        if seq + RANDOM_REPLAY_WINDOW <= self.max_seq {
            return false;
        }
        if !self.seen.insert(seq) {
            return false;
        }
        if seq > self.max_seq {
            self.max_seq = seq;
        }
        let floor = self.max_seq.saturating_sub(RANDOM_REPLAY_WINDOW);
        self.seen.retain(|&s| s > floor);
        true
    }
}

/// Per-peer transmit counter + receive replay window for `random` obfuscation.
///
/// The sequence number travels inside the AEAD ciphertext, so out-of-order delivery,
/// packet loss and port rebinding (a fresh peer entry accepts the first authenticated
/// sequence it sees) are handled without any plaintext header.
#[derive(Debug, Clone)]
pub struct RandomPeerState {
    tx_seq: u64,
    rx: ReplayWindow,
}

impl Default for RandomPeerState {
    fn default() -> Self {
        Self::new()
    }
}

impl RandomPeerState {
    pub fn new() -> Self {
        Self {
            tx_seq: 1,
            rx: ReplayWindow::default(),
        }
    }

    pub fn seal(
        &mut self,
        codec: &RandomObfsCodec,
        dir: Direction,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.saturating_add(1);
        codec.seal(dir, seq, payload)
    }

    /// Open one incoming packet; `None` on authentication failure or replay.
    pub fn open(
        &mut self,
        codec: &RandomObfsCodec,
        dir: Direction,
        wire: &[u8],
    ) -> Option<Vec<u8>> {
        let (seq, pt) = codec.open_raw(dir, wire)?;
        if self.rx.accept(seq) {
            Some(pt)
        } else {
            None
        }
    }
}

/// Server-side `random` obfuscation state: per-peer replay windows keyed by
/// `(socket index, peer address)`, plus a bounded cache of recently seen packet salts
/// that rejects exact replays even when the sender rebinds to a new source port.
pub struct ServerRandomObfs {
    pub codec: RandomObfsCodec,
    peers: std::collections::HashMap<(usize, std::net::SocketAddr), RandomPeerState>,
    salts: HashSet<[u8; RANDOM_SALT_LEN]>,
    salt_order: VecDeque<[u8; RANDOM_SALT_LEN]>,
}

impl ServerRandomObfs {
    pub fn new(psk: &[u8]) -> Self {
        Self {
            codec: RandomObfsCodec::from_kaze_psk(psk),
            peers: std::collections::HashMap::new(),
            salts: HashSet::new(),
            salt_order: VecDeque::new(),
        }
    }

    pub fn open(&mut self, peer: (usize, std::net::SocketAddr), wire: &[u8]) -> Option<Vec<u8>> {
        let (seq, pt) = self.codec.open_raw(Direction::ClientToServer, wire)?;
        let mut salt = [0u8; RANDOM_SALT_LEN];
        salt.copy_from_slice(&wire[..RANDOM_SALT_LEN]);
        if self.salts.contains(&salt) {
            return None;
        }
        if self.peers.len() >= RANDOM_MAX_PEERS && !self.peers.contains_key(&peer) {
            if let Some(evict) = self.peers.keys().next().copied() {
                self.peers.remove(&evict);
            }
        }
        let st = self.peers.entry(peer).or_default();
        if !st.rx.accept(seq) {
            return None;
        }
        self.salts.insert(salt);
        self.salt_order.push_back(salt);
        if self.salt_order.len() > RANDOM_SALT_CACHE {
            if let Some(old) = self.salt_order.pop_front() {
                self.salts.remove(&old);
            }
        }
        Some(pt)
    }
}

impl ServerRandomObfs {
    /// Per-peer state; its transmit counter gives each peer path its own monotonic sequence.
    pub fn peer_mut(&mut self, peer: (usize, std::net::SocketAddr)) -> &mut RandomPeerState {
        if self.peers.len() >= RANDOM_MAX_PEERS && !self.peers.contains_key(&peer) {
            if let Some(evict) = self.peers.keys().next().copied() {
                self.peers.remove(&evict);
            }
        }
        self.peers.entry(peer).or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_mode_parse() {
        assert_eq!(ObfsMode::parse("none").unwrap(), ObfsMode::None);
        assert_eq!(ObfsMode::parse("text").unwrap(), ObfsMode::Text);
        assert_eq!(ObfsMode::parse("TEXT").unwrap(), ObfsMode::Text);
        assert!(ObfsMode::parse("unknown").is_err());
    }

    #[test]
    fn peer_state_handles_in_order_drop_reorder_and_replay() {
        let psk = [0x7au8; 32];
        let codec = TextObfsCodec::from_kaze_psk(&psk);
        let wrong_codec = TextObfsCodec::from_kaze_psk(&[0x5bu8; 32]);

        let mut tx = TextPeerState::new();
        let mut rx = TextPeerState::new();

        let p1 = tx
            .seal(&codec, Direction::ClientToServer, b"pkt-1")
            .unwrap();
        let p2 = tx
            .seal(&codec, Direction::ClientToServer, b"pkt-2")
            .unwrap();
        let p3 = tx
            .seal(&codec, Direction::ClientToServer, b"pkt-3")
            .unwrap();
        let p4 = tx
            .seal(&codec, Direction::ClientToServer, b"pkt-4")
            .unwrap();

        // Wire must be pure lowercase ASCII English prose
        for p in [&p1, &p2, &p3, &p4] {
            assert!(p.iter().all(|b| b.is_ascii_lowercase() || *b == b' '));
        }

        // Wrong PSK must fail authenticated open, but honey open must not panic
        assert!(rx
            .open(&wrong_codec, Direction::ClientToServer, &p1)
            .is_none());
        let hv = wrong_codec.open_honey(Direction::ClientToServer, 1, &p1);
        assert!(hv.format_valid);

        // Deliver out-of-order: p1, p3 (p2 delayed), p2 (late), p4; drop replay of p1 & p3
        assert_eq!(
            rx.open(&codec, Direction::ClientToServer, &p1).unwrap(),
            b"pkt-1"
        );
        assert_eq!(
            rx.open(&codec, Direction::ClientToServer, &p3).unwrap(),
            b"pkt-3"
        );
        assert_eq!(
            rx.open(&codec, Direction::ClientToServer, &p2).unwrap(),
            b"pkt-2"
        );
        assert_eq!(
            rx.open(&codec, Direction::ClientToServer, &p4).unwrap(),
            b"pkt-4"
        );

        // Replays must be rejected
        assert!(rx.open(&codec, Direction::ClientToServer, &p1).is_none());
        assert!(rx.open(&codec, Direction::ClientToServer, &p3).is_none());
    }
}

#[cfg(test)]
mod random_tests {
    use super::*;

    fn addr(port: u16) -> (usize, std::net::SocketAddr) {
        (0, std::net::SocketAddr::from(([127, 0, 0, 1], port)))
    }

    #[test]
    fn obfs_mode_parse_random_aliases() {
        assert_eq!(ObfsMode::parse("random").unwrap(), ObfsMode::Random);
        assert_eq!(ObfsMode::parse(" RAND ").unwrap(), ObfsMode::Random);
        assert_eq!(ObfsMode::parse("Random").unwrap(), ObfsMode::Random);
        assert_eq!(ObfsMode::Random.as_str(), "random");
        assert!(ObfsMode::Random.is_enabled());
        assert!(!ObfsMode::None.is_enabled());
        let err = ObfsMode::parse("bogus").unwrap_err();
        assert!(err.contains("none, text, random"), "{err}");
    }

    #[test]
    fn random_roundtrip_and_nondeterminism() {
        let codec = RandomObfsCodec::from_kaze_psk(&[0x11u8; 32]);
        for payload in [
            &b""[..],
            &b"KZ\x02hello"[..],
            &vec![0x5a; 1400][..],
            &vec![7; 16000][..],
        ] {
            let w1 = codec.seal(Direction::ClientToServer, 1, payload).unwrap();
            let w2 = codec.seal(Direction::ClientToServer, 1, payload).unwrap();
            assert_ne!(w1, w2, "same plaintext must produce different wire bytes");
            let (seq, pt) = codec.open_raw(Direction::ClientToServer, &w1).unwrap();
            assert_eq!(seq, 1);
            assert_eq!(pt, payload);
            assert_eq!(
                codec.open_raw(Direction::ClientToServer, &w2).unwrap().1,
                payload
            );
        }
    }

    #[test]
    fn random_padding_range_and_no_plaintext_header() {
        let codec = RandomObfsCodec::from_kaze_psk(&[0x22u8; 32]);
        let payload = b"KZ\x01\x00\x00\x00plaintext-session-header";
        let mut pads = HashSet::new();
        let mut prefixes = HashSet::new();
        for i in 1..=3000u64 {
            let w = codec.seal(Direction::ClientToServer, i, payload).unwrap();
            let pad = w.len() - RANDOM_MIN_WIRE - payload.len();
            assert!(pad <= RANDOM_PAD_MAX, "pad {pad}");
            pads.insert(pad);
            prefixes.insert(w[..2].to_vec());
            // The plaintext payload (with its "KZ" magic) must never appear on the wire.
            assert!(!w.windows(payload.len()).any(|x| x == payload));
        }
        // Padding length varies across the full 0..=255 range.
        assert!(
            pads.contains(&0) && pads.contains(&RANDOM_PAD_MAX),
            "pads: {}",
            pads.len()
        );
        assert!(pads.len() > 200, "pad diversity {}", pads.len());
        // No fixed leading bytes (raw Kaze starts with b"KZ").
        assert!(prefixes.len() > 2000, "prefix diversity {}", prefixes.len());
        assert!(!prefixes.iter().all(|p| p == b"KZ"));

        // Near the receive-buffer limit padding shrinks so the datagram still fits.
        let big = vec![1u8; RANDOM_MAX_WIRE - RANDOM_MIN_WIRE - 10];
        for i in 1..=200u64 {
            let w = codec.seal(Direction::ServerToClient, i, &big).unwrap();
            assert!(w.len() <= RANDOM_MAX_WIRE);
            assert_eq!(
                codec.open_raw(Direction::ServerToClient, &w).unwrap().1,
                big
            );
        }
        let too_big = vec![1u8; RANDOM_MAX_WIRE];
        assert!(codec.seal(Direction::ServerToClient, 1, &too_big).is_err());
    }

    #[test]
    fn random_wire_bytes_pass_uniformity_tests() {
        let codec = RandomObfsCodec::from_kaze_psk(&[0x33u8; 32]);
        let mut counts = [0u64; 256];
        let mut total = 0u64;
        let mut ones = 0u64;
        let payload = vec![0u8; 300]; // highly structured plaintext
        for i in 1..=4000u64 {
            let w = codec.seal(Direction::ClientToServer, i, &payload).unwrap();
            for b in w {
                counts[b as usize] += 1;
                ones += b.count_ones() as u64;
                total += 1;
            }
        }
        let expected = total as f64 / 256.0;
        let chi2: f64 = counts
            .iter()
            .map(|&c| {
                let d = c as f64 - expected;
                d * d / expected
            })
            .sum();
        // df = 255; mean 255, sd ~22.6. Threshold ~ p < 1e-6 upper tail (~ 365).
        assert!(chi2 < 365.0, "chi-square {chi2} over {total} bytes");
        let bits = (total * 8) as f64;
        let z = (ones as f64 - bits / 2.0) / (bits / 4.0).sqrt();
        assert!(z.abs() < 5.0, "monobit z={z}");
    }

    #[test]
    fn random_direction_isolation_wrong_key_and_tamper() {
        let codec = RandomObfsCodec::from_kaze_psk(&[0x44u8; 32]);
        let wrong = RandomObfsCodec::from_kaze_psk(&[0x45u8; 32]);
        let text = TextObfsCodec::from_kaze_psk(&[0x44u8; 32]);
        let w = codec.seal(Direction::ServerToClient, 5, b"reply").unwrap();
        // Reflection: a server->client packet echoed back is not valid client->server.
        assert!(codec.open_raw(Direction::ClientToServer, &w).is_none());
        assert_eq!(
            codec.open_raw(Direction::ServerToClient, &w).unwrap().1,
            b"reply"
        );
        assert!(wrong.open_raw(Direction::ServerToClient, &w).is_none());
        let mut t = w.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(codec.open_raw(Direction::ServerToClient, &t).is_none());
        let mut t = w.clone();
        t[0] ^= 0x80; // salt tamper changes derived key/nonce
        assert!(codec.open_raw(Direction::ServerToClient, &t).is_none());
        assert!(codec
            .open_raw(Direction::ServerToClient, &w[..RANDOM_MIN_WIRE - 1])
            .is_none());
        assert!(codec.open_raw(Direction::ServerToClient, &[]).is_none());
        // Domain separation from text mode: text codec cannot decode random wire.
        let mut st = TextPeerState::new();
        assert!(st.open(&text, Direction::ServerToClient, &w).is_none());
        // Random garbage never panics.
        let mut st = RandomPeerState::new();
        for n in 0..300 {
            let g: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
            assert!(st.open(&codec, Direction::ClientToServer, &g).is_none());
        }
    }

    #[test]
    fn random_peer_state_reorder_replay_and_stale() {
        let codec = RandomObfsCodec::from_kaze_psk(&[0x55u8; 32]);
        let mut tx = RandomPeerState::new();
        let mut rx = RandomPeerState::new();
        let pk: Vec<Vec<u8>> = (1..=10)
            .map(|i| {
                tx.seal(
                    &codec,
                    Direction::ClientToServer,
                    format!("p{i}").as_bytes(),
                )
                .unwrap()
            })
            .collect();
        let d = Direction::ClientToServer;
        // Deliver 1, 4, 3, 2, 6 ... reorder within window accepted.
        for (idx, name) in [(0, "p1"), (3, "p4"), (2, "p3"), (1, "p2"), (5, "p6")] {
            assert_eq!(rx.open(&codec, d, &pk[idx]).unwrap(), name.as_bytes());
        }
        for idx in [0, 3, 1, 5] {
            assert!(rx.open(&codec, d, &pk[idx]).is_none(), "replay {idx}");
        }
        assert_eq!(rx.open(&codec, d, &pk[4]).unwrap(), b"p5");
        // Jump far ahead (loss burst), then old packets outside the window are rejected.
        let mut far = None;
        for i in 11..=2100 {
            let w = tx.seal(&codec, d, b"x").unwrap();
            if i == 2100 {
                far = Some(w);
            }
        }
        assert!(rx.open(&codec, d, &far.unwrap()).is_some());
        for idx in [6, 7, 8, 9] {
            assert!(rx.open(&codec, d, &pk[idx]).is_none(), "stale {idx}");
        }
    }

    #[test]
    fn random_server_port_rebind_and_cross_port_replay() {
        let psk = [0x66u8; 32];
        let client = RandomObfsCodec::from_kaze_psk(&psk);
        let mut tx = RandomPeerState::new();
        let mut srv = ServerRandomObfs::new(&psk);
        let d = Direction::ClientToServer;
        let mut sent = Vec::new();
        for i in 1..=100 {
            sent.push(tx.seal(&client, d, format!("m{i}").as_bytes()).unwrap());
        }
        assert_eq!(srv.open(addr(1000), &sent[0]).unwrap(), b"m1");
        assert_eq!(srv.open(addr(1000), &sent[2]).unwrap(), b"m3");
        // NAT rebinding: same client continues with higher seq from a new source port.
        assert_eq!(srv.open(addr(2000), &sent[50]).unwrap(), b"m51");
        assert_eq!(srv.open(addr(2000), &sent[49]).unwrap(), b"m50");
        // Exact replay from yet another port is rejected by the salt cache.
        assert!(srv.open(addr(3000), &sent[0]).is_none());
        assert!(srv.open(addr(1000), &sent[2]).is_none());
        assert!(srv.open(addr(2000), &sent[50]).is_none());
        // Server -> client sealing per peer roundtrips on the client.
        let mut crx = RandomPeerState::new();
        let codec = srv.codec.clone();
        let r1 = srv
            .peer_mut(addr(2000))
            .seal(&codec, Direction::ServerToClient, b"r1")
            .unwrap();
        assert_eq!(
            crx.open(&client, Direction::ServerToClient, &r1).unwrap(),
            b"r1"
        );
    }
}
