//! Session-layer X25519 + PSK HKDF-SHA256 + ChaCha20-Poly1305 AEAD, dual-session migration proof,
//! and sliding replay window.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

pub const AEAD_TAG_SIZE: usize = 16;

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_ephemeral_keypair() -> (StaticSecret, [u8; 32]) {
    let priv_key = StaticSecret::random_from_rng(OsRng);
    let pub_key = PublicKey::from(&priv_key).to_bytes();
    (priv_key, pub_key)
}

#[derive(Clone)]
pub struct SessionKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub migration_key: [u8; 32],
}

pub fn derive_session_keys(
    private_key: &StaticSecret,
    peer_pub_bytes: &[u8; 32],
    psk: &[u8],
    session_id: u64,
    is_client: bool,
) -> SessionKeys {
    let peer_pub = PublicKey::from(*peer_pub_bytes);
    let shared = private_key.diffie_hellman(&peer_pub);

    let mut salt = Vec::with_capacity(40);
    salt.extend_from_slice(&session_id.to_be_bytes());
    let psk_hash = Sha256::digest(psk);
    salt.extend_from_slice(&psk_hash);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut okm = [0u8; 96];
    hk.expand(b"kaze-v2-session-keys", &mut okm)
        .expect("HKDF expand 96 bytes");

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let mut mig = [0u8; 32];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    mig.copy_from_slice(&okm[64..96]);

    if is_client {
        SessionKeys {
            tx_key: c2s,
            rx_key: s2c,
            migration_key: mig,
        }
    } else {
        SessionKeys {
            tx_key: s2c,
            rx_key: c2s,
            migration_key: mig,
        }
    }
}

#[derive(Clone)]
pub struct SessionCipher {
    pub keys: SessionKeys,
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
}

impl SessionCipher {
    pub fn new(keys: SessionKeys) -> Self {
        let tx = ChaCha20Poly1305::new((&keys.tx_key).into());
        let rx = ChaCha20Poly1305::new((&keys.rx_key).into());
        Self { keys, tx, rx }
    }

    #[inline]
    fn make_nonce(epoch: u32, pkt_num: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&epoch.to_be_bytes());
        n[4..12].copy_from_slice(&pkt_num.to_be_bytes());
        n
    }

    pub fn seal(&self, epoch: u32, pkt_num: u64, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let nonce_bytes = Self::make_nonce(epoch, pkt_num);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.tx
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("ChaCha20-Poly1305 encrypt")
    }

    pub fn open(
        &self,
        epoch: u32,
        pkt_num: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let nonce_bytes = Self::make_nonce(epoch, pkt_num);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.rx
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| "AEAD tag verification failed")
    }

    pub fn make_migration_proof(
        &self,
        session_id: u64,
        old_epoch: u32,
        new_epoch: u32,
        carrier_name: &str,
        nonce: &[u8],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(16 + carrier_name.len() + nonce.len());
        msg.extend_from_slice(&session_id.to_be_bytes());
        msg.extend_from_slice(&old_epoch.to_be_bytes());
        msg.extend_from_slice(&new_epoch.to_be_bytes());
        msg.extend_from_slice(carrier_name.as_bytes());
        msg.extend_from_slice(nonce);
        hmac_sha256(&self.keys.migration_key, &msg)
    }
}

/// Default session anti-replay window for AEAD packet numbers.
///
/// 8192 packets ≈ 1 KiB of bitset state per direction and covers high-BDP
/// reordering without changing the wire format (receiver-side only).
pub const SESSION_REPLAY_WINDOW: usize = 8192;

/// Sliding anti-replay / deduplication bitmap window (supports up to 8192 bits).
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    width: usize,
    high: i64,
    words: Vec<u64>,
}

impl ReplayWindow {
    pub fn new(width: usize) -> Self {
        let width = width.max(1);
        let n_words = (width + 63) / 64;
        Self {
            width,
            high: -1,
            words: vec![0u64; n_words],
        }
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn memory_bytes(&self) -> usize {
        self.words.len() * std::mem::size_of::<u64>()
    }

    pub fn high(&self) -> i64 {
        self.high
    }

    fn shift_left(&mut self, shift: usize) {
        if shift >= self.width {
            self.words.fill(0);
            return;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let n = self.words.len();
        for i in (0..n).rev() {
            let mut val = 0u64;
            if i >= word_shift {
                val |= self.words[i - word_shift] << bit_shift;
                if bit_shift > 0 && i >= word_shift + 1 {
                    val |= self.words[i - word_shift - 1] >> (64 - bit_shift);
                }
            }
            self.words[i] = val;
        }
        let rem = self.width % 64;
        if rem != 0 {
            let mask = (1u64 << rem) - 1;
            if let Some(last) = self.words.last_mut() {
                *last &= mask;
            }
        }
    }

    fn get_bit(&self, idx: usize) -> bool {
        (self.words[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    pub fn accept(&mut self, n: u64) -> bool {
        if n > i64::MAX as u64 {
            return false;
        }
        let ni = n as i64;
        if ni > self.high {
            let diff = if self.high < 0 {
                self.width
            } else {
                (ni - self.high) as usize
            };
            self.shift_left(diff);
            self.set_bit(0);
            self.high = ni;
            return true;
        }
        let offset = (self.high - ni) as usize;
        if offset >= self.width || self.get_bit(offset) {
            return false;
        }
        self.set_bit(offset);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn session_window_is_8192_and_about_1kib() {
        let w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        assert_eq!(w.width(), 8192);
        assert_eq!(w.memory_bytes(), 1024);
        let old = ReplayWindow::new(1024);
        assert_eq!(old.memory_bytes(), 128);
    }

    #[test]
    fn accepts_in_order_and_rejects_duplicates() {
        let mut w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        for n in 1..=64 {
            assert!(w.accept(n), "seq {n}");
        }
        assert!(!w.accept(64));
        assert!(!w.accept(1));
        assert_eq!(w.high(), 64);
    }

    #[test]
    fn accepts_reordering_up_to_window_and_drops_too_old() {
        let mut w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        assert!(w.accept(10_000));
        // Burst of reordering that still sits inside the 8192-wide window.
        for delta in 1..SESSION_REPLAY_WINDOW {
            let seq = 10_000 - delta as u64;
            assert!(w.accept(seq), "reorder seq {seq}");
            assert!(!w.accept(seq), "duplicate {seq}");
        }
        // One past the window must drop.
        assert!(!w.accept(10_000 - SESSION_REPLAY_WINDOW as u64));
        // Far ahead slides the window; previously accepted low seq is now too old.
        assert!(w.accept(10_000 + 1));
        assert!(!w.accept(10_000 - SESSION_REPLAY_WINDOW as u64 + 1));
    }

    #[test]
    fn wrap_around_boundary_near_i64_max_is_rejected() {
        let mut w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        assert!(w.accept(1));
        assert!(!w.accept(u64::MAX));
        assert!(!w.accept((i64::MAX as u64) + 1));
    }

    #[test]
    fn large_forward_jump_clears_window() {
        let mut w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        assert!(w.accept(5));
        assert!(w.accept(5 + SESSION_REPLAY_WINDOW as u64 + 10));
        assert!(!w.accept(5));
        assert!(w.accept(5 + SESSION_REPLAY_WINDOW as u64 + 9));
    }

    #[test]
    fn widened_window_shift_check_stays_cheap() {
        let mut w = ReplayWindow::new(SESSION_REPLAY_WINDOW);
        let start = Instant::now();
        for n in 1..=50_000u64 {
            assert!(w.accept(n));
            if n > 100 {
                let late = n - 80;
                let _ = w.accept(late);
            }
        }
        let elapsed = start.elapsed();
        // 50k accepts plus reorder checks should complete well under a second
        // on CI hardware; this is an evaluation guard, not a micro-benchmark SLA.
        assert!(
            elapsed.as_millis() < 1000,
            "8192-wide window too slow: {elapsed:?}"
        );
        eprintln!(
            "replay window eval: width={} memory={}B 50k mixed ops {:?}",
            w.width(),
            w.memory_bytes(),
            elapsed
        );
    }
}
