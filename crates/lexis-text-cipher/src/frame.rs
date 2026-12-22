//! Frame v4 (`bb-k-v4s`) honey-cipher framing over HCTR2-AES256 + surjective bits-back DTE.
//!
//! Wire format:
//!   inner  = plaintext || pad || mnemonic(16) || u16be(encode_len_field(len, capacity))
//!   cipher = HCTR2-AES256(K_perm, tweak = u64be counter || dir || u32be window || u16be gen || 0x4c, inner)
//!   wire   = space-separated English words from keyed group-flat Zipf WordModel via bb_seal + tail_stream
//!
//! Security & statistical properties preserved from `lexis-tunnel`:
//! 1. Natural-language word frequencies: exact group-flat OpenSubtitles Zipf distribution.
//! 2. Statistical indistinguishability: zero fixed header/magic, wide-block SPRP, keyed canonical tail.
//! 3. Honey-cipher: `encode_len_field` / `decode_len_field` make EVERY 16-bit value decode to an
//!    in-range length under any key; `open_v2_honey` is a total function that never throws/panics
//!    and produces plausible decoy outputs under any wrong key.

use std::sync::Arc;

use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::aes::aes128_ctr_keystream;
use crate::bb::{bb_align, bb_parse, bb_seal, bb_seal_syms, words_min};
use crate::hctr2::{hctr2_decrypt, hctr2_encrypt, Hctr2Key, BLOCK};
use crate::model::{Corpus, WordModel};

pub const OVERHEAD: usize = 18; // 16B mnemonic + 2B honey length field
pub const BBS_WIRE_PER_WORD: f64 = 4.92;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client -> Server (edge-to-gateway, byte 1)
    ClientToServer,
    /// Server -> Client (gateway-to-edge, byte 2)
    ServerToClient,
}

impl Direction {
    #[inline]
    pub fn as_byte(self) -> u8 {
        match self {
            Self::ClientToServer => 1,
            Self::ServerToClient => 2,
        }
    }
}

/// Sender-side padding policy for small frames.
/// Both policies interoperate on the wire because the receiver reads pad from the length field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmallFramePolicy {
    /// Pad only within the `max_expansion` wire budget.
    Expansion,
    /// Always allow uniform pad in `[0, 255]` so real and wrong-key pad distributions match on all sizes.
    Honey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CipherError {
    FrameTooLarge,
    BadCounter,
    EncodeFailed(&'static str),
    IntegrityFailed,
}

impl std::fmt::Display for CipherError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FrameTooLarge => write!(f, "frame plaintext exceeds 65535 bytes"),
            Self::BadCounter => write!(f, "counter must be >= 1"),
            Self::EncodeFailed(s) => write!(f, "text encode failed: {s}"),
            Self::IntegrityFailed => write!(f, "frame integrity check failed"),
        }
    }
}

impl std::error::Error for CipherError {}

#[derive(Clone)]
pub struct V2Keys {
    pub gen: u16,
    pub perm: Hctr2Key,
    pub model: WordModel,
    pub pad_key: [u8; 32],
    pub mnemonic: [u8; 16],
    pub tail_key: [u8; 16],
}

fn hkdf_derive(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).expect("HKDF-SHA256 expand");
}

fn derive_v2_subkey(sk: &[u8; 32], label: &str, gen: u16, out: &mut [u8]) {
    let info = format!("{label}|gen={gen}");
    hkdf_derive(sk, b"lexis-v2", info.as_bytes(), out);
}

/// Derive all `bb-k-v4s` keys from a 32-byte session key and optional `mnemonic_base`.
pub fn derive_v2_keys(
    sk: &[u8; 32],
    gen: u16,
    mnemonic_base: Option<&[u8]>,
    corpus: Arc<Corpus>,
) -> V2Keys {
    let mut pad_key = [0u8; 32];
    derive_v2_subkey(sk, "pad", gen, &mut pad_key);

    let mut perm_raw = [0u8; 32];
    derive_v2_subkey(sk, "perm", gen, &mut perm_raw);

    let mut tail_key = [0u8; 16];
    derive_v2_subkey(sk, "tail", gen, &mut tail_key);

    let mut mnemonic = [0u8; 16];
    if let Some(mb) = mnemonic_base {
        let info = format!("mnemonic|gen={gen}");
        hkdf_derive(mb, b"lexis-v2-mnemonic", info.as_bytes(), &mut mnemonic);
    } else {
        derive_v2_subkey(sk, "mnemonic", gen, &mut mnemonic);
    }

    let mut v4s_lex = [0u8; 32];
    hkdf_derive(sk, &[], b"lexis-v4s-lex", &mut v4s_lex);
    let model = WordModel::keyed(corpus, &v4s_lex);

    V2Keys {
        gen,
        perm: Hctr2Key::new(&perm_raw),
        model,
        pad_key,
        mnemonic,
        tail_key,
    }
}

pub fn tweak_of(counter: u64, dir: Direction, window: u32, gen: u16) -> [u8; 16] {
    let mut t = [0u8; 16];
    t[0..8].copy_from_slice(&counter.to_be_bytes());
    t[8] = dir.as_byte();
    t[9..13].copy_from_slice(&window.to_be_bytes());
    t[13..15].copy_from_slice(&gen.to_be_bytes());
    t[15] = 0x4c; // 'L'
    t
}

#[inline]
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

#[inline]
pub fn pad_modulus(capacity: usize) -> usize {
    capacity.min(255) + 1
}

/// Honey length-field encoder: picks a uniform random representative in `[0, 65535]`
/// congruent to `pad (mod pad_modulus(capacity))`, eliminating any length-validity oracle.
pub fn encode_len_field(len: usize, capacity: usize) -> u16 {
    let pad = capacity - len;
    let m = pad_modulus(capacity);
    assert!(pad < m, "pad out of range");
    let count = ((0xffff - pad) / m) + 1;
    let r = (rand::rngs::OsRng.next_u32() as usize) % count;
    (pad + r * m) as u16
}

/// Honey length-field decoder: total over all 65,536 u16 values; always returns `0..=capacity`.
#[inline]
pub fn decode_len_field(field: u16, capacity: usize) -> usize {
    capacity - ((field as usize) % pad_modulus(capacity))
}

pub fn pad_length(
    keys: &V2Keys,
    counter: u64,
    dir: Direction,
    len: usize,
    max_expansion: f64,
    policy: SmallFramePolicy,
) -> usize {
    let mut hasher = Sha256::new();
    hasher.update(keys.pad_key);
    hasher.update(tweak_of(counter, dir, 0, keys.gen));
    let mix = hasher.finalize();
    let sample = ((mix[0] as usize) << 8) | (mix[1] as usize);

    if policy == SmallFramePolicy::Honey {
        return sample % 256;
    }

    let cap = max_expansion * (len.max(1) as f64);
    let mu = keys.model.mu();
    let sig = keys.model.sig();
    let mut max_pad = 0usize;
    for p in (1..=255).rev() {
        if (words_min(mu, sig, len + p + OVERHEAD) as f64) * BBS_WIRE_PER_WORD <= cap {
            max_pad = p;
            break;
        }
    }
    if max_pad == 0 {
        0
    } else {
        sample % (max_pad + 1)
    }
}

struct TailStream {
    key: [u8; 16],
    iv: [u8; 16],
    buf: Vec<u8>,
    pos: usize,
}

impl TailStream {
    fn new(keys: &V2Keys, counter: u64, dir: Direction, window: u32, cipher: &[u8]) -> Self {
        let t = tweak_of(counter, dir, window, keys.gen);
        let mut h = Sha256::new();
        h.update(t);
        h.update(cipher);
        let digest = h.finalize();
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&digest[..16]);
        let buf = aes128_ctr_keystream(&keys.tail_key, &iv, 256);
        Self {
            key: keys.tail_key,
            iv,
            buf,
            pos: 0,
        }
    }

    #[inline]
    fn next_byte(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            let new_len = self.buf.len() * 4;
            self.buf = aes128_ctr_keystream(&self.key, &self.iv, new_len);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }
}

fn canon_k(
    keys: &V2Keys,
    counter: u64,
    dir: Direction,
    window: u32,
    cipher: &[u8],
    words: &[&str],
) -> bool {
    let mut ts = TailStream::new(keys, counter, dir, window, cipher);
    let mut gen_byte = || ts.next_byte();
    let Ok(again) = bb_seal_syms(&keys.model, cipher, &mut gen_byte) else {
        return false;
    };
    if again.len() != words.len() {
        return false;
    }
    let mut diff = 0usize;
    for (&s, &b) in again.iter().zip(words.iter()) {
        if keys.model.words[s] != b {
            diff |= 1;
        }
    }
    diff == 0
}

pub fn seal_v2(
    keys: &V2Keys,
    counter: u64,
    window: u32,
    dir: Direction,
    plaintext: &[u8],
    max_expansion: f64,
    policy: SmallFramePolicy,
) -> Result<String, CipherError> {
    if plaintext.len() > 0xffff {
        return Err(CipherError::FrameTooLarge);
    }
    if counter < 1 {
        return Err(CipherError::BadCounter);
    }
    let raw_pad = pad_length(keys, counter, dir, plaintext.len(), max_expansion, policy);
    let pad = bb_align(
        keys.model.mu(),
        keys.model.sig(),
        plaintext.len() + OVERHEAD,
        raw_pad,
    )
    .map_err(CipherError::EncodeFailed)?;

    let tweak = tweak_of(counter, dir, window, keys.gen);
    let mut inner = vec![0u8; plaintext.len() + pad + OVERHEAD];
    inner[..plaintext.len()].copy_from_slice(plaintext);

    if pad > 0 {
        let mut h = Sha256::new();
        h.update(keys.pad_key);
        h.update([0x70]);
        h.update(tweak);
        let fill = h.finalize();
        for i in 0..pad {
            inner[plaintext.len() + i] = fill[i % 32] ^ ((i >> 5) as u8);
        }
    }

    let mn_off = plaintext.len() + pad;
    inner[mn_off..mn_off + 16].copy_from_slice(&keys.mnemonic);
    let field = encode_len_field(plaintext.len(), plaintext.len() + pad);
    inner[mn_off + 16] = (field >> 8) as u8;
    inner[mn_off + 17] = (field & 0xff) as u8;

    let cipher = hctr2_encrypt(&keys.perm, &tweak, &inner);
    let mut ts = TailStream::new(keys, counter, dir, window, &cipher);
    let mut gen_byte = || ts.next_byte();
    let words = bb_seal(&keys.model, &cipher, &mut gen_byte).map_err(CipherError::EncodeFailed)?;
    Ok(words.join(" "))
}

/// Seal and, if needed, shrink padding so the encoded prose fits in `max_wire` bytes.
///
/// Honey/expansion pad is reduced only when the natural encoding would exceed the path
/// budget. Word-length variance is handled by retrying with less pad; decode is unchanged.
pub fn seal_v2_max_wire(
    keys: &V2Keys,
    counter: u64,
    window: u32,
    dir: Direction,
    plaintext: &[u8],
    max_expansion: f64,
    policy: SmallFramePolicy,
    max_wire: usize,
) -> Result<String, CipherError> {
    if plaintext.len() > 0xffff {
        return Err(CipherError::FrameTooLarge);
    }
    if counter < 1 {
        return Err(CipherError::BadCounter);
    }
    let mut raw_pad = pad_length(keys, counter, dir, plaintext.len(), max_expansion, policy);
    loop {
        let pad = bb_align(
            keys.model.mu(),
            keys.model.sig(),
            plaintext.len() + OVERHEAD,
            raw_pad,
        )
        .map_err(CipherError::EncodeFailed)?;
        let tweak = tweak_of(counter, dir, window, keys.gen);
        let mut inner = vec![0u8; plaintext.len() + pad + OVERHEAD];
        inner[..plaintext.len()].copy_from_slice(plaintext);
        if pad > 0 {
            let mut h = Sha256::new();
            h.update(keys.pad_key);
            h.update([0x70]);
            h.update(tweak);
            let fill = h.finalize();
            for i in 0..pad {
                inner[plaintext.len() + i] = fill[i % 32] ^ ((i >> 5) as u8);
            }
        }
        let mn_off = plaintext.len() + pad;
        inner[mn_off..mn_off + 16].copy_from_slice(&keys.mnemonic);
        let field = encode_len_field(plaintext.len(), plaintext.len() + pad);
        inner[mn_off + 16] = (field >> 8) as u8;
        inner[mn_off + 17] = (field & 0xff) as u8;
        let cipher = hctr2_encrypt(&keys.perm, &tweak, &inner);
        let mut ts = TailStream::new(keys, counter, dir, window, &cipher);
        let mut gen_byte = || ts.next_byte();
        let words =
            bb_seal(&keys.model, &cipher, &mut gen_byte).map_err(CipherError::EncodeFailed)?;
        let prose = words.join(" ");
        if prose.len() <= max_wire {
            return Ok(prose);
        }
        if raw_pad == 0 {
            return Err(CipherError::EncodeFailed(
                "encoded text frame exceeds path MTU",
            ));
        }
        raw_pad = raw_pad.saturating_sub(((prose.len() - max_wire) / 8).max(1));
    }
}

pub fn open_v2(
    keys: &V2Keys,
    counter: u64,
    window: u32,
    dir: Direction,
    prose: &str,
) -> Result<Vec<u8>, CipherError> {
    let lower = prose.trim().to_ascii_lowercase();
    let words: Vec<&str> = lower.split_whitespace().collect();
    let cipher = bb_parse(&keys.model, &words);
    if cipher.len() < OVERHEAD {
        return Err(CipherError::IntegrityFailed);
    }
    if !canon_k(keys, counter, dir, window, &cipher, &words) {
        return Err(CipherError::IntegrityFailed);
    }
    let tweak = tweak_of(counter, dir, window, keys.gen);
    let inner = hctr2_decrypt(&keys.perm, &tweak, &cipher);
    let capacity = inner.len() - OVERHEAD;
    let mnemonic = &inner[capacity..capacity + 16];
    if !constant_time_eq(mnemonic, &keys.mnemonic) {
        return Err(CipherError::IntegrityFailed);
    }
    let field = u16::from_be_bytes([inner[capacity + 16], inner[capacity + 17]]);
    let len = decode_len_field(field, capacity);
    Ok(inner[..len].to_vec())
}

/// Output of honey-mode decryption (`open_v2_honey`).
#[derive(Debug, Clone)]
pub struct HoneyView {
    pub mnemonic: [u8; 16],
    pub body: Vec<u8>,
    pub capacity: usize,
    pub pad_len: usize,
    pub format_valid: bool,
    /// Natural-language rendering of the recovered 16-byte mnemonic under the model,
    /// matching `lexis-tunnel`'s honey-accept natural-language decoy distribution.
    pub decoy_prose: String,
}

/// Honey-cipher decrypt: TOTAL function, never errors or panics.
/// Under ANY wrong key or arbitrary forged natural-language text, yields a valid
/// in-range `body`, 16-byte `mnemonic`, and natural-language `decoy_prose` drawn from
/// the exact same Zipf word distribution.
pub fn open_v2_honey(
    keys: &V2Keys,
    counter: u64,
    window: u32,
    dir: Direction,
    prose: &str,
) -> HoneyView {
    let lower = prose.trim().to_ascii_lowercase();
    let words: Vec<&str> = lower.split_whitespace().collect();
    let cipher = bb_parse(&keys.model, &words);
    let inner = if cipher.len() >= BLOCK {
        hctr2_decrypt(
            &keys.perm,
            &tweak_of(counter, dir, window, keys.gen),
            &cipher,
        )
    } else {
        cipher
    };
    if inner.len() < OVERHEAD {
        return HoneyView {
            mnemonic: [0u8; 16],
            body: Vec::new(),
            capacity: 0,
            pad_len: 0,
            format_valid: false,
            decoy_prose: String::new(),
        };
    }
    let capacity = inner.len() - OVERHEAD;
    let mut mnemonic = [0u8; 16];
    mnemonic.copy_from_slice(&inner[capacity..capacity + 16]);
    let field = u16::from_be_bytes([inner[capacity + 16], inner[capacity + 17]]);
    let len = decode_len_field(field, capacity);
    let pad_len = capacity - len;

    // Render the 16-byte mnemonic (aligned if needed) into natural-language words via the model.
    let mut mn_buf = mnemonic.to_vec();
    if let Ok(extra) = bb_align(keys.model.mu(), keys.model.sig(), mn_buf.len(), 0) {
        mn_buf.resize(mn_buf.len() + extra, 0);
    }
    let mut ts = TailStream::new(keys, counter, dir, window, &mn_buf);
    let mut gen_byte = || ts.next_byte();
    let decoy_prose = bb_seal(&keys.model, &mn_buf, &mut gen_byte)
        .map(|ws| ws.join(" "))
        .unwrap_or_default();

    HoneyView {
        mnemonic,
        body: inner[..len].to_vec(),
        capacity,
        pad_len,
        format_valid: true,
        decoy_prose,
    }
}
