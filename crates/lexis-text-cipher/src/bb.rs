//! Surjective bits-back Distribution-Transforming Encoder (`bb-k-v4s` / `bb-v4`).
//!
//! Word sequences are nested sub-intervals of [0, 1) under an exact integer range
//! partition (48..53-bit range; the rounding remainder of every split goes to rank 0,
//! so all splits are exact and sum to the full range).
//!
//! - `bb_parse(model, words)` is a TOTAL function that never errors or panics:
//!   any word sequence maps to `n = bytes_for_words(|W|)` bytes (unknown words map to rank 0).
//! - `bb_seal(model, cipher, tail)` picks a word count `m` with `bytes_for_words(m) == |C|`,
//!   decodes `m` words at point `u = C || tail`, and checks `bb_parse(words) == C`.

use crate::model::{WordModel, M};

const M_U64: u64 = M as u64;
const RANGE0: u64 = 1u64 << 48;
const RENORM: u64 = 1u64 << 45;
const Z: f64 = 4.0;
const K0: f64 = 24.0;

#[inline]
pub fn bytes_for_words(mu: f64, sig: f64, m: usize) -> usize {
    if m < 1 {
        return 0;
    }
    let v = ((mu * (m as f64) - Z * sig * (m as f64).sqrt() - K0) / 8.0).floor();
    if v <= 0.0 {
        0
    } else {
        v as usize
    }
}

pub fn words_for_bytes(mu: f64, sig: f64, n: usize) -> Vec<usize> {
    let mut m = (((8 * n) as f64) / mu).floor().max(1.0) as usize;
    while bytes_for_words(mu, sig, m) < n {
        m += 1;
    }
    let mut out = Vec::new();
    while bytes_for_words(mu, sig, m) == n {
        out.push(m);
        m += 1;
    }
    out
}

/// Minimum word count representing at least `n` inner bytes (allowing up to +3B alignment).
pub fn words_min(mu: f64, sig: f64, n: usize) -> usize {
    for k in 0..4 {
        let ms = words_for_bytes(mu, sig, n + k);
        if let Some(&last) = ms.last() {
            return last;
        }
    }
    (((8 * n) as f64) / mu).ceil() as usize
}

/// Adjust `pad` by 0, +1, -1 (or small positive delta) so `fixed + pad` is representable.
pub fn bb_align(mu: f64, sig: f64, fixed: usize, pad: usize) -> Result<usize, &'static str> {
    let rep = |n: usize| !words_for_bytes(mu, sig, n).is_empty();
    if rep(fixed + pad) {
        return Ok(pad);
    }
    if pad < 255 && rep(fixed + pad + 1) {
        return Ok(pad + 1);
    }
    if pad > 0 && rep(fixed + pad - 1) {
        return Ok(pad - 1);
    }
    for d in 2..8 {
        if pad + d <= 255 && rep(fixed + pad + d) {
            return Ok(pad + d);
        }
    }
    Err("bb: no representable inner length")
}

#[inline]
fn find_sym(cum: &[u32], freq_len: usize, slot: u32) -> usize {
    let mut lo = 1usize;
    let mut hi = freq_len - 1;
    while lo < hi {
        let mid = (lo + hi + 1) >> 1;
        if cum[mid] <= slot {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Streaming big-endian byte accumulator for `low` in `bb_parse`.
/// Only supports `low += start` (48-bit) and `low <<= 8` in O(1) amortized time.
struct LowAcc {
    bytes: Vec<u8>,
}

impl LowAcc {
    fn new(cap: usize) -> Self {
        let mut bytes = Vec::with_capacity(cap.max(6));
        bytes.resize(6, 0);
        Self { bytes }
    }

    #[inline]
    fn add_u64(&mut self, val: u64) {
        if val == 0 {
            return;
        }
        // After renorm, range can reach up to 2^53 - 1, so start can occupy up to 7 bytes.
        let add_bytes = val.to_be_bytes();
        let mut carry = 0u16;
        let len = self.bytes.len();
        let n = len.min(8);
        for i in 0..n {
            let idx = len - 1 - i;
            let sum = (self.bytes[idx] as u16) + (add_bytes[7 - i] as u16) + carry;
            self.bytes[idx] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        let mut idx = len - n;
        while carry != 0 && idx > 0 {
            idx -= 1;
            let sum = (self.bytes[idx] as u16) + carry;
            self.bytes[idx] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
    }

    #[inline]
    fn shl8(&mut self) {
        self.bytes.push(0);
    }

    fn top_bytes(&self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        let copy_len = n.min(self.bytes.len());
        out[..copy_len].copy_from_slice(&self.bytes[..copy_len]);
        out
    }
}

/// Internal symbol-index parse (avoids HashMap lookups when symbols are already known).
pub fn bb_parse_syms(model: &WordModel, syms: &[usize]) -> Vec<u8> {
    let n = bytes_for_words(model.mu(), model.sig(), syms.len());
    if n == 0 {
        return Vec::new();
    }
    let freq = model.freq();
    let cum = model.cum();
    let f0 = freq[0] as u64;

    let mut low = LowAcc::new(n + 16);
    let mut range = RANGE0;

    for &s in syms {
        let r = range / M_U64;
        let (start, size) = if s == 0 {
            let st = r * (M_U64 - f0);
            (st, range - st)
        } else {
            let st = r * ((cum[s] as u64) - f0);
            (st, r * (freq[s] as u64))
        };
        low.add_u64(start);
        range = size;
        while range < RENORM {
            range <<= 8;
            low.shl8();
        }
    }

    low.top_bytes(n)
}

/// Receiver parse: TOTAL function, never errors or panics. Unknown words map to rank 0.
pub fn bb_parse(model: &WordModel, words: &[&str]) -> Vec<u8> {
    let syms: Vec<usize> = words
        .iter()
        .map(|&w| model.index.get(w).copied().unwrap_or(0))
        .collect();
    bb_parse_syms(model, &syms)
}

fn decode_at<F: FnMut() -> u8>(
    model: &WordModel,
    cipher: &[u8],
    m: usize,
    rand: &mut F,
) -> Vec<usize> {
    let mut pos = 0usize;
    let mut next_byte = || -> u8 {
        if pos < cipher.len() {
            let b = cipher[pos];
            pos += 1;
            b
        } else {
            pos += 1;
            rand()
        }
    };

    let mut code = 0u64;
    for _ in 0..6 {
        code = (code << 8) | (next_byte() as u64);
    }

    let freq = model.freq();
    let cum = model.cum();
    let f0 = freq[0] as u64;
    let mut range = RANGE0;
    let mut out = Vec::with_capacity(m);

    for _ in 0..m {
        let r = range / M_U64;
        let split = r * (M_U64 - f0);
        let (s, start, size) = if code >= split {
            (0usize, split, range - split)
        } else {
            let slot = ((code / r) + f0) as u32;
            let sym = find_sym(cum, freq.len(), slot);
            (sym, r * ((cum[sym] as u64) - f0), r * (freq[sym] as u64))
        };
        out.push(s);
        code -= start;
        range = size;
        while range < RENORM {
            range <<= 8;
            code = (code << 8) | (next_byte() as u64);
        }
    }
    out
}

/// Sender seal returning symbol indices (avoids String allocations for canonical checks).
pub fn bb_seal_syms<F: FnMut() -> u8>(
    model: &WordModel,
    cipher: &[u8],
    tail: &mut F,
) -> Result<Vec<usize>, &'static str> {
    let ms = words_for_bytes(model.mu(), model.sig(), cipher.len());
    if ms.is_empty() {
        return Err("bb: length not representable");
    }
    for _ in 0..64 {
        let m = if ms.len() == 1 {
            ms[0]
        } else {
            ms[(tail() as usize) % ms.len()]
        };
        let syms = decode_at(model, cipher, m, tail);
        let back = bb_parse_syms(model, &syms);
        if back == cipher {
            return Ok(syms);
        }
    }
    Err("bb: encode failed after 64 retries")
}

/// Sender seal: maps `cipher` bytes to a sequence of natural-language words drawn from
/// `model`, using `tail` bytes for word-count selection and sub-ciphertext bits.
pub fn bb_seal<F: FnMut() -> u8>(
    model: &WordModel,
    cipher: &[u8],
    tail: &mut F,
) -> Result<Vec<String>, &'static str> {
    let syms = bb_seal_syms(model, cipher, tail)?;
    Ok(syms.into_iter().map(|s| model.words[s].clone()).collect())
}
