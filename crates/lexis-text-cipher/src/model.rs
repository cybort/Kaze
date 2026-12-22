//! Natural-language word corpus and keyed group-flat Zipf word model.
//!
//! Extracted from `lexis-tunnel` v2/v4 (`bb-k-v4s`, pack `fw50k-all-d1-gf`):
//! - 46,701 English words from FrequencyWords (OpenSubtitles 2018, CC BY-SA 4.0)
//! - Grouped into near-equal-frequency rank buckets (counts within 1.5x, max width 256)
//! - Quantized with group-flat probabilities summing exactly to M = 2^24
//! - Per-session key permutes words ONLY within their equal-frequency group via
//!   AES-256-CTR Fisher-Yates, so every key preserves the exact natural-language
//!   word frequency distribution (zero candidate-key frequency oracle).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use crate::aes::aes256_ctr_keystream;

pub const SCALE_BITS: u32 = 24;
pub const M: u32 = 1 << SCALE_BITS; // 16,777,216

const EMBEDDED_VOCAB: &str = include_str!("../data/vocab_allowed.txt");

/// Deterministic AES-256-CTR keystream for keyed in-group Fisher-Yates permutation.
pub struct KeyStream {
    key: [u8; 32],
    label: u8,
    block: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl KeyStream {
    pub fn new(key: [u8; 32], label: u8) -> Self {
        Self {
            key,
            label,
            block: 0,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn refill(&mut self) {
        let mut nonce = [0u8; 16];
        nonce[0] = self.label;
        nonce[8..16].copy_from_slice(&self.block.to_be_bytes());
        self.block += 1;
        self.buf = aes256_ctr_keystream(&self.key, &nonce, 4096);
        self.pos = 0;
    }

    #[inline]
    pub fn next_byte(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            self.refill();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        let b0 = self.next_byte() as u32;
        let b1 = self.next_byte() as u32;
        let b2 = self.next_byte() as u32;
        let b3 = self.next_byte() as u32;
        (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    }

    /// Unbiased uniform integer in `0..n`.
    #[inline]
    pub fn below(&mut self, n: u32) -> u32 {
        debug_assert!(n > 0);
        let limit = ((1u64 << 32) / (n as u64)) * (n as u64);
        loop {
            let v = self.next_u32() as u64;
            if v < limit {
                return (v % (n as u64)) as u32;
            }
        }
    }
}

/// Partition descending counts into consecutive rank groups within 1.5x, width <= 256.
pub fn groups_of(counts: &[u64]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 1..=counts.len() {
        if i == counts.len()
            || counts[i].saturating_mul(3) < counts[start].saturating_mul(2)
            || i - start >= 256
        {
            out.push((start, i));
            start = i;
        }
    }
    out
}

fn gcd(mut x: usize, mut y: usize) -> usize {
    while y != 0 {
        let t = x % y;
        x = y;
        y = t;
    }
    x
}

/// Group-flat quantized frequencies summing exactly to M = 2^24, each >= 1.
/// Every rank within a group gets the exact same frequency so in-group key
/// permutations never alter any word's probability.
pub fn quantize_flat(counts: &[u64], groups: &[(usize, usize)]) -> Vec<u32> {
    let total: f64 = counts.iter().map(|&c| c as f64).sum();
    let mut fg: Vec<i64> = groups
        .iter()
        .map(|&(a, b)| {
            let g: f64 = counts[a..b].iter().map(|&c| c as f64).sum();
            let v = (((g / total) * (M as f64)) / ((b - a) as f64)).round() as i64;
            v.max(1)
        })
        .collect();

    let mut rem: i64 = M as i64;
    for (&(a, b), &f) in groups.iter().zip(fg.iter()) {
        rem -= f * ((b - a) as i64);
    }

    if rem != 0 {
        let mut pair = None;
        'outer: for x in 0..groups.len() {
            for y in (x + 1)..groups.len() {
                if gcd(groups[x].1 - groups[x].0, groups[y].1 - groups[y].0) == 1 {
                    pair = Some((x, y));
                    break 'outer;
                }
            }
        }
        if let Some((ja, jb)) = pair {
            let sa = (groups[ja].1 - groups[ja].0) as i64;
            let sb = (groups[jb].1 - groups[jb].0) as i64;
            let sg = rem.signum();
            let r = rem.abs();
            let mut y = 0i64;
            while (r - y * sb).rem_euclid(sa) != 0 {
                y += 1;
            }
            let x = (r - y * sb) / sa;
            fg[ja] += sg * x;
            fg[jb] += sg * y;
            assert!(fg[ja] >= 1 && fg[jb] >= 1, "flat quantize underflow");
        } else {
            // Fallback for custom small corpora without coprime group sizes:
            // adjust single-element or top groups.
            panic!("corpus has no coprime group sizes for exact flat quantization");
        }
    }

    let mut out = vec![0u32; counts.len()];
    for (&(a, b), &f) in groups.iter().zip(fg.iter()) {
        for slot in &mut out[a..b] {
            *slot = f as u32;
        }
    }
    debug_assert_eq!(out.iter().map(|&x| x as u64).sum::<u64>(), M as u64);
    out
}

/// Compute per-word information mean (mu) and standard deviation (sig) in bits.
pub fn information_moments(freq: &[u32]) -> (f64, f64) {
    let m_f = M as f64;
    let mut mu = 0.0f64;
    let mut e2 = 0.0f64;
    for &f in freq {
        let p = (f as f64) / m_f;
        let info = -p.log2();
        mu += p * info;
        e2 += p * info * info;
    }
    let var = (e2 - mu * mu).max(0.0);
    (mu, var.sqrt())
}

/// Shared, read-only natural-language corpus (key-independent tables).
#[derive(Debug, Clone)]
pub struct Corpus {
    pub words: Vec<String>,
    pub counts: Vec<u64>,
    pub groups: Vec<(usize, usize)>,
    pub freq: Vec<u32>,
    pub cum: Vec<u32>,
    pub mu: f64,
    pub sig: f64,
}

impl Corpus {
    /// Build a corpus from descending-frequency `(word, count)` pairs.
    pub fn from_words_and_counts(words: Vec<String>, counts: Vec<u64>) -> Result<Self, String> {
        if words.len() < 16 || words.len() != counts.len() {
            return Err("corpus must have >= 16 words and matching counts".into());
        }
        let groups = groups_of(&counts);
        let freq = quantize_flat(&counts, &groups);
        let mut cum = Vec::with_capacity(freq.len() + 1);
        cum.push(0);
        let mut acc = 0u32;
        for &f in &freq {
            acc += f;
            cum.push(acc);
        }
        let (mu, sig) = information_moments(&freq);
        Ok(Self {
            words,
            counts,
            groups,
            freq,
            cum,
            mu,
            sig,
        })
    }

    /// The default embedded `lexis-tunnel` `vocab-allowed` English corpus (46,701 words).
    pub fn default_english() -> Arc<Self> {
        static DEFAULT: OnceLock<Arc<Corpus>> = OnceLock::new();
        DEFAULT
            .get_or_init(|| {
                let mut lines = EMBEDDED_VOCAB.lines();
                let words_line = lines.next().expect("vocab_allowed.txt words line");
                let counts_line = lines.next().expect("vocab_allowed.txt counts line");
                let words: Vec<String> = words_line.split(' ').map(str::to_string).collect();
                let counts: Vec<u64> = counts_line
                    .split(',')
                    .map(|s| s.parse::<u64>().expect("valid count"))
                    .collect();
                Arc::new(
                    Self::from_words_and_counts(words, counts)
                        .expect("embedded vocab_allowed corpus"),
                )
            })
            .clone()
    }
}

/// Keyed word model over a `Corpus`: symbol <-> word permutation within equal-frequency groups.
///
/// `words` and `index` are shared via [`Arc`] so cloning a session codec is O(1) and never
/// copies the 46k-entry vocabulary on the packet path.
#[derive(Clone)]
pub struct WordModel {
    pub corpus: Arc<Corpus>,
    pub words: Arc<Vec<String>>,
    pub index: Arc<HashMap<String, usize>>,
}

impl WordModel {
    /// Build a session-keyed word model (Fisher-Yates within each equal-frequency group).
    pub fn keyed(corpus: Arc<Corpus>, lex_key: &[u8; 32]) -> Self {
        let mut ks = KeyStream::new(*lex_key, 1);
        let mut words = corpus.words.clone();
        for &(a, b) in &corpus.groups {
            for i in (a + 1..b).rev() {
                let j = a + ks.below((i - a + 1) as u32) as usize;
                words.swap(i, j);
            }
        }
        let mut index = HashMap::with_capacity(words.len());
        for (i, w) in words.iter().enumerate() {
            index.insert(w.clone(), i);
        }
        Self {
            corpus,
            words: Arc::new(words),
            index: Arc::new(index),
        }
    }

    #[inline]
    pub fn freq(&self) -> &[u32] {
        &self.corpus.freq
    }

    #[inline]
    pub fn cum(&self) -> &[u32] {
        &self.corpus.cum
    }

    #[inline]
    pub fn mu(&self) -> f64 {
        self.corpus.mu
    }

    #[inline]
    pub fn sig(&self) -> f64 {
        self.corpus.sig
    }
}

#[cfg(test)]
mod share_tests {
    use super::*;

    #[test]
    fn keyed_model_clone_shares_vocabulary_tables() {
        let corpus = Corpus::default_english();
        let model = WordModel::keyed(corpus, &[0x42u8; 32]);
        let cloned = model.clone();
        assert_eq!(model.words.len(), 46701);
        assert!(Arc::ptr_eq(&model.words, &cloned.words));
        assert!(Arc::ptr_eq(&model.index, &cloned.index));
        assert!(Arc::ptr_eq(&model.corpus, &cloned.corpus));
    }
}
