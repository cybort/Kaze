//! # `lexis-text-cipher`
//!
//! Standalone, pluggable natural-language honey-cipher encryption layer extracted from
//! `lexis-tunnel` v2/v4 (`bb-k-v4s` + HCTR2-AES256).
//!
//! Preserves all three core properties:
//! 1. **Natural-language word frequencies**: 46,701-word English corpus (OpenSubtitles 2018
//!    FrequencyWords, CC BY-SA 4.0) with group-flat Zipf quantization and per-session keyed
//!    in-group Fisher-Yates permutation.
//! 2. **Statistical indistinguishability**: HCTR2-AES256 length-preserving wide-block SPRP,
//!    zero fixed headers or magic bytes, surjective bits-back DTE, and AES-128-CTR keyed
//!    canonical tail.
//! 3. **Honey-cipher**: modular honey length encoding (every 16-bit value decodes to an
//!    in-range length under any key) and total `open_frame_honey` decryption that never fails
//!    or panics under wrong keys, yielding natural-language decoy outputs.

pub mod aes;
pub mod bb;
pub mod frame;
pub mod hctr2;
pub mod model;
pub mod polyval;

use std::sync::Arc;

use hkdf::Hkdf;
use sha2::Sha256;

pub use frame::{
    derive_v2_keys, open_v2, open_v2_honey, seal_v2, seal_v2_max_wire, CipherError, Direction,
    HoneyView, SmallFramePolicy, V2Keys, OVERHEAD,
};
pub use model::{Corpus, WordModel};

/// Configuration for `LexisTextCipher`.
#[derive(Debug, Clone)]
pub struct LexisCipherConfig {
    /// Key generation number (default 0).
    pub generation: u16,
    /// Wire expansion budget when `small_frame_policy == Expansion` (default 6.0).
    pub max_expansion: f64,
    /// Padding policy for small frames (default `SmallFramePolicy::Honey`).
    pub small_frame_policy: SmallFramePolicy,
}

impl Default for LexisCipherConfig {
    fn default() -> Self {
        Self {
            generation: 0,
            max_expansion: 6.0,
            small_frame_policy: SmallFramePolicy::Honey,
        }
    }
}

/// Pluggable trait for natural-language honey-cipher frame obfuscation.
pub trait TextObfsCipher: Send + Sync {
    /// Encrypt and encode `plaintext` into natural-language prose.
    fn seal_frame(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        plaintext: &[u8],
    ) -> Result<String, CipherError>;

    /// Authenticate and decode natural-language `prose` back to plaintext.
    fn open_frame(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        prose: &str,
    ) -> Result<Vec<u8>, CipherError>;

    /// Honey-mode decryption: total function that never errors or panics on wrong keys.
    fn open_frame_honey(&self, dir: Direction, counter: u64, window: u32, prose: &str)
        -> HoneyView;
}

/// Concrete `lexis-tunnel` `bb-k-v4s` honey-cipher implementation.
#[derive(Clone)]
pub struct LexisTextCipher {
    keys: V2Keys,
    config: LexisCipherConfig,
}

impl LexisTextCipher {
    /// Construct from a 32-byte session key using the default embedded English corpus.
    pub fn from_session_key(sk: &[u8; 32], config: LexisCipherConfig) -> Self {
        Self::with_corpus(sk, None, Corpus::default_english(), config)
    }

    /// Construct with a custom `Corpus` and optional independent `mnemonic_base`.
    pub fn with_corpus(
        sk: &[u8; 32],
        mnemonic_base: Option<&[u8]>,
        corpus: Arc<Corpus>,
        config: LexisCipherConfig,
    ) -> Self {
        let keys = derive_v2_keys(sk, config.generation, mnemonic_base, corpus);
        Self { keys, config }
    }

    /// Derive a domain-separated 32-byte session key from an existing shared secret (e.g., Kaze PSK)
    /// using HKDF-SHA256, so callers can reuse their existing key without configuring a second secret.
    pub fn derive_from_shared_secret(
        shared_secret: &[u8],
        domain: &[u8],
        config: LexisCipherConfig,
    ) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(domain), shared_secret);
        let mut sk = [0u8; 32];
        hk.expand(b"lexis-text-cipher-v4s-sk", &mut sk)
            .expect("HKDF-SHA256 expand session key");
        let mut mn_base = [0u8; 32];
        hk.expand(b"lexis-text-cipher-v4s-mnemonic-base", &mut mn_base)
            .expect("HKDF-SHA256 expand mnemonic base");
        Self::with_corpus(&sk, Some(&mn_base), Corpus::default_english(), config)
    }

    pub fn keys(&self) -> &V2Keys {
        &self.keys
    }

    pub fn config(&self) -> &LexisCipherConfig {
        &self.config
    }

    /// Seal while keeping the encoded prose within `max_wire` bytes.
    pub fn seal_frame_max_wire(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        plaintext: &[u8],
        max_wire: usize,
    ) -> Result<String, CipherError> {
        seal_v2_max_wire(
            &self.keys,
            counter,
            window,
            dir,
            plaintext,
            self.config.max_expansion,
            self.config.small_frame_policy,
            max_wire,
        )
    }
}

impl TextObfsCipher for LexisTextCipher {
    fn seal_frame(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        plaintext: &[u8],
    ) -> Result<String, CipherError> {
        seal_v2(
            &self.keys,
            counter,
            window,
            dir,
            plaintext,
            self.config.max_expansion,
            self.config.small_frame_policy,
        )
    }

    fn open_frame(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        prose: &str,
    ) -> Result<Vec<u8>, CipherError> {
        open_v2(&self.keys, counter, window, dir, prose)
    }

    fn open_frame_honey(
        &self,
        dir: Direction,
        counter: u64,
        window: u32,
        prose: &str,
    ) -> HoneyView {
        open_v2_honey(&self.keys, counter, window, dir, prose)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use std::collections::{HashMap, HashSet};

    fn test_cipher(seed: u8, policy: SmallFramePolicy) -> LexisTextCipher {
        let mut psk = [0u8; 32];
        psk.fill(seed);
        LexisTextCipher::derive_from_shared_secret(
            &psk,
            b"kaze-text-obfs-test",
            LexisCipherConfig {
                small_frame_policy: policy,
                ..Default::default()
            },
        )
    }

    #[test]
    fn roundtrip_empty_boundary_large_and_random_payloads() {
        let cipher = test_cipher(0x42, SmallFramePolicy::Honey);
        let mut rng = rand::rngs::OsRng;

        let sizes = [0usize, 1, 2, 15, 16, 17, 63, 108, 255, 256, 512, 1280, 4096];
        for (idx, &sz) in sizes.iter().enumerate() {
            let mut payload = vec![0u8; sz];
            rng.fill_bytes(&mut payload);
            let counter = (idx as u64) + 1;
            let dir = if idx % 2 == 0 {
                Direction::ClientToServer
            } else {
                Direction::ServerToClient
            };
            let prose = cipher.seal_frame(dir, counter, 100, &payload).unwrap();
            assert!(!prose.is_empty());
            // Pure lowercase ASCII alphabetic words separated by single spaces
            assert!(prose.bytes().all(|b| b.is_ascii_lowercase() || b == b' '));
            let recovered = cipher.open_frame(dir, counter, 100, &prose).unwrap();
            assert_eq!(recovered, payload, "mismatch for size {sz}");
        }
    }

    #[test]
    fn expansion_policy_roundtrip_and_tamper_rejection() {
        let cipher = test_cipher(0x19, SmallFramePolicy::Expansion);
        let payload = b"hello kaze text obfuscation mode over natural language prose";
        let prose = cipher
            .seal_frame(Direction::ClientToServer, 7, 42, payload)
            .unwrap();
        assert_eq!(
            cipher
                .open_frame(Direction::ClientToServer, 7, 42, &prose)
                .unwrap(),
            payload
        );

        // Wrong direction / counter / window must fail open_frame
        assert!(cipher
            .open_frame(Direction::ServerToClient, 7, 42, &prose)
            .is_err());
        assert!(cipher
            .open_frame(Direction::ClientToServer, 8, 42, &prose)
            .is_err());
        assert!(cipher
            .open_frame(Direction::ClientToServer, 7, 43, &prose)
            .is_err());

        // Single-word tampering (including tail words) must fail canonical check
        let mut words: Vec<&str> = prose.split_whitespace().collect();
        let last = words.len() - 1;
        words[last] = if words[last] == "you" { "the" } else { "you" };
        let tampered = words.join(" ");
        assert!(cipher
            .open_frame(Direction::ClientToServer, 7, 42, &tampered)
            .is_err());
    }

    #[test]
    fn natural_language_zipf_frequency_and_group_flat_invariance() {
        let corpus = Corpus::default_english();
        assert_eq!(corpus.words.len(), 46701);
        assert_eq!(
            corpus.freq.iter().map(|&x| x as u64).sum::<u64>(),
            model::M as u64
        );

        // Verify group-flat invariant: every rank inside a group has identical probability
        for &(a, b) in &corpus.groups {
            let f0 = corpus.freq[a];
            for &f in &corpus.freq[a..b] {
                assert_eq!(f, f0, "group [{a}..{b}) is not flat");
            }
        }

        // Verify two different keys assign every word the exact same probability
        let c1 = test_cipher(0x11, SmallFramePolicy::Honey);
        let c2 = test_cipher(0x22, SmallFramePolicy::Honey);
        for w in corpus.words.iter().take(1000) {
            let r1 = c1.keys().model.index[w];
            let r2 = c2.keys().model.index[w];
            assert_eq!(corpus.freq[r1], corpus.freq[r2]);
        }

        // Sample 60 frames and verify empirical word distribution matches corpus Zipf distribution
        let vocab_set: HashSet<&str> = corpus.words.iter().map(String::as_str).collect();
        let mut total_words = 0usize;
        let mut top100_hits = 0usize;
        let mut top1000_hits = 0usize;
        let top100: HashSet<&str> = corpus.words.iter().take(100).map(String::as_str).collect();
        let top1000: HashSet<&str> = corpus.words.iter().take(1000).map(String::as_str).collect();
        let mut counts: HashMap<String, usize> = HashMap::new();

        for i in 1..=60u64 {
            let msg = vec![(i & 0xff) as u8; 128];
            let prose = c1
                .seal_frame(Direction::ClientToServer, i, 1, &msg)
                .unwrap();
            for w in prose.split_whitespace() {
                assert!(vocab_set.contains(w), "out-of-corpus word: {w}");
                total_words += 1;
                if top100.contains(w) {
                    top100_hits += 1;
                }
                if top1000.contains(w) {
                    top1000_hits += 1;
                }
                *counts.entry(w.to_string()).or_insert(0) += 1;
            }
        }

        let top100_expected: f64 =
            corpus.freq[..100].iter().map(|&x| x as f64).sum::<f64>() / (model::M as f64);
        let top1000_expected: f64 =
            corpus.freq[..1000].iter().map(|&x| x as f64).sum::<f64>() / (model::M as f64);
        let top100_emp = (top100_hits as f64) / (total_words as f64);
        let top1000_emp = (top1000_hits as f64) / (total_words as f64);

        assert!(
            (top100_emp - top100_expected).abs() < 0.04,
            "top-100 share {top100_emp:.4} diverged from corpus {top100_expected:.4}"
        );
        assert!(
            (top1000_emp - top1000_expected).abs() < 0.04,
            "top-1000 share {top1000_emp:.4} diverged from corpus {top1000_expected:.4}"
        );
        // Vocabulary richness should be high (not cycling a tiny fixed dictionary)
        assert!(
            counts.len() > 800,
            "too few distinct words: {}",
            counts.len()
        );
    }

    #[test]
    fn statistical_indistinguishability_no_fixed_header_and_nondeterministic() {
        let cipher = test_cipher(0x55, SmallFramePolicy::Honey);
        let fixed_payload = b"KZidentical-packet-header-test-payload";

        let mut first_words = HashSet::new();
        let mut frames = Vec::new();
        for c in 1..=25u64 {
            let prose = cipher
                .seal_frame(Direction::ClientToServer, c, 99, fixed_payload)
                .unwrap();
            let first = prose.split_whitespace().next().unwrap().to_string();
            first_words.insert(first);
            frames.push(prose);
        }
        // Identical plaintexts must produce completely distinct prose (non-deterministic / no static prefix)
        let unique_frames: HashSet<&String> = frames.iter().collect();
        assert_eq!(unique_frames.len(), frames.len());
        assert!(
            first_words.len() >= 10,
            "first word collapsed to fixed header"
        );
    }

    #[test]
    fn honey_cipher_wrong_key_and_forged_prose_indistinguishable() {
        let real = test_cipher(0xAA, SmallFramePolicy::Honey);
        let wrong = test_cipher(0xBB, SmallFramePolicy::Honey);
        let corpus = Corpus::default_english();
        let vocab_set: HashSet<&str> = corpus.words.iter().map(String::as_str).collect();

        let mut real_pad_sum = 0usize;
        let mut wrong_pad_sum = 0usize;
        let n = 80usize;

        for i in 1..=(n as u64) {
            let payload = vec![0x33u8; 300];
            let prose = real
                .seal_frame(Direction::ClientToServer, i, 5, &payload)
                .unwrap();

            // Wrong key MUST fail authenticated open_frame...
            assert!(wrong
                .open_frame(Direction::ClientToServer, i, 5, &prose)
                .is_err());

            // ...but open_frame_honey MUST succeed without error/panic on BOTH real and wrong keys!
            let hv_real = real.open_frame_honey(Direction::ClientToServer, i, 5, &prose);
            let hv_wrong = wrong.open_frame_honey(Direction::ClientToServer, i, 5, &prose);

            assert!(hv_real.format_valid);
            assert!(hv_wrong.format_valid);
            assert_eq!(hv_real.body, payload);
            assert!(hv_wrong.body.len() <= hv_wrong.capacity);
            assert!(hv_wrong.pad_len <= 255);
            assert!(!hv_wrong.decoy_prose.is_empty());
            assert!(hv_wrong
                .decoy_prose
                .split_whitespace()
                .all(|w| vocab_set.contains(w)));

            real_pad_sum += hv_real.pad_len;
            wrong_pad_sum += hv_wrong.pad_len;
        }

        // Mean pad length under SmallFramePolicy::Honey should be ~127.5 for BOTH real and wrong keys
        let real_mean = (real_pad_sum as f64) / (n as f64);
        let wrong_mean = (wrong_pad_sum as f64) / (n as f64);
        assert!(
            (real_mean - 127.5).abs() < 35.0,
            "real mean pad {real_mean:.1} out of expected uniform range"
        );
        assert!(
            (wrong_mean - 127.5).abs() < 35.0,
            "wrong mean pad {wrong_mean:.1} out of expected uniform range"
        );

        // Arbitrary forged prose (including unknown words) must NEVER panic in open_frame_honey
        let forged =
            "this is completely forged natural language prose with xyzunknownword repeated "
                .repeat(6);
        let hv_forged = wrong.open_frame_honey(Direction::ClientToServer, 1, 0, &forged);
        assert!(hv_forged.format_valid);
        assert!(hv_forged.body.len() <= hv_forged.capacity);
    }
}
