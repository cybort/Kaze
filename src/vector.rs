//! Multiply/XOR over GF(256) using two 16-entry nibble tables.
//! The table comes from the scalar field implementation (polynomial 0x11d).
type Kernel = unsafe fn(&mut [u8], &[u8], &[u8; 256]) -> usize;
fn detect() -> (&'static str, Kernel) {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx512bw") && is_x86_feature_detected!("avx512f") {
            return ("avx512bw", wide);
        }
        if is_x86_feature_detected!("avx2") {
            return ("avx2", medium);
        }
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        return ("neon", neon);
    }
    ("scalar", |_, _, _| 0)
}
pub fn backend() -> &'static str {
    detect().0
}
pub(crate) fn apply(dst: &mut [u8], src: &[u8], row: &[u8; 256]) {
    static K: std::sync::OnceLock<Kernel> = std::sync::OnceLock::new();
    let n = src.len().min(dst.len());
    let kernel = K.get_or_init(|| detect().1);
    // SAFETY: detection checks the CPU and kernels only load complete vectors.
    let used = if n >= 16 {
        unsafe { kernel(&mut dst[..n], &src[..n], row) }
    } else {
        0
    };
    for i in used..n {
        dst[i] ^= row[src[i] as usize]
    }
}
fn high(row: &[u8; 256]) -> [u8; 16] {
    std::array::from_fn(|i| row[i * 16])
}

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn medium(d: &mut [u8], s: &[u8], r: &[u8; 256]) -> usize {
    let lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(r.as_ptr().cast()));
    let hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(high(r).as_ptr().cast()));
    let mask = _mm256_set1_epi8(15);
    let mut i = 0;
    while i + 32 <= s.len() {
        let a = _mm256_loadu_si256(s.as_ptr().add(i).cast());
        let p = d.as_mut_ptr().add(i).cast();
        let l = _mm256_shuffle_epi8(lo, _mm256_and_si256(mask, a));
        let h = _mm256_shuffle_epi8(hi, _mm256_and_si256(mask, _mm256_srli_epi16::<4>(a)));
        _mm256_storeu_si256(
            p,
            _mm256_xor_si256(_mm256_loadu_si256(p), _mm256_xor_si256(l, h)),
        );
        i += 32;
    }
    i
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn wide(d: &mut [u8], s: &[u8], r: &[u8; 256]) -> usize {
    let lo = _mm512_broadcast_i32x4(_mm_loadu_si128(r.as_ptr().cast()));
    let hi = _mm512_broadcast_i32x4(_mm_loadu_si128(high(r).as_ptr().cast()));
    let mask = _mm512_set1_epi8(15);
    let mut i = 0;
    while i + 64 <= s.len() {
        let a = _mm512_loadu_si512(s.as_ptr().add(i).cast());
        let p = d.as_mut_ptr().add(i).cast();
        let l = _mm512_shuffle_epi8(lo, _mm512_and_si512(mask, a));
        let h = _mm512_shuffle_epi8(hi, _mm512_and_si512(mask, _mm512_srli_epi16::<4>(a)));
        _mm512_storeu_si512(
            p,
            _mm512_xor_si512(_mm512_loadu_si512(p), _mm512_xor_si512(l, h)),
        );
        i += 64;
    }
    i
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn neon(d: &mut [u8], s: &[u8], r: &[u8; 256]) -> usize {
    use std::arch::aarch64::*;
    let lo = vld1q_u8(r.as_ptr());
    let hi = vld1q_u8(high(r).as_ptr());
    let mut i = 0;
    while i + 16 <= s.len() {
        let a = vld1q_u8(s.as_ptr().add(i));
        let p = d.as_mut_ptr().add(i);
        let l = vqtbl1q_u8(lo, vandq_u8(a, vdupq_n_u8(15)));
        let h = vqtbl1q_u8(hi, vshrq_n_u8::<4>(a));
        vst1q_u8(p, veorq_u8(vld1q_u8(p), veorq_u8(l, h)));
        i += 16;
    }
    i
}
#[test]
fn every_supported_kernel_matches_scalar() {
    let mut kernels = vec![detect().1];
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") {
        kernels.push(medium);
    }
    let s: Vec<_> = (0..1203).map(|n| n as u8).collect();
    for k in kernels {
        for coeff in 0..=255 {
            let r = crate::fec::test_table(coeff);
            let mut d = vec![37; s.len()];
            let n = unsafe { k(&mut d, &s, r) };
            for i in 0..s.len() {
                assert_eq!(d[i], if i < n { 37 ^ r[s[i] as usize] } else { 37 });
            }
        }
    }
}
