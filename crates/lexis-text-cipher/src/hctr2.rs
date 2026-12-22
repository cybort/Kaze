//! HCTR2-AES256 (Crowley, Huckleberry, Biggers 2021):
//! a tweakable, length-preserving wide-block SPRP.
//!
//! Verified against official google/hctr2 AES-256 test vectors.

use crate::aes::Aes256;
use crate::polyval::polyval;

pub const BLOCK: usize = 16;

#[derive(Clone)]
pub struct Hctr2Key {
    aes: Aes256,
    h: [u8; BLOCK],
    l: [u8; BLOCK],
}

impl Hctr2Key {
    pub fn new(key: &[u8; 32]) -> Self {
        let aes = Aes256::new(key);
        let h = aes.encrypt_block(&[0u8; BLOCK]);
        let mut one = [0u8; BLOCK];
        one[0] = 1;
        let l = aes.encrypt_block(&one);
        Self { aes, h, l }
    }
}

#[inline]
fn le128(n: u128) -> [u8; BLOCK] {
    n.to_le_bytes()
}

#[inline]
fn xor_block(a: &[u8; BLOCK], b: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    for i in 0..BLOCK {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// H_h(T, N): POLYVAL over tweak-length block || pad(T) || pad'(N).
fn hash(k: &Hctr2Key, tweak: &[u8], n: &[u8]) -> [u8; BLOCK] {
    let full = n.len() % BLOCK == 0;
    let len_val = 2u128 * (tweak.len() as u128) * 8 + if full { 2 } else { 3 };
    let len_block = le128(len_val);
    let t_padded_len = tweak.len().div_ceil(BLOCK) * BLOCK;
    let n_padded_len = if full {
        n.len()
    } else {
        (n.len() + 1).div_ceil(BLOCK) * BLOCK
    };
    let mut msg = vec![0u8; BLOCK + t_padded_len + n_padded_len];
    msg[..BLOCK].copy_from_slice(&len_block);
    msg[BLOCK..BLOCK + tweak.len()].copy_from_slice(tweak);
    let n_off = BLOCK + t_padded_len;
    msg[n_off..n_off + n.len()].copy_from_slice(n);
    if !full {
        msg[n_off + n.len()] = 1;
    }
    polyval(&k.h, &msg)
}

/// XCTR: block i (1-indexed) = E_K(S xor LE128(i)).
fn xctr(k: &Hctr2Key, s: &[u8; BLOCK], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    for (idx, (src, dst)) in data.chunks(BLOCK).zip(out.chunks_mut(BLOCK)).enumerate() {
        let ctr = xor_block(s, &le128((idx + 1) as u128));
        let ks = k.aes.encrypt_block(&ctr);
        for j in 0..src.len() {
            dst[j] = src[j] ^ ks[j];
        }
    }
    out
}

pub fn hctr2_encrypt(k: &Hctr2Key, tweak: &[u8], plaintext: &[u8]) -> Vec<u8> {
    assert!(
        plaintext.len() >= BLOCK,
        "HCTR2 input shorter than one block"
    );
    let mut m = [0u8; BLOCK];
    m.copy_from_slice(&plaintext[..BLOCK]);
    let n = &plaintext[BLOCK..];
    let mm = xor_block(&m, &hash(k, tweak, n));
    let uu = k.aes.encrypt_block(&mm);
    let s = xor_block(&xor_block(&mm, &uu), &k.l);
    let v = xctr(k, &s, n);
    let u = xor_block(&uu, &hash(k, tweak, &v));
    let mut out = Vec::with_capacity(plaintext.len());
    out.extend_from_slice(&u);
    out.extend_from_slice(&v);
    out
}

pub fn hctr2_decrypt(k: &Hctr2Key, tweak: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    assert!(
        ciphertext.len() >= BLOCK,
        "HCTR2 input shorter than one block"
    );
    let mut u = [0u8; BLOCK];
    u.copy_from_slice(&ciphertext[..BLOCK]);
    let v = &ciphertext[BLOCK..];
    let uu = xor_block(&u, &hash(k, tweak, v));
    let mm = k.aes.decrypt_block(&uu);
    let s = xor_block(&xor_block(&mm, &uu), &k.l);
    let n = xctr(k, &s, v);
    let m = xor_block(&mm, &hash(k, tweak, &n));
    let mut out = Vec::with_capacity(ciphertext.len());
    out.extend_from_slice(&m);
    out.extend_from_slice(&n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn official_google_hctr2_aes256_vectors() {
        let cases = [
            (
                "7fc7152ae1f5fda4176769aec92bba82a314e7cfadfd8540da7b7d24bdf17d07",
                "",
                "9be382c65ac19fad4659b80bacc857a0",
                "596a76ff906fbe9b792767778fed2361",
            ),
            (
                "ea42ba5de81c4f2156441f1bfba3f049a63c2262ad28066cfb537395c970c3a4",
                "0b",
                "c4872a08ac89a782d14c5b83ef914381",
                "9f096916ca4a4446b6b683a6bfb71335",
            ),
            (
                "d8f5b17d19d49745af795b045731b947a044b05d483183b4ed13b7f1a34bb48b",
                "f6",
                "f2b04b7301ffaf308e6db5002c91ffc30f",
                "65f0fc440045525df61c3a79eba78dadcf",
            ),
            (
                "af78fd378503404216ce5cc1e142491f6e05e19833a974cd847580e9796005f8",
                "5af1d993908473577cc5c5510fae6a37",
                "84b4f4cd1bcd2a869ba4cb77d93f08b1efbd639ec59304b1be22b828cf7897e1834d27e7c973ce257503b235e2809e55",
                "96c8ee2482382f2f33c939d9b6b5f1aff6c06b5a3a4ebebee71f960be32f001b160cdcc11241772343e052801d094303",
            ),
            (
                "04a05a65a232af79795b91dc8fc2cece9ca400063771b4b0361e05d0facf5a86",
                "f0b6952738d2d421160f70bbed85e85c859bccefb9dd57a9175db1ceafe426b512acf8396919c50d0550362a234982",
                "15179e4217ac277f35804a4974a7cf3405e2a4a9cdf87e06036c14f77f311990b8e46123e82abd387612cb71dea8f55e852d23e223c3275f11f679e3940d370b68a73489b85057daba267796764be1cb0c855a45c5a56ebece12f73aa253109adee0b242e53a633c6b9c8ae5afa4d5fc1b70e3afa11120266ba295f40ab358f07eefd0d9bf32a6ea68ec4293b091f0c9a1a32893643b3af67705b29cbc88619f9fd2011378e2f1a65ca03ee671c892838954903fd5477f659634850144c4135c9ee852154da089436614c36ffe95eee8ed281129cbeffb262937795cf3ca3da5c8bac2fa18358d19496622664fa10e9958da2938d8096ae9572ebd68deedd0",
                "98234a4e7b04c6af3b84275d5700669ff0a3396f83657d91add2dcef466d8868a4c7f9114c3ed7ba103bfecd10b370edfb246576a1344b626673ba9a29949d65f39f5615a14d2144842fb746137c653b8c17d0bffee6c3efdf597c2b0045d6376442d8bdd7f684fe5e20c58e0b0780c0d6ab3fc2b29652232f3a6df6aa46c30060ea9d11465c9a0b55ceb6e939bd62d712883629175a736d2be71cca67dd5347c7e9a17764194f58662210198d75c6ab4f3379b81c8feff4d72280b5a62180c724842dbd024df223a86fae68c9949d9bad1e453325a126ef3c30961dc72a47c46d81c7bb45c91737430f52975aa892c361d666f0ca9a30ef694f19c0053c77",
            ),
        ];

        for (k_hex, tw_hex, pt_hex, ct_hex) in cases {
            let k_vec = unhex(k_hex);
            let key: [u8; 32] = k_vec.try_into().unwrap();
            let tweak = unhex(tw_hex);
            let pt = unhex(pt_hex);
            let ct = unhex(ct_hex);
            let hk = Hctr2Key::new(&key);
            assert_eq!(hctr2_encrypt(&hk, &tweak, &pt), ct);
            assert_eq!(hctr2_decrypt(&hk, &tweak, &ct), pt);
        }
    }
}
