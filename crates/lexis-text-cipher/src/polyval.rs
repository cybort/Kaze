//! RFC 8452 POLYVAL universal hash over GF(2^128).
//!
//! Used by HCTR2 (Crowley, Huckleberry, Biggers 2021).
//! Polynomial: x^128 + x^127 + x^126 + x^121 + 1.

/// Direct GF(2^128) dot product: `a * b * x^{-128} mod (x^128 + x^127 + x^126 + x^121 + 1)`.
#[inline]
fn polyval_mul(a: u128, b: u128) -> u128 {
    // x^{-1} = x^127 + x^126 + x^125 + x^120 mod (x^128 + x^127 + x^126 + x^121 + 1)
    const X_INV: u128 = (1u128 << 127) | (1u128 << 126) | (1u128 << 125) | (1u128 << 120);
    let mut z = 0u128;
    for i in 0..128 {
        if ((b >> i) & 1) != 0 {
            z ^= a;
        }
        let lsb = z & 1;
        z >>= 1;
        if lsb != 0 {
            z ^= X_INV;
        }
    }
    z
}

/// Compute POLYVAL(H, data) where `data.len()` is a multiple of 16 bytes.
pub fn polyval(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    debug_assert_eq!(data.len() % 16, 0);
    let h_u128 = u128::from_le_bytes(*h);
    let mut s = 0u128;
    for chunk in data.chunks_exact(16) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(chunk);
        s ^= u128::from_le_bytes(blk);
        s = polyval_mul(s, h_u128);
    }
    s.to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8452_appendix_a_vector() {
        let h = [
            0x25, 0x62, 0x93, 0x47, 0x58, 0x92, 0x42, 0x76, 0x1d, 0x31, 0xf8, 0x26, 0xba, 0x4b,
            0x75, 0x7b,
        ];
        let data = [
            0x4f, 0x4f, 0x95, 0x66, 0x8c, 0x83, 0xdf, 0xb6, 0x40, 0x17, 0x62, 0xbb, 0x2d, 0x01,
            0xa2, 0x62, 0xd1, 0xa2, 0x4d, 0xdd, 0x27, 0x21, 0xd0, 0x06, 0xbb, 0xe4, 0x5f, 0x20,
            0xd3, 0xc9, 0xf3, 0x62,
        ];
        let expected = [
            0xf7, 0xa3, 0xb4, 0x7b, 0x84, 0x61, 0x19, 0xfa, 0xe5, 0xb7, 0x86, 0x6c, 0xf5, 0xe5,
            0xb7, 0x7e,
        ];
        assert_eq!(polyval(&h, &data), expected);
    }
}
