//! Chrome 158 ClientHello and QUIC Initial camouflage.
//!
//! This module preserves the original `kaze::chrome` API while delegating to
//! the extensible [`crate::profile`] framework.

pub use crate::profile::{
    auth_session_id, is_quic_initial, is_tls_client_hello, ja4, looks_like_kaze,
    parse_client_hello, parse_handshake_hello, ChromeProfile, ClientHello, HandshakeProfile,
    HelloKeys, EXT_ALPN, EXT_ALPS, EXT_ECH, EXT_KEY_SHARE, EXT_QUIC_TP, EXT_SNI,
    EXT_SUPPORTED_VERSIONS, EXT_TRUST_ANCHORS, GROUP_X25519, GROUP_X25519_MLKEM768,
};

pub fn build_tcp_hello(psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
    ChromeProfile.build_tcp_hello(psk, server_name, keys)
}

pub fn build_quic_hello(psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
    ChromeProfile.build_quic_hello(psk, server_name, keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::GREASE;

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
