//! Extensible browser handshake camouflage profiles (TLS 1.3 ClientHello & QUIC Initial).
//!
//! Built-in profiles:
//! - `chrome`: Chrome 158 (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`, shuffled extensions,
//!   GREASE, ECH GREASE, trust_anchors, QUIC v1 8B DCID / 0B SCID / PN 1 / 1250B Initial).
//! - `firefox`: Modern Firefox NSS / Neqo (no GREASE, fixed NSS extension order,
//!   delegated_credentials, record_size_limit, padding, QUIC v1 8B DCID / 8B SCID / PN 0 / 1337B).
//! - `safari`: Modern Safari Apple BoringSSL / Apple QUIC (leading & trailing GREASE,
//!   fixed Safari extension order, zlib compress_certificate, padding, QUIC v1 16B DCID / 8B SCID / PN 0 / 1200B).
//!
//! New profiles can be added by implementing [`HandshakeProfile`] and registering
//! them in a [`ProfileRegistry`] without modifying core TLS/QUIC handshake or fallback code.

use crate::crypto::hmac_sha256;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;

pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_SECP521R1: u16 = 0x0019;
pub const GROUP_FFDHE2048: u16 = 0x0100;
pub const GROUP_FFDHE3072: u16 = 0x0101;

pub const EXT_SNI: u16 = 0;
pub const EXT_STATUS_REQUEST: u16 = 5;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_EC_POINT_FORMATS: u16 = 11;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_ALPN: u16 = 16;
pub const EXT_SCT: u16 = 18;
pub const EXT_PADDING: u16 = 21;
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
pub const EXT_COMPRESS_CERTIFICATE: u16 = 27;
pub const EXT_RECORD_SIZE_LIMIT: u16 = 28;
pub const EXT_DELEGATED_CREDENTIALS: u16 = 34;
pub const EXT_SESSION_TICKET: u16 = 35;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_QUIC_TP: u16 = 57;
pub const EXT_ALPS: u16 = 17613;
pub const EXT_TRUST_ANCHORS: u16 = 51764;
pub const EXT_ECH: u16 = 65037;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

pub const GREASE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

pub fn is_grease(v: u16) -> bool {
    GREASE.contains(&v)
}

const CHROME_TCP_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

const CHROME_SIGALGS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

const CHROME_TRUST_ANCHORS: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

const FIREFOX_TCP_CIPHERS: [u16; 17] = [
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];

const FIREFOX_SIGALGS: [u16; 11] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];

const FIREFOX_DELEGATED_CREDENTIALS: &[u8] =
    &[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03];

const SAFARI_TCP_CIPHERS: [u16; 20] = [
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];

const SAFARI_SIGALGS: [u16; 11] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0603,
];

#[derive(Clone, Debug)]
pub struct ClientHello {
    pub raw: Vec<u8>,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub key_shares: Vec<(u16, Vec<u8>)>,
    pub quic: bool,
}

pub struct HelloKeys {
    pub x25519_secret: x25519_dalek::StaticSecret,
    pub x25519_public: [u8; 32],
    pub mlkem: aws_lc_rs::kem::DecapsulationKey,
    pub mlkem_public: Vec<u8>,
}

impl HelloKeys {
    pub fn generate() -> Result<Self, String> {
        let x25519_secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let x25519_public = x25519_dalek::PublicKey::from(&x25519_secret).to_bytes();
        let mlkem = aws_lc_rs::kem::DecapsulationKey::generate(&aws_lc_rs::kem::ML_KEM_768)
            .map_err(|_| "mlkem keygen")?;
        let mlkem_public = mlkem
            .encapsulation_key()
            .map_err(|_| "mlkem pk")?
            .key_bytes()
            .map_err(|_| "mlkem pk bytes")?
            .as_ref()
            .to_vec();
        Ok(Self {
            x25519_secret,
            x25519_public,
            mlkem,
            mlkem_public,
        })
    }

    pub fn hybrid_share(&self) -> Vec<u8> {
        let mut out = self.mlkem_public.clone();
        out.extend_from_slice(&self.x25519_public);
        out
    }
}

/// Controls where RFC 8701 GREASE values are injected into a ClientHello or QUIC transport params.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GreasePolicy {
    pub cipher_suite: bool,
    pub first_extension: bool,
    pub last_extension: bool,
    pub supported_groups: bool,
    pub key_share: bool,
    pub supported_versions: bool,
    pub signature_algorithms: bool,
    pub quic_transport_param: bool,
}

/// Whether non-GREASE ClientHello extensions keep their declared order or are shuffled per handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionOrder {
    Fixed,
    Shuffled,
}

/// Declarative specification of a TLS ClientHello extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsExtensionSpec {
    Sni,
    SupportedGroups,
    SignatureAlgorithms,
    Alpn,
    SupportedVersions,
    KeyShare,
    QuicTransportParams,
    EchGrease,
    /// Emits extension 21 (`padding`), padding the ClientHello to at least `target_len` bytes.
    Padding {
        target_len: usize,
    },
    /// Emits an arbitrary extension type with raw body bytes.
    Raw {
        kind: u16,
        body: Vec<u8>,
    },
}

/// Complete TCP/TLS 1.3 ClientHello wire specification for a handshake profile.
#[derive(Clone, Debug)]
pub struct TlsProfileSpec {
    pub cipher_suites: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub grease: GreasePolicy,
    pub extension_order: ExtensionOrder,
    pub extensions: Vec<TlsExtensionSpec>,
}

/// Complete UDP/QUIC Initial wire specification for a handshake profile.
#[derive(Clone, Debug)]
pub struct QuicProfileSpec {
    pub version: u32,
    pub dcid_len: usize,
    pub scid_len: usize,
    pub initial_packet_number: u64,
    pub initial_datagram_len: usize,
    pub cipher_suites: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub grease: GreasePolicy,
    pub extension_order: ExtensionOrder,
    pub extensions: Vec<TlsExtensionSpec>,
    pub transport_params: Vec<(u64, Vec<u8>)>,
    pub shuffle_transport_params: bool,
}

/// Extensible browser/client handshake camouflage profile.
///
/// Implement this trait and register it in [`ProfileRegistry`] to add a new
/// browser or custom handshake fingerprint without changing TLS/QUIC core code.
/// Operating-system TCP/IP stack shape emulated by fake-TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpStackKind {
    Linux,
    Windows,
    Macos,
}

impl TcpStackKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
        }
    }
}

/// CLI/env override for fake-TCP OS stack shape (`--faketcp-stack`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TcpStackOverride {
    #[default]
    Auto,
    Linux,
    Windows,
    Macos,
}

impl TcpStackOverride {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "linux" => Ok(Self::Linux),
            "windows" | "win" => Ok(Self::Windows),
            "macos" | "darwin" | "osx" => Ok(Self::Macos),
            other => Err(format!(
                "unknown faketcp stack '{other}'; expected one of: auto, linux, windows, macos"
            )),
        }
    }

    /// Resolve the stack for a client using its active handshake profile.
    pub fn resolve_for_profile(self, profile: &dyn HandshakeProfile) -> TcpStackProfile {
        match self {
            Self::Auto => profile.tcp_stack(),
            Self::Linux => TcpStackProfile::linux(),
            Self::Windows => TcpStackProfile::windows(),
            Self::Macos => TcpStackProfile::macos(),
        }
    }

    /// Resolve the stack for a server (defaults to Linux under `auto`).
    pub fn resolve_for_server(self) -> TcpStackProfile {
        match self {
            Self::Auto | Self::Linux => TcpStackProfile::linux(),
            Self::Windows => TcpStackProfile::windows(),
            Self::Macos => TcpStackProfile::macos(),
        }
    }
}

/// Per-OS TCP header and option fingerprint parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpStackProfile {
    pub kind: TcpStackKind,
    pub ttl: u8,
    pub window_scale: u8,
    pub initial_window: u16,
    pub timestamps: bool,
    pub df: bool,
    /// Linux kernels emit IPv4 IP ID = 0 on server SYN-ACK segments.
    pub synack_zero_ip_id: bool,
}

impl TcpStackProfile {
    pub const fn linux() -> Self {
        Self {
            kind: TcpStackKind::Linux,
            ttl: 64,
            window_scale: 7,
            initial_window: 64240,
            timestamps: true,
            df: true,
            synack_zero_ip_id: true,
        }
    }

    pub const fn windows() -> Self {
        Self {
            kind: TcpStackKind::Windows,
            ttl: 128,
            window_scale: 8,
            initial_window: 64240,
            timestamps: false,
            df: true,
            synack_zero_ip_id: false,
        }
    }

    pub const fn macos() -> Self {
        Self {
            kind: TcpStackKind::Macos,
            ttl: 64,
            window_scale: 6,
            initial_window: 65535,
            timestamps: true,
            df: true,
            synack_zero_ip_id: false,
        }
    }
}

pub trait HandshakeProfile: Send + Sync {
    fn name(&self) -> &'static str;

    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }

    fn description(&self) -> &'static str;

    fn tls_spec(&self) -> TlsProfileSpec;

    fn quic_spec(&self) -> QuicProfileSpec;

    fn tcp_stack(&self) -> TcpStackProfile {
        TcpStackProfile::windows()
    }

    fn build_tcp_hello(&self, psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
        build_tcp_hello_from_spec(&self.tls_spec(), psk, server_name, keys)
    }

    fn build_quic_hello(&self, psk: &[u8], server_name: &str, keys: &HelloKeys) -> ClientHello {
        self.build_quic_hello_with_scid(psk, server_name, keys, &[])
    }

    fn build_quic_hello_with_scid(
        &self,
        psk: &[u8],
        server_name: &str,
        keys: &HelloKeys,
        scid: &[u8],
    ) -> ClientHello {
        build_quic_hello_from_spec(&self.quic_spec(), psk, server_name, keys, scid)
    }
}

/// Registry and factory for resolving handshake profiles by name (case-insensitive).
#[derive(Default)]
pub struct ProfileRegistry {
    by_key: HashMap<String, Arc<dyn HandshakeProfile>>,
    canonical: Vec<&'static str>,
}

impl ProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(ChromeProfile));
        reg.register(Arc::new(FirefoxProfile));
        reg.register(Arc::new(SafariProfile));
        reg
    }

    pub fn register(&mut self, profile: Arc<dyn HandshakeProfile>) {
        let canonical_name = profile.name();
        if !self.canonical.contains(&canonical_name) {
            self.canonical.push(canonical_name);
        }
        self.by_key
            .insert(canonical_name.to_ascii_lowercase(), profile.clone());
        for alias in profile.aliases() {
            self.by_key
                .insert(alias.to_ascii_lowercase(), profile.clone());
        }
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn HandshakeProfile>> {
        self.by_key.get(&name.trim().to_ascii_lowercase()).cloned()
    }

    pub fn resolve(&self, name: &str) -> Result<Arc<dyn HandshakeProfile>, String> {
        self.get(name).ok_or_else(|| {
            format!(
                "unknown handshake profile '{}'; supported profiles: {}",
                name,
                self.canonical.join(", ")
            )
        })
    }

    pub fn names(&self) -> &[&'static str] {
        &self.canonical
    }
}

pub fn default_profile() -> Arc<dyn HandshakeProfile> {
    Arc::new(ChromeProfile)
}

pub fn resolve_profile(name: &str) -> Result<Arc<dyn HandshakeProfile>, String> {
    ProfileRegistry::with_builtins().resolve(name)
}

// ---------------------------------------------------------------------------
// Built-in Profile: Chrome 158
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct ChromeProfile;

impl HandshakeProfile for ChromeProfile {
    fn name(&self) -> &'static str {
        "chrome"
    }

    fn tcp_stack(&self) -> TcpStackProfile {
        TcpStackProfile::windows()
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["chrome158", "chrome-158"]
    }

    fn description(&self) -> &'static str {
        "Chrome 158 (JA4 t13d1517h2_8daaf6152771_cb7bf5808d99, GREASE, shuffled extensions, QUIC 1250B)"
    }

    fn tls_spec(&self) -> TlsProfileSpec {
        TlsProfileSpec {
            cipher_suites: CHROME_TCP_CIPHERS.to_vec(),
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: CHROME_SIGALGS.to_vec(),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            supported_versions: vec![0x0304, 0x0303],
            grease: GreasePolicy {
                cipher_suite: true,
                first_extension: true,
                last_extension: true,
                supported_groups: true,
                key_share: true,
                supported_versions: false,
                signature_algorithms: true,
                quic_transport_param: false,
            },
            extension_order: ExtensionOrder::Shuffled,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::Raw {
                    kind: EXT_STATUS_REQUEST,
                    body: vec![1, 0, 0, 0, 0],
                },
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::Raw {
                    kind: EXT_EC_POINT_FORMATS,
                    body: vec![1, 0],
                },
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_SCT,
                    body: vec![],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_EXTENDED_MASTER_SECRET,
                    body: vec![],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_COMPRESS_CERTIFICATE,
                    body: vec![2, 0x00, 0x02],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_SESSION_TICKET,
                    body: vec![],
                },
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::Raw {
                    kind: EXT_ALPS,
                    body: vec![3, 2, b'h', b'2'],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_TRUST_ANCHORS,
                    body: CHROME_TRUST_ANCHORS.to_vec(),
                },
                TlsExtensionSpec::EchGrease,
                TlsExtensionSpec::Raw {
                    kind: EXT_RENEGOTIATION_INFO,
                    body: vec![0],
                },
            ],
        }
    }

    fn quic_spec(&self) -> QuicProfileSpec {
        QuicProfileSpec {
            version: 1,
            dcid_len: 8,
            scid_len: 0,
            initial_packet_number: 1,
            initial_datagram_len: 1250,
            cipher_suites: vec![0x1301, 0x1302, 0x1303],
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: CHROME_SIGALGS.to_vec(),
            alpn: vec![b"h3".to_vec()],
            supported_versions: vec![0x0304],
            grease: GreasePolicy {
                cipher_suite: false,
                first_extension: false,
                last_extension: false,
                supported_groups: false,
                key_share: false,
                supported_versions: false,
                signature_algorithms: true,
                quic_transport_param: true,
            },
            extension_order: ExtensionOrder::Shuffled,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_COMPRESS_CERTIFICATE,
                    body: vec![2, 0x00, 0x02],
                },
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::Raw {
                    kind: EXT_ALPS,
                    body: vec![3, 2, b'h', b'3'],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_TRUST_ANCHORS,
                    body: CHROME_TRUST_ANCHORS.to_vec(),
                },
                TlsExtensionSpec::EchGrease,
                TlsExtensionSpec::QuicTransportParams,
            ],
            transport_params: vec![
                (0x01, quic_varint(30000)),
                (0x04, quic_varint(15728640)),
                (0x05, quic_varint(6291456)),
                (0x06, quic_varint(6291456)),
                (0x07, quic_varint(6291456)),
                (0x08, quic_varint(100)),
                (0x09, quic_varint(103)),
                (0x03, quic_varint(1472)),
                (0x20, quic_varint(65536)),
                (0x0f, vec![]),
                (
                    0x11,
                    vec![
                        0x00, 0x00, 0x00, 0x01, 0x0a, 0x0a, 0x0a, 0x0a, 0x00, 0x00, 0x00, 0x01,
                    ],
                ),
                (0x3128, b"ORIG".to_vec()),
            ],
            shuffle_transport_params: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in Profile: Firefox (Modern NSS / Neqo)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct FirefoxProfile;

impl HandshakeProfile for FirefoxProfile {
    fn name(&self) -> &'static str {
        "firefox"
    }

    fn tcp_stack(&self) -> TcpStackProfile {
        TcpStackProfile::windows()
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["ff", "nss"]
    }

    fn description(&self) -> &'static str {
        "Firefox modern NSS / Neqo (no GREASE, fixed NSS extension order, delegated_credentials, record_size_limit, QUIC 1337B)"
    }

    fn tls_spec(&self) -> TlsProfileSpec {
        TlsProfileSpec {
            cipher_suites: FIREFOX_TCP_CIPHERS.to_vec(),
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
                GROUP_FFDHE2048,
                GROUP_FFDHE3072,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: FIREFOX_SIGALGS.to_vec(),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            supported_versions: vec![0x0304, 0x0303],
            grease: GreasePolicy::default(),
            extension_order: ExtensionOrder::Fixed,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::Raw {
                    kind: EXT_EXTENDED_MASTER_SECRET,
                    body: vec![],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_RENEGOTIATION_INFO,
                    body: vec![0],
                },
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::Raw {
                    kind: EXT_EC_POINT_FORMATS,
                    body: vec![1, 0],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_SESSION_TICKET,
                    body: vec![],
                },
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_STATUS_REQUEST,
                    body: vec![1, 0, 0, 0, 0],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_DELEGATED_CREDENTIALS,
                    body: FIREFOX_DELEGATED_CREDENTIALS.to_vec(),
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_RECORD_SIZE_LIMIT,
                    body: vec![0x40, 0x01],
                },
                TlsExtensionSpec::Padding { target_len: 512 },
            ],
        }
    }

    fn quic_spec(&self) -> QuicProfileSpec {
        QuicProfileSpec {
            version: 1,
            dcid_len: 8,
            scid_len: 8,
            initial_packet_number: 0,
            initial_datagram_len: 1337,
            cipher_suites: vec![0x1301, 0x1303, 0x1302],
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: FIREFOX_SIGALGS.to_vec(),
            alpn: vec![b"h3".to_vec()],
            supported_versions: vec![0x0304],
            grease: GreasePolicy::default(),
            extension_order: ExtensionOrder::Fixed,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_STATUS_REQUEST,
                    body: vec![1, 0, 0, 0, 0],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_DELEGATED_CREDENTIALS,
                    body: FIREFOX_DELEGATED_CREDENTIALS.to_vec(),
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_RECORD_SIZE_LIMIT,
                    body: vec![0x40, 0x01],
                },
                TlsExtensionSpec::QuicTransportParams,
            ],
            transport_params: vec![
                (0x01, quic_varint(30000)),
                (0x03, quic_varint(1472)),
                (0x04, quic_varint(10485760)),
                (0x05, quic_varint(1048576)),
                (0x06, quic_varint(1048576)),
                (0x07, quic_varint(1048576)),
                (0x08, quic_varint(16)),
                (0x09, quic_varint(16)),
                (0x0a, quic_varint(3)),
                (0x0b, quic_varint(25)),
                (0x0f, vec![]),
                (0x20, quic_varint(65535)),
                (0x2ab2, vec![]),
            ],
            shuffle_transport_params: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in Profile: Safari (Modern Apple BoringSSL / Apple QUIC)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
pub struct SafariProfile;

impl HandshakeProfile for SafariProfile {
    fn name(&self) -> &'static str {
        "safari"
    }

    fn tcp_stack(&self) -> TcpStackProfile {
        TcpStackProfile::macos()
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["webkit", "apple"]
    }

    fn description(&self) -> &'static str {
        "Safari modern Apple BoringSSL / Apple QUIC (leading & trailing GREASE, fixed order, zlib cert compression, QUIC 1200B)"
    }

    fn tls_spec(&self) -> TlsProfileSpec {
        TlsProfileSpec {
            cipher_suites: SAFARI_TCP_CIPHERS.to_vec(),
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: SAFARI_SIGALGS.to_vec(),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            supported_versions: vec![0x0304, 0x0303, 0x0302, 0x0301],
            grease: GreasePolicy {
                cipher_suite: true,
                first_extension: true,
                last_extension: true,
                supported_groups: true,
                key_share: true,
                supported_versions: true,
                signature_algorithms: false,
                quic_transport_param: false,
            },
            extension_order: ExtensionOrder::Fixed,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::Raw {
                    kind: EXT_EXTENDED_MASTER_SECRET,
                    body: vec![],
                },
                TlsExtensionSpec::Raw {
                    kind: EXT_RENEGOTIATION_INFO,
                    body: vec![0],
                },
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::Raw {
                    kind: EXT_EC_POINT_FORMATS,
                    body: vec![1, 0],
                },
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_STATUS_REQUEST,
                    body: vec![1, 0, 0, 0, 0],
                },
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Raw {
                    kind: EXT_SCT,
                    body: vec![],
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::Raw {
                    kind: EXT_COMPRESS_CERTIFICATE,
                    body: vec![2, 0x00, 0x01],
                },
                TlsExtensionSpec::Padding { target_len: 512 },
            ],
        }
    }

    fn quic_spec(&self) -> QuicProfileSpec {
        QuicProfileSpec {
            version: 1,
            dcid_len: 16,
            scid_len: 8,
            initial_packet_number: 0,
            initial_datagram_len: 1200,
            cipher_suites: vec![0x1301, 0x1302, 0x1303],
            supported_groups: vec![
                GROUP_X25519_MLKEM768,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ],
            key_share_groups: vec![GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: SAFARI_SIGALGS.to_vec(),
            alpn: vec![b"h3".to_vec()],
            supported_versions: vec![0x0304],
            grease: GreasePolicy::default(),
            extension_order: ExtensionOrder::Fixed,
            extensions: vec![
                TlsExtensionSpec::Sni,
                TlsExtensionSpec::SupportedGroups,
                TlsExtensionSpec::Alpn,
                TlsExtensionSpec::Raw {
                    kind: EXT_STATUS_REQUEST,
                    body: vec![1, 0, 0, 0, 0],
                },
                TlsExtensionSpec::SignatureAlgorithms,
                TlsExtensionSpec::Raw {
                    kind: EXT_SCT,
                    body: vec![],
                },
                TlsExtensionSpec::KeyShare,
                TlsExtensionSpec::Raw {
                    kind: EXT_PSK_KEY_EXCHANGE_MODES,
                    body: vec![1, 1],
                },
                TlsExtensionSpec::SupportedVersions,
                TlsExtensionSpec::Raw {
                    kind: EXT_COMPRESS_CERTIFICATE,
                    body: vec![2, 0x00, 0x01],
                },
                TlsExtensionSpec::QuicTransportParams,
            ],
            transport_params: vec![
                (0x01, quic_varint(30000)),
                (0x03, quic_varint(1452)),
                (0x04, quic_varint(16777216)),
                (0x05, quic_varint(2097152)),
                (0x06, quic_varint(2097152)),
                (0x07, quic_varint(2097152)),
                (0x08, quic_varint(100)),
                (0x09, quic_varint(100)),
                (0x0b, quic_varint(25)),
                (0x0f, vec![]),
                (0x20, quic_varint(65536)),
                (0x2ab2, vec![]),
            ],
            shuffle_transport_params: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Wire Construction & Parsing Helpers
// ---------------------------------------------------------------------------

fn grease() -> u16 {
    GREASE[(rand::random::<u8>() as usize) % GREASE.len()]
}

fn grease_distinct(exclude: u16) -> u16 {
    loop {
        let value = grease();
        if value != exclude {
            return value;
        }
    }
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u24(buf: &mut Vec<u8>, v: usize) {
    buf.push(((v >> 16) & 0xff) as u8);
    buf.push(((v >> 8) & 0xff) as u8);
    buf.push((v & 0xff) as u8);
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    push_u16(&mut out, kind);
    push_u16(&mut out, body.len() as u16);
    out.extend_from_slice(body);
    out
}

fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = (rand::random::<u16>() as usize) % (i + 1);
        items.swap(i, j);
    }
}

pub fn auth_session_id(psk: &[u8], random: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(psk, random)
}

pub fn looks_like_kaze(psk: &[u8], hello: &ClientHello) -> bool {
    hello.session_id.len() == 32
        && crate::crypto::constant_time_eq(&hello.session_id, &auth_session_id(psk, &hello.random))
}

fn sni_ext(name: &str) -> Vec<u8> {
    let host = name.as_bytes();
    let mut body = Vec::new();
    push_u16(&mut body, (host.len() + 3) as u16);
    body.push(0);
    push_u16(&mut body, host.len() as u16);
    body.extend_from_slice(host);
    ext(EXT_SNI, &body)
}

fn alpn_ext(protocols: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protocols {
        list.push(p.len() as u8);
        list.extend_from_slice(p);
    }
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(EXT_ALPN, &body)
}

fn supported_groups_ext(groups: &[u16], with_grease: bool) -> Vec<u8> {
    let mut list = Vec::new();
    if with_grease {
        push_u16(&mut list, grease());
    }
    for g in groups {
        push_u16(&mut list, *g);
    }
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(EXT_SUPPORTED_GROUPS, &body)
}

fn key_share_ext(groups: &[u16], keys: &HelloKeys, with_grease: bool) -> Vec<u8> {
    let mut shares = Vec::new();
    if with_grease {
        push_u16(&mut shares, grease());
        push_u16(&mut shares, 1);
        shares.push(0);
    }
    for g in groups {
        match *g {
            GROUP_X25519_MLKEM768 => {
                let hybrid = keys.hybrid_share();
                push_u16(&mut shares, GROUP_X25519_MLKEM768);
                push_u16(&mut shares, hybrid.len() as u16);
                shares.extend_from_slice(&hybrid);
            }
            GROUP_X25519 => {
                push_u16(&mut shares, GROUP_X25519);
                push_u16(&mut shares, 32);
                shares.extend_from_slice(&keys.x25519_public);
            }
            _ => {}
        }
    }
    let mut body = Vec::new();
    push_u16(&mut body, shares.len() as u16);
    body.extend_from_slice(&shares);
    ext(EXT_KEY_SHARE, &body)
}

fn sigalgs_ext(sigalgs: &[u16], with_grease: bool) -> Vec<u8> {
    let mut list = Vec::new();
    if with_grease {
        push_u16(&mut list, grease());
    }
    for s in sigalgs {
        push_u16(&mut list, *s);
    }
    let mut body = Vec::new();
    push_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    ext(EXT_SIGNATURE_ALGORITHMS, &body)
}

fn supported_versions_ext(versions: &[u16], with_grease: bool) -> Vec<u8> {
    let mut list = Vec::new();
    if with_grease {
        push_u16(&mut list, grease());
    }
    for v in versions {
        push_u16(&mut list, *v);
    }
    let mut body = Vec::with_capacity(1 + list.len());
    body.push(list.len() as u8);
    body.extend_from_slice(&list);
    ext(EXT_SUPPORTED_VERSIONS, &body)
}

fn ech_grease() -> Vec<u8> {
    let mut body = vec![0]; // outer
    push_u16(&mut body, 0x0001); // HKDF-SHA256
    push_u16(&mut body, 0x0001); // AES-128-GCM
    body.push(rand::random());
    push_u16(&mut body, 32);
    let mut enc = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut enc);
    body.extend_from_slice(&enc);
    let payload_len = [128u16, 160, 192, 224][(rand::random::<u8>() as usize) % 4];
    push_u16(&mut body, payload_len);
    let mut payload = vec![0u8; payload_len as usize];
    rand::rngs::OsRng.fill_bytes(&mut payload);
    body.extend_from_slice(&payload);
    ext(EXT_ECH, &body)
}

pub fn quic_varint(v: u64) -> Vec<u8> {
    if v < 64 {
        vec![v as u8]
    } else if v < 16384 {
        (v as u16 | 0x4000).to_be_bytes().to_vec()
    } else if v < (1 << 30) {
        (v as u32 | 0x8000_0000).to_be_bytes().to_vec()
    } else {
        (v | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
    }
}

fn quic_tp(id: u64, val: &[u8]) -> Vec<u8> {
    let mut out = quic_varint(id);
    out.extend(quic_varint(val.len() as u64));
    out.extend_from_slice(val);
    out
}

fn encode_quic_transport_params(
    params: &[(u64, Vec<u8>)],
    scid: &[u8],
    with_grease: bool,
    shuffle_params: bool,
) -> Vec<u8> {
    let mut encoded: Vec<Vec<u8>> = params
        .iter()
        .map(|(id, val)| {
            if *id == 0x0f && !scid.is_empty() {
                quic_tp(*id, scid)
            } else {
                quic_tp(*id, val)
            }
        })
        .collect();
    if with_grease {
        let grease_id = 31 * (rand::random::<u8>() as u64) + 27;
        encoded.push(quic_tp(grease_id, &[rand::random(), rand::random()]));
    }
    if shuffle_params {
        shuffle(&mut encoded);
    }
    encoded.concat()
}

fn render_extensions(
    specs: &[TlsExtensionSpec],
    server_name: &str,
    keys: &HelloKeys,
    supported_groups: &[u16],
    key_share_groups: &[u16],
    sigalgs: &[u16],
    alpn: &[Vec<u8>],
    supported_versions: &[u16],
    grease_policy: &GreasePolicy,
    order: ExtensionOrder,
    quic_tp_bytes: Option<&[u8]>,
    base_handshake_len: usize,
) -> Vec<u8> {
    let mut rendered: Vec<(Option<usize>, Vec<u8>)> = Vec::with_capacity(specs.len());
    for spec in specs {
        match spec {
            TlsExtensionSpec::Sni => rendered.push((None, sni_ext(server_name))),
            TlsExtensionSpec::SupportedGroups => rendered.push((
                None,
                supported_groups_ext(supported_groups, grease_policy.supported_groups),
            )),
            TlsExtensionSpec::SignatureAlgorithms => rendered.push((
                None,
                sigalgs_ext(sigalgs, grease_policy.signature_algorithms),
            )),
            TlsExtensionSpec::Alpn => rendered.push((None, alpn_ext(alpn))),
            TlsExtensionSpec::SupportedVersions => rendered.push((
                None,
                supported_versions_ext(supported_versions, grease_policy.supported_versions),
            )),
            TlsExtensionSpec::KeyShare => rendered.push((
                None,
                key_share_ext(key_share_groups, keys, grease_policy.key_share),
            )),
            TlsExtensionSpec::QuicTransportParams => {
                if let Some(tp) = quic_tp_bytes {
                    rendered.push((None, ext(EXT_QUIC_TP, tp)));
                }
            }
            TlsExtensionSpec::EchGrease => rendered.push((None, ech_grease())),
            TlsExtensionSpec::Padding { target_len } => rendered.push((Some(*target_len), vec![])),
            TlsExtensionSpec::Raw { kind, body } => rendered.push((None, ext(*kind, body))),
        }
    }

    if order == ExtensionOrder::Shuffled {
        shuffle(&mut rendered);
    }

    let leading_grease = grease_policy.first_extension.then(grease);
    let trailing_grease = if grease_policy.last_extension {
        Some(match leading_grease {
            Some(lead) => grease_distinct(lead),
            None => grease(),
        })
    } else {
        None
    };
    let leading = leading_grease.map(|kind| ext(kind, &[]));
    let trailing = trailing_grease.map(|kind| ext(kind, &[0]));

    let fixed_ext_bytes: usize = leading.as_ref().map_or(0, Vec::len)
        + trailing.as_ref().map_or(0, Vec::len)
        + rendered
            .iter()
            .map(|(pad, bytes)| if pad.is_some() { 4 } else { bytes.len() })
            .sum::<usize>();

    let mut ext_block = Vec::new();
    if let Some(lead) = leading {
        ext_block.extend_from_slice(&lead);
    }
    for (pad_target, bytes) in rendered {
        if let Some(target_len) = pad_target {
            let total_without_pad_body = base_handshake_len + fixed_ext_bytes;
            let pad_bytes = target_len.saturating_sub(total_without_pad_body);
            ext_block.extend_from_slice(&ext(EXT_PADDING, &vec![0u8; pad_bytes]));
        } else {
            ext_block.extend_from_slice(&bytes);
        }
    }
    if let Some(trail) = trailing {
        ext_block.extend_from_slice(&trail);
    }
    ext_block
}

pub fn build_tcp_hello_from_spec(
    spec: &TlsProfileSpec,
    psk: &[u8],
    server_name: &str,
    keys: &HelloKeys,
) -> ClientHello {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let session_id = auth_session_id(psk, &random);
    let mut ciphers = Vec::new();
    if spec.grease.cipher_suite {
        push_u16(&mut ciphers, grease());
    }
    for c in &spec.cipher_suites {
        push_u16(&mut ciphers, *c);
    }
    // Handshake header (4) + version (2) + random (32) + sid_len (1) + sid (32) + cs_len (2) + cs + comp (2) + ext_len (2)
    let base_handshake_len = 4 + 2 + 32 + 1 + 32 + 2 + ciphers.len() + 2 + 2;
    let ext_block = render_extensions(
        &spec.extensions,
        server_name,
        keys,
        &spec.supported_groups,
        &spec.key_share_groups,
        &spec.signature_algorithms,
        &spec.alpn,
        &spec.supported_versions,
        &spec.grease,
        spec.extension_order,
        None,
        base_handshake_len,
    );
    let mut body = Vec::new();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    push_u16(&mut body, ciphers.len() as u16);
    body.extend_from_slice(&ciphers);
    body.push(1);
    body.push(0);
    push_u16(&mut body, ext_block.len() as u16);
    body.extend_from_slice(&ext_block);
    let mut handshake = vec![0x01];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);
    parse_client_hello(&record).expect("constructed ClientHello")
}

pub fn build_quic_hello_from_spec(
    spec: &QuicProfileSpec,
    psk: &[u8],
    server_name: &str,
    keys: &HelloKeys,
    scid: &[u8],
) -> ClientHello {
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let session_id = auth_session_id(psk, &random);
    let mut ciphers = Vec::new();
    if spec.grease.cipher_suite {
        push_u16(&mut ciphers, grease());
    }
    for c in &spec.cipher_suites {
        push_u16(&mut ciphers, *c);
    }
    let tp_bytes = encode_quic_transport_params(
        &spec.transport_params,
        scid,
        spec.grease.quic_transport_param,
        spec.shuffle_transport_params,
    );
    let base_handshake_len = 4 + 2 + 32 + 1 + 32 + 2 + ciphers.len() + 2 + 2;
    let ext_block = render_extensions(
        &spec.extensions,
        server_name,
        keys,
        &spec.supported_groups,
        &spec.key_share_groups,
        &spec.signature_algorithms,
        &spec.alpn,
        &spec.supported_versions,
        &spec.grease,
        spec.extension_order,
        Some(&tp_bytes),
        base_handshake_len,
    );
    let mut body = Vec::new();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&session_id);
    push_u16(&mut body, ciphers.len() as u16);
    body.extend_from_slice(&ciphers);
    body.push(1);
    body.push(0);
    push_u16(&mut body, ext_block.len() as u16);
    body.extend_from_slice(&ext_block);
    let mut handshake = vec![0x01];
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);
    parse_handshake_hello(&handshake, true).expect("constructed QUIC ClientHello")
}

pub fn parse_client_hello(record: &[u8]) -> Result<ClientHello, &'static str> {
    if record.len() < 5 || record[0] != 0x16 {
        return Err("not a TLS handshake record");
    }
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + len {
        return Err("truncated TLS record");
    }
    parse_handshake_hello(&record[5..5 + len], false)
}

pub fn parse_handshake_hello(handshake: &[u8], quic: bool) -> Result<ClientHello, &'static str> {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return Err("not ClientHello");
    }
    let hlen =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake.len() < 4 + hlen {
        return Err("truncated ClientHello");
    }
    let body = &handshake[4..4 + hlen];
    if body.len() < 35 {
        return Err("short ClientHello");
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    if body.len() < 35 + sid_len + 2 {
        return Err("short session id");
    }
    let session_id = body[35..35 + sid_len].to_vec();
    let mut off = 35 + sid_len;
    let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if body.len() < off + cs_len + 1 {
        return Err("short cipher list");
    }
    let mut cipher_suites = Vec::new();
    for chunk in body[off..off + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    off += cs_len;
    let comp_len = body[off] as usize;
    off += 1 + comp_len;
    if body.len() < off + 2 {
        return Err("missing extensions");
    }
    let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    if body.len() < off + ext_len {
        return Err("truncated extensions");
    }
    let ext_bytes = &body[off..off + ext_len];
    let mut i = 0;
    let mut extensions = Vec::new();
    let mut server_name = None;
    let mut alpn = Vec::new();
    let mut key_shares = Vec::new();
    while i + 4 <= ext_bytes.len() {
        let kind = u16::from_be_bytes([ext_bytes[i], ext_bytes[i + 1]]);
        let n = u16::from_be_bytes([ext_bytes[i + 2], ext_bytes[i + 3]]) as usize;
        i += 4;
        if i + n > ext_bytes.len() {
            return Err("truncated extension");
        }
        let data = ext_bytes[i..i + n].to_vec();
        if kind == EXT_SNI && data.len() >= 5 {
            let nlen = u16::from_be_bytes([data[3], data[4]]) as usize;
            if data.len() >= 5 + nlen {
                server_name = String::from_utf8(data[5..5 + nlen].to_vec()).ok();
            }
        }
        if kind == EXT_ALPN && data.len() >= 2 {
            let mut p = 2;
            while p < data.len() {
                let l = data[p] as usize;
                p += 1;
                if p + l > data.len() {
                    break;
                }
                alpn.push(data[p..p + l].to_vec());
                p += l;
            }
        }
        if kind == EXT_KEY_SHARE && data.len() >= 2 {
            let mut p = 2;
            while p + 4 <= data.len() {
                let group = u16::from_be_bytes([data[p], data[p + 1]]);
                let l = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
                p += 4;
                if p + l > data.len() {
                    break;
                }
                key_shares.push((group, data[p..p + l].to_vec()));
                p += l;
            }
        }
        extensions.push((kind, data));
        i += n;
    }
    Ok(ClientHello {
        raw: handshake.to_vec(),
        random,
        session_id,
        cipher_suites,
        extensions,
        server_name,
        alpn,
        key_shares,
        quic,
    })
}

pub fn ja4(hello: &ClientHello) -> String {
    let ciphers: Vec<u16> = hello
        .cipher_suites
        .iter()
        .copied()
        .filter(|c| !is_grease(*c))
        .collect();
    let mut ext_ids: Vec<u16> = hello
        .extensions
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| !is_grease(*k))
        .collect();
    let alpn = hello
        .alpn
        .first()
        .map(|a| {
            let first = a.first().copied().unwrap_or(b'0') as char;
            let last = a.last().copied().unwrap_or(b'0') as char;
            format!("{first}{last}")
        })
        .unwrap_or_else(|| "00".into());
    let prefix = format!(
        "{}13{}{:02}{:02}{}",
        if hello.quic { 'q' } else { 't' },
        if hello.server_name.is_some() {
            'd'
        } else {
            'i'
        },
        ciphers.len(),
        ext_ids.len(),
        alpn
    );
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let cipher_hash = hash12(
        &sorted_ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(","),
    );
    ext_ids.retain(|k| *k != EXT_SNI && *k != EXT_ALPN);
    ext_ids.sort_unstable();
    let sigs = hello
        .extensions
        .iter()
        .find(|(k, _)| *k == EXT_SIGNATURE_ALGORITHMS)
        .map(|(_, d)| {
            d.get(2..)
                .unwrap_or(&[])
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .filter(|v| !is_grease(*v))
                .map(|v| format!("{v:04x}"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let ext_hash = hash12(&format!(
        "{}_{}",
        ext_ids
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(","),
        sigs
    ));
    format!("{prefix}_{cipher_hash}_{ext_hash}")
}

fn hash12(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))[..12].to_string()
}

pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

pub fn is_quic_initial(buf: &[u8]) -> bool {
    buf.len() >= 7 && buf[0] & 0x80 != 0 && buf[1..5] == [0, 0, 0, 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext_ids(hello: &ClientHello) -> Vec<u16> {
        hello.extensions.iter().map(|(k, _)| *k).collect()
    }

    #[test]
    fn chrome_profile_preserves_exact_ja4_and_features() {
        let keys = HelloKeys::generate().unwrap();
        let profile = ChromeProfile;
        let hello = profile.build_tcp_hello(&[7u8; 32], "www.example.com", &keys);
        assert_eq!(ja4(&hello), "t13d1517h2_8daaf6152771_cb7bf5808d99");
        assert!(is_grease(hello.cipher_suites[0]));
        assert!(is_grease(hello.extensions.first().unwrap().0));
        assert!(is_grease(hello.extensions.last().unwrap().0));
        assert_ne!(
            hello.extensions.first().unwrap().0,
            hello.extensions.last().unwrap().0
        );
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(hello
            .key_shares
            .iter()
            .any(|(g, s)| *g == GROUP_X25519_MLKEM768 && s.len() == 1216));
        assert!(looks_like_kaze(&[7u8; 32], &hello));
        assert!(!looks_like_kaze(&[8u8; 32], &hello));
    }

    #[test]
    fn firefox_tcp_hello_matches_nss_wire_format() {
        let keys = HelloKeys::generate().unwrap();
        let profile = FirefoxProfile;
        let hello = profile.build_tcp_hello(&[5u8; 32], "www.mozilla.org", &keys);

        // No GREASE anywhere in ciphers or extensions
        assert!(!hello.cipher_suites.iter().any(|c| is_grease(*c)));
        assert!(!hello.extensions.iter().any(|(k, _)| is_grease(*k)));
        assert_eq!(hello.cipher_suites, FIREFOX_TCP_CIPHERS);

        // Fixed NSS extension order
        let expected_order = vec![
            EXT_SNI,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_SESSION_TICKET,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_DELEGATED_CREDENTIALS,
            EXT_KEY_SHARE,
            EXT_SUPPORTED_VERSIONS,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_PSK_KEY_EXCHANGE_MODES,
            EXT_RECORD_SIZE_LIMIT,
            EXT_PADDING,
        ];
        assert_eq!(ext_ids(&hello), expected_order);

        // ALPN, PQ key share, PSK auth
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(hello
            .key_shares
            .iter()
            .any(|(g, s)| *g == GROUP_X25519_MLKEM768 && s.len() == 1216));
        assert!(hello
            .key_shares
            .iter()
            .any(|(g, s)| *g == GROUP_X25519 && s.len() == 32));
        assert!(looks_like_kaze(&[5u8; 32], &hello));

        // Deterministic JA4 across repeated builds
        let hello2 = profile.build_tcp_hello(&[5u8; 32], "www.mozilla.org", &keys);
        assert_eq!(ja4(&hello), ja4(&hello2));
        assert!(ja4(&hello).starts_with("t13d1715h2_"));
    }

    #[test]
    fn firefox_quic_hello_uses_h3_and_neqo_params() {
        let keys = HelloKeys::generate().unwrap();
        let profile = FirefoxProfile;
        let scid = [0x42u8; 8];
        let hello = profile.build_quic_hello_with_scid(&[5u8; 32], "www.mozilla.org", &keys, &scid);
        assert!(hello.quic);
        assert_eq!(hello.cipher_suites, vec![0x1301, 0x1303, 0x1302]);
        assert_eq!(hello.alpn, vec![b"h3".to_vec()]);
        assert!(!hello.extensions.iter().any(|(k, _)| is_grease(*k)));
        assert!(hello
            .extensions
            .iter()
            .any(|(k, _)| *k == EXT_DELEGATED_CREDENTIALS));
        assert!(hello
            .extensions
            .iter()
            .any(|(k, _)| *k == EXT_RECORD_SIZE_LIMIT));
        let tp = hello
            .extensions
            .iter()
            .find(|(k, _)| *k == EXT_QUIC_TP)
            .map(|(_, v)| v.as_slice())
            .unwrap();
        // initial_source_connection_id (0x0f, len 8, scid) must be present
        let mut needle = vec![0x0f, 0x08];
        needle.extend_from_slice(&scid);
        assert!(tp.windows(needle.len()).any(|w| w == needle.as_slice()));
        assert!(looks_like_kaze(&[5u8; 32], &hello));
        assert!(ja4(&hello).starts_with("q13d0311h3_"));
    }

    #[test]
    fn safari_tcp_hello_matches_apple_wire_format() {
        let keys = HelloKeys::generate().unwrap();
        let profile = SafariProfile;
        let hello = profile.build_tcp_hello(&[9u8; 32], "www.apple.com", &keys);

        // Leading GREASE cipher suite + 20 Safari suites
        assert!(is_grease(hello.cipher_suites[0]));
        assert_eq!(&hello.cipher_suites[1..], &SAFARI_TCP_CIPHERS);

        // Leading and trailing GREASE extensions
        assert!(is_grease(hello.extensions.first().unwrap().0));
        assert!(is_grease(hello.extensions.last().unwrap().0));
        assert_ne!(
            hello.extensions.first().unwrap().0,
            hello.extensions.last().unwrap().0
        );

        // Fixed Safari non-GREASE extension order
        let non_grease: Vec<u16> = hello
            .extensions
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| !is_grease(*k))
            .collect();
        let expected_order = vec![
            EXT_SNI,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_SCT,
            EXT_KEY_SHARE,
            EXT_PSK_KEY_EXCHANGE_MODES,
            EXT_SUPPORTED_VERSIONS,
            EXT_COMPRESS_CERTIFICATE,
            EXT_PADDING,
        ];
        assert_eq!(non_grease, expected_order);

        // Safari supported_versions includes GREASE + TLS 1.3..1.0
        let sv = hello
            .extensions
            .iter()
            .find(|(k, _)| *k == EXT_SUPPORTED_VERSIONS)
            .map(|(_, v)| v.as_slice())
            .unwrap();
        assert_eq!(sv[0], 10);
        let first_ver = u16::from_be_bytes([sv[1], sv[2]]);
        assert!(is_grease(first_ver));
        assert_eq!(&sv[3..], &[0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01]);

        // Safari uses zlib (0x0001) certificate compression
        let cc = hello
            .extensions
            .iter()
            .find(|(k, _)| *k == EXT_COMPRESS_CERTIFICATE)
            .map(|(_, v)| v.as_slice())
            .unwrap();
        assert_eq!(cc, &[2, 0x00, 0x01]);

        // PQ key share + ALPN + PSK auth
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(hello
            .key_shares
            .iter()
            .any(|(g, s)| *g == GROUP_X25519_MLKEM768 && s.len() == 1216));
        assert!(looks_like_kaze(&[9u8; 32], &hello));

        // Deterministic JA4 across repeated builds
        let hello2 = profile.build_tcp_hello(&[9u8; 32], "www.apple.com", &keys);
        assert_eq!(ja4(&hello), ja4(&hello2));
        assert!(ja4(&hello).starts_with("t13d2014h2_"));
    }

    #[test]
    fn safari_quic_hello_uses_h3_and_apple_params() {
        let keys = HelloKeys::generate().unwrap();
        let profile = SafariProfile;
        let scid = [0x99u8; 8];
        let hello = profile.build_quic_hello_with_scid(&[9u8; 32], "www.apple.com", &keys, &scid);
        assert!(hello.quic);
        assert_eq!(hello.cipher_suites, vec![0x1301, 0x1302, 0x1303]);
        assert_eq!(hello.alpn, vec![b"h3".to_vec()]);
        assert!(hello.extensions.iter().any(|(k, _)| *k == EXT_SCT));
        assert!(hello
            .extensions
            .iter()
            .any(|(k, _)| *k == EXT_COMPRESS_CERTIFICATE));
        assert!(hello.extensions.iter().any(|(k, _)| *k == EXT_QUIC_TP));
        assert!(looks_like_kaze(&[9u8; 32], &hello));
        assert!(ja4(&hello).starts_with("q13d0311h3_"));
    }

    #[test]
    fn registry_resolves_case_insensitive_and_rejects_unknown() {
        let reg = ProfileRegistry::with_builtins();
        assert_eq!(reg.resolve("chrome").unwrap().name(), "chrome");
        assert_eq!(reg.resolve("CHROME").unwrap().name(), "chrome");
        assert_eq!(reg.resolve("FireFox").unwrap().name(), "firefox");
        assert_eq!(reg.resolve("SaFaRi").unwrap().name(), "safari");
        let err = reg.resolve("edge-unknown").err().unwrap();
        assert!(err.contains("unknown handshake profile"));
        assert!(err.contains("chrome"));
        assert!(err.contains("firefox"));
        assert!(err.contains("safari"));
    }

    #[test]
    fn all_three_profiles_have_distinct_ja4_fingerprints() {
        let keys = HelloKeys::generate().unwrap();
        let psk = [1u8; 32];
        let c = ja4(&ChromeProfile.build_tcp_hello(&psk, "example.com", &keys));
        let f = ja4(&FirefoxProfile.build_tcp_hello(&psk, "example.com", &keys));
        let s = ja4(&SafariProfile.build_tcp_hello(&psk, "example.com", &keys));
        let cq = ja4(&ChromeProfile.build_quic_hello(&psk, "example.com", &keys));
        let fq =
            ja4(&FirefoxProfile.build_quic_hello_with_scid(&psk, "example.com", &keys, &[1u8; 8]));
        let sq =
            ja4(&SafariProfile.build_quic_hello_with_scid(&psk, "example.com", &keys, &[1u8; 8]));
        assert_eq!(c, "t13d1517h2_8daaf6152771_cb7bf5808d99");
        assert_eq!(f, "t13d1715h2_5b57614c22b0_3d5424432f57");
        assert_eq!(s, "t13d2014h2_a09f3c656075_bc9697111b83");
        assert_eq!(cq, "q13d0312h3_55b375c5d22e_0013de7f128d");
        assert_eq!(fq, "q13d0311h3_55b375c5d22e_21b3f4070d39");
        assert_eq!(sq, "q13d0311h3_55b375c5d22e_736b64557567");
        assert_ne!(c, f);
        assert_ne!(c, s);
        assert_ne!(f, s);
        assert_ne!(cq, fq);
        assert_ne!(cq, sq);
        assert_ne!(fq, sq);
    }

    #[test]
    fn chrome_and_safari_keep_distinct_grease_extensions() {
        let keys = HelloKeys::generate().unwrap();
        for _ in 0..64 {
            for hello in [
                ChromeProfile.build_tcp_hello(&[9u8; 32], "example.com", &keys),
                SafariProfile.build_tcp_hello(&[9u8; 32], "example.com", &keys),
            ] {
                let kinds: Vec<u16> = hello.extensions.iter().map(|(k, _)| *k).collect();
                let mut unique = kinds.clone();
                unique.sort_unstable();
                unique.dedup();
                assert_eq!(
                    unique.len(),
                    kinds.len(),
                    "duplicate extension types: {kinds:?}"
                );
                assert!(is_grease(kinds[0]));
                assert!(is_grease(*kinds.last().unwrap()));
                assert_ne!(kinds[0], *kinds.last().unwrap());
            }
        }
    }

    #[test]
    fn tcp_stack_follows_browser_profile_and_allows_override() {
        assert_eq!(ChromeProfile.tcp_stack(), TcpStackProfile::windows());
        assert_eq!(FirefoxProfile.tcp_stack(), TcpStackProfile::windows());
        assert_eq!(SafariProfile.tcp_stack(), TcpStackProfile::macos());
        assert_eq!(
            TcpStackOverride::Auto.resolve_for_profile(&ChromeProfile),
            TcpStackProfile::windows()
        );
        assert_eq!(
            TcpStackOverride::Auto.resolve_for_profile(&SafariProfile),
            TcpStackProfile::macos()
        );
        assert_eq!(
            TcpStackOverride::Linux.resolve_for_profile(&ChromeProfile),
            TcpStackProfile::linux()
        );
        assert_eq!(
            TcpStackOverride::Auto.resolve_for_server(),
            TcpStackProfile::linux()
        );
        assert_eq!(
            TcpStackOverride::Windows.resolve_for_server(),
            TcpStackProfile::windows()
        );
        assert_eq!(
            TcpStackOverride::parse("auto").unwrap(),
            TcpStackOverride::Auto
        );
        assert_eq!(
            TcpStackOverride::parse("linux").unwrap(),
            TcpStackOverride::Linux
        );
        assert_eq!(
            TcpStackOverride::parse("windows").unwrap(),
            TcpStackOverride::Windows
        );
        assert_eq!(
            TcpStackOverride::parse("macos").unwrap(),
            TcpStackOverride::Macos
        );
        assert!(TcpStackOverride::parse("solaris").is_err());
    }
}
