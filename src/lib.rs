//! Kaze v2 — Rust weak-network tunnel library.

pub mod bearers;
pub mod camouflage;
pub mod chrome;
pub mod config;
pub mod control;
pub mod crypto;
pub mod faketcp;
pub mod fallback;
pub mod fec;
pub mod firewall;
pub mod iface;
pub mod metrics;
pub mod mtu;
pub mod obfs;
pub mod ports;
pub mod profile;
pub mod quic;
pub mod session;
pub mod socks5;
pub mod tls13;
pub mod tproxy;
pub mod tun;
pub mod wire;

pub use config::KazeConfig;
pub use profile::{
    ChromeProfile, FirefoxProfile, HandshakeProfile, ProfileRegistry, SafariProfile, TcpStackKind,
    TcpStackOverride, TcpStackProfile,
};
pub use session::KazeSession;
pub use wire::cap;
mod stripe;
mod trial;
pub mod vector;
