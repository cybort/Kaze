//! RFC 1928 SOCKS5 server (NO AUTH + CONNECT IPv4/Domain/IPv6).
//! Encodes dynamic target opens over Kaze StreamBearer:
//!   - Fixed-target mode (Python interop): [0x00, 0x04, b'O', b'P', b'E', b'N']
//!   - Dynamic SOCKS5 mode: [len: u16][b'D', b'I', b'A', b'L', target_utf8...]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Perform RFC 1928 SOCKS5 handshake on an accepted TCP stream and return `host:port`.
pub async fn accept_socks5_connect(stream: &mut TcpStream) -> io::Result<String> {
    let mut ver_n = [0u8; 2];
    stream.read_exact(&mut ver_n).await?;
    if ver_n[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; ver_n[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable SOCKS5 auth method",
        ));
    }
    // Reply: NO AUTHENTICATION REQUIRED
    stream.write_all(&[0x05, 0x00]).await?;

    // Request: VER | CMD | RSV | ATYP
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x01 || hdr[2] != 0 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only SOCKS5 CONNECT is supported",
        ));
    }

    let host = match hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            stream.read_exact(&mut dom).await?;
            String::from_utf8(dom)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain"))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            format!("[{}]", Ipv6Addr::from(ip))
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported ATYP",
            ));
        }
    };

    let mut port_b = [0u8; 2];
    stream.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    Ok(format!("{host}:{port}"))
}
