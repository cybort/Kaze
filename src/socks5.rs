//! RFC 1928 SOCKS5 server (NO AUTH + RFC 1929 Username/Password + CONNECT IPv4/Domain/IPv6).
//! Encodes dynamic target opens over Kaze StreamBearer:
//!   - Fixed-target mode (Python interop): [0x00, 0x04, b'O', b'P', b'E', b'N']
//!   - Dynamic SOCKS5 mode: [len: u16][b'D', b'I', b'A', b'L', target_utf8...]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// SOCKS5 authentication policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5Auth {
    /// RFC 1928 method 0x00 (NO AUTHENTICATION REQUIRED).
    None,
    /// RFC 1929 method 0x02 (USERNAME/PASSWORD).
    UserPass { username: String, password: String },
}

impl Socks5Auth {
    /// Build a `Socks5Auth` policy from optional username and password arguments.
    /// Rejects half-configured credentials or values violating RFC 1929 length bounds (1..=255 bytes).
    pub fn from_credentials(
        username: Option<String>,
        password: Option<String>,
    ) -> Result<Self, String> {
        match (username, password) {
            (None, None) => Ok(Self::None),
            (Some(_), None) | (None, Some(_)) => Err(
                "SOCKS5 auth requires both --socks5-user and --socks5-pass (or KAZE_SOCKS5_USER and KAZE_SOCKS5_PASS)"
                    .into(),
            ),
            (Some(u), Some(p)) => {
                if u.is_empty() || u.len() > 255 {
                    return Err("SOCKS5 username must be 1..=255 bytes".into());
                }
                if p.is_empty() || p.len() > 255 {
                    return Err("SOCKS5 password must be 1..=255 bytes".into());
                }
                Ok(Self::UserPass {
                    username: u,
                    password: p,
                })
            }
        }
    }
}

/// Constant-time byte-slice equality check to avoid timing side channels on credentials.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Perform RFC 1928 SOCKS5 handshake (no authentication) on an accepted TCP stream and return `host:port`.
pub async fn accept_socks5_connect(stream: &mut TcpStream) -> io::Result<String> {
    accept_socks5_connect_with_auth(stream, &Socks5Auth::None).await
}

/// Perform RFC 1928 SOCKS5 handshake with optional RFC 1929 Username/Password authentication
/// and return `host:port`.
pub async fn accept_socks5_connect_with_auth<S>(
    stream: &mut S,
    auth: &Socks5Auth,
) -> io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ver_n = [0u8; 2];
    stream.read_exact(&mut ver_n).await?;
    if ver_n[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; ver_n[1] as usize];
    stream.read_exact(&mut methods).await?;

    match auth {
        Socks5Auth::None => {
            if !methods.contains(&0x00) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no acceptable SOCKS5 auth method",
                ));
            }
            // Reply: NO AUTHENTICATION REQUIRED
            stream.write_all(&[0x05, 0x00]).await?;
        }
        Socks5Auth::UserPass { username, password } => {
            if !methods.contains(&0x02) {
                let _ = stream.write_all(&[0x05, 0xFF]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 username/password auth (0x02) required",
                ));
            }
            // Reply: USERNAME/PASSWORD
            stream.write_all(&[0x05, 0x02]).await?;

            // RFC 1929 subnegotiation: [VER=0x01][ULEN][UNAME][PLEN][PASSWD]
            let mut sub_hdr = [0u8; 2];
            stream.read_exact(&mut sub_hdr).await?;
            if sub_hdr[0] != 0x01 {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported SOCKS5 auth subnegotiation version",
                ));
            }
            let mut uname = vec![0u8; sub_hdr[1] as usize];
            stream.read_exact(&mut uname).await?;

            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await?;
            let mut passwd = vec![0u8; plen[0] as usize];
            stream.read_exact(&mut passwd).await?;

            let u_ok = constant_time_eq(&uname, username.as_bytes());
            let p_ok = constant_time_eq(&passwd, password.as_bytes());
            if !(u_ok & p_ok) {
                let _ = stream.write_all(&[0x01, 0x01]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid SOCKS5 username or password",
                ));
            }
            stream.write_all(&[0x01, 0x00]).await?;
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_validation_rejects_partial_and_oversized() {
        assert_eq!(
            Socks5Auth::from_credentials(None, None).unwrap(),
            Socks5Auth::None
        );
        assert!(Socks5Auth::from_credentials(Some("u".into()), None).is_err());
        assert!(Socks5Auth::from_credentials(None, Some("p".into())).is_err());
        assert!(Socks5Auth::from_credentials(Some("".into()), Some("p".into())).is_err());
        assert!(Socks5Auth::from_credentials(Some("u".into()), Some("".into())).is_err());
        assert!(Socks5Auth::from_credentials(Some("a".repeat(256)), Some("p".into())).is_err());
        assert!(Socks5Auth::from_credentials(Some("u".into()), Some("b".repeat(256))).is_err());
        assert_eq!(
            Socks5Auth::from_credentials(Some("alice".into()), Some("s3cr3t".into())).unwrap(),
            Socks5Auth::UserPass {
                username: "alice".into(),
                password: "s3cr3t".into(),
            }
        );
    }

    #[tokio::test]
    async fn no_auth_handshake_ipv4_and_ipv6() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            accept_socks5_connect_with_auth(&mut server, &Socks5Auth::None).await
        });

        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        // CONNECT [::1]:443
        let mut req = vec![0x05, 0x01, 0x00, 0x04];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        let target = srv.await.unwrap().unwrap();
        assert_eq!(target, "[::1]:443");
    }

    #[tokio::test]
    async fn rfc1929_auth_success() {
        let auth = Socks5Auth::UserPass {
            username: "alice".into(),
            password: "secret".into(),
        };
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv =
            tokio::spawn(async move { accept_socks5_connect_with_auth(&mut server, &auth).await });

        client.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x02]);

        let mut sub = vec![0x01, 5];
        sub.extend_from_slice(b"alice");
        sub.push(6);
        sub.extend_from_slice(b"secret");
        client.write_all(&sub).await.unwrap();

        let mut auth_reply = [0u8; 2];
        client.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&8080u16.to_be_bytes());
        client.write_all(&req).await.unwrap();

        let target = srv.await.unwrap().unwrap();
        assert_eq!(target, "127.0.0.1:8080");
    }

    #[tokio::test]
    async fn rfc1929_auth_rejects_wrong_password_and_wrong_username() {
        for (u, p) in [("alice", "wrong"), ("bob", "secret")] {
            let auth = Socks5Auth::UserPass {
                username: "alice".into(),
                password: "secret".into(),
            };
            let (mut client, mut server) = tokio::io::duplex(256);
            let srv =
                tokio::spawn(
                    async move { accept_socks5_connect_with_auth(&mut server, &auth).await },
                );

            client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut method_reply = [0u8; 2];
            client.read_exact(&mut method_reply).await.unwrap();
            assert_eq!(method_reply, [0x05, 0x02]);

            let mut sub = vec![0x01, u.len() as u8];
            sub.extend_from_slice(u.as_bytes());
            sub.push(p.len() as u8);
            sub.extend_from_slice(p.as_bytes());
            client.write_all(&sub).await.unwrap();

            let mut auth_reply = [0u8; 2];
            client.read_exact(&mut auth_reply).await.unwrap();
            assert_eq!(auth_reply, [0x01, 0x01]);

            let err = srv.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[tokio::test]
    async fn rfc1929_auth_rejects_no_auth_only_client_with_0xff() {
        let auth = Socks5Auth::UserPass {
            username: "alice".into(),
            password: "secret".into(),
        };
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv =
            tokio::spawn(async move { accept_socks5_connect_with_auth(&mut server, &auth).await });

        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0xFF]);

        let err = srv.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn rfc1929_auth_rejects_invalid_subnegotiation_version() {
        let auth = Socks5Auth::UserPass {
            username: "alice".into(),
            password: "secret".into(),
        };
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv =
            tokio::spawn(async move { accept_socks5_connect_with_auth(&mut server, &auth).await });

        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method_reply = [0u8; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x02]);

        client.write_all(&[0x02, 0x01]).await.unwrap();
        let mut auth_reply = [0u8; 2];
        client.read_exact(&mut auth_reply).await.unwrap();
        assert_eq!(auth_reply, [0x01, 0x01]);

        let err = srv.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
