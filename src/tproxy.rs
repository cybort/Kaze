//! Transparent TCP proxy helpers (Linux TPROXY and REDIRECT SO_ORIGINAL_DST).
//!
//! Cross-platform: address formatting, `DIAL` target validation, self-loop protection,
//! and `sockaddr_in` / `sockaddr_in6` decoding compile and are unit-tested on all platforms.
//! Kernel transparent socket operations require Linux and return `io::ErrorKind::Unsupported`
//! on other operating systems.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use tokio::net::{TcpListener, TcpStream};

/// Format a `SocketAddr` for Kaze's `DIAL<host:port>` stream command.
/// IPv4 formats as `a.b.c.d:port`, IPv6 formats as `[addr]:port`.
pub fn format_dial_target(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

fn reject_link_local_ipv6(ip: Ipv6Addr) -> Result<(), String> {
    if ip.is_unicast_link_local() {
        Err("link-local IPv6 DIAL targets are unsupported because scope IDs are host-local".into())
    } else {
        Ok(())
    }
}

/// Validate and normalize a `DIAL<host:port>` target string (IPv4, bracketed IPv6, or domain).
pub fn parse_dial_target(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid DIAL target: empty or contains control/whitespace".into());
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip_str, port_str) = rest
            .split_once("]:")
            .ok_or_else(|| "invalid IPv6 DIAL target: expected [addr]:port".to_string())?;
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| "invalid IPv6 address in DIAL target".to_string())?;
        reject_link_local_ipv6(ip)?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in DIAL target".to_string())?;
        if port == 0 {
            return Err("DIAL target port must be non-zero".into());
        }
        return Ok(format!("[{ip}]:{port}"));
    }

    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| "invalid DIAL target: missing :port".to_string())?;
    if host.is_empty() || host.contains('[') || host.contains(']') || host.contains(':') {
        return Err("invalid host in DIAL target (IPv6 must use [addr]:port)".into());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid port in DIAL target".to_string())?;
    if port == 0 {
        return Err("DIAL target port must be non-zero".into());
    }
    Ok(format!("{host}:{port}"))
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn local_unicast_ips() -> Vec<IpAddr> {
    let mut ips = Vec::new();
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() {
                    let family = i32::from((*ifa.ifa_addr).sa_family);
                    if family == libc::AF_INET {
                        let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        ips.push(IpAddr::V4(Ipv4Addr::from(
                            addr.sin_addr.s_addr.to_ne_bytes(),
                        )));
                    } else if family == libc::AF_INET6 {
                        let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        ips.push(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)));
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    ips
}

fn is_local_ip(ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    ip.is_loopback()
        || local_unicast_ips()
            .into_iter()
            .any(|local| canonical_ip(local) == ip)
}

/// Detect whether `orig_dst` points back to the transparent proxy's own listener,
/// which would otherwise cause an infinite forwarding loop.
pub fn is_self_loop(orig_dst: SocketAddr, listen_addr: SocketAddr) -> bool {
    if orig_dst.port() != listen_addr.port() {
        return false;
    }
    let dst_ip = canonical_ip(orig_dst.ip());
    let listen_ip = canonical_ip(listen_addr.ip());
    if dst_ip == listen_ip {
        return true;
    }
    listen_addr.ip().is_unspecified() && is_local_ip(dst_ip)
}

fn reject_unsupported_transparent_dst(dst: SocketAddr) -> io::Result<()> {
    if let SocketAddr::V6(v6) = dst {
        if v6.ip().is_unicast_link_local() || v6.scope_id() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing link-local or scoped IPv6 transparent target {dst}"),
            ));
        }
    }
    Ok(())
}

/// Decode a POSIX/Linux `sockaddr_in` byte buffer (16 bytes) into a `SocketAddr::V4`.
pub fn decode_sockaddr_in(buf: &[u8]) -> io::Result<SocketAddr> {
    if buf.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sockaddr_in buffer too short",
        ));
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family as i32 != AF_INET_NUM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected sockaddr_in family {family}"),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
    Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

/// Decode a POSIX/Linux `sockaddr_in6` byte buffer (28 bytes) into a `SocketAddr::V6`.
pub fn decode_sockaddr_in6(buf: &[u8]) -> io::Result<SocketAddr> {
    if buf.len() < 28 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sockaddr_in6 buffer too short",
        ));
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    if family as i32 != AF_INET6_NUM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected sockaddr_in6 family {family}"),
        ));
    }
    let port = u16::from_be_bytes([buf[2], buf[3]]);
    let flowinfo = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&buf[8..24]);
    let scope_id = u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]);
    Ok(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(octets),
        port,
        flowinfo,
        scope_id,
    )))
}

#[cfg(unix)]
const AF_INET_NUM: i32 = libc::AF_INET;
#[cfg(unix)]
const AF_INET6_NUM: i32 = libc::AF_INET6;
#[cfg(not(unix))]
const AF_INET_NUM: i32 = 2;
#[cfg(not(unix))]
const AF_INET6_NUM: i32 = 10;

/// Extract the original destination from an accepted TPROXY TCP stream.
/// Under Linux TPROXY, the kernel preserves the intercepted original destination
/// in `getsockname` (`stream.local_addr()`).
pub fn tproxy_original_dst(stream: &TcpStream, listen_addr: SocketAddr) -> io::Result<SocketAddr> {
    let dst = stream.local_addr()?;
    if is_self_loop(dst, listen_addr) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing self-loop TPROXY target {dst}"),
        ));
    }
    reject_unsupported_transparent_dst(dst)?;
    Ok(dst)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const IP_TRANSPARENT: libc::c_int = 19;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    /// Bind a Linux TCP listener with `SO_REUSEADDR` and `IP_TRANSPARENT` / `IPV6_TRANSPARENT`.
    pub async fn bind_tproxy_listener(addr: &str) -> io::Result<TcpListener> {
        let sock_addr: SocketAddr =
            tokio::net::lookup_host(addr).await?.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "no address resolved")
            })?;

        let domain = match sock_addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let fd = owned.as_raw_fd();

        let one: libc::c_int = 1;
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let (level, optname) = match sock_addr {
            SocketAddr::V4(_) => (libc::SOL_IP, IP_TRANSPARENT),
            SocketAddr::V6(_) => (libc::SOL_IPV6, IPV6_TRANSPARENT),
        };
        let ret = unsafe {
            libc::setsockopt(
                fd,
                level,
                optname,
                (&one as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        // For dual-stack [::] listeners, best-effort enable IPv4 IP_TRANSPARENT too.
        if let SocketAddr::V6(v6) = sock_addr {
            if v6.ip().is_unspecified() {
                let _ = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_IP,
                        IP_TRANSPARENT,
                        (&one as *const libc::c_int).cast(),
                        mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
            }
        }

        let bind_ret = match sock_addr {
            SocketAddr::V4(v4) => {
                let mut raw: libc::sockaddr_in = unsafe { mem::zeroed() };
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = v4.port().to_be();
                raw.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                unsafe {
                    libc::bind(
                        fd,
                        (&raw as *const libc::sockaddr_in).cast(),
                        mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let mut raw: libc::sockaddr_in6 = unsafe { mem::zeroed() };
                raw.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                raw.sin6_port = v6.port().to_be();
                raw.sin6_flowinfo = v6.flowinfo();
                raw.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                raw.sin6_scope_id = v6.scope_id();
                unsafe {
                    libc::bind(
                        fd,
                        (&raw as *const libc::sockaddr_in6).cast(),
                        mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if bind_ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let listen_ret = unsafe { libc::listen(fd, 1024) };
        if listen_ret < 0 {
            return Err(io::Error::last_os_error());
        }

        let std_listener: std::net::TcpListener = owned.into();
        TcpListener::from_std(std_listener)
    }

    /// Bind a standard TCP listener for Linux REDIRECT (`SO_ORIGINAL_DST`) mode.
    pub async fn bind_redir_listener(addr: &str) -> io::Result<TcpListener> {
        TcpListener::bind(addr).await
    }

    /// Query `SO_ORIGINAL_DST` (IPv4) or `IP6T_SO_ORIGINAL_DST` (IPv6) on an accepted
    /// TCP stream redirected via iptables/nftables REDIRECT, with self-loop protection.
    pub fn get_original_dst(stream: &TcpStream, listen_addr: SocketAddr) -> io::Result<SocketAddr> {
        let fd = stream.as_raw_fd();
        let local = stream.local_addr()?;

        let dst = match local {
            SocketAddr::V4(_) => query_so_original_dst_v4(fd)?,
            SocketAddr::V6(_) => match query_so_original_dst_v6(fd) {
                Ok(addr) => addr,
                Err(_) => query_so_original_dst_v4(fd)?,
            },
        };

        if is_self_loop(dst, listen_addr) || dst == local {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing self-loop REDIRECT target {dst}"),
            ));
        }
        reject_unsupported_transparent_dst(dst)?;
        Ok(dst)
    }

    fn query_so_original_dst_v4(fd: libc::c_int) -> io::Result<SocketAddr> {
        let mut buf = [0u8; mem::size_of::<libc::sockaddr_in>()];
        let mut len = buf.len() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        decode_sockaddr_in(&buf[..len as usize])
    }

    fn query_so_original_dst_v6(fd: libc::c_int) -> io::Result<SocketAddr> {
        let mut buf = [0u8; mem::size_of::<libc::sockaddr_in6>()];
        let mut len = buf.len() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        decode_sockaddr_in6(&buf[..len as usize])
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    pub async fn bind_tproxy_listener(_addr: &str) -> io::Result<TcpListener> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TPROXY transparent proxy (--tproxy) is only supported on Linux",
        ))
    }

    pub async fn bind_redir_listener(_addr: &str) -> io::Result<TcpListener> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "REDIRECT SO_ORIGINAL_DST transparent proxy (--redir) is only supported on Linux",
        ))
    }

    pub fn get_original_dst(
        _stream: &TcpStream,
        _listen_addr: SocketAddr,
    ) -> io::Result<SocketAddr> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "REDIRECT SO_ORIGINAL_DST transparent proxy (--redir) is only supported on Linux",
        ))
    }
}

pub use platform::{bind_redir_listener, bind_tproxy_listener, get_original_dst};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_target_format_and_parse_ipv4_ipv6_domain() {
        let v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let v4_str = format_dial_target(v4);
        assert_eq!(v4_str, "192.0.2.10:443");
        assert_eq!(parse_dial_target(&v4_str).unwrap(), "192.0.2.10:443");

        let v6: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
        let v6_str = format_dial_target(v6);
        assert_eq!(v6_str, "[2001:db8::1]:8443");
        assert_eq!(parse_dial_target(&v6_str).unwrap(), "[2001:db8::1]:8443");

        let v6_loop: SocketAddr = "[::1]:443".parse().unwrap();
        assert_eq!(format_dial_target(v6_loop), "[::1]:443");
        assert_eq!(parse_dial_target("[::1]:443").unwrap(), "[::1]:443");

        assert_eq!(
            parse_dial_target("example.com:443").unwrap(),
            "example.com:443"
        );

        assert!(parse_dial_target("").is_err());
        assert!(parse_dial_target("example.com:0").is_err());
        assert!(parse_dial_target("::1:443").is_err());
        assert!(parse_dial_target("[::1]:0").is_err());
        assert!(parse_dial_target("bad host:80").is_err());
        assert!(parse_dial_target("[fe80::1]:443").is_err());
    }

    #[test]
    fn decode_sockaddr_in_and_in6_roundtrip() {
        let mut raw_v4 = [0u8; 16];
        raw_v4[0..2].copy_from_slice(&(AF_INET_NUM as u16).to_ne_bytes());
        raw_v4[2..4].copy_from_slice(&443u16.to_be_bytes());
        raw_v4[4..8].copy_from_slice(&[203, 0, 113, 42]);
        let decoded_v4 = decode_sockaddr_in(&raw_v4).unwrap();
        assert_eq!(
            decoded_v4,
            "203.0.113.42:443".parse::<SocketAddr>().unwrap()
        );
        assert!(decode_sockaddr_in(&raw_v4[..4]).is_err());

        let mut raw_v6 = [0u8; 28];
        raw_v6[0..2].copy_from_slice(&(AF_INET6_NUM as u16).to_ne_bytes());
        raw_v6[2..4].copy_from_slice(&8443u16.to_be_bytes());
        let ip6: Ipv6Addr = "2001:db8::cafe".parse().unwrap();
        raw_v6[8..24].copy_from_slice(&ip6.octets());
        let decoded_v6 = decode_sockaddr_in6(&raw_v6).unwrap();
        assert_eq!(
            decoded_v6,
            "[2001:db8::cafe]:8443".parse::<SocketAddr>().unwrap()
        );
        assert!(decode_sockaddr_in6(&raw_v6[..16]).is_err());
    }

    #[test]
    fn self_loop_detection_blocks_own_listener() {
        let listen_v4: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        assert!(is_self_loop("127.0.0.1:12345".parse().unwrap(), listen_v4));
        assert!(!is_self_loop("127.0.0.1:443".parse().unwrap(), listen_v4));
        assert!(!is_self_loop("192.0.2.1:12345".parse().unwrap(), listen_v4));

        let listen_any_v4: SocketAddr = "0.0.0.0:12345".parse().unwrap();
        assert!(is_self_loop(
            "127.0.0.1:12345".parse().unwrap(),
            listen_any_v4
        ));
        assert!(is_self_loop(
            "[::ffff:127.0.0.1]:12345".parse().unwrap(),
            listen_any_v4
        ));
        assert!(!is_self_loop(
            "192.0.2.1:12345".parse().unwrap(),
            listen_any_v4
        ));

        let listen_any_v6: SocketAddr = "[::]:12345".parse().unwrap();
        assert!(is_self_loop("[::1]:12345".parse().unwrap(), listen_any_v6));
        assert!(is_self_loop(
            "127.0.0.1:12345".parse().unwrap(),
            listen_any_v6
        ));
        assert!(!is_self_loop(
            "[2001:db8::1]:12345".parse().unwrap(),
            listen_any_v6
        ));

        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        let dst = SocketAddr::new(ip, 12345);
                        assert!(
                            is_self_loop(dst, listen_any_v4),
                            "direct connection to local interface {dst} must be a self-loop"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn tproxy_original_dst_extracts_and_blocks_self_loop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(listen_addr);
        let (server_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (accepted, _) = server_res.unwrap();
        let _client = client_res.unwrap();

        // Direct connection to listener's own address must be rejected as self-loop.
        let err = tproxy_original_dst(&accepted, listen_addr).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // When listener address differs (as in TPROXY where kernel binds a foreign dst),
        // tproxy_original_dst returns the socket's local_addr.
        let different_listener: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let dst = tproxy_original_dst(&accepted, different_listener).unwrap();
        assert_eq!(dst, listen_addr);
    }

    #[tokio::test]
    async fn non_nat_socket_so_original_dst_returns_error_without_panic() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(listen_addr);
        let (server_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (accepted, _) = server_res.unwrap();
        let _client = client_res.unwrap();

        // On a plain non-NAT socket, SO_ORIGINAL_DST must return an error cleanly (no panic).
        let res = get_original_dst(&accepted, listen_addr);
        assert!(res.is_err());
    }
}
