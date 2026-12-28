//! Outbound interface binding for tunnel, dial, and fallback sockets.

use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

static OUTBOUND_INTERFACE: OnceLock<String> = OnceLock::new();

/// Record the process-wide outbound interface after CLI validation.
pub fn set_outbound_interface(name: Option<String>) -> Result<(), String> {
    if let Some(name) = name {
        if OUTBOUND_INTERFACE.set(name).is_err() {
            return Err("outbound interface already configured".into());
        }
    }
    Ok(())
}

pub fn outbound_interface() -> Option<&'static str> {
    OUTBOUND_INTERFACE.get().map(String::as_str)
}

/// Validate `--outbound-interface` / `--outbound-ip` before sockets are opened.
pub fn validate_outbound(
    interface: Option<&str>,
    outbound_ip: Option<IpAddr>,
) -> Result<Option<String>, String> {
    let Some(raw) = interface.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 64 || raw.contains('\0') || raw.contains('/') || raw.contains('\\') {
        return Err(format!(
            "invalid --outbound-interface {raw:?}: expected a network interface name"
        ));
    }
    let index = iface_index(raw)?;
    if index == 0 {
        return Err(format!(
            "--outbound-interface {raw}: interface does not exist"
        ));
    }
    if let Some(ip) = outbound_ip {
        let addrs = iface_addrs(raw)?;
        if !addrs.is_empty() && !addrs.contains(&ip) {
            return Err(format!(
                "--outbound-interface {raw} conflicts with --outbound-ip {ip}: address is not assigned to that interface"
            ));
        }
    }
    Ok(Some(raw.to_string()))
}

pub fn iface_index(name: &str) -> Result<u32, String> {
    iface_index_impl(name)
}

pub fn iface_addrs(name: &str) -> Result<Vec<IpAddr>, String> {
    iface_addrs_impl(name)
}

/// Bind an already-created socket to the configured outbound interface.
pub fn bind_socket(sock: &socket2::Socket, ipv6: bool) -> Result<(), String> {
    let Some(name) = outbound_interface() else {
        return Ok(());
    };
    bind_socket_to_iface(sock, name, ipv6)
}

pub fn bind_udp_std(sock: &std::net::UdpSocket) -> Result<(), String> {
    let ipv6 = sock
        .local_addr()
        .map_err(|e| format!("udp local addr: {e}"))?
        .is_ipv6();
    let s = socket2::SockRef::from(sock);
    bind_socket_ref(&s, ipv6)
}

pub fn bind_tcp_std(sock: &std::net::TcpStream) -> Result<(), String> {
    let ipv6 = sock
        .local_addr()
        .map_err(|e| format!("tcp local addr: {e}"))?
        .is_ipv6();
    let s = socket2::SockRef::from(sock);
    bind_socket_ref(&s, ipv6)
}

pub fn bind_std_udp(sock: &std::net::UdpSocket) -> Result<(), String> {
    let ipv6 = sock
        .local_addr()
        .map_err(|e| format!("udp local addr: {e}"))?
        .is_ipv6();
    let s = socket2::SockRef::from(sock);
    bind_socket_ref(&s, ipv6)
}

fn bind_socket_ref(sock: &socket2::SockRef<'_>, ipv6: bool) -> Result<(), String> {
    let Some(name) = outbound_interface() else {
        return Ok(());
    };
    bind_socket_to_iface_ref(sock, name, ipv6)
}

pub async fn bind_udp_tokio(sock: &tokio::net::UdpSocket) -> Result<(), String> {
    bind_tokio_udp(sock)
}

pub async fn connect_tcp_bound(remote: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if remote.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    bind_tcp_socket(&socket, remote.is_ipv6())?;
    socket.connect(remote).await
}

pub fn bind_tcp_socket(socket: &tokio::net::TcpSocket, ipv6: bool) -> std::io::Result<()> {
    let Some(name) = outbound_interface() else {
        return Ok(());
    };
    bind_socket_to_iface_tokio(socket, name, ipv6).map_err(|e| std::io::Error::other(e))
}

pub async fn bind_udp_socket(local: SocketAddr) -> Result<tokio::net::UdpSocket, String> {
    let sock = tokio::net::UdpSocket::bind(local)
        .await
        .map_err(|e| format!("bind {local}: {e}"))?;
    bind_tokio_udp(&sock)?;
    Ok(sock)
}

pub fn bind_tokio_udp(sock: &tokio::net::UdpSocket) -> Result<(), String> {
    let Some(name) = outbound_interface() else {
        return Ok(());
    };
    let ipv6 = sock
        .local_addr()
        .map_err(|e| format!("udp local addr: {e}"))?
        .is_ipv6();
    bind_tokio_udp_iface(sock, name, ipv6)
}

pub fn bind_raw_fd(fd: i32, ipv6: bool) -> Result<(), String> {
    let Some(name) = outbound_interface() else {
        return Ok(());
    };
    bind_raw_fd_iface(fd, name, ipv6)
}

#[cfg(unix)]
fn bind_tokio_udp_iface(
    sock: &tokio::net::UdpSocket,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    bind_raw_fd_iface(sock.as_raw_fd(), name, ipv6)
}

#[cfg(windows)]
fn bind_tokio_udp_iface(
    sock: &tokio::net::UdpSocket,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    bind_raw_socket_iface(sock.as_raw_socket() as usize, name, ipv6)
}

#[cfg(unix)]
fn bind_socket_to_iface(sock: &socket2::Socket, name: &str, ipv6: bool) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    bind_raw_fd_iface(sock.as_raw_fd(), name, ipv6)
}

#[cfg(windows)]
fn bind_socket_to_iface(sock: &socket2::Socket, name: &str, ipv6: bool) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    bind_raw_socket_iface(sock.as_raw_socket() as usize, name, ipv6)
}

#[cfg(unix)]
fn bind_socket_to_iface_ref(
    sock: &socket2::SockRef<'_>,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    bind_raw_fd_iface(sock.as_raw_fd(), name, ipv6)
}

#[cfg(windows)]
fn bind_socket_to_iface_ref(
    sock: &socket2::SockRef<'_>,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    bind_raw_socket_iface(sock.as_raw_socket() as usize, name, ipv6)
}

#[cfg(unix)]
fn bind_socket_to_iface_tokio(
    sock: &tokio::net::TcpSocket,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    bind_raw_fd_iface(sock.as_raw_fd(), name, ipv6)
}

#[cfg(windows)]
fn bind_socket_to_iface_tokio(
    sock: &tokio::net::TcpSocket,
    name: &str,
    ipv6: bool,
) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    bind_raw_socket_iface(sock.as_raw_socket() as usize, name, ipv6)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn iface_index_impl(name: &str) -> Result<u32, String> {
    let c = std::ffi::CString::new(name)
        .map_err(|_| format!("invalid --outbound-interface {name:?}"))?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        Err(format!(
            "--outbound-interface {name}: interface does not exist"
        ))
    } else {
        Ok(idx)
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn iface_index_impl(name: &str) -> Result<u32, String> {
    let c = std::ffi::CString::new(name)
        .map_err(|_| format!("invalid --outbound-interface {name:?}"))?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        Err(format!(
            "--outbound-interface {name}: interface does not exist"
        ))
    } else {
        Ok(idx)
    }
}

#[cfg(windows)]
fn iface_index_impl(name: &str) -> Result<u32, String> {
    windows_iface_index(name)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    windows
)))]
fn iface_index_impl(name: &str) -> Result<u32, String> {
    Err(format!(
        "--outbound-interface {name} is not supported on this platform"
    ))
}

#[cfg(unix)]
fn iface_addrs_impl(name: &str) -> Result<Vec<IpAddr>, String> {
    unix_iface_addrs(name)
}

#[cfg(windows)]
fn iface_addrs_impl(name: &str) -> Result<Vec<IpAddr>, String> {
    windows_iface_addrs(name)
}

#[cfg(not(any(unix, windows)))]
fn iface_addrs_impl(_name: &str) -> Result<Vec<IpAddr>, String> {
    Ok(Vec::new())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_raw_fd_iface(fd: i32, name: &str, _ipv6: bool) -> Result<(), String> {
    let bytes = name.as_bytes();
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr() as *const _,
            bytes.len() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(bind_iface_error(name, std::io::Error::last_os_error()))
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn bind_raw_fd_iface(fd: i32, name: &str, ipv6: bool) -> Result<(), String> {
    let idx = iface_index(name)?;
    let (level, opt) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &idx as *const _ as *const _,
            std::mem::size_of_val(&idx) as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(bind_iface_error(name, std::io::Error::last_os_error()))
    }
}

#[cfg(windows)]
fn bind_raw_fd_iface(_fd: i32, name: &str, _ipv6: bool) -> Result<(), String> {
    Err(format!(
        "--outbound-interface {name}: raw fd bind is not used on Windows"
    ))
}

#[cfg(not(any(unix, windows)))]
fn bind_raw_fd_iface(_fd: i32, name: &str, _ipv6: bool) -> Result<(), String> {
    Err(format!(
        "--outbound-interface {name} is not supported on this platform"
    ))
}

#[cfg(windows)]
fn bind_raw_socket_iface(sock: usize, name: &str, ipv6: bool) -> Result<(), String> {
    windows_bind_iface(sock, name, ipv6)
}

fn bind_iface_error(name: &str, err: std::io::Error) -> String {
    match err.raw_os_error() {
        Some(code) if code == libc_perm() => format!(
            "--outbound-interface {name}: permission denied ({err}); binding a socket to a device typically requires CAP_NET_RAW / root on Linux"
        ),
        _ => format!("--outbound-interface {name}: {err}"),
    }
}

fn libc_perm() -> i32 {
    #[cfg(unix)]
    {
        libc::EPERM
    }
    #[cfg(not(unix))]
    {
        1
    }
}

#[cfg(unix)]
fn unix_iface_addrs(name: &str) -> Result<Vec<IpAddr>, String> {
    let _ = iface_index(name)?;
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Err(format!(
            "--outbound-interface {name}: getifaddrs failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut out = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let ifname = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
            if ifname.to_bytes() == name.as_bytes() {
                let sa = unsafe { &*ifa.ifa_addr };
                match sa.sa_family as i32 {
                    libc::AF_INET => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        out.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            sin.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        out.push(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    Ok(out)
}

#[cfg(windows)]
fn windows_iface_index(name: &str) -> Result<u32, String> {
    if let Ok(idx) = name.parse::<u32>() {
        if idx > 0 {
            return Ok(idx);
        }
    }
    for (idx, alias) in windows_adapters()? {
        if alias.eq_ignore_ascii_case(name) {
            return Ok(idx);
        }
    }
    Err(format!(
        "--outbound-interface {name}: interface does not exist"
    ))
}

#[cfg(windows)]
fn windows_iface_addrs(name: &str) -> Result<Vec<IpAddr>, String> {
    let want = windows_iface_index(name)?;
    windows_addrs_for_index(want)
}

#[cfg(windows)]
fn windows_bind_iface(sock: usize, name: &str, ipv6: bool) -> Result<(), String> {
    let idx = windows_iface_index(name)?;
    // IP_UNICAST_IF expects the index in network byte order; IPV6_UNICAST_IF uses host order.
    let value = if ipv6 { idx } else { idx.to_be() };
    let (level, opt) = if ipv6 {
        (
            windows_sys::Win32::Networking::WinSock::IPPROTO_IPV6,
            windows_sys::Win32::Networking::WinSock::IPV6_UNICAST_IF,
        )
    } else {
        (
            windows_sys::Win32::Networking::WinSock::IPPROTO_IP,
            windows_sys::Win32::Networking::WinSock::IP_UNICAST_IF,
        )
    };
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::setsockopt(
            sock as _,
            level,
            opt,
            &value as *const _ as *const _,
            std::mem::size_of_val(&value) as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "--outbound-interface {name}: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(windows)]
fn windows_adapters() -> Result<Vec<(u32, String)>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if ret == 111 {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
    }
    if ret != 0 {
        return Err(format!("GetAdaptersAddresses failed: {ret}"));
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        let idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let mut name = String::new();
        if !adapter.FriendlyName.is_null() {
            let mut units = Vec::new();
            let mut p = adapter.FriendlyName;
            unsafe {
                while *p != 0 {
                    units.push(*p);
                    p = p.add(1);
                }
            }
            name = String::from_utf16_lossy(&units);
        }
        if name.is_empty() && !adapter.AdapterName.is_null() {
            let c = unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName as *const i8) };
            name = c.to_string_lossy().into_owned();
        }
        out.push((idx, name));
        cur = adapter.Next;
    }
    Ok(out)
}

#[cfg(windows)]
fn windows_addrs_for_index(want: u32) -> Result<Vec<IpAddr>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    let mut ret = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        )
    };
    if ret == 111 {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
    }
    if ret != 0 {
        return Err(format!("GetAdaptersAddresses failed: {ret}"));
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        let idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        if idx == want {
            let mut ua = adapter.FirstUnicastAddress;
            while !ua.is_null() {
                let addr = unsafe { &*ua };
                if !addr.Address.lpSockaddr.is_null() {
                    let sa = unsafe { &*addr.Address.lpSockaddr };
                    if sa.sa_family == AF_INET as u16 {
                        let sin = unsafe { &*(addr.Address.lpSockaddr as *const SOCKADDR_IN) };
                        let raw = unsafe { sin.sin_addr.S_un.S_addr };
                        out.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(raw))));
                    } else if sa.sa_family == AF_INET6 as u16 {
                        let sin6 = unsafe { &*(addr.Address.lpSockaddr as *const SOCKADDR_IN6) };
                        let bytes = unsafe { sin6.sin6_addr.u.Byte };
                        out.push(IpAddr::V6(std::net::Ipv6Addr::from(bytes)));
                    }
                }
                ua = addr.Next;
            }
        }
        cur = adapter.Next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_interface_and_bad_names() {
        let err = validate_outbound(Some("kaze-no-such-iface0"), None).unwrap_err();
        assert!(
            err.contains("does not exist") || err.contains("not supported"),
            "{err}"
        );
        assert!(validate_outbound(Some("bad/name"), None).is_err());
        assert!(validate_outbound(Some(""), None).unwrap().is_none());
        assert!(validate_outbound(None, None).unwrap().is_none());
    }

    #[test]
    fn loopback_interface_exists_on_unix() {
        #[cfg(target_os = "linux")]
        {
            let idx = iface_index("lo").expect("lo");
            assert!(idx > 0);
            let addrs = iface_addrs("lo").unwrap();
            assert!(addrs.iter().any(|ip| ip.is_loopback()));
            validate_outbound(Some("lo"), Some("127.0.0.1".parse().unwrap())).unwrap();
            let conflict =
                validate_outbound(Some("lo"), Some("192.0.2.1".parse().unwrap())).unwrap_err();
            assert!(conflict.contains("conflicts"), "{conflict}");
        }
        #[cfg(target_os = "macos")]
        {
            let idx = iface_index("lo0").expect("lo0");
            assert!(idx > 0);
        }
    }
}
