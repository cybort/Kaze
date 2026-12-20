//! Linux native TUN device (/dev/net/tun, IFF_TUN | IFF_NO_PI) with async Tokio I/O.
//! Carries IPv4/IPv6 packets over Kaze's DatagramBearer (zero ARQ, RS-FEC + 1-shot HARQ) so inner
//! TCP never suffers TCP-over-TCP retransmission resonance and real-time UDP never stalls.

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
    use std::process::Command;
    use tokio::io::unix::AsyncFd;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    pub struct TunDevice {
        pub name: String,
        async_fd: AsyncFd<OwnedFd>,
    }

    impl TunDevice {
        pub fn open(name: &str, cidr: Option<&str>, mtu: usize) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")?;
            let fd = file.as_raw_fd();

            let mut ifr = IfReq {
                ifr_name: [0u8; libc::IFNAMSIZ],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0u8; 22],
            };
            let cname = CString::new(name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tun name"))?;
            let bytes = cname.as_bytes_with_nul();
            if bytes.len() > libc::IFNAMSIZ {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN interface name too long",
                ));
            }
            ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);

            let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }

            // Set O_NONBLOCK for Tokio AsyncFd
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let actual_name = {
                let end = ifr
                    .ifr_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(libc::IFNAMSIZ);
                String::from_utf8_lossy(&ifr.ifr_name[..end]).to_string()
            };

            // Configure link MTU & optional IP CIDR via `ip` utility
            if !Command::new("ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    &actual_name,
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ])
                .status()?
                .success()
            {
                return Err(io::Error::other("failed to configure TUN using ip"));
            }
            if let Some(addr) = cidr {
                if !Command::new("ip")
                    .args(["addr", "replace", addr, "dev", &actual_name])
                    .status()?
                    .success()
                {
                    return Err(io::Error::other("failed to configure TUN using ip"));
                }
            }

            let owned: OwnedFd = file.into();
            #[allow(deprecated)]
            let async_fd = AsyncFd::new(owned)?;
            Ok(Self {
                name: actual_name,
                async_fd,
            })
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.async_fd.readable().await?;
                match guard.try_io(|inner| read_fd(inner.as_raw_fd(), buf)) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            }
        }

        pub async fn send(&self, pkt: &[u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.async_fd.writable().await?;
                match guard.try_io(|inner| write_fd(inner.as_raw_fd(), pkt)) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            }
        }
    }

    fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::TunDevice;

// Keep the proxy and benchmark portable without pretending to create a TUN.
#[cfg(not(target_os = "linux"))]
pub struct TunDevice {
    pub name: String,
}

#[cfg(not(target_os = "linux"))]
impl TunDevice {
    fn unsupported<T>() -> std::io::Result<T> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TUN requires Linux",
        ))
    }
    pub fn open(_: &str, _: Option<&str>, _: usize) -> std::io::Result<Self> {
        Self::unsupported()
    }
    pub async fn recv(&self, _: &mut [u8]) -> std::io::Result<usize> {
        Self::unsupported()
    }
    pub async fn send(&self, _: &[u8]) -> std::io::Result<usize> {
        Self::unsupported()
    }
}
