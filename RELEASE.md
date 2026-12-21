Kaze v2.0.0 is the first Rust CLI release. The Python v0.2.0 reference implementation remains in the source tree.

- UDP multipath, TLS 1.3, fixed TCP forwarding, SOCKS5 CONNECT and Linux TUN.
- Explicit opt-in for dynamic dialing, bounded stream admission and backpressure retries, authenticated session admission and handshake expiry.
- Fixed-target TCP interoperability tested in both directions with Python. FakeTCP is implemented in-tree for Linux and Windows, with an optional userspace path for unprivileged tests.
- Experimental software. The archives are unsigned. Verify each download against SHA256SUMS before use. See README.md inside the archive for setup and limitations.
