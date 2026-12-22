//! Comprehensive integration tests verifying all 7 architectural constraints of Kaze v2.

use std::collections::BTreeMap;

use kaze::config::{FecHarqConfig, KazeConfig};
use kaze::control::PathMemoryStore;
use kaze::fec::ReedSolomonCodec;
use kaze::mtu::{MtuBudget, PadOrSplit, SizeBlackholeProber};
use kaze::session::KazeSession;
use kaze::wire::cap;

fn test_psk() -> Vec<u8> {
    (0u8..32)
        .map(|i| i.wrapping_mul(7).wrapping_add(13))
        .collect()
}

fn make_pair() -> (KazeSession, KazeSession) {
    make_pair_caps(cap::ALL_V1)
}
fn make_pair_caps(caps: u32) -> (KazeSession, KazeSession) {
    let cfg = KazeConfig::new(test_psk()).unwrap();
    let mut client = KazeSession::new(true, cfg.clone(), None, caps, false, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), caps, false, None);
    client.attach_carrier("udp-0".into(), "udp".into());
    server.attach_carrier("udp-0".into(), "udp".into());

    // 4-way handshake: INIT -> RESP -> FINISH -> READY
    client.send_hello("udp-0", 10.0);
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        server.on_packet(&pkt, &pid, 10.01);
    }
    while let Some((pid, pkt)) = server.outbox.pop_front() {
        client.on_packet(&pkt, &pid, 10.02);
    }
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        server.on_packet(&pkt, &pid, 10.03);
    }
    while let Some((pid, pkt)) = server.outbox.pop_front() {
        client.on_packet(&pkt, &pid, 10.04);
    }
    assert!(client.handshake_complete, "client handshake must complete");
    assert!(server.handshake_complete, "server handshake must complete");
    (client, server)
}

#[test]
fn test_1_reliability_stratification_datagram_vs_stream() {
    let (mut client, mut server) = make_pair();

    // Send 10 datagrams, drop #3 -> DatagramBearer MUST NOT retransmit, delivers others immediately
    for i in 0..10u32 {
        let payload = format!("dgram-{i}");
        assert!(client.send_datagram(payload.as_bytes(), 11.0 + i as f64 * 0.01, None));
    }
    let mut idx = 0usize;
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        idx += 1;
        if idx == 3 {
            continue;
        }
        server.on_packet(&pkt, &pid, 11.05 + idx as f64 * 0.005);
    }
    server.tick_ms(11.30);
    assert!(
        server.delivered_datagrams.len() >= 8,
        "datagrams should deliver without HoL blocking (got {})",
        server.delivered_datagrams.len()
    );
    assert_eq!(
        client.metrics.stream_retransmits, 0,
        "datagram loss must never trigger stream ARQ"
    );

    // Send stream data across 2 chunks, drop first chunk -> StreamBearer MUST retransmit and deliver in order
    assert!(client.send_stream(1, b"hello-", 12.0));
    assert!(client.send_stream(1, b"world!", 12.01));
    let mut dropped_first = false;
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        if !dropped_first {
            dropped_first = true;
            continue;
        }
        server.on_packet(&pkt, &pid, 12.02);
    }
    // Flush server SACK and deliver back to client
    server.tick_ms(12.03);
    while let Some((pid, pkt)) = server.outbox.pop_front() {
        client.on_packet(&pkt, &pid, 12.04);
    }
    // Advance past stall_timeout_s so client retransmits dropped segment
    client.tick_ms(13.50);
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        server.on_packet(&pkt, &pid, 13.52);
    }
    server.tick_ms(13.55);
    let delivered: Vec<u8> = server
        .delivered_stream_data
        .get(&1)
        .map(|q| q.iter().copied().collect())
        .unwrap_or_default();
    assert_eq!(delivered, b"hello-world!");
    assert!(client.metrics.stream_retransmits >= 1);
}

#[test]
fn test_2_fec_rs_recovery_and_policer_rollback() {
    // Verify RS-FEC (k=4, m=2) recovers any 2 lost data shards (0-based parity indices 0, 1 -> shard indices 4, 5)
    let shards: Vec<Vec<u8>> = (0..4)
        .map(|i| (0..64).map(|j| ((i * 31 + j * 17) & 0xFF) as u8).collect())
        .collect();
    let parities = ReedSolomonCodec::encode_parity(&shards, &[0, 1]);
    assert_eq!(parities.len(), 2);

    let mut received: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    // Lose shard 0 and shard 2; keep shards 1, 3, and parity 4 (p_idx=0), 5 (p_idx=1)
    received.insert(1, shards[1].clone());
    received.insert(3, shards[3].clone());
    received.insert(4, parities[&0].clone());
    received.insert(5, parities[&1].clone());

    let recovered = ReedSolomonCodec::decode(4, &received).expect("RS decode must succeed");
    assert_eq!(recovered[0], shards[0]);
    assert_eq!(recovered[2], shards[2]);

    // Verify FEC rollback under policer (goodput drops after tier upgrade -> rolls back)
    let mut cfg = KazeConfig::new(test_psk()).unwrap();
    cfg.fec = FecHarqConfig {
        initial_tier: 0,
        ..FecHarqConfig::default()
    };
    let mut sess = KazeSession::new(true, cfg, None, cap::ALL_V1, false, None);
    let ((_k1, m1), policer1) = sess
        .fec_ctrl
        .evaluate(100.0, 0.15, 2.0, 0.90, &mut sess.metrics);
    assert!(
        m1 > 0 && !policer1,
        "FEC should upgrade tier on random loss"
    );
    let ((_k2, m2), policer2) = sess
        .fec_ctrl
        .evaluate(103.0, 0.25, 2.0, 0.40, &mut sess.metrics);
    assert_eq!(m2, 0, "FEC must roll back when goodput drops after upgrade");
    assert!(policer2, "rollback should emit policer congestion signal");
    assert!(
        sess.metrics
            .loop_triggers
            .get("fec:rollback_policer")
            .copied()
            .unwrap_or(0)
            >= 1
    );
}

#[test]
fn test_3_multipath_pinning_and_per_path_telemetry() {
    let (mut client, mut server) = make_pair();
    client.attach_carrier("udp-1".into(), "udp".into());
    server.attach_carrier("udp-1".into(), "udp".into());

    client
        .path_mgr
        .record_rtt("udp-0", 20.0, &mut client.metrics);
    client
        .path_mgr
        .record_rtt("udp-1", 150.0, &mut client.metrics);

    let p1 = client
        .path_mgr
        .select_pinned_path(None, &mut client.metrics);
    let p2 = client
        .path_mgr
        .select_pinned_path(p1.as_deref(), &mut client.metrics);
    assert_eq!(p1.as_deref(), Some("udp-0"));
    assert_eq!(
        p2.as_deref(),
        Some("udp-0"),
        "stream must stay pinned to best path"
    );

    let alt = client
        .path_mgr
        .alternate_path_for_stall("udp-0", &mut client.metrics);
    assert_eq!(alt, "udp-1");
    assert_ne!(
        client.metrics.paths["udp-0"].srtt_ms,
        client.metrics.paths["udp-1"].srtt_ms
    );
}

#[test]
fn test_4_mtu_budget_and_blackhole_probing() {
    let budget = MtuBudget::compute("udp", 1420, 20, 64).unwrap();
    assert!(budget.max_inner_payload_bytes() > 1100);
    assert!(budget.max_inner_payload_bytes() < 1420);

    let mut prober = SizeBlackholeProber::new(true, 12, 0.2, Some(42));
    prober.add_blackhole_range(900, 1100);
    assert!(prober.is_blackholed(1000));
    assert!(!prober.is_blackholed(700));

    let advice = prober.advise_padding_or_split(920, &budget);
    assert!(
        !matches!(advice, PadOrSplit::Pass),
        "blackholed packet size must receive Pad or Split advice"
    );
}

#[test]
fn test_5_make_before_break_migration() {
    let (mut client, mut server) = make_pair();
    client.attach_carrier("tls".into(), "tcp_tls".into());
    server.attach_carrier("tls".into(), "tcp_tls".into());

    let old_epoch = client.epoch;
    let new_epoch = client
        .initiate_migration("tls", 20.0)
        .expect("migrate init");
    assert_eq!(new_epoch, old_epoch + 1);

    for _ in 0..4 {
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            server.on_packet(&pkt, &pid, 20.05);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            client.on_packet(&pkt, &pid, 20.10);
        }
    }
    assert_eq!(client.epoch, new_epoch);
    assert_eq!(server.epoch, new_epoch);

    assert!(client.send_datagram(b"post-migration-ok", 20.20, Some("tls")));
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        server.on_packet(&pkt, &pid, 20.25);
    }
    assert_eq!(
        server.delivered_datagrams.pop_front().as_deref(),
        Some(&b"post-migration-ok"[..])
    );
}

#[test]
fn test_6_careful_resume_and_dirty_cache_guard() {
    let cfg = KazeConfig::new(test_psk()).unwrap();
    let mut sess = KazeSession::new(true, cfg, None, cap::ALL_V1, false, None);
    sess.attach_carrier("udp-0".into(), "udp".into());
    sess.path_mgr.record_rtt("udp-0", 30.0, &mut sess.metrics);

    let fp1 =
        PathMemoryStore::compute_fingerprint("wlan0", "192.168.1.10", "192.168.1.1", "1.2.3.4");
    let fp2 = PathMemoryStore::compute_fingerprint("rmnet0", "10.0.0.5", "10.0.0.1", "5.6.7.8");

    sess.save_path_memory("srv:9000", &fp1, 100.0);

    assert!(sess.apply_careful_resume("srv:9000", &fp1, 120.0).is_some());
    assert!(sess.apply_careful_resume("srv:9000", &fp2, 125.0).is_none());
    assert!(sess.apply_careful_resume("srv:9000", &fp1, 900.0).is_none());
}

#[test]
fn test_7_observability_prometheus_and_json() {
    let (client, _) = make_pair();
    let prom = client.metrics.prometheus_text();
    assert!(prom.contains("kaze_wire_amplification_ratio"));
    assert!(prom.contains("kaze_bearers_datagrams_delivered"));
    let snap = client.metrics.snapshot_json();
    assert!(snap.get("paths").is_some());
}

#[test]
fn high_rtt_no_spurious_retries() {
    let (mut a, mut b) = make_pair();
    for _ in 0..100 {
        assert!(a.send_stream(1, b"x", 11.0));
    }
    while let Some((pid, pkt)) = a.outbox.pop_front() {
        assert!(b.on_packet(&pkt, &pid, 11.06));
    }
    a.tick_ms(11.10);
    while let Some((pid, pkt)) = b.outbox.pop_front() {
        assert!(a.on_packet(&pkt, &pid, 11.12));
    }
    assert_eq!(a.streams[&1].acked, 100);
    assert_eq!(a.metrics.stream_retransmits, 0);
    assert_eq!(a.path_mgr.paths["udp-0"].loss_rate, 0.0);
}

#[test]
fn authentication_and_replay() {
    let (mut a, mut b) = make_pair();
    let mut wrong = KazeSession::new(
        true,
        KazeConfig::new(vec![42; 32]).unwrap(),
        None,
        cap::ALL_V1,
        false,
        None,
    );
    let mut fresh = KazeSession::new(
        false,
        KazeConfig::new(test_psk()).unwrap(),
        None,
        cap::ALL_V1,
        false,
        None,
    );
    fresh.attach_carrier("udp-0".into(), "udp".into());
    assert!(!fresh.on_packet(&wrong.build_handshake_init().unwrap(), "udp-0", 11.0));
    assert!(!fresh.handshake_complete);
    assert!(a.send_datagram(b"once", 11.0, None));
    let (pid, pkt) = a.outbox.pop_front().unwrap();
    for n in 0..pkt.len() {
        assert!(!b.on_packet(&pkt[..n], &pid, 11.1));
    }
    assert!(b.on_packet(&pkt, &pid, 11.1));
    assert!(!b.on_packet(&pkt, &pid, 11.2));
    assert_eq!(b.delivered_datagrams.len(), 1);
}

#[test]
fn sidecar_round_trip() {
    let (mut a, mut b) = make_pair();
    for peer in [&mut a, &mut b] {
        peer.cfg.carrier.allow_faketcp = true;
        peer.attach_carrier("fake".into(), "faketcp".into());
    }
    for (time, kind) in [(11.0, "faketcp"), (60.0, "udp")] {
        assert!(a.tick_10sec(time, true).is_none());
        assert_eq!(a.tick_10sec(time + 13.0, true).as_deref(), Some(kind));
        for _ in 0..3 {
            while let Some((pid, pkt)) = a.outbox.pop_front() {
                assert!(b.on_packet(&pkt, &pid, time + 13.1));
            }
            while let Some((pid, pkt)) = b.outbox.pop_front() {
                assert!(a.on_packet(&pkt, &pid, time + 13.2));
            }
        }
        assert_eq!(b.carrier_mgr.active_carrier, kind);
        assert_eq!(a.epoch, b.epoch);
    }
}

#[test]
fn stripes_recover_before_retransmission() {
    for n in [64, 128, 256] {
        let (mut c, mut s) = make_pair_caps(cap::ALL);
        c.cfg.fec.stripe_size = n;
        c.path_mgr.paths.get_mut("udp-0").unwrap().loss_rate = 0.08;
        let mut expected = Vec::new();
        for i in 0..n {
            let chunk = vec![i as u8; 32 + i % 45];
            expected.extend_from_slice(&chunk);
            assert!(c.send_stream(1, &chunk, 11.0), "send {i}");
        }
        assert!(c.outbox.len() > n + 2);
        for (pid, pkt) in c.outbox.drain(..).skip(3).rev() {
            assert!(s.on_packet(&pkt, &pid, 11.02));
        }
        assert_eq!(
            s.delivered_stream_data[&1]
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(c.metrics.stream_retransmits, 0);
    }
}

#[test]
fn opposite_direction_outages() {
    let (mut c, mut s) = make_pair_caps(cap::ALL);
    for x in [&mut c, &mut s] {
        x.attach_carrier("udp-1".into(), "udp".into());
    }
    for i in 0..18 {
        let now = 11. + 0.26 * i as f64;
        c.tick_ms(now);
        s.tick_ms(now);
        for (pid, pkt) in c.outbox.drain(..) {
            if i < 4 || pid == "udp-1" {
                s.on_packet(&pkt, &pid, now + 0.01);
            }
        }
        for (pid, pkt) in s.outbox.drain(..) {
            if i < 4 || pid == "udp-0" {
                c.on_packet(&pkt, &pid, now + 0.02);
            }
        }
    }
    assert_eq!(c.path_mgr.best_path().unwrap().path_id, "udp-1");
    assert_eq!(s.path_mgr.best_path().unwrap().path_id, "udp-0");
}

#[test]
fn short_stripe_flush_and_insufficient_parity() {
    for drops in [1, 2] {
        let (mut c, mut s) = make_pair_caps(cap::ALL);
        for i in 0..4 {
            assert!(c.send_stream(1, &[i], 11.0));
        }
        assert_eq!(c.outbox.len(), 4);
        c.tick_ms(11.02);
        for (pid, pkt) in c.outbox.drain(..).skip(drops) {
            s.on_packet(&pkt, &pid, 11.03);
        }
        let got = s
            .delivered_stream_data
            .get(&1)
            .map(|d| d.len())
            .unwrap_or(0);
        assert_eq!(got, if drops == 1 { 4 } else { 0 });
        if drops == 2 {
            for (pid, pkt) in s.outbox.drain(..) {
                c.on_packet(&pkt, &pid, 11.04);
            }
            c.tick_ms(12.5);
            for (pid, pkt) in c.outbox.drain(..) {
                s.on_packet(&pkt, &pid, 12.51);
            }
            assert_eq!(s.delivered_stream_data[&1].len(), 4);
            assert!(c.metrics.stream_retransmits > 0);
        }
    }
}

#[test]
fn stripe_zero_loss_still_emits_one_repair_per_lane() {
    let (mut c, mut s) = make_pair_caps(cap::ALL);
    c.cfg.fec.stripe_size = 64;
    c.path_mgr.paths.get_mut("udp-0").unwrap().loss_rate = 0.0;
    c.path_mgr.paths.get_mut("udp-0").unwrap().probe_loss = 0.0;
    for i in 0..64 {
        assert!(c.send_stream(1, &[i as u8], 11.0));
    }
    let repairs = c
        .outbox
        .iter()
        .filter(|(_, pkt)| pkt.len() > 3 && pkt[3] == kaze::wire::MsgType::StreamRepair as u8)
        .count();
    assert_eq!(repairs, 1, "0% loss keeps a one-packet repair floor");
    for (pid, pkt) in c.outbox.drain(..).skip(1) {
        s.on_packet(&pkt, &pid, 11.02);
    }
    assert_eq!(s.delivered_stream_data[&1].len(), 64);
}

#[test]
fn vector_backend_is_reported() {
    let name = kaze::vector::backend();
    assert!(matches!(name, "avx512bw" | "avx2" | "neon" | "scalar"));
}

#[test]
fn cli_no_stream_rejects_tcp_listeners_and_partial_socks5_auth() {
    use std::process::Command;

    let exe = env!("CARGO_BIN_EXE_kaze");
    let psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Client --no-stream / -stream=false / KAZE_STREAM=0 with TCP listeners must fail fast.
    for extra in [
        vec!["--no-stream", "--listen", "127.0.0.1:0"],
        vec!["-no-stream", "--socks5", "127.0.0.1:0"],
        vec!["-stream=false", "--tproxy", "127.0.0.1:0"],
        vec!["--stream=false", "--redir", "127.0.0.1:0"],
    ] {
        let out = Command::new(exe)
            .env("KAZE_PSK", psk)
            .args(["client", "--server", "127.0.0.1:9"])
            .args(&extra)
            .output()
            .expect("spawn kaze client");
        assert!(!out.status.success(), "expected failure for {extra:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--stream"),
            "expected --stream hint for {extra:?}, got: {stderr}"
        );
    }

    let env_out = Command::new(exe)
        .env("KAZE_PSK", psk)
        .env("KAZE_STREAM", "0")
        .args([
            "client",
            "--server",
            "127.0.0.1:9",
            "--listen",
            "127.0.0.1:0",
        ])
        .output()
        .expect("spawn kaze client with KAZE_STREAM=0");
    assert!(!env_out.status.success());
    assert!(String::from_utf8_lossy(&env_out.stderr).contains("--stream"));

    // Half-configured SOCKS5 credentials must fail fast without silent downgrade.
    for extra in [
        vec!["--socks5", "127.0.0.1:0", "--socks5-user", "alice"],
        vec!["--socks5", "127.0.0.1:0", "--socks5-pass", "secret"],
    ] {
        let out = Command::new(exe)
            .env("KAZE_PSK", psk)
            .args(["client", "--server", "127.0.0.1:9"])
            .args(&extra)
            .output()
            .expect("spawn kaze client");
        assert!(!out.status.success(), "expected failure for {extra:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--socks5-user") && stderr.contains("--socks5-pass"),
            "expected auth hint for {extra:?}, got: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_does_not_panic_on_non_utf8_cert_path() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::process::Command;

    let exe = env!("CARGO_BIN_EXE_kaze");
    let path = OsString::from_vec(b"/tmp/kaze-missing-cert-\xff.pem".to_vec());
    let out = Command::new(exe)
        .env(
            "KAZE_PSK",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .arg("server")
        .arg("--bind")
        .arg("127.0.0.1:0")
        .arg("--cert")
        .arg(&path)
        .arg("--key")
        .arg(&path)
        .output()
        .expect("spawn kaze server with non-utf8 cert path");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "non-UTF-8 --cert path must not panic: {stderr}"
    );
    assert!(
        out.status.code().is_some(),
        "non-UTF-8 --cert path must exit normally: {:?}",
        out.status
    );
}

#[test]
fn e2e_socks5_rfc1929_auth_and_server_no_stream_rejection() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn free_udp_addr() -> String {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().to_string()
    }
    fn free_tcp_addr() -> String {
        let s = TcpListener::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().to_string()
    }
    fn connect_retry(addr: &str) -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match TcpStream::connect(addr) {
                Ok(s) => {
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                    return s;
                }
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => panic!("failed to connect to {addr}: {e}"),
            }
        }
    }

    // Start local echo target
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = echo_listener.accept() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let exe = env!("CARGO_BIN_EXE_kaze");
    let psk = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    // Part 1: RFC 1929 authenticated SOCKS5 end-to-end
    {
        let srv_addr = free_udp_addr();
        let socks_addr = free_tcp_addr();

        let _srv = ChildGuard(
            Command::new(exe)
                .env("KAZE_PSK", psk)
                .args(["server", "--bind", &srv_addr, "--allow-dial"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(300));
        let _cli = ChildGuard(
            Command::new(exe)
                .env("KAZE_PSK", psk)
                .args([
                    "client",
                    "--server",
                    &srv_addr,
                    "--paths",
                    "1",
                    "--socks5",
                    &socks_addr,
                    "--socks5-user",
                    "alice",
                    "--socks5-pass",
                    "s3cr3t",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );

        // 1a. No-auth client must be rejected with [0x05, 0xFF]
        {
            let mut s = connect_retry(&socks_addr);
            s.write_all(&[0x05, 0x01, 0x00]).unwrap();
            let mut reply = [0u8; 2];
            s.read_exact(&mut reply).unwrap();
            assert_eq!(reply, [0x05, 0xFF]);
        }

        // 1b. Wrong password must be rejected with [0x01, 0x01]
        {
            let mut s = connect_retry(&socks_addr);
            s.write_all(&[0x05, 0x01, 0x02]).unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut sub = vec![0x01, 5];
            sub.extend_from_slice(b"alice");
            sub.push(5);
            sub.extend_from_slice(b"wrong");
            s.write_all(&sub).unwrap();
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).unwrap();
            assert_eq!(ar, [0x01, 0x01]);
        }

        // 1c. Valid credentials must complete CONNECT and relay payload + half-close
        {
            let mut s = connect_retry(&socks_addr);
            s.write_all(&[0x05, 0x02, 0x00, 0x02]).unwrap();
            let mut m = [0u8; 2];
            s.read_exact(&mut m).unwrap();
            assert_eq!(m, [0x05, 0x02]);

            let mut sub = vec![0x01, 5];
            sub.extend_from_slice(b"alice");
            sub.push(6);
            sub.extend_from_slice(b"s3cr3t");
            s.write_all(&sub).unwrap();
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).unwrap();
            assert_eq!(ar, [0x01, 0x00]);

            let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            req.extend_from_slice(&echo_port.to_be_bytes());
            s.write_all(&req).unwrap();
            let mut rep = [0u8; 10];
            s.read_exact(&mut rep).unwrap();
            assert_eq!(rep[0], 0x05);
            assert_eq!(rep[1], 0x00);

            let payload = b"hello authenticated socks5 over kaze!";
            s.write_all(payload).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap();
            assert_eq!(got, payload);
        }
    }

    // Part 2: Server --no-stream rejects DIAL while allowing datagram --bench
    {
        let srv_addr = free_udp_addr();
        let socks_addr = free_tcp_addr();

        let _srv = ChildGuard(
            Command::new(exe)
                .env("KAZE_PSK", psk)
                .args(["server", "--bind", &srv_addr, "--allow-dial", "--no-stream"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        std::thread::sleep(Duration::from_millis(300));
        let _cli = ChildGuard(
            Command::new(exe)
                .env("KAZE_PSK", psk)
                .args([
                    "client",
                    "--server",
                    &srv_addr,
                    "--paths",
                    "1",
                    "--socks5",
                    &socks_addr,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );

        let mut s = connect_retry(&socks_addr);
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).unwrap();
        assert_eq!(m, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(
            rep[1], 0x02,
            "server --no-stream must reject DIAL with status 2"
        );

        // Datagram --bench still succeeds on the --no-stream server
        let bench_out = Command::new(exe)
            .env("KAZE_PSK", psk)
            .args([
                "client",
                "--server",
                &srv_addr,
                "--no-stream",
                "--bench",
                "--seconds",
                "1",
                "--mbps",
                "2",
            ])
            .output()
            .unwrap();
        assert!(
            bench_out.status.success(),
            "datagram bench failed on --no-stream server: {}",
            String::from_utf8_lossy(&bench_out.stderr)
        );
    }
}
