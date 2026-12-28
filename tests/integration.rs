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
fn text_obfs_kaze_session_end_to_end_and_wrong_psk_isolation() {
    use kaze::obfs::{Direction, TextObfsCodec, TextPeerState};

    let psk = vec![0x9du8; 32];
    let wrong_psk = vec![0x42u8; 32];

    let cfg_c = KazeConfig::new(psk.clone()).unwrap();
    let cfg_s = KazeConfig::new(psk.clone()).unwrap();
    let mut client = KazeSession::new(true, cfg_c, None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg_s, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("udp-0".into(), "udp".into());
    server.attach_carrier("udp-0".into(), "udp".into());

    let codec_c = TextObfsCodec::from_kaze_psk(&psk);
    let codec_s = TextObfsCodec::from_kaze_psk(&psk);
    let wrong_codec = TextObfsCodec::from_kaze_psk(&wrong_psk);

    let mut c_state = TextPeerState::new();
    let mut s_state = TextPeerState::new();
    let mut wire_packets = 0usize;

    let pump_text = |from: &mut KazeSession,
                     to: &mut KazeSession,
                     dir: Direction,
                     tx_codec: &TextObfsCodec,
                     rx_codec: &TextObfsCodec,
                     tx_st: &mut TextPeerState,
                     rx_st: &mut TextPeerState,
                     now: f64,
                     wire_count: &mut usize| {
        while let Some((pid, pkt)) = from.outbox.pop_front() {
            let wire = tx_st.seal(tx_codec, dir, &pkt).expect("text seal");
            *wire_count += 1;
            // Every packet on the wire must be pure lowercase English prose with no KZ magic header
            assert!(wire.iter().all(|b| b.is_ascii_lowercase() || *b == b' '));
            assert!(!wire.starts_with(b"KZ"));

            // Wrong PSK must never authenticate, and honey decrypt must never panic
            let mut tmp_wrong = TextPeerState::new();
            assert!(tmp_wrong.open(&wrong_codec, dir, &wire).is_none());
            let hv = wrong_codec.open_honey(dir, 1, &wire);
            assert!(hv.format_valid);

            let plain = rx_st
                .open(rx_codec, dir, &wire)
                .expect("text open with matching PSK");
            assert_eq!(plain, pkt);
            to.on_packet(&plain, &pid, now);
        }
    };

    let mut now = 100.0;
    client.send_hello("udp-0", now);
    for _ in 0..6 {
        now += 0.02;
        pump_text(
            &mut client,
            &mut server,
            Direction::ClientToServer,
            &codec_c,
            &codec_s,
            &mut c_state,
            &mut s_state,
            now,
            &mut wire_packets,
        );
        pump_text(
            &mut server,
            &mut client,
            Direction::ServerToClient,
            &codec_s,
            &codec_c,
            &mut s_state,
            &mut c_state,
            now,
            &mut wire_packets,
        );
    }
    assert!(client.handshake_complete);
    assert!(server.handshake_complete);

    // Bidirectional datagram + ordered stream delivery over text-obfs wire
    let dgram = b"kaze-text-obfs-datagram-payload".to_vec();
    assert!(client.send_datagram(&dgram, now, None));
    assert!(client.send_stream(1, b"hello stream over lexis text mode", now));
    now += 0.02;
    pump_text(
        &mut client,
        &mut server,
        Direction::ClientToServer,
        &codec_c,
        &codec_s,
        &mut c_state,
        &mut s_state,
        now,
        &mut wire_packets,
    );
    assert_eq!(server.delivered_datagrams.pop_front().unwrap(), dgram);
    let mut stream_bytes = Vec::new();
    while let Some(b) = server
        .delivered_stream_data
        .get_mut(&1)
        .and_then(|q| q.pop_front())
    {
        stream_bytes.push(b);
    }
    assert_eq!(stream_bytes, b"hello stream over lexis text mode");
    assert!(wire_packets >= 5);
}

#[test]
fn random_obfs_kaze_session_end_to_end_and_wrong_psk_isolation() {
    use kaze::obfs::{
        Direction, RandomObfsCodec, RandomPeerState, RANDOM_MIN_WIRE, RANDOM_PAD_MAX,
    };

    let psk = vec![0x3cu8; 32];
    let wrong_psk = vec![0x42u8; 32];

    let cfg_c = KazeConfig::new(psk.clone()).unwrap();
    let cfg_s = KazeConfig::new(psk.clone()).unwrap();
    let mut client = KazeSession::new(true, cfg_c, None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg_s, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("udp-0".into(), "udp".into());
    server.attach_carrier("udp-0".into(), "udp".into());

    let codec_c = RandomObfsCodec::from_kaze_psk(&psk);
    let codec_s = RandomObfsCodec::from_kaze_psk(&psk);
    let wrong_codec = RandomObfsCodec::from_kaze_psk(&wrong_psk);

    let mut c_state = RandomPeerState::new();
    let mut s_state = RandomPeerState::new();
    let mut wire_packets = 0usize;

    let pump_random = |from: &mut KazeSession,
                       to: &mut KazeSession,
                       dir: Direction,
                       tx_st: &mut RandomPeerState,
                       rx_st: &mut RandomPeerState,
                       now: f64,
                       wire_count: &mut usize| {
        while let Some((pid, pkt)) = from.outbox.pop_front() {
            let (tx_codec, rx_codec) = if dir == Direction::ClientToServer {
                (&codec_c, &codec_s)
            } else {
                (&codec_s, &codec_c)
            };
            let wire = tx_st.seal(tx_codec, dir, &pkt).expect("random seal");
            *wire_count += 1;
            // No plaintext Kaze header on the wire; length carries random padding.
            assert!(!wire.starts_with(b"KZ"));
            assert!(wire.len() >= RANDOM_MIN_WIRE + pkt.len());
            assert!(wire.len() <= RANDOM_MIN_WIRE + pkt.len() + RANDOM_PAD_MAX);
            assert!(!wire.windows(pkt.len()).any(|w| w == pkt.as_slice()));

            // Wrong PSK and reflected direction are silently rejected.
            let mut tmp_wrong = RandomPeerState::new();
            assert!(tmp_wrong.open(&wrong_codec, dir, &wire).is_none());
            let opposite = if dir == Direction::ClientToServer {
                Direction::ServerToClient
            } else {
                Direction::ClientToServer
            };
            assert!(rx_codec.open_raw(opposite, &wire).is_none());

            let plain = rx_st
                .open(rx_codec, dir, &wire)
                .expect("random open with matching PSK");
            assert_eq!(plain, pkt);
            // Replay of the same datagram is dropped.
            assert!(rx_st.open(rx_codec, dir, &wire).is_none());
            to.on_packet(&plain, &pid, now);
        }
    };

    let mut now = 100.0;
    client.send_hello("udp-0", now);
    for _ in 0..6 {
        now += 0.02;
        pump_random(
            &mut client,
            &mut server,
            Direction::ClientToServer,
            &mut c_state,
            &mut s_state,
            now,
            &mut wire_packets,
        );
        pump_random(
            &mut server,
            &mut client,
            Direction::ServerToClient,
            &mut s_state,
            &mut c_state,
            now,
            &mut wire_packets,
        );
    }
    assert!(client.handshake_complete);
    assert!(server.handshake_complete);

    let dgram = b"kaze-random-obfs-datagram-payload".to_vec();
    assert!(client.send_datagram(&dgram, now, None));
    assert!(client.send_stream(1, b"hello stream over random obfs mode", now));
    now += 0.02;
    pump_random(
        &mut client,
        &mut server,
        Direction::ClientToServer,
        &mut c_state,
        &mut s_state,
        now,
        &mut wire_packets,
    );
    assert_eq!(server.delivered_datagrams.pop_front().unwrap(), dgram);
    let mut stream_bytes = Vec::new();
    while let Some(b) = server
        .delivered_stream_data
        .get_mut(&1)
        .and_then(|q| q.pop_front())
    {
        stream_bytes.push(b);
    }
    assert_eq!(stream_bytes, b"hello stream over random obfs mode");
    assert!(wire_packets >= 5);
}

#[test]
fn obfs_mtu_budget_keeps_outer_frames_inside_path_pmtu() {
    use kaze::obfs::{
        obfs_mtu_reserve, udp_payload_budget, Direction, ObfsMode, RandomObfsCodec, TextObfsCodec,
    };

    let psk = vec![0x51u8; 32];
    let mut cfg = KazeConfig::new(psk.clone()).unwrap();
    let budget = udp_payload_budget(cfg.mtu.outer_pmtu, cfg.mtu.ip_header_bytes);
    cfg.mtu.obfs_reserve_bytes = obfs_mtu_reserve(ObfsMode::Text, &psk, budget);
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("udp-0".into(), "udp".into());
    server.attach_carrier("udp-0".into(), "udp".into());
    assert!(
        client.mtu_budget.max_inner_payload_bytes() < 400,
        "text mode must shrink inner payload, got {}",
        client.mtu_budget.max_inner_payload_bytes()
    );

    let mut text = TextObfsCodec::from_kaze_psk(&psk);
    text.set_max_wire(budget);
    client.send_hello("udp-0", 1.0);
    while let Some((_, pkt)) = client.outbox.pop_front() {
        let wire = text
            .seal(Direction::ClientToServer, 1, &pkt)
            .expect("handshake fits budget");
        assert!(wire.len() <= budget, "handshake wire {}", wire.len());
        server.on_packet(&pkt, "udp-0", 1.01);
    }

    let mut cfg_r = KazeConfig::new(psk.clone()).unwrap();
    cfg_r.mtu.obfs_reserve_bytes = obfs_mtu_reserve(ObfsMode::Random, &psk, budget);
    let client_r = KazeSession::new(true, cfg_r, None, cap::ALL, true, None);
    let mut random = RandomObfsCodec::from_kaze_psk(&psk);
    random.set_max_wire(budget);
    let inner = client_r.mtu_budget.max_outer_datagram();
    let wire = random
        .seal(Direction::ClientToServer, 1, &vec![3u8; inner.min(800)])
        .unwrap();
    assert!(wire.len() <= budget);
}

#[test]
fn wire_budget_charges_obfs_expansion_bytes() {
    use kaze::control::WireBudget;
    let mut budget = WireBudget::new(1_000_000, 1_000_000, 50_000, 100_000);
    assert!(budget.try_consume(1000, 1.0));
    let before = budget.tokens_bytes();
    budget.consume_or_debt(2500, 1.0);
    assert!(budget.tokens_bytes() < before);
    assert!((before - budget.tokens_bytes() - 2500.0).abs() < 1.0);

    let cfg = KazeConfig::new(test_psk()).unwrap();
    let mut session = KazeSession::new(true, cfg, None, cap::ALL, true, None);
    let tokens = session.wire_budget.tokens_bytes();
    session.charge_obfs_expansion(100, 450, 2.0);
    assert!((tokens - session.wire_budget.tokens_bytes() - 350.0).abs() < 1.0);
    assert!(session.metrics.wire_bytes_sent >= 350);
}

#[test]
fn sidecar_obfs_session_roundtrip_text_and_random() {
    use kaze::obfs::{
        Direction, ObfsPeerId, RandomPeerState, ServerRandomObfs, ServerTextObfs, TextObfsCodec,
        TextPeerState,
    };

    let psk = vec![0x62u8; 32];
    let cfg = KazeConfig::new(psk.clone()).unwrap();
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("fake-0".into(), "faketcp".into());
    server.attach_carrier("fake-0".into(), "faketcp".into());

    let codec = TextObfsCodec::from_kaze_psk(&psk);
    let mut c_tx = TextPeerState::new();
    let mut s_rx = ServerTextObfs::new(&psk);
    let peer = ObfsPeerId::Path("fake-0".into());

    let mut c_rx = TextPeerState::new();
    client.send_hello("fake-0", 10.0);
    for step in 0..6 {
        let now = 10.0 + step as f64 * 0.02;
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            let wire = c_tx.seal(&codec, Direction::ClientToServer, &pkt).unwrap();
            let plain = s_rx.open(peer.clone(), &wire).unwrap();
            server.on_packet(&plain, &pid, now);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            let wire = s_rx.seal(peer.clone(), &pkt).unwrap();
            let plain = c_rx.open(&codec, Direction::ServerToClient, &wire).unwrap();
            client.on_packet(&plain, &pid, now);
        }
    }
    assert!(client.handshake_complete && server.handshake_complete);
    assert!(client.send_stream(1, b"sidecar text payload", 10.2));
    while let Some((pid, pkt)) = client.outbox.pop_front() {
        let wire = c_tx.seal(&codec, Direction::ClientToServer, &pkt).unwrap();
        let plain = s_rx.open(peer.clone(), &wire).unwrap();
        server.on_packet(&plain, &pid, 10.21);
    }
    let mut got = Vec::new();
    while let Some(b) = server
        .delivered_stream_data
        .get_mut(&1)
        .and_then(|q| q.pop_front())
    {
        got.push(b);
    }
    assert_eq!(got, b"sidecar text payload");

    // Random sidecar path
    let cfg = KazeConfig::new(psk.clone()).unwrap();
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("fake-0".into(), "faketcp".into());
    server.attach_carrier("fake-0".into(), "faketcp".into());
    let mut s_rand = ServerRandomObfs::new(&psk);
    let rc = kaze::obfs::RandomObfsCodec::from_kaze_psk(&psk);
    let mut c_rtx = RandomPeerState::new();
    let mut c_rrx = RandomPeerState::new();
    client.send_hello("fake-0", 20.0);
    for step in 0..6 {
        let now = 20.0 + step as f64 * 0.02;
        while let Some((pid, pkt)) = client.outbox.pop_front() {
            let wire = c_rtx.seal(&rc, Direction::ClientToServer, &pkt).unwrap();
            let plain = s_rand.open(peer.clone(), &wire).unwrap();
            s_rand.bind_session(peer.clone(), client.session_id);
            server.on_packet(&plain, &pid, now);
        }
        while let Some((pid, pkt)) = server.outbox.pop_front() {
            let wire = s_rand.seal(peer.clone(), client.session_id, &pkt).unwrap();
            let plain = c_rrx.open(&rc, Direction::ServerToClient, &wire).unwrap();
            client.on_packet(&plain, &pid, now);
        }
    }
    assert!(client.handshake_complete && server.handshake_complete);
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

#[test]
fn incremental_stripe_repair_uses_fresh_rows_and_negotiates() {
    for caps in [cap::ALL, cap::ALL & !cap::STRIPE_HARQ] {
        let (mut c, mut s) = make_pair_caps(caps);
        c.cfg.fec.stripe_size = 64;
        for i in 0..64 {
            assert!(c.send_stream(1, &[i; 600], 11.0))
        }
        // The initial row cannot cover three losses.
        for (pid, p) in c.outbox.drain(..).skip(3) {
            assert!(s.on_packet(&p, &pid, 11.01));
        }
        s.tick_ms(11.10);
        s.tick_ms(11.11);
        for (pid, p) in s.outbox.drain(..) {
            c.on_packet(&p, &pid, 11.12);
        }
        for (pid, p) in c.outbox.drain(..) {
            s.on_packet(&p, &pid, 11.13);
        }
        if caps == cap::ALL {
            assert_eq!(s.metrics.harq_requests_sent, 1);
            assert_eq!(c.metrics.harq_repairs_sent, 2);
            assert_eq!(c.metrics.stream_retransmits, 0);
            let expected: Vec<_> = (0..64).flat_map(|i| [i; 600]).collect();
            assert_eq!(
                s.delivered_stream_data[&1]
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                expected
            );
        } else {
            assert_eq!(s.metrics.harq_requests_sent, 0);
        }
    }
}

#[test]
fn bulk_ack_coalescing_and_interactive_path() {
    use kaze::wire::{MsgType, SessionHeader};
    let (mut c, mut s) = make_pair_caps(cap::ALL);
    for x in [&mut c, &mut s] {
        x.attach_carrier("udp-1".into(), "udp".into());
    }
    for i in 0..80 {
        let now = 11. + i as f64 * 0.001;
        assert!(c.send_stream(1, &[3; 1024], now));
        for (pid, pkt) in c.outbox.drain(..) {
            assert!(s.on_packet(&pkt, &pid, now));
        }
    }
    let acks = s
        .outbox
        .iter()
        .filter(|(_, p)| SessionHeader::unpack(p).unwrap().msg_type == MsgType::StreamAck)
        .count();
    assert_eq!(acks, 23);
    for x in [&mut c, &mut s] {
        assert!(x.send_stream(2, b"OPEN", 11.08));
        assert_eq!(x.streams[&2].pinned_path_id.as_deref(), Some("udp-1"));
        assert!(x.send_stream(3, b"OPEN", 11.31));
        assert_eq!(x.streams[&3].pinned_path_id.as_deref(), Some("udp-0"));
    }
}

#[test]
fn faketcp_peer_mss_and_blackhole_clamp_update_session_mtu_budget() {
    let mut cfg = KazeConfig::new(vec![0x33u8; 32]).unwrap();
    cfg.carrier.allow_faketcp = true;
    let mut sess = KazeSession::new(true, cfg, Some(0x9999), cap::ALL, true, None);
    sess.attach_carrier("fake-0".into(), "faketcp".into());
    sess.activate("fake-0");
    assert_eq!(sess.mtu_budget.outer_pmtu, 1450);

    // Passive peer MSS of 1300B tightens outer PMTU to 1300 + 20 (IPv4) + 20 (TCP) = 1340B
    sess.observe_peer_mss(1300);
    assert_eq!(sess.peer_mss, Some(1300));
    assert_eq!(sess.mtu_budget.outer_pmtu, 1340);

    // Re-activating carrier preserves learned peer MSS constraint
    sess.activate("fake-0");
    assert_eq!(sess.mtu_budget.outer_pmtu, 1340);

    // Explicit blackhole clamp drops outer PMTU down to 1200B (or smaller peer MSS)
    assert!(sess.mtu_budget.clamp_for_blackhole(sess.peer_mss));
    assert_eq!(sess.mtu_budget.outer_pmtu, 1200);

    // Smaller learned peer MSS tightens further below 1200B
    sess.observe_peer_mss(1100);
    assert_eq!(sess.mtu_budget.outer_pmtu, 1140);
}

#[test]
fn faketcp_tls_camouflage_mtu_reserves_record_overhead() {
    let mut cfg = KazeConfig::new(vec![0x33u8; 32]).unwrap();
    cfg.carrier.allow_faketcp = true;
    cfg.mtu.faketcp_tls_camouflage = true;
    let mut sess = KazeSession::new(true, cfg, Some(0x9999), cap::ALL, true, None);
    sess.attach_carrier("fake-0".into(), "faketcp".into());
    sess.activate("fake-0");
    assert_eq!(
        sess.mtu_budget.tls_reserve,
        kaze::tls13::CAMOUFLAGE_TLS_RESERVE
    );
    let plain = {
        let mut cfg = KazeConfig::new(vec![0x33u8; 32]).unwrap();
        cfg.carrier.allow_faketcp = true;
        let mut s = KazeSession::new(true, cfg, Some(0x9999), cap::ALL, true, None);
        s.attach_carrier("fake-0".into(), "faketcp".into());
        s.activate("fake-0");
        s.mtu_budget.max_inner_payload_bytes()
    };
    assert_eq!(
        plain - sess.mtu_budget.max_inner_payload_bytes(),
        kaze::tls13::CAMOUFLAGE_TLS_RESERVE
    );
}

#[test]
fn ipv6_fake_tls_emits_both_size_probes() {
    use kaze::wire::{MsgType, SessionHeader};
    let (mut client, _) = make_pair();
    client.cfg.mtu.ip_header_bytes = 40;
    client.cfg.mtu.faketcp_tls_camouflage = true;
    client.attach_carrier("fake-0".into(), "faketcp".into());
    client.activate("fake-0");
    client.tick_ms(11.0);
    let mtu = &client.mtu_budget;
    let outer = mtu.ip_header + mtu.carrier_header + mtu.tls_reserve;
    let probes: Vec<_> = client
        .outbox
        .iter()
        .filter(|(_, pkt)| SessionHeader::unpack(pkt).unwrap().msg_type == MsgType::SizeProbe)
        .map(|(pid, pkt)| {
            assert_eq!(pid, "fake-0");
            outer + pkt.len()
        })
        .collect();
    assert_eq!(probes.len(), 2);
    assert!(probes[0] <= mtu.outer_pmtu);
    assert!(probes[0] > probes[1]);
    assert!(probes[1] > outer + mtu.session_header + mtu.aead_tag);
}

#[test]
fn lost_stream_chunk_after_mtu_shrink_retries_intact() {
    for size in [512, make_pair().0.mtu_budget.max_inner_payload_bytes()] {
        check_mtu_retry(size);
    }
}

fn check_mtu_retry(size: usize) {
    let (mut client, mut server) = make_pair();
    let payload = vec![42; size];
    assert!(client.send_stream(1, &payload, 11.0));
    client.outbox.clear();
    assert!(client.mtu_budget.clamp_for_blackhole(None));
    client.tick_ms(13.5);
    assert!(!client.streams[&1].failed);
    assert_eq!(client.metrics.stream_retransmits, 1);
    for (pid, pkt) in client.outbox.drain(..) {
        server.on_packet(&pkt, &pid, 13.51);
    }
    assert_eq!(server.delivered_stream_data[&1], payload);
    for (pid, pkt) in server.outbox.drain(..) {
        client.on_packet(&pkt, &pid, 13.52);
    }
    assert!(client.streams[&1].in_flight.is_empty());
}

#[test]
fn mtu_retry_limit_keeps_failed_stream_closed() {
    let (mut client, mut server) = make_pair();
    client.cfg.path.max_retries = 1;
    let payload = vec![42; client.mtu_budget.max_inner_payload_bytes()];
    assert!(client.send_stream(1, &payload, 11.0));
    assert!(client.mtu_budget.clamp_for_blackhole(None));
    client.tick_ms(13.5);
    client.tick_ms(20.0);
    assert!(client.streams[&1].failed);
    assert!(client.streams[&1].in_flight.is_empty());
    assert!(server.send_stream(1, b"DIAL", 20.1));
    for (pid, pkt) in server.outbox.drain(..) {
        client.on_packet(&pkt, &pid, 20.2);
    }
    assert!(!client.delivered_stream_data.contains_key(&1));
    assert!(client.send_stream(2, b"still usable", 20.3));
}

#[test]
fn invalid_tls_reserve_is_reported_before_activation() {
    let mut cfg = KazeConfig::new(test_psk()).unwrap();
    cfg.mtu.faketcp_tls_camouflage = true;
    cfg.mtu.outer_pmtu = (256..600)
        .find(|&size| {
            MtuBudget::compute(
                "faketcp",
                size,
                cfg.mtu.ip_header_bytes,
                cfg.mtu.pad_reserve_bytes,
            )
            .is_ok()
        })
        .unwrap();
    let err = KazeSession::try_new(true, cfg, None, cap::ALL, true, None)
        .err()
        .unwrap();
    assert!(err.contains("TLS reserve"), "{err}");
}

#[test]
fn cached_init_can_get_a_direct_response_without_authenticating_a_path() {
    let (client, mut server) = make_pair();
    let mut init = client.cached_handshake_init().unwrap();
    assert!(!server.on_packet(&init, "udp-0", 11.0));
    assert!(server.outbox.is_empty());
    assert_eq!(
        server.path_refresh_response(&init, 11.0),
        client.cached_handshake_response()
    );
    assert!(server.path_refresh_response(&init, 11.01).is_none());
    init[76] ^= 1;
    assert!(server.path_refresh_response(&init, 12.0).is_none());
}

#[test]
fn last_tx_tracks_session_sends_and_user_activity_skips_keepalive() {
    let (mut client, mut server) = make_pair();
    let before = client.last_tx;
    assert!(client.send_datagram(b"hello-idle", 11.0, None));
    assert!(client.last_tx >= 11.0);
    assert!(client.last_tx >= before);
    assert!(client.last_user_tx >= 11.0);
    let user_tx = client.last_user_tx;
    client.send_encrypted(
        kaze::wire::MsgType::Keepalive,
        &[],
        "udp-0",
        20.0,
        "keepalive",
        false,
    );
    assert!(client.last_tx >= 20.0);
    assert_eq!(client.last_user_tx, user_tx);
    for (pid, pkt) in client.outbox.drain(..) {
        server.on_packet(&pkt, &pid, 20.01);
    }
    assert!(server.last_rx >= 20.01);
    let user_rx = server.last_user_rx;
    client.send_encrypted(
        kaze::wire::MsgType::Trial,
        &[0; 13],
        "udp-0",
        21.0,
        "probe",
        false,
    );
    assert_eq!(client.last_user_tx, user_tx);
    for (pid, pkt) in client.outbox.drain(..) {
        let _ = server.on_packet(&pkt, &pid, 21.01);
    }
    assert_eq!(server.last_user_rx, user_rx);
}

#[test]
fn idle_rotation_reaches_interval_despite_default_background_probes() {
    let (mut client, mut server) = make_pair_caps(cap::ALL);
    let established = client.last_user_tx.max(client.last_user_rx);
    let mut now = 10.05;
    while now < established + 30.0 {
        now += 0.25;
        client.tick_ms(now);
        server.tick_ms(now);
        for (pid, pkt) in client.outbox.drain(..) {
            server.on_packet(&pkt, &pid, now);
        }
        for (pid, pkt) in server.outbox.drain(..) {
            client.on_packet(&pkt, &pid, now);
        }
    }
    assert!(
        client.last_tx > established,
        "background probes or keepalives should still advance last_tx"
    );
    assert_eq!(client.last_user_tx, established);
    assert_eq!(client.last_user_rx, established);
    assert!(now - client.last_user_rx.max(client.last_user_tx) >= 30.0);
}

#[test]
fn directional_rate_cap_clamps_wire_budget_tokens() {
    let mut budget = kaze::control::WireBudget::new(50_000_000, 10_000_000, 1_000_000, 500_000);
    budget.set_rate_bps(50_000_000);
    assert_eq!(budget.rate_bps(), 10_000_000);
    assert!(budget.try_consume(1000, 1.0));
    assert!(budget.try_consume(1000, 2.0));
}

fn make_faketcp_tls_pair(max_bps: u64) -> (KazeSession, KazeSession) {
    let mut cfg = KazeConfig::new(test_psk()).unwrap();
    cfg.mtu.faketcp_tls_camouflage = true;
    cfg.rate.max_wire_bw_bps = max_bps;
    cfg.rate.target_bw_bps = max_bps;
    cfg.rate.min_wire_bw_bps = max_bps.min(1_000_000);
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("fake-0".into(), "faketcp".into());
    server.attach_carrier("fake-0".into(), "faketcp".into());
    client.send_hello("fake-0", 10.0);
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
    assert!(client.handshake_complete);
    assert!(server.handshake_complete);
    (client, server)
}

#[test]
fn small_packet_faketcp_tls_wire_rate_stays_within_cap() {
    let cap_bps = 1_000_000u64;
    let (mut client, _) = make_faketcp_tls_pair(cap_bps);
    client.set_faketcp_tcp_options_len(
        kaze::faketcp::established_options_for_stack(kaze::profile::TcpStackProfile::linux(), 1, 2)
            .len(),
    );
    let options =
        kaze::faketcp::established_options_for_stack(kaze::profile::TcpStackProfile::linux(), 1, 2);
    assert_eq!(options.len(), 12);

    let mut now = 11.0;
    while client.send_datagram(&[0x5a; 64], now, None) {
        client.outbox.clear();
        now += 0.0001;
    }
    client.outbox.clear();

    now = 12.0;
    while client.send_datagram(&[0x5a; 64], now, None) {
        client.outbox.clear();
    }
    let start = now;
    let end = start + 2.0;
    let mut outer_bytes = 0usize;
    while now < end {
        if client.send_datagram(&[0x5a; 64], now, None) {
            for (_, pkt) in client.outbox.drain(..) {
                let payload = vec![0u8; pkt.len() + kaze::tls13::CAMOUFLAGE_TLS_RESERVE];
                let encoded = kaze::faketcp::encode(&kaze::faketcp::TcpPacket {
                    src: "127.0.0.1:40000".parse().unwrap(),
                    dst: "127.0.0.1:9000".parse().unwrap(),
                    seq: 1,
                    ack: 1,
                    flags: 0x18,
                    window: 64240,
                    ttl: 64,
                    df: true,
                    ip_id: 1,
                    options: options.clone(),
                    payload,
                    ipv6: false,
                });
                outer_bytes += encoded.len();
            }
        }
        now += 0.001;
    }
    let elapsed = end - start;
    let wire_bps = (outer_bytes as f64) * 8.0 / elapsed;
    assert!(
        wire_bps <= cap_bps as f64 * 1.02,
        "small-packet fake-TCP+TLS wire rate {wire_bps:.0} bps exceeded cap {cap_bps}"
    );
}

#[test]
fn automatic_failover_keepalive_does_not_advance_user_activity() {
    let (mut client, mut server) = make_pair();
    let user_tx = client.last_user_tx;
    let user_rx = server.last_user_rx;
    client.send_path_keepalive("udp-0", 12.0);
    assert_eq!(client.last_user_tx, user_tx);
    for (pid, pkt) in client.outbox.drain(..) {
        assert!(server.on_packet(&pkt, &pid, 12.01));
    }
    assert_eq!(server.last_user_rx, user_rx);
    assert!(server.delivered_datagrams.is_empty());

    assert!(client.send_datagram(b"app-payload", 13.0, None));
    assert!(client.last_user_tx >= 13.0);
    for (pid, pkt) in client.outbox.drain(..) {
        assert!(server.on_packet(&pkt, &pid, 13.01));
    }
    assert!(server.last_user_rx >= 13.01);
}

#[test]
fn application_failover_payload_advances_both_activity_clocks() {
    let (mut client, mut server) = make_pair();
    assert!(client.send_datagram(b"failover", 12.0, None));
    assert!(client.last_user_tx >= 12.0);
    for (pid, pkt) in client.outbox.drain(..) {
        assert!(server.on_packet(&pkt, &pid, 12.01));
    }
    assert!(server.last_user_rx >= 12.01);
    assert_eq!(
        server.delivered_datagrams.back().map(Vec::as_slice),
        Some(&b"failover"[..])
    );
}

#[test]
fn reordered_user_datagram_flush_advances_receiver_activity() {
    let (mut client, mut server) = make_pair();
    let user_rx = server.last_user_rx;
    assert!(client.send_datagram(b"first-user", 12.0, None));
    assert!(client.send_datagram(b"second-user", 12.1, None));
    let packets: Vec<_> = client.outbox.drain(..).collect();
    assert_eq!(packets.len(), 2);
    assert!(server.on_packet(&packets[1].1, &packets[1].0, 12.2));
    assert!(server.delivered_datagrams.is_empty());
    assert!(server.on_packet(&packets[0].1, &packets[0].0, 12.3));
    assert!(server.last_user_rx >= 12.3);
    assert!(server.last_user_rx > user_rx);
    assert_eq!(server.delivered_datagrams.len(), 2);
}

#[test]
fn path_overhead_follows_destination_carrier_not_active_budget() {
    let mut cfg = KazeConfig::new(test_psk()).unwrap();
    cfg.mtu.faketcp_tls_camouflage = true;
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("udp-0".into(), "udp".into());
    server.attach_carrier("udp-0".into(), "udp".into());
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
    client.outbox.clear();
    client.attach_carrier("fake-0".into(), "faketcp".into());
    client.attach_carrier("quic-0".into(), "quic".into());
    client.attach_carrier("tls-0".into(), "tcp_tls".into());
    client.set_faketcp_tcp_options_len(12);
    let mut session = client;

    let charge = |session: &mut KazeSession, pid: &str| {
        session.outbox.clear();
        let before = session.metrics.wire_bytes_sent;
        session.send_encrypted(
            kaze::wire::MsgType::Keepalive,
            &[],
            pid,
            20.0,
            "keepalive",
            false,
        );
        session.metrics.wire_bytes_sent - before
    };

    let udp = charge(&mut session, "udp-0");
    session.activate("udp-0");
    let fake = charge(&mut session, "fake-0");
    let quic = charge(&mut session, "quic-0");
    let tls = charge(&mut session, "tls-0");
    assert!(
        fake > udp,
        "fake-TCP path must bill TCP/IP/TLS overhead while UDP is active"
    );
    assert!(quic > udp, "QUIC path must bill IP and carrier headers");
    assert!(tls > udp, "tcp_tls path must bill IP and carrier headers");
    assert_eq!(fake - udp, (20 + 12 + 37) - 8);
    assert_eq!(quic - udp, 56 - 8);
    assert_eq!(tls - udp, 49 - 8);
}

#[test]
fn path_overhead_tracks_ipv4_and_ipv6_header_after_destination_update() {
    let cfg = KazeConfig::new(test_psk()).unwrap();
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("fake-0".into(), "faketcp".into());
    server.attach_carrier("fake-0".into(), "faketcp".into());
    client.send_hello("fake-0", 10.0);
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
    client.outbox.clear();
    client.set_faketcp_tcp_options_len(12);

    let charge = |session: &mut KazeSession| {
        session.outbox.clear();
        let before = session.metrics.wire_bytes_sent;
        session.send_encrypted(
            kaze::wire::MsgType::Keepalive,
            &[],
            "fake-0",
            20.0,
            "keepalive",
            false,
        );
        session.metrics.wire_bytes_sent - before
    };

    client.set_path_destination("fake-0", "127.0.0.1:9000".parse().unwrap());
    let v4 = charge(&mut client);
    client.set_path_destination("fake-0", "[::1]:9000".parse().unwrap());
    let v6 = charge(&mut client);
    assert_eq!(v6, v4 + 20);
    client.set_path_destination("fake-0", "127.0.0.1:9000".parse().unwrap());
    assert_eq!(charge(&mut client), v4);
}

#[test]
fn pending_plain_replacement_charges_ipv6_after_attach() {
    let cfg = KazeConfig::new(test_psk()).unwrap();
    let mut client = KazeSession::new(true, cfg.clone(), None, cap::ALL, true, None);
    let mut server = KazeSession::new(false, cfg, Some(client.session_id), cap::ALL, true, None);
    client.attach_carrier("fake-0".into(), "faketcp".into());
    server.attach_carrier("fake-0".into(), "faketcp".into());
    client.send_hello("fake-0", 10.0);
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
    client.outbox.clear();
    client.set_faketcp_tcp_options_len(12);

    let charge = |session: &mut KazeSession, pid: &str| {
        session.outbox.clear();
        let before = session.metrics.wire_bytes_sent;
        session.send_encrypted(
            kaze::wire::MsgType::Keepalive,
            &[],
            pid,
            20.0,
            "keepalive",
            false,
        );
        session.metrics.wire_bytes_sent - before
    };

    client.set_path_destination("fake-1", "[::1]:9000".parse().unwrap());
    client.attach_carrier("fake-1".into(), "faketcp".into());
    let before_update = charge(&mut client, "fake-1");
    client.set_path_destination("fake-1", "[::1]:9000".parse().unwrap());
    let after_update = charge(&mut client, "fake-1");
    assert_eq!(after_update, before_update + 20);

    client.attach_carrier("udp-0".into(), "udp".into());
    client.set_path_destination("udp-0", "127.0.0.1:9000".parse().unwrap());
    let udp_v4 = charge(&mut client, "udp-0");
    client.set_path_destination("udp-0", "[::1]:9000".parse().unwrap());
    assert_eq!(charge(&mut client, "udp-0"), udp_v4 + 20);

    client.attach_carrier("tls".into(), "tcp_tls".into());
    client.set_path_destination("tls", "127.0.0.1:443".parse().unwrap());
    let tls_v4 = charge(&mut client, "tls");
    client.set_path_destination("tls", "[::1]:443".parse().unwrap());
    assert_eq!(charge(&mut client, "tls"), tls_v4 + 20);
}

#[test]
fn path_init_does_not_advance_user_activity() {
    let (mut client, _) = make_pair();
    client.attach_carrier("fake-1".into(), "faketcp".into());
    let user_tx = client.last_user_tx;
    client.send_path_init("fake-1", 15.0);
    assert!(!client.outbox.is_empty());
    assert_eq!(client.last_user_tx, user_tx);
}
