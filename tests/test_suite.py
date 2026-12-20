"""End-to-end verification suite covering all 7 architectural constraints of Kaze."""

from __future__ import annotations

import unittest

from kaze.carriers import EmulatedWeakNetCarrier, FakeTcpCarrier, LinkImpairment
from kaze.config import KazeConfig
from kaze.control import PathMemoryEntry, PathMemoryStore
from kaze.fec import ReedSolomonCodec
from kaze.mtu import SizeBlackholeProber, compute_mtu_budget
from kaze.session import KazeSession
from kaze.wire import Capability


def _pump(
    cli: KazeSession,
    srv: KazeSession,
    c2s: EmulatedWeakNetCarrier,
    s2c: EmulatedWeakNetCarrier,
    now: float,
) -> None:
    for pkt in c2s.pop_due(now):
        srv.on_packet(pkt, s2c.path_id, now)
    for pkt in s2c.pop_due(now):
        cli.on_packet(pkt, c2s.path_id, now)


def _handshake_pair(
    cfg_cli: KazeConfig,
    cfg_srv: KazeConfig,
    c2s_imp: LinkImpairment,
    s2c_imp: LinkImpairment,
    cli_caps: Capability = Capability.ALL_V1,
    srv_caps: Capability = Capability.ALL_V1,
    has_raw_priv: bool = False,
):
    cli = KazeSession(
        True, cfg_cli, local_caps=cli_caps, has_raw_privilege=has_raw_priv
    )
    srv = KazeSession(
        False, cfg_srv, local_caps=srv_caps, has_raw_privilege=has_raw_priv
    )
    c2s = EmulatedWeakNetCarrier("udp0", "udp", c2s_imp, seed=101)
    s2c = EmulatedWeakNetCarrier("udp0", "udp", s2c_imp, seed=202)
    cli.attach_carrier(c2s)
    srv.attach_carrier(s2c)

    # Clean handshake
    import copy

    saved = c2s.impairment, s2c.impairment
    c2s.impairment = s2c.impairment = LinkImpairment()
    rngs = copy.deepcopy((c2s._rng, s2c._rng))
    init_pkt = cli.build_handshake_init()
    resp_pkt = srv.handle_handshake_init(init_pkt)
    cli.handle_handshake_resp(resp_pkt)
    cli.send_hello("udp0", 0)
    _pump(cli, srv, c2s, s2c, 0.25)
    _pump(cli, srv, c2s, s2c, 0.5)
    c2s.sent_count = s2c.sent_count = 0
    c2s.impairment, s2c.impairment = saved
    c2s._rng, s2c._rng = rngs
    return cli, srv, c2s, s2c


class TestKazeSevenConstraints(unittest.TestCase):
    # ------------------------------------------------------------------
    # Constraint 1: Reliability Stratification (Datagram No-ARQ + FEC/HARQ vs Stream ARQ)
    # ------------------------------------------------------------------
    def test_1_reliability_stratification_datagram_fec_harq_and_stream_arq(
        self,
    ) -> None:
        # 1a. Verify pure GF(256) Cauchy RS-FEC + incremental HARQ parity reconstruction
        shards = [
            f"datagram-{i}-payload-\x00".encode() + bytes(range(i, i + 20))
            for i in range(10)
        ]
        fec_p = ReedSolomonCodec.encode_parity(shards, [0, 1])  # M=2 initial parity
        harq_p = ReedSolomonCodec.encode_parity(
            shards, [2, 3]
        )  # +2 incremental HARQ parity
        # Drop 4 data shards (0, 3, 7, 9); keep 6 data + 2 FEC + 2 HARQ = 10 shards
        rx = {i: shards[i] for i in range(10) if i not in (0, 3, 7, 9)}
        rx[10] = fec_p[0]
        rx[11] = fec_p[1]
        rx[12] = harq_p[2]
        rx[13] = harq_p[3]
        recovered = ReedSolomonCodec.decode(10, rx)
        self.assertIsNotNone(recovered)
        for i in range(10):
            self.assertEqual(recovered[i][: len(shards[i])], shards[i])

        # 1b. End-to-end session under 18% random loss:
        #     - DatagramBearer recovers via FEC + 1-shot HARQ with ZERO ARQ retransmits
        #     - StreamBearer achieves 100% ordered byte delivery via SACK ARQ
        cfg_c = KazeConfig(b"T" * 32)
        cfg_c.fec.initial_tier = 2  # RS(10, 4)
        cfg_s = KazeConfig(b"T" * 32)
        cfg_s.fec.initial_tier = 2
        cfg_s.reorder.max_window_ms = 80.0  # Bound reorder window to ~RTT + HARQ wait
        cli, srv, c2s, s2c = _handshake_pair(
            cfg_c,
            cfg_s,
            LinkImpairment(base_delay_ms=15.0, jitter_ms=4.0, random_loss=0.18),
            LinkImpairment(base_delay_ms=15.0, jitter_ms=2.0, random_loss=0.02),
        )

        now = 1.0
        sent_dgs = [f"udp-pkt-{i:03d}-binary-\x00end".encode() for i in range(40)]
        for dg in sent_dgs:
            cli.send_datagram(dg, now)
            now += 0.002
            _pump(cli, srv, c2s, s2c, now)
        cli.flush_pending_fec(now)

        # Also send reliable stream on the SAME session
        stream_msg = b"STREAM-BLOCK-" * 400
        cli.send_stream(stream_id=7, data=stream_msg, now=now)

        # Advance simulation clock so HARQ NACK/repairs & Stream SACK ARQ complete
        for _ in range(120):
            now += 0.010
            _pump(cli, srv, c2s, s2c, now)
            cli.tick_ms(now)
            srv.tick_ms(now)

        # Invariant 1: DatagramBearer NEVER performs ARQ retransmits
        self.assertEqual(cli.datagram_bearer.retransmits_performed, 0)
        # FEC + HARQ recovered almost all datagrams despite 18% raw loss
        recovery_rate = len(srv.delivered_datagrams) / len(sent_dgs)
        self.assertGreaterEqual(recovery_rate, 0.95)
        self.assertGreater(srv.metrics.fec_groups_recovered, 0)
        # StreamBearer delivered 100% of bytes in exact order
        self.assertEqual(bytes(srv.delivered_stream_data[7]), stream_msg)

    # ------------------------------------------------------------------
    # Constraint 2: Unified WireBudget + Single Master RateController + FEC Policer Rollback
    # ------------------------------------------------------------------
    def test_2_unified_wire_budget_and_policer_fec_rollback(self) -> None:
        cfg = KazeConfig(b"T" * 32)
        cfg.rate.target_bw_bps = 10_000_000
        cfg.rate.max_wire_bw_bps = 12_000_000
        cfg.fec.initial_tier = 1
        cfg.fec.eval_interval_s = 1.0
        cfg.fec.verify_window_s = 2.0

        cli, srv, c2s, s2c = _handshake_pair(
            cfg,
            KazeConfig(b"T" * 32),
            LinkImpairment(base_delay_ms=20.0, policer_bps=6_000_000),
            LinkImpairment(base_delay_ms=20.0),
        )

        # Simulate high loss under a policer: FEC tries to step up from Tier 1 -> Tier 2
        cli.path_mgr.paths["udp0"].loss_rate = 0.16
        km1, rb1 = cli.fec_ctrl.evaluate(
            now=2.0,
            path_loss_rate=0.16,
            avg_burst_len=2.0,
            effective_goodput_bps=5_500_000,
        )
        self.assertEqual(cli.fec_ctrl.tier_idx, 2)
        self.assertFalse(rb1)

        # After verify_window_s, effective goodput DROPS under the policer (5.5M -> 4.2M)
        km2, rb2 = cli.fec_ctrl.evaluate(
            now=4.5,
            path_loss_rate=0.22,
            avg_burst_len=3.0,
            effective_goodput_bps=4_200_000,
        )
        self.assertTrue(
            rb2, "FEC must immediately roll back when goodput drops under policer"
        )
        self.assertEqual(cli.fec_ctrl.tier_idx, 1)
        self.assertEqual(cli.fec_ctrl.last_loss_cause, "POLICER_CONGESTION")

        # Notify master RateController -> must back off rather than Brutal-amplifying!
        prev_rate = cli.wire_budget.rate_bps
        cli.rate_ctrl.on_policer_signal()
        self.assertLess(cli.wire_budget.rate_bps, prev_rate)
        self.assertLessEqual(cli.wire_budget.rate_bps, cfg.rate.max_wire_bw_bps)
        self.assertGreater(cli.metrics.loop_triggers["fec:rollback_policer"], 0)
        self.assertGreater(cli.metrics.loop_triggers["rate:policer_backoff"], 0)

    # ------------------------------------------------------------------
    # Constraint 3: Per-Path Telemetry + Ordered Stream Pinning + Stall-Only Re-Injection
    # ------------------------------------------------------------------
    def test_3_multipath_pinning_per_path_telemetry_and_stall_reinject(self) -> None:
        cli, srv, c2s_fast, s2c_fast = _handshake_pair(
            KazeConfig(b"T" * 32),
            KazeConfig(b"T" * 32),
            LinkImpairment(base_delay_ms=15.0, random_loss=0.0),
            LinkImpairment(base_delay_ms=15.0, random_loss=0.0),
        )
        # Attach a second slower/lossier path
        c2s_slow = EmulatedWeakNetCarrier(
            "udp1",
            "udp",
            LinkImpairment(base_delay_ms=80.0, random_loss=0.05),
            seed=303,
        )
        s2c_slow = EmulatedWeakNetCarrier(
            "udp1", "udp", LinkImpairment(base_delay_ms=80.0, random_loss=0.0), seed=404
        )
        cli.attach_carrier(c2s_slow)
        srv.attach_carrier(s2c_slow)

        # Feed independent per-path RTT & burst observations
        cli.path_mgr.record_rtt("udp0", 20.0)
        cli.path_mgr.record_outcome("udp0", True)
        cli.path_mgr.record_rtt("udp1", 95.0)
        for delivered in [False, False, False, True]:  # burst of 3 on udp1
            cli.path_mgr.record_outcome("udp1", delivered)

        # Verify independent per-path stats (not blended into global average!)
        self.assertAlmostEqual(cli.path_mgr.paths["udp0"].srtt_ms, 20.0)
        self.assertAlmostEqual(cli.path_mgr.paths["udp1"].srtt_ms, 95.0)
        self.assertEqual(cli.path_mgr.paths["udp0"].max_burst_len, 0)
        self.assertEqual(cli.path_mgr.paths["udp1"].max_burst_len, 3)

        # Ordered stream pins to udp0 (NO per-packet striping onto udp1!)
        now = 1.0
        for i in range(5):
            cli.send_stream(stream_id=1, data=f"chunk-{i}".encode(), now=now)
            now += 0.005
        self.assertEqual(c2s_fast.sent_count, 5)
        self.assertEqual(c2s_slow.sent_count, 0)

        # Now stall udp0 completely -> stream detects stall and re-injects onto udp1
        c2s_fast.impairment.stalled = True
        cli.send_stream(stream_id=1, data=b"after-stall-payload", now=now)
        for _ in range(100):  # allow exponential backoff after loss on alternate path
            now += 0.015
            _pump(cli, srv, c2s_fast, s2c_fast, now)
            _pump(cli, srv, c2s_slow, s2c_slow, now)
            cli.tick_ms(now)
            srv.tick_ms(now)

        self.assertGreater(cli.metrics.stream_stall_reinjects, 0)
        self.assertIn(b"after-stall-payload", bytes(srv.delivered_stream_data[1]))

    # ------------------------------------------------------------------
    # Constraint 4: Bottom-Up Unified MTU Budget & Blackhole Safe Pad/Split
    # ------------------------------------------------------------------
    def test_4_unified_mtu_budget_and_blackhole_pad_or_split(self) -> None:
        b_udp = compute_mtu_budget("udp", outer_pmtu=1450)
        b_ftcp = compute_mtu_budget("faketcp", outer_pmtu=1450)
        b_tls = compute_mtu_budget("tcp_tls", outer_pmtu=1450)
        # Strict overhead hierarchy: UDP < FakeTCP < TCP/TLS
        self.assertGreater(
            b_udp.max_inner_payload_bytes, b_ftcp.max_inner_payload_bytes
        )
        self.assertGreater(
            b_ftcp.max_inner_payload_bytes, b_tls.max_inner_payload_bytes
        )
        # Max inner payload + max pad_reserve never exceeds outer_pmtu
        self.assertLessEqual(
            b_ftcp.wire_size_for_inner(
                b_ftcp.max_inner_payload_bytes, b_ftcp.pad_reserve
            ),
            1450,
        )

        # Blackhole prober: pad upward when safe, split when padding would hit PMTU or 2nd blackhole
        prober = SizeBlackholeProber(enabled=True, max_probes_per_min=4, seed=7)
        prober.add_blackhole_range(500, 560)
        prober.add_blackhole_range(1380, 1450)

        # Packet whose wire size is ~558B -> safely pads upward past 560B
        action1, pad1 = prober.advise_padding_or_split(460, b_udp)
        self.assertEqual(action1, "pad")
        new_wire = b_udp.wire_size_for_inner(460, pad1)
        self.assertGreater(new_wire, 560)
        self.assertLessEqual(new_wire, b_udp.outer_pmtu)
        self.assertFalse(prober.is_blackholed(new_wire))

        # Packet whose wire size is ~1400B -> cannot pad past 1450 PMTU -> must SPLIT!
        action2, chunk2 = prober.advise_padding_or_split(1310, b_udp)
        self.assertEqual(action2, "split")
        self.assertLess(b_udp.wire_size_for_inner(chunk2, 0), 1380)

        # Rate-limit on probes respected
        allowed = sum(
            1 for _ in range(10) if prober.next_probe_size(b_udp, now=10.0) is not None
        )
        self.assertEqual(allowed, 4)

    # ------------------------------------------------------------------
    # Constraint 5: Session-Transport Decoupling, Make-Before-Break & Hysteresis/Cooldown
    # ------------------------------------------------------------------
    def test_5_decoupled_make_before_break_migration_and_unprivileged_downgrade(
        self,
    ) -> None:
        # 5a. Unprivileged FakeTCP raises PermissionError & CarrierManager excludes FakeTCP
        cli, srv, c2s_udp, s2c_udp = _handshake_pair(
            KazeConfig(b"T" * 32),
            KazeConfig(b"T" * 32),
            LinkImpairment(base_delay_ms=10.0),
            LinkImpairment(base_delay_ms=10.0),
            has_raw_priv=False,
        )
        self.assertEqual(cli.carrier_mgr.available_carriers, ["udp", "tcp_tls"])
        with self.assertRaises(PermissionError):
            FakeTcpCarrier("ftcp0")

        # 5b. Hysteresis + Cooldown prevents ping-pong switching
        self.assertIsNone(
            cli.carrier_mgr.evaluate(now=10.0, active_loss=0.45)
        )  # starts hold timer
        self.assertIsNone(
            cli.carrier_mgr.evaluate(now=18.0, active_loss=0.45)
        )  # < 12s hold
        switch_to = cli.carrier_mgr.evaluate(now=23.0, active_loss=0.45)  # >= 12s hold!
        self.assertEqual(switch_to, "tcp_tls")
        # Immediately degraded again -> blocked by 30s cooldown!
        self.assertIsNone(cli.carrier_mgr.evaluate(now=30.0, active_loss=0.80))

        # 5c. Make-before-break migration with dual-session HMAC proof preserves session seamlessly
        c2s_tls = EmulatedWeakNetCarrier(
            "tls0", "tcp_tls", LinkImpairment(base_delay_ms=12.0), seed=55
        )
        s2c_tls = EmulatedWeakNetCarrier(
            "tls0", "tcp_tls", LinkImpairment(base_delay_ms=12.0), seed=66
        )
        cli.attach_carrier(c2s_tls)
        srv.attach_carrier(s2c_tls)

        old_epoch = cli.epoch
        cli.initiate_migration("tls0", now=25.0)
        _pump(cli, srv, c2s_tls, s2c_tls, now=25.05)
        _pump(cli, srv, c2s_tls, s2c_tls, now=25.10)
        _pump(cli, srv, c2s_tls, s2c_tls, now=25.12)

        self.assertEqual(cli.epoch, old_epoch + 1)
        self.assertEqual(srv.epoch, old_epoch + 1)
        self.assertEqual(cli.carrier_mgr.active_carrier, "tcp_tls")
        # Data sent immediately after migration decrypts cleanly on the same session
        cli.send_datagram(b"post-migration-seamless-packet", now=25.12, path_id="tls0")
        _pump(cli, srv, c2s_tls, s2c_tls, now=25.20)
        self.assertIn(b"post-migration-seamless-packet", srv.delivered_datagrams)

    # ------------------------------------------------------------------
    # Constraint 6: Careful Resume & Dirty-Cache Invalidation on Network Change
    # ------------------------------------------------------------------
    def test_6_careful_resume_and_dirty_cache_guard(self) -> None:
        store = PathMemoryStore(ttl_s=300.0)
        fp_wifi = PathMemoryStore.compute_fingerprint(
            "wlan0", "192.168.1.10", "192.168.1.1", "203.0.113.5"
        )
        fp_cell = PathMemoryStore.compute_fingerprint(
            "rmnet0", "10.8.0.4", "10.8.0.1", "198.51.100.9"
        )

        store.save(
            "srv.example:443",
            PathMemoryEntry(
                network_fingerprint=fp_wifi,
                bw_bps=100_000_000,
                min_rtt_ms=20.0,
                fec_tier=1,
                blackhole_ranges=[(500, 560)],
                preferred_carrier="udp",
                updated_at=100.0,
            ),
        )

        # Same network within TTL -> Careful Resume caps startup at min(0.5 * bw, safe_cap)
        cli = KazeSession(True, KazeConfig(b"T" * 32), memory_store=store)
        cap = cli.apply_careful_resume("srv.example:443", fp_wifi, now=150.0)
        self.assertEqual(cli.resume_ctrl.state, "UNVALIDATED")
        self.assertEqual(cap, cli.cfg.resume.safe_initial_cap_bps)

        # Early RTT spike during UNVALIDATED -> immediately aborts to PROBING!
        cli.resume_ctrl.on_rtt_round(observed_loss=0.08, observed_rtt_ms=65.0)
        self.assertEqual(cli.resume_ctrl.state, "PROBING")
        self.assertLessEqual(cli.resume_ctrl.rate_cap_bps, 2_000_000)

        # Switching from Wi-Fi to Cellular invalidates dirty cache immediately!
        self.assertIsNone(store.load_valid("srv.example:443", fp_cell, now=160.0))

    # ------------------------------------------------------------------
    # Constraint 7: Capability-Bitmask Negotiation & Fine-Grained Diagnostics
    # ------------------------------------------------------------------
    def test_7_capability_negotiation_and_diagnostics_observability(self) -> None:
        # Peer without HARQ or SIZE_PROBE still handshakes cleanly (no strict version failure!)
        old_peer_caps = Capability.DATAGRAM | Capability.STREAM | Capability.FEC_RS
        cli, srv, _, _ = _handshake_pair(
            KazeConfig(b"T" * 32),
            KazeConfig(b"T" * 32),
            LinkImpairment(base_delay_ms=10.0),
            LinkImpairment(base_delay_ms=10.0),
            cli_caps=Capability.ALL_V1,
            srv_caps=old_peer_caps,
        )
        self.assertTrue(cli.handshake_complete)
        self.assertEqual(cli.negotiated_caps, old_peer_caps)
        self.assertFalse(bool(cli.negotiated_caps & Capability.HARQ))

        # Verify shortfall histogram & wire amplification ratio diagnostics
        cli.metrics.payload_bytes_sent = 10_000
        cli.metrics.wire_bytes_sent = 14_500
        cli.metrics.record_fec_shortfall(1)
        cli.metrics.record_fec_shortfall(1)
        cli.metrics.record_fec_shortfall(3)
        snap = cli.metrics.snapshot()
        self.assertEqual(snap["wire_amplification_ratio"], 1.45)
        self.assertEqual(snap["fec"]["shortfall_histogram"], {1: 2, 3: 1})


if __name__ == "__main__":
    unittest.main()
