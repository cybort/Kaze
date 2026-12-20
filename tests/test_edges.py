import random
import struct
import unittest

from test_suite import _handshake_pair, _pump

from kaze import Capability, KazeConfig, KazeSession
from kaze.carriers import EmulatedWeakNetCarrier, LinkImpairment
from kaze.wire import BearerHeader, FecHeader
from kaze.wire import MsgType as M


def pair(delay=10, loss=0, tier=0, caps=Capability.ALL_V1):
    cfg = KazeConfig(b"x" * 32)
    cfg.fec.initial_tier = tier
    return _handshake_pair(
        cfg,
        cfg,
        LinkImpairment(delay, random_loss=loss),
        LinkImpairment(delay),
        srv_caps=caps,
    )


class Edges(unittest.TestCase):
    def test_rtt(self):
        a, b, c, d = pair(60)
        for i in range(100):
            self.assertTrue(a.send_stream(1, b"x", 1 + i * 0.001))
        for i in range(600):
            t = 1 + i * 0.01
            _pump(a, b, c, d, t)
            a.tick_ms(t)
            b.tick_ms(t)
            if i % 100 == 0:
                a.tick_sec(t)
        p = a.path_mgr.paths["udp0"]
        self.assertEqual(
            (a.metrics.stream_retransmits, p.loss_rate, p.packets_acked), (0, 0, 100)
        )
        self.assertGreater(a.wire_budget.rate_bps, 10_000_000)
        a.network_changed()
        for i in range(4):
            t = 7 + i * 0.3
            a.send_stream(1, b"x", t)
            _pump(a, b, c, d, t + 0.065)
            _pump(a, b, c, d, t + 0.13)
        self.assertEqual(a.resume_ctrl.state, "VALIDATED")
        self.assertGreater(a.wire_budget.rate_bps, 10_000_000)

    def test_tail(self):
        a, b, c, d = pair(tier=1)
        for x in [b"a", b"bb", b"ccc"]:
            a.send_datagram(x, 1)
        del c.in_transit[0]
        a.tick_ms(1.005)
        _pump(a, b, c, d, 1.02)
        self.assertEqual(list(b.delivered_datagrams), [b"a", b"bb", b"ccc"])

    def test_telemetry(self):
        a, b, c, d = pair(loss=0.30)
        for i in range(6000):
            t = 1 + i * 0.001
            a.send_datagram(bytes(100), t)
            _pump(a, b, c, d, t)
            a.tick_ms(t)
            b.tick_ms(t)
            if i % 1000 == 999:
                a.tick_sec(t)
        p = a.path_mgr.paths["udp0"]
        self.assertAlmostEqual(p.loss_rate, 0.30, delta=0.05)
        self.assertGreater(p.max_burst_len, 1)
        self.assertGreater(a.fec_ctrl.tier_idx, 0)

    def test_policer(self):
        a, *_ = pair()
        p = a.path_mgr.best_path()
        p.loss_rate = 0.2
        for t, s in [(2, (40000, 45000, 30000)), (5, (60000, 72000, 47000))]:
            a.samples["udp0"] = s
            a.tick_sec(t)
        self.assertEqual(a.fec_ctrl.tier_idx, 1)
        for i in range(1, 12):
            a.samples["udp0"] = (
                60000 + i * 20000,
                72000 + i * 30000,
                47000 + i * 11000,
            )
            a.tick_sec(5 + 2 * i)
        self.assertEqual(a.metrics.loop_triggers["rate:policer_backoff"], 1)

    def test_backpressure(self):
        a, b, c, d = pair(tier=1)
        a.wire_budget._tokens_bytes = 0
        a.wire_budget._last_refill_t = 1
        n = a._tx_pkt_num
        self.assertFalse(a.send_datagram(b"x", 1))
        self.assertFalse(a.send_stream(3, b"x", 1))
        self.assertEqual(
            (a._tx_pkt_num, a.datagram_bearer._next_tx_seq, a._tx_fec_pending),
            (n, 0, []),
        )
        a.cfg.path.max_retries = 3
        a.send_stream(3, b"x", 2)
        for i in range(10000):
            a.tick_ms(2 + i * 0.01)
        self.assertEqual(a.metrics.stream_retransmits, 3)
        self.assertTrue(a.streams[3].failed)
        self.assertTrue(a.timed_out)

    def test_psk(self):
        a = KazeSession(True, KazeConfig(b"x" * 32))
        b = KazeSession(False, KazeConfig(b"y" * 32))
        b.attach_carrier(EmulatedWeakNetCarrier("u", "udp", LinkImpairment()))
        self.assertFalse(b.on_packet(a.build_handshake_init(), "u", 1))
        self.assertFalse(a.handshake_complete or b.handshake_complete)
        with self.assertRaises(ValueError):
            KazeSession(True, KazeConfig(b""))

    def test_malformed(self):
        a, b, c, d = pair()
        key = b.cipher
        self.assertFalse(b.on_packet(a.hello, "udp0", 1))
        self.assertIs(key, b.cipher)
        a.send_datagram(b"x", 1)
        raw = c.pop_due(2)[0]
        rng = random.Random(44)
        for i in range(2000):
            pkt = bytearray(raw)
            pkt[rng.randrange(len(pkt))] ^= rng.randint(1, 255)
            self.assertFalse(b.on_packet(bytes(pkt), "udp0", 1))
            self.assertFalse(b.on_packet(rng.randbytes(i % 100), "udp0", 1))
        for body in [
            b"",
            bytes(10),
            bytes(12),
            FecHeader(0, 0, 1, 0, 14).pack()
            + struct.pack("!H", 12)
            + BearerHeader(0, 0, pad_len=3).pack(),
        ]:
            a._send_encrypted(M.DATA_DATAGRAM, struct.pack("!I", 1) + body, "udp0", 1)
            self.assertFalse(b.on_packet(c.pop_due(2)[0], "udp0", 1))
        self.assertFalse(b.delivered_datagrams)

    def test_rotation(self):
        for kind in ("faketcp", "tcp_tls"):
            a, b, c, d = pair()
            a.cfg.carrier.allow_faketcp = True
            x, y = [
                EmulatedWeakNetCarrier("alt", kind, LinkImpairment()) for _ in range(2)
            ]
            a.attach_carrier(x)
            b.attach_carrier(y)
            a.send_datagram(b"old", 1)
            old = c.pop_due(2)[0]
            key = b.cipher.keys.rx_key
            self.assertIsNone(a.tick_10sec(2, True))
            self.assertEqual(a.tick_10sec(14, True), kind)
            init = x.pop_due(15)[0]
            self.assertTrue(b.on_packet(init, "alt", 14.05))
            self.assertFalse(b.on_packet(init, "alt", 14.06))
            self.assertEqual(b.metrics.loop_triggers["rx:replay"], 1)
            for t in (14.1, 14.15, 14.2):
                _pump(a, b, x, y, t)
            self.assertNotEqual(key, b.cipher.keys.rx_key)
            self.assertEqual(b.carrier_mgr.active_carrier, kind)
            self.assertFalse(b.on_packet(old, "udp0", 15))
            self.assertIsNone(a.tick_10sec(35, True))
            a.tick_10sec(45, True)
            self.assertEqual(a.tick_10sec(58, True), "udp")
            for t in (58.1, 58.2, 58.3):
                _pump(a, b, c, d, t)
            self.assertEqual(b.carrier_mgr.active_carrier, "udp")
            a.send_datagram(b"new", 59)
            _pump(a, b, c, d, 60)
            b.tick_ms(60.03)
            self.assertEqual(list(b.delivered_datagrams), [b"new"])

    def test_blackhole(self):
        for loss, ranges in [(0.05, [(700, 900)]), (0.2, [])]:
            a, b, c, d = pair(loss=loss)
            a.prober._rng.seed(123)
            c.impairment.blackhole_ip_ranges = ranges
            for i in range(1200):
                t = 1 + i * 0.05
                _pump(a, b, c, d, t)
                a.tick_ms(t)
                b.tick_ms(t)
            if ranges:
                lo, hi = a.prober.blackhole_ranges[0]
                self.assertAlmostEqual(lo, 700, delta=16)
                self.assertAlmostEqual(hi, 900, delta=16)
                before = c.dropped_blackhole
                a.send_datagram(bytes(700), 62)
                self.assertEqual(before, c.dropped_blackhole)
            else:
                self.assertFalse(a.prober.blackhole_ranges)

    def test_caps(self):
        a, b, c, d = pair(caps=Capability.STREAM)
        self.assertFalse(a.send_datagram(b"x", 1))
        self.assertTrue(a.send_stream(2, b"x", 1))
        self.assertIsNone(a.apply_careful_resume("a", "b", 1))
        a.attach_carrier(EmulatedWeakNetCarrier("other", "udp", LinkImpairment()))
        self.assertFalse(a.path_mgr.paths["other"].active)

    def test_bounded(self):
        a, b, c, d = pair(tier=1)
        for i in range(10000):
            t = 1 + i * 0.001
            for j in range(10):
                self.assertTrue(a.send_datagram(b"x", t))
            _pump(a, b, c, d, t + 0.011)
            b.tick_ms(t + 0.011)
        self.assertEqual(b.metrics.datagrams_delivered, 100000)
        self.assertFalse(b._rx_fec_groups)
        self.assertEqual(len(b.delivered_datagrams), 4096)
        self.assertLessEqual(b._seen.bits.bit_length(), 4096)

    def test_real_policer_and_cap(self):
        a, b, c, d = pair()
        c.impairment.policer_bps = 1400000
        for i in range(15000):
            t = 1 + i * 0.001
            a.send_datagram(bytes(200), t)
            _pump(a, b, c, d, t)
            a.tick_ms(t)
            b.tick_ms(t)
            if i % 1000 == 999:
                a.tick_sec(t)
                cap = a.resume_ctrl.rate_cap_bps
                if cap:
                    self.assertLessEqual(a.wire_budget.rate_bps, cap)
        self.assertGreater(c.dropped_policer, 0)
        self.assertEqual(a.metrics.loop_triggers["rate:policer_backoff"], 1)

    def test_alternating_ports(self):
        a, b, c, d = pair(tier=1)
        x = EmulatedWeakNetCarrier("second", "udp", LinkImpairment())
        a.attach_carrier(x)
        for i in range(10):
            self.assertTrue(a.send_datagram(bytes(100), 1, ["udp0", "second"][i % 2]))
        self.assertEqual(c.sent_count + x.sent_count, 12)

    def test_final_ack_backpressure(self):
        a, b, c, d = pair()
        a.send_stream(1, b"last", 1)
        b.wire_budget._tokens_bytes = 0
        b.wire_budget._last_refill_t = 1.1
        _pump(a, b, c, d, 1.1)
        self.assertIn(1, b.pending_acks)
        b.tick_ms(1.11)
        _pump(a, b, c, d, 1.2)
        self.assertFalse(a.streams[1].in_flight)

    def test_standby_close(self):
        a, b, c, d = pair()
        a.attach_carrier(EmulatedWeakNetCarrier("tls", "tcp_tls", LinkImpairment()))
        a.initiate_migration("tls", 1)
        a.detach_standby("tls")
        self.assertIsNone(a.pending)
        a.tick_ms(2)
        self.assertTrue(a.send_stream(1, b"still online", 2))
        _pump(a, b, c, d, 2.1)
        self.assertEqual(b.delivered_stream_data[1], b"still online")
