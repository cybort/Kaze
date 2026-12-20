"""Per-path data sequence observations, independent of control and repair traffic."""

import os
import struct
from collections import defaultdict

from .exchange import Window, require
from .wire import Capability as C
from .wire import MsgType as M


class Observations:
    def __init__(self):
        self.window = Window(512)
        self.received = self.last = self.maximum = self.bursts = self.gaps = 0
        self.dirty = False


class Feedback:
    def init_feedback(self):
        self.obs = defaultdict(Observations)
        self.tx_seq = defaultdict(int)
        self.tx_payload = defaultdict(int)
        self.tx_wire = defaultdict(int)
        self.history = defaultdict(dict)
        self.previous = defaultdict(lambda: (0, 0))
        self.samples = defaultdict(lambda: (0, 0, 0))
        self.baseline = {}
        self.delivered_bytes = 0
        self.next_probe = 0
        self.pair = None

    def track(self, pid, now):
        history = self.history[pid]
        history[self.tx_seq[pid]] = (
            now,
            sum(self.tx_payload.values()),
            sum(self.tx_wire.values()),
        )
        if len(history) > 4096:
            del history[next(iter(history))]

    def observe(self, pid, n, now):
        o = self.obs[pid]
        gap = n - max(0, o.window.high) - 1
        if not o.window.accept(n):
            return
        o.received += 1
        if gap > 0:
            o.bursts += 1
            o.gaps += gap
            o.maximum = max(o.maximum, gap)
        o.dirty = True
        if o.received % 64 == 0:
            self.report(pid, o, now)

    def report(self, pid, o, now):
        body = struct.pack(
            "!IIIIIQ",
            o.window.high,
            o.received,
            o.bursts,
            o.gaps,
            o.maximum,
            self.delivered_bytes,
        )
        if self._send_encrypted(M.DATAGRAM_TELEMETRY, body, pid, now):
            o.last = now
            o.dirty = False

    def feedback(self, pt, pid, now):
        high, received, bursts, gaps, maximum, delivered = struct.unpack("!IIIIIQ", pt)
        last, count = self.previous[pid]
        require(received <= high <= self.tx_seq[pid])
        if high <= last or received < count:
            return
        p = self.path_mgr.paths[pid]
        span = high - last
        lost = max(0, span - (received - count))
        alpha = min(1, span / 512) if last else 1
        p.loss_rate = (1 - alpha) * p.loss_rate + alpha * lost / span
        p._burst_count, p._burst_sum, p.max_burst_len = bursts, gaps, maximum
        p.packets_acked += received - count
        p.packets_lost += lost
        self.previous[pid] = (high, received)
        self.path_mgr._sync_diag(p)
        sample = self.history[pid].get(high)
        if sample:
            sent, payload, wire = sample
            self.samples[pid] = (payload, wire, delivered)
            self.metrics.peer_delivered = max(self.metrics.peer_delivered, delivered)
            self.path_mgr.record_rtt(pid, 1000 * (now - sent))
            self.round(pid, now)

    def round(self, pid, now):
        p = self.path_mgr.paths[pid]
        if not self.negotiated_caps & C.CAREFUL_RESUME or now - self.last_round < max(
            0.001, p.srtt_ms / 1000
        ):
            return
        self.last_round = now
        prev = self.resume_ctrl.rate_cap_bps
        cap = self.resume_ctrl.on_rtt_round(p.loss_rate, p.srtt_ms)
        if prev != cap:
            self.wire_budget.set_rate_bps(
                min(
                    self.rate_ctrl.current_target_bps,
                    cap or self.rate_ctrl.current_target_bps,
                )
            )

    def evaluate_feedback(self, best, now):
        pid = best.path_id
        enabled = (
            best.carrier_type != "tcp_tls"
            and self.negotiated_caps & C.FEC_RS
            and self.cfg.fec.enabled
        )
        k, m = self.fec_ctrl.current_km if enabled else (1, 0)
        a, w, d = self.samples[pid]
        x, y, z = self.baseline.get(pid, (0, 0, 0))
        if enabled and a - x >= self.cfg.fec.min_sample_bytes and w > y:
            self.flush_pending_fec(now)
            if (
                not self.fec_ctrl._verifying
                or now - self.fec_ctrl._verify_start_t >= self.cfg.fec.verify_window_s
            ):
                self.baseline[pid] = (a, w, d)
            # Normalize by offered traffic. A demand drop alone is not congestion.
            self.metrics.datagram_efficiency = max(0, d - z) / (w - y)
            delivery = max(0, d - z) / (a - x)
            (k, m), rollback = self.fec_ctrl.evaluate(
                now, best.loss_rate, best.avg_burst_len, delivery
            )
            if rollback and self.cfg.rate.enabled:
                self.rate_ctrl.on_policer_signal()
        self.rate_ctrl.evaluate(
            now, best.loss_rate, m / k, self.resume_ctrl.rate_cap_bps
        )

    def feedback_tick(self, now):
        for pid, o in self.obs.items():
            if (
                o.dirty
                and now - o.last >= 0.1
                and pid in self.path_mgr.paths
                and self.path_mgr.paths[pid].active
            ):
                self.report(pid, o, now)
        if not self.negotiated_caps & C.SIZE_PROBE or now < self.next_probe:
            return
        pid = self.path_mgr.best_path().path_id
        if self.carriers[pid].carrier_type == "tcp_tls":
            return
        if self.pair:
            target, control, size = self.pair
            if self._pending_probes.get(control):
                self.prober.record_probe_outcome(
                    size, self._pending_probes.get(target, False)
                )
            self.pair = None
            self._pending_probes.clear()
        self.next_probe = now + max(
            self.cfg.mtu.size_probe_interval_s,
            2 * self.path_mgr.paths[pid].srtt_ms / 1000,
        )
        size = self.prober.next_probe_size(self.mtu_budget, now)
        if size is None:
            return
        overhead = self.mtu_budget.ip_header + self.mtu_budget.carrier_header + 40

        def probe(n):
            return self._send_encrypted(
                M.SIZE_PROBE, os.urandom(n - overhead), pid, now, "probe"
            )

        target, control = probe(size), probe(128)
        if target and control:
            self.pair = (target, control, size)
            self._pending_probes = {target: False, control: False}
            self.metrics.record_loop_trigger("probe", "pair")
