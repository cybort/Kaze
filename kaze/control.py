"""Control Plane Loops (Constraints 2, 3, 5, 6, 7).

Implements:
  - WireBudget: Single unified physical wire-rate token bucket shared across ALL paths & overhead.
  - RateController: Single master Brutal-bounded rate controller with policer-loss backoff.
  - PathManager: Per-path EWMA SRTT, MinRTT, loss, and Gilbert-Elliott burst tracking + path pinning.
  - PathMemoryStore & CarefulResume: Network-fingerprint-bound short-TTL memory with safe ramp-up.
  - CarrierManager: Hysteresis + cooldown state machine for UDP <-> FakeTCP <-> TCP-TLS switching.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .config import (
    CarefulResumeConfig,
    CarrierSwitchConfig,
    PathConfig,
    RateControlConfig,
)
from .metrics import DiagnosticsRegistry, PathDiagnostic


# ---------------------------------------------------------------------------
# Constraint 2: Unified Physical Wire-Rate Budget
# ---------------------------------------------------------------------------
class WireBudget:
    """Single shared token bucket governing ALL wire bytes across all paths/carriers.

    Payload, FEC parity, HARQ repairs, size probes, and keepalives MUST all draw from
    this budget so combined wire rate never exceeds max_wire_bw_bps.
    """

    def __init__(
        self,
        rate_bps: int,
        max_wire_bw_bps: int,
        burst_bytes: int = 65_536,
        min_wire_bw_bps: int = 500000,
    ) -> None:
        self.max_wire_bw_bps = max_wire_bw_bps
        self.floor = min(min_wire_bw_bps, max_wire_bw_bps)
        self.set_rate_bps(rate_bps)
        self.burst_bytes = burst_bytes
        self._tokens_bytes: float = float(burst_bytes)
        self._last_refill_t: float | None = None

    @property
    def rate_bps(self) -> int:
        return self._rate_bps

    def set_rate_bps(self, rate_bps: int) -> None:
        self._rate_bps = max(self.floor, min(int(rate_bps), self.max_wire_bw_bps))

    def _refill(self, now: float) -> None:
        if self._last_refill_t is None:
            self._last_refill_t = now
            return
        dt = max(0.0, now - self._last_refill_t)
        self._last_refill_t = now
        self._tokens_bytes = min(
            float(self.burst_bytes),
            self._tokens_bytes + (self._rate_bps / 8.0) * dt,
        )

    def try_consume(self, nbytes: int, now: float) -> bool:
        self._refill(now)
        if self._tokens_bytes >= nbytes:
            self._tokens_bytes -= nbytes
            return True
        return False

    def wait_time_for(self, nbytes: int, now: float) -> float:
        self._refill(now)
        if self._tokens_bytes >= nbytes:
            return 0.0
        deficit = nbytes - self._tokens_bytes
        return deficit / max(1.0, self._rate_bps / 8.0)


# ---------------------------------------------------------------------------
# Constraint 2: Single Master Rate Controller
# ---------------------------------------------------------------------------
class RateController:
    """Single master rate controller (Tier 2: second-scale).

    Uses capped Brutal compensation target / (1 - min(loss, cap)) ONLY when loss is
    classified as random; backs off immediately when FEC rollback signals a policer/queue.
    """

    def __init__(
        self,
        cfg: RateControlConfig,
        budget: WireBudget,
        metrics: DiagnosticsRegistry,
    ) -> None:
        self.cfg = cfg
        self.budget = budget
        self.metrics = metrics
        self.current_target_bps: int = min(cfg.target_bw_bps, cfg.max_wire_bw_bps)
        self._last_eval_t: float = 0.0
        self.policer_detected: bool = False

    def on_policer_signal(self) -> None:
        """Called immediately when FecAdaptiveController rolls back due to non-improving goodput."""
        self.policer_detected = True
        new_rate = max(
            self.cfg.min_wire_bw_bps,
            int(self.current_target_bps * self.cfg.policer_backoff_factor),
        )
        self.current_target_bps = new_rate
        self.budget.set_rate_bps(min(new_rate, self.budget.rate_bps))
        self.metrics.record_loop_trigger("rate", "policer_backoff")

    def evaluate(
        self,
        now: float,
        best_path_loss: float,
        fec_overhead_ratio: float,
        careful_resume_cap_bps: int | None = None,
    ) -> int:
        if not self.cfg.enabled:
            return self.budget.rate_bps
        if now - self._last_eval_t < self.cfg.eval_interval_s:
            return self.budget.rate_bps
        self._last_eval_t = now

        if self.policer_detected:
            # Gradually probe upward only if loss has subsided
            if best_path_loss < 0.03:
                self.current_target_bps = min(
                    self.cfg.target_bw_bps,
                    int(self.current_target_bps * 1.10),
                )
                self.policer_detected = False
                self.metrics.record_loop_trigger("rate", "policer_recovery_probe")
            desired_wire = self.current_target_bps
        else:
            # Random loss: apply capped Brutal compensation, accounting for FEC overhead
            eff_loss = min(best_path_loss, self.cfg.max_loss_compensation)
            # Avoid double-counting loss compensation when FEC is already covering loss:
            # net wire multiplier = max(1/(1-eff_loss), 1 + fec_overhead_ratio)
            brutal_mult = 1.0 / max(0.1, 1.0 - eff_loss)
            fec_mult = 1.0 + max(0.0, fec_overhead_ratio)
            combined_mult = min(
                max(brutal_mult, fec_mult), 1.0 / (1.0 - self.cfg.max_loss_compensation)
            )
            desired_wire = int(self.current_target_bps * combined_mult)

        if careful_resume_cap_bps is not None:
            desired_wire = min(desired_wire, careful_resume_cap_bps)

        desired_wire = max(
            self.cfg.min_wire_bw_bps, min(desired_wire, self.cfg.max_wire_bw_bps)
        )
        if desired_wire != self.budget.rate_bps:
            self.budget.set_rate_bps(desired_wire)
            self.metrics.record_loop_trigger("rate", "adjust_pacing")
        return desired_wire


# ---------------------------------------------------------------------------
# Constraint 3: Per-Path Independent Telemetry & Path Pinning
# ---------------------------------------------------------------------------
@dataclass
class PathState:
    path_id: str
    carrier_type: str
    srtt_ms: float = 50.0
    min_rtt_ms: float = 50.0
    rtt_initialized: bool = False
    loss_rate: float = 0.0
    # Gilbert-Elliott burst loss tracking (independent per path!)
    _cur_burst: int = 0
    _burst_count: int = 0
    _burst_sum: int = 0
    max_burst_len: int = 0
    packets_sent: int = 0
    packets_acked: int = 0
    packets_lost: int = 0
    bytes_sent: int = 0
    active: bool = True

    @property
    def avg_burst_len(self) -> float:
        if self._burst_count == 0:
            return 0.0
        return self._burst_sum / self._burst_count

    def record_rtt(self, rtt_ms: float, alpha: float = 0.2) -> None:
        if not self.rtt_initialized:
            self.srtt_ms = rtt_ms
            self.min_rtt_ms = rtt_ms
            self.rtt_initialized = True
        else:
            self.srtt_ms = (1.0 - alpha) * self.srtt_ms + alpha * rtt_ms
            self.min_rtt_ms = min(self.min_rtt_ms, rtt_ms)

    def record_outcome(self, delivered: bool, loss_alpha: float = 0.25) -> None:
        if delivered:
            self.packets_acked += 1
            if self._cur_burst > 0:
                self._burst_count += 1
                self._burst_sum += self._cur_burst
                self.max_burst_len = max(self.max_burst_len, self._cur_burst)
                self._cur_burst = 0
            sample = 0.0
        else:
            self.packets_lost += 1
            self._cur_burst += 1
            self.max_burst_len = max(self.max_burst_len, self._cur_burst)
            sample = 1.0
        self.loss_rate = (1.0 - loss_alpha) * self.loss_rate + loss_alpha * sample

    def score(self) -> float:
        """Lower is better. Combines SRTT, loss penalty, and burst penalty."""
        return self.srtt_ms * (1.0 + 4.0 * self.loss_rate + 0.3 * self.avg_burst_len)


class PathManager:
    """Tracks independent per-path telemetry and pins ordered streams to the best path."""

    def __init__(self, cfg: PathConfig, metrics: DiagnosticsRegistry) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self.paths: dict[str, PathState] = {}

    def register_path(self, path_id: str, carrier_type: str) -> PathState:
        p = PathState(path_id=path_id, carrier_type=carrier_type)
        self.paths[path_id] = p
        self._sync_diag(p)
        return p

    def record_send(self, path_id: str, nbytes: int) -> None:
        p = self.paths[path_id]
        p.packets_sent += 1
        p.bytes_sent += nbytes
        self._sync_diag(p)

    def record_rtt(self, path_id: str, rtt_ms: float) -> None:
        p = self.paths[path_id]
        p.record_rtt(rtt_ms, alpha=self.cfg.srtt_alpha)
        self._sync_diag(p)

    def record_outcome(self, path_id: str, delivered: bool) -> None:
        p = self.paths[path_id]
        p.record_outcome(delivered, loss_alpha=self.cfg.loss_alpha)
        self._sync_diag(p)

    def _sync_diag(self, p: PathState) -> None:
        self.metrics.paths[p.path_id] = PathDiagnostic(
            path_id=p.path_id,
            carrier_type=p.carrier_type,
            srtt_ms=p.srtt_ms,
            min_rtt_ms=p.min_rtt_ms,
            loss_rate=p.loss_rate,
            avg_burst_len=p.avg_burst_len,
            max_burst_len=p.max_burst_len,
            packets_sent=p.packets_sent,
            packets_acked=p.packets_acked,
            packets_lost=p.packets_lost,
            bytes_sent=p.bytes_sent,
        )

    def best_path(self) -> PathState:
        active = [p for p in self.paths.values() if p.active]
        if not active:
            raise RuntimeError("No active paths registered")
        return min(active, key=lambda p: p.score())

    def select_pinned_path(self, current_pinned: str | None) -> str:
        """Pin an ordered stream to the best path with hysteresis (never per-packet striping)."""
        best = self.best_path()
        if (
            current_pinned is None
            or current_pinned not in self.paths
            or not self.paths[current_pinned].active
        ):
            return best.path_id
        cur = self.paths[current_pinned]
        if best.path_id != cur.path_id and best.score() < cur.score() * (
            1.0 - self.cfg.pin_switch_margin
        ):
            self.metrics.record_loop_trigger(
                "path", f"pin_switch:{cur.path_id}->{best.path_id}"
            )
            return best.path_id
        return cur.path_id

    def alternate_path_for_stall(self, stalled_path_id: str) -> str:
        """Choose an alternate active path ONLY when a stream explicitly stalls."""
        candidates = [
            p for p in self.paths.values() if p.active and p.path_id != stalled_path_id
        ]
        if not candidates:
            return stalled_path_id
        best_alt = min(candidates, key=lambda p: p.score())
        self.metrics.record_loop_trigger(
            "path", f"stall_reinject:{stalled_path_id}->{best_alt.path_id}"
        )
        return best_alt.path_id

    def stall_timeout_s(self, path_id: str) -> float:
        if not self.paths[path_id].rtt_initialized:
            return self.cfg.initial_rto_ms / 1000
        srtt_ms = self.paths[path_id].srtt_ms
        return (
            max(self.cfg.stream_stall_min_ms, srtt_ms * self.cfg.stream_stall_rtt_mult)
            / 1000.0
        )


# ---------------------------------------------------------------------------
# Constraint 6: Careful Resume & Network-Fingerprint Path Memory
# ---------------------------------------------------------------------------
@dataclass
class PathMemoryEntry:
    network_fingerprint: str
    bw_bps: int
    min_rtt_ms: float
    fec_tier: int
    blackhole_ranges: list[tuple[int, int]]
    preferred_carrier: str
    updated_at: float


class PathMemoryStore:
    """Short-TTL path memory bound strictly to network fingerprint (interface/NAT/gateway)."""

    def __init__(self, ttl_s: float = 300.0, filename=None) -> None:
        self.ttl_s = ttl_s
        self._entries: dict[str, PathMemoryEntry] = {}
        self.filename = filename
        if filename:
            import json

            try:
                with open(filename) as f:
                    self._entries = {
                        k: PathMemoryEntry(**v) for k, v in json.load(f).items()
                    }
            except FileNotFoundError:
                pass

    def persist(self):
        if self.filename:
            import json
            import os
            import tempfile

            with tempfile.NamedTemporaryFile(
                mode="w",
                dir=os.path.dirname(os.path.abspath(self.filename)),
                delete=False,
            ) as f:
                json.dump({k: vars(v) for k, v in self._entries.items()}, f)
            os.replace(f.name, self.filename)

    @staticmethod
    def compute_fingerprint(
        interface_name: str, local_ip: str, gateway_ip: str, nat_ip: str = ""
    ) -> str:
        raw = f"{interface_name}|{local_ip}|{gateway_ip}|{nat_ip}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    def save(self, endpoint: str, entry: PathMemoryEntry) -> None:
        self._entries[endpoint] = entry
        self.persist()

    def load_valid(
        self, endpoint: str, current_fingerprint: str, now: float
    ) -> PathMemoryEntry | None:
        entry = self._entries.get(endpoint)
        if entry is None:
            return None
        # Invalidate immediately on network change or TTL expiry (prevents dirty cache!)
        if entry.network_fingerprint != current_fingerprint:
            del self._entries[endpoint]
            self.persist()
            return None
        if not 0 <= now - entry.updated_at <= self.ttl_s:
            del self._entries[endpoint]
            self.persist()
            return None
        return entry


class CarefulResumeController:
    """Safe startup / resume controller (Constraint 6).

    States:
      - UNVALIDATED: Starts at min(0.5 * remembered_bw, safe_initial_cap_bps).
      - VALIDATED: Passed N validation RTTs without loss/RTT spike; lifts cap.
      - PROBING: Aborted due to early loss/RTT anomaly or network change; falls back to safe baseline.
    """

    def __init__(self, cfg: CarefulResumeConfig, metrics: DiagnosticsRegistry) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self.state: str = "COLD"
        self._remembered_min_rtt_ms: float = 50.0
        self._cap_bps: int | None = None
        self._rtts_passed: int = 0

    def start_from_memory(self, entry: PathMemoryEntry | None) -> int | None:
        if not self.cfg.enabled or entry is None:
            self.state = "COLD"
            self._cap_bps = None
            self.metrics.record_loop_trigger("resume", "cold_or_dirty_cache_probe")
            return self._cap_bps

        self.state = "UNVALIDATED"
        self._remembered_min_rtt_ms = max(1.0, entry.min_rtt_ms)
        self._cap_bps = min(
            int(entry.bw_bps * self.cfg.initial_rate_fraction),
            self.cfg.safe_initial_cap_bps,
        )
        self._rtts_passed = 0
        self.metrics.record_loop_trigger("resume", "unvalidated_start")
        return self._cap_bps

    def on_network_changed(self) -> int:
        self.state = "PROBING"
        self._cap_bps = self.cfg.safe_initial_cap_bps // 2
        self._rtts_passed = 0
        self.metrics.record_loop_trigger("resume", "net_change_invalidate")
        return self._cap_bps

    def on_rtt_round(self, observed_loss: float, observed_rtt_ms: float) -> int | None:
        if not self.cfg.enabled:
            return None
        if (
            self.state != "UNVALIDATED"
            and observed_loss <= self.cfg.abort_loss_threshold
            and self.state != "PROBING"
        ):
            return self._cap_bps

        if observed_loss > self.cfg.abort_loss_threshold or (
            self.state == "UNVALIDATED"
            and observed_rtt_ms > self._remembered_min_rtt_ms * self.cfg.abort_rtt_mult
        ):
            self.state = "PROBING"
            self._rtts_passed = 0
            self._cap_bps = min(
                self._cap_bps or self.cfg.safe_initial_cap_bps, 2_000_000
            )
            self.metrics.record_loop_trigger("resume", "abort_to_probing")
            return self._cap_bps

        self._rtts_passed += 1
        if self._rtts_passed >= self.cfg.validation_rtts:
            self.state = "VALIDATED"
            self._cap_bps = None
            self.metrics.record_loop_trigger("resume", "validated_complete")
        return self._cap_bps

    @property
    def rate_cap_bps(self) -> int | None:
        return self._cap_bps


# ---------------------------------------------------------------------------
# Constraint 5: Carrier Switching with Hysteresis & Cooldown (Tier 3: 10s-scale)
# ---------------------------------------------------------------------------
class CarrierManager:
    """Decides when to switch underlying carrier (UDP <-> FakeTCP <-> TCP-TLS).

    Enforces:
      - Sustained degradation hold timer (degrade_hold_s)
      - Post-switch cooldown (cooldown_s) to prevent ping-ponging
      - Automatic exclusion of FakeTCP when unprivileged
    """

    def __init__(
        self,
        cfg: CarrierSwitchConfig,
        has_raw_privilege: bool,
        metrics: DiagnosticsRegistry,
    ) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self.available_carriers: list[str] = ["udp"]
        if cfg.allow_faketcp and has_raw_privilege:
            self.available_carriers.append("faketcp")
        self.available_carriers.append("tcp_tls")
        self.active_carrier: str = self.available_carriers[0]
        self._degraded_since: float | None = None
        self._last_switch_t: float = -1e9

    def evaluate(
        self, now: float, active_loss: float, carrier_blocked: bool = False
    ) -> str | None:
        """Returns new carrier_type to migrate to, or None if staying put."""
        if not self.cfg.enabled or len(self.available_carriers) <= 1:
            return None

        # Enforce cooldown to prevent boundary ping-pong
        if now - self._last_switch_t < self.cfg.cooldown_s:
            return None

        degraded = carrier_blocked or (active_loss >= self.cfg.loss_trigger_threshold)
        if not degraded:
            self._degraded_since = None
            return None

        if self._degraded_since is None:
            self._degraded_since = now
            return None

        if now - self._degraded_since < self.cfg.degrade_hold_s:
            return None

        # Pick next carrier in fallback order
        idx = self.available_carriers.index(self.active_carrier)
        next_carrier = self.available_carriers[(idx + 1) % len(self.available_carriers)]
        self._last_switch_t = now
        self._degraded_since = None
        self.metrics.record_loop_trigger(
            "carrier", f"switch:{self.active_carrier}->{next_carrier}"
        )
        return next_carrier

    def confirm_switch(self, new_carrier: str) -> None:
        self.active_carrier = new_carrier
