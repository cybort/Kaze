"""Configuration and explicit defaults for all 5 Kaze adaptive control loops.

Time-scale stratification (Constraint 7):
  - Tier 1 (Millisecond, 10-100ms): Reordering window, FEC/HARQ decode & repair, wire pacing
  - Tier 2 (Second, 1-3s): Master rate controller, FEC tier step-up/rollback, path selection
  - Tier 3 (Ten-Second, 10-30s): Carrier switching with hysteresis/cooldown, blackhole re-probe, path-memory TTL
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReorderConfig:
    enabled: bool = True
    max_window_ms: float = 25.0
    max_gap: int = 16


@dataclass
class FecHarqConfig:
    enabled: bool = True
    harq_enabled: bool = True
    # (data_shards K, parity_shards M) tiers
    tiers: tuple[tuple[int, int], ...] = (
        (10, 0),  # Tier 0: clean line, 0% overhead
        (10, 2),  # Tier 1: ~20% overhead
        (10, 4),  # Tier 2: ~40% overhead
        (8, 5),  # Tier 3: ~62.5% overhead
        (6, 6),  # Tier 4: 100% overhead (capped to prevent 3-5x runaway)
    )
    initial_tier: int = 0
    eval_interval_s: float = 2.0
    verify_window_s: float = 2.5
    # Minimum effective delivery improvement ratio required to keep a higher FEC tier
    min_delivery_gain_ratio: float = 1.02
    harq_max_extra_shards: int = 2
    fec_tail_flush_ms: float = 4
    min_sample_bytes: int = 8192
    cooldown_s: float = 30
    harq_max_ratio: float = 0.25
    harq_timeout_ms: float = 60.0


@dataclass
class RateControlConfig:
    enabled: bool = True
    target_bw_bps: int = 20_000_000  # 20 Mbps target goodput
    max_wire_bw_bps: int = 30_000_000  # 30 Mbps hard physical wire ceiling
    min_wire_bw_bps: int = 500_000  # 500 kbps floor
    max_loss_compensation: float = (
        0.35  # Cap Brutal 1/(1-loss) compensation to avoid runaway
    )
    eval_interval_s: float = 1.5
    policer_backoff_factor: float = (
        0.75  # Backoff when loss is classified as policer/congestion
    )
    burst_bytes: int = 65_536


@dataclass
class PathConfig:
    enabled: bool = True
    eval_interval_s: float = 2.0
    srtt_alpha: float = 0.2
    loss_alpha: float = 0.25
    initial_rto_ms: float = 500
    max_inflight: int = 256
    max_retries: int = 7
    stream_stall_min_ms: float = 80.0
    stream_stall_rtt_mult: float = 1.5
    # Hysteresis margin required before switching pinned path for an ordered stream
    pin_switch_margin: float = 0.15


@dataclass
class CarrierSwitchConfig:
    enabled: bool = True
    eval_interval_s: float = 10.0
    degrade_hold_s: float = 12.0  # Must stay degraded for 12s before switching
    cooldown_s: float = 30.0  # Minimum 30s between carrier switches
    loss_trigger_threshold: float = 0.30
    drain_ms: float = 200.0  # Make-before-break drain window
    allow_faketcp: bool = False  # opt-in with backend


@dataclass
class MtuProbeConfig:
    outer_pmtu: int = 1450
    ip_header_bytes: int = 20
    pad_reserve_bytes: int = 16
    size_probe_enabled: bool = True
    size_probe_interval_s: float = 0.5
    size_probe_max_per_min: int = 120
    size_probe_jitter_ratio: float = 0.25


@dataclass
class CarefulResumeConfig:
    enabled: bool = True
    memory_ttl_s: float = 300.0
    initial_rate_fraction: float = 0.50  # Start at <= 50% of remembered bandwidth
    safe_initial_cap_bps: int = 10_000_000  # Never exceed 10 Mbps on resumed start
    validation_rtts: int = 3
    abort_loss_threshold: float = 0.05
    abort_rtt_mult: float = 1.50


@dataclass
class KazeConfig:
    psk: bytes = field(repr=False)
    keepalive_s: float = 5
    idle_timeout_s: float = 45
    delivery_limit: int = 4096
    reorder: ReorderConfig = field(default_factory=ReorderConfig)
    fec: FecHarqConfig = field(default_factory=FecHarqConfig)
    rate: RateControlConfig = field(default_factory=RateControlConfig)
    path: PathConfig = field(default_factory=PathConfig)
    carrier: CarrierSwitchConfig = field(default_factory=CarrierSwitchConfig)
    mtu: MtuProbeConfig = field(default_factory=MtuProbeConfig)
    resume: CarefulResumeConfig = field(default_factory=CarefulResumeConfig)
