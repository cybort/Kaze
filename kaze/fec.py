"""Systematic GF(256) Cauchy Reed-Solomon FEC + 1-shot HARQ + Delivery-Verified Adaptive Controller.

Covers:
  - Constraint 1: Systematic RS-FEC & incremental HARQ repair for datagram/stream bearers
  - Constraint 2: FEC step-up enters a VERIFY epoch; if effective delivery rate does not
    improve (indicating policer/congestion loss), immediately rolls back and notifies the
    master RateController.
  - Constraint 7: Records exact FEC shortfall counts (how many symbols short a failed group was).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import FecHarqConfig
from .metrics import DiagnosticsRegistry

# ---------------------------------------------------------------------------
# GF(256) arithmetic with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1)
# ---------------------------------------------------------------------------
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256


def _init_gf_tables() -> None:
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]


_init_gf_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(256) inverse of 0")
    return _GF_EXP[255 - _GF_LOG[a]]


def _gf_mul_bytes(data: bytes, coeff: int) -> bytes:
    if coeff == 0:
        return bytes(len(data))
    if coeff == 1:
        return data
    log_c = _GF_LOG[coeff]
    exp = _GF_EXP
    log = _GF_LOG
    return bytes(0 if b == 0 else exp[log[b] + log_c] for b in data)


def _xor_into(dst: bytearray, src: bytes) -> None:
    for i in range(len(dst)):
        dst[i] ^= src[i]


def _cauchy_row(parity_row_idx: int, k: int) -> list[int]:
    """Row `parity_row_idx` of a Cauchy matrix over GF(256): 1 / (x_i ^ y_j).

    Every square submatrix of a Cauchy matrix is guaranteed invertible over GF(256),
    supporting arbitrary systematic RS-FEC + incremental HARQ parity rows (up to k+m <= 255).
    """
    x_i = k + parity_row_idx
    return [_gf_inv(x_i ^ y_j) for y_j in range(k)]


def _invert_matrix(mat: list[list[int]]) -> list[list[int]]:
    n = len(mat)
    aug = [row[:] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for col in range(n):
        pivot = None
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot = r
                break
        if pivot is None:
            raise ValueError("Singular GF(256) matrix")
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_p = _gf_inv(aug[col][col])
        aug[col] = [_gf_mul(v, inv_p) for v in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0:
                factor = aug[r][col]
                aug[r] = [
                    aug[r][c] ^ _gf_mul(factor, aug[col][c]) for c in range(2 * n)
                ]
    return [row[n:] for row in aug]


class ReedSolomonCodec:
    """Systematic RS(K, M) + on-demand incremental HARQ parity generator."""

    @staticmethod
    def encode_parity(
        data_shards: list[bytes], parity_indices: list[int]
    ) -> dict[int, bytes]:
        """Generate parity shards for the requested 0-based parity_indices (0..M-1 for FEC, M.. for HARQ)."""
        k = len(data_shards)
        if k == 0 or not parity_indices:
            return {}
        shard_len = max(len(s) for s in data_shards)
        padded = [s.ljust(shard_len, b"\x00") for s in data_shards]
        out: dict[int, bytes] = {}
        for p_idx in parity_indices:
            row = _cauchy_row(p_idx, k)
            acc = bytearray(shard_len)
            for j, coeff in enumerate(row):
                _xor_into(acc, _gf_mul_bytes(padded[j], coeff))
            out[p_idx] = bytes(acc)
        return out

    @staticmethod
    def decode(
        k: int,
        received_shards: dict[int, bytes],
    ) -> list[bytes] | None:
        """Reconstruct all K data shards from any >= K distinct shards.

        Shard indices 0..K-1 are systematic data shards; indices >= K are parity shard (idx - K).
        Returns None if fewer than K shards are available.
        """
        if len(received_shards) < k:
            return None
        # Fast path: all K systematic data shards already present
        if all(i in received_shards for i in range(k)):
            return [received_shards[i] for i in range(k)]

        selected_indices = sorted(received_shards.keys())[:k]
        shard_len = max(len(received_shards[i]) for i in selected_indices)
        rows: list[list[int]] = []
        vecs: list[bytes] = []
        for idx in selected_indices:
            if idx < k:
                row = [1 if j == idx else 0 for j in range(k)]
            else:
                row = _cauchy_row(idx - k, k)
            rows.append(row)
            vecs.append(received_shards[idx].ljust(shard_len, b"\x00"))

        inv = _invert_matrix(rows)
        recovered: list[bytes] = []
        for r in range(k):
            acc = bytearray(shard_len)
            for c in range(k):
                coeff = inv[r][c]
                if coeff != 0:
                    _xor_into(acc, _gf_mul_bytes(vecs[c], coeff))
            recovered.append(bytes(acc))
        return recovered


@dataclass
class FecGroupBuffer:
    group_id: int
    k: int
    m: int
    created_at: float
    shards: dict[int, bytes] = field(default_factory=dict)
    orig_lengths: dict[int, int] = field(default_factory=dict)
    recovered: bool = False
    harq_requested: bool = False
    closed: bool = False

    def missing_for_decode(self) -> int:
        return max(0, self.k - len(self.shards))


class FecAdaptiveController:
    """Tier-2 (second-scale) adaptive FEC controller with effective-delivery rollback (Constraint 2).

    Prevents the positive-feedback avalanche:
      loss -> step up FEC -> verify effective goodput -> if goodput drops/stagnates,
      immediately roll back FEC and flag POLICER_CONGESTION to RateController.
    """

    def __init__(self, cfg: FecHarqConfig, metrics: DiagnosticsRegistry) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self.tier_idx: int = cfg.initial_tier
        self._verifying: bool = False
        self.cool_until = 0
        self._prev_tier_idx: int = cfg.initial_tier
        self._baseline_goodput_bps: float = 0.0
        self._verify_start_t: float = 0.0
        self._last_eval_t: float = 0.0
        self.last_loss_cause: str = "NONE"  # "NONE" | "RANDOM" | "POLICER_CONGESTION"

    @property
    def current_km(self) -> tuple[int, int]:
        if not self.cfg.enabled:
            return (10, 0)
        return self.cfg.tiers[self.tier_idx]

    def evaluate(
        self,
        now: float,
        path_loss_rate: float,
        avg_burst_len: float,
        effective_goodput_bps: float,
    ) -> tuple[tuple[int, int], bool]:
        """Run periodic Tier-2 FEC evaluation.

        Returns:
          ((K, M), policer_rollback_triggered)
        """
        if not self.cfg.enabled:
            return (10, 0), False

        # 1. If currently verifying a recent step-up, check if effective goodput improved
        if self._verifying:
            if now - self._verify_start_t < self.cfg.verify_window_s:
                return self.current_km, False
            self._verifying = False
            self._last_eval_t = now
            # Check effective delivery verification
            if (
                self._baseline_goodput_bps > 0
                and effective_goodput_bps
                < self._baseline_goodput_bps * self.cfg.min_delivery_gain_ratio
            ):
                # Goodput did not improve (or worsened) after adding FEC -> policer/congestion!
                self.cool_until = now + self.cfg.cooldown_s
                self.tier_idx = self._prev_tier_idx
                self.last_loss_cause = "POLICER_CONGESTION"
                self.metrics.record_loop_trigger("fec", "rollback_policer")
                return self.current_km, True
            else:
                self.last_loss_cause = "RANDOM"
                self.metrics.record_loop_trigger("fec", "step_up_confirmed")
                return self.current_km, False

        if now - self._last_eval_t < self.cfg.eval_interval_s:
            return self.current_km, False
        self._last_eval_t = now

        # 2. Target tier selection based on per-path loss and burst length
        target_tier = self._select_target_tier(path_loss_rate, avg_burst_len)

        if target_tier > self.tier_idx and now >= self.cool_until:
            self._prev_tier_idx = self.tier_idx
            self.tier_idx = min(self.tier_idx + 1, len(self.cfg.tiers) - 1)
            self._baseline_goodput_bps = effective_goodput_bps
            self._verify_start_t = now
            self._verifying = True
            self.metrics.record_loop_trigger("fec", f"step_up_to_t{self.tier_idx}")
        elif target_tier < self.tier_idx:
            self.tier_idx = max(self.tier_idx - 1, 0)
            self.metrics.record_loop_trigger("fec", f"step_down_to_t{self.tier_idx}")

        return self.current_km, False

    def _select_target_tier(self, loss: float, avg_burst: float) -> int:
        # Burst losses need slightly more parity headroom than independent loss
        effective_loss = loss * (1.0 + 0.15 * max(0.0, avg_burst - 1.0))
        if effective_loss < 0.015:
            return 0
        if effective_loss < 0.06:
            return 1
        if effective_loss < 0.14:
            return 2
        if effective_loss < 0.24:
            return 3
        return min(4, len(self.cfg.tiers) - 1)
