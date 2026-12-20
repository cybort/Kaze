"""Bottom-up unified MTU budget & packet-size blackhole prober (Constraint 4).

Computes exact layer budgets from outer PMTU down to inner TUN/stream payload so
outer carrier encapsulation + AEAD + padding + FEC never exceed physical PMTU.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass

from .crypto import AEAD_TAG_SIZE
from .wire import BEARER_HEADER_SIZE, FEC_HEADER_SIZE, SESSION_HEADER_SIZE

CARRIER_OVERHEAD_BYTES: dict[str, int] = {
    "udp": 8,
    "faketcp": 20,
    "tcp_tls": 49,  # 20B TCP + ~29B TLS record + length framing
}


@dataclass(frozen=True)
class MtuBudget:
    carrier_type: str
    outer_pmtu: int
    ip_header: int
    carrier_header: int
    session_header: int
    aead_tag: int
    pad_reserve: int
    fec_header: int
    bearer_header: int

    @property
    def max_outer_datagram(self) -> int:
        """Maximum bytes handed to the carrier socket (excludes IP + carrier headers)."""
        return self.outer_pmtu - self.ip_header - self.carrier_header

    @property
    def max_fec_symbol_bytes(self) -> int:
        """Maximum plaintext FEC symbol size (includes BearerHeader + inner payload)."""
        return (
            self.max_outer_datagram
            - self.session_header
            - self.aead_tag
            - self.pad_reserve
            - self.fec_header
        )

    @property
    def max_inner_payload_bytes(self) -> int:
        """Maximum inner TUN/stream chunk size per single wire packet."""
        return self.max_fec_symbol_bytes - self.bearer_header

    def wire_size_for_inner(self, inner_len: int, pad_len: int = 0) -> int:
        """Total IP-level packet size for an inner payload of inner_len + pad_len."""
        return (
            self.ip_header
            + self.carrier_header
            + self.session_header
            + self.aead_tag
            + self.fec_header
            + self.bearer_header
            + inner_len
            + pad_len
        )


def compute_mtu_budget(
    carrier_type: str,
    outer_pmtu: int = 1450,
    ip_header: int = 20,
    pad_reserve: int = 16,
) -> MtuBudget:
    if carrier_type not in CARRIER_OVERHEAD_BYTES:
        raise ValueError(f"Unknown carrier_type: {carrier_type}")
    budget = MtuBudget(
        carrier_type=carrier_type,
        outer_pmtu=outer_pmtu,
        ip_header=ip_header,
        carrier_header=CARRIER_OVERHEAD_BYTES[carrier_type],
        session_header=SESSION_HEADER_SIZE,
        aead_tag=AEAD_TAG_SIZE,
        pad_reserve=pad_reserve,
        fec_header=FEC_HEADER_SIZE + 6,
        bearer_header=BEARER_HEADER_SIZE,
    )
    if budget.max_inner_payload_bytes < 256:
        raise ValueError(
            f"outer_pmtu={outer_pmtu} leaves insufficient inner payload ({budget.max_inner_payload_bytes}B)"
        )
    return budget


class SizeBlackholeProber:
    """Rate-limited, randomized packet-size blackhole detector & safe pad/split advisor.

    Avoids both IP fragmentation (never pads past outer_pmtu) and jumping from one
    blackhole interval straight into another.
    """

    def __init__(
        self,
        enabled: bool = True,
        max_probes_per_min: int = 8,
        jitter_ratio: float = 0.25,
        seed: int | None = None,
    ) -> None:
        self.enabled = enabled
        self.max_probes_per_min = max_probes_per_min
        self.jitter_ratio = jitter_ratio
        self._rng = random.Random(seed)
        self._probe_timestamps: list[float] = []
        # Verified blackhole intervals at IP-packet-size granularity: [(lo, hi), ...]
        self.blackhole_ranges: list[tuple[int, int]] = []
        self.reset()

    def can_send_probe(self, now: float | None = None) -> bool:
        if not self.enabled:
            return False
        now = time.monotonic() if now is None else now
        self._probe_timestamps = [t for t in self._probe_timestamps if now - t < 60.0]
        return len(self._probe_timestamps) < self.max_probes_per_min

    def reset(self):
        self.phase = "scan"
        self.cursor = 0
        self.misses = 0
        self.target = None

    def next_probe_size(self, budget, now=None):
        now = time.monotonic() if now is None else now
        if not self.can_send_probe(now):
            return None
        self._probe_timestamps.append(now)
        self.limit = budget.outer_pmtu
        if self.target is None:
            if self.phase == "scan":
                grid = list(range(256, self.limit, 128))
                self.target = grid[self.cursor % len(grid)]
                self.cursor += 1
            else:
                self.target = (self.low + self.high) // 2
        jitter = min(2, int(8 * self.jitter_ratio))
        return min(self.limit, self.target + self._rng.randint(-jitter, jitter))

    def record_probe_outcome(self, ip_size, delivered):
        if self.target is None:
            return
        if not delivered:
            self.misses += 1
            if self.misses < (6 if self.phase == "scan" else 3):
                return
        n = self.target
        self.target = None
        self.misses = 0
        if self.phase == "scan":
            if delivered:
                return
            self.anchor = n
            self.phase = "left"
            self.low, self.high = 128, n
            return
        if delivered == (self.phase == "left"):
            self.low = n
        else:
            self.high = n
        if self.high - self.low > 8:
            return
        if self.phase == "left":
            self.left = self.low
            self.low, self.high = self.anchor, self.limit + 1
            self.phase = "right"
        else:
            self.add_blackhole_range(self.left - 2, min(self.limit, self.high + 2))
            self.phase = "scan"

    def add_blackhole_range(self, lo: int, hi: int) -> None:
        merged = sorted(self.blackhole_ranges + [(lo, hi)])
        out: list[tuple[int, int]] = []
        for a, b in merged:
            if out and a <= out[-1][1] + 1:
                out[-1] = (out[-1][0], max(out[-1][1], b))
            else:
                out.append((a, b))
        self.blackhole_ranges = out

    def is_blackholed(self, ip_size: int) -> bool:
        return any(lo <= ip_size <= hi for lo, hi in self.blackhole_ranges)

    def advise_padding_or_split(
        self, inner_len: int, budget: MtuBudget
    ) -> tuple[str, int]:
        """Return ('pass', 0), ('pad', pad_bytes), or ('split', target_chunk_len).

        Guarantees:
          1. Never pads beyond budget.outer_pmtu (prevents IP fragmentation).
          2. Never pads into another known blackhole interval.
          3. Falls back to splitting if no safe upward pad exists.
        """
        if inner_len > budget.max_inner_payload_bytes:
            return ("split", budget.max_inner_payload_bytes)

        wire_size = budget.wire_size_for_inner(inner_len, 0)
        if not self.is_blackholed(wire_size):
            return ("pass", 0)

        # Find the blackhole interval containing wire_size
        for lo, hi in self.blackhole_ranges:
            if lo <= wire_size <= hi:
                candidate_wire = hi + 1
                needed_pad = candidate_wire - wire_size
                if (
                    candidate_wire <= budget.outer_pmtu
                    and needed_pad <= budget.pad_reserve
                    and not self.is_blackholed(candidate_wire)
                ):
                    return ("pad", needed_pad)
                # Cannot safely pad upward without hitting PMTU or another blackhole -> split!
                safe_wire = max(160, lo - 16)
                overhead = wire_size - inner_len
                chunk_len = max(64, min(inner_len // 2, safe_wire - overhead))
                return ("split", chunk_len)

        return ("pass", 0)
