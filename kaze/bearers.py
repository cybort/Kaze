"""Reliability Stratification: Independent Datagram & Reliable Stream Bearers (Constraint 1).

Within one authenticated session, traffic is split cleanly into:
  1. DatagramBearer: No ARQ retransmission! Uses systematic RS-FEC + optional 1-shot HARQ
     and a bounded millisecond reordering window. Ideal for TUN (UDP real-time + inner TCP
     with its own congestion control, avoiding TCP-over-TCP retransmission resonance).
  2. StreamBearer: Selective-ACK ARQ for ordered proxy streams (SOCKS5/VLESS-like),
     with path-pinning and stall-triggered cross-path re-injection.
"""

from __future__ import annotations

from dataclasses import dataclass

from .config import ReorderConfig
from .metrics import DiagnosticsRegistry


@dataclass
class ReorderEntry:
    seq: int
    payload: bytes
    arrived_at: float


class DatagramBearer:
    """Unreliable-by-design datagram channel with short bounded reorder window (no ARQ)."""

    def __init__(self, cfg: ReorderConfig, metrics: DiagnosticsRegistry) -> None:
        self.cfg = cfg
        self.metrics = metrics
        self._next_tx_seq: int = 0
        self._next_rx_seq: int = 0
        self._rx_started: bool = False
        self._reorder_buf: dict[int, ReorderEntry] = {}
        self.retransmits_performed: int = 0  # Architectural invariant: ALWAYS 0

    def next_seq(self) -> int:
        s = self._next_tx_seq
        self._next_tx_seq += 1
        return s

    def on_receive(
        self, seq: int, payload: bytes, now: float
    ) -> list[tuple[int, bytes]]:
        """Insert datagram into short bounded reorder buffer and flush deliverable packets."""
        if not self.cfg.enabled:
            self.metrics.datagrams_delivered += 1
            self.metrics.payload_bytes_delivered += len(payload)
            return [(seq, payload)]

        if not self._rx_started:
            self._rx_started = True
            self._next_rx_seq = 0

        # Drop stale/already-passed sequence numbers
        if seq < self._next_rx_seq:
            self.metrics.datagrams_dropped_expired += 1
            return []

        if seq not in self._reorder_buf:
            self._reorder_buf[seq] = ReorderEntry(
                seq=seq, payload=payload, arrived_at=now
            )

        return self.flush(now)

    def flush(self, now: float) -> list[tuple[int, bytes]]:
        """Deliver in-order packets and expire gaps exceeding max_window_ms or max_gap."""
        delivered: list[tuple[int, bytes]] = []
        max_wait_s = self.cfg.max_window_ms / 1000.0

        while True:
            if self._next_rx_seq in self._reorder_buf:
                entry = self._reorder_buf.pop(self._next_rx_seq)
                delivered.append((entry.seq, entry.payload))
                self.metrics.datagrams_delivered += 1
                self.metrics.payload_bytes_delivered += len(entry.payload)
                self._next_rx_seq += 1
                continue

            if not self._reorder_buf:
                break

            oldest_seq = min(self._reorder_buf.keys())
            oldest_entry = self._reorder_buf[oldest_seq]
            gap = oldest_seq - self._next_rx_seq
            waited = now - oldest_entry.arrived_at

            if gap >= self.cfg.max_gap or waited >= max_wait_s:
                # Skip the missing gap instead of stalling real-time traffic
                self.metrics.datagrams_dropped_expired += gap
                self.metrics.record_loop_trigger("reorder", "window_skip")
                self._next_rx_seq = oldest_seq
                continue
            break

        return delivered


@dataclass
class StreamInFlight:
    seq: int
    payload: bytes
    sent_at: float
    last_tx_at: float
    path_id: str
    retries: int = 0
    moved: bool = False


class StreamBearer:
    """Reliable ordered stream channel using Selective-ACK ARQ + stall-triggered re-injection."""

    def __init__(self, stream_id: int, metrics: DiagnosticsRegistry) -> None:
        self.stream_id = stream_id
        self.metrics = metrics
        self.pinned_path_id: str | None = None

        # TX state
        self._next_tx_seq: int = 0
        self.in_flight: dict[int, StreamInFlight] = {}

        # RX state
        self._next_rx_seq: int = 0
        self._rx_ooo: dict[int, bytes] = {}
        self.failed = False
        self.window = 256
        self.send_base = 0
        self.acked = 0

    def queue_send(self, payload: bytes, path_id: str, now: float) -> StreamInFlight:
        seq = self._next_tx_seq
        self._next_tx_seq += 1
        item = StreamInFlight(
            seq=seq,
            payload=payload,
            sent_at=now,
            last_tx_at=now,
            path_id=path_id,
        )
        self.in_flight[seq] = item
        return item

    def on_ack(self, cum_ack: int, sack_seqs: list[int]) -> list[tuple[str, float]]:
        """Process SACK frame. Returns list of (path_id, rtt_sample_ms) for newly acked items."""
        self.send_base = max(self.send_base, cum_ack)
        acked_samples: list[tuple[str, float]] = []
        to_remove = [s for s in self.in_flight if s < cum_ack]
        for s in sack_seqs:
            if s in self.in_flight and s not in to_remove:
                to_remove.append(s)
        for s in to_remove:
            item = self.in_flight.pop(s)
            self.acked += 1
            if item.retries == 0:
                acked_samples.append((item.path_id, item.sent_at))
        return acked_samples

    def collect_stalled_for_retransmit(
        self, now: float, stall_timeout_s: float
    ) -> list[StreamInFlight]:
        """Return frames that exceeded stall_timeout_s for ARQ / cross-path re-injection."""
        stalled: list[StreamInFlight] = []
        for seq in sorted(self.in_flight.keys()):
            item = self.in_flight[seq]
            if now - item.last_tx_at >= stall_timeout_s * (2**item.retries):
                stalled.append(item)
        return stalled

    def on_receive(
        self, seq: int, payload: bytes
    ) -> tuple[list[bytes], int, list[int]]:
        """Receive stream chunk; return (in_order_chunks, cum_ack, sack_list)."""
        if (
            self._next_rx_seq <= seq < self._next_rx_seq + self.window
            and seq not in self._rx_ooo
        ):
            self._rx_ooo[seq] = payload

        delivered: list[bytes] = []
        while self._next_rx_seq in self._rx_ooo:
            chunk = self._rx_ooo.pop(self._next_rx_seq)
            delivered.append(chunk)
            self.metrics.payload_bytes_delivered += len(chunk)
            self._next_rx_seq += 1

        sacks = sorted(self._rx_ooo.keys())[:16]
        return delivered, self._next_rx_seq, sacks
