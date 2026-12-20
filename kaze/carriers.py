"""Pluggable Transport Carriers (Constraint 5).

Decouples the session layer from underlying wire carriers:
  - UdpCarrier: Zero-privilege standard UDP (supports multiple source ports).
  - FakeTcpCarrier: Adapter for an optional external datagram backend.
  - TcpTlsFallbackCarrier: Zero-privilege length-prefixed TCP/TLS fallback.
  - EmulatedWeakNetCarrier: Deterministic weak-network link simulator (random loss,
    Gilbert-Elliott burst loss, ISP token-bucket policer, reordering jitter, packet-size
    blackhole ranges, and path stall) for reproducible unit/integration stress tests.
"""

from __future__ import annotations

import os
import random
import socket
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


def has_raw_socket_privilege() -> bool:
    """Detect whether the current process has root / CAP_NET_RAW privileges for FakeTCP."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        return True
    except OSError:
        return False


class Carrier(ABC):
    carrier_type: str
    path_id: str

    def writable(self):
        return True

    @abstractmethod
    def send(self, packet: bytes, now: float) -> None: ...

    @abstractmethod
    def close(self) -> None: ...


class UdpCarrier(Carrier):
    """Real non-blocking UDP socket carrier (supports multi-source-port binding)."""

    carrier_type = "udp"

    def __init__(
        self,
        path_id: str,
        remote_addr: tuple[str, int],
        local_addr: tuple[str, int] = ("0.0.0.0", 0),
    ) -> None:
        self.path_id = path_id
        self.remote_addr = remote_addr
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(local_addr)
        self.sock.setblocking(False)
        self.local_port = self.sock.getsockname()[1]

    def send(self, packet: bytes, now: float) -> None:
        if self.remote_addr[1]:
            self.sock.sendto(packet, self.remote_addr)

    def recv_nonblocking(
        self, bufsize: int = 2048
    ) -> tuple[bytes, tuple[str, int]] | None:
        try:
            return self.sock.recvfrom(bufsize)
        except BlockingIOError:
            return None

    def close(self) -> None:
        self.sock.close()


class FakeTcpCarrier(Carrier):
    """A backend supplies packet boundaries and owns its native resources."""

    carrier_type = "faketcp"

    def __init__(self, path_id, send_raw_fn=None, recv_fn=None, close_fn=None):
        if send_raw_fn is None:
            raise PermissionError("FakeTCP needs an explicitly installed backend")
        self.path_id = path_id
        self._send_raw_fn = send_raw_fn
        self.receive = recv_fn
        self._close = close_fn

    def send(self, packet, now):
        self._send_raw_fn(packet, now)

    def close(self):
        if self._close:
            self._close()


class TcpTlsCarrier(Carrier):
    carrier_type = "tcp_tls"

    def __init__(self, reader, writer):
        tls = writer.get_extra_info("ssl_object")
        if not tls or tls.version() != "TLSv1.3":
            raise ValueError("TLS 1.3 required")
        self.path_id = "tls"
        self.reader, self.writer = reader, writer

        sock = writer.get_extra_info("socket")
        if sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)

    def writable(self):
        return (
            not self.writer.is_closing()
            and self.writer.transport.get_write_buffer_size() < 65536
        )

    def send(self, packet, now):
        self.writer.write(struct.pack("!H", len(packet)) + packet)

    async def receive(self):
        (size,) = struct.unpack("!H", await self.reader.readexactly(2))
        return await self.reader.readexactly(size)

    def close(self):
        self.writer.close()


TcpTlsFallbackCarrier = TcpTlsCarrier


# Deterministic Weak-Network Link Emulator (for reproducible verification)
# ---------------------------------------------------------------------------
@dataclass
class LinkImpairment:
    base_delay_ms: float = 25.0
    jitter_ms: float = 0.0
    random_loss: float = 0.0
    # Gilbert-Elliott burst model: P(good->bad), P(bad->good)
    burst_enter_prob: float = 0.0
    burst_exit_prob: float = 0.5
    # ISP token-bucket policer (None = unlimited)
    policer_bps: int | None = None
    policer_burst_bytes: int = 32_768
    # Packet-size blackhole intervals at IP-packet-size granularity: [(lo, hi), ...]
    blackhole_ip_ranges: list[tuple[int, int]] = field(default_factory=list)
    ip_carrier_overhead: int = 28  # 20B IP + 8B UDP (or 40B for FakeTCP)
    stalled: bool = False


class EmulatedWeakNetCarrier(Carrier):
    """In-process weak-network carrier supporting all 7 stress scenarios deterministically."""

    def __init__(
        self,
        path_id: str,
        carrier_type: str,
        impairment: LinkImpairment,
        seed: int = 42,
    ) -> None:
        self.path_id = path_id
        self.carrier_type = carrier_type
        self.impairment = impairment
        self._rng = random.Random(seed)
        self._in_burst = False
        self._policer_tokens: float = float(impairment.policer_burst_bytes)
        self._policer_last_t: float | None = None
        # Queue of (deliver_at_s, packet_bytes)
        self.in_transit: list[tuple[float, bytes]] = []
        self.dropped_random = 0
        self.dropped_burst = 0
        self.dropped_policer = 0
        self.dropped_blackhole = 0
        self.dropped_stall = 0
        self.sent_count = 0

    def _policer_allow(self, nbytes: int, now: float) -> bool:
        if self.impairment.policer_bps is None:
            return True
        if self._policer_last_t is None:
            self._policer_last_t = now
        dt = max(0.0, now - self._policer_last_t)
        self._policer_last_t = now
        self._policer_tokens = min(
            float(self.impairment.policer_burst_bytes),
            self._policer_tokens + (self.impairment.policer_bps / 8.0) * dt,
        )
        if self._policer_tokens >= nbytes:
            self._policer_tokens -= nbytes
            return True
        return False

    def send(self, packet: bytes, now: float) -> None:
        self.sent_count += 1
        imp = self.impairment
        if imp.stalled:
            self.dropped_stall += 1
            return

        ip_len = len(packet) + imp.ip_carrier_overhead
        for lo, hi in imp.blackhole_ip_ranges:
            if lo <= ip_len <= hi:
                self.dropped_blackhole += 1
                return

        if not self._policer_allow(ip_len, now):
            self.dropped_policer += 1
            return

        # Gilbert-Elliott burst state machine
        if imp.burst_enter_prob > 0.0:
            if self._in_burst:
                if self._rng.random() < imp.burst_exit_prob:
                    self._in_burst = False
            else:
                if self._rng.random() < imp.burst_enter_prob:
                    self._in_burst = True
            if self._in_burst:
                self.dropped_burst += 1
                return

        if imp.random_loss > 0.0 and self._rng.random() < imp.random_loss:
            self.dropped_random += 1
            return

        jitter = (
            self._rng.uniform(-imp.jitter_ms, imp.jitter_ms)
            if imp.jitter_ms > 0
            else 0.0
        )
        delay_s = max(0.001, (imp.base_delay_ms + jitter) / 1000.0)
        self.in_transit.append((now + delay_s, packet))

    def pop_due(self, now: float) -> list[bytes]:
        due: list[bytes] = []
        remaining: list[tuple[float, bytes]] = []
        for deliver_t, pkt in self.in_transit:
            if deliver_t <= now:
                due.append(pkt)
            else:
                remaining.append((deliver_t, pkt))
        self.in_transit = remaining
        return due

    def close(self) -> None:
        self.in_transit.clear()
