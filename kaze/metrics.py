"""Fine-grained observability & diagnostic metrics (Constraint 7).

Tracks:
  - Per-path SRTT, min RTT, loss rate, average & max burst length
  - FEC decode attempts, successes, failures, and exact shortfall histogram (how many symbols short)
  - HARQ repair requests and recoveries
  - Effective payload bytes vs. total wire bytes (wire amplification ratio)
  - Per-control-loop action/trigger counters for root-cause attribution
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class PathDiagnostic:
    path_id: str
    carrier_type: str
    srtt_ms: float = 0.0
    min_rtt_ms: float = 0.0
    loss_rate: float = 0.0
    avg_burst_len: float = 0.0
    max_burst_len: int = 0
    packets_sent: int = 0
    packets_acked: int = 0
    packets_lost: int = 0
    bytes_sent: int = 0


@dataclass
class DiagnosticsRegistry:
    # Effective vs wire accounting
    peer_delivered: int = 0
    datagram_efficiency: float = 0
    payload_bytes_sent: int = 0
    payload_bytes_delivered: int = 0
    wire_bytes_sent: int = 0
    fec_bytes_sent: int = 0
    harq_bytes_sent: int = 0
    probe_bytes_sent: int = 0
    keepalive_bytes_sent: int = 0

    # FEC & HARQ outcomes
    fec_groups_total: int = 0
    fec_groups_recovered: int = 0
    fec_groups_failed: int = 0
    fec_shortfall_hist: Counter = field(
        default_factory=Counter
    )  # missing_needed_symbols -> count
    harq_requests_sent: int = 0
    harq_repairs_sent: int = 0
    harq_recoveries: int = 0

    # Reorder & bearer metrics
    datagrams_delivered: int = 0
    datagrams_dropped_expired: int = 0
    stream_retransmits: int = 0
    stream_stall_reinjects: int = 0

    # Per-path snapshots
    paths: dict[str, PathDiagnostic] = field(default_factory=dict)

    # Control-loop trigger counts (for root-cause attribution)
    loop_triggers: Counter = field(default_factory=Counter)

    def record_loop_trigger(self, loop_name: str, action: str) -> None:
        self.loop_triggers[f"{loop_name}:{action}"] += 1

    def record_fec_shortfall(self, shortfall: int) -> None:
        self.fec_groups_failed += 1
        self.fec_shortfall_hist[int(shortfall)] += 1

    @property
    def wire_amplification_ratio(self) -> float:
        if self.payload_bytes_sent == 0:
            return 1.0
        return self.wire_bytes_sent / self.payload_bytes_sent

    @property
    def effective_delivery_efficiency(self) -> float:
        if self.wire_bytes_sent == 0:
            return 0.0
        return self.peer_delivered / self.wire_bytes_sent

    def snapshot(self) -> dict:
        return {
            "datagram_efficiency": self.datagram_efficiency,
            "payload_bytes_sent": self.payload_bytes_sent,
            "payload_bytes_delivered": self.payload_bytes_delivered,
            "wire_bytes_sent": self.wire_bytes_sent,
            "fec_bytes_sent": self.fec_bytes_sent,
            "harq_bytes_sent": self.harq_bytes_sent,
            "probe_bytes_sent": self.probe_bytes_sent,
            "wire_amplification_ratio": round(self.wire_amplification_ratio, 3),
            "effective_delivery_efficiency": round(
                self.effective_delivery_efficiency, 3
            ),
            "fec": {
                "groups_total": self.fec_groups_total,
                "groups_recovered": self.fec_groups_recovered,
                "groups_failed": self.fec_groups_failed,
                "shortfall_histogram": dict(sorted(self.fec_shortfall_hist.items())),
            },
            "harq": {
                "requests_sent": self.harq_requests_sent,
                "repairs_sent": self.harq_repairs_sent,
                "recoveries": self.harq_recoveries,
            },
            "bearers": {
                "datagrams_delivered": self.datagrams_delivered,
                "datagrams_dropped_expired": self.datagrams_dropped_expired,
                "stream_retransmits": self.stream_retransmits,
                "stream_stall_reinjects": self.stream_stall_reinjects,
            },
            "paths": {
                pid: {
                    "carrier": p.carrier_type,
                    "srtt_ms": round(p.srtt_ms, 2),
                    "min_rtt_ms": round(p.min_rtt_ms, 2),
                    "loss_rate": round(p.loss_rate, 4),
                    "avg_burst_len": round(p.avg_burst_len, 2),
                    "max_burst_len": p.max_burst_len,
                    "sent": p.packets_sent,
                    "acked": p.packets_acked,
                    "lost": p.packets_lost,
                }
                for pid, p in self.paths.items()
            },
            "loop_triggers": dict(sorted(self.loop_triggers.items())),
        }

    def to_json(self) -> str:
        return json.dumps(self.snapshot(), indent=2, ensure_ascii=False)


def prometheus(registry):
    lines = []

    def flatten(key, obj):
        for k, v in obj.items():
            if isinstance(v, dict):
                flatten(key + "_" + k, v)
            elif isinstance(v, (float, int)):
                lines.append(f"{key}_{k} {v}")

    snap = registry.snapshot()
    for path, values in snap.pop("paths").items():
        carrier = values.pop("carrier")
        for name, value in values.items():
            lines.append(
                f"kaze_path_{name}{{path={json.dumps(path)},carrier={json.dumps(carrier)}}} {value}"
            )
    for event, count in snap.pop("loop_triggers").items():
        lines.append(f"kaze_events_total{{event={json.dumps(event)}}} {count}")
    for missing, count in snap["fec"].pop("shortfall_histogram").items():
        lines.append(f'kaze_fec_shortfall_total{{missing="{missing}"}} {count}')
    flatten("kaze", snap)
    return "\n".join(lines) + "\n"


async def http(session, reader, writer):
    import asyncio

    try:
        req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        path = req.split(b" ")[1]
        status = "200 OK"
        if path == b"/metrics":
            body = prometheus(session.metrics)
        elif path == b"/healthz":
            body = "ok\n"
            if not session.handshake_complete or session.timed_out:
                status, body = "503 Unavailable", "offline\n"
        else:
            status, body = "404 Not Found", "not found\n"
        writer.write(
            f"HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n{body}".encode()
        )
        await writer.drain()
    except (
        IndexError,
        TimeoutError,
        asyncio.LimitOverrunError,
        asyncio.IncompleteReadError,
        OSError,
    ):
        pass
    finally:
        writer.close()
