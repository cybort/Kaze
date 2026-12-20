"""Kaze Session Layer: Fuses all 7 constraints into a clean, decoupled protocol engine.

Key invariants enforced:
  1. Reliability stratification: DatagramBearer (no ARQ + RS-FEC/HARQ + short reorder) vs
     StreamBearer (SACK ARQ + path-pinning + stall cross-path re-inject).
  2. Unified WireBudget: Every packet across all paths/overhead draws from one physical ceiling;
     single master RateController + delivery-verified FEC rollback.
  3. Per-path telemetry & stream pinning (no per-packet round-robin striping).
  4. Bottom-up unified MTU budget & safe blackhole pad/split.
  5. Session-transport decoupling: X25519+PSK ChaCha20-Poly1305 + make-before-break dual-session proof.
  6. Careful Resume + network-fingerprint-bound short-TTL path memory.
  7. 3-tier time-scale loops (ms / s / 10s), capability-bitmask handshake, fine-grained diagnostics.
"""

from __future__ import annotations

import os
import struct
from collections import deque

from cryptography.exceptions import InvalidTag

from .bearers import DatagramBearer, StreamBearer
from .carriers import Carrier
from .config import KazeConfig
from .control import (
    CarefulResumeController,
    CarrierManager,
    PathManager,
    PathMemoryEntry,
    PathMemoryStore,
    RateController,
    WireBudget,
)
from .crypto import (
    SessionCipher,
    generate_ephemeral_keypair,
)
from .exchange import Exchange, Window, require
from .fec import FecAdaptiveController, FecGroupBuffer, ReedSolomonCodec
from .feedback import Feedback
from .metrics import DiagnosticsRegistry
from .mtu import MtuBudget, SizeBlackholeProber, compute_mtu_budget
from .wire import (
    BEARER_HEADER_SIZE,
    FEC_HEADER_SIZE,
    BearerHeader,
    Capability,
    FecHeader,
    MsgType,
    SessionHeader,
)
from .wire import Capability as C
from .wire import MsgType as M


class KazeSession(Exchange, Feedback):
    """Single authenticated Kaze tunnel session supporting dual bearers & multipath carriers."""

    def __init__(
        self,
        is_client: bool,
        cfg: KazeConfig,
        session_id: int | None = None,
        local_caps: Capability = Capability.ALL_V1,
        has_raw_privilege: bool = False,
        memory_store: PathMemoryStore | None = None,
    ) -> None:
        self.is_client = is_client
        self.cfg = cfg
        require(
            isinstance(cfg.psk, bytes)
            and len(cfg.psk) >= 32
            and not cfg.psk.startswith(b"kaze-default-psk")
        )
        self.window = Window()
        self.binding = None
        self.pending_acks = {}
        self.last_rx = self.last_ping = self.last_round = 0
        self.timed_out = False
        self._last_fec = 0
        self._fec_pid = None
        self._closed = Window(4096)
        self._seen = Window(4096)
        self._frag_times = {}
        self.init_feedback()
        self.session_id = (
            session_id
            if session_id is not None
            else int.from_bytes(os.urandom(8), "big")
        )
        self.local_caps = local_caps
        for enabled, bit in [
            (cfg.path.enabled, C.MULTIPATH),
            (cfg.resume.enabled, C.CAREFUL_RESUME),
            (cfg.fec.enabled, C.FEC_RS),
            (cfg.fec.harq_enabled, C.HARQ),
            (cfg.mtu.size_probe_enabled, C.SIZE_PROBE),
        ]:
            if not enabled:
                self.local_caps &= ~bit
        self.negotiated_caps: Capability = Capability(0)

        # Crypto & migration state
        self._priv_key, self.local_pub = generate_ephemeral_keypair()
        self.cipher: SessionCipher | None = None
        self.epoch: int = 1
        self._tx_pkt_num: int = 1
        self.handshake_complete: bool = False

        # Observability
        self.metrics = DiagnosticsRegistry()

        # Carriers & Path Management
        self.carriers: dict[str, Carrier] = {}
        self.path_mgr = PathManager(cfg.path, self.metrics)
        self.carrier_mgr = CarrierManager(cfg.carrier, has_raw_privilege, self.metrics)

        # Unified Wire Budget & Control Loops
        self.wire_budget = WireBudget(
            rate_bps=cfg.rate.target_bw_bps,
            max_wire_bw_bps=cfg.rate.max_wire_bw_bps,
            burst_bytes=cfg.rate.burst_bytes,
            min_wire_bw_bps=cfg.rate.min_wire_bw_bps,
        )
        self.rate_ctrl = RateController(cfg.rate, self.wire_budget, self.metrics)
        self.fec_ctrl = FecAdaptiveController(cfg.fec, self.metrics)
        self.resume_ctrl = CarefulResumeController(cfg.resume, self.metrics)
        self.memory_store = memory_store or PathMemoryStore(
            ttl_s=cfg.resume.memory_ttl_s
        )

        # MTU & Blackhole Prober
        self.mtu_budget: MtuBudget = compute_mtu_budget(
            carrier_type="udp",
            outer_pmtu=cfg.mtu.outer_pmtu,
            ip_header=cfg.mtu.ip_header_bytes,
            pad_reserve=cfg.mtu.pad_reserve_bytes,
        )
        self.prober = SizeBlackholeProber(
            enabled=cfg.mtu.size_probe_enabled,
            max_probes_per_min=cfg.mtu.size_probe_max_per_min,
            jitter_ratio=cfg.mtu.size_probe_jitter_ratio,
        )

        # Bearers (Constraint 1)
        self.datagram_bearer = DatagramBearer(cfg.reorder, self.metrics)
        self.streams: dict[int, StreamBearer] = {}

        # FEC / HARQ TX & RX buffers for DatagramBearer
        self._next_fec_group_id: int = 1
        self._tx_fec_pending: list[
            bytes
        ] = []  # length-prefixed symbols for exact binary RS recovery
        self._tx_fec_history: dict[int, tuple[int, int, list[bytes]]] = {}
        self._rx_fec_groups: dict[int, FecGroupBuffer] = {}
        self._rx_frags: dict[tuple[int, int], dict[int, bytes]] = {}

        # Application delivery buffers
        self.delivered_datagrams = deque(maxlen=cfg.delivery_limit)
        self.delivered_stream_data: dict[int, bytearray] = {}

        # Track in-flight size probes
        self._pending_probes: dict[int, bool] = {}

    # ------------------------------------------------------------------
    # Carrier Registration & Careful Resume Initialization
    # ------------------------------------------------------------------
    def attach_carrier(self, carrier: Carrier) -> None:
        self.carriers[carrier.path_id] = carrier
        self.path_mgr.register_path(carrier.path_id, carrier.carrier_type)
        if len(self.carriers) == 1:
            self.activate(carrier.path_id)
        else:
            self.path_mgr.paths[carrier.path_id].active = bool(
                carrier.carrier_type == self.carrier_mgr.active_carrier
                and self.negotiated_caps & C.MULTIPATH
            )
        if (
            carrier.carrier_type == "faketcp"
            and self.cfg.carrier.allow_faketcp
            and "faketcp" not in self.carrier_mgr.available_carriers
        ):
            self.carrier_mgr.available_carriers.insert(1, "faketcp")

    def detach_standby(self, pid):
        """An optional reader ending must not terminate the working path."""
        require(not self.path_mgr.paths[pid].active)
        if self.pending and self.pending[0] == pid:
            self.pending = None
        if self.candidate and self.candidate[0] == pid:
            self.candidate = None
        self.carriers.pop(pid).close()
        del self.path_mgr.paths[pid]
        self.metrics.paths.pop(pid, None)
        self.metrics.record_loop_trigger("carrier", "standby_closed")

    def activate(self, pid):
        kind = self.carriers[pid].carrier_type
        self.carrier_mgr.confirm_switch(kind)
        for path in self.path_mgr.paths.values():
            path.active = path.path_id == pid or bool(
                path.carrier_type == kind and self.negotiated_caps & C.MULTIPATH
            )
        cfg = self.cfg.mtu
        self.mtu_budget = compute_mtu_budget(
            kind, cfg.outer_pmtu, cfg.ip_header_bytes, cfg.pad_reserve_bytes
        )

    def network_changed(self):
        self.prober.blackhole_ranges.clear()
        self._pending_probes.clear()
        self.pair = None
        self.prober.reset()
        if self.negotiated_caps & C.CAREFUL_RESUME:
            self.wire_budget.set_rate_bps(self.resume_ctrl.on_network_changed())

    def apply_careful_resume(
        self, endpoint: str, network_fingerprint: str, now: float
    ) -> int | None:
        if (
            not (self.negotiated_caps if self.handshake_complete else self.local_caps)
            & C.CAREFUL_RESUME
        ):
            return None
        entry = self.memory_store.load_valid(endpoint, network_fingerprint, now)
        cap = self.resume_ctrl.start_from_memory(entry)
        if entry is not None:
            for pid, c in self.carriers.items():
                if (
                    c.carrier_type == entry.preferred_carrier
                    and not self.handshake_complete
                ):
                    self.activate(pid)
                    break
            self.fec_ctrl.tier_idx = min(entry.fec_tier, len(self.cfg.fec.tiers) - 1)
            for lo, hi in entry.blackhole_ranges:
                self.prober.add_blackhole_range(lo, hi)
        if cap is not None:
            self.wire_budget.set_rate_bps(min(self.wire_budget.rate_bps, cap))
        return cap

    def save_path_memory(
        self, endpoint: str, network_fingerprint: str, now: float
    ) -> None:
        best = self.path_mgr.best_path()
        self.memory_store.save(
            endpoint,
            PathMemoryEntry(
                network_fingerprint=network_fingerprint,
                bw_bps=self.wire_budget.rate_bps,
                min_rtt_ms=best.min_rtt_ms,
                fec_tier=self.fec_ctrl.tier_idx,
                blackhole_ranges=list(self.prober.blackhole_ranges),
                preferred_carrier=self.carrier_mgr.active_carrier,
                updated_at=now,
            ),
        )

    # ------------------------------------------------------------------
    # Capability-Bitmask Handshake (Constraint 7)
    # ------------------------------------------------------------------
    def reserve(self, size, now):
        if self.wire_budget.try_consume(size, now):
            return True
        self.metrics.record_loop_trigger("tx", "backpressure")
        return False

    def _next_pkt_num(self) -> int:
        n = self._tx_pkt_num
        self._tx_pkt_num += 1
        return n

    def _send_encrypted(
        self,
        msg_type: MsgType,
        plaintext: bytes,
        path_id: str,
        now: float,
        category: str = "payload",
        prepaid=False,
    ) -> int | None:
        assert self.cipher is not None, "Handshake not completed"
        if not prepaid and (
            not self.carriers[path_id].writable()
            or not self.reserve(len(plaintext) + 40, now)
        ):
            return None
        epoch = self.epoch
        pkt_num = self._next_pkt_num()
        hdr = SessionHeader(
            msg_type=msg_type, session_id=self.session_id, epoch=epoch, pkt_num=pkt_num
        )
        aad = hdr.pack()
        ct = self.cipher.seal(epoch, pkt_num, aad, plaintext)
        wire_pkt = aad + ct
        wire_len = len(wire_pkt)

        self.carriers[path_id].send(wire_pkt, now)
        self.path_mgr.record_send(path_id, wire_len)
        self.metrics.wire_bytes_sent += wire_len
        if category == "fec":
            self.metrics.fec_bytes_sent += wire_len
        elif category == "harq":
            self.metrics.harq_bytes_sent += wire_len
        elif category == "probe":
            self.metrics.probe_bytes_sent += wire_len
        elif category == "keepalive":
            self.metrics.keepalive_bytes_sent += wire_len
        return pkt_num

    # ------------------------------------------------------------------
    # Bearer 1: Datagram Send (No ARQ, RS-FEC + 1-shot HARQ + MTU Pad/Split)
    # ------------------------------------------------------------------
    def send_datagram(
        self, payload: bytes, now: float, path_id: str | None = None
    ) -> bool:
        """Send an unreliable datagram (TUN UDP / inner TCP). Never triggers ARQ retransmit."""
        if (
            not self.handshake_complete
            or self.timed_out
            or not self.negotiated_caps & C.DATAGRAM
        ):
            return False
        pid = path_id or self.path_mgr.best_path().path_id
        if not self.path_mgr.paths[pid].active or len(payload) > 65535:
            return False
        # Constraint 4: Check unified MTU budget + blackhole prober (pad or split safely)
        action, param = self.prober.advise_padding_or_split(
            len(payload), self.mtu_budget
        )
        if action == "split":
            chunk_sz = max(1, param)
            chunks = [
                payload[i : i + chunk_sz] for i in range(0, len(payload), chunk_sz)
            ]
            pad_len = 0
        else:
            chunks = [payload]
            pad_len = param if action == "pad" else 0

        k, m = self.fec_ctrl.current_km
        use_fec = (
            bool(self.negotiated_caps & Capability.FEC_RS)
            and self.cfg.fec.enabled
            and m > 0
        )

        use_fec = use_fec and self.carriers[pid].carrier_type != "tcp_tls"
        if (
            not self.carriers[pid].writable()
            or len(chunks) > 255
            or not self.reserve(len(payload) + len(chunks) * (70 + pad_len), now)
        ):
            return False
        # Groups are session-wide. Alternating ports must not turn every
        # symbol into a shortened group. Rotation flushes before key change.
        seq = self.datagram_bearer.next_seq()
        self.metrics.payload_bytes_sent += len(payload)
        for idx, chunk in enumerate(chunks):
            bh = BearerHeader(
                channel_id=0,
                seq=seq,
                frag_idx=idx,
                frag_total=len(chunks),
                pad_len=pad_len,
            )
            raw_symbol = bh.pack() + chunk + (b"\x00" * pad_len)
            # 2-byte length prefix makes RS-FEC recovery 100% binary-safe for variable-length datagrams
            framed_symbol = struct.pack("!H", len(raw_symbol)) + raw_symbol

            gid = self._next_fec_group_id if use_fec else 0
            fh = FecHeader(
                gid,
                len(self._tx_fec_pending) if use_fec else 0,
                k if use_fec else 1,
                m if use_fec else 0,
                len(framed_symbol),
            )
            self.tx_seq[pid] += 1
            body = struct.pack("!I", self.tx_seq[pid]) + fh.pack() + framed_symbol
            self._send_encrypted(M.DATA_DATAGRAM, body, pid, now, prepaid=True)
            self.tx_payload[pid] += len(chunk)
            self.tx_wire[pid] += 40 + len(body)
            self.track(pid, now)
            if use_fec:
                self._last_fec = now
                self._fec_pid = pid
                self._tx_fec_pending.append(framed_symbol)
                if len(self._tx_fec_pending) >= k:
                    self._flush_fec_group(pid, now)
        return True

    def _flush_fec_group(self, path_id: str, now: float) -> None:
        if not self._tx_fec_pending:
            return
        k, m = self.fec_ctrl.current_km
        gid = self._next_fec_group_id
        self._next_fec_group_id += 1
        actual_k = len(self._tx_fec_pending)
        shards = list(self._tx_fec_pending)
        self._tx_fec_pending.clear()
        self._tx_fec_history[gid] = (actual_k, m, shards)
        if len(self._tx_fec_history) > 64:
            oldest = min(self._tx_fec_history.keys())
            del self._tx_fec_history[oldest]

        if m > 0:
            parities = ReedSolomonCodec.encode_parity(shards, list(range(m)))
            for p_idx, p_bytes in parities.items():
                fh = FecHeader(
                    group_id=gid,
                    shard_idx=actual_k + p_idx,
                    k=actual_k,
                    m=m,
                    orig_len=len(p_bytes),
                )
                if self._send_encrypted(
                    M.FEC_PARITY,
                    bytes(4) + fh.pack() + p_bytes,
                    path_id,
                    now,
                    category="fec",
                ):
                    self.tx_wire[path_id] += 56 + len(p_bytes)

    def flush_pending_fec(self, now: float, path_id: str | None = None) -> None:
        if self._tx_fec_pending:
            pid = self._fec_pid or path_id or self.path_mgr.best_path().path_id
            self._flush_fec_group(pid, now)

    # ------------------------------------------------------------------
    # Bearer 2: Reliable Stream Send (Path-Pinned SACK ARQ)
    # ------------------------------------------------------------------
    def _get_stream(self, stream_id: int) -> StreamBearer:
        if stream_id not in self.streams:
            require(len(self.streams) < 1024)
            self.streams[stream_id] = StreamBearer(stream_id, self.metrics)
            self.streams[stream_id].window = self.cfg.path.max_inflight
        return self.streams[stream_id]

    def send_stream(self, stream_id: int, data: bytes, now: float) -> bool:
        """Send reliable ordered stream data pinned to the best path (Constraint 1 & 3)."""
        if (
            not self.handshake_complete
            or self.timed_out
            or not self.negotiated_caps & C.STREAM
        ):
            return False
        st = self._get_stream(stream_id)
        st.pinned_path_id = self.path_mgr.select_pinned_path(st.pinned_path_id)
        pid = st.pinned_path_id
        size = self.mtu_budget.max_inner_payload_bytes
        count = max(1, (len(data) + size - 1) // size)
        if (
            st.failed
            or not self.carriers[pid].writable()
            or st._next_tx_seq + count > st.send_base + st.window
            or not self.reserve(len(data) + 52 * count, now)
        ):
            return False
        self.metrics.payload_bytes_sent += len(data)
        for i in range(count):
            chunk = data[i * size : (i + 1) * size]
            item = st.queue_send(chunk, pid, now)
            self._send_encrypted(
                M.DATA_STREAM,
                BearerHeader(stream_id, item.seq).pack() + chunk,
                pid,
                now,
                prepaid=True,
            )
        return True

    def on_packet(self, raw, rx_path_id, now):
        try:
            self._receive(raw, rx_path_id, now)
            return True
        except (
            InvalidTag,
            ValueError,
            TypeError,
            struct.error,
            IndexError,
            KeyError,
            OverflowError,
            ZeroDivisionError,
        ):
            self.metrics.record_loop_trigger("rx", "invalid")
            return False

    def _receive(self, raw, pid, now):
        require(
            pid in self.carriers
            and isinstance(raw, bytes)
            and len(raw) <= 65535
            and not self.timed_out
        )
        h = SessionHeader.unpack(raw)
        t = h.msg_type
        if t == M.HANDSHAKE_INIT:
            if self.handshake_complete:
                self.metrics.record_loop_trigger("rx", "replay")
            resp = self.handle_handshake_init(raw)
            if now - self.last_response >= 0.1:
                self.last_response = now
                self._plain(resp, pid, now)
            return
        require(h.session_id == self.session_id)
        if t == M.HANDSHAKE_RESP:
            self.handle_handshake_resp(raw)
            self.send_hello(pid, now)
            return
        pt = self._open(h, raw, pid, now)
        if t in (M.FINISH, M.READY):
            require((t == M.READY) == self.is_client and pt == self.response[-32:])
            if not self.handshake_complete:
                self._establish(pid, now)
            if t == M.FINISH:
                self._send_encrypted(M.READY, pt, pid, now)
            return
        require(self.handshake_complete)
        self.last_rx = now
        if h.epoch == self.epoch:
            self.binding = None
        if t in (
            M.DATA_DATAGRAM,
            M.FEC_PARITY,
            M.HARQ_REPAIR,
            M.HARQ_NACK,
            M.DATAGRAM_TELEMETRY,
        ):
            require(self.negotiated_caps & C.DATAGRAM)
            if t in (M.HARQ_REPAIR, M.HARQ_NACK):
                require(
                    self.negotiated_caps & C.HARQ and self.negotiated_caps & C.FEC_RS
                )
            if t == M.DATAGRAM_TELEMETRY:
                self.feedback(pt, pid, now)
            elif t == M.HARQ_NACK:
                self._handle_harq_nack(pt, pid, now)
            else:
                n = struct.unpack("!I", pt[:4])[0]
                require(bool(n) == (t == M.DATA_DATAGRAM))
                self._handle_datagram_or_parity(
                    pt[4:], t != M.DATA_DATAGRAM, pid, now, t == M.HARQ_REPAIR
                )
                if n:
                    self.observe(pid, n, now)
        elif t in (M.DATA_STREAM, M.STREAM_ACK):
            require(self.negotiated_caps & C.STREAM)
            if t == M.DATA_STREAM:
                self._handle_stream_data(pt, pid, now)
            else:
                self._handle_stream_ack(pt, now)
        elif t == M.MIGRATE_INIT:
            self._offer(pt, pid, now)
        elif t == M.MIGRATE_ACK:
            self._accept_offer(pt, pid, now)
        elif t == M.BIND:
            require(not self.is_client and len(pt) == 32)
            self._send_encrypted(M.KEEPALIVE, b"", pid, now, "keepalive")
        elif t == M.KEEPALIVE:
            require(not pt)
        elif t in (M.SIZE_PROBE, M.SIZE_PROBE_ACK):
            require(self.negotiated_caps & C.SIZE_PROBE)
            if t == M.SIZE_PROBE:
                self._send_encrypted(
                    M.SIZE_PROBE_ACK, struct.pack("!Q", h.pkt_num), pid, now, "probe"
                )
            else:
                (n,) = struct.unpack("!Q", pt)
                if n in self._pending_probes:
                    self._pending_probes[n] = True

    def deliver(self, dg):
        if len(self.delivered_datagrams) == self.delivered_datagrams.maxlen:
            self.metrics.record_loop_trigger("rx", "queue_overflow")
        self.delivered_datagrams.append(dg)
        self.delivered_bytes += len(dg)

    def _deliver_framed_symbol(self, framed_symbol: bytes, now: float) -> None:
        require(len(framed_symbol) >= 2)
        raw_len = struct.unpack("!H", framed_symbol[:2])[0]
        require(
            raw_len + 2 <= len(framed_symbol) and not any(framed_symbol[2 + raw_len :])
        )
        raw_symbol = framed_symbol[2 : 2 + raw_len]
        bh = BearerHeader.unpack(raw_symbol)
        require(bh.channel_id == 0)
        payload_end = len(raw_symbol) - bh.pad_len
        chunk = raw_symbol[BEARER_HEADER_SIZE:payload_end]

        if bh.frag_total == 1:
            full_payload = chunk
        else:
            key = (bh.channel_id, bh.seq)
            require(len(self._rx_frags) < 512 or key in self._rx_frags)
            self._frag_times[key] = now
            frags = self._rx_frags.setdefault(key, {})
            frags[bh.frag_idx] = chunk
            if len(frags) < bh.frag_total:
                return
            full_payload = b"".join(frags[i] for i in range(bh.frag_total))
            del self._rx_frags[key]
            del self._frag_times[key]

        if not self._seen.accept(bh.seq):
            return
        for _, dg in self.datagram_bearer.on_receive(bh.seq, full_payload, now):
            self.deliver(dg)

    def _handle_datagram_or_parity(
        self,
        pt: bytes,
        is_parity: bool,
        rx_path_id: str,
        now: float,
        is_harq: bool = False,
    ) -> None:
        fh = FecHeader.unpack(pt)
        require(
            1 <= fh.k <= 64
            and fh.m <= 64
            and fh.shard_idx < fh.k + fh.m
            and is_parity == (fh.shard_idx >= fh.k)
            and len(pt) == 12 + fh.orig_len
            and fh.orig_len >= 14
            and not fh.flags
        )
        require(
            (fh.group_id == 0 and (fh.k, fh.m) == (1, 0))
            or (fh.group_id and fh.m and self.negotiated_caps & C.FEC_RS)
        )
        if not is_parity:
            require(int.from_bytes(pt[12:14], "big") + 2 == fh.orig_len)
        symbol = pt[FEC_HEADER_SIZE : FEC_HEADER_SIZE + fh.orig_len]

        if fh.group_id == 0:
            self._deliver_framed_symbol(symbol, now)
            return

        grp = self._rx_fec_groups.get(fh.group_id)
        if grp is None:
            if not self._closed.accept(fh.group_id):
                return
            require(len(self._rx_fec_groups) < 4096)
            grp = FecGroupBuffer(group_id=fh.group_id, k=fh.k, m=fh.m, created_at=now)
            self._rx_fec_groups[fh.group_id] = grp
            self.metrics.fec_groups_total += 1

        if is_parity and fh.k < grp.k:
            require(all(i < fh.k for i in grp.shards))
            grp.k = fh.k
        require(is_parity and fh.k == grp.k or not is_parity and fh.shard_idx < grp.k)
        if fh.shard_idx not in grp.shards:
            grp.shards[fh.shard_idx] = symbol
            if not is_parity:
                grp.orig_lengths[fh.shard_idx] = fh.orig_len
                self._deliver_framed_symbol(symbol, now)

        if grp.recovered:
            return

        if len(grp.shards) >= grp.k:
            missing_data = [i for i in range(grp.k) if i not in grp.shards]
            if missing_data:
                recovered = ReedSolomonCodec.decode(grp.k, grp.shards)
                if recovered is not None:
                    grp.recovered = True
                    self.metrics.fec_groups_recovered += 1
                    if is_harq:
                        self.metrics.harq_recoveries += 1
                    for idx in missing_data:
                        self._deliver_framed_symbol(recovered[idx], now)
            else:
                grp.recovered = True

    def _handle_harq_nack(self, pt: bytes, rx_path_id: str, now: float) -> None:
        gid, needed = struct.unpack("!IB", pt[:5])
        hist = self._tx_fec_history.pop(gid, None)
        if hist is None:
            return
        k, m, data_shards = hist
        extra = min(needed, self.cfg.fec.harq_max_extra_shards)
        harq_indices = list(range(m, m + extra))
        repairs = ReedSolomonCodec.encode_parity(data_shards, harq_indices)
        for p_idx, p_bytes in repairs.items():
            fh = FecHeader(
                group_id=gid,
                shard_idx=k + p_idx,
                k=k,
                m=m + extra,
                orig_len=len(p_bytes),
            )
            size = 56 + len(p_bytes)
            if (
                self.metrics.harq_bytes_sent + size
                > sum(self.tx_payload.values()) * self.cfg.fec.harq_max_ratio
            ):
                break
            if self._send_encrypted(
                M.HARQ_REPAIR, bytes(4) + fh.pack() + p_bytes, rx_path_id, now, "harq"
            ):
                self.tx_wire[rx_path_id] += size
                self.metrics.harq_repairs_sent += 1

    def _handle_stream_data(self, pt: bytes, rx_path_id: str, now: float) -> None:
        bh = BearerHeader.unpack(pt)
        require(bh.frag_total == 1 and not bh.pad_len)
        payload = pt[BEARER_HEADER_SIZE:]
        st = self._get_stream(bh.channel_id)
        require(len(self.delivered_stream_data.get(bh.channel_id, b"")) < 4 * 1024**2)
        chunks, cum_ack, sacks = st.on_receive(bh.seq, payload)
        if chunks:
            buf = self.delivered_stream_data.setdefault(bh.channel_id, bytearray())
            for c in chunks:
                buf.extend(c)
        ack_body = struct.pack("!IIB", bh.channel_id, cum_ack, len(sacks)) + b"".join(
            struct.pack("!I", s) for s in sacks
        )
        if self._send_encrypted(M.STREAM_ACK, ack_body, rx_path_id, now):
            self.pending_acks.pop(bh.channel_id, None)
        else:
            # A lost final ACK would otherwise stall a reliable outer stream.
            self.pending_acks[bh.channel_id] = (ack_body, rx_path_id)

    def _handle_stream_ack(self, pt: bytes, now: float) -> None:
        stream_id, cum_ack, n_sacks = struct.unpack("!IIB", pt[:9])
        require(
            n_sacks <= 16
            and len(pt) == 9 + 4 * n_sacks
            and stream_id in self.streams
            and cum_ack <= self.streams[stream_id]._next_tx_seq
        )
        sacks = [
            struct.unpack("!I", pt[9 + 4 * i : 13 + 4 * i])[0] for i in range(n_sacks)
        ]
        st = self._get_stream(stream_id)
        samples = st.on_ack(cum_ack, sacks)
        for pid, sent_at in samples:
            self.path_mgr.record_rtt(pid, (now - sent_at) * 1000.0)
            self.path_mgr.record_outcome(pid, True)

            self.round(pid, now)

    def tick_ms(self, now: float) -> None:
        """Tier 1 (Millisecond scale, 10-100ms): Reorder expiry, 1-shot HARQ NACK, stream stall re-inject."""
        if not self.handshake_complete or self.timed_out:
            return
        if now - self.last_rx >= self.cfg.idle_timeout_s:
            self.timed_out = True
            self.metrics.record_loop_trigger("session", "timeout")
            return
        self.rotation_tick(now)
        for sid, (body, pid) in list(self.pending_acks.items()):
            if pid not in self.path_mgr.paths or not self.path_mgr.paths[pid].active:
                pid = self.path_mgr.best_path().path_id
            if self._send_encrypted(M.STREAM_ACK, body, pid, now):
                del self.pending_acks[sid]
        self.feedback_tick(now)
        if now - self.last_ping >= self.cfg.keepalive_s:
            for path in self.path_mgr.paths.values():
                if path.active:
                    self._send_encrypted(
                        M.KEEPALIVE, b"", path.path_id, now, "keepalive"
                    )
            self.last_ping = now
        if (
            self._tx_fec_pending
            and now - self._last_fec >= self.cfg.fec.fec_tail_flush_ms / 1000
        ):
            self.flush_pending_fec(now)
        for key, t in list(self._frag_times.items()):
            if now - t > 2:
                del self._frag_times[key]
                del self._rx_frags[key]
        for _, dg in self.datagram_bearer.flush(now):
            self.deliver(dg)

        harq_wait_s = self.cfg.fec.harq_timeout_ms / 1000.0
        best_pid = self.path_mgr.best_path().path_id
        for gid, grp in list(self._rx_fec_groups.items()):
            if grp.recovered or grp.closed:
                del self._rx_fec_groups[gid]
                continue
            age = now - grp.created_at
            shortfall = grp.missing_for_decode()
            if (
                self.cfg.fec.harq_enabled
                and bool(self.negotiated_caps & Capability.HARQ)
                and not grp.harq_requested
                and 0 < shortfall <= self.cfg.fec.harq_max_extra_shards
                and age >= harq_wait_s * 0.5
            ):
                grp.harq_requested = True
                nack = struct.pack("!IB", gid, shortfall)
                self._send_encrypted(
                    MsgType.HARQ_NACK, nack, best_pid, now, category="harq"
                )
                self.metrics.harq_requests_sent += 1
                self.metrics.record_loop_trigger("harq", "nack_sent")
            elif age >= harq_wait_s * 2.5:
                del self._rx_fec_groups[gid]
                if shortfall > 0:
                    self.metrics.record_fec_shortfall(shortfall)

        for st in self.streams.values():
            for item in list(st.in_flight.values()):
                pid = item.path_id
                reliable = self.carriers[pid].carrier_type == "tcp_tls"
                if not item.moved and (
                    reliable
                    or now - item.last_tx_at
                    < self.path_mgr.stall_timeout_s(pid) * 2**item.retries
                ):
                    continue
                if item.retries >= self.cfg.path.max_retries:
                    st.failed = True
                    st.in_flight.clear()
                    self.metrics.record_loop_trigger("stream", "retry_limit")
                    break
                alt = pid if item.moved else self.path_mgr.alternate_path_for_stall(pid)
                if not self._send_encrypted(
                    M.DATA_STREAM,
                    BearerHeader(st.stream_id, item.seq).pack() + item.payload,
                    alt,
                    now,
                ):
                    break
                if not item.moved:
                    self.path_mgr.record_outcome(pid, False)
                if alt != pid:
                    self.metrics.stream_stall_reinjects += 1
                item.moved = False
                item.last_tx_at = now
                item.retries += 1
                item.path_id = alt
                self.metrics.stream_retransmits += 1

    def tick_sec(self, now: float) -> None:
        """Tier 2 (Second scale, 1-3s): Adaptive FEC + delivery rollback, Master RateController."""
        best = self.path_mgr.best_path()
        self.evaluate_feedback(best, now)

    def tick_10sec(self, now, carrier_blocked=False):
        if (
            not self.handshake_complete
            or not self.is_client
            or self.pending
            or not self.negotiated_caps & C.MIGRATION
        ):
            return
        mgr = self.carrier_mgr
        mgr.available_carriers = [
            kind
            for kind in ("udp", "faketcp", "tcp_tls")
            if (kind != "faketcp" or self.cfg.carrier.allow_faketcp)
            and any(c.carrier_type == kind for c in self.carriers.values())
        ]
        target = mgr.evaluate(now, self.path_mgr.best_path().loss_rate, carrier_blocked)
        if target:
            pid = next(i for i, c in self.carriers.items() if c.carrier_type == target)
            self.initiate_migration(pid, now)
        return target
