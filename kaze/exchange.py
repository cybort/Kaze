"""Authenticated v2 handshake and client initiated key rotation."""

import hmac
import os
import struct

from cryptography.exceptions import InvalidTag

from .crypto import SessionCipher, derive_session_keys, generate_ephemeral_keypair
from .wire import Capability as C
from .wire import MsgType as M
from .wire import SessionHeader, negotiate_capabilities


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def require(condition):
    if not condition:
        raise ValueError("invalid frame or state")


class Window:
    def __init__(self, width=1024):
        self.width = width
        self.high = -1
        self.bits = 0

    def accept(self, n):
        if n > self.high:
            self.bits = ((self.bits << min(self.width, n - self.high)) | 1) & (
                (1 << self.width) - 1
            )
            self.high = n
            return True
        offset = self.high - n
        if offset >= self.width or self.bits & (1 << offset):
            return False
        self.bits |= 1 << offset
        return True


class Exchange:
    hello = None
    response = None
    pending = None
    draining = None
    candidate = None
    last_response = -1e9

    def build_handshake_init(self):
        require(self.is_client and not self.handshake_complete)
        if not self.hello:
            prefix = (
                SessionHeader(
                    M.HANDSHAKE_INIT, self.session_id, 1, self._next_pkt_num()
                ).pack()
                + struct.pack("!I", int(self.local_caps))
                + self.local_pub
                + os.urandom(16)
            )
            self.hello = prefix + mac(self.cfg.psk, prefix)
        return self.hello

    def _derive(self, private, pub, context):
        return SessionCipher(
            derive_session_keys(
                private,
                pub,
                mac(self.cfg.psk, context),
                self.session_id,
                self.is_client,
            )
        )

    def handle_handshake_init(self, raw):
        hdr = SessionHeader.unpack(raw)
        require(
            not self.is_client
            and not self.handshake_complete
            and hdr.msg_type == M.HANDSHAKE_INIT
            and hdr.epoch == 1
            and len(raw) == 108
        )
        if self.response:
            require(raw == self.hello)
            return self.response
        require(hmac.compare_digest(mac(self.cfg.psk, raw[:-32]), raw[-32:]))
        self.session_id = hdr.session_id
        caps = negotiate_capabilities(
            self.local_caps, int.from_bytes(raw[24:28], "big")
        )
        prefix = (
            SessionHeader(
                M.HANDSHAKE_RESP, self.session_id, 1, self._next_pkt_num()
            ).pack()
            + struct.pack("!I", int(caps))
            + self.local_pub
            + os.urandom(16)
        )
        self.cipher = self._derive(self._priv_key, raw[28:60], raw + prefix)
        self.hello = raw
        self.response = prefix + mac(
            self.cipher.keys.migration_key, b"server" + raw + prefix
        )
        self.negotiated_caps = caps
        return self.response

    def handle_handshake_resp(self, raw):
        h = SessionHeader.unpack(raw)
        require(
            self.is_client
            and self.hello
            and not self.handshake_complete
            and h.msg_type == M.HANDSHAKE_RESP
            and h.session_id == self.session_id
            and h.epoch == 1
            and len(raw) == 108
        )
        cipher = self._derive(self._priv_key, raw[28:60], self.hello + raw[:-32])
        require(
            hmac.compare_digest(
                mac(cipher.keys.migration_key, b"server" + self.hello + raw[:-32]),
                raw[-32:],
            )
        )
        self.cipher = cipher
        self.response = raw
        self.negotiated_caps = negotiate_capabilities(
            self.local_caps, int.from_bytes(raw[24:28], "big")
        )
        return self.negotiated_caps

    def send_hello(self, pid, now):
        if self.response:
            self._send_encrypted(M.FINISH, self.response[-32:], pid, now)
        else:
            self._plain(self.build_handshake_init(), pid, now)

    def _plain(self, data, pid, now):
        if self.wire_budget.try_consume(len(data), now):
            self.carriers[pid].send(data, now)
            self.metrics.wire_bytes_sent += len(data)
            self.path_mgr.record_send(pid, len(data))

    def _establish(self, pid, now):
        self.handshake_complete = True
        self.last_rx = now
        self.last_ping = now
        self.activate(pid)
        if not self.negotiated_caps & C.CAREFUL_RESUME:
            self.resume_ctrl.start_from_memory(None)
            self.wire_budget.set_rate_bps(self.rate_ctrl.current_target_bps)

    def initiate_migration(self, new_path_id, now):
        require(
            self.is_client
            and self.handshake_complete
            and self.negotiated_caps & C.MIGRATION
            and not self.pending
        )
        priv, pub = generate_ephemeral_keypair()
        self.carrier_mgr._last_switch_t = now
        body = pub + os.urandom(16)
        self.pending = (new_path_id, priv, body, now)
        self._send_encrypted(M.MIGRATE_INIT, body, new_path_id, now)
        self.metrics.record_loop_trigger("carrier", "start")
        return self.epoch + 1

    def _offer(self, pt, pid, now):
        require(
            not self.is_client and len(pt) == 48 and self.negotiated_caps & C.MIGRATION
        )
        if self.candidate and self.candidate[:2] == (pid, pt):
            reply = self.candidate[2]
        else:
            priv, pub = generate_ephemeral_keypair()
            reply = pt + pub + os.urandom(16)
            key, proof = self._binding(priv, pt[:32], reply, pid)
            self.candidate = (pid, pt, reply, key, proof, now)
        self._send_encrypted(M.MIGRATE_ACK, reply, pid, now)

    def _binding(self, priv, pub, reply, pid):
        proof = self.cipher.make_migration_proof(
            self.session_id,
            self.epoch,
            self.epoch + 1,
            self.carriers[pid].carrier_type,
            reply,
        )
        return self._derive(priv, pub, proof + reply), proof

    def _switch(self, pid, key, now):
        self.flush_pending_fec(now)
        self.draining = (
            self.cipher,
            self.window,
            now + self.cfg.carrier.drain_ms / 1000,
            {p.path_id for p in self.path_mgr.paths.values() if p.active},
        )
        self.epoch += 1
        self.cipher = key
        self.window = Window()
        self.activate(pid)
        self.carrier_mgr._last_switch_t = now
        self.network_changed()
        self.metrics.record_loop_trigger("carrier", "complete")
        for st in self.streams.values():
            st.pinned_path_id = pid
            for item in st.in_flight.values():
                item.last_tx_at = -1e9
                item.path_id = pid
                item.moved = True

    def _accept_offer(self, pt, pid, now):
        require(self.pending and len(pt) == 96)
        path, priv, offer, _ = self.pending
        require(path == pid and offer == pt[:48])
        key, proof = self._binding(priv, pt[48:80], pt, pid)
        self._switch(pid, key, now)
        self.pending = None
        self.binding = (pid, proof, now)
        self._send_encrypted(M.BIND, proof, pid, now)

    def _open(self, h, raw, pid, now):
        key, window = self.cipher, self.window
        binding = False
        if h.epoch != self.epoch:
            if h.epoch == self.epoch + 1 and self.candidate and h.msg_type == M.BIND:
                path, _, _, key, proof, t = self.candidate
                require(pid == path and now - t < 10)
                binding = True
            else:
                require(
                    self.draining
                    and h.epoch == self.epoch - 1
                    and now < self.draining[2]
                    and pid in self.draining[3]
                    and h.msg_type
                    in (M.DATA_STREAM, M.DATA_DATAGRAM, M.FEC_PARITY, M.STREAM_ACK)
                )
                key, window = self.draining[:2]
        elif self.handshake_complete and h.msg_type not in (
            M.MIGRATE_INIT,
            M.MIGRATE_ACK,
        ):
            require(self.path_mgr.paths[pid].active)
        require(key is not None)
        pt = key.open(h.epoch, h.pkt_num, raw[:24], raw[24:])
        if binding:
            require(hmac.compare_digest(pt, proof))
            self._switch(pid, key, now)
            self.candidate = None
            window = self.window
        if not window.accept(h.pkt_num):
            self.metrics.record_loop_trigger("rx", "replay")
            raise InvalidTag()
        return pt

    def rotation_tick(self, now):
        if self.draining and now >= self.draining[2]:
            self.draining = None
        if self.candidate and now - self.candidate[-1] >= 10:
            self.candidate = None
        if self.pending and now - self.pending[-1] >= 0.5:
            pid, priv, body, t = self.pending
            if now - self.carrier_mgr._last_switch_t > 8:
                self.pending = None
            else:
                self.pending = (pid, priv, body, now)
                self._send_encrypted(M.MIGRATE_INIT, body, pid, now)
        if self.binding and now - self.binding[-1] >= 0.25:
            pid, proof, t = self.binding
            if now - self.carrier_mgr._last_switch_t > 8:
                self.binding = None
            else:
                self._send_encrypted(M.BIND, proof, pid, now)
                self.binding = (pid, proof, now)
