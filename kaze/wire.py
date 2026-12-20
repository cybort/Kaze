"""Wire protocol framing and capability-bitmask negotiation (Constraint 7).

Uses capability bits rather than rigid version equality so peers with different
feature subsets degrade gracefully instead of failing handshakes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum, IntFlag

PROTOCOL_MAJOR = 2

# Fixed 24-byte outer session header (unencrypted AAD):
#   magic (2B) | major (1B) | msg_type (1B) | session_id (8B) | epoch (4B) | pkt_num (8B)
SESSION_HEADER_FMT = "!2sBBQIQ"
SESSION_HEADER_SIZE = struct.calcsize(SESSION_HEADER_FMT)  # 24 bytes
MAGIC = b"KZ"


class MsgType(IntEnum):
    HANDSHAKE_INIT = 0x01
    HANDSHAKE_RESP = 0x02
    FINISH = 3
    READY = 4
    BIND = 5
    DATA_DATAGRAM = 0x10
    DATA_STREAM = 0x11
    FEC_PARITY = 0x12
    HARQ_NACK = 0x13
    HARQ_REPAIR = 0x14
    STREAM_ACK = 0x15
    DATAGRAM_TELEMETRY = 0x16
    MIGRATE_INIT = 0x20
    MIGRATE_ACK = 0x21
    SIZE_PROBE = 0x30
    SIZE_PROBE_ACK = 0x31
    KEEPALIVE = 0x40


class Capability(IntFlag):
    DATAGRAM = 1 << 0
    STREAM = 1 << 1
    FEC_RS = 1 << 2
    HARQ = 1 << 3
    SIZE_PROBE = 1 << 4
    MIGRATION = 1 << 5
    CAREFUL_RESUME = 1 << 6
    MULTIPATH = 1 << 7

    ALL_V1 = (
        DATAGRAM
        | STREAM
        | FEC_RS
        | HARQ
        | SIZE_PROBE
        | MIGRATION
        | CAREFUL_RESUME
        | MULTIPATH
    )


def negotiate_capabilities(
    local_caps: Capability, remote_caps: Capability
) -> Capability:
    """Bitwise intersection negotiation: never hard-fail on optional capability mismatch."""
    return Capability(int(local_caps) & int(remote_caps) & int(Capability.ALL_V1))


@dataclass
class SessionHeader:
    msg_type: MsgType
    session_id: int
    epoch: int
    pkt_num: int
    major: int = PROTOCOL_MAJOR

    def pack(self) -> bytes:
        return struct.pack(
            SESSION_HEADER_FMT,
            MAGIC,
            self.major,
            int(self.msg_type),
            self.session_id,
            self.epoch,
            self.pkt_num,
        )

    @classmethod
    def unpack(cls, data: bytes) -> SessionHeader:
        if len(data) < SESSION_HEADER_SIZE:
            raise ValueError(f"Packet too short for SessionHeader: {len(data)}")
        magic, major, msg_type, session_id, epoch, pkt_num = struct.unpack(
            SESSION_HEADER_FMT, data[:SESSION_HEADER_SIZE]
        )
        if major != PROTOCOL_MAJOR or not epoch or not pkt_num:
            raise ValueError("invalid session header")
        if magic != MAGIC:
            raise ValueError(f"Invalid magic: {magic!r}")
        return cls(
            msg_type=MsgType(msg_type),
            session_id=session_id,
            epoch=epoch,
            pkt_num=pkt_num,
            major=major,
        )


# FEC group sub-header (12 bytes):
#   group_id (4B) | shard_idx (2B) | data_shards K (1B) | parity_shards M (1B) | orig_len (2B) | flags (2B)
FEC_HEADER_FMT = "!IHBBHH"
FEC_HEADER_SIZE = struct.calcsize(FEC_HEADER_FMT)  # 12 bytes


@dataclass
class FecHeader:
    group_id: int
    shard_idx: int
    k: int
    m: int
    orig_len: int
    flags: int = 0

    def pack(self) -> bytes:
        return struct.pack(
            FEC_HEADER_FMT,
            self.group_id,
            self.shard_idx,
            self.k,
            self.m,
            self.orig_len,
            self.flags,
        )

    @classmethod
    def unpack(cls, data: bytes) -> FecHeader:
        if len(data) < FEC_HEADER_SIZE:
            raise ValueError("Truncated FecHeader")
        g, idx, k, m, orig_len, flags = struct.unpack(
            FEC_HEADER_FMT, data[:FEC_HEADER_SIZE]
        )
        return cls(group_id=g, shard_idx=idx, k=k, m=m, orig_len=orig_len, flags=flags)


# Bearer sub-header (12 bytes):
#   channel_id (4B) | seq (4B) | frag_idx (1B) | frag_total (1B) | pad_len (2B)
BEARER_HEADER_FMT = "!IIBBH"
BEARER_HEADER_SIZE = struct.calcsize(BEARER_HEADER_FMT)  # 12 bytes


@dataclass
class BearerHeader:
    channel_id: int
    seq: int
    frag_idx: int = 0
    frag_total: int = 1
    pad_len: int = 0

    def pack(self) -> bytes:
        return struct.pack(
            BEARER_HEADER_FMT,
            self.channel_id,
            self.seq,
            self.frag_idx,
            self.frag_total,
            self.pad_len,
        )

    @classmethod
    def unpack(cls, data: bytes) -> BearerHeader:
        if len(data) < BEARER_HEADER_SIZE:
            raise ValueError("Truncated BearerHeader")
        cid, seq, fi, ft, pad = struct.unpack(
            BEARER_HEADER_FMT, data[:BEARER_HEADER_SIZE]
        )
        if not ft or fi >= ft or pad > len(data) - BEARER_HEADER_SIZE:
            raise ValueError("invalid bearer")
        return cls(channel_id=cid, seq=seq, frag_idx=fi, frag_total=ft, pad_len=pad)
