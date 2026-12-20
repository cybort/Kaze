"""Session-layer cryptography & dual-session migration proof (Constraint 5).

Decouples identity, AEAD keys, and make-before-break migration proofs from the
underlying transport carrier (UDP / FakeTCP / TCP-TLS).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

AEAD_TAG_SIZE = 16


@dataclass
class SessionKeys:
    tx_key: bytes
    rx_key: bytes
    migration_key: bytes


def generate_ephemeral_keypair() -> tuple[X25519PrivateKey, bytes]:
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub_bytes


def derive_session_keys(
    private_key: X25519PrivateKey,
    peer_pub_bytes: bytes,
    psk: bytes,
    session_id: int,
    is_client: bool,
) -> SessionKeys:
    """Derive directional AEAD keys + dual-session migration proof key via X25519 + PSK HKDF."""
    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared = private_key.exchange(peer_pub)
    salt = struct.pack("!Q", session_id) + hashlib.sha256(psk).digest()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=96,
        salt=salt,
        info=b"kaze-v2-session-keys",
    )
    okm = hkdf.derive(shared)
    c2s_key = okm[0:32]
    s2c_key = okm[32:64]
    mig_key = okm[64:96]
    if is_client:
        return SessionKeys(tx_key=c2s_key, rx_key=s2c_key, migration_key=mig_key)
    return SessionKeys(tx_key=s2c_key, rx_key=c2s_key, migration_key=mig_key)


class SessionCipher:
    """ChaCha20-Poly1305 AEAD bound to (epoch, pkt_num) nonce and outer SessionHeader AAD."""

    def __init__(self, keys: SessionKeys) -> None:
        self.keys = keys
        self._tx = ChaCha20Poly1305(keys.tx_key)
        self._rx = ChaCha20Poly1305(keys.rx_key)

    @staticmethod
    def _nonce(epoch: int, pkt_num: int) -> bytes:
        return struct.pack("!IQ", epoch & 0xFFFFFFFF, pkt_num & 0xFFFFFFFFFFFFFFFF)

    def seal(self, epoch: int, pkt_num: int, aad: bytes, plaintext: bytes) -> bytes:
        return self._tx.encrypt(self._nonce(epoch, pkt_num), plaintext, aad)

    def open(self, epoch: int, pkt_num: int, aad: bytes, ciphertext: bytes) -> bytes:
        return self._rx.decrypt(self._nonce(epoch, pkt_num), ciphertext, aad)

    def make_migration_proof(
        self,
        session_id: int,
        old_epoch: int,
        new_epoch: int,
        carrier_name: str,
        nonce: bytes,
    ) -> bytes:
        """Dual-session key proof for make-before-break carrier migration."""
        msg = (
            struct.pack("!QII", session_id, old_epoch, new_epoch)
            + carrier_name.encode("utf-8")
            + nonce
        )
        return hmac.new(self.keys.migration_key, msg, hashlib.sha256).digest()

    def verify_migration_proof(
        self,
        session_id: int,
        old_epoch: int,
        new_epoch: int,
        carrier_name: str,
        nonce: bytes,
        proof: bytes,
    ) -> bool:
        expected = self.make_migration_proof(
            session_id, old_epoch, new_epoch, carrier_name, nonce
        )
        return hmac.compare_digest(expected, proof)

    @staticmethod
    def random_nonce(n: int = 16) -> bytes:
        return os.urandom(n)
