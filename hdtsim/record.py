"""Protocols P3 (data protection) and P4 (key update) -- Chapter 5.

Each message m is sent as

        ctr (8 bytes) || AEAD(K, nonce = 0^64 || ctr, ad = PID || ctr, m)

so that the overhead is 8 + 16 = 24 bytes (target P4). The timestamp of
a measurement is part of m. Each direction has its own key (K_up for
sensor -> gateway, K_down for gateway -> sensor), and the counter never
repeats under a given key, so Ascon nonces are unique.

The receiver rejects any counter that is not greater than the last one
accepted (freshness, R6). Every `ratchet_every` messages, the traffic key
is replaced by KMAC256(K, "ratchet") and the old key is forgotten (P4).
"""
from __future__ import annotations

from .crypto_backend import AEAD
from .keccak import kmac256


class ReplayError(Exception):
    pass


class _Direction:
    def __init__(self, aead: AEAD, key: bytes, pid: bytes, ratchet_every: int):
        self.aead, self.key, self.pid = aead, key, pid
        self.ratchet_every = ratchet_every
        self.ctr = 0              # last counter sent / accepted

    def _maybe_ratchet(self, ctr: int):
        if self.ratchet_every and ctr % self.ratchet_every == 0:
            self.key = kmac256(self.key, b"ratchet", len(self.key))

    def _nonce_ad(self, ctr: int):
        c = ctr.to_bytes(8, "big")
        return b"\x00" * 8 + c, self.pid + c, c


class RecordSender(_Direction):
    def seal(self, m: bytes) -> bytes:
        self.ctr += 1
        nonce, ad, c = self._nonce_ad(self.ctr)
        frame = c + self.aead.encrypt(self.key, nonce, ad, m)
        self._maybe_ratchet(self.ctr)
        return frame


class RecordReceiver(_Direction):
    def open(self, frame: bytes) -> bytes:
        ctr = int.from_bytes(frame[:8], "big")
        if ctr <= self.ctr:
            raise ReplayError(f"replayed or reordered counter {ctr} <= {self.ctr}")
        # follow the sender's ratchet steps for lost messages, on a copy,
        # and commit only if the message authenticates
        key, c = self.key, self.ctr
        while c + 1 < ctr:
            c += 1
            if self.ratchet_every and c % self.ratchet_every == 0:
                key = kmac256(key, b"ratchet", len(key))
        nonce, ad, _ = self._nonce_ad(ctr)
        m = self.aead.decrypt(key, nonce, ad, frame[8:])        # raises if forged
        self.key, self.ctr = key, ctr
        self._maybe_ratchet(ctr)
        return m


OVERHEAD = 8 + 16
