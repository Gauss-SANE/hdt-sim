"""Digital twin service (tier T3, Chapter 6).

Keeps the state of each patient twin, applies a clinical rule (SpO2 below
a threshold raises an alarm) and archives records under AES-256-GCM with a
long-term signature (SLH-DSA-SHAKE-256s when liboqs provides it).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from .crypto_backend import AEAD, SIG, BackendError


@dataclass
class Twin:
    pid: bytes
    state: dict = field(default_factory=dict)
    alarms: list = field(default_factory=list)


class TwinService:
    def __init__(self, spo2_threshold: float = 90.0, archive_sig: str = "SLH-DSA-SHAKE-256s"):
        self.twins: dict[bytes, Twin] = {}
        self.threshold = spo2_threshold
        self.storage = AEAD("AES-256-GCM")
        self.storage_key = os.urandom(32)
        try:
            self.sig = SIG(archive_sig)
        except BackendError:
            self.sig = None                 # archive signatures need liboqs
        self.sig_keys = self.sig.keygen() if self.sig else None

    def update(self, pid: bytes, record: dict, t: float) -> bool:
        """Apply a record received at time t; return True if an alarm is raised."""
        twin = self.twins.setdefault(pid, Twin(pid))
        twin.state.update(record)
        spo2 = record.get("spo2")
        if spo2 is not None and spo2 < self.threshold:
            twin.alarms.append((t, spo2))
            return True
        return False

    def archive(self, pid: bytes) -> dict:
        """Encrypt (and sign, if available) the current state of a twin (flow F7)."""
        blob = json.dumps(self.twins[pid].state, sort_keys=True).encode()
        nonce = os.urandom(16)
        ct = self.storage.encrypt(self.storage_key, nonce, pid, blob)
        sig = self.sig.sign(self.sig_keys[1], nonce + ct) if self.sig else b""
        return {"nonce": nonce, "ct": ct, "sig": sig}
