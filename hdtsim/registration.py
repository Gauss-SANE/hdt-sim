"""Protocol P1 -- device registration (Chapter 5, Section "Protocol P1").

The registration authority (RA) runs in a trusted environment (TA1). It
creates, for each sensor, a random pseudonym PID_S and a 256-bit key
K_dev, shared with the twin platform only. When the sensor is assigned
to a gateway G, the platform gives G the pairwise key

        K_SG = KMAC256(K_dev, "pair" || id_G)

which the sensor computes itself. G never learns K_dev (goals R7, R8).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from .crypto_backend import PROFILES, Suite
from .keccak import kmac256


def derive_ksg(k_dev: bytes, gateway_id: bytes) -> bytes:
    return kmac256(k_dev, b"pair" + gateway_id, 32)


@dataclass
class SensorCredentials:
    pid: bytes                  # 16-byte random pseudonym
    k_dev: bytes                # 32-byte long-term key (sensor and platform only)
    profile: str                # registered profile name; never negotiated
    gateway_id: bytes
    gateway_pub: bytes          # ML-DSA public key (variant A) or static ML-KEM key (B)
    counter: int = 0

    @property
    def alg(self) -> bytes:
        return PROFILES[self.profile].alg_id

    @property
    def k_sg(self) -> bytes:
        return derive_ksg(self.k_dev, self.gateway_id)


@dataclass
class GatewayCredentials:
    gateway_id: bytes
    profile: str
    sig_keys: tuple | None = None        # (pk, sk) for variant A
    kem_static: tuple | None = None      # (pk, sk) for variant B
    sensors: dict = field(default_factory=dict)   # pid -> (k_sg, profile)


class RegistrationAuthority:
    """Also plays the role of the platform's key store (HSM, TA2)."""

    def __init__(self):
        self.platform_db = {}      # pid -> {"k_dev": ..., "patient": ...}

    def create_gateway(self, gateway_id: bytes, profile: str) -> GatewayCredentials:
        suite = Suite.from_profile(profile)
        gw = GatewayCredentials(gateway_id, profile)
        if suite.profile.variant == "A":
            gw.sig_keys = suite.sig.keygen()
        else:
            gw.kem_static = suite.kem.keygen()
        return gw

    def register_sensor(self, gw: GatewayCredentials, patient: str) -> SensorCredentials:
        pid = os.urandom(16)
        k_dev = os.urandom(32)
        pub = gw.sig_keys[0] if gw.sig_keys else gw.kem_static[0]
        cred = SensorCredentials(pid, k_dev, gw.profile, gw.gateway_id, pub)
        self.platform_db[pid] = {"k_dev": k_dev, "patient": patient}
        # assignment of the sensor to the gateway: the platform sends K_SG to G
        gw.sensors[pid] = (derive_ksg(k_dev, gw.gateway_id), gw.profile)
        return cred
