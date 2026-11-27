"""Protocol P2 -- hybrid session key establishment (Chapter 5).

Two state machines, one per side, for both variants:

Variant A (signed gateway)
    M1  S -> G : PID, N_S, X, alg
    M2  G -> S : N_G, Y, ek, alg, sigma_G = Sign(sk_G, tr1)
    M3  S -> G : ct, tau_S = MAC(K_c, tr2 || "S")

Variant B (KEM-authenticated gateway, no signature)
    M1  S -> G : PID, N_S, X, alg, ct1            (ct1 to the static key of G)
    M2  G -> S : N_G, Y, ek_e, tau_G = MAC(K_a, H(tr1) || "G")
    M3  S -> G : ct2, tau_S

Session keys:  K_up || K_down || K_c = KDF(K_SG, Z_EC || Z_KEM..., tr2)

The sensor never generates an ML-KEM key pair, never decapsulates and
never signs (design principle DP3). The profile identifier `alg` is fixed
at registration and is never negotiated: any other value aborts the
session (protection against downgrade, threat TH10).

Every cryptographic operation is wrapped in `meter.op(...)`, which records
its host time and lets calibration.py replace it by the Cortex-M4 time.
"""
from __future__ import annotations

import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field

from .crypto_backend import H, Suite, kdf
from .registration import GatewayCredentials, SensorCredentials
from .transport import decode, encode


class HandshakeError(Exception):
    """Any failure aborts the session; the reason is kept for the tests."""


# ---------------------------------------------------------------------------
# Measurement of operations
# ---------------------------------------------------------------------------
@dataclass
class OpRecord:
    side: str          # "sensor" or "gateway"
    op: str            # e.g. "kem_encaps:ML-KEM-512"
    ns: int            # host time in nanoseconds
    nbytes: int = 0    # input length, for operations whose cost depends on it (hash)


@dataclass
class Meter:
    records: list = field(default_factory=list)
    sizes: dict = field(default_factory=dict)      # message name -> bytes

    @contextmanager
    def op(self, side: str, op: str, nbytes: int = 0):
        t0 = time.perf_counter_ns()
        yield
        self.records.append(OpRecord(side, op, time.perf_counter_ns() - t0, nbytes))

    def ops(self, side: str) -> list[str]:
        return [r.op for r in self.records if r.side == side]

    def items(self, side: str) -> list[tuple[str, int]]:
        """(operation, input length) pairs, used by the Cortex-M4 calibration."""
        return [(r.op, r.nbytes) for r in self.records if r.side == side]

    def host_ns(self, side: str) -> int:
        return sum(r.ns for r in self.records if r.side == side)


@dataclass
class SessionKeys:
    k_up: bytes
    k_down: bytes
    transcript_hash: bytes


def _derive(suite: Suite, k_sg: bytes, z: bytes, tr2: bytes, meter, side):
    n = suite.aead.key_len
    with meter.op(side, "kdf"):
        okm = kdf(k_sg, z, tr2, 3 * n)
    return okm[:n], okm[n:2 * n], okm[2 * n:]


# ---------------------------------------------------------------------------
# Sensor side
# ---------------------------------------------------------------------------
class SensorHandshake:
    def __init__(self, suite: Suite, cred: SensorCredentials, meter: Meter | None = None):
        if suite.profile.name != cred.profile and suite.profile.alg_id != cred.alg:
            raise HandshakeError("suite does not match the registered profile")
        self.s, self.c = suite, cred
        self.m = meter or Meter()
        self.keys: SessionKeys | None = None

    def start(self) -> bytes:
        s, p = self.s, self.s.profile
        self.ns = os.urandom(16)
        self.x_sk, self.X = None, b""
        if s.ecdh:
            with self.m.op("sensor", f"ecdh_keygen:{p.ecdh}"):
                self.X, self.x_sk = s.ecdh.keygen()
        fields = [self.c.pid, self.ns, self.X, self.c.alg]
        if p.variant == "B":
            with self.m.op("sensor", f"kem_encaps:{p.kem}"):
                self.ct1, self.z1 = s.kem.encaps(self.c.gateway_pub)
            fields.append(self.ct1)
        self.m1_fields = fields
        m1 = encode(fields)
        self.m.sizes["M1"] = len(m1)
        return m1

    def on_m2(self, m2: bytes) -> bytes:
        s, p = self.s, self.s.profile
        if p.variant == "A":
            ng, Y, ek, alg, sig = decode(m2, 5)
            if alg != self.c.alg:
                raise HandshakeError("profile identifier mismatch (downgrade?)")
            tr1 = encode(self.m1_fields) + self.c.gateway_id + encode([ng, Y, ek, alg])
            with self.m.op("sensor", f"sig_verify:{p.sig}"):
                ok = s.sig.verify(self.c.gateway_pub, tr1, sig)
            if not ok:
                raise HandshakeError("invalid gateway signature")
            ct, z_kem = b"", b""
            if s.kem:
                with self.m.op("sensor", f"kem_encaps:{p.kem}"):
                    ct, z_kem = s.kem.encaps(ek)
            auth = sig
            z_extra = z_kem
        else:
            ng, Y, eke, tau_g = decode(m2, 4)
            tr1 = encode(self.m1_fields) + self.c.gateway_id + encode([ng, Y, eke])
            n = s.aead.key_len
            with self.m.op("sensor", "hash", len(tr1)):
                h1 = H(tr1)
            with self.m.op("sensor", "kdf"):
                k_a = kdf(self.c.k_sg, self.z1, h1, n, b"KDF-A")
            with self.m.op("sensor", "mac"):
                expected = s.aead.mac(k_a, h1 + b"G")
            if expected != tau_g:
                raise HandshakeError("invalid gateway tag (variant B)")
            with self.m.op("sensor", f"kem_encaps:{p.kem}"):
                ct, z2 = s.kem.encaps(eke)
            auth = tau_g
            z_extra = self.z1 + z2
        z_ec = b""
        if s.ecdh:
            with self.m.op("sensor", f"ecdh_shared:{p.ecdh}"):
                z_ec = s.ecdh.shared(self.x_sk, Y)
            self.x_sk = None                                   # erase x
        with self.m.op("sensor", "hash", len(tr1) + len(auth) + len(ct)):
            tr2 = H(tr1 + auth + ct)
        k_up, k_down, k_c = _derive(s, self.c.k_sg, z_ec + z_extra, tr2, self.m, "sensor")
        with self.m.op("sensor", "mac"):
            tau_s = s.aead.mac(k_c, tr2 + b"S")
        self.keys = SessionKeys(k_up, k_down, tr2)
        m3 = encode([ct, tau_s])
        self.m.sizes["M2"] = len(m2)
        self.m.sizes["M3"] = len(m3)
        return m3


# ---------------------------------------------------------------------------
# Gateway side
# ---------------------------------------------------------------------------
class GatewayHandshake:
    def __init__(self, suite: Suite, gw: GatewayCredentials, meter: Meter | None = None):
        self.s, self.g = suite, gw
        self.m = meter or Meter()
        self.keys: SessionKeys | None = None
        self.pid: bytes | None = None

    def on_m1(self, m1: bytes) -> bytes:
        s, p = self.s, self.s.profile
        n_fields = 5 if p.variant == "B" else 4
        fields = decode(m1, n_fields)
        pid, ns, X, alg = fields[:4]
        if pid not in self.g.sensors:
            raise HandshakeError("unknown sensor pseudonym")
        self.k_sg, prof = self.g.sensors[pid]
        if alg != s.profile.alg_id or prof != self.g.profile:
            raise HandshakeError("profile identifier mismatch (downgrade?)")
        self.pid, self.X, self.m1_fields = pid, X, fields
        self.ng = os.urandom(16)
        self.Y, self.y_sk = b"", None
        if s.ecdh:
            with self.m.op("gateway", f"ecdh_keygen:{p.ecdh}"):
                self.Y, self.y_sk = s.ecdh.keygen()
        self.ek, self.dk = b"", None
        if s.kem:
            with self.m.op("gateway", f"kem_keygen:{p.kem}"):
                self.ek, self.dk = s.kem.keygen()
        if p.variant == "A":
            self.tr1 = encode(fields) + self.g.gateway_id + encode([self.ng, self.Y, self.ek, alg])
            with self.m.op("gateway", f"sig_sign:{p.sig}"):
                self.auth = s.sig.sign(self.g.sig_keys[1], self.tr1)
            return encode([self.ng, self.Y, self.ek, alg, self.auth])
        ct1 = fields[4]
        with self.m.op("gateway", f"kem_decaps:{p.kem}"):
            self.z1 = s.kem.decaps(self.g.kem_static[1], ct1)
        self.tr1 = encode(fields) + self.g.gateway_id + encode([self.ng, self.Y, self.ek])
        n = s.aead.key_len
        with self.m.op("gateway", "hash", len(self.tr1)):
            h1 = H(self.tr1)
        with self.m.op("gateway", "kdf"):
            k_a = kdf(self.k_sg, self.z1, h1, n, b"KDF-A")
        with self.m.op("gateway", "mac"):
            self.auth = s.aead.mac(k_a, h1 + b"G")
        return encode([self.ng, self.Y, self.ek, self.auth])

    def on_m3(self, m3: bytes) -> SessionKeys:
        s, p = self.s, self.s.profile
        ct, tau_s = decode(m3, 2)
        z_kem = b""
        if s.kem:
            with self.m.op("gateway", f"kem_decaps:{p.kem}"):
                z_kem = s.kem.decaps(self.dk, ct)
            self.dk = None                                     # erase dk
        z_ec = b""
        if s.ecdh:
            with self.m.op("gateway", f"ecdh_shared:{p.ecdh}"):
                z_ec = s.ecdh.shared(self.y_sk, self.X)
            self.y_sk = None                                   # erase y
        z = z_ec + (z_kem if p.variant == "A" else self.z1 + z_kem)
        with self.m.op("gateway", "hash", len(self.tr1) + len(self.auth) + len(ct)):
            tr2 = H(self.tr1 + self.auth + ct)
        k_up, k_down, k_c = _derive(s, self.k_sg, z, tr2, self.m, "gateway")
        with self.m.op("gateway", "mac"):
            ok = s.aead.mac(k_c, tr2 + b"S") == tau_s
        if not ok:
            raise HandshakeError("invalid sensor tag")
        self.keys = SessionKeys(k_up, k_down, tr2)
        return self.keys


def run_handshake(suite: Suite, sensor: SensorCredentials, gw: GatewayCredentials,
                  meter: Meter | None = None):
    """Run P2 in memory; returns (sensor_keys, gateway_keys, meter)."""
    meter = meter or Meter()
    s = SensorHandshake(suite, sensor, meter)
    g = GatewayHandshake(suite, gw, meter)
    m1 = s.start()
    m2 = g.on_m1(m1)
    m3 = s.on_m2(m2)
    gk = g.on_m3(m3)
    return s.keys, gk, meter
